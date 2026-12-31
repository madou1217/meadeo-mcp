// Single-process, loopback deployment of oidc-provider. The provider implements all protocol endpoints.
import Provider, { errors } from 'oidc-provider';
import { listener, deploymentResource, registrationPolicy } from './direct-tls.mjs';
import { generateKeyPairSync, randomBytes, scryptSync, timingSafeEqual } from 'node:crypto';
import { closeSync, constants, fstatSync, lstatSync, openSync, readSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { dirname, join, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { createAccountStore } from './accounts.mjs';
import { buildFederation, startFederation, completeFederation, federationErrorText, parseFederationCookie, FederationError } from './federation.mjs';

process.umask(0o077);
const argument = process.argv[2];
if (!argument || argument.split('/').includes('..')) throw Error('Invalid issuer configuration path');
const filename = resolve(argument);
const dir = dirname(filename);
const dbPath = join(dir, 'issuer.sqlite3');
const directoryFd = openSync(dir, constants.O_DIRECTORY | constants.O_NOFOLLOW | constants.O_RDONLY);
const guard = fileURLToPath(new URL('storage.py', import.meta.url));
function storage(...args) {
  const check = spawnSync('python3', ['-I', '-B', guard, filename, ...args], {
    stdio: ['ignore', 'pipe', 'ignore', directoryFd], encoding: 'utf8', timeout: 10000,
  });
  if (check.status !== 0) throw Error('Issuer storage preflight refused');
  return JSON.parse(check.stdout);
}
const [configIdentity, initialDb] = storage();
function samePrivateFile(st, identity) {
  if (!st.isFile() || st.nlink !== 1n || st.uid !== BigInt(process.geteuid()) ||
      (st.mode & 0o7777n) !== 0o600n || String(st.dev) !== identity[0] || String(st.ino) !== identity[1])
    throw Error('Issuer storage identity changed');
}
const configFd = openSync(filename, constants.O_RDONLY | constants.O_NONBLOCK | constants.O_NOFOLLOW);
let cfg;
try {
  samePrivateFile(fstatSync(configFd, {bigint: true}), configIdentity);
  const bytes = Buffer.alloc(16385);
  let size = 0, n;
  while ((n = readSync(configFd, bytes, size, bytes.length - size, null)) > 0) {
    size += n;
    if (size === bytes.length) throw Error('Issuer configuration too large');
  }
  const raw = new TextDecoder('utf-8', {fatal: true, ignoreBOM: true}).decode(bytes.subarray(0, size));
  // Number.isSafeInteger alone would admit 1.0 or a rounded fraction.
  // Inspect the primitive's JSON token only on the native rule objects.
  const integerTTLs = new WeakSet(), integerPorts = new WeakMap();
  // JSON.parse validates the grammar but discards duplicate keys. Track keys in
  // their own containers, decoding escapes exactly as the consuming parser does.
  const containers = [];
  for (const [token] of raw.matchAll(/"(?:[^"\\]|\\.)*"[ \t\n\r]*:?|[[\]{}]/gs)) {
    if (token === '{' || token === '[') {
      if (containers.length >= 64) throw Error();
      containers.push(token === '{' ? new Set() : null);
    } else if (token === '}' || token === ']') containers.pop();
    else if (token.endsWith(':')) {
      const key = JSON.parse(token.slice(0, -1)), keys = containers.at(-1);
      if (!key.isWellFormed() || !keys || keys.has(key)) throw Error();
      keys.add(key);
    }
  }
  cfg = JSON.parse(raw, function (key, value, context) {
    if ((typeof value === 'number' && !(Math.abs(value) <= Number.MAX_SAFE_INTEGER)) ||
        (typeof value === 'string' && !value.isWellFormed())) throw Error();
    if (typeof value === 'number' && /^[1-9][0-9]*$/.test(context.source)) {
      if (key === 'ttl') integerTTLs.add(this);
      if (key === 'issuerPort' || key === 'resourcePort') {
        if (!integerPorts.has(this)) integerPorts.set(this, new Set());
        integerPorts.get(this).add(key);
      }
    }
    return value;
  });
  for (const key of ['issuerPort', 'resourcePort'])
    if (Object.hasOwn(cfg, key) && !integerPorts.get(cfg)?.has(key)) throw Error();
  if (Array.isArray(cfg?.clients)) for (const client of cfg.clients) {
    if (Array.isArray(client?.resources)) for (const rule of client.resources) {
      if (rule && Object.hasOwn(rule, 'ttl') && !integerTTLs.has(rule))
        throw Error('Invalid resource TTL');
    }
  }
} catch {
  throw Error('Invalid issuer configuration');
} finally {
  closeSync(configFd);
}
const url = new URL(cfg.issuer);
const transport = listener(cfg, dir, directoryFd, guard);
const tls = cfg.transport === 'tls';
// Native-only installations do not ship the registration module. Never load it
// or consult dynamic client state unless the offline configuration opts in.
const conf = cfg.registration;
if (conf !== undefined && (!conf || typeof conf !== 'object' || Array.isArray(conf) ||
    typeof conf.enabled !== 'boolean' || Object.keys(conf).some(k => !['enabled', 'slots'].includes(k))))
  throw Error('Invalid offline registration policy');
const boundResource = deploymentResource(cfg, conf?.enabled === true);
let startRegistration;
if (conf?.enabled === true) {
  let controlledRegistration;
  try { ({ controlledRegistration } = await registrationPolicy()); }
  catch { throw Error('Enabled registration module unavailable'); }
  startRegistration = controlledRegistration(cfg, boundResource);
}
const [, dbIdentity] = storage('--open-db', JSON.stringify([configIdentity, initialDb]));
samePrivateFile(lstatSync(dbPath, {bigint: true}), dbIdentity);
const db = new DatabaseSync(dbPath);
samePrivateFile(lstatSync(dbPath, {bigint: true}), dbIdentity);
db.exec(`CREATE TABLE IF NOT EXISTS objects(model TEXT, id TEXT, data TEXT NOT NULL, expiry INTEGER,
  PRIMARY KEY(model,id));
  CREATE INDEX IF NOT EXISTS grants ON objects(json_extract(data,'$.grantId'));
  CREATE INDEX IF NOT EXISTS expiry ON objects(expiry);
  CREATE INDEX IF NOT EXISTS sessions ON objects(model,json_extract(data,'$.uid'));
  CREATE TABLE IF NOT EXISTS secrets(name TEXT PRIMARY KEY, value TEXT NOT NULL);`);
// Private, permanent revocation tombstones travel with every consistent backup.
// Never prune these alongside expired objects. Mutation and deletion share one
// transaction so a crash cannot publish deletion without its refusal record.
db.exec(`CREATE TABLE IF NOT EXISTS revocations(model TEXT NOT NULL, id TEXT NOT NULL,
  revoked_at INTEGER NOT NULL, PRIMARY KEY(model,id));`);
function revoked(model, id) {
  return Boolean(id && db.prepare('SELECT 1 FROM revocations WHERE model=? AND id=?').get(model, id));
}
function transaction(fn) {
  db.exec('BEGIN IMMEDIATE');
  try { fn(); db.exec('COMMIT'); } catch (err) { db.exec('ROLLBACK'); throw err; }
}
const registration = startRegistration?.(db);
const policy = new Map(cfg.clients.map(c => [c.id, c]));
const accountStore = createAccountStore(db, cfg.accounts);
const federation = buildFederation(cfg);
const configAccounts = new Map(cfg.accounts.map(a => [a.subject, a]));
if (startRegistration?.setMemberCheck) {
  startRegistration.setMemberCheck(subject => {
    const account = accountStore.getActive(subject);
    return Boolean(account && account.clients.includes('meadeo-rpc'));
  });
}
function clientFor(id) {
  return policy.get(id) ?? (registration?.binding(id) ? {id} : null);
}
function accountEligible(account, clientId) {
  if (!account || account.disabled) return false;
  if (registration?.binding(clientId)) return account.clients.includes('meadeo-rpc');
  return account.clients.includes(clientId);
}
function getSecret(name, create) {
  const row = db.prepare('SELECT value FROM secrets WHERE name=?').get(name);
  if (row) return JSON.parse(row.value);
  const value = create();
  db.prepare('INSERT INTO secrets VALUES(?,?)').run(name, JSON.stringify(value));
  return value;
}
const grantable = ['AccessToken', 'AuthorizationCode', 'RefreshToken'];
class Adapter {
  constructor(model) { this.model = model; }
  upsert(id, data, ttl) {
    if (revoked(this.model, id) || revoked('Grant', data.grantId)) throw new errors.InvalidGrant();
    if (this.model === 'Client') {
      if (!registration) throw new errors.InvalidClientMetadata('registration disabled');
      return registration.insert(id, data);
    }
    db.prepare('INSERT OR REPLACE INTO objects VALUES(?,?,?,?)')
      .run(this.model, id, JSON.stringify(data), Number.isFinite(ttl) ? Math.floor(Date.now()/1000) + ttl : null);
  }
  load(where, key) {
    const row = db.prepare(`SELECT id,data FROM objects WHERE model=? AND ${where}=? AND (expiry IS NULL OR expiry>unixepoch())`)
      .get(this.model, key);
    if (!row || revoked(this.model, row.id)) return undefined;
    const data = JSON.parse(row.data);
    return revoked('Grant', data.grantId) ? undefined : data;
  }
  find(id) {
    if (this.model === 'InitialAccessToken') return registration?.initial(id);
    if (this.model === 'Client' && !registration?.binding(id)) return undefined;
    return this.load('id', id);
  }
  findByUid(uid) { return this.load("json_extract(data,'$.uid')", uid); }
  findByUserCode(code) { return this.load("json_extract(data,'$.userCode')", code); }
  destroy(id) {
    transaction(() => {
      db.prepare('INSERT OR IGNORE INTO revocations VALUES(?,?,unixepoch())').run(this.model, id);
      db.prepare('DELETE FROM objects WHERE model=? AND id=?').run(this.model, id);
    });
  }
  consume(id) {
    const result = db.prepare("UPDATE objects SET data=json_set(data,'$.consumed',unixepoch()) WHERE model=? AND id=? AND json_extract(data,'$.consumed') IS NULL").run(this.model, id);
    if (!result.changes) throw new errors.InvalidGrant();
  }
  revokeByGrantId(id) {
    transaction(() => {
      db.prepare("INSERT OR IGNORE INTO revocations VALUES('Grant',?,unixepoch())").run(id);
      for (const model of grantable) {
        db.prepare("INSERT OR IGNORE INTO revocations SELECT model,id,unixepoch() FROM objects WHERE model=? AND json_extract(data,'$.grantId')=?").run(model, id);
        db.prepare("DELETE FROM objects WHERE model=? AND json_extract(data,'$.grantId')=?").run(model, id);
      }
    });
  }
}
const key = getSecret('signing', () => ({
  ...generateKeyPairSync('rsa', {modulusLength: 2048}).privateKey.export({format: 'jwk'}),
  use: 'sig', alg: 'RS256', kid: randomBytes(12).toString('hex'),
}));
const clients = cfg.clients.map(({id}) => ({
  client_id: id, application_type: 'native', token_endpoint_auth_method: 'none',
  grant_types: ['authorization_code','refresh_token'], response_types: ['code'],
  redirect_uris: ['http://127.0.0.1/callback'],
}));
clients.push({client_id: cfg.validator.id, client_secret: cfg.validator.secret, token_endpoint_auth_method: 'client_secret_basic',
  grant_types: [], response_types: [], redirect_uris: []});

function htmlSafe(input) {
  if (typeof input === 'number' && Number.isFinite(input)) return `${input}`;
  if (typeof input === 'string') {
    return input.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }
  if (typeof input === 'boolean') return input.toString();
  return '';
}
const pageCss = `
:root{color-scheme:light dark;--bg:#f4f6fb;--card:#fff;--text:#101828;--muted:#667085;--line:#e4e7ec;--accent:#2563eb;--accent-hover:#1d4ed8;--chip:#f2f4f7;--shadow:0 18px 50px rgba(16,24,40,.12)}
@media(prefers-color-scheme:dark){:root{--bg:#0b0f19;--card:#111827;--text:#f9fafb;--muted:#9ca3af;--line:#1f2937;--accent:#3b82f6;--accent-hover:#60a5fa;--chip:#1f2937;--shadow:0 18px 50px rgba(0,0,0,.35)}}
*{box-sizing:border-box}html,body{margin:0;min-height:100%}
body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Helvetica Neue",Arial,"PingFang SC","Microsoft YaHei",sans-serif;background:radial-gradient(1200px 600px at 50% -10%,rgba(59,130,246,.18),transparent 60%),var(--bg);color:var(--text);display:flex;align-items:center;justify-content:center;padding:24px;min-height:100vh}
.card{width:100%;max-width:430px;background:var(--card);border:1px solid var(--line);border-radius:18px;padding:30px 30px 26px;box-shadow:var(--shadow)}
.card.wide{max-width:760px}
.brand{display:flex;align-items:center;gap:10px;font-weight:700;letter-spacing:.2px;margin-bottom:20px;font-size:15px}
.logo{width:36px;height:36px;border-radius:10px;display:inline-flex;flex:none;overflow:hidden;background:#2563eb}
.logo img{width:100%;height:100%;display:block}
h1{font-size:22px;line-height:1.3;margin:0 0 8px;font-weight:700;letter-spacing:-.2px}
.sub{margin:0 0 20px;color:var(--muted);font-size:14px;line-height:1.55}
code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12.5px;background:var(--chip);padding:2px 6px;border-radius:6px;overflow-wrap:anywhere;word-break:normal}
label{display:block;font-size:13px;font-weight:600;margin:0 0 14px}
input{display:block;width:100%;margin-top:6px;padding:11px 12px;border-radius:10px;border:1px solid var(--line);background:transparent;color:var(--text);font-size:15px;outline:none;transition:border-color .15s,box-shadow .15s}
input:focus{border-color:var(--accent);box-shadow:0 0 0 3px rgba(37,99,235,.18)}
button{width:100%;margin-top:4px;padding:12px 14px;border:0;border-radius:10px;background:var(--accent);color:#fff;font-size:15px;font-weight:600;cursor:pointer;transition:background .15s}
button:hover{background:var(--accent-hover)}
button:disabled{opacity:.72;cursor:progress}
button.busy::before{content:"";display:inline-block;width:14px;height:14px;margin-right:8px;border:2px solid rgba(255,255,255,.45);border-top-color:#fff;border-radius:50%;vertical-align:-2px;animation:spin .7s linear infinite}
@keyframes spin{to{transform:rotate(360deg)}}
.scopes{display:flex;flex-direction:column;gap:8px;margin:0 0 18px}
.scope{display:flex;gap:10px;align-items:flex-start;padding:10px 12px;border:1px solid var(--line);border-radius:10px;background:var(--chip)}
.scope .tick{color:var(--accent);font-weight:800;line-height:1.35;flex:none}
.scope>div{min-width:0}
.scope b{display:block;font-size:13.5px}
.scope span{display:block;font-size:12px;color:var(--muted);margin-top:2px;line-height:1.45}
.note{font-size:12px;color:var(--muted);margin:0 0 16px;line-height:1.5}
.foot{margin:18px 0 0;font-size:12px;color:var(--muted);line-height:1.5}
.errbox{background:var(--chip);border-radius:10px;padding:12px 14px;font-size:12px;color:var(--muted);word-break:break-word;margin-top:16px;line-height:1.6}
.errbox strong{color:var(--text)}
.btnlink{display:block;width:100%;margin-top:16px;padding:11px 14px;border:1px solid var(--line);border-radius:10px;background:transparent;color:var(--text);font-size:14px;font-weight:600;text-align:center;text-decoration:none}
.providers{display:flex;flex-direction:column;gap:8px;margin:0 0 16px}
.provider{display:flex;align-items:center;justify-content:center;gap:10px;width:100%;padding:11px 14px;border:1px solid var(--line);border-radius:10px;background:var(--card);color:var(--text);font-size:14px;font-weight:600;text-decoration:none;cursor:pointer;transition:background .15s,border-color .15s}
.provider:hover{background:var(--chip);border-color:var(--muted)}
.provider-icon{display:inline-flex;width:20px;height:20px;align-items:center;justify-content:center;flex:none;font-size:14px;font-weight:800}
.provider-icon svg{width:18px;height:18px;display:block}
.divider{display:flex;align-items:center;gap:10px;margin:4px 0 16px;color:var(--muted);font-size:12px}
.divider::before,.divider::after{content:"";flex:1;height:1px;background:var(--line)}
.error-line{font-size:13px;color:#b42318;background:var(--chip);border:1px solid var(--line);border-radius:10px;padding:9px 12px;margin:0 0 14px;line-height:1.45}
@media(prefers-color-scheme:dark){.error-line{color:#fda29b}}
.signed-in{font-size:12px;color:var(--muted);margin:-10px 0 16px}
@media(max-width:560px){body{padding:14px 12px;align-items:flex-start}.card{padding:22px 18px 20px;border-radius:16px}.card.wide{max-width:100%}.brand{margin-bottom:16px}h1{font-size:20px}.sub{font-size:13.5px;margin-bottom:16px}.scopes{gap:7px;margin-bottom:14px}.scope{padding:9px 10px;gap:8px}code{font-size:12px;padding:2px 5px}.note{font-size:12px}}
`;
const guardScript = `(function(){document.querySelectorAll('form').forEach(function(f){f.addEventListener('submit',function(e){if(f.dataset.busy==='1'){e.preventDefault();return;}f.dataset.busy='1';var buttons=f.querySelectorAll('button');var btn=e.submitter||f.querySelector('button[type="submit"]')||buttons[0];if(btn&&btn.name&&!f.querySelector('input[data-submit-compat]')){var h=document.createElement('input');h.type='hidden';h.name=btn.name;h.value=btn.value;h.setAttribute('data-submit-compat','1');f.appendChild(h);}buttons.forEach(function(b){b.disabled=true;});if(btn){btn.classList.add('busy');if(btn.dataset.wait){btn.textContent=btn.dataset.wait;}}});});})();`;
function htmlPage({title, error=false, body, nonce=null, wide=false}) {
  const script = nonce ? `<script nonce="${htmlSafe(nonce)}">${guardScript}</script>` : '';
  return `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="light dark"><link rel="icon" type="image/svg+xml" href="https://issuer.mcp.meadeo.com/logo.svg"><title>${htmlSafe(title)}</title><style>${pageCss}</style></head><body><main class="card${error ? ' error' : ''}${wide ? ' wide' : ''}"><div class="brand"><span class="logo"><img src="https://issuer.mcp.meadeo.com/logo.svg" alt="Meadeo MCP"></span><span>Meadeo MCP</span></div>${body}</main>${script}</body></html>`;
}
const scopeDetails = {
  'devices:read': ['View devices', 'List paired devices and read device information'],
  'calls:read': ['View call history', 'Inspect durable tool calls and their results'],
  'files:read': ['Read workspace files', 'Read files inside confirmed workspaces'],
  'files:write': ['Modify workspace files', 'Create, edit, move or write files in confirmed workspaces'],
  'process:exec': ['Run commands', 'Execute commands inside confirmed workspaces'],
  'offline_access': ['Stay connected', 'Refresh access without signing in again'],
  'openid': ['Basic account identity', 'Confirm your Meadeo account identity'],
};
function providerIcon(provider) {
  const name = provider.icon || provider.name;
  if (name === 'google') return `<span class="provider-icon"><svg viewBox="0 0 24 24" aria-hidden="true"><path fill="#4285F4" d="M23.49 12.27c0-.79-.07-1.54-.2-2.27H12v4.51h6.47a5.53 5.53 0 0 1-2.4 3.63v3h3.88c2.27-2.09 3.54-5.17 3.54-8.87z"/><path fill="#34A853" d="M12 24c3.24 0 5.95-1.07 7.94-2.91l-3.88-3c-1.08.72-2.45 1.15-4.06 1.15-3.12 0-5.76-2.11-6.7-4.95H1.3v3.09A12 12 0 0 0 12 24z"/><path fill="#FBBC05" d="M5.3 14.29A7.2 7.2 0 0 1 4.92 12c0-.79.14-1.55.38-2.29V6.62H1.3A12 12 0 0 0 0 12c0 1.94.47 3.77 1.3 5.38l4-3.09z"/><path fill="#EA4335" d="M12 4.76c1.76 0 3.34.6 4.58 1.79l3.44-3.44C17.95 1.19 15.24 0 12 0A12 12 0 0 0 1.3 6.62l4 3.09C6.24 6.87 8.88 4.76 12 4.76z"/></svg></span>`;
  if (name === 'github') return `<span class="provider-icon"><svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M12 .5a12 12 0 0 0-3.79 23.39c.6.11.82-.26.82-.58v-2.03c-3.34.73-4.04-1.61-4.04-1.61-.55-1.39-1.34-1.76-1.34-1.76-1.09-.75.08-.73.08-.73 1.2.08 1.84 1.24 1.84 1.24 1.07 1.84 2.81 1.31 3.5 1 .11-.78.42-1.31.76-1.61-2.67-.3-5.47-1.33-5.47-5.93 0-1.31.47-2.38 1.24-3.22-.13-.3-.54-1.52.12-3.18 0 0 1.01-.32 3.3 1.23a11.5 11.5 0 0 1 6 0c2.29-1.55 3.3-1.23 3.3-1.23.66 1.66.25 2.88.12 3.18.77.84 1.24 1.91 1.24 3.22 0 4.61-2.81 5.63-5.48 5.92.43.37.81 1.1.81 2.22v3.29c0 .32.22.7.83.58A12 12 0 0 0 12 .5z"/></svg></span>`;
  if (name === 'telegram') return `<span class="provider-icon"><svg viewBox="0 0 24 24" fill="#229ED9" aria-hidden="true"><path d="M21.7 3.3c.3-.2.7 0 .6.5l-2.9 13.7c-.1.5-.5.6-.9.4l-3.6-2.7-1.8 1.7c-.2.2-.5.3-.8.2l.3-3.9 7.2-6.5c.3-.3-.1-.4-.5-.2L9.5 11 5.8 9.8c-.8-.2-.8-.8.2-1.2l15.7-6.1z"/></svg></span>`;
  if (name === 'linuxdo') return `<span class="provider-icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="4" width="18" height="16" rx="3"/><path d="M7 9l3 3-3 3M13 15h4"/></svg></span>`;
  return `<span class="provider-icon">${htmlSafe((provider.label || provider.name || '?').slice(0, 1).toUpperCase())}</span>`;
}
function loginPage(clientLabel, nonce, uid = '', providers = [], errorCode = '') {
  const buttons = providers.map(p => `<a class="provider" href="/auth/federation/start/${encodeURIComponent(p.name)}?uid=${encodeURIComponent(uid)}">${providerIcon(p)}<span>Continue with ${htmlSafe(p.label)}</span></a>`).join('');
  const providerBlock = providers.length
    ? `<div class="providers">${buttons}</div><div class="divider"><span>or sign in with username</span></div>` : '';
  const errorLine = errorCode ? `<p class="error-line" role="alert">${htmlSafe(federationErrorText(errorCode))}</p>` : '';
  return htmlPage({title: 'Sign in · Meadeo MCP', body: `
    <h1>Sign in to continue</h1>
    <p class="sub">${htmlSafe(clientLabel)} is requesting access to your Meadeo MCP server.</p>
    ${errorLine}
    ${providerBlock}
    <form method="post">
      <label>Username<input name="username" autocomplete="username" autocapitalize="none" spellcheck="false" required autofocus></label>
      <label>Password<input name="password" type="password" autocomplete="current-password" required></label>
      <button type="submit" data-wait="Signing in…">Sign in</button>
    </form>
    <p class="foot">Sign in with a linked provider or a local Meadeo account.</p>`, nonce});
}
function consentPage(clientLabel, resource, scope, nonce, account = null) {
  const items = (scope || '').split(' ').filter(Boolean).map(s => {
    const d = scopeDetails[s] || [s, 'Allow this permission'];
    return `<div class="scope"><span class="tick">✓</span><div><b>${htmlSafe(d[0])}</b><span>${htmlSafe(d[1])}</span></div></div>`;
  }).join('');
  return htmlPage({title: 'Authorize access · Meadeo MCP', body: `
    <h1>Authorize access</h1>
    <p class="sub">${htmlSafe(clientLabel)} wants to connect to <code>${htmlSafe(resource)}</code> with the following permissions:</p>
    ${account ? `<p class="signed-in">Signed in as <strong>${htmlSafe(account.displayName || account.username)}</strong>${account.username && account.username !== account.displayName ? ` (${htmlSafe(account.username)})` : ''}</p>` : ''}
    <div class="scopes">${items}</div>
    <p class="note">Device actions still require a trusted conversation context. You can disconnect this app at any time to revoke access.</p>
    <form method="post"><button type="submit" name="approve" value="yes" data-wait="Allowing…">Allow</button></form>
    <p class="foot">You will return to the application after approval.</p>`, nonce});
}
function errorPage(out) {
  const desc = String(out.error_description || '');
  const expired = /interaction session (?:id cookie )?not found/i.test(desc);
  const heading = expired ? 'Authorization session expired' : 'Something went wrong';
  const message = expired
    ? 'This authorization link was already used or has expired. Close this page and click Connect again from the application.'
    : 'The authorization request could not be completed. Close this page and try again from the application.';
  const details = Object.entries(out).map(([key, value]) => `<div><strong>${htmlSafe(key)}</strong>: ${htmlSafe(value)}</div>`).join('');
  return htmlPage({title: heading + ' · Meadeo MCP', error: true, body: `
    <h1>${htmlSafe(heading)}</h1>
    <p class="sub">${htmlSafe(message)}</p>
    <p class="note">授权会话已失效或已使用。请关闭此页面，回到发起连接的应用（ChatGPT / Gemini 等）重新点击连接，并只点一次「Allow」。<br>Do not use browser Back or refresh the approval page after submitting.</p>
    <div class="errbox">${details}</div>`});
}
function refusedPage() {
  return htmlPage({title: 'Request refused · Meadeo MCP', error: true, body: `
    <h1>Request could not be verified</h1>
    <p class="sub">The sign-in or consent request was invalid or expired.</p>
    <p class="note">请关闭此页面，回到发起连接的应用（ChatGPT / Gemini 等）重新发起连接。<br>Close this page and start the connection again from the application.</p>`});
}
async function renderError(ctx, out) {
  ctx.type = 'html';
  ctx.body = errorPage(out);
}
async function postLogoutSuccessSource(ctx) {
  const display = ctx.oidc.client?.clientName || ctx.oidc.client?.clientId;
  const safeDisplay = display ? `with ${htmlSafe(display)}` : '';
  ctx.body = `<!DOCTYPE html>
    <html>
    <head>
      <meta http-equiv="X-UA-Compatible" content="IE=edge">
      <meta charset="utf-8">
      <title>Sign-out Success</title>
      <meta name="viewport" content="width=device-width, initial-scale=1, shrink-to-fit=no">
      <style>
        @import url(https://fonts.googleapis.com/css?family=Roboto:400,100);h1,h1+p{font-weight:100;text-align:center}body{font-family:Roboto,sans-serif;margin-top:25px;margin-bottom:25px}.container{padding:0 40px 10px;width:274px;background-color:#F7F7F7;margin:0 auto 10px;border-radius:2px;box-shadow:0 2px 2px rgba(0,0,0,.3);overflow:hidden}h1{font-size:2.3em}
      </style>
    </head>
    <body>
      <div class="container">
        <h1>Sign-out Success</h1>
        <p>Your sign-out ${safeDisplay} was successful.</p>
      </div>
    </body>
    </html>`;
}
async function logoutSource(ctx, form) {
  ctx.body = `<!DOCTYPE html>
    <html>
    <head>
      <meta http-equiv="X-UA-Compatible" content="IE=edge">
      <meta charset="utf-8">
      <title>Logout Request</title>
      <meta name="viewport" content="width=device-width, initial-scale=1, shrink-to-fit=no">
      <style>
        @import url(https://fonts.googleapis.com/css?family=Roboto:400,100);button,h1{text-align:center}h1{font-weight:100;font-size:1.3em}body{font-family:Roboto,sans-serif;margin-top:25px;margin-bottom:25px}.container{padding:0 40px 10px;width:274px;background-color:#F7F7F7;margin:0 auto 10px;border-radius:2px;box-shadow:0 2px 2px rgba(0,0,0,.3);overflow:hidden}button{font-size:14px;font-family:Arial,sans-serif;font-weight:700;height:36px;padding:0 8px;width:100%;display:block;margin-bottom:10px;position:relative;border:0;color:#fff;text-shadow:0 1px rgba(0,0,0,.1);background-color:#4d90fe;cursor:pointer}button:hover{border:0;text-shadow:0 1px rgba(0,0,0,.3);background-color:#357ae8}
      </style>
    </head>
    <body>
      <div class="container">
        <h1>Do you want to sign-out from ${htmlSafe(ctx.host)}?</h1>
        ${form}
        <button autofocus type="submit" form="op.logoutForm" value="yes" name="logout">Yes, sign me out</button>
        <button type="submit" form="op.logoutForm">No, stay signed in</button>
      </div>
    </body>
    </html>`;
}
function clientBasedCORS(ctx, origin, client) {
  if (origin === 'null') return false;
  if (ctx.oidc.route === 'userinfo' || client.clientAuthMethod === 'none') {
    return client.redirectUris.some((uri) => URL.parse(uri)?.origin === origin);
  }
  return false;
}
const ttl = {
  AccessToken: (_ctx, token) => token.resourceServer?.accessTokenTTL || 60 * 60,
  AuthorizationCode: () => 60,
  BackchannelAuthenticationRequest: (ctx) => {
    if (ctx?.oidc?.params.requested_expiry) return Math.min(10 * 60, +ctx.oidc.params.requested_expiry);
    return 10 * 60;
  },
  ClientCredentials: (_ctx, token) => token.resourceServer?.accessTokenTTL || 10 * 60,
  DeviceCode: () => 10 * 60,
  Grant: () => 14 * 24 * 60 * 60,
  IdToken: () => 60 * 60,
  Interaction: () => 60 * 60,
  PreAuthorizedCode: () => 10 * 60,
  RefreshToken: (ctx, token, client) => {
    const rotated = ctx?.oidc?.entities.RotatedRefreshToken;
    if (rotated && ((client.applicationType === 'web' && client.clientAuthMethod === 'none')
        || rotated.totalLifetime() >= 365.25 * 24 * 60 * 60)) {
      token.exp = rotated.exp;
      return rotated.remainingTTL;
    }
    return 14 * 24 * 60 * 60;
  },
  Session: () => 14 * 24 * 60 * 60,
};
class InteractionRefused extends Error {}

function authorizedValidator(req) {
  const value = req.headers.authorization;
  if (typeof value !== 'string' || !value.startsWith('Basic ')) return false;
  let decoded;
  try { decoded = Buffer.from(value.slice(6), 'base64').toString('utf8'); } catch { return false; }
  const expected = `${encodeURIComponent(cfg.validator.id)}:${encodeURIComponent(cfg.validator.secret)}`;
  const a = Buffer.from(decoded), b = Buffer.from(expected);
  return a.length === b.length && timingSafeEqual(a, b);
}

async function grantStatus(req, res) {
  if (!authorizedValidator(req)) { res.writeHead(401).end(); return; }
  const chunks = []; let bytes = 0;
  for await (const part of req) {
    bytes += part.length;
    if (bytes > 2048) { res.writeHead(413).end(); return; }
    chunks.push(part);
  }
  const grantId = new URLSearchParams(Buffer.concat(chunks).toString()).get('grant_id');
  if (!grantId || !/^[A-Za-z0-9._~-]{1,128}$/.test(grantId)) { res.writeHead(400).end(); return; }
  const row = db.prepare(`SELECT 1 FROM objects WHERE model IN ('AccessToken','RefreshToken','AuthorizationCode')
    AND json_extract(data,'$.grantId')=? AND (expiry IS NULL OR expiry>unixepoch()) LIMIT 1`).get(grantId);
  const body = JSON.stringify({active: Boolean(row) && !revoked('Grant', grantId)});
  res.writeHead(200, {'Content-Type': 'application/json; charset=utf-8', 'Content-Length': Buffer.byteLength(body),
    'Cache-Control': 'no-store'});
  res.end(body);
}

const op = new Provider(cfg.issuer, {
  adapter: Adapter, clients, jwks: {keys: [key]}, clockTolerance: 0,
  ttl, clientBasedCORS, renderError,
  cookies: {...((typeof tls !== 'undefined' && tls) ? {short: {secure: true, httpOnly: true, signed: true}, long: {secure: true, httpOnly: true, signed: true}} : {}), keys: getSecret('cookies', () => [randomBytes(32).toString('base64url')])},
  pkce: {required: () => true}, responseTypes: ['code'],
  issueRefreshToken(ctx, client, code) {
    if (registration?.binding(client.clientId)) return registration.refreshAllowed(ctx, client, code);
    const grant = ctx.oidc.entities.Grant;
    return client.grantTypeAllowed('refresh_token') && code.aud === undefined && code.scopes.has('offline_access') &&
      (!grant || grant.getOIDCScopeFiltered(['offline_access']) === 'offline_access');
  },
  interactions: {url: (_ctx, interaction) => '/interaction/' + interaction.uid},
  features: {
    registration: registration?.feature ?? {enabled: false}, registrationManagement: {enabled: false},
    clientIdMetadataDocument: {enabled: false},
    devInteractions: {enabled: false},
    rpInitiatedLogout: {enabled: true, postLogoutSuccessSource, logoutSource},
    introspection: {enabled: true, allowedPolicy: (_ctx, client, token) =>
      client.clientId === cfg.validator.id && token.kind === 'AccessToken'},
    revocation: {enabled: true, allowedPolicy: (_ctx, client, token) => token.clientId === client.clientId},
    resourceIndicators: {enabled: true, defaultResource(_ctx, client, oneOf) {
      if (registration?.binding(client.clientId)) throw new errors.InvalidTarget();
      return oneOf;
    }, getResourceServerInfo(ctx, resource, client) {
      const slot = registration?.binding(client.clientId);
      if (slot) {
        registration.authorize(ctx, slot);
        if (resource !== slot.resource) throw new errors.InvalidTarget();
        return {audience: resource, scope: slot.scopes.join(' '), accessTokenFormat: 'opaque', accessTokenTTL: 300};
      }
      const rule = policy.get(client.clientId)?.resources.find(r => r.uri === resource);
      if (!rule) throw new errors.InvalidTarget();
      return {audience: resource, scope: rule.scopes.join(' '), accessTokenFormat: 'opaque',
        accessTokenTTL: rule.ttl ?? 300};
    }},
  },
  findAccount(ctx, sub) {
    const account = accountStore.getActive(sub);
    if (!account) return undefined;
    const clientId = ctx.oidc.client?.clientId;
    if (clientId && !accountEligible(account, clientId)) {
      if (ctx.oidc.route === 'token') throw new errors.InvalidGrant();
      // End the request before the provider loads a grant for this session.
      const denial = new errors.AccessDenied();
      denial.allow_redirect = false;
      throw denial;
    }
    return {accountId: sub, claims: () => ({
      sub,
      ...(account.displayName ? {name: account.displayName} : {}),
      ...(account.username ? {preferred_username: account.username} : {}),
      ...(account.email ? {email: account.email} : {}),
      ...(account.avatar ? {picture: account.avatar} : {}),
    })};
  },
  async extraTokenClaims(_ctx, token) {
    const account = configAccounts.get(token.accountId) || accountStore.get(token.accountId);
    const claims = {};
    if (account?.tenant) claims.tenant = account.tenant;
    else if (cfg.singleTenant === true) claims.single_tenant = true;
    if (token.grantId) claims.grant_id = token.grantId;
    return claims;
  },
});
const handler = op.callback();
const escape = v => String(v).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'})[c]);
function sendProtocolError(req, res, err) {
  if (res.headersSent) { res.destroy(); return; }
  const status = err.statusCode || 500;
  const out = err.expose
    ? {error: err.message,
      ...(err.error_description !== undefined ? {error_description: err.error_description} : {}),
      ...(err.scope !== undefined ? {scope: err.scope} : {})}
    : {error: 'server_error', error_description: 'oops! something went wrong'};
  const html = op.createContext(req, res).accepts('json', 'html') === 'html';
  const body = html ? errorPage(out) : JSON.stringify(out);
  res.statusCode = status;
  res.setHeader('Content-Type', html ? 'text/html; charset=utf-8' : 'application/json; charset=utf-8');
  res.setHeader('Content-Length', Buffer.byteLength(body));
  res.end(body);
}
function sendUnexpected(res) {
  if (res.headersSent) { res.destroy(); return; }
  const body = '{"error":"server_error"}';
  res.writeHead(500, {'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body), 'Cache-Control': 'no-store'});
  res.end(body);
}
function connectPage() {
  return htmlPage({title: 'Connect AI apps · Meadeo MCP', wide: true, body: `
    <h1>Connect Meadeo MCP</h1>
    <p class="sub">One remote MCP endpoint for any AI client that supports OAuth 2.1. With Dynamic Client Registration, no callback or Client ID setup is required on the server.</p>
    <div class="scopes">
      <div class="scope"><span class="tick">◆</span><div><b>MCP endpoint</b><span><code>https://mcp.meadeo.com/mcp</code></span></div></div>
      <div class="scope"><span class="tick">◆</span><div><b>OAuth issuer</b><span><code>https://issuer.mcp.meadeo.com</code></span></div></div>
      <div class="scope"><span class="tick">◆</span><div><b>Discovery</b><span><code>https://issuer.mcp.meadeo.com/.well-known/oauth-authorization-server</code><br><code>https://mcp.meadeo.com/.well-known/oauth-protected-resource</code></span></div></div>
    </div>
    <p class="note"><strong>Quick start:</strong> add a remote MCP server with the MCP endpoint above, choose OAuth, then sign in with your Meadeo account (local account or a configured sign-in provider such as Google / GitHub / Linux.do / Telegram) and click Allow. If a client asks for manual OAuth endpoints, use:</p>
    <div class="scopes">
      <div class="scope"><span class="tick">•</span><div><b>Authorization URL</b><span><code>https://issuer.mcp.meadeo.com/auth</code></span></div></div>
      <div class="scope"><span class="tick">•</span><div><b>Token URL</b><span><code>https://issuer.mcp.meadeo.com/token</code></span></div></div>
      <div class="scope"><span class="tick">•</span><div><b>Registration URL</b><span><code>https://issuer.mcp.meadeo.com/reg</code> (Dynamic Client Registration; public client, no secret)</span></div></div>
      <div class="scope"><span class="tick">•</span><div><b>Authorization Server Base URL</b><span><code>https://issuer.mcp.meadeo.com</code></span></div></div>
      <div class="scope"><span class="tick">•</span><div><b>Resource</b><span><code>https://mcp.meadeo.com/mcp</code></span></div></div>
      <div class="scope"><span class="tick">•</span><div><b>Scopes</b><span><code>openid offline_access devices:read calls:read files:read files:write process:exec</code></span></div></div>
    </div>
    <p class="note"><strong>Platforms:</strong> ChatGPT Web (Settings → Plugins → Add custom MCP server), Gemini Web (custom MCP app / Developer mode), Claude Web (Connectors → Add custom connector → Automatic registration / DCR), Perplexity (custom remote connector), Kimi Web (Kimi Plugins), Codex CLI (<code>codex mcp add meadeo --url https://mcp.meadeo.com/mcp</code>), Claude Code CLI (<code>claude mcp add --transport http meadeo https://mcp.meadeo.com/mcp</code>). Other platforms that require a pre-registered client can use <code>scripts/register_ai_client.py &lt;callback-url&gt;</code>.</p>
    <p class="note">The server creates dynamic public clients (no client secret) only after exact HTTPS or loopback callbacks. Every connection still requires Meadeo member login and explicit consent. You can revoke access from the client or issuer at any time.</p>
  `});
}

async function handleRequest(req, res) {
  if (req.headers.host !== url.host) { res.writeHead(403).end(); return; }
  if (Object.keys(req.headers).some(h => h === 'forwarded' || h.startsWith('x-forwarded-'))) {
    res.writeHead(403).end(); return;
  }
  if (req.method === 'GET' && (req.url === '/' || req.url === '/connect')) {
    res.writeHead(200, {'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store'});
    res.end(connectPage()); return;
  }
  const fedMatch = /^\/auth\/federation\/(?:start\/([a-z0-9][a-z0-9_-]{0,31})|([a-z0-9][a-z0-9_-]{0,31})\/callback)(?:\?.*)?$/.exec(req.url);
  if (fedMatch && req.method === 'GET') {
    const requestUrl = new URL(req.url, url.origin);
    const action = fedMatch[1] ? 'start' : 'callback';
    const providerName = fedMatch[1] || fedMatch[2];
    const secure = tls ? '; Secure' : '';
    if (action === 'start') {
      const uid = requestUrl.searchParams.get('uid') || '';
      if (!/^[A-Za-z0-9_-]{4,128}$/.test(uid)) { res.writeHead(400).end(); return; }
      try {
        const {location, state} = await startFederation(federation, providerName, uid, accountStore);
        res.writeHead(302, {Location: location, 'Cache-Control': 'no-store',
          'Set-Cookie': `meadeo_fed=${state}; Path=/; HttpOnly; SameSite=Lax; Max-Age=600${secure}`});
        res.end();
      } catch (err) {
        const code = err instanceof FederationError ? err.code : 'start_failed';
        res.writeHead(302, {Location: `/interaction/${encodeURIComponent(uid)}?federation_error=${encodeURIComponent(code)}`, 'Cache-Control': 'no-store'});
        res.end();
      }
      return;
    }
    const cookieState = parseFederationCookie(req.headers.cookie);
    try {
      const result = await completeFederation(federation, providerName, requestUrl.searchParams, cookieState, accountStore);
      res.writeHead(302, {
        Location: `/interaction/${encodeURIComponent(result.interactionUid)}?login_ticket=${encodeURIComponent(result.ticket)}`,
        'Cache-Control': 'no-store',
        'Set-Cookie': `meadeo_fed=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0${secure}`,
      });
      res.end();
    } catch (err) {
      const code = err?.code || 'callback_failed';
      const uid = err?.interactionUid || '';
      if (uid && /^[A-Za-z0-9_-]{4,128}$/.test(uid)) {
        res.writeHead(302, {Location: `/interaction/${encodeURIComponent(uid)}?federation_error=${encodeURIComponent(code)}`, 'Cache-Control': 'no-store'});
        res.end();
      } else {
        const body = errorPage({error: code, error_description: federationErrorText(code)});
        res.writeHead(400, {'Content-Type': 'text/html; charset=utf-8', 'Content-Length': Buffer.byteLength(body), 'Cache-Control': 'no-store'});
        res.end(body);
      }
    }
    return;
  }
  if (req.method === 'POST' && req.url === '/internal/grant-status') { await grantStatus(req, res); return; }
  // No management route. Reject chunked/oversized registration before the SDK reads JSON.
  if (/^\/reg(?:[/?]|$)/i.test(req.url)) {
    if (!registration?.enabled || req.url !== '/reg' || req.method !== 'POST') { res.writeHead(404).end(); return; }
    const length = req.headers['content-length'];
    if (!length || Number(length) > 4096) { res.writeHead(length ? 413 : 411).end(); return; }
  }
  if (!/^\/interaction\/[\w-]+(?:\?[^\s]*)?$/.test(req.url)) { await handler(req, res); return; }
  res.setHeader('Cache-Control', 'no-store');
  let phase = 'interaction';
  try {
    const requestUrl = new URL(req.url, url.origin);
    const requestPath = requestUrl.pathname;
    const {uid, prompt, params, session, grantId} = await op.interactionDetails(req, res);
    const slot = registration?.binding(params.client_id);
    const client = clientFor(params.client_id);
    const eligible = account => accountEligible(account, client?.id || params.client_id);
    if (!client || requestPath !== '/interaction/' + uid) throw new InteractionRefused();
    res.setHeader('Referrer-Policy', 'same-origin');
    // Chromium also checks the native callback at the end of the form's redirect chain.
    const callback = new URL(params.redirect_uri);
    if (slot ? (params.redirect_uri !== slot.redirectUri || params.resource !== slot.resource || !registration.allowsScope(slot, params.scope)) :
        (callback.protocol !== 'http:' || callback.hostname !== '127.0.0.1' || callback.pathname !== '/callback'))
      throw new InteractionRefused();
    const nonce = randomBytes(16).toString('base64url');
    res.setHeader('Content-Security-Policy', `default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; script-src 'nonce-${nonce}'; base-uri 'none'; form-action 'self' ${callback.origin}; frame-ancestors 'none'`);
    if (req.method === 'GET') {
      let label = `Application ${client.id}`;
      if (slot) {
        const names = [['chatgpt.com', 'ChatGPT'], ['googleusercontent.com', 'Gemini'], ['claude.ai', 'Claude'],
          ['perplexity.ai', 'Perplexity'], ['kimi.ai', 'Kimi'], ['moonshot.cn', 'Kimi'],
          ['doubao.com', 'Doubao'], ['feishu.cn', 'Doubao'], ['mistral.ai', 'Le Chat']];
        const match = names.find(([host]) => callback.hostname === host || callback.hostname.endsWith('.' + host));
        const base = match ? match[1] : callback.hostname;
        let clientName = '';
        try {
          const row = db.prepare("SELECT data FROM objects WHERE model='Client' AND id=?").get(client.id);
          const data = row ? JSON.parse(row.data) : {};
          if (typeof data.client_name === 'string') clientName = data.client_name.trim().slice(0, 80);
        } catch {}
        label = clientName && clientName.toLowerCase() !== base.toLowerCase() && clientName !== callback.hostname
          ? `${base} (${callback.hostname}) · ${clientName}` : `${base} (custom app)`;
      }
      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      if (prompt.name === 'login') {
        const ticket = requestUrl.searchParams.get('login_ticket');
        if (ticket) {
          const subject = accountStore.consumeTicket(ticket, uid);
          const account = subject ? accountStore.getActive(subject) : null;
          if (account && eligible(account)) {
            return await op.interactionFinished(req, res, {login: {accountId: account.subject}}, {mergeWithLastSubmission: false});
          }
          return res.end(loginPage(label, nonce, uid, federation.list, 'state_expired'));
        }
        return res.end(loginPage(label, nonce, uid, federation.list, requestUrl.searchParams.get('federation_error') || ''));
      }
      return res.end(consentPage(label, params.resource, params.scope, nonce, accountStore.get(session?.accountId)));
    }
    phase = 'form-origin-or-type';
    if (req.method !== 'POST' || req.headersDistinct.origin?.length !== 1 || req.headers.origin !== url.origin ||
        req.headers['content-type'] !== 'application/x-www-form-urlencoded') throw new InteractionRefused();
    phase = 'body';
    let bytes = 0;
    const chunks = [];
    for await (const part of req) {
      bytes += part.length;
      if (bytes > 4096) throw new InteractionRefused();
      chunks.push(part);
    }
    const fields = new URLSearchParams(Buffer.concat(chunks).toString());
    if (prompt.name === 'login') {
      phase = 'credentials';
      const account = accountStore.findByUsername(fields.get('username') || '');
      if (!account || account.disabled || !account.passwordHash || !account.passwordSalt || !eligible(account)) throw new InteractionRefused();
      if (!timingSafeEqual(Buffer.from(account.passwordHash, 'hex'),
        scryptSync(fields.get('password') ?? '', Buffer.from(account.passwordSalt, 'hex'), 32))) throw new InteractionRefused();
      phase = 'login-completion';
      return await op.interactionFinished(req, res, {login: {accountId: account.subject}}, {mergeWithLastSubmission: false});
    }
    if (prompt.name !== 'consent' || fields.get('approve') !== 'yes' ||
        !eligible(accountStore.getActive(session?.accountId))) throw new InteractionRefused();
    const grant = grantId ? await op.Grant.find(grantId) : new op.Grant({accountId: session.accountId, clientId: client.id});
    if (grant.accountId !== session.accountId || grant.clientId !== client.id) throw new InteractionRefused();
    grant.addOIDCScope((prompt.details.missingOIDCScope ?? []).join(' '));
    for (const [resource, scopes] of Object.entries(prompt.details.missingResourceScopes ?? {}))
      grant.addResourceScope(resource, scopes.join(' '));
    return await op.interactionFinished(req, res, {consent: {grantId: await grant.save()}}, {mergeWithLastSubmission: true});
  } catch (err) {
    if (err instanceof InteractionRefused) {
      console.error(JSON.stringify({event: 'interaction.refused', phase}));
      if (res.headersSent) { res.destroy(); return; }
      const body = refusedPage();
      res.writeHead(403, {'Content-Type': 'text/html; charset=utf-8', 'Content-Length': Buffer.byteLength(body),
        'Cache-Control': 'no-store', 'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'"});
      res.end(body);
      return;
    }
    if (err instanceof errors.OIDCProviderError) { sendProtocolError(req, res, err); return; }
    throw err;
  }
}
const server = transport.create((req, res) => {
  handleRequest(req, res).catch(() => sendUnexpected(res));
});
server.listen(transport.port, '127.0.0.1');

const cleanup = setInterval(() => { db.prepare('DELETE FROM objects WHERE expiry <= unixepoch()').run(); accountStore.cleanup(); }, 60000);
cleanup.unref();
function stop() {
  clearInterval(cleanup);
  server.close(() => {
    db.close();
    closeSync(directoryFd);
  });
}
process.once('SIGTERM', stop);
process.once('SIGINT', stop);
