// Single-process, loopback deployment of oidc-provider. The provider implements all protocol endpoints.
import Provider, { errors } from 'oidc-provider';
import { listener, deploymentResource, registrationPolicy } from './direct-tls.mjs';
import { generateKeyPairSync, randomBytes, scryptSync, timingSafeEqual } from 'node:crypto';
import { closeSync, constants, fstatSync, lstatSync, openSync, readSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { dirname, join, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';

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
const accounts = new Map(cfg.accounts.map(a => [a.subject, a]));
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
function errorPage(out) {
  return `<!DOCTYPE html>
    <html>
    <head>
      <meta http-equiv="X-UA-Compatible" content="IE=edge">
      <meta charset="utf-8">
      <title>oops! something went wrong</title>
      <meta name="viewport" content="width=device-width, initial-scale=1, shrink-to-fit=no">
      <style>
        @import url(https://fonts.googleapis.com/css?family=Roboto:400,100);h1{font-weight:100;text-align:center;font-size:2.3em}body{font-family:Roboto,sans-serif;margin-top:25px;margin-bottom:25px}.container{padding:0 40px 10px;width:274px;background-color:#F7F7F7;margin:0 auto 10px;border-radius:2px;box-shadow:0 2px 2px rgba(0,0,0,.3);overflow:hidden}pre{white-space:pre-wrap;white-space:-moz-pre-wrap;white-space:-pre-wrap;white-space:-o-pre-wrap;word-wrap:break-word;margin:0 0 0 1em;text-indent:-1em}
      </style>
    </head>
    <body>
      <div class="container">
        <h1>oops! something went wrong</h1>
        ${Object.entries(out).map(([key, value]) => `<pre><strong>${key}</strong>: ${htmlSafe(value)}</pre>`).join('')}
      </div>
    </body>
    </html>`;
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
    const slot = ctx.oidc.client && registration?.binding(ctx.oidc.client.clientId);
    if (slot && slot.subject !== sub) {
      if (ctx.oidc.route === 'token') throw new errors.InvalidGrant();
      // End the request before the provider loads a grant for this session.
      const denial = new errors.AccessDenied();
      denial.allow_redirect = false;
      throw denial;
    }
    if (accounts.has(sub)) return {accountId: sub, claims: () => ({sub})};
  },
  async extraTokenClaims(_ctx, token) {
    const account = accounts.get(token.accountId);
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
async function handleRequest(req, res) {
  if (req.headers.host !== url.host) { res.writeHead(403).end(); return; }
  if (Object.keys(req.headers).some(h => h === 'forwarded' || h.startsWith('x-forwarded-'))) {
    res.writeHead(403).end(); return;
  }
  if (req.method === 'POST' && req.url === '/internal/grant-status') { await grantStatus(req, res); return; }
  // No management route. Reject chunked/oversized registration before the SDK reads JSON.
  if (/^\/reg(?:[/?]|$)/i.test(req.url)) {
    if (!registration?.enabled || req.url !== '/reg' || req.method !== 'POST') { res.writeHead(404).end(); return; }
    const length = req.headers['content-length'];
    if (!length || Number(length) > 4096) { res.writeHead(length ? 413 : 411).end(); return; }
  }
  if (!/^\/interaction\/[\w-]+$/.test(req.url)) { await handler(req, res); return; }
  res.setHeader('Cache-Control', 'no-store');
  let phase = 'interaction';
  try {
    const {uid, prompt, params, session, grantId} = await op.interactionDetails(req, res);
    const slot = registration?.binding(params.client_id);
    const client = policy.get(params.client_id) ?? (slot && {id: params.client_id});
    const eligible = a => slot ? a?.subject === slot.subject : a?.clients.includes(client.id);
    if (!client || req.url !== '/interaction/' + uid) throw new InteractionRefused();
    res.setHeader('Referrer-Policy', 'same-origin');
    // Chromium also checks the native callback at the end of the form's redirect chain.
    const callback = new URL(params.redirect_uri);
    if (slot ? (params.redirect_uri !== slot.redirectUri || params.resource !== slot.resource || !registration.allowsScope(slot, params.scope)) :
        (callback.protocol !== 'http:' || callback.hostname !== '127.0.0.1' || callback.pathname !== '/callback'))
      throw new InteractionRefused();
    res.setHeader('Content-Security-Policy', `default-src 'none'; form-action 'self' ${callback.origin}; frame-ancestors 'none'`);
    if (req.method === 'GET') {
      const form = prompt.name === 'login'
        ? '<label>Username <input name="username" autocomplete="username"></label><label>Password <input name="password" type="password" autocomplete="current-password"></label><button>Sign in</button>'
        : `<p>Allow ${escape(client.id)} to access ${escape(params.resource)} with ${escape(params.scope)}?</p><button name="approve" value="yes">Allow</button>`;
      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      return res.end(`<!doctype html><title>Meadeo authorization</title><form method="post">${form}</form>`);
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
      const account = cfg.accounts.find(a => a.username === fields.get('username') && eligible(a));
      if (!account) throw new InteractionRefused();
      if (!timingSafeEqual(Buffer.from(account.hash, 'hex'),
        scryptSync(fields.get('password') ?? '', Buffer.from(account.salt, 'hex'), 32))) throw new InteractionRefused();
      phase = 'login-completion';
      return await op.interactionFinished(req, res, {login: {accountId: account.subject}}, {mergeWithLastSubmission: false});
    }
    if (prompt.name !== 'consent' || fields.get('approve') !== 'yes' ||
        !eligible(accounts.get(session?.accountId))) throw new InteractionRefused();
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
      res.writeHead(403);
      res.end();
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

const cleanup = setInterval(() => db.prepare('DELETE FROM objects WHERE expiry <= unixepoch()').run(), 60000);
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
