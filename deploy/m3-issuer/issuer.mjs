// Single-process, loopback deployment of oidc-provider. The provider implements all protocol endpoints.
import Provider, { errors } from 'oidc-provider';
import { createServer } from 'node:http';
import { generateKeyPairSync, randomBytes, scryptSync, timingSafeEqual } from 'node:crypto';
import { closeSync, constants, fstatSync, lstatSync, openSync, readFileSync } from 'node:fs';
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
const check = spawnSync('python3', ['-I', guard, filename], {
  stdio: ['ignore', 'pipe', 'ignore', directoryFd], encoding: 'utf8', timeout: 10000,
});
if (check.status !== 0) throw Error('Issuer storage preflight refused');
const [configIdentity, dbIdentity] = JSON.parse(check.stdout);
function samePrivateFile(st, identity) {
  if (!st.isFile() || st.nlink !== 1n || st.uid !== BigInt(process.geteuid()) ||
      (st.mode & 0o7777n) !== 0o600n || String(st.dev) !== identity[0] || String(st.ino) !== identity[1])
    throw Error('Issuer storage identity changed');
}
const configFd = openSync(filename, constants.O_RDONLY | constants.O_NONBLOCK | constants.O_NOFOLLOW);
let cfg;
try {
  samePrivateFile(fstatSync(configFd, {bigint: true}), configIdentity);
  cfg = JSON.parse(readFileSync(configFd, 'utf8'));
} catch {
  throw Error('Invalid issuer configuration');
} finally {
  closeSync(configFd);
}
const url = new URL(cfg.issuer);
if (url.origin !== cfg.issuer || url.hostname !== '127.0.0.1' || url.protocol !== 'http:' || !url.port)
  throw Error('Local issuer requires an explicit HTTP IPv4 loopback origin');
const policy = new Map(cfg.clients.map(c => [c.id, c]));
const accounts = new Map(cfg.accounts.map(a => [a.subject, a]));
samePrivateFile(lstatSync(dbPath, {bigint: true}), dbIdentity);
const db = new DatabaseSync(dbPath);
samePrivateFile(lstatSync(dbPath, {bigint: true}), dbIdentity);
db.exec(`CREATE TABLE IF NOT EXISTS objects(model TEXT, id TEXT, data TEXT NOT NULL, expiry INTEGER,
  PRIMARY KEY(model,id));
  CREATE INDEX IF NOT EXISTS grants ON objects(json_extract(data,'$.grantId'));
  CREATE INDEX IF NOT EXISTS expiry ON objects(expiry);
  CREATE INDEX IF NOT EXISTS sessions ON objects(model,json_extract(data,'$.uid'));
  CREATE TABLE IF NOT EXISTS secrets(name TEXT PRIMARY KEY, value TEXT NOT NULL);`);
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
    db.prepare('INSERT OR REPLACE INTO objects VALUES(?,?,?,?)')
      .run(this.model, id, JSON.stringify(data), Number.isFinite(ttl) ? Math.floor(Date.now()/1000) + ttl : null);
  }
  load(where, key) {
    const row = db.prepare(`SELECT data FROM objects WHERE model=? AND ${where}=? AND (expiry IS NULL OR expiry>unixepoch())`)
      .get(this.model, key);
    return row && JSON.parse(row.data);
  }
  find(id) { return this.load('id', id); }
  findByUid(uid) { return this.load("json_extract(data,'$.uid')", uid); }
  findByUserCode(code) { return this.load("json_extract(data,'$.userCode')", code); }
  destroy(id) { db.prepare('DELETE FROM objects WHERE model=? AND id=?').run(this.model, id); }
  consume(id) {
    const result = db.prepare("UPDATE objects SET data=json_set(data,'$.consumed',unixepoch()) WHERE model=? AND id=? AND json_extract(data,'$.consumed') IS NULL").run(this.model, id);
    if (!result.changes) throw new errors.InvalidGrant();
  }
  revokeByGrantId(id) {
    for (const model of grantable)
      db.prepare("DELETE FROM objects WHERE model=? AND json_extract(data,'$.grantId')=?").run(model, id);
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
  const body = JSON.stringify({active: Boolean(row)});
  res.writeHead(200, {'Content-Type': 'application/json; charset=utf-8', 'Content-Length': Buffer.byteLength(body),
    'Cache-Control': 'no-store'});
  res.end(body);
}

const op = new Provider(cfg.issuer, {
  adapter: Adapter, clients, jwks: {keys: [key]}, clockTolerance: 0,
  ttl, clientBasedCORS, renderError,
  cookies: {keys: getSecret('cookies', () => [randomBytes(32).toString('base64url')])},
  pkce: {required: () => true}, responseTypes: ['code'],
  interactions: {url: (_ctx, interaction) => '/interaction/' + interaction.uid},
  features: {
    devInteractions: {enabled: false},
    rpInitiatedLogout: {enabled: true, postLogoutSuccessSource, logoutSource},
    introspection: {enabled: true, allowedPolicy: (_ctx, client, token) =>
      client.clientId === cfg.validator.id && token.kind === 'AccessToken'},
    revocation: {enabled: true, allowedPolicy: (_ctx, client, token) => token.clientId === client.clientId},
    resourceIndicators: {enabled: true, getResourceServerInfo(_ctx, resource, client) {
      const rule = policy.get(client.clientId)?.resources.find(r => r.uri === resource);
      if (!rule) throw new errors.InvalidTarget();
      return {audience: resource, scope: rule.scopes.join(' '), accessTokenFormat: 'opaque',
        accessTokenTTL: rule.ttl ?? 300};
    }},
  },
  findAccount(_ctx, sub) {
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
  if (req.method === 'POST' && req.url === '/internal/grant-status') { await grantStatus(req, res); return; }
  if (!/^\/interaction\/[\w-]+$/.test(req.url)) { await handler(req, res); return; }
  res.setHeader('Cache-Control', 'no-store');
  let phase = 'interaction';
  try {
    const {uid, prompt, params, session, grantId} = await op.interactionDetails(req, res);
    const client = policy.get(params.client_id);
    if (!client || req.url !== '/interaction/' + uid) throw new InteractionRefused();
    res.setHeader('Referrer-Policy', 'same-origin');
    // Chromium also checks the native callback at the end of the form's redirect chain.
    const callback = new URL(params.redirect_uri);
    if (callback.protocol !== 'http:' || callback.hostname !== '127.0.0.1' || callback.pathname !== '/callback')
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
    if (req.method !== 'POST' || req.headers.origin !== url.origin ||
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
      const account = cfg.accounts.find(a => a.username === fields.get('username') && a.clients.includes(client.id));
      if (!account) throw new InteractionRefused();
      if (!timingSafeEqual(Buffer.from(account.hash, 'hex'),
        scryptSync(fields.get('password') ?? '', Buffer.from(account.salt, 'hex'), 32))) throw new InteractionRefused();
      phase = 'login-completion';
      return await op.interactionFinished(req, res, {login: {accountId: account.subject}}, {mergeWithLastSubmission: false});
    }
    if (prompt.name !== 'consent' || fields.get('approve') !== 'yes' ||
        !accounts.get(session?.accountId)?.clients.includes(client.id)) throw new InteractionRefused();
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
const server = createServer((req, res) => {
  handleRequest(req, res).catch(() => sendUnexpected(res));
});
server.listen(Number(url.port), url.hostname);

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
