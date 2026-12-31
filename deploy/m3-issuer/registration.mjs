// Offline trust policy. Each slot holds the SHA-256 (hex) of an independent
// 32-byte random base64url registration bearer, never a client-supplied identity.
import { createHash, randomUUID } from 'node:crypto';
import { errors } from 'oidc-provider';
import encodeUrl from 'encodeurl'; // Same locked encoder as Koa's Location header.

const only = (v, x) => Array.isArray(v) && v.length === 1 && v[0] === x;
const grants = v => only(v, 'authorization_code') || (Array.isArray(v) && v.length === 2 &&
  new Set(v).size === 2 && v.includes('authorization_code') && v.includes('refresh_token'));
const keys = (o, allowed) => o && typeof o === 'object' && !Array.isArray(o) &&
  Object.keys(o).every(k => allowed.includes(k));
const hash = s => createHash('sha256').update(s).digest('hex');
const refuse = () => { throw new errors.InvalidClientMetadata('registration outside offline policy'); };
const invalid = () => { throw Error('Invalid offline registration policy'); };
const scope = 'devices:read';

// Validate the configured spelling. Never repair it, or use decoded text as a URI.
function exactCallback(value) {
  if (typeof value !== 'string' || value.length > 1024 || /[?\\\s*#]/.test(value) ||
      /%(?![0-9A-F]{2})/.test(value)) return false;
  const uri = URL.parse(value);
  if (!uri || uri.protocol !== 'https:' || uri.username || uri.password ||
      uri.href !== value || encodeUrl(uri.href) !== value) return false;
  for (const [, hex] of value.matchAll(/%([0-9A-F]{2})/g)) {
    if (/[A-Za-z0-9._~-]/.test(String.fromCharCode(parseInt(hex, 16)))) return false;
  }
  try { return !/\p{Cc}/u.test(decodeURIComponent(value)); } // includes UTF-8 validation
  catch { return false; }
}

function dynamicCallback(value) {
  if (exactCallback(value)) return true;
  try {
    const u = URL.parse(value);
    return !!u && u.protocol === 'http:' &&
      ['127.0.0.1', 'localhost', '::1', '[::1]'].includes(u.hostname) &&
      !u.username && !u.password && u.href === value && !u.search && !u.hash &&
      !/[?\\\s*#]/.test(value) && !/%(?![0-9A-F]{2})/.test(value);
  } catch { return false; }
}

const distinct = values => new Set(values).size === values.length;
const memberId = 'meadeo-rpc';
const oidcScopes = ['openid', 'offline_access'];
function scopeItems(raw) {
  return typeof raw === 'string' ? [...new Set(raw.split(' ').filter(Boolean))] : [];
}
function allowsScope(slot, raw) {
  const items = scopeItems(raw);
  if (!items.length) return false;
  const allowed = new Set([...slot.scopes, ...oidcScopes]);
  return items.every(s => allowed.has(s)) && items.includes(scope);
}
// Provisioned native grants stay unchanged; registered delegates remain bounded by the
// member resource rule and must include the base devices:read scope.
const memberScopes = new Set([scope, 'calls:read', 'files:read', 'files:write', 'process:exec']);
const name = s => typeof s === 'string' && s.length > 0 && s.trim() === s && !/\p{Cc}/u.test(s);
function validateNativePolicy(cfg) {
  const owners = new Map(), ids = new Set();
  if (!Array.isArray(cfg.clients) || !Array.isArray(cfg.accounts) ||
      !name(cfg.validator?.id) || typeof cfg.validator.secret !== 'string' || !cfg.validator.secret) invalid();
  for (const c of cfg.clients) {
    if (!name(c?.id) || ids.has(c.id) || c.id === cfg.validator?.id ||
        !Array.isArray(c.resources)) invalid();
    ids.add(c.id);
    const seen = new Set();
    for (const r of c.resources) {
      const u = typeof r?.uri === 'string' && URL.parse(r.uri);
      if (!u || (u.protocol !== 'https:' && !(u.protocol === 'http:' && ['127.0.0.1','[::1]'].includes(u.hostname))) ||
          u.origin + u.pathname !== r.uri || seen.has(r.uri) || !Array.isArray(r.scopes) || !r.scopes.length ||
          !r.scopes.every(s => typeof s === 'string' && s.length && !/[^\x21\x23-\x5B\x5D-\x7E]/.test(s)) ||
          !distinct(r.scopes) || ('ttl' in r && (!Number.isSafeInteger(r.ttl) || r.ttl <= 0))) invalid();
      seen.add(r.uri);
      if (!owners.has(r.uri)) owners.set(r.uri, []);
      owners.get(r.uri).push({id: c.id, scopes: r.scopes});
    }
  }
  // Native interaction login and consent read this same config, including
  // accounts not attached to a slot. Validate before building lookup maps.
  const subjects = new Set(), usernames = new Set();
  for (const a of cfg.accounts) {
    if (!name(a?.subject) || subjects.has(a.subject) || !name(a.username) || usernames.has(a.username) ||
        typeof a.salt !== 'string' || !/^[0-9a-f]{32}$/i.test(a.salt) ||
        typeof a.hash !== 'string' || !/^[0-9a-f]{64}$/i.test(a.hash) ||
        !Array.isArray(a.clients) || !distinct(a.clients) || !a.clients.every(id => ids.has(id))) invalid();
    subjects.add(a.subject); usernames.add(a.username);
  }
  return owners;
}

// Used both at startup and by provision's bounded, public-only projection.
// The deployment resource never comes from the slot or client ordering.
export function checkDelegation(boundResource, slotResource, scopes) {
  if (slotResource !== boundResource || new URL(boundResource).pathname !== '/mcp' ||
      !Array.isArray(scopes) || !scopes.includes(scope) || !scopes.every(s => memberScopes.has(s))) invalid();
}

export function controlledRegistration(cfg, boundResource) {
  const conf = cfg.registration;
  const byToken = new Map(), byUri = new Map();
  const enabled = conf?.enabled === true;
  if (conf !== undefined && (!keys(conf, ['enabled','slots']) || typeof conf.enabled !== 'boolean')) invalid();
  if (enabled) {
    if (!Array.isArray(conf.slots) || !conf.slots.length || conf.slots.length > 8) invalid();
    const owners = validateNativePolicy(cfg);
    for (const slot of conf.slots) {
      if (!keys(slot, ['redirectUri','subject','resource','tokenSha256'])) invalid();
      const { redirectUri, subject, resource, tokenSha256 } = slot;
      if (!exactCallback(redirectUri) || byUri.has(redirectUri) ||
          typeof tokenSha256 !== 'string' || !/^[0-9a-f]{64}$/.test(tokenSha256) || byToken.has(tokenSha256)) invalid();
      const account = cfg.accounts.filter(a => a?.subject === subject);
      const rules = owners.get(resource);
      if (typeof subject !== 'string' || !subject || account.length !== 1 || !only(account[0].clients, memberId) ||
          rules?.length !== 1 || rules[0].id !== memberId) invalid();
      checkDelegation(boundResource, resource, rules[0].scopes);
      const enriched = {...slot, scopes: [...rules[0].scopes]};
      byToken.set(tokenSha256, enriched); byUri.set(redirectUri, enriched);
    }
  }
  let dynamic = null;
  if (enabled) {
    const owners = validateNativePolicy(cfg);
    const rules = owners.get(boundResource);
    const members = cfg.accounts.filter(a => only(a?.clients, memberId));
    const account = members.find(a => a.username === 'member') || (members.length === 1 ? members[0] : null);
    if (rules?.length === 1 && rules[0].id === memberId && account) {
      checkDelegation(boundResource, boundResource, rules[0].scopes);
      dynamic = {subject: account.subject, resource: boundResource, scopes: [...rules[0].scopes]};
    }
  }
  let memberCheck = null;
  const factory = db => registrationStore(db, enabled, byToken, byUri, dynamic,
    subject => memberCheck ? memberCheck(subject) : [...byUri.values()].some(slot => slot.subject === subject));
  factory.setMemberCheck = fn => { memberCheck = fn; };
  return factory;
}

function registrationStore(db, enabled, byToken, byUri, dynamic, isMember) {
  const dynamicToken = client => hash('dynamic:' + client);
  if (enabled) db.exec(`CREATE TABLE IF NOT EXISTS registration_slots(
    client TEXT PRIMARY KEY, uri TEXT NOT NULL UNIQUE, token TEXT NOT NULL UNIQUE, subject TEXT NOT NULL, resource TEXT NOT NULL)`);
  function binding(id) {
    if (!enabled) return;
    const row = db.prepare('SELECT * FROM registration_slots WHERE client=?').get(id);
    if (!row) return;
    const slot = byUri.get(row.uri);
    if (slot) {
      if (slot.tokenSha256 === row.token && slot.subject === row.subject && slot.resource === row.resource) return slot;
      return;
    }
    if (!dynamic || row.subject !== dynamic.subject || row.resource !== dynamic.resource ||
        row.token !== dynamicToken(row.client)) return;
    return {...dynamic, redirectUri: row.uri, tokenSha256: row.token};
  }
  function initial(value) {
    if (enabled && typeof value === 'string' && /^[A-Za-z0-9_-]{43}$/.test(value) && byToken.has(hash(value)))
      return {kind: 'InitialAccessToken', jti: value};
  }
  // Pre-registered callbacks can register with their initial bearer token.
  // Anonymous DCR is allowed for configured slots and, when the deployment
  // defines a single member delegation, for any exact HTTPS or loopback
  // callback. User login and consent remain mandatory for every client.
  function idFactory(ctx) {
    const b = ctx.oidc.body;
    const auth = ctx.req.headers.authorization;
    const uri = Array.isArray(b?.redirect_uris) && b.redirect_uris.length === 1 ? b.redirect_uris[0] : undefined;
    let slot, isDynamic = false;
    if (auth !== undefined) {
      if (typeof auth !== 'string' || !auth.startsWith('Bearer ')) refuse();
      slot = byToken.get(hash(auth.slice(7)));
    } else if (uri && byUri.has(uri)) {
      slot = byUri.get(uri);
    } else if (uri && dynamic && dynamicCallback(uri)) {
      slot = {...dynamic, redirectUri: uri, tokenSha256: ''};
      isDynamic = true;
    }
    if (!slot || ctx.req.url !== '/reg' ||
        !keys(b, ['application_type','redirect_uris','grant_types','response_types','token_endpoint_auth_method',
                  'client_name','client_uri','logo_uri','contacts','tos_uri','policy_uri','scope','software_id','software_version']) ||
        !only(b.redirect_uris, slot.redirectUri) || (b.application_type ?? 'web') !== 'web' ||
        !grants(b.grant_types) || !only(b.response_types, 'code') ||
        b.token_endpoint_auth_method !== 'none') refuse();
    if (b.client_name !== undefined && (typeof b.client_name !== 'string' || !b.client_name || b.client_name.length > 200)) refuse();
    b.application_type = 'web'; b.response_modes = ['query'];
    const existing = db.prepare('SELECT client,token,subject,resource FROM registration_slots WHERE uri=?').get(slot.redirectUri);
    if (existing) {
      const expected = isDynamic ? dynamicToken(existing.client) : slot.tokenSha256;
      if (existing.token !== expected || existing.subject !== slot.subject || existing.resource !== slot.resource) refuse();
      return existing.client;
    }
    return randomUUID();
  }
  function insert(id, metadata) {
    const uri = metadata.redirect_uris[0];
    let slot = byUri.get(uri), isDynamic = false;
    if (!slot && dynamic && dynamicCallback(uri)) {
      slot = {...dynamic, redirectUri: uri, tokenSha256: dynamicToken(id)};
      isDynamic = true;
    }
    if (!slot || !only(metadata.redirect_uris, slot.redirectUri)) refuse();
    db.exec('BEGIN IMMEDIATE');
    try {
      const existing = db.prepare('SELECT client,uri,token,subject,resource FROM registration_slots WHERE uri=?').get(slot.redirectUri);
      if (existing) {
        if (existing.client !== id || existing.token !== slot.tokenSha256 ||
            existing.subject !== slot.subject || existing.resource !== slot.resource) refuse();
        db.prepare("INSERT OR REPLACE INTO objects VALUES('Client',?,?,NULL)").run(id, JSON.stringify(metadata));
        db.exec('COMMIT');
        return;
      }
      const cap = isDynamic ? 64 : 8;
      if (db.prepare('SELECT count(*) AS n FROM registration_slots').get().n >= cap ||
          db.prepare('SELECT 1 FROM registration_slots WHERE uri=? OR token=?').get(slot.redirectUri, slot.tokenSha256)) refuse();
      db.prepare('INSERT INTO registration_slots VALUES(?,?,?,?,?)').run(id,slot.redirectUri,slot.tokenSha256,slot.subject,slot.resource);
      db.prepare("INSERT INTO objects VALUES('Client',?,?,NULL)").run(id, JSON.stringify(metadata));
      db.exec('COMMIT');
    } catch (err) { db.exec('ROLLBACK'); throw err; }
  }
  function authorize(ctx, slot) {
    const {params, route} = ctx.oidc;
    if (params.resource !== slot.resource) throw new errors.InvalidTarget();
    if (route === 'token') {
      if (params.grant_type === 'authorization_code') {
        if (params.redirect_uri !== slot.redirectUri) throw new errors.InvalidGrant();
      } else if (params.grant_type === 'refresh_token') {
        const client = ctx.oidc.client;
        const token = ctx.oidc.entities.RefreshToken;
        if (!client.grantTypes.includes('refresh_token') || !token || token.clientId !== client.clientId ||
            !isMember(token.accountId))
          throw new errors.InvalidGrant();
        if (params.scope !== undefined) {
          const allowed = new Set([...slot.scopes, ...oidcScopes]);
          const requested = scopeItems(params.scope);
          if (!requested.length || !requested.every(s => allowed.has(s))) throw new errors.InvalidGrant();
        }
      } else throw new errors.InvalidGrant();
      return;
    }
    if (!['authorization','resume'].includes(route)) throw new errors.AccessDenied();
    const raw = route === 'resume' ? params : (ctx.method === 'POST' ? ctx.oidc.body : ctx.query);
    if (raw.redirect_uri !== slot.redirectUri || params.redirect_uri !== slot.redirectUri ||
        raw.request_uri !== undefined || raw.registration !== undefined) throw new errors.InvalidRequest();
    if (!allowsScope(slot, raw.scope) || !allowsScope(slot, params.scope)) throw new errors.InvalidScope('scope outside delegated policy');
  }
  function refreshAllowed(ctx, client, source) {
    const slot = binding(client.clientId);
    const grant = ctx.oidc.entities.Grant;
    if (!(slot && client.grantTypes.includes('refresh_token') && grant &&
          grant.accountId === source.accountId && isMember(grant.accountId) &&
          grant.clientId === client.clientId && ctx.oidc.params.resource === slot.resource)) return false;
    const granted = scopeItems(grant.getResourceScope(slot.resource));
    const allowed = new Set(slot.scopes);
    return granted.length > 0 && granted.includes(scope) && granted.every(s => allowed.has(s));
  }
  function allows(slot, raw) { return allowsScope(slot, raw); }
  return {enabled, binding, initial, insert, authorize, refreshAllowed, allowsScope: allows, scope,
    feature: {enabled, initialAccessToken: false, issueRegistrationAccessToken: false, idFactory}};
}
