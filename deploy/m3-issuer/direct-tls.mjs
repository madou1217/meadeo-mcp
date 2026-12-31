// Only static operator identities; neither origin supplies the listen address.
import { X509Certificate } from 'node:crypto';
import { createServer as https } from 'node:https';
import { createServer as http } from 'node:http';
import { closeSync, constants, fstatSync, openSync, readFileSync, readSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { spawnSync } from 'node:child_process';

function refuse() { throw Error('Invalid direct issuer TLS binding'); }
function origin(value, port) {
  const u = URL.parse(value);
  if (!u || u.origin !== value || u.protocol !== 'https:') refuse();
  if (u.hostname === '127.0.0.1') {
    if (Number(u.port) !== port || !u.port) refuse();
  } else if (u.port || u.hostname.length > 253 || !/\.[a-z]{2,63}$/.test(u.hostname) ||
    !u.hostname.split('.').every(s => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(s))) refuse();
}

const name = s => typeof s === 'string' && s.length > 0 && s.trim() === s && !/\p{Cc}/u.test(s);
const object = v => v !== null && typeof v === 'object' && !Array.isArray(v);
const onlyKeys = (v, allowed) => object(v) && Object.keys(v).every(k => allowed.includes(k));
const distinct = xs => new Set(xs).size === xs.length;

// RFC 3986 path-abempty: an absolute, explicit path of pchar or slash.
// WHATWG also accepts characters outside that grammar. Check the spelling
// first, then reject any authority or dot-segment normalization by the parser.
const rawPath = /^https?:\/\/[^/?#]+(\/(?:[A-Za-z0-9._~!$&'()*+,;=:@/\-]|%[0-9A-Fa-f]{2})*)$/;
function resourceCheck(cfg) {
  const {issuer, transport, resourceOrigin} = cfg;
  const u = URL.parse(issuer);
  if (!u || u.origin !== issuer) refuse();
  if (transport === undefined) {
    if (['issuerPort','resourcePort','resourceOrigin'].some(k => k in cfg) ||
        u.hostname !== '127.0.0.1' || u.protocol !== 'http:' || !Number(u.port)) refuse();
  } else {
    if (transport !== 'tls' || ![cfg.issuerPort,cfg.resourcePort].every(p => Number.isInteger(p) && p >= 1024 && p <= 65535) ||
        cfg.issuerPort === cfg.resourcePort || issuer === resourceOrigin) refuse();
    origin(issuer, cfg.issuerPort);
    origin(resourceOrigin, cfg.resourcePort);
  }
  return uri => {
    if (typeof uri !== 'string' || !rawPath.test(uri)) refuse();
    const r = URL.parse(uri);
    if (!r || uri !== r.origin + r.pathname || r.origin === issuer || r.protocol !== u.protocol ||
        (transport === undefined ? (!['127.0.0.1','[::1]'].includes(r.hostname) || !Number(r.port))
                                 : r.origin !== resourceOrigin)) refuse();
  };
}

export function deploymentResource(cfg, enabled) {
  const tls = cfg.transport === 'tls';
  const bound = tls ? cfg.resourceOrigin + '/mcp' : cfg.mcpResource;
  if (bound !== undefined) {
    resourceCheck(cfg)(bound);
    if (new URL(bound).pathname !== '/mcp' || ('mcpResource' in cfg && cfg.mcpResource !== bound)) refuse();
  } else if (enabled) throw Error('Stop issuer and verify mcpResource against server.json before enabling registration');
  return bound;
}

export async function registrationPolicy() {
  const mod = await import('./registration.mjs');
  if (typeof mod.controlledRegistration !== 'function' || typeof mod.checkDelegation !== 'function') refuse();
  return mod;
}

function validateResources(cfg, validatorId) {
  const {clients} = cfg;
  const validate = resourceCheck(cfg);
  if (cfg.transport === undefined ? ('issuerCert' in cfg || 'resourceCert' in cfg) :
      cfg.issuerCert === cfg.resourceCert || ![cfg.issuerCert,cfg.resourceCert].every(
        s => typeof s === 'string' && /^[0-9a-f]{64}$/.test(s))) refuse();
  if (!name(validatorId) || !Array.isArray(clients)) refuse();
  const ids = new Set([validatorId]);
  for (const c of clients) {
    if (!onlyKeys(c, ['id', 'resources']) || !name(c.id) || ids.has(c.id) || !Array.isArray(c.resources)) refuse();
    ids.add(c.id);
    const seen = new Set();
    for (const rule of c.resources) {
      if (!onlyKeys(rule, ['uri','scopes','ttl']) || seen.has(rule.uri) ||
          !Array.isArray(rule.scopes) || !rule.scopes.length || !distinct(rule.scopes) ||
          !rule.scopes.every(s => typeof s === 'string' && s.length && !/[^\x21\x23-\x5b\x5d-\x7e]/.test(s)) ||
          ('ttl' in rule && (!Number.isSafeInteger(rule.ttl) || rule.ttl <= 0))) refuse();
      validate(rule.uri);
      seen.add(rule.uri);
    }
  }
}

// Offline input is a bounded projection, never passwords, hashes or other role state.
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const input = Buffer.alloc(16385);
    let size = 0, n;
    while ((n = readSync(0, input, size, input.length - size, null)) > 0) {
      size += n;
      if (size === input.length) refuse();
    }
    const cfg = JSON.parse(input.toString('utf8', 0, size));
    const validate = resourceCheck(cfg);
    if (!Array.isArray(cfg.resources)) refuse();
    cfg.resources.forEach(validate);
    const enabled = Object.hasOwn(cfg, 'delegation');
    const bound = deploymentResource(cfg, enabled);
    if (enabled) {
      const policy = await registrationPolicy();
      for (const resource of cfg.delegation.slotResources)
        policy.checkDelegation(bound, resource, cfg.delegation.scopes);
    }
  } catch { process.exitCode = 1; }
}

export function listener(cfg, dir, directoryFd, guard) {
  validateResources(cfg, cfg.validator?.id);
  if (typeof cfg.validator.secret !== 'string' || !cfg.validator.secret || !Array.isArray(cfg.accounts)) refuse();
  const ids = new Set(cfg.clients.map(c => c.id)), subjects = new Set(), users = new Set();
  for (const a of cfg.accounts) {
    if (!object(a) || !name(a.subject) || subjects.has(a.subject) || !name(a.username) || users.has(a.username) ||
        typeof a.salt !== 'string' || !/^[0-9a-f]{32}$/i.test(a.salt) ||
        typeof a.hash !== 'string' || !/^[0-9a-f]{64}$/i.test(a.hash) ||
        !Array.isArray(a.clients) || !distinct(a.clients) || !a.clients.every(id => ids.has(id))) refuse();
    subjects.add(a.subject); users.add(a.username);
  }
  if (cfg.transport === undefined) return {port: Number(new URL(cfg.issuer).port), create: http};
  const fds = [];
  const verify = cert => {
    const args = ['-I', '-B', guard, '--tls-fds', dir];
    if (cert) args.push(cfg.issuer);
    const r = spawnSync('python3', args, {input: cert,
      stdio: [cert ? 'pipe' : 'ignore','ignore','ignore',directoryFd,...fds], timeout: 10000});
    if (r.status !== 0) refuse();
  };
  try {
    for (const name of ['tls-cert.pem','tls-key.pem'])
      fds.push(openSync(join(dir,name), constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK));
    verify();
    const times = fds.map(fd => fstatSync(fd,{bigint:true}).ctimeNs);
    const [cert,key] = fds.map(fd => readFileSync(fd));
    try {
      const leaf = new X509Certificate(cert);
      const now = Date.now();
      if (leaf.fingerprint256.replaceAll(':','').toLowerCase() !== cfg.issuerCert ||
          !(leaf.validFromDate.getTime() <= now && now < leaf.validToDate.getTime())) refuse();
      verify(cert);
      if (fds.some((fd,i) => fstatSync(fd,{bigint:true}).ctimeNs !== times[i])) refuse();
      const server = https({cert,key,minVersion:'TLSv1.2'});
      return {port: cfg.issuerPort, create: handler => server.on('request', handler)};
    } finally { key.fill(0); for (const fd of fds.splice(0)) closeSync(fd); }
  } catch { for (const fd of fds) closeSync(fd); refuse(); }
}
