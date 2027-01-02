#!/usr/bin/env node
// Meadeo client server: OAuth 2.1 (PKCE) login against the Meadeo issuer and a
// small authenticated proxy to the Meadeo Remote endpoint. Zero dependencies.
import { createServer } from 'node:http';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { promises as fs, watch } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import os from 'node:os';
import { negotiateLocale } from './public/i18n.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = join(__dirname, 'public');
const STABLE_PUBLIC_DIR = process.env.MEADEO_CLIENT_STABLE_DIR ? resolve(process.env.MEADEO_CLIENT_STABLE_DIR) : PUBLIC_DIR;
const CANARY_PUBLIC_DIR = process.env.MEADEO_CLIENT_CANARY_DIR ? resolve(process.env.MEADEO_CLIENT_CANARY_DIR) : '';
const PORT = Number(process.env.MEADEO_CLIENT_PORT || 9610);
const HOST = process.env.MEADEO_CLIENT_HOST || '127.0.0.1';
const DATA_DIR = process.env.MEADEO_CLIENT_HOME || join(os.homedir(), '.meadeo-client');
const SESSIONS_FILE = join(DATA_DIR, 'sessions.json');
const LEGACY_SESSION_FILE = join(DATA_DIR, 'session.json');
const CLIENT_FILE = join(DATA_DIR, 'client.json');
const CANARY_CONFIG_FILE = join(DATA_DIR, 'canary.json');
const CHANNEL_COOKIE = 'meadeo_fe_variant';
const LOCALE_COOKIE = 'meadeo_locale';
const ISSUER = (process.env.MEADEO_ISSUER || 'https://issuer.mcp.meadeo.com').replace(/\/$/, '');
const MCP_URL = process.env.MEADEO_MCP_URL || 'https://mcp.meadeo.com/mcp';
const RESOURCE = process.env.MEADEO_RESOURCE || MCP_URL;
const PUBLIC_ORIGIN = (process.env.MEADEO_CLIENT_PUBLIC_ORIGIN || '').replace(/\/$/, '');
const REDIRECT_URI = process.env.MEADEO_CLIENT_REDIRECT ||
  (PUBLIC_ORIGIN ? PUBLIC_ORIGIN + '/callback' : 'http://127.0.0.1:' + PORT + '/callback');
const COOKIE_SECURE = REDIRECT_URI.startsWith('https://');
const COOKIE_NAME = 'meadeo_client_sid';
const SCOPE = 'openid offline_access devices:read calls:read files:read files:write process:exec';
const PROTOCOL = '2026-07-28';
const CLIENT_VERSION = '0.1.0';
const CLIENT_NAME = 'Meadeo Remote';

const pending = new Map();
const refreshInFlight = new Map();

class HttpError extends Error {
  constructor(status, code, message) {
    super(message || code);
    this.status = status;
    this.code = code;
  }
}

async function ensureDataDir() {
  await fs.mkdir(DATA_DIR, { recursive: true, mode: 0o700 });
}

async function readJson(file) {
  try { return JSON.parse(await fs.readFile(file, 'utf8')); } catch { return null; }
}

async function writeJson(file, value) {
  await ensureDataDir();
  const tmp = file + '.' + process.pid + '.' + randomBytes(4).toString('hex') + '.tmp';
  await fs.writeFile(tmp, JSON.stringify(value, null, 2), { mode: 0o600 });
  await fs.rename(tmp, file);
}

async function loadStore() {
  const existing = await readJson(SESSIONS_FILE);
  if (existing && existing.sessions && typeof existing.sessions === 'object') return existing;
  const store = { sessions: {} };
  const legacy = await readJson(LEGACY_SESSION_FILE);
  if (legacy && legacy.tokens && legacy.tokens.access_token) {
    const sid = randomBytes(24).toString('base64url');
    store.sessions[sid] = legacy;
    await writeJson(SESSIONS_FILE, store);
    try { await fs.unlink(LEGACY_SESSION_FILE); } catch {}
  }
  return store;
}

async function saveStore(store) {
  await writeJson(SESSIONS_FILE, store);
}

async function saveSession(sid, session) {
  const store = await loadStore();
  store.sessions[sid] = session;
  await saveStore(store);
}

async function deleteSession(sid) {
  if (!sid) return;
  const store = await loadStore();
  if (store.sessions[sid]) {
    delete store.sessions[sid];
    await saveStore(store);
  }
}

function parseCookies(req) {
  const out = {};
  for (const part of String(req.headers.cookie || '').split(';')) {
    const idx = part.indexOf('=');
    if (idx < 0) continue;
    const key = part.slice(0, idx).trim();
    if (!key) continue;
    try { out[key] = decodeURIComponent(part.slice(idx + 1).trim()); } catch { out[key] = part.slice(idx + 1).trim(); }
  }
  return out;
}

function setSessionCookie(res, sid) {
  const parts = [COOKIE_NAME + '=' + sid, 'Path=/', 'HttpOnly', 'SameSite=Lax', 'Max-Age=2592000'];
  if (COOKIE_SECURE) parts.push('Secure');
  res.setHeader('Set-Cookie', parts.join('; '));
}

function clearSessionCookie(res) {
  const parts = [COOKIE_NAME + '=', 'Path=/', 'HttpOnly', 'SameSite=Lax', 'Max-Age=0'];
  if (COOKIE_SECURE) parts.push('Secure');
  res.setHeader('Set-Cookie', parts.join('; '));
}

function isLoopbackHost(host) {
  const h = String(host || '').split(':')[0].toLowerCase();
  return h === '127.0.0.1' || h === 'localhost' || h === '[::1]' || h === '::1';
}

async function resolveSession(req, res) {
  const cookies = parseCookies(req);
  const store = await loadStore();
  let sid = cookies[COOKIE_NAME] || '';
  if (sid && store.sessions[sid]) return { sid, session: store.sessions[sid] };
  if (!sid && isLoopbackHost(req.headers.host)) {
    const ids = Object.keys(store.sessions);
    if (ids.length === 1) {
      sid = ids[0];
      if (res) setSessionCookie(res, sid);
      return { sid, session: store.sessions[sid] };
    }
  }
  return { sid: '', session: null };
}

function base64url(buf) {
  return Buffer.from(buf).toString('base64url');
}

function decodeJwt(token) {
  try {
    const part = String(token || '').split('.')[1];
    if (!part) return {};
    return JSON.parse(Buffer.from(part, 'base64url').toString('utf8'));
  } catch { return {}; }
}

function accountFromClaims(claims) {
  const username = claims.preferred_username || claims.username || '';
  const displayName = claims.name || username || claims.email || 'Member';
  return {
    sub: claims.sub || '',
    username,
    displayName,
    email: claims.email || '',
    avatar: claims.picture || '',
  };
}

async function ensureClient() {
  const cached = await readJson(CLIENT_FILE);
  if (cached && cached.clientId && cached.redirectUri === REDIRECT_URI) return cached.clientId;
  let res;
  try {
    res = await fetch(ISSUER + '/reg', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify({
        application_type: 'web',
        redirect_uris: [REDIRECT_URI],
        grant_types: ['authorization_code', 'refresh_token'],
        response_types: ['code'],
        token_endpoint_auth_method: 'none',
        client_name: CLIENT_NAME,
      }),
    });
  } catch {
    throw new HttpError(502, 'registration_unreachable', '无法连接 Meadeo 登录服务');
  }
  const text = await res.text();
  let data = null;
  try { data = JSON.parse(text); } catch {}
  if (!res.ok || !data || !data.client_id) {
    throw new HttpError(502, 'registration_failed', (data && (data.error_description || data.error)) || ('注册客户端失败 (' + res.status + ')'));
  }
  await writeJson(CLIENT_FILE, { clientId: data.client_id, redirectUri: REDIRECT_URI, registeredAt: new Date().toISOString() });
  return data.client_id;
}

async function beginLogin() {
  const clientId = await ensureClient();
  const verifier = base64url(randomBytes(48));
  const challenge = base64url(createHash('sha256').update(verifier).digest());
  const state = base64url(randomBytes(24));
  pending.set(state, { verifier, createdAt: Date.now() });
  const cutoff = Date.now() - 15 * 60 * 1000;
  for (const [key, value] of pending) if (value.createdAt < cutoff) pending.delete(key);
  const params = new URLSearchParams({
    client_id: clientId,
    response_type: 'code',
    redirect_uri: REDIRECT_URI,
    scope: SCOPE,
    resource: RESOURCE,
    state,
    code_challenge: challenge,
    code_challenge_method: 'S256',
    prompt: 'login consent',
  });
  return ISSUER + '/auth?' + params.toString();
}

async function tokenRequest(fields) {
  let res;
  try {
    res = await fetch(ISSUER + '/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' },
      body: new URLSearchParams(fields),
    });
  } catch {
    throw new HttpError(502, 'issuer_unreachable', '无法连接 Meadeo 登录服务');
  }
  const text = await res.text();
  let data = null;
  try { data = JSON.parse(text); } catch {}
  if (!res.ok || !data || !data.access_token) {
    const code = (data && (data.error || 'token_failed')) || 'token_failed';
    const err = new HttpError(401, code, (data && data.error_description) || '登录失败，请重试');
    err.tokenError = code;
    throw err;
  }
  return data;
}

async function finishLogin(code, state, oldSid) {
  const entry = pending.get(state);
  if (!entry) throw new HttpError(400, 'invalid_state', '登录会话已失效，请重新登录');
  pending.delete(state);
  const client = await readJson(CLIENT_FILE);
  if (!client || !client.clientId) throw new HttpError(400, 'missing_client', '客户端尚未注册');
  const tokens = await tokenRequest({
    grant_type: 'authorization_code',
    client_id: client.clientId,
    code,
    redirect_uri: REDIRECT_URI,
    code_verifier: entry.verifier,
    resource: RESOURCE,
  });
  const claims = decodeJwt(tokens.id_token);
  const now = new Date().toISOString();
  const session = {
    clientId: client.clientId,
    tokens: {
      access_token: tokens.access_token,
      refresh_token: tokens.refresh_token || '',
      id_token: tokens.id_token || '',
      token_type: tokens.token_type || 'Bearer',
      scope: tokens.scope || SCOPE,
      expires_at: Date.now() + (Number(tokens.expires_in) || 3600) * 1000,
    },
    account: accountFromClaims(claims),
    createdAt: now,
    updatedAt: now,
  };
  const sid = randomBytes(24).toString('base64url');
  const store = await loadStore();
  if (oldSid && oldSid !== sid && store.sessions[oldSid]) delete store.sessions[oldSid];
  store.sessions[sid] = session;
  await saveStore(store);
  return sid;
}

async function doRefresh(sid, force) {
  const store = await loadStore();
  const session = store.sessions[sid];
  if (!session) throw new HttpError(401, 'session_expired', '登录已过期，请重新登录');
  if (!force && session.tokens.expires_at - Date.now() > 120000) return session;
  if (!session.tokens.refresh_token) {
    await deleteSession(sid);
    throw new HttpError(401, 'session_expired', '登录已过期，请重新登录');
  }
  let tokens;
  try {
    tokens = await tokenRequest({
      grant_type: 'refresh_token',
      client_id: session.clientId,
      refresh_token: session.tokens.refresh_token,
      resource: RESOURCE,
    });
  } catch (err) {
    if (err instanceof HttpError && (err.code === 'invalid_grant' || err.code === 'invalid_token' || err.code === 'invalid_client')) {
      await deleteSession(sid);
      throw new HttpError(401, 'session_expired', '登录已过期，请重新登录');
    }
    throw err;
  }
  const freshStore = await loadStore();
  const current = freshStore.sessions[sid];
  if (!current) throw new HttpError(401, 'session_expired', '登录已过期，请重新登录');
  current.tokens = {
    ...current.tokens,
    access_token: tokens.access_token,
    refresh_token: tokens.refresh_token || current.tokens.refresh_token,
    id_token: tokens.id_token || current.tokens.id_token,
    scope: tokens.scope || current.tokens.scope,
    expires_at: Date.now() + (Number(tokens.expires_in) || 3600) * 1000,
  };
  if (tokens.id_token) current.account = accountFromClaims(decodeJwt(tokens.id_token));
  current.updatedAt = new Date().toISOString();
  freshStore.sessions[sid] = current;
  await saveStore(freshStore);
  return current;
}

async function refreshSession(sid, force) {
  const store = await loadStore();
  const session = store.sessions[sid];
  if (!session) throw new HttpError(401, 'session_expired', '登录已过期，请重新登录');
  if (!force && session.tokens.expires_at - Date.now() > 120000) return session;
  if (refreshInFlight.has(sid)) {
    await refreshInFlight.get(sid).catch(function () {});
    const latest = await loadStore();
    if (!latest.sessions[sid]) throw new HttpError(401, 'session_expired', '登录已过期，请重新登录');
    return latest.sessions[sid];
  }
  const promise = doRefresh(sid, !!force);
  refreshInFlight.set(sid, promise);
  try { return await promise; } finally { refreshInFlight.delete(sid); }
}

function parseSse(text) {
  for (const frame of text.split(/\r?\n\r?\n/)) {
    let event = '';
    const data = [];
    for (const line of frame.split(/\r?\n/)) {
      if (line.startsWith('event:')) event = line.slice(6).trim();
      else if (line.startsWith('data:')) data.push(line.slice(5).replace(/^ /, ''));
    }
    if (!data.length) continue;
    if (event && event !== 'message') continue;
    try {
      const frameJson = JSON.parse(data.join('\n'));
      if (frameJson && (frameJson.id !== undefined || frameJson.method === undefined)) return frameJson;
    } catch {}
  }
  throw new HttpError(502, 'invalid_mcp_response', 'MCP 返回了无法解析的数据');
}

async function mcpRequest(sid, method, params, retry) {
  if (retry === undefined) retry = true;
  let session = await refreshSession(sid);
  const cleanParams = params && typeof params === 'object' && !Array.isArray(params) ? { ...params } : {};
  const meta = {
    ...(cleanParams._meta && typeof cleanParams._meta === 'object' ? cleanParams._meta : {}),
    'io.modelcontextprotocol/protocolVersion': PROTOCOL,
    'io.modelcontextprotocol/clientInfo': { name: 'meadeo-client', version: CLIENT_VERSION },
    'io.modelcontextprotocol/clientCapabilities': {},
  };
  const message = {
    jsonrpc: '2.0',
    id: randomUUID().replace(/-/g, ''),
    method,
    params: { ...cleanParams, _meta: meta },
  };
  const headers = {
    Authorization: 'Bearer ' + session.tokens.access_token,
    Accept: 'application/json, text/event-stream',
    'Content-Type': 'application/json',
    'Mcp-Protocol-Version': PROTOCOL,
    'Mcp-Method': method,
  };
  if (method === 'tools/call' && typeof cleanParams.name === 'string') headers['Mcp-Name'] = cleanParams.name;
  let res;
  try {
    res = await fetch(MCP_URL, { method: 'POST', headers, body: JSON.stringify(message) });
  } catch {
    throw new HttpError(502, 'mcp_unreachable', '无法连接 MCP 服务');
  }
  if (res.status === 401 && retry) {
    await refreshSession(sid, true);
    return mcpRequest(sid, method, params, false);
  }
  const contentType = (res.headers.get('content-type') || '').toLowerCase();
  const text = await res.text();
  let reply = null;
  if (contentType.includes('text/event-stream')) {
    reply = parseSse(text);
  } else {
    try { reply = JSON.parse(text); } catch {}
  }
  if (res.status === 401) {
    await deleteSession(sid);
    throw new HttpError(401, 'session_expired', '登录已过期，请重新登录');
  }
  if (!reply || typeof reply !== 'object') {
    throw new HttpError(res.status >= 400 ? res.status : 502, 'invalid_mcp_response', 'MCP 服务返回异常 (HTTP ' + res.status + ')');
  }
  if (reply.error) {
    const err = new HttpError(res.status >= 400 ? res.status : 502, 'mcp_error', reply.error.message || 'MCP 请求失败');
    err.rpcCode = reply.error.code;
    err.rpcData = reply.error.data;
    throw err;
  }
  return reply.result;
}

async function mcpApiGet(sid, relPath) {
  let session = await refreshSession(sid);
  const origin = new URL(MCP_URL).origin;
  const target = origin + relPath;
  let res;
  const call = async function () {
    return fetch(target, {
      headers: { Authorization: 'Bearer ' + session.tokens.access_token, Accept: 'application/json' },
    });
  };
  try { res = await call(); }
  catch (e) { throw new HttpError(502, 'mcp_unreachable', '无法连接 MCP 服务'); }
  if (res.status === 401) {
    try { await refreshSession(sid, true); } catch (e) { throw new HttpError(401, 'session_expired', '登录已过期，请重新登录'); }
    session = await refreshSession(sid);
    try { res = await call(); }
    catch (e) { throw new HttpError(502, 'mcp_unreachable', '无法连接 MCP 服务'); }
  }
  const text = await res.text();
  let data = null;
  try { data = JSON.parse(text); } catch {}
  if (!res.ok || data === null) {
    const code = (data && data.error) || 'mcp_api_failed';
    const message = (data && (data.message || data.error)) || ('MCP 请求失败 (' + res.status + ')');
    throw new HttpError(res.status >= 400 && res.status < 500 ? res.status : 502, code, message);
  }
  return data;
}

const SSE_POLL_MS = 2000;
const SSE_PING_MS = 15000;
const watchers = new Map();

function toolPayload(result) {
  if (!result || typeof result !== 'object') return null;
  if (result.structuredContent && typeof result.structuredContent === 'object') return result.structuredContent;
  const first = Array.isArray(result.content) ? result.content[0] : null;
  if (first && typeof first.text === 'string') {
    try { return JSON.parse(first.text); } catch {}
  }
  return null;
}

async function consoleSnapshot(sid) {
  const [devicesReply, workspacesReply] = await Promise.all([
    mcpRequest(sid, 'tools/call', { name: 'list_devices', arguments: {} }),
    mcpRequest(sid, 'tools/call', { name: 'list_workspaces', arguments: {} }),
  ]);
  const devices = toolPayload(devicesReply) || {};
  const workspaces = toolPayload(workspacesReply) || {};
  return {
    devices: Array.isArray(devices.devices) ? devices.devices : [],
    workspaces: Array.isArray(workspaces.workspaces) ? workspaces.workspaces : [],
  };
}

function sseWrite(res, chunk) {
  try {
    if (res.writableEnded || res.destroyed) return false;
    res.write(chunk);
    return true;
  } catch {
    return false;
  }
}

function stopWatcher(sid) {
  const watcher = watchers.get(sid);
  if (!watcher) return;
  watcher.stopped = true;
  if (watcher.timer) clearTimeout(watcher.timer);
  watcher.timer = null;
  if (watcher.channels) watcher.channels.clear();
  watchers.delete(sid);
}

function broadcast(watcher, event, data) {
  const chunk = event === null ? data : ('event: ' + event + '\ndata: ' + JSON.stringify(data) + '\n\n');
  for (const res of Array.from(watcher.clients)) {
    if (!sseWrite(res, chunk)) {
      watcher.clients.delete(res);
      if (watcher.channels) watcher.channels.delete(res);
    }
  }
  if (!watcher.clients.size) stopWatcher(watcher.sid);
}

const FRONTEND_ASSETS = [
  'index.html', 'app.js', 'styles.css', 'preview-core.mjs',
  'workspace-core.mjs', 'os-icons.mjs', 'logo.svg', 'version.json',
  'i18n.mjs', 'tool-i18n.mjs', 'locales/zh-CN.mjs', 'locales/en-US.mjs', 'locales/ru-RU.mjs', 'locales/kk-KZ.mjs',
  'fonts/inter-latin-wght-normal.woff2', 'fonts/inter-latin-ext-wght-normal.woff2',
  'fonts/jetbrains-mono-latin-wght-normal.woff2', 'fonts/jetbrains-mono-latin-ext-wght-normal.woff2',
];
const frontendCaches = {
  stable: { state: null, sig: '' },
  canary: { state: null, sig: '' },
};
let canaryConfig = { percent: 0, subjects: [], paused: false };
let canaryConfigSig = '';
let canaryDirAvailable = false;
let frontendCheckTimer = null;

function publicFrontend(info, channel) {
  if (!info) return null;
  return {
    version: info.version,
    build: info.build,
    full: info.full,
    label: info.label,
    releasedAt: info.releasedAt,
    date: info.date,
    notes: info.notes,
    releases: info.releases,
    channel: channel === 'canary' ? 'canary' : 'stable',
  };
}

function cleanNoteType(value) {
  const t = String(value || '').toLowerCase();
  if (t === 'feat' || t === 'new' || t === 'add' || t === '新增') return 'feat';
  if (t === 'fix' || t === 'bugfix' || t === '修复') return 'fix';
  return 'improve';
}

function cleanReleaseNotes(list) {
  if (!Array.isArray(list)) return [];
  const out = [];
  for (const item of list.slice(0, 20)) {
    const rawText = typeof item === 'string' ? item : (item && typeof item.text === 'string' ? item.text : '');
    const text = rawText.trim();
    if (!text) continue;
    const entry = { type: cleanNoteType(typeof item === 'object' && item ? item.type : 'improve'), text: text.slice(0, 240) };
    for (const field of ['en', 'ru', 'kk']) {
      const translated = item && typeof item === 'object' && typeof item[field] === 'string' ? item[field].trim() : '';
      if (translated) entry[field] = translated.slice(0, 360);
    }
    out.push(entry);
  }
  return out;
}

function cleanReleaseDate(value, fallback) {
  return /^\d{4}-\d{2}-\d{2}$/.test(value || '') ? value : fallback;
}

async function computeFrontendForChannel(channel) {
  const ch = channel === 'canary' ? 'canary' : 'stable';
  const dir = ch === 'canary' ? CANARY_PUBLIC_DIR : STABLE_PUBLIC_DIR;
  const cache = frontendCaches[ch];
  const stats = await Promise.all(FRONTEND_ASSETS.map(function (name) {
    return fs.stat(join(dir, name)).then(function (st) {
      return { mtimeMs: st.mtimeMs, size: st.size };
    }, function () {
      return { mtimeMs: 0, size: 0 };
    });
  }));
  const sig = stats.map(function (st, i) { return FRONTEND_ASSETS[i] + ':' + st.mtimeMs + ':' + st.size; }).join('|');
  if (cache.state && sig === cache.sig) return cache.state;
  const buffers = await Promise.all(FRONTEND_ASSETS.map(function (name) {
    return fs.readFile(join(dir, name)).catch(function () { return Buffer.alloc(0); });
  }));
  const hash = createHash('sha256');
  FRONTEND_ASSETS.forEach(function (name, i) {
    hash.update(name + '\n');
    hash.update(buffers[i]);
    hash.update('\n');
  });
  let manifest = null;
  try { manifest = JSON.parse(buffers[FRONTEND_ASSETS.indexOf('version.json')].toString('utf8')); } catch {}
  let version = manifest && typeof manifest.version === 'string' ? manifest.version.trim() : '';
  if (!/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/.test(version)) version = '1.0.0';
  const pinned = manifest && typeof manifest.build === 'string' ? manifest.build.trim() : '';
  const build = pinned && pinned !== 'auto' ? pinned : hash.digest('hex').slice(0, 10);
  let latestMtime = 0;
  stats.forEach(function (st) { if (st.mtimeMs > latestMtime) latestMtime = st.mtimeMs; });
  const releasedAt = new Date(latestMtime || Date.now()).toISOString();
  const fallbackDate = releasedAt.slice(0, 10);
  const notes = cleanReleaseNotes(manifest && manifest.notes);
  const date = cleanReleaseDate(manifest && manifest.date, fallbackDate);
  const releases = [{ version, date, notes }];
  if (manifest && Array.isArray(manifest.history)) {
    for (const item of manifest.history) {
      if (releases.length >= 20) break;
      if (!item || typeof item !== 'object') continue;
      const hv = String(item.version || '').trim();
      if (!hv || releases.some(function (r) { return r.version === hv; })) continue;
      releases.push({
        version: hv.slice(0, 40),
        date: cleanReleaseDate(item.date, ''),
        notes: cleanReleaseNotes(item.notes),
      });
    }
  }
  cache.sig = sig;
  cache.state = { version, build, full: version + '+' + build, label: 'v' + version, releasedAt, date, notes, releases };
  return cache.state;
}

function normalizeCanaryConfig(raw) {
  const cfg = { percent: 0, subjects: [], paused: false };
  if (raw && typeof raw === 'object') {
    const p = Number(raw.percent);
    cfg.percent = Number.isFinite(p) ? Math.max(0, Math.min(100, Math.floor(p))) : 0;
    cfg.paused = raw.paused === true;
    if (Array.isArray(raw.subjects)) {
      cfg.subjects = raw.subjects.map(function (s) { return String(s || '').trim(); }).filter(Boolean).slice(0, 500);
    }
  }
  return cfg;
}

async function ensureChannelState() {
  const cfgStat = await fs.stat(CANARY_CONFIG_FILE).then(function (st) { return st.mtimeMs + ':' + st.size; }, function () { return 'missing'; });
  if (cfgStat !== canaryConfigSig) {
    canaryConfig = normalizeCanaryConfig(await readJson(CANARY_CONFIG_FILE));
    canaryConfigSig = cfgStat;
  }
  if (CANARY_PUBLIC_DIR && CANARY_PUBLIC_DIR !== STABLE_PUBLIC_DIR) {
    const checks = await Promise.all(['index.html', 'app.js', 'version.json'].map(function (name) {
      return fs.stat(join(CANARY_PUBLIC_DIR, name)).then(function (st) { return st.isFile() && st.size > 0; }, function () { return false; });
    }));
    canaryDirAvailable = checks.every(Boolean);
  } else {
    canaryDirAvailable = false;
  }
}

function bucketOf(key) {
  return createHash('sha256').update('meadeo-fe-canary:' + key).digest().readUInt32BE(0) % 100;
}

function normalizeOverride(value) {
  return value === 'canary' || value === 'stable' ? value : 'auto';
}

function decideChannel(meta) {
  const override = normalizeOverride(meta.override);
  if (override === 'stable') return 'stable';
  const available = canaryDirAvailable && !canaryConfig.paused;
  if (!available) return 'stable';
  if (override === 'canary') return 'canary';
  const key = meta.authed ? (meta.sub || meta.sid) : '';
  if (!key) return 'stable';
  if (canaryConfig.subjects.includes(key)) return 'canary';
  if (canaryConfig.percent > 0 && bucketOf(key) < canaryConfig.percent) return 'canary';
  return 'stable';
}

function metaFromResolved(req, resolved) {
  const sess = resolved && resolved.session;
  return {
    sid: (resolved && resolved.sid) || '',
    sub: (sess && sess.account && sess.account.sub) || '',
    authed: !!(sess && sess.tokens && sess.tokens.access_token),
    override: parseCookies(req)[CHANNEL_COOKIE] || '',
  };
}

function canaryStatus(channel, meta) {
  return {
    available: canaryDirAvailable,
    paused: canaryConfig.paused,
    percent: canaryConfig.percent,
    channel: channel === 'canary' ? 'canary' : 'stable',
    override: normalizeOverride(meta.override),
  };
}

async function channelPayload(meta) {
  await ensureChannelState();
  const channel = decideChannel(meta);
  const info = await computeFrontendForChannel(channel);
  return { channel, info, canary: canaryStatus(channel, meta) };
}

async function syncSseChannels() {
  await ensureChannelState();
  const stableInfo = await computeFrontendForChannel('stable');
  const canaryInfo = canaryDirAvailable ? await computeFrontendForChannel('canary') : stableInfo;
  for (const watcher of Array.from(watchers.values())) {
    if (watcher.stopped || !watcher.clients.size) continue;
    for (const res of Array.from(watcher.clients)) {
      const entry = watcher.channels.get(res);
      if (!entry) continue;
      const nextChannel = decideChannel(entry.meta);
      const info = nextChannel === 'canary' ? canaryInfo : stableInfo;
      const stateKey = nextChannel + ':' + info.full;
      if (entry.stateKey !== stateKey) {
        entry.channel = nextChannel;
        entry.stateKey = stateKey;
        if (!sseWrite(res, 'event: version\ndata: ' + JSON.stringify(publicFrontend(info, nextChannel)) + '\n\n')) {
          watcher.clients.delete(res);
          watcher.channels.delete(res);
        }
      }
    }
    if (!watcher.clients.size) stopWatcher(watcher.sid);
  }
}

function scheduleFrontendCheck() {
  if (frontendCheckTimer) clearTimeout(frontendCheckTimer);
  frontendCheckTimer = setTimeout(function () {
    frontendCheckTimer = null;
    syncSseChannels().catch(function () {});
  }, 150);
}

try { watch(STABLE_PUBLIC_DIR, { persistent: false }, function () { scheduleFrontendCheck(); }); } catch {}
if (CANARY_PUBLIC_DIR) {
  try { watch(CANARY_PUBLIC_DIR, { persistent: false }, function () { scheduleFrontendCheck(); }); } catch {}
}
try {
  watch(DATA_DIR, { persistent: false }, function (eventType, filename) {
    if (!filename || String(filename).indexOf('canary.json') === 0) scheduleFrontendCheck();
  });
} catch {}
const frontendTimer = setInterval(function () {
  syncSseChannels().catch(function () {});
}, 15000);
if (frontendTimer.unref) frontendTimer.unref();

function startWatcher(sid) {
  let watcher = watchers.get(sid);
  if (watcher) return watcher;
  watcher = { sid, clients: new Set(), channels: new Map(), timer: null, stopped: false, fingerprint: null, lastPing: Date.now(), busy: false };
  watchers.set(sid, watcher);
  const tick = async function () {
    if (watcher.stopped) return;
    if (!watcher.clients.size) { stopWatcher(sid); return; }
    if (!watcher.busy) {
      watcher.busy = true;
      try {
        const snapshot = await consoleSnapshot(sid);
        if (watcher.stopped) return;
        const body = JSON.stringify(snapshot);
        if (body !== watcher.fingerprint) {
          watcher.fingerprint = body;
          broadcast(watcher, 'update', snapshot);
        }
        if (!watcher.stopped && Date.now() - watcher.lastPing >= SSE_PING_MS) {
          watcher.lastPing = Date.now();
          broadcast(watcher, null, ': ping\n\n');
        }
      } catch (err) {
        if (!watcher.stopped && err instanceof HttpError && err.status === 401) {
          broadcast(watcher, 'expired', {});
          for (const res of Array.from(watcher.clients)) {
            try { res.end(); } catch {}
          }
          watcher.clients.clear();
          watcher.channels.clear();
          stopWatcher(sid);
          return;
        }
      } finally {
        watcher.busy = false;
      }
    }
    if (!watcher.stopped && watcher.clients.size) watcher.timer = setTimeout(tick, SSE_POLL_MS);
  };
  watcher.timer = setTimeout(tick, 60);
  return watcher;
}

function sendJson(res, status, value) {
  const body = JSON.stringify(value);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'Content-Length': Buffer.byteLength(body),
    'X-Content-Type-Options': 'nosniff',
  });
  res.end(body);
}

function sendRedirect(res, location, extraHeaders) {
  res.writeHead(302, { Location: location, 'Cache-Control': 'no-store', ...(extraHeaders || {}) });
  res.end();
}

function readBody(req, limit) {
  if (limit === undefined) limit = 1024 * 1024;
  return new Promise(function (resolveBody, reject) {
    let size = 0;
    const chunks = [];
    req.on('data', function (chunk) {
      size += chunk.length;
      if (size > limit) { reject(new HttpError(413, 'body_too_large', '请求体过大')); req.destroy(); return; }
      chunks.push(chunk);
    });
    req.on('end', function () { resolveBody(Buffer.concat(chunks).toString('utf8')); });
    req.on('error', reject);
  });
}

const STATIC = {
  '/': { file: 'index.html', type: 'text/html; charset=utf-8' },
  '/index.html': { file: 'index.html', type: 'text/html; charset=utf-8' },
  '/app.js': { file: 'app.js', type: 'text/javascript; charset=utf-8' },
  '/preview-core.mjs': { file: 'preview-core.mjs', type: 'text/javascript; charset=utf-8' },
  '/workspace-core.mjs': { file: 'workspace-core.mjs', type: 'text/javascript; charset=utf-8' },
  '/os-icons.mjs': { file: 'os-icons.mjs', type: 'text/javascript; charset=utf-8' },
  '/styles.css': { file: 'styles.css', type: 'text/css; charset=utf-8' },
  '/logo.svg': { file: 'logo.svg', type: 'image/svg+xml' },
  '/i18n.mjs': { file: 'i18n.mjs', type: 'text/javascript; charset=utf-8' },
  '/locales/zh-CN.mjs': { file: 'locales/zh-CN.mjs', type: 'text/javascript; charset=utf-8' },
  '/locales/en-US.mjs': { file: 'locales/en-US.mjs', type: 'text/javascript; charset=utf-8' },
  '/locales/ru-RU.mjs': { file: 'locales/ru-RU.mjs', type: 'text/javascript; charset=utf-8' },
  '/locales/kk-KZ.mjs': { file: 'locales/kk-KZ.mjs', type: 'text/javascript; charset=utf-8' },
  '/tool-i18n.mjs': { file: 'tool-i18n.mjs', type: 'text/javascript; charset=utf-8' },
  '/fonts/inter-latin-wght-normal.woff2': { file: 'fonts/inter-latin-wght-normal.woff2', type: 'font/woff2' },
  '/fonts/inter-latin-ext-wght-normal.woff2': { file: 'fonts/inter-latin-ext-wght-normal.woff2', type: 'font/woff2' },
  '/fonts/jetbrains-mono-latin-wght-normal.woff2': { file: 'fonts/jetbrains-mono-latin-wght-normal.woff2', type: 'font/woff2' },
  '/fonts/jetbrains-mono-latin-ext-wght-normal.woff2': { file: 'fonts/jetbrains-mono-latin-wght-normal.woff2', type: 'font/woff2' },
};

function localeFromRequest(req) {
  const cookieLocale = parseCookies(req)[LOCALE_COOKIE];
  if (cookieLocale) return negotiateLocale(cookieLocale);
  return negotiateLocale(req.headers['accept-language'] || '');
}

async function serveStatic(res, pathname, channel, locale) {
  const entry = STATIC[pathname];
  if (!entry) return false;
  const ch = channel === 'canary' && canaryDirAvailable ? 'canary' : 'stable';
  const dir = ch === 'canary' ? CANARY_PUBLIC_DIR : STABLE_PUBLIC_DIR;
  const loc = locale === 'en-US' || locale === 'ru-RU' || locale === 'kk-KZ' ? locale : 'zh-CN';
  try {
    let data = await fs.readFile(resolve(dir, entry.file));
    if (entry.type.startsWith('text/html')) {
      const info = await computeFrontendForChannel(ch);
      data = Buffer.from(data.toString('utf8')
        .split('__FRONTEND_FULL__').join(info.full)
        .split('__CHANNEL__').join(ch)
        .split('__LOCALE__').join(loc)
        .replace('<html lang="zh-CN">', '<html lang="' + loc + '">'), 'utf8');
    }
    const headers = {
      'Content-Type': entry.type,
      'Cache-Control': entry.type === 'font/woff2' ? 'public, max-age=31536000, immutable' : 'no-store',
      'Content-Length': data.length,
      'X-Content-Type-Options': 'nosniff',
      'X-Meadeo-Channel': ch,
      'Referrer-Policy': 'no-referrer',
      'X-Frame-Options': 'DENY',
    };
    if (entry.type.startsWith('text/html')) {
      headers['Content-Security-Policy'] = "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; connect-src 'self'; script-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";
    }
    res.writeHead(200, headers);
    res.end(data);
    return true;
  } catch {
    return false;
  }
}

function checkOrigin(req) {
  const origin = req.headers.origin;
  if (!origin) return true;
  const allowed = new Set(['http://127.0.0.1:' + PORT, 'http://localhost:' + PORT]);
  if (PUBLIC_ORIGIN) allowed.add(PUBLIC_ORIGIN);
  return allowed.has(origin);
}

const server = createServer(async function (req, res) {
  const url = new URL(req.url, 'http://' + (req.headers.host || ('127.0.0.1:' + PORT)));
  const pathname = url.pathname;
  try {
    if (req.method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
      const resolved = await resolveSession(req, res);
      const { channel } = await channelPayload(metaFromResolved(req, resolved));
      if (!(await serveStatic(res, '/', channel, localeFromRequest(req)))) { res.writeHead(404); res.end('Not found'); }
      return;
    }
    if (req.method === 'GET' && STATIC[pathname]) {
      const resolved = await resolveSession(req, res);
      const { channel } = await channelPayload(metaFromResolved(req, resolved));
      if (!(await serveStatic(res, pathname, channel, localeFromRequest(req)))) { res.writeHead(404); res.end('Not found'); }
      return;
    }
    if (req.method === 'GET' && pathname === '/api/version') {
      const resolved = await resolveSession(req, res);
      const { channel, info, canary } = await channelPayload(metaFromResolved(req, resolved));
      return sendJson(res, 200, { ok: true, channel, canary, frontend: publicFrontend(info, channel) });
    }
    if (req.method === 'POST' && pathname === '/api/locale') {
      if (!checkOrigin(req)) return sendJson(res, 403, { ok: false, error: 'forbidden' });
      let body;
      try { body = JSON.parse(await readBody(req, 16384)); } catch { return sendJson(res, 400, { ok: false, error: 'invalid_json' }); }
      if (!body || typeof body.locale !== 'string' || !body.locale.trim()) {
        return sendJson(res, 400, { ok: false, error: 'invalid_locale' });
      }
      const locale = negotiateLocale(body.locale);
      const cookieParts = [LOCALE_COOKIE + '=' + locale, 'Path=/', 'HttpOnly', 'SameSite=Lax', 'Max-Age=31536000'];
      if (COOKIE_SECURE) cookieParts.push('Secure');
      const nextCookie = cookieParts.join('; ');
      const prevCookie = res.getHeader('Set-Cookie');
      res.setHeader('Set-Cookie', prevCookie ? (Array.isArray(prevCookie) ? prevCookie.concat([nextCookie]) : [prevCookie, nextCookie]) : nextCookie);
      return sendJson(res, 200, { ok: true, locale });
    }
    if (req.method === 'POST' && pathname === '/api/variant') {
      if (!checkOrigin(req)) return sendJson(res, 403, { ok: false, error: 'forbidden' });
      let body;
      try { body = JSON.parse(await readBody(req, 16384)); } catch { return sendJson(res, 400, { ok: false, error: 'invalid_json' }); }
      const variant = body && body.variant;
      if (variant !== 'canary' && variant !== 'stable' && variant !== 'auto') {
        return sendJson(res, 400, { ok: false, error: 'invalid_variant' });
      }
      const resolved = await resolveSession(req, res);
      const cookieParts = variant === 'auto'
        ? [CHANNEL_COOKIE + '=', 'Path=/', 'HttpOnly', 'SameSite=Lax', 'Max-Age=0']
        : [CHANNEL_COOKIE + '=' + variant, 'Path=/', 'HttpOnly', 'SameSite=Lax', 'Max-Age=604800'];
      if (COOKIE_SECURE) cookieParts.push('Secure');
      const nextCookie = cookieParts.join('; ');
      const prevCookie = res.getHeader('Set-Cookie');
      res.setHeader('Set-Cookie', prevCookie ? (Array.isArray(prevCookie) ? prevCookie.concat([nextCookie]) : [prevCookie, nextCookie]) : nextCookie);
      const meta = metaFromResolved(req, resolved);
      meta.override = variant === 'auto' ? '' : variant;
      const result = await channelPayload(meta);
      return sendJson(res, 200, { ok: true, variant, channel: result.channel, canary: result.canary });
    }
    if (req.method === 'GET' && (pathname === '/api/me/calls' || pathname.startsWith('/api/me/calls/'))) {
      const resolved = await resolveSession(req, res);
      if (!resolved.session) return sendJson(res, 401, { ok: false, error: 'not_authenticated', message: '请先登录' });
      const suffix = pathname === '/api/me/calls' ? '' : '/' + pathname.slice('/api/me/calls/'.length);
      if (suffix && !/^[0-9a-f]{32}$/.test(suffix.slice(1))) return sendJson(res, 400, { ok: false, error: 'invalid_call_id' });
      try {
        const data = await mcpApiGet(resolved.sid, '/api/v1/me/calls' + suffix + (url.search || ''));
        return sendJson(res, 200, { ok: true, data });
      } catch (err) {
        if (err instanceof HttpError) return sendJson(res, err.status, { ok: false, error: err.code, message: err.message });
        return sendJson(res, 502, { ok: false, error: 'mcp_api_failed', message: '无法读取调用日志' });
      }
    }
    if (req.method === 'GET' && pathname === '/api/session') {
      const resolved = await resolveSession(req, res);
      let session = resolved.session;
      if (session) {
        try { session = await refreshSession(resolved.sid); }
        catch (err) {
          if (err instanceof HttpError && err.status === 401) session = null;
        }
      }
      const resolvedMeta = metaFromResolved(req, { sid: resolved.sid, session });
      const chRes = await channelPayload(resolvedMeta);
      const frontend = publicFrontend(chRes.info, chRes.channel);
      if (!session) return sendJson(res, 200, { authenticated: false, issuer: ISSUER, mcpUrl: MCP_URL, channel: chRes.channel, canary: chRes.canary, frontend });
      return sendJson(res, 200, {
        authenticated: true,
        frontend,
        channel: chRes.channel,
        canary: chRes.canary,
        account: session.account || {},
        clientId: session.clientId,
        issuer: ISSUER,
        mcpUrl: MCP_URL,
        resource: RESOURCE,
        scope: session.tokens.scope || SCOPE,
        expiresAt: session.tokens.expires_at,
        createdAt: session.createdAt,
        updatedAt: session.updatedAt,
      });
    }
    if (req.method === 'GET' && pathname === '/api/events') {
      const resolved = await resolveSession(req, res);
      const headers = {
        'Content-Type': 'text/event-stream; charset=utf-8',
        'Cache-Control': 'no-cache, no-transform',
        'Connection': 'keep-alive',
        'X-Accel-Buffering': 'no',
        'X-Content-Type-Options': 'nosniff',
      };
      if (!resolved.session) {
        res.writeHead(200, headers);
        res.end('event: expired\ndata: {}\n\n');
        return;
      }
      res.writeHead(200, headers);
      try {
        if (res.socket) { res.socket.setTimeout(0); res.socket.setNoDelay(true); }
      } catch {}
      res.write('retry: 3000\n\n');
      await ensureChannelState();
      const watcher = startWatcher(resolved.sid);
      watcher.clients.add(res);
      watcher.channels.set(res, { channel: decideChannel(metaFromResolved(req, resolved)), stateKey: '', meta: metaFromResolved(req, resolved) });
      let closed = false;
      const cleanup = function () {
        if (closed) return;
        closed = true;
        watcher.clients.delete(res);
        watcher.channels.delete(res);
        if (!watcher.clients.size) stopWatcher(resolved.sid);
      };
      req.on('close', cleanup);
      req.on('error', cleanup);
      res.on('close', cleanup);
      res.on('error', cleanup);
      await syncSseChannels();
      return;
    }
    if (req.method === 'GET' && pathname === '/api/login') {
      const target = await beginLogin();
      return sendRedirect(res, target);
    }
    if (req.method === 'GET' && pathname === '/callback') {
      const error = url.searchParams.get('error');
      if (error) {
        const desc = url.searchParams.get('error_description') || error;
        return sendRedirect(res, '/?login_error=' + encodeURIComponent(desc));
      }
      const code = url.searchParams.get('code') || '';
      const state = url.searchParams.get('state') || '';
      if (!code || !state) return sendRedirect(res, '/?login_error=' + encodeURIComponent('登录回调缺少必要参数'));
      try {
        const oldSid = parseCookies(req)[COOKIE_NAME] || '';
        const sid = await finishLogin(code, state, oldSid);
        setSessionCookie(res, sid);
        return sendRedirect(res, '/?welcome=1');
      } catch (err) {
        const msg = err instanceof HttpError ? err.message : '登录失败，请重试';
        return sendRedirect(res, '/?login_error=' + encodeURIComponent(msg));
      }
    }
    if (req.method === 'POST' && pathname === '/api/logout') {
      if (!checkOrigin(req)) return sendJson(res, 403, { ok: false, error: 'forbidden' });
      const resolved = await resolveSession(req, res);
      if (resolved.sid) await deleteSession(resolved.sid);
      clearSessionCookie(res);
      return sendJson(res, 200, { ok: true });
    }
    if (req.method === 'POST' && pathname === '/api/mcp') {
      if (!checkOrigin(req)) return sendJson(res, 403, { ok: false, error: 'forbidden' });
      const resolved = await resolveSession(req, res);
      if (!resolved.session) return sendJson(res, 401, { ok: false, error: 'not_authenticated', message: '请先登录' });
      let body;
      try { body = JSON.parse(await readBody(req)); } catch { return sendJson(res, 400, { ok: false, error: 'invalid_json' }); }
      const method = typeof body?.method === 'string' ? body.method : '';
      if (!method) return sendJson(res, 400, { ok: false, error: 'missing_method' });
      const params = body.params && typeof body.params === 'object' ? body.params : {};
      try {
        const result = await mcpRequest(resolved.sid, method, params);
        return sendJson(res, 200, { ok: true, result });
      } catch (err) {
        if (err instanceof HttpError) {
          return sendJson(res, err.status, { ok: false, error: err.code, message: err.message, rpcCode: err.rpcCode });
        }
        return sendJson(res, 500, { ok: false, error: 'internal_error', message: '内部错误' });
      }
    }
    if (pathname === '/favicon.ico') {
      res.writeHead(302, { Location: '/logo.svg' });
      res.end();
      return;
    }
    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('Not found');
  } catch (err) {
    if (!res.headersSent) {
      const status = err instanceof HttpError ? err.status : 500;
      const message = err instanceof HttpError ? err.message : 'Internal error';
      if (pathname.startsWith('/api/')) sendJson(res, status, { ok: false, error: 'error', message });
      else { res.writeHead(status, { 'Content-Type': 'text/plain; charset=utf-8' }); res.end(message); }
    } else {
      try { res.end(); } catch {}
    }
  }
});

server.listen(PORT, HOST, function () {
  console.log('Meadeo Remote running at http://' + HOST + ':' + PORT);
  console.log('Data dir: ' + DATA_DIR);
  console.log('Redirect URI: ' + REDIRECT_URI);
  console.log('Stable dir: ' + STABLE_PUBLIC_DIR);
  console.log('Canary dir: ' + (CANARY_PUBLIC_DIR || '(disabled)'));
});

