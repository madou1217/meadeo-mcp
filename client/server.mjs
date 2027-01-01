#!/usr/bin/env node
// Meadeo local client: OAuth 2.1 (PKCE) login against the Meadeo issuer and a
// small authenticated proxy to the Meadeo MCP endpoint. Zero dependencies.
import { createServer } from 'node:http';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { promises as fs } from 'node:fs';
import { join, dirname, resolve, extname, basename } from 'node:path';
import { fileURLToPath } from 'node:url';
import os from 'node:os';

const __dirname = dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = join(__dirname, 'public');
const PORT = Number(process.env.MEADEO_CLIENT_PORT || 9610);
const HOST = process.env.MEADEO_CLIENT_HOST || '127.0.0.1';
const DATA_DIR = process.env.MEADEO_CLIENT_HOME || join(os.homedir(), '.meadeo-client');
const SESSION_FILE = join(DATA_DIR, 'session.json');
const CLIENT_FILE = join(DATA_DIR, 'client.json');
const ISSUER = (process.env.MEADEO_ISSUER || 'https://issuer.mcp.meadeo.com').replace(/\/$/, '');
const MCP_URL = process.env.MEADEO_MCP_URL || 'https://mcp.meadeo.com/mcp';
const RESOURCE = process.env.MEADEO_RESOURCE || MCP_URL;
const REDIRECT_URI = process.env.MEADEO_CLIENT_REDIRECT || `http://127.0.0.1:${PORT}/callback`;
const SCOPE = 'openid offline_access devices:read calls:read files:read files:write process:exec';
const PROTOCOL = '2026-07-28';
const CLIENT_VERSION = '0.1.0';
const CLIENT_NAME = 'Meadeo Client';

const pending = new Map();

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
  const tmp = `${file}.${process.pid}.tmp`;
  await fs.writeFile(tmp, JSON.stringify(value, null, 2), { mode: 0o600 });
  await fs.rename(tmp, file);
}

async function loadSession() {
  const s = await readJson(SESSION_FILE);
  return s && s.tokens && s.tokens.access_token ? s : null;
}

async function clearSession() {
  try { await fs.unlink(SESSION_FILE); } catch {}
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
    res = await fetch(`${ISSUER}/reg`, {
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
  } catch (err) {
    throw new HttpError(502, 'registration_unreachable', '无法连接 Meadeo 登录服务');
  }
  const text = await res.text();
  let data = null;
  try { data = JSON.parse(text); } catch {}
  if (!res.ok || !data || !data.client_id) {
    throw new HttpError(502, 'registration_failed', (data && (data.error_description || data.error)) || `注册客户端失败 (${res.status})`);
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
  // Drop stale pending states.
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
  return `${ISSUER}/auth?${params.toString()}`;
}

async function tokenRequest(fields) {
  let res;
  try {
    res = await fetch(`${ISSUER}/token`, {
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

async function finishLogin(code, state) {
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
  await writeJson(SESSION_FILE, session);
  return session;
}

async function refreshSession(session, force = false) {
  if (!force && session.tokens.expires_at - Date.now() > 120000) return session;
  if (!session.tokens.refresh_token) throw new HttpError(401, 'session_expired', '登录已过期，请重新登录');
  try {
    const tokens = await tokenRequest({
      grant_type: 'refresh_token',
      client_id: session.clientId,
      refresh_token: session.tokens.refresh_token,
      resource: RESOURCE,
    });
    session.tokens = {
      ...session.tokens,
      access_token: tokens.access_token,
      refresh_token: tokens.refresh_token || session.tokens.refresh_token,
      id_token: tokens.id_token || session.tokens.id_token,
      scope: tokens.scope || session.tokens.scope,
      expires_at: Date.now() + (Number(tokens.expires_in) || 3600) * 1000,
    };
    if (tokens.id_token) session.account = accountFromClaims(decodeJwt(tokens.id_token));
    session.updatedAt = new Date().toISOString();
    await writeJson(SESSION_FILE, session);
    return session;
  } catch (err) {
    if (err instanceof HttpError && (err.code === 'invalid_grant' || err.code === 'invalid_token')) {
      await clearSession();
      throw new HttpError(401, 'session_expired', '登录已过期，请重新登录');
    }
    throw err;
  }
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

async function mcpRequest(method, params, retry = true) {
  let session = await loadSession();
  if (!session) throw new HttpError(401, 'not_authenticated', '请先登录');
  session = await refreshSession(session);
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
    Authorization: `Bearer ${session.tokens.access_token}`,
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
    await refreshSession(session, true);
    return mcpRequest(method, params, false);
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
    await clearSession();
    throw new HttpError(401, 'session_expired', '登录已过期，请重新登录');
  }
  if (!reply || typeof reply !== 'object') {
    throw new HttpError(res.status >= 400 ? res.status : 502, 'invalid_mcp_response', `MCP 服务返回异常 (HTTP ${res.status})`);
  }
  if (reply.error) {
    const messageText = reply.error.message || 'MCP 请求失败';
    const err = new HttpError(res.status >= 400 ? res.status : 502, 'mcp_error', messageText);
    err.rpcCode = reply.error.code;
    err.rpcData = reply.error.data;
    throw err;
  }
  return reply.result;
}

function sendJson(res, status, value) {
  const body = JSON.stringify(value);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'Content-Length': Buffer.byteLength(body),
  });
  res.end(body);
}

function sendRedirect(res, location) {
  res.writeHead(302, { Location: location, 'Cache-Control': 'no-store' });
  res.end();
}

function readBody(req, limit = 1024 * 1024) {
  return new Promise((resolveBody, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > limit) { reject(new HttpError(413, 'body_too_large', '请求体过大')); req.destroy(); return; }
      chunks.push(chunk);
    });
    req.on('end', () => resolveBody(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

const STATIC = {
  '/': { file: 'index.html', type: 'text/html; charset=utf-8' },
  '/index.html': { file: 'index.html', type: 'text/html; charset=utf-8' },
  '/app.js': { file: 'app.js', type: 'text/javascript; charset=utf-8' },
  '/styles.css': { file: 'styles.css', type: 'text/css; charset=utf-8' },
  '/logo.svg': { file: 'logo.svg', type: 'image/svg+xml' },
};

async function serveStatic(res, pathname) {
  const entry = STATIC[pathname];
  if (!entry) return false;
  try {
    const data = await fs.readFile(resolve(PUBLIC_DIR, entry.file));
    res.writeHead(200, {
      'Content-Type': entry.type,
      'Cache-Control': 'no-store',
      'Content-Length': data.length,
      'X-Content-Type-Options': 'nosniff',
    });
    res.end(data);
    return true;
  } catch {
    return false;
  }
}

function checkOrigin(req) {
  const origin = req.headers.origin;
  if (!origin) return true;
  const allowed = new Set([`http://127.0.0.1:${PORT}`, `http://localhost:${PORT}`]);
  return allowed.has(origin);
}

const server = createServer(async (req, res) => {
  const url = new URL(req.url, `http://${req.headers.host || `127.0.0.1:${PORT}`}`);
  const pathname = url.pathname;
  try {
    if (req.method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
      if (!(await serveStatic(res, '/'))) { res.writeHead(404); res.end('Not found'); }
      return;
    }
    if (req.method === 'GET' && STATIC[pathname]) {
      if (!(await serveStatic(res, pathname))) { res.writeHead(404); res.end('Not found'); }
      return;
    }
    if (req.method === 'GET' && pathname === '/api/session') {
      const session = await loadSession();
      if (!session) return sendJson(res, 200, { authenticated: false, issuer: ISSUER, mcpUrl: MCP_URL });
      return sendJson(res, 200, {
        authenticated: true,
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
    if (req.method === 'GET' && pathname === '/api/login') {
      const target = await beginLogin();
      return sendRedirect(res, target);
    }
    if (req.method === 'GET' && pathname === '/callback') {
      const error = url.searchParams.get('error');
      if (error) {
        const desc = url.searchParams.get('error_description') || error;
        return sendRedirect(res, `/?login_error=${encodeURIComponent(desc)}`);
      }
      const code = url.searchParams.get('code') || '';
      const state = url.searchParams.get('state') || '';
      if (!code || !state) return sendRedirect(res, '/?login_error=' + encodeURIComponent('登录回调缺少必要参数'));
      try {
        await finishLogin(code, state);
        return sendRedirect(res, '/?welcome=1');
      } catch (err) {
        const msg = err instanceof HttpError ? err.message : '登录失败，请重试';
        return sendRedirect(res, `/?login_error=${encodeURIComponent(msg)}`);
      }
    }
    if (req.method === 'POST' && pathname === '/api/logout') {
      if (!checkOrigin(req)) return sendJson(res, 403, { ok: false, error: 'forbidden' });
      await clearSession();
      return sendJson(res, 200, { ok: true });
    }
    if (req.method === 'POST' && pathname === '/api/mcp') {
      if (!checkOrigin(req)) return sendJson(res, 403, { ok: false, error: 'forbidden' });
      let body;
      try { body = JSON.parse(await readBody(req)); } catch { return sendJson(res, 400, { ok: false, error: 'invalid_json' }); }
      const method = typeof body?.method === 'string' ? body.method : '';
      if (!method) return sendJson(res, 400, { ok: false, error: 'missing_method' });
      const params = body.params && typeof body.params === 'object' ? body.params : {};
      try {
        const result = await mcpRequest(method, params);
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

server.listen(PORT, HOST, () => {
  console.log(`Meadeo Client running at http://${HOST}:${PORT}`);
  console.log(`Data dir: ${DATA_DIR}`);
});
