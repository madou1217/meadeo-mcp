// Federated login providers (built-in Google, GitHub, Linux.do, Telegram and generic OIDC/OAuth2).
import { createHash, createPublicKey, randomBytes, verify as cryptoVerify } from 'node:crypto';
import { setDefaultAutoSelectFamily } from 'node:net';

// Node happy-eyeballs can stall on hosts that advertise unreachable IPv6 (Telegram).
setDefaultAutoSelectFamily(false);

export class FederationError extends Error {
  constructor(code, message = code) {
    super(message);
    this.code = code;
  }
}

const BUILTINS = {
  google: {
    type: 'oidc', label: 'Google', profileKind: 'userinfo',
    authorizeUrl: 'https://accounts.google.com/o/oauth2/v2/auth',
    tokenUrl: 'https://oauth2.googleapis.com/token',
    userinfoUrl: 'https://openidconnect.googleapis.com/v1/userinfo',
    issuer: 'https://accounts.google.com', scopes: ['openid', 'email', 'profile'],
    pkce: true, tokenAuth: 'post', useNonce: true,
  },
  github: {
    type: 'oauth2', label: 'GitHub', profileKind: 'github',
    authorizeUrl: 'https://github.com/login/oauth/authorize',
    tokenUrl: 'https://github.com/login/oauth/access_token',
    userApi: 'https://api.github.com/user', emailApi: 'https://api.github.com/user/emails',
    scopes: ['read:user', 'user:email'], pkce: false, tokenAuth: 'post', useNonce: false,
  },
  linuxdo: {
    type: 'oauth2', label: 'Linux.do', profileKind: 'linuxdo',
    authorizeUrl: 'https://connect.linux.do/oauth2/authorize',
    tokenUrl: 'https://connect.linux.do/oauth2/token',
    userApi: 'https://connect.linux.do/api/user',
    scopes: ['user'], pkce: false, tokenAuth: 'post', useNonce: false,
  },
  telegram: {
    type: 'oidc', label: 'Telegram', profileKind: 'idtoken',
    authorizeUrl: 'https://oauth.telegram.org/auth',
    tokenUrl: 'https://oauth.telegram.org/token',
    jwksUrl: 'https://oauth.telegram.org/.well-known/jwks.json',
    issuer: 'https://oauth.telegram.org', scopes: ['openid', 'profile'],
    pkce: true, tokenAuth: 'basic', useNonce: false,
  },
};

const isObject = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const nonEmpty = (v, max = 512) => typeof v === 'string' && v.trim() === v && v.length > 0 && v.length <= max;
const token = bytes => randomBytes(bytes).toString('base64url');
const challengeOf = verifier => createHash('sha256').update(verifier).digest('base64url');

function safeHttpUrl(value, field, loopbackAllowed = true) {
  if (!nonEmpty(value, 2048)) throw Error('Invalid federation provider ' + field);
  let url;
  try { url = new URL(value); } catch { throw Error('Invalid federation provider ' + field); }
  if (url.username || url.password) throw Error('Invalid federation provider ' + field);
  if (url.protocol === 'https:') return value;
  if (loopbackAllowed && url.protocol === 'http:' &&
      ['127.0.0.1', 'localhost', '::1', '[::1]'].includes(url.hostname)) return value;
  throw Error('Invalid federation provider ' + field);
}

function normalizeProvider(name, raw, issuerOrigin) {
  const preset = BUILTINS[name] || {};
  const merged = { ...preset, ...raw, name };
  if (merged.enabled === false) return null;
  const effectiveType = raw.type || preset.type || 'oidc';
  if (!['oidc', 'oauth2'].includes(effectiveType)) throw Error('Invalid federation provider type: ' + name);
  const clientId = raw.clientId;
  const clientSecret = raw.clientSecret;
  const configured = nonEmpty(clientId) && nonEmpty(clientSecret);
  if (!configured) {
    if (raw.enabled === true) throw Error('Federation provider ' + name + ' requires clientId and clientSecret');
    return null;
  }
  const provider = {
    name,
    type: effectiveType,
    label: nonEmpty(raw.label, 40) ? raw.label : (preset.label || name),
    profileKind: raw.profileKind || preset.profileKind || (effectiveType === 'oidc'
      ? ((raw.userinfoUrl || preset.userinfoUrl) ? 'userinfo' : 'idtoken') : 'generic-oauth2'),
    clientId,
    clientSecret,
    authorizeUrl: raw.authorizeUrl || preset.authorizeUrl || null,
    tokenUrl: raw.tokenUrl || preset.tokenUrl || null,
    userinfoUrl: raw.userinfoUrl || preset.userinfoUrl || null,
    userApi: raw.userApi || preset.userApi || null,
    emailApi: raw.emailApi || preset.emailApi || null,
    jwksUrl: raw.jwksUrl || preset.jwksUrl || null,
    discoveryUrl: raw.discoveryUrl || preset.discoveryUrl || null,
    issuer: raw.issuer || preset.issuer || null,
    scopes: Array.isArray(raw.scopes) ? raw.scopes : (preset.scopes || (effectiveType === 'oidc' ? ['openid', 'profile', 'email'] : [])),
    pkce: raw.pkce !== undefined ? Boolean(raw.pkce) : (preset.pkce !== undefined ? preset.pkce : effectiveType === 'oidc'),
    tokenAuth: raw.tokenAuth || preset.tokenAuth || 'post',
    useNonce: raw.useNonce !== undefined ? Boolean(raw.useNonce) : (preset.useNonce !== undefined ? preset.useNonce : effectiveType === 'oidc' && (raw.profileKind || preset.profileKind) !== 'idtoken'),
    refreshCache: new Map(),
  };
  if (!Array.isArray(provider.scopes) || !provider.scopes.every(s => nonEmpty(s, 80))) throw Error('Invalid federation provider scopes: ' + name);
  if (provider.profileKind === 'generic-oauth2' && !provider.userApi) {
    // Custom generic OAuth2 providers use userApi or profileKind; keep explicit fields.
    throw Error('Federation provider ' + name + ' requires userApi or a built-in profileKind');
  }
  for (const field of ['authorizeUrl', 'tokenUrl', 'userinfoUrl', 'userApi', 'emailApi', 'jwksUrl', 'discoveryUrl']) {
    if (provider[field]) provider[field] = safeHttpUrl(provider[field], field);
  }
  if (!provider.authorizeUrl && !provider.discoveryUrl) throw Error('Federation provider ' + name + ' requires authorizeUrl or discoveryUrl');
  if (!provider.tokenUrl && !provider.discoveryUrl) throw Error('Federation provider ' + name + ' requires tokenUrl or discoveryUrl');
  if (provider.profileKind === 'userinfo' && !provider.userinfoUrl && !provider.discoveryUrl) throw Error('Federation provider ' + name + ' requires userinfoUrl or discoveryUrl');
  if (provider.profileKind === 'idtoken' && !provider.jwksUrl && !provider.discoveryUrl) throw Error('Federation provider ' + name + ' requires jwksUrl or discoveryUrl');
  if (!nonEmpty(provider.issuer, 2048)) provider.issuer = null;
  else safeHttpUrl(provider.issuer, 'issuer');
  provider.redirectUri = issuerOrigin + '/auth/federation/' + encodeURIComponent(name) + '/callback';
  return provider;
}

export function buildFederation(cfg) {
  const raw = cfg.federation;
  if (raw === undefined) {
    return { providers: new Map(), list: [], policy: { autoProvision: true, linkVerifiedEmail: true, defaultClients: ['meadeo-rpc'] } };
  }
  if (!isObject(raw)) throw Error('Invalid federation configuration');
  if (Object.keys(raw).some(k => !['providers', 'autoProvision', 'linkVerifiedEmail', 'defaultClients'].includes(k)))
    throw Error('Invalid federation configuration');
  if (!isObject(raw.providers)) throw Error('Invalid federation providers');
  const providers = new Map();
  for (const [name, value] of Object.entries(raw.providers)) {
    if (!/^[a-z0-9][a-z0-9_-]{0,31}$/.test(name)) throw Error('Invalid federation provider name');
    if (!isObject(value)) throw Error('Invalid federation provider ' + name);
    const provider = normalizeProvider(name, value, cfg.issuer);
    if (provider) providers.set(name, provider);
  }
  const order = ['google', 'github', 'linuxdo', 'telegram'];
  const list = [...providers.values()]
    .sort((a, b) => {
      const ai = order.indexOf(a.name), bi = order.indexOf(b.name);
      return (ai < 0 ? 99 : ai) - (bi < 0 ? 99 : bi) || a.name.localeCompare(b.name);
    })
    .map(p => ({ name: p.name, label: p.label, icon: p.name }));
  return {
    providers,
    list,
    policy: {
      autoProvision: raw.autoProvision !== false,
      linkVerifiedEmail: raw.linkVerifiedEmail !== false,
      defaultClients: Array.isArray(raw.defaultClients) && raw.defaultClients.length ? raw.defaultClients : ['meadeo-rpc'],
    },
  };
}

async function fetchJson(url, options = {}, timeoutMs = 15000) {
  const response = await fetch(url, {
    ...options,
    signal: AbortSignal.timeout(timeoutMs),
    headers: { Accept: 'application/json', 'User-Agent': 'MeadeoMCP/0.2', ...(options.headers || {}) },
  });
  const text = await response.text();
  let body = null;
  try { body = text ? JSON.parse(text) : null; } catch {}
  if (!response.ok || !body || body.error) {
    const err = new FederationError('provider_http_error');
    err.providerStatus = response.status;
    err.providerCode = body && typeof body.error === 'string' ? body.error.slice(0, 80) : null;
    throw err;
  }
  return body;
}

async function resolveEndpoints(provider) {
  if (provider.discoveryUrl && (!provider.authorizeUrl || !provider.tokenUrl || !provider.userinfoUrl || !provider.jwksUrl || !provider.issuer)) {
    if (!provider.refreshCache.has('discovery')) {
      let metadata;
      try { metadata = await fetchJson(provider.discoveryUrl); }
      catch { throw new FederationError('provider_discovery_failed'); }
      provider.refreshCache.set('discovery', metadata);
    }
    const m = provider.refreshCache.get('discovery');
    provider.authorizeUrl ||= m.authorization_endpoint;
    provider.tokenUrl ||= m.token_endpoint;
    provider.userinfoUrl ||= m.userinfo_endpoint || null;
    provider.jwksUrl ||= m.jwks_uri || null;
    provider.issuer ||= m.issuer || null;
    if (!provider.authorizeUrl || !provider.tokenUrl) throw new FederationError('provider_discovery_failed');
    safeHttpUrl(provider.authorizeUrl, 'authorization_endpoint');
    safeHttpUrl(provider.tokenUrl, 'token_endpoint');
  }
}

function basicAuth(id, secret) {
  return 'Basic ' + Buffer.from(id + ':' + secret).toString('base64');
}

async function exchangeCode(provider, code, stateRow) {
  const body = new URLSearchParams({
    grant_type: 'authorization_code',
    code,
    redirect_uri: provider.redirectUri,
  });
  const headers = { 'Content-Type': 'application/x-www-form-urlencoded' };
  if (provider.tokenAuth === 'basic') {
    headers.Authorization = basicAuth(provider.clientId, provider.clientSecret);
    body.set('client_id', provider.clientId);
  } else {
    body.set('client_id', provider.clientId);
    body.set('client_secret', provider.clientSecret);
  }
  if (stateRow.code_verifier) body.set('code_verifier', stateRow.code_verifier);
  let result;
  try {
    result = await fetchJson(provider.tokenUrl, { method: 'POST', headers, body });
  } catch (err) {
    console.error(JSON.stringify({event: 'federation.token_exchange_failed', provider: provider.name,
      status: err?.providerStatus || null, code: err?.providerCode || err?.code || null}));
    throw new FederationError('token_failed');
  }
  if (!result.access_token && !result.id_token) throw new FederationError('token_failed');
  return result;
}

function boolClaim(value) {
  return value === true || value === 'true' || value === 1 || value === '1';
}

async function jwksFor(provider) {
  const url = provider.jwksUrl;
  if (!url) throw new FederationError('provider_keys_missing');
  const key = 'jwks:' + url;
  const cached = provider.refreshCache.get(key);
  if (cached && cached.expires > Date.now()) return cached.keys;
  let data;
  try { data = await fetchJson(url); } catch { throw new FederationError('provider_keys_failed'); }
  if (!Array.isArray(data.keys) || !data.keys.length) throw new FederationError('provider_keys_failed');
  provider.refreshCache.set(key, { keys: data.keys, expires: Date.now() + 3600_000 });
  return data.keys;
}

async function verifyIdToken(provider, idToken, expectedNonce) {
  if (typeof idToken !== 'string') throw new FederationError('id_token_missing');
  const parts = idToken.split('.');
  if (parts.length !== 3) throw new FederationError('id_token_invalid');
  let header, payload;
  try {
    header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
    payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
  } catch { throw new FederationError('id_token_invalid'); }
  const alg = header?.alg;
  if (!['RS256', 'RS384', 'RS512', 'ES256', 'ES384', 'ES512', 'EdDSA'].includes(alg)) throw new FederationError('id_token_invalid');
  const keys = await jwksFor(provider);
  const candidates = keys.filter(k => (!k.use || k.use === 'sig') && (!k.alg || k.alg === alg) && (!header.kid || k.kid === header.kid));
  const signingInput = Buffer.from(parts[0] + '.' + parts[1]);
  const signature = Buffer.from(parts[2], 'base64url');
  let ok = false;
  for (const jwk of candidates) {
    try {
      const publicKey = createPublicKey({ key: jwk, format: 'jwk' });
      if (alg === 'EdDSA') ok = cryptoVerify(null, signingInput, publicKey, signature);
      else if (alg.startsWith('RS')) {
        const map = { RS256: 'RSA-SHA256', RS384: 'RSA-SHA384', RS512: 'RSA-SHA512' };
        ok = cryptoVerify(map[alg], signingInput, publicKey, signature);
      } else {
        const map = { ES256: 'sha256', ES384: 'sha384', ES512: 'sha512' };
        ok = cryptoVerify(map[alg], signingInput, publicKey, { key: publicKey, dsaEncoding: 'ieee-p1363' }, signature);
        if (!ok) {
          try { ok = cryptoVerify(map[alg], signingInput, publicKey, signature); } catch { ok = false; }
        }
      }
      if (ok) break;
    } catch { /* try next key */ }
  }
  if (!ok) throw new FederationError('id_token_invalid');
  const now = Math.floor(Date.now() / 1000);
  if (provider.issuer && payload.iss !== provider.issuer) throw new FederationError('id_token_issuer_mismatch');
  const aud = payload.aud;
  if (!(aud === provider.clientId || (Array.isArray(aud) && aud.includes(provider.clientId)))) throw new FederationError('id_token_audience_mismatch');
  if (typeof payload.exp !== 'number' || payload.exp + 60 < now) throw new FederationError('id_token_expired');
  if (typeof payload.nbf === 'number' && payload.nbf - 60 > now) throw new FederationError('id_token_not_yet_valid');
  if (expectedNonce && payload.nonce !== undefined && payload.nonce !== expectedNonce) throw new FederationError('id_token_nonce_mismatch');
  if (expectedNonce && provider.useNonce && payload.nonce !== expectedNonce) throw new FederationError('id_token_nonce_mismatch');
  return payload;
}

function profileFromClaims(claims) {
  return {
    providerSubject: String(claims.sub || claims.id || ''),
    username: claims.preferred_username || claims.username || '',
    displayName: claims.name || claims.preferred_username || claims.username || '',
    email: typeof claims.email === 'string' ? claims.email : '',
    emailVerified: boolClaim(claims.email_verified),
    avatar: typeof claims.picture === 'string' ? claims.picture : '',
  };
}

async function fetchProfile(provider, token, stateRow) {
  if (provider.profileKind === 'telegram' || provider.profileKind === 'idtoken') {
    const claims = await verifyIdToken(provider, token.id_token, stateRow.nonce);
    const profile = profileFromClaims(claims);
    if (provider.name === 'telegram' && !profile.username && claims.id !== undefined) profile.username = 'tg_' + String(claims.id);
    if (!profile.providerSubject) throw new FederationError('profile_failed');
    return profile;
  }
  if (provider.profileKind === 'github') {
    const auth = { Authorization: 'Bearer ' + token.access_token, Accept: 'application/vnd.github+json' };
    let user;
    try { user = await fetchJson(provider.userApi, { headers: auth }); } catch { throw new FederationError('profile_failed'); }
    let email = typeof user.email === 'string' ? user.email : '';
    let emailVerified = false;
    if (!email && provider.emailApi) {
      try {
        const emails = await fetchJson(provider.emailApi, { headers: auth });
        if (Array.isArray(emails)) {
          const primary = emails.find(e => e && e.primary && e.verified) || emails.find(e => e && e.verified);
          if (primary && typeof primary.email === 'string') { email = primary.email; emailVerified = true; }
        }
      } catch { /* email optional */ }
    } else if (email && provider.emailApi) {
      try {
        const emails = await fetchJson(provider.emailApi, { headers: auth });
        if (Array.isArray(emails)) emailVerified = emails.some(e => e && e.email === email && e.verified);
      } catch { /* email verification optional */ }
    }
    if (user.id === undefined || user.id === null) throw new FederationError('profile_failed');
    return {
      providerSubject: String(user.id),
      username: typeof user.login === 'string' ? user.login : '',
      displayName: typeof user.name === 'string' && user.name ? user.name : (typeof user.login === 'string' ? user.login : ''),
      email, emailVerified,
      avatar: typeof user.avatar_url === 'string' ? user.avatar_url : '',
    };
  }
  if (provider.profileKind === 'linuxdo') {
    let user;
    try { user = await fetchJson(provider.userApi, { headers: { Authorization: 'Bearer ' + token.access_token } }); }
    catch { throw new FederationError('profile_failed'); }
    if (user.active === false || user.silenced === true) throw new FederationError('account_disabled');
    let avatar = typeof user.avatar_template === 'string' ? user.avatar_template.replace('{size}', '120') : '';
    if (avatar.startsWith('/')) avatar = 'https://linux.do' + avatar;
    const username = typeof user.username === 'string' ? user.username : '';
    const displayName = typeof user.name === 'string' && user.name ? user.name : username;
    const id = user.id !== undefined && user.id !== null ? user.id : username;
    if (id === undefined || id === null || id === '') throw new FederationError('profile_failed');
    return {
      providerSubject: String(id),
      username,
      displayName,
      email: typeof user.email === 'string' ? user.email : '',
      emailVerified: false,
      avatar,
    };
  }
  if (provider.profileKind === 'generic-oauth2') {
    let user;
    try { user = await fetchJson(provider.userApi, { headers: { Authorization: 'Bearer ' + token.access_token } }); }
    catch { throw new FederationError('profile_failed'); }
    const get = (path, fallback) => {
      if (!path) return undefined;
      return path.split('.').reduce((obj, key) => (obj && typeof obj === 'object' ? obj[key] : undefined), user) ?? fallback;
    };
    const id = get(provider.subField || 'id') ?? get('sub');
    if (id === undefined || id === null || id === '') throw new FederationError('profile_failed');
    return {
      providerSubject: String(id),
      username: String(get(provider.usernameField || 'username', '') || ''),
      displayName: String(get(provider.nameField || 'name', '') || ''),
      email: String(get(provider.emailField || 'email', '') || ''),
      emailVerified: boolClaim(get(provider.emailVerifiedField || 'email_verified', false)),
      avatar: String(get(provider.avatarField || 'avatar_url', '') || ''),
    };
  }
  // Generic OpenID Connect userinfo endpoint.
  if (!token.access_token) throw new FederationError('token_failed');
  let claims;
  try {
    claims = await fetchJson(provider.userinfoUrl, { headers: { Authorization: 'Bearer ' + token.access_token } });
  } catch { throw new FederationError('profile_failed'); }
  const profile = profileFromClaims(claims);
  if (!profile.providerSubject) throw new FederationError('profile_failed');
  return profile;
}

export async function startFederation(federation, providerName, interactionUid, store) {
  const provider = federation.providers.get(providerName);
  if (!provider) throw new FederationError('provider_unknown');
  await resolveEndpoints(provider);
  const state = token(32);
  const verifier = provider.pkce ? token(48) : null;
  const nonce = provider.useNonce ? token(24) : null;
  const url = new URL(provider.authorizeUrl);
  url.searchParams.set('response_type', 'code');
  url.searchParams.set('client_id', provider.clientId);
  url.searchParams.set('redirect_uri', provider.redirectUri);
  if (provider.scopes.length) url.searchParams.set('scope', provider.scopes.join(' '));
  url.searchParams.set('state', state);
  if (verifier) {
    url.searchParams.set('code_challenge', challengeOf(verifier));
    url.searchParams.set('code_challenge_method', 'S256');
  }
  if (nonce) url.searchParams.set('nonce', nonce);
  store.saveFederationState({ state, provider: providerName, interactionUid, codeVerifier: verifier, nonce, ttlSeconds: 600 });
  return { location: url.toString(), state };
}

export async function completeFederation(federation, providerName, params, cookieState, store) {
  const provider = federation.providers.get(providerName);
  if (!provider) throw new FederationError('provider_unknown');
  const state = params.get('state') || '';
  if (!state || !cookieState || state !== cookieState) throw new FederationError('state_mismatch');
  const pending = store.takeFederationState(state, providerName);
  if (!pending) throw new FederationError('state_expired');
  const fail = code => {
    const err = new FederationError(code);
    err.interactionUid = pending.interaction_uid;
    return err;
  };
  if (params.get('error')) throw fail(params.get('error') === 'access_denied' ? 'provider_denied' : 'provider_error');
  const code = params.get('code');
  if (!code) throw fail('provider_error');
  await resolveEndpoints(provider);
  let tokenResponse;
  try { tokenResponse = await exchangeCode(provider, code, pending); }
  catch { throw fail('token_failed'); }
  let profile;
  try { profile = await fetchProfile(provider, tokenResponse, pending); }
  catch (err) {
    if (err instanceof FederationError) throw fail(err.code || 'profile_failed');
    throw fail('profile_failed');
  }
  let result;
  try {
    result = store.linkOrProvision(providerName, profile, {
      autoProvision: federation.policy.autoProvision,
      linkVerifiedEmail: federation.policy.linkVerifiedEmail,
      defaultClients: federation.policy.defaultClients,
    });
  } catch (err) {
    throw fail(err?.code || 'account_failed');
  }
  const ticket = store.createTicket(result.account.subject, pending.interaction_uid, 120);
  return {
    interactionUid: pending.interaction_uid,
    ticket,
    account: result.account,
    created: result.created,
    linked: result.linked,
    provider: providerName,
  };
}

export function federationErrorText(code) {
  switch (code) {
    case 'provider_denied': return 'Sign-in was cancelled.';
    case 'provider_error': return 'The sign-in provider returned an error. Please try again.';
    case 'state_mismatch':
    case 'state_expired': return 'The sign-in session expired. Please try again.';
    case 'registration_closed': return 'This identity is not linked to a Meadeo account.';
    case 'account_disabled': return 'This account is disabled.';
    case 'identity_conflict': return 'This identity is already linked to another account.';
    case 'provider_unknown': return 'This sign-in provider is not configured.';
    case 'token_failed':
    case 'profile_failed':
    case 'provider_discovery_failed':
    case 'provider_keys_failed':
    case 'provider_http_error': return 'Could not verify the sign-in with the provider. Please try again.';
    default: return 'Sign-in could not be completed. Please try again.';
  }
}

export function parseFederationCookie(header) {
  if (typeof header !== 'string') return null;
  for (const part of header.split(';')) {
    const [rawKey, ...rest] = part.trim().split('=');
    if (rawKey === 'meadeo_fed') return rest.join('=') || null;
  }
  return null;
}
