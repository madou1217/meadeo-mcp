// Persistent accounts, linked external identities and login handoff tickets.
import { randomBytes, randomUUID } from 'node:crypto';

export class AccountError extends Error {
  constructor(code, message = code) {
    super(message);
    this.code = code;
  }
}

const nowIso = () => new Date().toISOString();
const publicProfile = (row) => row ? ({
  subject: row.subject,
  username: row.username,
  displayName: row.display_name || row.username,
  email: row.email || '',
  avatar: row.avatar || '',
  clients: JSON.parse(row.clients || '[]'),
  passwordSalt: row.password_salt || null,
  passwordHash: row.password_hash || null,
  source: row.source || 'local',
  disabled: Boolean(row.disabled),
}) : null;

function cleanText(value, limit) {
  if (typeof value !== 'string') return '';
  return value.replace(/[\u0000-\u001f\u007f]/g, '').trim().slice(0, limit);
}

function cleanAvatar(value) {
  const v = cleanText(value, 512);
  return /^https?:\/\//.test(v) ? v : '';
}

function normalizeUsername(raw, provider, providerSubject) {
  let base = typeof raw === 'string' ? raw.normalize('NFKD').replace(/[\u0300-\u036f]/g, '') : '';
  base = base.toLowerCase().replace(/[^a-z0-9_-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 28);
  if (!/^[a-z]/.test(base)) base = ('u-' + base.replace(/^-+/, '')).slice(0, 28);
  if (!/^[a-z][a-z0-9_-]{1,31}$/.test(base)) base = 'user';
  return base;
}

export function createAccountStore(db, configAccounts = [], options = {}) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS accounts (
      subject TEXT PRIMARY KEY,
      username TEXT NOT NULL UNIQUE COLLATE NOCASE,
      display_name TEXT NOT NULL DEFAULT '',
      email TEXT NOT NULL DEFAULT '',
      avatar TEXT NOT NULL DEFAULT '',
      clients TEXT NOT NULL,
      password_salt TEXT,
      password_hash TEXT,
      source TEXT NOT NULL DEFAULT 'local',
      disabled INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS accounts_email ON accounts(email);
    CREATE TABLE IF NOT EXISTS account_identities (
      provider TEXT NOT NULL,
      provider_subject TEXT NOT NULL,
      subject TEXT NOT NULL,
      created_at TEXT NOT NULL,
      PRIMARY KEY (provider, provider_subject)
    );
    CREATE INDEX IF NOT EXISTS account_identities_subject ON account_identities(subject);
    CREATE TABLE IF NOT EXISTS federation_states (
      state TEXT PRIMARY KEY,
      provider TEXT NOT NULL,
      interaction_uid TEXT NOT NULL,
      code_verifier TEXT,
      nonce TEXT,
      created_at INTEGER NOT NULL,
      expires_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS federation_tickets (
      ticket TEXT PRIMARY KEY,
      subject TEXT NOT NULL,
      interaction_uid TEXT NOT NULL,
      expires_at INTEGER NOT NULL
    );
  `);

  const insertConfig = db.prepare(`
    INSERT INTO accounts(subject, username, display_name, email, avatar, clients, password_salt, password_hash, source, disabled, created_at, updated_at)
    VALUES(?,?,?,?,?,?,?,?,'config',0,?,?)
    ON CONFLICT(subject) DO UPDATE SET
      username=excluded.username,
      display_name=CASE WHEN accounts.display_name='' OR accounts.display_name=accounts.username
                        THEN excluded.display_name ELSE accounts.display_name END,
      clients=excluded.clients,
      password_salt=excluded.password_salt,
      password_hash=excluded.password_hash,
      source='config',
      disabled=0,
      updated_at=excluded.updated_at
  `);
  const syncConfig = () => {
    const ts = nowIso();
    db.exec('BEGIN IMMEDIATE');
    try {
      for (const a of configAccounts) {
        if (!a || typeof a.subject !== 'string') continue;
        insertConfig.run(a.subject, a.username, a.username, '', '', JSON.stringify(a.clients || []),
          a.salt || null, a.hash || null, ts, ts);
      }
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
  };
  syncConfig();

  const getStmt = db.prepare('SELECT * FROM accounts WHERE subject=?');
  const get = subject => publicProfile(getStmt.get(subject));
  const getActive = subject => {
    const account = get(subject);
    return account && !account.disabled ? account : null;
  };
  const findByUsername = username => {
    if (typeof username !== 'string' || !username) return null;
    const row = db.prepare('SELECT * FROM accounts WHERE username=?').get(username)
      || db.prepare('SELECT * FROM accounts WHERE username=? COLLATE NOCASE').get(username);
    return publicProfile(row);
  };
  const findByEmail = email => {
    if (typeof email !== 'string' || !email) return null;
    return publicProfile(db.prepare('SELECT * FROM accounts WHERE lower(email)=lower(?) AND disabled=0 ORDER BY created_at LIMIT 1').get(email));
  };
  const list = () => db.prepare('SELECT * FROM accounts ORDER BY created_at, username').all().map(publicProfile);
  const updateProfile = (subject, patch = {}) => {
    const account = get(subject);
    if (!account) return null;
    const displayName = cleanText(patch.displayName, 80) || account.displayName;
    const email = cleanText(patch.email, 254) || account.email;
    const avatar = cleanAvatar(patch.avatar) || account.avatar;
    db.prepare('UPDATE accounts SET display_name=?, email=?, avatar=?, updated_at=? WHERE subject=?')
      .run(displayName, email, avatar, nowIso(), subject);
    return get(subject);
  };
  const findIdentity = (provider, providerSubject) =>
    db.prepare('SELECT * FROM account_identities WHERE provider=? AND provider_subject=?').get(provider, providerSubject) || null;
  const linkIdentity = (provider, providerSubject, subject) => {
    const existing = findIdentity(provider, providerSubject);
    if (existing) {
      if (existing.subject !== subject) throw new AccountError('identity_conflict');
      return existing;
    }
    db.prepare('INSERT INTO account_identities(provider, provider_subject, subject, created_at) VALUES(?,?,?,?)')
      .run(provider, providerSubject, subject, nowIso());
    return findIdentity(provider, providerSubject);
  };
  const uniqueUsername = base => {
    let candidate = base;
    for (let i = 2; i <= 999; i += 1) {
      if (!db.prepare('SELECT 1 FROM accounts WHERE username=? COLLATE NOCASE').get(candidate)) return candidate;
      candidate = (base.slice(0, 26) + '-' + i).slice(0, 32);
    }
    return base.slice(0, 20) + '-' + randomBytes(4).toString('hex');
  };

  const linkOrProvision = (provider, profile, policy = {}) => {
    const providerSubject = cleanText(profile.providerSubject, 255);
    if (!providerSubject) throw new AccountError('invalid_profile');
    const existingIdentity = findIdentity(provider, providerSubject);
    if (existingIdentity) {
      const account = get(existingIdentity.subject);
      if (!account) throw new AccountError('account_missing');
      if (account.disabled) throw new AccountError('account_disabled');
      const updated = updateProfile(account.subject, {
        displayName: profile.displayName || account.displayName,
        email: profile.emailVerified && profile.email ? profile.email : account.email,
        avatar: profile.avatar || account.avatar,
      });
      return { account: updated, created: false, linked: false };
    }
    if (policy.linkVerifiedEmail !== false && profile.emailVerified && profile.email) {
      const match = findByEmail(profile.email);
      if (match) {
        linkIdentity(provider, providerSubject, match.subject);
        const updated = updateProfile(match.subject, {
          displayName: profile.displayName || match.displayName,
          email: profile.email,
          avatar: profile.avatar || match.avatar,
        });
        return { account: updated, created: false, linked: true };
      }
    }
    if (policy.autoProvision === false) throw new AccountError('registration_closed');
    const clients = Array.isArray(policy.defaultClients) && policy.defaultClients.length
      ? policy.defaultClients : ['meadeo-rpc'];
    const base = normalizeUsername(profile.username || (profile.email ? profile.email.split('@')[0] : '') || provider,
      provider, providerSubject);
    const username = uniqueUsername(base);
    const subject = randomUUID();
    const ts = nowIso();
    const displayName = cleanText(profile.displayName, 80) || username;
    const email = cleanText(profile.email, 254);
    const avatar = cleanAvatar(profile.avatar);
    db.exec('BEGIN IMMEDIATE');
    try {
      db.prepare(`INSERT INTO accounts(subject, username, display_name, email, avatar, clients, password_salt, password_hash, source, disabled, created_at, updated_at)
        VALUES(?,?,?,?,?,?,NULL,NULL,'federated',0,?,?)`)
        .run(subject, username, displayName, email, avatar, JSON.stringify(clients), ts, ts);
      db.prepare('INSERT INTO account_identities(provider, provider_subject, subject, created_at) VALUES(?,?,?,?)')
        .run(provider, providerSubject, subject, ts);
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
    return { account: get(subject), created: true, linked: false };
  };

  const saveFederationState = ({ state, provider, interactionUid, codeVerifier = null, nonce = null, ttlSeconds = 600 }) => {
    const now = Math.floor(Date.now() / 1000);
    db.prepare('INSERT OR REPLACE INTO federation_states(state, provider, interaction_uid, code_verifier, nonce, created_at, expires_at) VALUES(?,?,?,?,?,?,?)')
      .run(state, provider, interactionUid, codeVerifier, nonce, now, now + ttlSeconds);
  };
  const takeFederationState = (state, provider) => {
    if (typeof state !== 'string' || !state) return null;
    const now = Math.floor(Date.now() / 1000);
    const row = db.prepare('SELECT * FROM federation_states WHERE state=? AND provider=?').get(state, provider);
    if (!row) return null;
    db.prepare('DELETE FROM federation_states WHERE state=?').run(state);
    if (row.expires_at <= now) return null;
    return row;
  };
  const createTicket = (subject, interactionUid, ttlSeconds = 120) => {
    const ticket = randomBytes(32).toString('base64url');
    const now = Math.floor(Date.now() / 1000);
    db.prepare('DELETE FROM federation_tickets WHERE expires_at <= ?').run(now);
    db.prepare('INSERT INTO federation_tickets(ticket, subject, interaction_uid, expires_at) VALUES(?,?,?,?)')
      .run(ticket, subject, interactionUid, now + ttlSeconds);
    return ticket;
  };
  const consumeTicket = (ticket, interactionUid) => {
    if (typeof ticket !== 'string' || !ticket) return null;
    const now = Math.floor(Date.now() / 1000);
    const row = db.prepare('SELECT * FROM federation_tickets WHERE ticket=? AND interaction_uid=?').get(ticket, interactionUid);
    if (!row) return null;
    db.prepare('DELETE FROM federation_tickets WHERE ticket=?').run(ticket);
    if (row.expires_at <= now) return null;
    return row.subject;
  };
  const identityProvidersFor = subject =>
    db.prepare('SELECT provider FROM account_identities WHERE subject=? ORDER BY provider').all(subject).map(r => r.provider);
  const cleanup = () => {
    const now = Math.floor(Date.now() / 1000);
    db.prepare('DELETE FROM federation_states WHERE expires_at <= ?').run(now);
    db.prepare('DELETE FROM federation_tickets WHERE expires_at <= ?').run(now);
  };

  return {
    db, get, getActive, findByUsername, findByEmail, list, updateProfile,
    findIdentity, linkIdentity, linkOrProvision, identityProvidersFor,
    saveFederationState, takeFederationState, createTicket, consumeTicket, cleanup,
    syncConfig, options,
  };
}
