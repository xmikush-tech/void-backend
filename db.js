// ─── db.js ── SQLite database layer for Void ───
// *the sqlite file sits quiet on disk, holding every key like a lockbox under the floorboards*

const Database = require('better-sqlite3');
const path = require('path');
const crypto = require('crypto');
// Using native crypto for hashing — no bcryptjs dependency needed


// Use persistent volume on Railway (/data), fallback to local dir for dev
const DB_DIR = process.env.RAILWAY_ENVIRONMENT ? '/data' : __dirname;
const DB_PATH = path.join(DB_DIR, 'void.db');
const db = new Database(DB_PATH);

// WAL mode for concurrent reads
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');

// ─── SCHEMA ───
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT    UNIQUE NOT NULL,
    email         TEXT    UNIQUE NOT NULL,
    password_hash TEXT    NOT NULL,
    license_key   TEXT    UNIQUE NOT NULL,
    hwid          TEXT    DEFAULT NULL,
    hwid_resets   INTEGER DEFAULT 0,
    plan          TEXT    DEFAULT 'none',
    expires_at    TEXT    DEFAULT NULL,
    status        TEXT    DEFAULT 'active',
    created_at    TEXT    DEFAULT (datetime('now')),
    updated_at    TEXT    DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS payments (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id       INTEGER REFERENCES users(id),
    sellix_order  TEXT    UNIQUE,
    amount        REAL,
    currency      TEXT    DEFAULT 'USD',
    plan          TEXT,
    status        TEXT    DEFAULT 'completed',
    created_at    TEXT    DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS auth_logs (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id       INTEGER REFERENCES users(id),
    ip            TEXT,
    hwid          TEXT,
    action        TEXT,    -- login | hwid_bind | hwid_reset | launch
    success       INTEGER DEFAULT 1,
    created_at    TEXT    DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS licenses (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id       INTEGER NOT NULL REFERENCES users(id),
    license_key   TEXT    UNIQUE NOT NULL,
    plan          TEXT    DEFAULT 'none',
    expires_at    TEXT    DEFAULT NULL,
    created_at    TEXT    DEFAULT (datetime('now'))
  );

  CREATE TABLE IF NOT EXISTS releases (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    version       TEXT    UNIQUE NOT NULL,
    changelog     TEXT    DEFAULT '',
    min_stage     TEXT    DEFAULT '1.0.0',
    filename      TEXT    DEFAULT NULL,
    sha256        TEXT    DEFAULT NULL,
    size          INTEGER DEFAULT 0,
    ready         INTEGER DEFAULT 0,
    is_current    INTEGER DEFAULT 0,
    created_at    TEXT    DEFAULT (datetime('now')),
    published_at  TEXT    DEFAULT NULL
  );

  CREATE TABLE IF NOT EXISTS settings (
    key           TEXT PRIMARY KEY,
    value         TEXT    NOT NULL,
    updated_at    TEXT    DEFAULT (datetime('now'))
  );
`);

// ─── PREPARED STATEMENTS ───

// Migration: add discord_id column if not exists
try {
  db.exec(`ALTER TABLE users ADD COLUMN discord_id TEXT DEFAULT NULL`);
  db.exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_users_discord_id ON users(discord_id) WHERE discord_id IS NOT NULL`);
} catch { /* column already exists */ }

// Migration: add avatar column if not exists
try {
  db.exec(`ALTER TABLE users ADD COLUMN avatar TEXT DEFAULT NULL`);
} catch { /* column already exists */ }

// Migration: add discord_username column if not exists
try {
  db.exec(`ALTER TABLE users ADD COLUMN discord_username TEXT DEFAULT NULL`);
} catch { /* column already exists */ }

// Migration: add panel_ip column if not exists (synced Web Panel address per account)
try {
  db.exec(`ALTER TABLE users ADD COLUMN panel_ip TEXT DEFAULT NULL`);
} catch { /* column already exists */ }

const stmts = {
  createUser: db.prepare(`
    INSERT INTO users (username, email, password_hash, license_key, plan, expires_at)
    VALUES (@username, @email, @password_hash, @license_key, @plan, @expires_at)
  `),

  findByUsername: db.prepare(`SELECT * FROM users WHERE username = ?`),
  findByEmail: db.prepare(`SELECT * FROM users WHERE email = ?`),
  findByKey: db.prepare(`SELECT * FROM users WHERE license_key = ?`),
  findById: db.prepare(`SELECT * FROM users WHERE id = ?`),
  findByDiscordId: db.prepare(`SELECT * FROM users WHERE discord_id = ?`),
  linkDiscordId: db.prepare(`UPDATE users SET discord_id = ?, updated_at = datetime('now') WHERE id = ?`),
  updateAvatar: db.prepare(`UPDATE users SET avatar = ?, updated_at = datetime('now') WHERE id = ?`),
  updateDiscordUsername: db.prepare(`UPDATE users SET discord_username = ?, updated_at = datetime('now') WHERE id = ?`),
  updatePanelIp: db.prepare(`UPDATE users SET panel_ip = ?, updated_at = datetime('now') WHERE id = ?`),

  bindHwid: db.prepare(`
    UPDATE users SET hwid = ?, updated_at = datetime('now') WHERE id = ?
  `),

  resetHwid: db.prepare(`
    UPDATE users SET hwid = NULL, hwid_resets = hwid_resets + 1, updated_at = datetime('now') WHERE id = ?
  `),

  updatePlan: db.prepare(`
    UPDATE users SET plan = ?, expires_at = ?, status = 'active', updated_at = datetime('now') WHERE id = ?
  `),

  updatePassword: db.prepare(`
    UPDATE users SET password_hash = ?, updated_at = datetime('now') WHERE id = ?
  `),

  suspendUser: db.prepare(`
    UPDATE users SET status = 'suspended', updated_at = datetime('now') WHERE id = ?
  `),

  activateUser: db.prepare(`
    UPDATE users SET status = 'active', updated_at = datetime('now') WHERE id = ?
  `),

  logAuth: db.prepare(`
    INSERT INTO auth_logs (user_id, ip, hwid, action, success) VALUES (?, ?, ?, ?, ?)
  `),

  createPayment: db.prepare(`
    INSERT INTO payments (user_id, sellix_order, amount, currency, plan)
    VALUES (@user_id, @sellix_order, @amount, @currency, @plan)
  `),

  allUsers: db.prepare(`SELECT id, username, email, discord_id, discord_username, license_key, hwid, plan, expires_at, status, panel_ip, created_at FROM users ORDER BY id DESC`),

  insertLicense: db.prepare(`
    INSERT OR IGNORE INTO licenses (user_id, license_key, plan, expires_at, created_at)
    VALUES (@user_id, @license_key, @plan, @expires_at, @created_at)
  `),
  licensesForUser: db.prepare(`SELECT * FROM licenses WHERE user_id = ? ORDER BY created_at DESC`),
  licensesByUserIds: db.prepare(`SELECT * FROM licenses WHERE user_id IN (SELECT id FROM users)`),

  countUsers: db.prepare(`SELECT COUNT(*) as count FROM users`),

  deleteUser: db.prepare(`DELETE FROM users WHERE id = ?`),
  deleteUserLogs: db.prepare(`DELETE FROM auth_logs WHERE user_id = ?`),
  deleteUserPayments: db.prepare(`DELETE FROM payments WHERE user_id = ?`),

  expiredUsers: db.prepare(`
    SELECT * FROM users WHERE expires_at IS NOT NULL AND expires_at < datetime('now') AND status = 'active'
  `),

  // ── client releases (auto-update) ──
  createRelease: db.prepare(`
    INSERT INTO releases (version, changelog, min_stage) VALUES (?, ?, ?)
  `),
  findRelease: db.prepare(`SELECT * FROM releases WHERE version = ?`),
  listReleases: db.prepare(`SELECT * FROM releases ORDER BY id DESC`),
  currentRelease: db.prepare(`SELECT * FROM releases WHERE is_current = 1 AND ready = 1 ORDER BY id DESC LIMIT 1`),
  updateReleaseMeta: db.prepare(`UPDATE releases SET changelog = ?, min_stage = ? WHERE version = ?`),
  updateReleaseBlob: db.prepare(`
    UPDATE releases SET filename = ?, sha256 = ?, size = ?, ready = 1 WHERE version = ?
  `),
  unpublishAllReleases: db.prepare(`UPDATE releases SET is_current = 0 WHERE is_current = 1`),
  publishRelease: db.prepare(`
    UPDATE releases SET is_current = 1, published_at = datetime('now') WHERE version = ?
  `),
  deleteRelease: db.prepare(`DELETE FROM releases WHERE version = ?`),
};

// ─── HELPERS ───

function generateKey() {
  // VOID-XXXX-XXXX-XXXX-XXXX — hex blocks
  const block = () => crypto.randomBytes(2).toString('hex').toUpperCase();
  return `VOID-${block()}-${block()}-${block()}-${block()}`;
}

function calcExpiry(plan) {
  const now = new Date();
  switch (plan) {
    case 'daily':    now.setDate(now.getDate() + 1); break;
    case 'weekly':   now.setDate(now.getDate() + 7); break;
    case 'monthly':  now.setMonth(now.getMonth() + 1); break;
    case 'lifetime': return null; // never expires
    default:         return null;
  }
  return now.toISOString();
}

function daysLeft(expiresAt) {
  if (!expiresAt) return Infinity; // lifetime
  const diff = new Date(expiresAt) - new Date();
  return Math.max(0, Math.ceil(diff / (1000 * 60 * 60 * 24)));
}

// ─── PUBLIC API ───

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  return salt + ':' + crypto.scryptSync(password, salt, 64).toString('hex');
}

function verifyPasswordHash(password, stored) {
  const parts = String(stored || '').split(':');
  if (parts.length !== 2) return false;
  const [salt, hash] = parts;
  const computed = crypto.scryptSync(String(password), salt, 64).toString('hex');
  if (hash.length !== computed.length) return false;
  return crypto.timingSafeEqual(Buffer.from(hash, 'hex'), Buffer.from(computed, 'hex'));
}

function getAdminKeyHash() {
  const row = db.prepare(`SELECT value FROM settings WHERE key = 'admin_key_hash'`).get();
  return row ? row.value : null;
}

function setAdminKey(password) {
  db.prepare(`INSERT INTO settings (key, value, updated_at) VALUES ('admin_key_hash', ?, datetime('now'))
    ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = datetime('now')`).run(hashPassword(password));
  return { ok: true };
}

function createUser({ username, email, password, plan, expires_at: customExpiry }) {
  const password_hash = hashPassword(password);
  const license_key = generateKey();
  const expires_at = customExpiry !== undefined ? customExpiry : calcExpiry(plan);

  const result = stmts.createUser.run({ username, email, password_hash, license_key, plan, expires_at });
  return { id: result.lastInsertRowid, username, email, license_key, plan, expires_at };
}

function authenticate(username, password) {
  const user = stmts.findByUsername.get(username);
  if (!user) return null;
  const parts = String(user.password_hash || '').split(':');
  if (parts.length !== 2) return null;
  const [salt, hash] = parts;
  const computed = crypto.scryptSync(password, salt, 64).toString('hex');
  if (hash !== computed) return null;
  return user;
}

function setPassword(userId, password) {
  const user = stmts.findById.get(userId);
  if (!user) return { error: 'User not found' };
  stmts.updatePassword.run(hashPassword(password), userId);
  return { ok: true };
}

function bindHwid(userId, hwid) {
  const user = stmts.findById.get(userId);
  if (!user) return { error: 'User not found' };
  if (user.hwid && user.hwid !== hwid) return { error: 'HWID already bound. Contact support for reset.' };
  if (!user.hwid) stmts.bindHwid.run(hwid, userId);
  return { ok: true };
}

function resetHwid(userId) {
  const user = stmts.findById.get(userId);
  if (!user) return { error: 'User not found' };
  if (user.hwid_resets >= 2) return { error: 'Max HWID resets reached (2). Contact support.' };
  stmts.resetHwid.run(userId);
  return { ok: true, resetsLeft: 2 - (user.hwid_resets + 1) };
}

function renewSubscription(userId, plan) {
  const expires_at = calcExpiry(plan);
  stmts.updatePlan.run(plan, expires_at, userId);
  return { ok: true, plan, expires_at };
}

function checkExpired() {
  const expired = stmts.expiredUsers.all();
  for (const u of expired) {
    db.prepare(`UPDATE users SET status = 'expired', updated_at = datetime('now') WHERE id = ?`).run(u.id);
  }
  return expired.length;
}

function logAuth(userId, ip, hwid, action, success = true) {
  stmts.logAuth.run(userId, ip, hwid, action, success ? 1 : 0);
}

module.exports = {
  DB_DIR, db, stmts, generateKey, calcExpiry, daysLeft, hashPassword,
  verifyPasswordHash, getAdminKeyHash, setAdminKey,
  createUser, authenticate, setPassword, bindHwid, resetHwid,
  renewSubscription, checkExpired, logAuth
};
