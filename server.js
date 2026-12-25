// ─── server.js ── Void Backend API ───
// *the server boots in silence, listens on the port like a sniper on a rooftop — patient, precise*
// redeploy nudge

require('dotenv').config();
const express = require('express');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const https = require('https');
const querystring = require('querystring');
const {
  DB_DIR, db, createUser, authenticate, setPassword, bindHwid, resetHwid,
  renewSubscription, checkExpired, logAuth,
  stmts, daysLeft, generateKey, calcExpiry,
  verifyPasswordHash, getAdminKeyHash, setAdminKey
} = require('./db');

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'void-default-secret-change-me';
const SELLIX_SECRET = process.env.SELLIX_WEBHOOK_SECRET || '';
const ADMIN_PASS = process.env.ADMIN_PASSWORD || 'admin';
const DISCORD_CLIENT_ID = process.env.DISCORD_CLIENT_ID || '1553114594111791105';
const DISCORD_CLIENT_SECRET = process.env.DISCORD_CLIENT_SECRET || '';
const ADMIN_DISCORD_IDS = (process.env.ADMIN_DISCORD_IDS || '')
  .split(',').map(s => s.trim()).filter(Boolean);
function isAdminDiscordId(discordId) {
  return !!discordId && ADMIN_DISCORD_IDS.includes(String(discordId));
}

// Auto-update: encrypted client releases + Discord changelog announcements
const RELEASES_DIR = process.env.RELEASES_DIR || path.join(DB_DIR, 'releases');
const DISCORD_ANNOUNCE_WEBHOOK = process.env.DISCORD_ANNOUNCE_WEBHOOK || process.env.DISCORD_WEBHOOK_URL || '';
const DISCORD_ANNOUNCE_ROLE_ID = (process.env.DISCORD_ANNOUNCE_ROLE_ID || '').trim();
const DEVICE_TOKEN_TTL = process.env.DEVICE_TOKEN_TTL || '365d';
try {
  fs.mkdirSync(RELEASES_DIR, { recursive: true });
} catch (e) {
  console.error('[RELEASES] Cannot create releases dir:', e.message);
}

app.use(cors());
app.use(express.json());

// ─── MIDDLEWARE ───

function authMiddleware(req, res, next) {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) return res.status(401).json({ error: 'No token' });
  try {
    const payload = jwt.verify(header.slice(7), JWT_SECRET);
    req.userId = payload.id;
    req.username = payload.username;
    next();
  } catch {
    return res.status(401).json({ error: 'Invalid token' });
  }
}

function adminMiddleware(req, res, next) {
  const key = typeof req.headers['x-admin-key'] === 'string' ? req.headers['x-admin-key'] : '';
  const overrideHash = getAdminKeyHash();
  const ok = overrideHash ? verifyPasswordHash(key, overrideHash) : key === ADMIN_PASS;
  if (!ok) return res.status(403).json({ error: 'Forbidden' });
  next();
}

// ─── AUTH ROUTES ───

// Register — used by admin or Sellix webhook to create accounts
app.post('/api/auth/register', adminMiddleware, (req, res) => {
  const { username, email, password, plan } = req.body;
  if (!username || !email || !password || !plan) {
    return res.status(400).json({ error: 'Missing fields: username, email, password, plan' });
  }
  try {
    const user = createUser({ username, email, password, plan });
    res.json({ ok: true, user });
  } catch (err) {
    if (err.message.includes('UNIQUE')) {
      return res.status(409).json({ error: 'Username or email already exists' });
    }
    res.status(500).json({ error: err.message });
  }
});

// Login — returns JWT
app.post('/api/auth/login', (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) return res.status(400).json({ error: 'Missing username or password' });

  const user = authenticate(username, password);
  if (!user) {
    return res.status(401).json({ error: 'Invalid credentials' });
  }

  // Check if expired
  if (user.status === 'expired') {
    return res.status(403).json({ error: 'Subscription expired. Renew to continue.' });
  }
  if (user.status === 'suspended') {
    return res.status(403).json({ error: 'Account suspended. Contact support.' });
  }

  const token = jwt.sign({ id: user.id, username: user.username }, JWT_SECRET, { expiresIn: '7d' });
  logAuth(user.id, req.ip, null, 'login');

  res.json({
    ok: true,
    token,
    user: {
      id: user.id,
      username: user.username,
      email: user.email,
      license_key: user.license_key,
      hwid: user.hwid,
      hwid_resets: user.hwid_resets,
      plan: user.plan,
      expires_at: user.expires_at,
      days_left: daysLeft(user.expires_at),
      status: user.status,
    }
  });
});

// Discord OAuth2 callback — exchanges code for token, finds/creates user
app.post('/api/auth/discord/callback', async (req, res) => {
  const { code, redirect_uri } = req.body;
  if (!code || !redirect_uri) return res.status(400).json({ error: 'Missing code or redirect_uri' });

  // Helper: HTTPS POST
  function httpsPost(hostname, path, headers, body) {
    return new Promise((resolve, reject) => {
      const data = typeof body === 'string' ? body : querystring.stringify(body);
      const req = https.request({ hostname, path, method: 'POST', headers: { ...headers, 'Content-Length': Buffer.byteLength(data) } }, r => {
        let raw = '';
        r.on('data', c => raw += c);
        r.on('end', () => {
          try { resolve({ status: r.statusCode, body: JSON.parse(raw) }); }
          catch { resolve({ status: r.statusCode, body: { _raw: raw } }); }
        });
      });
      req.on('error', reject);
      req.write(data);
      req.end();
    });
  }

  // Helper: HTTPS GET
  function httpsGet(hostname, path, headers) {
    return new Promise((resolve, reject) => {
      const req = https.request({ hostname, path, method: 'GET', headers }, r => {
        let raw = '';
        r.on('data', c => raw += c);
        r.on('end', () => {
          try { resolve({ status: r.statusCode, body: JSON.parse(raw) }); }
          catch { resolve({ status: r.statusCode, body: { _raw: raw } }); }
        });
      });
      req.on('error', reject);
      req.end();
    });
  }

  try {
    // Step 1: exchange code for Discord access token
    const tokenRes = await httpsPost(
      'discord.com',
      '/api/oauth2/token',
      { 'Content-Type': 'application/x-www-form-urlencoded' },
      {
        client_id: DISCORD_CLIENT_ID,
        client_secret: DISCORD_CLIENT_SECRET,
        grant_type: 'authorization_code',
        code,
        redirect_uri,
      }
    );

    if (tokenRes.status !== 200) {
      console.error('[DISCORD] Token exchange failed:', tokenRes.body);
      return res.status(401).json({ error: 'Discord token exchange failed' });
    }

    const accessToken = tokenRes.body.access_token;

    // Step 2: get Discord user info
    const userRes = await httpsGet(
      'discord.com',
      '/api/users/@me',
      { Authorization: `Bearer ${accessToken}` }
    );

    if (userRes.status !== 200) {
      return res.status(401).json({ error: 'Failed to fetch Discord user' });
    }

    const discordUser = userRes.body;
    const discordId = discordUser.id;
    const discordEmail = discordUser.email || `${discordId}@discord.void`;
    const discordUsername = discordUser.username;
    const discordAvatar = discordUser.avatar || null;
    const discordDisplayName = discordUser.global_name || discordUser.username;

    // Step 3: find or create user
    let user = stmts.findByDiscordId.get(discordId);

    if (!user) {
      // Try to find by email (links existing account)
      user = stmts.findByEmail.get(discordEmail);
      if (user) {
        stmts.linkDiscordId.run(discordId, user.id);
      } else {
        // Create new account linked to Discord
        const password = crypto.randomBytes(16).toString('hex'); // unused but required
        const created = createUser({
          username: discordUsername + '_' + crypto.randomBytes(2).toString('hex'),
          email: discordEmail,
          password,
          plan: 'none',
        });
        stmts.linkDiscordId.run(discordId, created.id);
        user = stmts.findById.get(created.id);
      }
    }

    if (user.status === 'suspended') {
      return res.status(403).json({ error: 'Account suspended. Contact support.' });
    }

    // Save avatar hash and display name every login (can change)
    stmts.updateAvatar.run(discordAvatar, user.id);
    stmts.updateDiscordUsername.run(discordDisplayName, user.id);
    user = stmts.findById.get(user.id);

    logAuth(user.id, req.ip, null, 'discord_login');
    const token = jwt.sign({ id: user.id, username: user.username }, JWT_SECRET, { expiresIn: '7d' });

    res.json({
      ok: true,
      token,
      user: {
        id: user.id,
        username: user.username,
        email: user.email,
        discord_id: user.discord_id || null,
        discord_username: user.discord_username || null,
        avatar: user.avatar || null,
        license_key: user.license_key,
        hwid: user.hwid ? `${user.hwid.slice(0, 8)}...` : null,
        hwid_bound: !!user.hwid,
        hwid_resets: user.hwid_resets,
        plan: user.plan,
        expires_at: user.expires_at,
        days_left: daysLeft(user.expires_at),
        status: user.status,
        is_admin: isAdminDiscordId(user.discord_id),
      }
    });
  } catch (err) {
    console.error('[DISCORD] Callback error:', err.message, err.stack);
    res.status(500).json({ error: err.message || 'Internal server error' });
  }
});

// ─── USER DASHBOARD ROUTES ───

// Get own profile
app.get('/api/me', authMiddleware, (req, res) => {
  const user = stmts.findById.get(req.userId);
  if (!user) return res.status(404).json({ error: 'User not found' });

  res.json({
    id: user.id,
    username: user.username,
    email: user.email,
    discord_id: user.discord_id || null,
    discord_username: user.discord_username || null,
    avatar: user.avatar || null,
    license_key: user.license_key,
    hwid: user.hwid ? `${user.hwid.slice(0, 8)}...` : null,
    hwid_bound: !!user.hwid,
    hwid_resets: user.hwid_resets,
    plan: user.plan,
    expires_at: user.expires_at,
    days_left: daysLeft(user.expires_at),
    status: user.status,
    is_admin: isAdminDiscordId(user.discord_id),
    panel_ip: user.panel_ip || null,
    licenses: stmts.licensesForUser.all(user.id).map(l => ({
      license_key: l.license_key,
      plan: l.plan,
      expires_at: l.expires_at,
      status: (!l.expires_at || new Date(l.expires_at) > new Date()) ? 'active' : 'expired',
      created_at: l.created_at,
    })),
  });
});

// Save the Web Panel IP on the account so it syncs across devices
app.post('/api/panel-ip', authMiddleware, (req, res) => {
  const { ip } = req.body;
  if (!ip || typeof ip !== 'string' || ip.length > 64) {
    return res.status(400).json({ error: 'Invalid IP' });
  }
  stmts.updatePanelIp.run(ip.trim(), req.userId);
  res.json({ ok: true, panel_ip: ip.trim() });
});

// Bind HWID — called by the loader on first launch
app.post('/api/hwid/bind', authMiddleware, (req, res) => {
  const { hwid } = req.body;
  if (!hwid) return res.status(400).json({ error: 'Missing hwid' });

  const result = bindHwid(req.userId, hwid);
  if (result.error) return res.status(400).json(result);

  logAuth(req.userId, req.ip, hwid, 'hwid_bind');
  res.json({ ok: true, message: 'HWID bound successfully' });
});

// Reset HWID
app.post('/api/hwid/reset', authMiddleware, (req, res) => {
  const result = resetHwid(req.userId);
  if (result.error) return res.status(400).json(result);

  logAuth(req.userId, req.ip, null, 'hwid_reset');
  res.json(result);
});

// ─── LOADER AUTH ── called by the desktop loader (username + password) and
// legacy PowerShell launchers (license_key) ───

function signLoaderToken(user, hwid, ttl, extra) {
  const payload = { ...(extra || {}), id: user.id, type: 'loader' };
  if (hwid) payload.hwid = hwid;
  return jwt.sign(payload, JWT_SECRET, { expiresIn: ttl });
}

app.post('/api/loader/auth', (req, res) => {
  const body = req.body || {};
  const hwid = typeof body.hwid === 'string' ? body.hwid.trim() : '';
  if (!hwid) return res.status(400).json({ error: 'Missing hwid' });

  // New flow: username + password (desktop GUI loader)
  if (body.username !== undefined || body.password !== undefined) {
    const username = typeof body.username === 'string' ? body.username.trim() : '';
    const password = typeof body.password === 'string' ? body.password : '';
    if (!username || !password) {
      return res.status(400).json({ error: 'Missing username or password' });
    }

    let user = null;
    try { user = authenticate(username, password); } catch { user = null; }
    if (!user) {
      return res.status(401).json({ error: 'Invalid username or password' });
    }
    if (user.status !== 'active') {
      logAuth(user.id, req.ip, hwid, 'launch', false);
      return res.status(403).json({ error: `Account ${user.status}` });
    }
    if (user.expires_at && new Date(user.expires_at) < new Date()) {
      logAuth(user.id, req.ip, hwid, 'launch', false);
      return res.status(403).json({ error: 'Subscription expired' });
    }
    if (!user.plan || user.plan === 'none') {
      logAuth(user.id, req.ip, hwid, 'launch', false);
      return res.status(403).json({ error: 'No active license on this account' });
    }
    if (user.hwid && user.hwid !== hwid) {
      logAuth(user.id, req.ip, hwid, 'launch', false);
      return res.status(403).json({ error: 'HWID mismatch. Contact support for reset.' });
    }
    if (!user.hwid) {
      bindHwid(user.id, hwid);
    }

    logAuth(user.id, req.ip, hwid, 'launch');

    return res.json({
      ok: true,
      username: user.username,
      plan: user.plan,
      expires_at: user.expires_at,
      session_token: signLoaderToken(user, hwid, '24h'),
    });
  }

  // Legacy flow: license_key (PowerShell /launch and /launch-voidemu scripts)
  const { license_key } = body;
  if (!license_key) return res.status(400).json({ error: 'Missing license_key or hwid' });

  const user = stmts.findByKey.get(license_key);
  if (!user) return res.status(401).json({ error: 'Invalid license key' });

  if (user.status !== 'active') {
    return res.status(403).json({ error: `Account ${user.status}` });
  }

  // Check expiry
  if (user.expires_at && new Date(user.expires_at) < new Date()) {
    return res.status(403).json({ error: 'Subscription expired' });
  }

  // HWID check
  if (user.hwid && user.hwid !== hwid) {
    logAuth(user.id, req.ip, hwid, 'launch', false);
    return res.status(403).json({ error: 'HWID mismatch. Contact support for reset.' });
  }

  // Auto-bind HWID on first launch
  if (!user.hwid) {
    bindHwid(user.id, hwid);
  }

  logAuth(user.id, req.ip, hwid, 'launch');

  res.json({
    ok: true,
    username: user.username,
    plan: user.plan,
    expires_at: user.expires_at,
    // The legacy loader uses this token to download the payload
    session_token: signLoaderToken(user, null, '5m'),
  });
});

// ─── LOADER DEVICE TOKEN ── long-lived, HWID-bound token for the VoidEFI stage ───
// The activation tool logs in with license_key or username+password, then trades
// the short loader session token for this device token (stored DPAPI-protected).

app.post('/api/loader/device-token', (req, res) => {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) return res.status(401).json({ error: 'No token' });

  let payload;
  try { payload = jwt.verify(header.slice(7), JWT_SECRET); }
  catch { return res.status(401).json({ error: 'Invalid or expired token' }); }
  if (payload.type !== 'loader') return res.status(401).json({ error: 'Invalid token type' });

  const user = stmts.findById.get(payload.id);
  if (!user) return res.status(401).json({ error: 'User not found' });
  if (user.status !== 'active') return res.status(403).json({ error: `Account ${user.status}` });
  if (user.expires_at && new Date(user.expires_at) < new Date()) {
    return res.status(403).json({ error: 'Subscription expired' });
  }
  if (!user.plan || user.plan === 'none') {
    return res.status(403).json({ error: 'No active license on this account' });
  }

  const hwid = typeof (req.body || {}).hwid === 'string' ? req.body.hwid.trim() : '';
  if (!hwid) return res.status(400).json({ error: 'Missing hwid' });
  if (payload.hwid && payload.hwid !== hwid) {
    return res.status(403).json({ error: 'HWID mismatch. Contact support for reset.' });
  }
  if (user.hwid && user.hwid !== hwid) {
    return res.status(403).json({ error: 'HWID mismatch. Contact support for reset.' });
  }
  if (!user.hwid) bindHwid(user.id, hwid);

  const device_token = signLoaderToken(user, hwid, DEVICE_TOKEN_TTL, { device: true });
  logAuth(user.id, req.ip, hwid, 'device_token');
  const info = loaderUserInfo(user);
  res.json({
    ok: true,
    device_token,
    username: user.username,
    discord_username: info.discord_username,
    plan: user.plan,
    expires_at: user.expires_at,
    days_left: info.days_left,
  });
});

// ─── LOADER HEARTBEAT ── keeps the loader session alive while void.exe runs ───

app.post('/api/loader/heartbeat', (req, res) => {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'No token' });
  }

  let payload;
  try {
    payload = jwt.verify(header.slice(7), JWT_SECRET);
  } catch {
    return res.status(401).json({ error: 'Invalid or expired token' });
  }
  if (payload.type !== 'loader') {
    return res.status(401).json({ error: 'Invalid token type' });
  }

  const user = stmts.findById.get(payload.id);
  if (!user) return res.status(401).json({ error: 'User not found' });
  if (user.status !== 'active') {
    return res.status(403).json({ error: `Account ${user.status}` });
  }
  if (user.expires_at && new Date(user.expires_at) < new Date()) {
    return res.status(403).json({ error: 'Subscription expired' });
  }
  if (!user.plan || user.plan === 'none') {
    return res.status(403).json({ error: 'No active license on this account' });
  }

  const body = req.body || {};
  const hwid = typeof body.hwid === 'string' ? body.hwid.trim() : '';
  if (payload.hwid && hwid && payload.hwid !== hwid) {
    return res.status(403).json({ error: 'HWID mismatch' });
  }
  if (user.hwid && hwid && user.hwid !== hwid) {
    return res.status(403).json({ error: 'HWID mismatch' });
  }

  res.json({
    ok: true,
    username: user.username,
    plan: user.plan,
    expires_at: user.expires_at,
    status: user.status,
  });
});

// ─── PIN VALIDATE ── called by gate.exe before injection ───

app.post('/api/pin/validate', (req, res) => {
  const { pin } = req.body;
  if (!pin || typeof pin !== 'string' || pin.length !== 6) return res.status(400).json({ valid: false });
  const upper = pin.toUpperCase();
  // PIN = first 6 chars of license_key (uppercase)
  const user = db.prepare("SELECT id, username, plan, status FROM users WHERE UPPER(SUBSTR(license_key,1,6))=?").get(upper);
  if (!user || user.status !== 'active') return res.json({ valid: false });
  return res.json({ valid: true, username: user.username, plan: user.plan });
});

// ─── SELLIX WEBHOOK ───

app.post('/api/webhook/sellix', express.raw({ type: '*/*' }), (req, res) => {
  // Verify signature
  if (SELLIX_SECRET) {
    const sig = req.headers['x-sellix-unescaped-signature'] || req.headers['x-sellix-signature'] || '';
    const computed = crypto.createHmac('sha512', SELLIX_SECRET).update(req.body).digest('hex');
    if (sig !== computed) {
      console.log('[WEBHOOK] Invalid signature');
      return res.status(401).json({ error: 'Invalid signature' });
    }
  }

  try {
    const payload = typeof req.body === 'string' ? JSON.parse(req.body) : JSON.parse(req.body.toString());
    const event = payload.event;
    const data = payload.data;

    if (event === 'order:paid') {
      const email = data.customer_email;
      const orderId = data.uniqid;
      const productTitle = (data.product_title || '').toLowerCase();

      // Determine plan from product title
      let plan = 'monthly'; // default
      if (productTitle.includes('daily')) plan = 'daily';
      else if (productTitle.includes('week')) plan = 'weekly';
      else if (productTitle.includes('lifetime')) plan = 'lifetime';
      else if (productTitle.includes('month')) plan = 'monthly';

      // Generate credentials
      const username = email.split('@')[0] + '_' + crypto.randomBytes(2).toString('hex');
      const password = crypto.randomBytes(6).toString('base64url');

      try {
        const user = createUser({ username, email, password, plan });

        // Log payment
        stmts.createPayment.run({
          user_id: user.id,
          sellix_order: orderId,
          amount: data.total || 0,
          currency: data.currency || 'USD',
          plan
        });

        console.log(`[WEBHOOK] New user created: ${username} | Plan: ${plan} | Key: ${user.license_key}`);

        res.json({ ok: true });
      } catch (err) {
        if (err.message.includes('UNIQUE')) {
          // User exists — extend subscription
          const existing = stmts.findByEmail.get(email);
          if (existing) {
            renewSubscription(existing.id, plan);
            stmts.createPayment.run({
              user_id: existing.id,
              sellix_order: orderId,
              amount: data.total || 0,
              currency: data.currency || 'USD',
              plan
            });
            console.log(`[WEBHOOK] Renewed ${existing.username} | Plan: ${plan}`);
            res.json({ ok: true, renewed: true });
          } else {
            res.status(500).json({ error: 'Duplicate but not found' });
          }
        } else {
          throw err;
        }
      }
    } else {
      res.json({ ok: true, ignored: true });
    }
  } catch (err) {
    console.error('[WEBHOOK] Error:', err.message);
    res.status(500).json({ error: 'Webhook processing failed' });
  }
});

// ─── ADMIN ROUTES ───

app.get('/api/admin/users', adminMiddleware, (req, res) => {
  const users = stmts.allUsers.all();
  const count = stmts.countUsers.get();
  const allLicenses = stmts.licensesByUserIds.all();
  const byUser = {};
  for (const l of allLicenses) {
    (byUser[l.user_id] = byUser[l.user_id] || []).push({
      license_key: l.license_key,
      plan: l.plan,
      expires_at: l.expires_at,
      status: (!l.expires_at || new Date(l.expires_at) > new Date()) ? 'active' : 'expired',
      created_at: l.created_at,
    });
  }
  const usersWithLicenses = users.map(u => ({ ...u, licenses: byUser[u.id] || [] }));
  res.json({ total: count.count, users: usersWithLicenses });
});

// One-time backfill: import every key ever redeemed (per the bot's own key ledger)
// into the licenses table, for all users who have a discord_id linked.
app.post('/api/admin/import-bot-keys', adminMiddleware, async (req, res) => {
  const BOT_API_URL = process.env.BOT_API_URL || '';
  if (!BOT_API_URL) return res.status(500).json({ error: 'BOT_API_URL not configured' });
  const users = stmts.allUsers.all().filter(u => u.discord_id);
  let imported = 0;
  const errors = [];

  function durationToPlan(days) {
    if (!days || days <= 7) return 'weekly';
    if (days <= 31) return 'monthly';
    if (days <= 366) return 'yearly';
    return 'lifetime';
  }

  for (const u of users) {
    try {
      const url = new URL(`/admin/keys-by-discord/${u.discord_id}`, BOT_API_URL);
      const proto = url.protocol === 'https:' ? require('https') : require('http');
      const body = await new Promise((resolve, reject) => {
        proto.get({ hostname: url.hostname, path: url.pathname, port: url.port || undefined,
          headers: { 'X-Internal-Secret': process.env.INTERNAL_SECRET || '' } }, r => {
          let raw = ''; r.on('data', c => raw += c);
          r.on('end', () => { try { resolve(JSON.parse(raw)); } catch { resolve(null); } });
        }).on('error', reject);
      });
      if (!body || !Array.isArray(body.keys)) continue;
      for (const k of body.keys) {
        const plan = durationToPlan(k.duration);
        // guard against absurd/overflowing timestamps (treat as lifetime/no expiry)
        const safeExpiry = (k.expires_at && k.expires_at > 0 && k.expires_at < 4102444800) // < year 2100
          ? new Date(k.expires_at * 1000).toISOString()
          : null;
        const info = stmts.insertLicense.run({
          user_id: u.id,
          license_key: k.key,
          plan,
          expires_at: safeExpiry,
          created_at: k.redeemed_at ? new Date(k.redeemed_at * 1000).toISOString() : new Date().toISOString(),
        });
        if (info.changes > 0) imported++;
      }
    } catch (e) {
      errors.push({ discord_id: u.discord_id, error: e.message });
    }
  }
  res.json({ ok: true, imported, errors });
});

app.post('/api/admin/suspend/:id', adminMiddleware, (req, res) => {
  stmts.suspendUser.run(req.params.id);
  res.json({ ok: true });
});

app.post('/api/admin/activate/:id', adminMiddleware, (req, res) => {
  stmts.activateUser.run(req.params.id);
  res.json({ ok: true });
});

app.post('/api/admin/hwid-reset/:id', adminMiddleware, (req, res) => {
  const result = resetHwid(parseInt(req.params.id));
  res.json(result);
});

// Delete user
app.delete('/api/admin/user/:id', adminMiddleware, (req, res) => {
  const id = parseInt(req.params.id);
  const user = stmts.findById.get(id);
  if (!user) return res.status(404).json({ error: 'User not found' });
  stmts.deleteUserLogs.run(id);
  stmts.deleteUserPayments.run(id);
  stmts.deleteUser.run(id);
  console.log(`[ADMIN] Deleted user ${user.username} (ID ${id})`);
  res.json({ ok: true, deleted: user.username });
});

// Manual user creation by admin
app.post('/api/admin/create-user', adminMiddleware, (req, res) => {
  const body = req.body || {};
  const username = typeof body.username === 'string' ? body.username.trim() : '';
  const password = typeof body.password === 'string' ? body.password : '';
  const plan = body.plan || 'monthly';
  let email = typeof body.email === 'string' ? body.email.trim() : '';
  if (!username || !password) {
    return res.status(400).json({ error: 'Missing fields: username, password' });
  }
  if (!email) email = `${username}@void.local`;

  // Optional explicit expiry (CEO panel end date); ignored for lifetime plans
  const endRaw = body.end_date || body.expires_at;
  let customExpiry;
  if (plan !== 'lifetime' && endRaw) {
    const d = new Date(endRaw);
    if (!isNaN(d.getTime())) customExpiry = d.toISOString();
  }

  try {
    const user = createUser({ username, email, password, plan, expires_at: customExpiry });
    res.json({ ok: true, user });
  } catch (err) {
    if (err.message && err.message.includes('UNIQUE')) {
      return res.status(409).json({ error: 'Username or email already exists' });
    }
    res.status(500).json({ error: err.message });
  }
});

// Set a user's password (username + password login, both dashboard and loader)
app.post('/api/admin/set-password/:id', adminMiddleware, (req, res) => {
  const id = parseInt(req.params.id);
  const { password } = req.body || {};
  if (typeof password !== 'string' || password.length < 3 || password.length > 128) {
    return res.status(400).json({ error: 'Password must be 3-128 characters' });
  }
  const user = stmts.findById.get(id);
  if (!user) return res.status(404).json({ error: 'User not found' });
  const result = setPassword(id, password);
  if (result.error) return res.status(400).json(result);
  console.log(`[ADMIN] Password updated for user ${user.username} (ID ${id})`);
  res.json({ ok: true, id, username: user.username });
});

// Change the admin/CEO panel key (stored hashed in DB, overrides ADMIN_PASSWORD env)
app.post('/api/admin/change-key', adminMiddleware, (req, res) => {
  const { new_key } = req.body || {};
  if (typeof new_key !== 'string' || new_key.length < 6 || new_key.length > 128) {
    return res.status(400).json({ error: 'Key must be 6-128 characters' });
  }
  const result = setAdminKey(new_key);
  if (result.error) return res.status(400).json(result);
  console.log('[ADMIN] Admin key updated');
  res.json({ ok: true });
});

// Update user expiry date from CEO panel
app.patch('/api/admin/user/:id/expiry', adminMiddleware, (req, res) => {
  const id = parseInt(req.params.id);
  const { expires_at } = req.body;
  if (!expires_at) return res.status(400).json({ error: 'Missing expires_at' });
  const user = stmts.findById.get(id);
  if (!user) return res.status(404).json({ error: 'User not found' });
  db.prepare("UPDATE users SET expires_at=?, status='active', updated_at=datetime('now') WHERE id=?").run(expires_at, id);
  console.log(`[ADMIN] Updated expiry for user ${user.username} (ID ${id}) → ${expires_at}`);
  res.json({ ok: true });
});

// ─── LOADER SCRIPT ── serves the PowerShell bootstrap ───

app.get('/launch', (req, res) => {
  const proto = req.headers['x-forwarded-proto'] || req.protocol;
  const baseUrl = proto + '://' + req.get('host');
  const script = [
    '# VOID LOADER v1.0',
    '$host.UI.RawUI.WindowTitle = "VOID Loader"',
    '$API = "' + baseUrl + '"',
    '',
    'function Get-HWID { (Get-CimInstance -ClassName Win32_ComputerSystemProduct).UUID }',
    '',
    '# Key cache — saves key after first login',
    '$keyFile = Join-Path $env:APPDATA "void_key.dat"',
    '$savedKey = $null',
    'if (Test-Path $keyFile) { $savedKey = (Get-Content $keyFile -Raw).Trim() }',
    '',
    'Clear-Host',
    'Write-Host ""',
    'Write-Host "  ╔══════════════════════════════════╗" -ForegroundColor DarkYellow',
    'Write-Host "  ║         VOID — LOADER            ║" -ForegroundColor DarkYellow',
    'Write-Host "  ╚══════════════════════════════════╝" -ForegroundColor DarkYellow',
    'Write-Host ""',
    '',
    'if ($savedKey) {',
    '    Write-Host "  [*] Saved key found: $($savedKey.Substring(0,9))..." -ForegroundColor Cyan',
    '    $useOld = Read-Host "  Use saved key? (Y/n)"',
    '    if ($useOld -eq "n" -or $useOld -eq "N") { $key = Read-Host "  License Key" } else { $key = $savedKey }',
    '} else {',
    '    $key = Read-Host "  License Key"',
    '}',
    '$hwid = Get-HWID',
    '',
    'Write-Host ""',
    'Write-Host "  [*] Authenticating..." -ForegroundColor Yellow',
    '',
    'try {',
    "    $body = '{\"license_key\":\"' + $key.Trim() + '\",\"hwid\":\"' + $hwid.Trim() + '\"}'",
    '    $bodyBytes = [System.Text.Encoding]::UTF8.GetBytes($body)',
    '    $auth = Invoke-RestMethod -Uri "$API/api/loader/auth" -Method POST -Body $bodyBytes -ContentType "application/json" -ErrorAction Stop',
    '',
    '    $key | Out-File -FilePath $keyFile -NoNewline -Encoding UTF8',
    '    Write-Host "  [+] Welcome, $($auth.username) — Plan: $($auth.plan)" -ForegroundColor Green',
    '    Write-Host "  [*] Downloading payload..." -ForegroundColor Yellow',
    '',
    '    $tmpDir  = Join-Path $env:TEMP ("void_" + [System.IO.Path]::GetRandomFileName().Split(\'.\')[0])',
    '    New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null',
    '    $exePath = Join-Path $tmpDir "svchost.exe"',
    '',
    '    $headers = @{ Authorization = "Bearer $($auth.session_token)" }',
    '    Invoke-RestMethod -Uri "$API/api/loader/download" -Headers $headers -OutFile $exePath -ErrorAction Stop',
    '',
    '    Write-Host "  [+] Launching..." -ForegroundColor Green',
    '    Start-Process -FilePath $exePath -ArgumentList "--no-auth"',
    '',
    '    Start-Sleep -Seconds 15',
    '    Remove-Item -Path $exePath -Force -ErrorAction SilentlyContinue',
    '    Remove-Item -Path $tmpDir -Recurse -Force -ErrorAction SilentlyContinue',
    '',
    '    Write-Host "  [+] Injected. Traces cleaned." -ForegroundColor Green',
    '    Write-Host ""',
    '    Start-Sleep -Seconds 2',
    '} catch {',
    '    Write-Host "  [-] Error: $($_.Exception.Message)" -ForegroundColor Red',
    '    Write-Host "  [-] Status: $($_.Exception.Response.StatusCode)" -ForegroundColor Red',
    '    Write-Host "  [-] Full: $_" -ForegroundColor DarkRed',
    '    Write-Host ""',
    '    Read-Host "  Press Enter to exit"',
    '}',
  ].join('\n');
  res.type('text/plain').send(script);
});

// ─── LOADER DOWNLOAD ── serves the payload binary (token-protected) ───

app.get('/launch-voidemu', (req, res) => {
  const proto = req.headers['x-forwarded-proto'] || req.protocol;
  const baseUrl = proto + '://' + req.get('host');
  const script = [
    '# VOIDEMU CLIENT LOADER v1.0',
    '$host.UI.RawUI.WindowTitle = "VoidEmu Loader"',
    '$API = "' + baseUrl + '"',
    '',
    'function Get-HWID { (Get-CimInstance -ClassName Win32_ComputerSystemProduct).UUID }',
    '',
    '$keyFile = Join-Path $env:APPDATA "voidemu_key.dat"',
    '$savedKey = $null',
    'if (Test-Path $keyFile) { $savedKey = (Get-Content $keyFile -Raw).Trim() }',
    '',
    'Clear-Host',
    'Write-Host ""',
    'Write-Host "  ======================================" -ForegroundColor DarkYellow',
    'Write-Host "          VOIDEMU - CLIENT LOADER" -ForegroundColor DarkYellow',
    'Write-Host "  ======================================" -ForegroundColor DarkYellow',
    'Write-Host ""',
    '',
    'if ($savedKey) {',
    '    $shown = $savedKey.Substring(0, [Math]::Min(9, $savedKey.Length))',
    '    Write-Host "  [*] Saved key found: $shown..." -ForegroundColor Cyan',
    '    $useOld = Read-Host "  Use saved key? (Y/n)"',
    '    if ($useOld -eq "n" -or $useOld -eq "N") { $key = Read-Host "  License Key" } else { $key = $savedKey }',
    '} else {',
    '    $key = Read-Host "  License Key"',
    '}',
    '$hwid = Get-HWID',
    '',
    'Write-Host ""',
    'Write-Host "  [*] Authenticating..." -ForegroundColor Yellow',
    '',
    'try {',
    "    $body = '{\"license_key\":\"' + $key.Trim() + '\",\"hwid\":\"' + $hwid.Trim() + '\"}'",
    '    $bodyBytes = [System.Text.Encoding]::UTF8.GetBytes($body)',
    '    $auth = Invoke-RestMethod -Uri "$API/api/loader/auth" -Method POST -Body $bodyBytes -ContentType "application/json" -ErrorAction Stop',
    '',
    '    $key.Trim() | Out-File -FilePath $keyFile -NoNewline -Encoding UTF8',
    '    Write-Host "  [+] Welcome, $($auth.username) - Plan: $($auth.plan)" -ForegroundColor Green',
    '    Write-Host "  [*] Downloading VoidEmu Client..." -ForegroundColor Yellow',
    '',
    "    $tmpDir  = Join-Path $env:TEMP (\"voidemu_\" + [System.IO.Path]::GetRandomFileName().Split('.')[0])",
    '    New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null',
    '    $exePath = Join-Path $tmpDir "VoidEmuClient.exe"',
    '',
    '    $headers = @{ Authorization = "Bearer $($auth.session_token)" }',
    '    Invoke-RestMethod -Uri "$API/api/voidemu/download" -Headers $headers -OutFile $exePath -ErrorAction Stop',
    '',
    '    Write-Host "  [*] Avvio installer (conferma UAC)..." -ForegroundColor Yellow',
    '    $p = Start-Process -FilePath $exePath -Verb RunAs -PassThru -Wait -ErrorAction Stop',
    '    Write-Host "  [+] Installer terminato (exit $($p.ExitCode))." -ForegroundColor Green',
    '',
    '    Remove-Item -Path $exePath -Force -ErrorAction SilentlyContinue',
    '    Remove-Item -Path $tmpDir -Recurse -Force -ErrorAction SilentlyContinue',
    '',
    '    Write-Host ""',
    '    Write-Host "  [+] Fatto. Riavvia il PC con la USB inserita," -ForegroundColor Green',
    '    Write-Host "      apri il Boot Menu e seleziona la USB." -ForegroundColor Green',
    '    Write-Host ""',
    '    Start-Sleep -Seconds 3',
    '} catch {',
    '    Write-Host "  [-] Error: $($_.Exception.Message)" -ForegroundColor Red',
    '    Write-Host "  [-] Full: $_" -ForegroundColor DarkRed',
    '    Write-Host ""',
    '    Read-Host "  Press Enter to exit"',
    '}',
  ].join('\n');
  res.type('text/plain').send(script);
});

app.get('/api/loader/download', (req, res) => {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) return res.status(401).json({ error: 'No token' });

  try {
    const payload = jwt.verify(header.slice(7), JWT_SECRET);
    if (payload.type !== 'loader') return res.status(403).json({ error: 'Invalid token type' });

    // Serve the payload binary from /payload/ directory
    const payloadPath = path.join(__dirname, 'payload', 'void.exe');
    if (!fs.existsSync(payloadPath)) {
      return res.status(404).json({ error: 'Payload not found — contact admin' });
    }

    res.download(payloadPath, 'svchost.exe');
  } catch {
    return res.status(401).json({ error: 'Token expired — re-authenticate' });
  }
});

// ─── KEY REDEEM (dashboard form) ── validates via bot API, syncs plan ────────

// --- VOIDEMU CLIENT: dashboard download ticket + token-protected download ---

app.post('/api/voidemu/ticket', authMiddleware, (req, res) => {
  const user = stmts.findById.get(req.userId);
  if (!user) return res.status(404).json({ error: 'User not found' });
  if (user.status !== 'active') return res.status(403).json({ error: `Account ${user.status}` });
  if (!user.license_key || !user.plan || user.plan === 'none') return res.status(403).json({ error: 'No active license' });
  if (user.expires_at && new Date(user.expires_at) < new Date()) return res.status(403).json({ error: 'Subscription expired' });

  const ticket = jwt.sign({ id: user.id, type: 'voidemu' }, JWT_SECRET, { expiresIn: '2m' });
  logAuth(user.id, req.ip, null, 'voidemu_client');
  res.json({ ticket });
});

app.get('/api/voidemu/download', (req, res) => {
  const header = req.headers.authorization;
  let tk = null;
  if (header && header.startsWith('Bearer ')) tk = header.slice(7);
  else if (req.query.ticket) tk = String(req.query.ticket);
  if (!tk) return res.status(401).json({ error: 'No token' });

  try {
    const payload = jwt.verify(tk, JWT_SECRET);
    if (payload.type !== 'voidemu' && payload.type !== 'loader') {
      return res.status(403).json({ error: 'Invalid token type' });
    }

    const clientPath = path.join(__dirname, 'payload', 'VoidEmuClient.exe');
    if (!fs.existsSync(clientPath)) {
      return res.status(404).json({ error: 'Client not found - contact admin' });
    }

    res.setHeader('Cache-Control', 'no-store');
    res.download(clientPath, 'VoidEmuClient.exe');
  } catch {
    return res.status(401).json({ error: 'Token expired - re-authenticate' });
  }
});

app.post('/api/key/redeem', authMiddleware, (req, res) => {
  const { license_key } = req.body;
  if (!license_key) return res.status(400).json({ error: 'Missing license_key' });

  const BOT_API_URL    = process.env.BOT_API_URL || '';
  const INTERNAL_SEC   = process.env.INTERNAL_SECRET || '';

  if (!BOT_API_URL) return res.status(500).json({ error: 'BOT_API_URL not configured on server' });

  const user = stmts.findById.get(req.userId);
  if (!user) return res.status(404).json({ error: 'User not found' });
  if (!user.discord_id) return res.status(400).json({ error: 'Discord not linked — log in via Discord first.' });

  // Hit the bot FastAPI to validate the key
  let proto;
  try { proto = new URL(BOT_API_URL).protocol === 'https:' ? require('https') : require('http'); }
  catch { return res.status(500).json({ error: 'Invalid BOT_API_URL' }); }

  const parsedUrl = new URL(`/key/${encodeURIComponent(license_key)}`, BOT_API_URL);
  proto.get({ hostname: parsedUrl.hostname, path: parsedUrl.pathname, port: parsedUrl.port || undefined,
    headers: { 'X-Internal-Secret': INTERNAL_SEC } }, apiRes => {
    let raw = '';
    apiRes.on('data', c => raw += c);
    apiRes.on('end', () => {
      let info;
      try { info = JSON.parse(raw); } catch { return res.status(500).json({ error: 'Bad response from bot API' }); }
      if (!info.valid) return res.status(400).json({ error: info.message || 'Invalid key' });
      if (info.discord_id && info.discord_id !== user.discord_id)
        return res.status(403).json({ error: 'This key was redeemed by a different Discord account.' });

      // Block if already linked to another Express user
      const existing = stmts.findByKey.get(license_key);
      if (existing && existing.id !== req.userId)
        return res.status(400).json({ error: 'Key already linked to another account.' });

      function durationToPlan(days) {
        if (!days || days <= 0) return 'monthly';
        if (days <= 7)  return 'weekly';
        if (days <= 31) return 'monthly';
        if (days >= 300) return 'yearly';
        return 'monthly';
      }
      const plan = info.product === 'FiveM Lifetime' ? 'lifetime' : durationToPlan(info.duration);
      const expires_at = (info.expires_at && info.expires_at > 0 && plan !== 'lifetime')
        ? new Date(info.expires_at * 1000).toISOString()
        : calcExpiry(plan);

      db.prepare(`UPDATE users SET license_key=?, plan=?, expires_at=?, status='active',
        updated_at=datetime('now') WHERE id=?`).run(license_key, plan, expires_at, req.userId);
      stmts.insertLicense.run({ user_id: req.userId, license_key, plan, expires_at, created_at: new Date().toISOString() });

      res.json({ ok: true, plan, expires_at });
    });
  }).on('error', e => res.status(500).json({ error: 'Bot API unreachable: ' + e.message }));
});

// ─── INTERNAL SYNC ── bot calls this after /redeem to update Express DB ──────

app.post('/api/internal/sync-redeem', (req, res) => {
  const secret = req.headers['x-internal-secret'] || '';
  const INTERNAL_SEC = process.env.INTERNAL_SECRET || '';
  if (INTERNAL_SEC && secret !== INTERNAL_SEC) return res.status(403).json({ error: 'Forbidden' });

  const { discord_id, license_key, product, expires_at } = req.body;
  if (!discord_id || !license_key) return res.status(400).json({ error: 'Missing fields' });

  const user = stmts.findByDiscordId.get(discord_id);
  if (!user) return res.status(404).json({ error: 'User not in Express DB yet — will sync on next login' });

  // duration not in this payload — derive from expires_at delta or fall back to product name
  function durationToPlanFromExpiry(expiresUnix) {
    if (!expiresUnix || expiresUnix <= 0) return 'monthly';
    const days = Math.round((expiresUnix - Date.now() / 1000) / 86400);
    if (days <= 7)  return 'weekly';
    if (days <= 31) return 'monthly';
    if (days >= 300) return 'yearly';
    return 'monthly';
  }
  const plan = product === 'FiveM Lifetime' ? 'lifetime' : durationToPlanFromExpiry(expires_at);
  const exp = (expires_at && expires_at > 0 && plan !== 'lifetime')
    ? new Date(expires_at * 1000).toISOString()
    : calcExpiry(plan);

  db.prepare(`UPDATE users SET license_key=?, plan=?, expires_at=?, status='active',
    updated_at=datetime('now') WHERE id=?`).run(license_key, plan, exp, user.id);
  stmts.insertLicense.run({ user_id: user.id, license_key, plan, expires_at: exp, created_at: new Date().toISOString() });

  console.log(`[SYNC] Redeemed ${license_key} → discord:${discord_id} plan:${plan}`);
  res.json({ ok: true });
});

// ─── CLIENT RELEASES / AUTO-UPDATE ──────────────────────────────────────────
// Flow: create draft (POST metadata) -> upload vcrypt blob -> publish (sets
// current + posts Discord changelog). The VoidEFI stage fetches /api/loader/manifest
// with its device token and downloads the encrypted blob from /api/loader/client/:version.
//
// The blob is a regular VoidEFI client.bin (vcrypt: 24-byte header + XOR stream),
// so the stage decrypts it in memory with the same key as the USB payload format.

const RELEASE_VERSION_RE = /^[0-9A-Za-z][0-9A-Za-z._-]{0,39}$/;

function isValidVersion(v) {
  return typeof v === 'string' && RELEASE_VERSION_RE.test(v) && !v.includes('..');
}

function publicReleaseInfo(rel) {
  return {
    version: rel.version,
    changelog: rel.changelog || '',
    min_stage: rel.min_stage || '1.0.0',
    published_at: rel.published_at ? String(rel.published_at).replace(' ', 'T') + 'Z' : null,
  };
}

function adminReleaseInfo(rel) {
  return {
    ...publicReleaseInfo(rel),
    sha256: rel.sha256,
    size: rel.size,
    ready: !!rel.ready,
    is_current: !!rel.is_current,
    filename: rel.filename,
    created_at: rel.created_at,
  };
}

// Validates a Bearer loader/device token (+ optional X-Void-Hwid) for the stage.
function verifyLoaderAccess(req) {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) return { status: 401, error: 'No token' };

  let payload;
  try { payload = jwt.verify(header.slice(7), JWT_SECRET); }
  catch { return { status: 401, error: 'Invalid or expired token' }; }
  if (payload.type !== 'loader') return { status: 401, error: 'Invalid token type' };

  const user = stmts.findById.get(payload.id);
  if (!user) return { status: 401, error: 'User not found' };
  if (user.status !== 'active') return { status: 403, error: `Account ${user.status}` };
  if (user.expires_at && new Date(user.expires_at) < new Date()) {
    return { status: 403, error: 'Subscription expired' };
  }
  if (!user.plan || user.plan === 'none') {
    return { status: 403, error: 'No active license on this account' };
  }

  const hwid = String(req.headers['x-void-hwid'] || req.query.hwid || '').trim();
  if (payload.device) {
    // Long-lived device tokens are strictly tied to the bound HWID.
    if (!payload.hwid) return { status: 403, error: 'Invalid device token' };
    if (hwid && hwid !== payload.hwid) return { status: 403, error: 'HWID mismatch' };
    if (!user.hwid || user.hwid !== payload.hwid) {
      return { status: 403, error: 'HWID mismatch. Contact support for reset.' };
    }
  } else {
    if (payload.hwid && hwid && payload.hwid !== hwid) return { status: 403, error: 'HWID mismatch' };
    if (user.hwid && hwid && user.hwid !== hwid) return { status: 403, error: 'HWID mismatch' };
  }
  return { ok: true, payload, user };
}

async function announceRelease(rel) {
  if (!DISCORD_ANNOUNCE_WEBHOOK) return { announced: false, reason: 'webhook not configured' };

  const mention = DISCORD_ANNOUNCE_ROLE_ID ? `<@&${DISCORD_ANNOUNCE_ROLE_ID}>` : '';
  const changelog = String(rel.changelog || '').trim() || 'Nuovo aggiornamento disponibile.';
  const body = {
    username: 'Void',
    allowed_mentions: DISCORD_ANNOUNCE_ROLE_ID
      ? { parse: [], roles: [String(DISCORD_ANNOUNCE_ROLE_ID)] }
      : { parse: [] },
    embeds: [{
      title: `Void Client v${rel.version}`,
      description: changelog.slice(0, 4000),
      color: 0x0f0f12,
      footer: { text: 'No update required — just reinject' },
      timestamp: new Date().toISOString(),
    }],
  };
  if (mention) body.content = mention;

  try {
    const r = await fetch(DISCORD_ANNOUNCE_WEBHOOK, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(8000),
    });
    if (!r.ok) {
      const txt = await r.text().catch(() => '');
      console.error(`[DISCORD] announce failed HTTP ${r.status}: ${txt.slice(0, 200)}`);
      return { announced: false, reason: `Discord HTTP ${r.status}` };
    }
    return { announced: true };
  } catch (err) {
    console.error('[DISCORD] announce error:', err.message);
    return { announced: false, reason: err.message };
  }
}

// Profile snapshot for the client menu widget (Discord name + expiry).
// Lifetime plans have no expiry: daysLeft() returns Infinity, exposed as null.
function loaderUserInfo(user) {
  const dl = daysLeft(user.expires_at);
  return {
    username: user.username,
    discord_username: user.discord_username || null,
    plan: user.plan,
    expires_at: user.expires_at || null,
    days_left: Number.isFinite(dl) ? dl : null,
  };
}

// Profile for the authenticated device (client menu bottom-left widget)
app.get('/api/loader/me', (req, res) => {
  const access = verifyLoaderAccess(req);
  if (!access.ok) return res.status(access.status).json({ error: access.error });
  res.setHeader('Cache-Control', 'no-store');
  res.json({ ok: true, ...loaderUserInfo(access.user) });
});

// Public manifest (dashboard / website): version + changelog only
app.get('/api/manifest', (req, res) => {
  const rel = stmts.currentRelease.get();
  if (!rel) return res.status(404).json({ error: 'No release published' });
  res.setHeader('Cache-Control', 'no-store');
  res.json({ ok: true, ...publicReleaseInfo(rel) });
});

// Authenticated manifest for the VoidEFI stage
app.get('/api/loader/manifest', (req, res) => {
  const access = verifyLoaderAccess(req);
  if (!access.ok) return res.status(access.status).json({ error: access.error });

  const rel = stmts.currentRelease.get();
  if (!rel) return res.status(404).json({ error: 'No release published' });

  res.setHeader('Cache-Control', 'no-store');
  res.json({
    ok: true,
    version: rel.version,
    changelog: rel.changelog || '',
    client_sha256: rel.sha256,
    client_size: rel.size,
    min_stage: rel.min_stage || '1.0.0',
    download_url: `/api/loader/client/${encodeURIComponent(rel.version)}`,
    published_at: rel.published_at ? String(rel.published_at).replace(' ', 'T') + 'Z' : null,
    ...loaderUserInfo(access.user),
  });
});

// Token-protected encrypted client download
app.get('/api/loader/client/:version', (req, res) => {
  const access = verifyLoaderAccess(req);
  if (!access.ok) return res.status(access.status).json({ error: access.error });

  const rel = stmts.findRelease.get(req.params.version);
  if (!rel || !rel.ready || !rel.filename) {
    return res.status(404).json({ error: 'Release not found' });
  }
  const blobPath = path.join(RELEASES_DIR, path.basename(rel.filename));
  if (!fs.existsSync(blobPath)) {
    return res.status(404).json({ error: 'Release blob missing — republish it' });
  }
  res.setHeader('Content-Type', 'application/octet-stream');
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Content-SHA256', rel.sha256 || '');
  res.download(blobPath, `client_${rel.version}.bin`);
});

// ── Admin release management ──

app.get('/api/admin/releases', adminMiddleware, (req, res) => {
  res.json({ releases: stmts.listReleases.all().map(adminReleaseInfo) });
});

// Step 1: create draft release metadata
app.post('/api/admin/releases', adminMiddleware, (req, res) => {
  const body = req.body || {};
  const version = String(body.version || '').trim();
  const changelog = typeof body.changelog === 'string' ? body.changelog : '';
  const min_stage = String(body.min_stage || '1.0.0').trim() || '1.0.0';

  if (!isValidVersion(version)) return res.status(400).json({ error: 'Invalid version (use e.g. 1.2.0)' });
  if (!isValidVersion(min_stage)) return res.status(400).json({ error: 'Invalid min_stage version' });
  if (stmts.findRelease.get(version)) {
    return res.status(409).json({ error: 'Release version already exists — PATCH it or use a new version' });
  }
  stmts.createRelease.run(version, changelog, min_stage);
  const rel = stmts.findRelease.get(version);
  res.json({
    ok: true,
    release: adminReleaseInfo(rel),
    upload_url: `/api/admin/releases/${encodeURIComponent(version)}/blob`,
  });
});

// Update changelog / min_stage (draft or published)
app.patch('/api/admin/releases/:version', adminMiddleware, (req, res) => {
  const rel = stmts.findRelease.get(req.params.version);
  if (!rel) return res.status(404).json({ error: 'Release not found' });
  const body = req.body || {};
  const changelog = typeof body.changelog === 'string' ? body.changelog : rel.changelog;
  const min_stage = body.min_stage !== undefined ? String(body.min_stage).trim() : rel.min_stage;
  if (!isValidVersion(min_stage)) return res.status(400).json({ error: 'Invalid min_stage version' });
  stmts.updateReleaseMeta.run(changelog, min_stage, req.params.version);
  res.json({ ok: true, release: adminReleaseInfo(stmts.findRelease.get(req.params.version)) });
});

// Step 2: upload encrypted client blob (VoidEFI vcrypt format: 24-byte header + ciphertext)
app.put('/api/admin/releases/:version/blob', adminMiddleware, express.raw({ type: '*/*', limit: '64mb' }), (req, res) => {
  const rel = stmts.findRelease.get(req.params.version);
  if (!rel) return res.status(404).json({ error: 'Release not found — create it first' });
  if (rel.is_current) {
    return res.status(409).json({ error: 'Release is already published — create a new version to change the client' });
  }
  const blob = req.body;
  if (!Buffer.isBuffer(blob) || blob.length < 32) {
    return res.status(400).json({ error: 'Empty or invalid blob' });
  }
  // Sanity-check the vcrypt header so nobody uploads a raw .exe by mistake.
  const magic = blob.readUInt32LE(0);
  const origSize = blob.readUInt32LE(4);
  if (magic !== 0x56584350) {
    return res.status(400).json({ error: 'Blob is not a VoidEFI vcrypt payload (magic mismatch)' });
  }
  if (24 + origSize !== blob.length) {
    return res.status(400).json({ error: 'Blob size does not match vcrypt header' });
  }

  const filename = `${rel.version}.bin`;
  const dest = path.join(RELEASES_DIR, filename);
  const tmp = dest + '.uploading';
  fs.writeFileSync(tmp, blob);
  fs.renameSync(tmp, dest);

  const sha256 = crypto.createHash('sha256').update(blob).digest('hex');
  stmts.updateReleaseBlob.run(filename, sha256, blob.length, rel.version);
  console.log(`[RELEASES] Uploaded ${rel.version} (${blob.length} bytes, sha256 ${sha256})`);
  res.json({ ok: true, release: adminReleaseInfo(stmts.findRelease.get(rel.version)) });
});

// Step 3: publish (set current + Discord changelog announcement)
app.post('/api/admin/releases/:version/publish', adminMiddleware, async (req, res) => {
  const rel = stmts.findRelease.get(req.params.version);
  if (!rel) return res.status(404).json({ error: 'Release not found' });
  if (!rel.ready || !rel.filename) return res.status(400).json({ error: 'Upload the blob before publishing' });
  if (!fs.existsSync(path.join(RELEASES_DIR, path.basename(rel.filename)))) {
    return res.status(400).json({ error: 'Blob file missing on server' });
  }
  const publishTx = db.transaction(() => {
    stmts.unpublishAllReleases.run();
    stmts.publishRelease.run(rel.version);
  });
  publishTx();

  const updated = stmts.findRelease.get(rel.version);
  let announced = false, announceError;
  if ((req.body || {}).announce !== false) {
    const result = await announceRelease(updated);
    announced = result.announced;
    announceError = result.reason;
  }
  console.log(`[RELEASES] Published ${rel.version}${announced ? ' (announced)' : ''}`);
  res.json({ ok: true, release: adminReleaseInfo(updated), announced, announce_error: announceError });
});

// Re-send Discord announcement for a release
app.post('/api/admin/releases/:version/announce', adminMiddleware, async (req, res) => {
  const rel = stmts.findRelease.get(req.params.version);
  if (!rel || !rel.ready) return res.status(404).json({ error: 'Release not found' });
  const result = await announceRelease(rel);
  res.json({ ok: result.announced, announced: result.announced, announce_error: result.reason });
});

// Delete a draft / old release (never the current one)
app.delete('/api/admin/releases/:version', adminMiddleware, (req, res) => {
  const rel = stmts.findRelease.get(req.params.version);
  if (!rel) return res.status(404).json({ error: 'Release not found' });
  if (rel.is_current) return res.status(409).json({ error: 'Cannot delete the current release' });
  if (rel.filename) {
    try { fs.unlinkSync(path.join(RELEASES_DIR, path.basename(rel.filename))); } catch {}
  }
  stmts.deleteRelease.run(rel.version);
  res.json({ ok: true, deleted: rel.version });
});

// ─── HEALTH & EXPIRY CRON ───

app.get('/api/health', (req, res) => {
  res.json({ status: 'online', timestamp: new Date().toISOString(), name: 'Void Backend' });
});

// Check expired subscriptions every 5 minutes
setInterval(() => {
  const count = checkExpired();
  if (count > 0) console.log(`[CRON] Expired ${count} subscriptions`);
}, 5 * 60 * 1000);

// ─── START ───

app.listen(PORT, () => {
  console.log(`\n  ╔══════════════════════════════════╗`);
  console.log(`  ║   VOID BACKEND — v1.0.0          ║`);
  console.log(`  ║   Port: ${PORT}                      ║`);
  console.log(`  ╚══════════════════════════════════╝\n`);
  // Run expiry check on boot
  checkExpired();
});
