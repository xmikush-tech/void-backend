// ─── server.js ── Void Backend API ───
// *the server boots in silence, listens on the port like a sniper on a rooftop — patient, precise*

require('dotenv').config();
const express = require('express');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const {
  createUser, authenticate, bindHwid, resetHwid,
  renewSubscription, checkExpired, logAuth,
  stmts, daysLeft, generateKey, calcExpiry
} = require('./db');

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'void-default-secret-change-me';
const SELLIX_SECRET = process.env.SELLIX_WEBHOOK_SECRET || '';
const ADMIN_PASS = process.env.ADMIN_PASSWORD || 'admin';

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
  const key = req.headers['x-admin-key'];
  if (key !== ADMIN_PASS) return res.status(403).json({ error: 'Forbidden' });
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

// ─── USER DASHBOARD ROUTES ───

// Get own profile
app.get('/api/me', authMiddleware, (req, res) => {
  const user = stmts.findById.get(req.userId);
  if (!user) return res.status(404).json({ error: 'User not found' });

  res.json({
    id: user.id,
    username: user.username,
    email: user.email,
    license_key: user.license_key,
    hwid: user.hwid ? `${user.hwid.slice(0, 8)}...` : null,
    hwid_bound: !!user.hwid,
    hwid_resets: user.hwid_resets,
    plan: user.plan,
    expires_at: user.expires_at,
    days_left: daysLeft(user.expires_at),
    status: user.status,
  });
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

// ─── LOADER AUTH ── called by the PowerShell loader ───

app.post('/api/loader/auth', (req, res) => {
  const { license_key, hwid } = req.body;
  if (!license_key || !hwid) return res.status(400).json({ error: 'Missing license_key or hwid' });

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
    // The loader uses this token to download the payload
    session_token: jwt.sign({ id: user.id, type: 'loader' }, JWT_SECRET, { expiresIn: '5m' }),
  });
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

        // In production, you'd send an email here with the credentials
        // For now, Sellix can deliver the credentials via its own email system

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
  res.json({ total: count.count, users });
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

// Manual user creation by admin
app.post('/api/admin/create-user', adminMiddleware, (req, res) => {
  const { username, email, password, plan } = req.body;
  if (!username || !email || !password || !plan) {
    return res.status(400).json({ error: 'Missing fields' });
  }
  try {
    const user = createUser({ username, email, password, plan });
    res.json({ ok: true, user });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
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
