require('dotenv').config();
const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const { Pool } = require('pg');

const app = express();
const PORT = process.env.PORT || 3000;

const ADMIN_EMAIL = (process.env.ADMIN_EMAIL || 'ashuchakor.ca@gmail.com').toLowerCase();
const ADMIN_USERNAME = (process.env.ADMIN_USERNAME || 'ashutoshadmin').toLowerCase();
const DEFAULT_ADMIN_PASS = process.env.ADMIN_PASS || 'admin@1234';

app.use(cors());
app.use(express.json({ limit: '10mb' }));

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false }
});

function genUserId() {
  return 'TRD-' + Math.random().toString(36).substring(2, 10).toUpperCase();
}

function getIstHour() {
  const now = new Date();
  const ist = new Date(now.getTime() + now.getTimezoneOffset() * 60000 + 5.5 * 3600000);
  return String(ist.getHours()).padStart(2, '0');
}

async function logTraffic(eventType = 'VISIT') {
  try {
    await pool.query('INSERT INTO traffic_logs (ist_hour, event_type) VALUES ($1, $2)', [getIstHour(), eventType]);
  } catch (_) {}
}

async function seedAdmin() {
  const exists = await pool.query('SELECT id FROM users WHERE email = $1', [ADMIN_EMAIL]);
  if (exists.rowCount === 0) {
    const hash = await bcrypt.hash(DEFAULT_ADMIN_PASS, 10);
    await pool.query(
      `INSERT INTO users (user_id, first_name, last_name, email, password_hash, username, username_locked, is_admin)
       VALUES ($1, $2, $3, $4, $5, $6, TRUE, TRUE)`,
      [genUserId(), 'Ashutosh', 'Admin', ADMIN_EMAIL, hash, ADMIN_USERNAME]
    );
    await pool.query('INSERT INTO trading_plans (user_email) VALUES ($1) ON CONFLICT DO NOTHING', [ADMIN_EMAIL]);
  }
}

// Health check
app.get('/', (req, res) => {
  res.json({ ok: true, service: 'Trading Journal API', status: 'running' });
});

// 1. Signup (Strict 1 email = 1 account)
app.post('/api/auth/signup', async (req, res) => {
  try {
    const { firstName = '', lastName = '', email = '', password = '' } = req.body;
    const cleanEmail = String(email).trim().toLowerCase();
    if (!cleanEmail || !password || password.length < 6) {
      return res.status(400).json({ error: 'Valid email and password (min 6 chars) required.' });
    }
    const existing = await pool.query('SELECT id FROM users WHERE email = $1', [cleanEmail]);
    if (existing.rowCount > 0) {
      return res.status(409).json({ error: 'This email is already registered. Please Sign In.' });
    }
    const hash = await bcrypt.hash(password, 10);
    const userId = genUserId();
    const isAdmin = cleanEmail === ADMIN_EMAIL;

    await pool.query(
      `INSERT INTO users (user_id, first_name, last_name, email, password_hash, is_admin)
       VALUES ($1, $2, $3, $4, $5, $6)`,
      [userId, firstName.trim(), lastName.trim(), cleanEmail, hash, isAdmin]
    );

    const cfg = await pool.query('SELECT default_start_balance, default_max_trades_per_day FROM admin_settings WHERE id = 1');
    const startBal = cfg.rows[0]?.default_start_balance || 10;
    const maxTr = cfg.rows[0]?.default_max_trades_per_day || 3;

    await pool.query(
      `INSERT INTO trading_plans (user_email, start_balance, target_balance, max_trades_per_day)
       VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING`,
      [cleanEmail, startBal, Number(startBal) * 20, maxTr]
    );

    await logTraffic('SIGNUP');
    res.json({
      user: { userId, firstName, lastName, email: cleanEmail, username: '', usernameLocked: false, isAdmin }
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// 2. Login (Email or @username)
app.post('/api/auth/login', async (req, res) => {
  try {
    const rawId = String(req.body.identifier || '').trim().toLowerCase().replace(/^@/, '');
    const password = String(req.body.password || '');
    const q = await pool.query(
      `SELECT * FROM users WHERE email = $1 OR LOWER(username) = $1 LIMIT 1`,
      [rawId]
    );
    if (q.rowCount === 0) return res.status(401).json({ error: 'Invalid credentials.' });
    const u = q.rows[0];
    const ok = await bcrypt.compare(password, u.password_hash);
    if (!ok) return res.status(401).json({ error: 'Invalid credentials.' });

    await pool.query(
      `UPDATE users SET last_active_at = CURRENT_TIMESTAMP,
       active_days = CASE WHEN last_active_at::date < CURRENT_DATE THEN active_days + 1 ELSE active_days END
       WHERE email = $1`,
      [u.email]
    );

    await logTraffic('LOGIN');
    res.json({
      user: {
        userId: u.user_id,
        firstName: u.first_name,
        lastName: u.last_name,
        email: u.email,
        username: u.username || '',
        usernameLocked: u.username_locked,
        isAdmin: u.is_admin || u.email === ADMIN_EMAIL
      }
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// 3. One-time Unique Username
app.post('/api/account/username', async (req, res) => {
  try {
    const email = String(req.body.email || '').trim().toLowerCase();
    const username = String(req.body.username || '').trim().toLowerCase().replace(/[^a-z0-9_]/g, '');
    if (username.length < 3) return res.status(400).json({ error: 'Minimum 3 characters.' });

    const uq = await pool.query('SELECT username_locked FROM users WHERE email = $1', [email]);
    if (uq.rowCount === 0) return res.status(404).json({ error: 'User not found.' });
    if (uq.rows[0].username_locked) return res.status(403).json({ error: 'Username is permanently locked.' });

    const taken = await pool.query('SELECT id FROM users WHERE LOWER(username) = $1', [username]);
    if (taken.rowCount > 0) return res.status(409).json({ error: 'Username already taken.' });

    await pool.query('UPDATE users SET username = $1, username_locked = TRUE WHERE email = $2', [username, email]);
    res.json({ ok: true, username, usernameLocked: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// 4. Change Password
app.post('/api/account/password', async (req, res) => {
  try {
    const email = String(req.body.email || '').trim().toLowerCase();
    const oldPassword = String(req.body.oldPassword || '');
    const newPassword = String(req.body.newPassword || '');
    if (newPassword.length < 6) return res.status(400).json({ error: 'New password must be 6+ chars.' });

    const q = await pool.query('SELECT password_hash FROM users WHERE email = $1', [email]);
    if (q.rowCount === 0) return res.status(404).json({ error: 'User not found.' });
    const ok = await bcrypt.compare(oldPassword, q.rows[0].password_hash);
    if (!ok) return res.status(401).json({ error: 'Old password is incorrect.' });

    const hash = await bcrypt.hash(newPassword, 10);
    await pool.query('UPDATE users SET password_hash = $1 WHERE email = $2', [hash, email]);
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// 5. Get Workspace (Plan + Trades)
app.get('/api/workspace', async (req, res) => {
  try {
    const email = String(req.query.email || '').trim().toLowerCase();
    if (!email) return res.status(400).json({ error: 'Email required.' });
    const planQ = await pool.query('SELECT * FROM trading_plans WHERE user_email = $1', [email]);
    const tradesQ = await pool.query('SELECT * FROM trades WHERE user_email = $1 ORDER BY trade_date ASC, id ASC', [email]);
    res.json({
      plan: planQ.rows[0] || null,
      trades: tradesQ.rows
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// 6. Save Single Trade or Bulk Import (Excel / CSV)
app.post('/api/trades/bulk', async (req, res) => {
  try {
    const email = String(req.body.email || '').trim().toLowerCase();
    const trades = Array.isArray(req.body.trades) ? req.body.trades : [];
    let inserted = 0;

    for (const t of trades) {
      const uid = t.trade_uid || ('T-' + Date.now() + '-' + Math.random().toString(36).slice(2, 7));
      await pool.query(
        `INSERT INTO trades (trade_uid, user_email, trade_date, pair, direction, level, lot_size, entry_price, exit_price, captured_pips, pnl, result, withdrawal, mindset, notes, source)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)
         ON CONFLICT (trade_uid) DO NOTHING`,
        [
          uid, email, t.date || new Date().toISOString().slice(0, 10),
          String(t.pair || 'XAUUSD').toUpperCase(),
          String(t.dir || 'BUY').toUpperCase().includes('SELL') ? 'SELL' : 'BUY',
          Number(t.level) || 1, Number(t.lot) || 0.01,
          Number(t.entry) || 0, Number(t.exit) || 0,
          Number(t.pips) || 0, Number(t.pnl) || 0,
          String(t.outcome || 'WIN').toUpperCase(),
          Number(t.withdrawal) || 0,
          t.mindset || 'Calm / Disciplined', t.notes || '', t.source || 'IMPORT'
        ]
      );
      inserted++;
    }
    await logTraffic('TRADE');
    res.json({ ok: true, inserted });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// 7. News Endpoint
app.get('/api/news', async (req, res) => {
  try {
    const q = await pool.query('SELECT * FROM news_events ORDER BY is_upcoming DESC, id ASC');
    res.json({ events: q.rows });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// 8. Admin Overview Endpoint
app.get('/api/admin/overview', async (req, res) => {
  try {
    const usersQ = await pool.query('SELECT user_id, first_name, last_name, email, username, active_days, last_active_at, is_admin FROM users ORDER BY created_at DESC');
    const tradesQ = await pool.query('SELECT user_email, pair, direction, lot_size, pnl, mindset FROM trades');
    const trafficQ = await pool.query('SELECT ist_hour, COUNT(*)::int AS hits FROM traffic_logs GROUP BY ist_hour ORDER BY ist_hour');
    res.json({ users: usersQ.rows, trades: tradesQ.rows, traffic: trafficQ.rows });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// 9. Admin Delete User
app.delete('/api/admin/user/:email', async (req, res) => {
  try {
    const email = String(req.params.email || '').trim().toLowerCase();
    if (email === ADMIN_EMAIL) return res.status(403).json({ error: 'Cannot delete admin.' });
    await pool.query('DELETE FROM users WHERE email = $1', [email]);
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.listen(PORT, async () => {
  console.log(`Trading Journal API running on port ${PORT}`);
  try {
    await seedAdmin();
    console.log('Database connected and admin seeded.');
  } catch (e) {
    console.error('Startup DB notice:', e.message);
  }
});
