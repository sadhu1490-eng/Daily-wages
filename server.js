const express = require('express');
const { Pool } = require('pg');
const crypto = require('crypto');
const path = require('path');

const app = express();
const dbUrl = process.env.DATABASE_URL || '';
const isLocal = !dbUrl || /localhost|127\.0\.0\.1/.test(dbUrl);

const pool = new Pool({
  connectionString: dbUrl || undefined,
  ssl: isLocal ? false : { rejectUnauthorized: false }
});

const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');
const newSalt = () => crypto.randomBytes(8).toString('hex');
const newToken = () => crypto.randomBytes(32).toString('hex');

app.use(express.json({ limit: '50mb' }));
app.use(express.static(path.join(__dirname, 'public')));

async function initDb() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS categories (
      id TEXT PRIMARY KEY, name TEXT NOT NULL, wage NUMERIC(12,2) NOT NULL DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS employees (
      id TEXT PRIMARY KEY, name TEXT NOT NULL, gender TEXT,
      category_id TEXT NOT NULL REFERENCES categories(id),
      bank_name TEXT, bank_account_number TEXT, ifsc_code TEXT,
      designation TEXT, address TEXT, esic_number TEXT, epf_number TEXT
    );
    CREATE TABLE IF NOT EXISTS attendance (
      attendance_date DATE NOT NULL,
      employee_id TEXT NOT NULL REFERENCES employees(id) ON DELETE CASCADE,
      status TEXT NOT NULL CHECK (status IN ('P','A','H')),
      PRIMARY KEY (attendance_date, employee_id)
    );
    CREATE TABLE IF NOT EXISTS overtime (
      month TEXT NOT NULL,
      employee_id TEXT NOT NULL REFERENCES employees(id) ON DELETE CASCADE,
      hours NUMERIC(8,2) NOT NULL DEFAULT 0,
      PRIMARY KEY (month, employee_id)
    );
    CREATE TABLE IF NOT EXISTS recovery (
      month TEXT NOT NULL,
      employee_id TEXT NOT NULL REFERENCES employees(id) ON DELETE CASCADE,
      amount NUMERIC(12,2) NOT NULL DEFAULT 0,
      PRIMARY KEY (month, employee_id)
    );
    CREATE TABLE IF NOT EXISTS deductions (
      id TEXT PRIMARY KEY, name TEXT NOT NULL,
      type TEXT NOT NULL CHECK (type IN ('rate','percent')),
      value NUMERIC(12,2) NOT NULL
    );
    CREATE TABLE IF NOT EXISTS bonuses (
      year INTEGER NOT NULL,
      category_id TEXT NOT NULL REFERENCES categories(id) ON DELETE CASCADE,
      rate NUMERIC(6,2) NOT NULL DEFAULT 0,
      PRIMARY KEY (year, category_id)
    );
    CREATE TABLE IF NOT EXISTS users (
      username TEXT PRIMARY KEY, name TEXT NOT NULL,
      role TEXT NOT NULL CHECK (role IN ('admin','employee')),
      salt TEXT NOT NULL, hash TEXT NOT NULL,
      active BOOLEAN NOT NULL DEFAULT TRUE,
      must_change BOOLEAN NOT NULL DEFAULT FALSE,
      employee_id TEXT, created_by TEXT,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS sessions (
      token TEXT PRIMARY KEY,
      username TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
      expires_at TIMESTAMPTZ NOT NULL
    );
    CREATE TABLE IF NOT EXISTS settings (
      key TEXT PRIMARY KEY, value JSONB NOT NULL
    );
    CREATE INDEX IF NOT EXISTS attendance_date_idx ON attendance (attendance_date);
  `);
  const r = await pool.query('SELECT COUNT(*) FROM users');
  if (parseInt(r.rows[0].count, 10) === 0) {
    const salt = newSalt();
    await pool.query(
      `INSERT INTO users (username, name, role, salt, hash, active, created_by)
       VALUES ('admin', 'Administrator', 'admin', $1, $2, TRUE, 'system')`,
      [salt, sha256(salt + 'admin123')]
    );
    console.log('[init] Seeded admin / admin123');
  }
}
initDb().catch(e => console.error('DB init error:', e.message));

async function getUser(req) {
  const auth = req.headers.authorization || '';
  const token = auth.startsWith('Bearer ') ? auth.slice(7) : '';
  if (!token) return null;
  const r = await pool.query(
    `SELECT u.* FROM sessions s JOIN users u ON u.username = s.username
     WHERE s.token = $1 AND s.expires_at > NOW() AND u.active = TRUE`,
    [token]
  );
  return r.rows[0] || null;
}
const auth = (role) => async (req, res, next) => {
  const u = await getUser(req).catch(() => null);
  if (!u) return res.status(401).json({ error: 'Not authenticated' });
  if (role === 'admin' && u.role !== 'admin') return res.status(403).json({ error: 'Admin only' });
  req.user = u;
  req.token = (req.headers.authorization || '').slice(7);
  next();
};

// ===== Auth =====
app.post('/api/login', async (req, res) => {
  try {
    const { username, password } = req.body || {};
    if (!username || !password) return res.status(400).json({ error: 'Username and password required' });
    const r = await pool.query('SELECT * FROM users WHERE username = $1', [String(username).toLowerCase()]);
    const u = r.rows[0];
    if (!u || u.active === false || sha256(u.salt + password) !== u.hash)
      return res.status(401).json({ error: 'Invalid credentials' });
    const token = newToken();
    await pool.query(
      `INSERT INTO sessions (token, username, expires_at)
       VALUES ($1, $2, NOW() + interval '30 days')`,
      [token, u.username]
    );
    res.json({
      token,
      user: { username: u.username, name: u.name, role: u.role, employeeId: u.employee_id, mustChange: u.must_change }
    });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/logout', auth(), async (req, res) => {
  await pool.query('DELETE FROM sessions WHERE token = $1', [req.token]);
  res.json({ ok: true });
});

app.get('/api/me', auth(), (req, res) => {
  const u = req.user;
  res.json({ username: u.username, name: u.name, role: u.role, employeeId: u.employee_id, mustChange: u.must_change });
});

app.post('/api/change-password', auth(), async (req, res) => {
  try {
    const { oldPassword, newPassword } = req.body || {};
    if (!newPassword || newPassword.length < 6)
      return res.status(400).json({ error: 'New password must be at least 6 characters' });
    const u = req.user;
    if (sha256(u.salt + oldPassword) !== u.hash)
      return res.status(400).json({ error: 'Current password is incorrect' });
    const salt = newSalt();
    await pool.query(
      'UPDATE users SET salt = $1, hash = $2, must_change = FALSE WHERE username = $3',
      [salt, sha256(salt + newPassword), u.username]
    );
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ===== Bootstrap =====
app.get('/api/bootstrap', auth(), async (req, res) => {
  try {
    const [cats, emps, deds, bonuses, settings] = await Promise.all([
      pool.query('SELECT id, name, wage FROM categories ORDER BY name'),
      pool.query('SELECT * FROM employees ORDER BY id'),
      pool.query('SELECT * FROM deductions ORDER BY name'),
      pool.query('SELECT * FROM bonuses'),
      pool.query('SELECT key, value FROM settings')
    ]);
    const settingsObj = {};
    settings.rows.forEach(r => { settingsObj[r.key] = r.value; });
    const bonusesObj = {};
    bonuses.rows.forEach(r => {
      const y = String(r.year);
      if (!bonusesObj[y]) bonusesObj[y] = {};
      bonusesObj[y][r.category_id] = Number(r.rate);
    });
    res.json({
      categories: cats.rows.map(c => ({ id: c.id, name: c.name, wage: Number(c.wage) })),
      employees: emps.rows.map(e => ({
        id: e.id, name: e.name, gender: e.gender || '', categoryId: e.category_id,
        bankName: e.bank_name || '', bankAccountNumber: e.bank_account_number || '',
        ifscCode: e.ifsc_code || '', designation: e.designation || '',
        address: e.address || '', esicNumber: e.esic_number || '', epfNumber: e.epf_number || ''
      })),
      deductions: deds.rows.map(d => ({ id: d.id, name: d.name, type: d.type, value: Number(d.value) })),
      bonuses: bonusesObj,
      settings: settingsObj
    });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ===== Save sections =====
app.post('/api/save/categories', auth('admin'), async (req, res) => {
  const { categories } = req.body || {};
  if (!Array.isArray(categories)) return res.status(400).json({ error: 'Invalid payload' });
  const c = await pool.connect();
  try {
    await c.query('BEGIN');
    for (const x of categories) {
      await c.query(
        `INSERT INTO categories (id, name, wage) VALUES ($1,$2,$3)
         ON CONFLICT (id) DO UPDATE SET name=EXCLUDED.name, wage=EXCLUDED.wage`,
        [x.id, x.name, x.wage || 0]);
    }
    const ids = categories.map(x => x.id);
    if (ids.length) await c.query(`DELETE FROM categories WHERE id NOT IN (${ids.map((_, i) => '$' + (i + 1)).join(',')})`, ids);
    else await c.query('DELETE FROM categories');
    await c.query('COMMIT'); res.json({ ok: true });
  } catch (e) { await c.query('ROLLBACK'); res.status(500).json({ error: e.message }); }
  finally { c.release(); }
});

app.post('/api/save/employees', auth('admin'), async (req, res) => {
  const { employees } = req.body || {};
  if (!Array.isArray(employees)) return res.status(400).json({ error: 'Invalid payload' });
  const c = await pool.connect();
  try {
    await c.query('BEGIN');
    for (const e of employees) {
      await c.query(
        `INSERT INTO employees (id, name, gender, category_id, bank_name, bank_account_number,
          ifsc_code, designation, address, esic_number, epf_number)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
         ON CONFLICT (id) DO UPDATE SET name=EXCLUDED.name, gender=EXCLUDED.gender,
           category_id=EXCLUDED.category_id, bank_name=EXCLUDED.bank_name,
           bank_account_number=EXCLUDED.bank_account_number, ifsc_code=EXCLUDED.ifsc_code,
           designation=EXCLUDED.designation, address=EXCLUDED.address,
           esic_number=EXCLUDED.esic_number, epf_number=EXCLUDED.epf_number`,
        [e.id, e.name, e.gender || null, e.categoryId, e.bankName || null,
         e.bankAccountNumber || null, e.ifscCode || null, e.designation || null,
         e.address || null, e.esicNumber || null, e.epfNumber || null]);
    }
    const ids = employees.map(e => e.id);
    if (ids.length) await c.query(`DELETE FROM employees WHERE id NOT IN (${ids.map((_, i) => '$' + (i + 1)).join(',')})`, ids);
    else await c.query('DELETE FROM employees');
    await c.query('COMMIT'); res.json({ ok: true });
  } catch (e) { await c.query('ROLLBACK'); res.status(500).json({ error: e.message }); }
  finally { c.release(); }
});

app.post('/api/save/deductions', auth('admin'), async (req, res) => {
  const { deductions } = req.body || {};
  if (!Array.isArray(deductions)) return res.status(400).json({ error: 'Invalid payload' });
  const c = await pool.connect();
  try {
    await c.query('BEGIN');
    for (const d of deductions) {
      await c.query(
        `INSERT INTO deductions (id, name, type, value) VALUES ($1,$2,$3,$4)
         ON CONFLICT (id) DO UPDATE SET name=EXCLUDED.name, type=EXCLUDED.type, value=EXCLUDED.value`,
        [d.id, d.name, d.type, d.value]);
    }
    const ids = deductions.map(d => d.id);
    if (ids.length) await c.query(`DELETE FROM deductions WHERE id NOT IN (${ids.map((_, i) => '$' + (i + 1)).join(',')})`, ids);
    else await c.query('DELETE FROM deductions');
    await c.query('COMMIT'); res.json({ ok: true });
  } catch (e) { await c.query('ROLLBACK'); res.status(500).json({ error: e.message }); }
  finally { c.release(); }
});

app.post('/api/save/bonuses', auth('admin'), async (req, res) => {
  const { bonuses } = req.body || {};
  const c = await pool.connect();
  try {
    await c.query('BEGIN');
    await c.query('DELETE FROM bonuses');
    for (const y of Object.keys(bonuses || {})) {
      for (const cid of Object.keys(bonuses[y])) {
        await c.query('INSERT INTO bonuses (year, category_id, rate) VALUES ($1,$2,$3)',
          [parseInt(y, 10), cid, Number(bonuses[y][cid]) || 0]);
      }
    }
    await c.query('COMMIT'); res.json({ ok: true });
  } catch (e) { await c.query('ROLLBACK'); res.status(500).json({ error: e.message }); }
  finally { c.release(); }
});

app.post('/api/save/settings', auth('admin'), async (req, res) => {
  const { settings } = req.body || {};
  const c = await pool.connect();
  try {
    await c.query('BEGIN');
    for (const k of Object.keys(settings || {})) {
      await c.query(
        `INSERT INTO settings (key, value) VALUES ($1,$2)
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`,
        [k, JSON.stringify(settings[k])]
      );
    }
    await c.query('COMMIT'); res.json({ ok: true });
  } catch (e) { await c.query('ROLLBACK'); res.status(500).json({ error: e.message }); }
  finally { c.release(); }
});

// ===== Month data =====
app.get('/api/month/:month', auth(), async (req, res) => {
  const { month } = req.params;
  if (!/^\d{4}-\d{2}$/.test(month)) return res.status(400).json({ error: 'Invalid month' });
  try {
    const [att, ot, rec] = await Promise.all([
      pool.query(`SELECT to_char(attendance_date, 'YYYY-MM-DD') AS d, employee_id, status
                  FROM attendance WHERE to_char(attendance_date, 'YYYY-MM') = $1`, [month]),
      pool.query('SELECT employee_id, hours FROM overtime WHERE month = $1', [month]),
      pool.query('SELECT employee_id, amount FROM recovery WHERE month = $1', [month])
    ]);
    const attendance = {}, overtime = {}, recovery = {};
    att.rows.forEach(r => { attendance[r.d + '|' + r.employee_id] = r.status; });
    ot.rows.forEach(r => { overtime[month + '|' + r.employee_id] = Number(r.hours); });
    rec.rows.forEach(r => { recovery[month + '|' + r.employee_id] = Number(r.amount); });
    res.json({ attendance, overtime, recovery });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/save/month/:month', auth('admin'), async (req, res) => {
  const { month } = req.params;
  if (!/^\d{4}-\d{2}$/.test(month)) return res.status(400).json({ error: 'Invalid month' });
  const { attendance = {}, overtime = {}, recovery = {} } = req.body || {};
  const c = await pool.connect();
  try {
    await c.query('BEGIN');
    await c.query("DELETE FROM attendance WHERE to_char(attendance_date, 'YYYY-MM') = $1", [month]);
    await c.query('DELETE FROM overtime WHERE month = $1', [month]);
    await c.query('DELETE FROM recovery WHERE month = $1', [month]);
    for (const k of Object.keys(attendance)) {
      const [date, empId] = k.split('|');
      await c.query('INSERT INTO attendance (attendance_date, employee_id, status) VALUES ($1,$2,$3)',
        [date, empId, attendance[k]]);
    }
    for (const k of Object.keys(overtime)) {
      if (Number(overtime[k]) === 0) continue;
      const [m, empId] = k.split('|');
      await c.query('INSERT INTO overtime (month, employee_id, hours) VALUES ($1,$2,$3)', [m, empId, overtime[k]]);
    }
    for (const k of Object.keys(recovery)) {
      if (Number(recovery[k]) === 0) continue;
      const [m, empId] = k.split('|');
      await c.query('INSERT INTO recovery (month, employee_id, amount) VALUES ($1,$2,$3)', [m, empId, recovery[k]]);
    }
    await c.query('COMMIT'); res.json({ ok: true });
  } catch (e) { await c.query('ROLLBACK'); res.status(500).json({ error: e.message }); }
  finally { c.release(); }
});

// ===== Users =====
app.get('/api/users', auth('admin'), async (req, res) => {
  const r = await pool.query(
    'SELECT username, name, role, active, must_change, employee_id, created_by, created_at FROM users ORDER BY username');
  res.json(r.rows.map(u => ({
    username: u.username, name: u.name, role: u.role, active: u.active,
    mustChange: u.must_change, empId: u.employee_id,
    createdBy: u.created_by, createdAt: u.created_at
  })));
});

app.post('/api/users', auth('admin'), async (req, res) => {
  try {
    const { username, name, role, employeeId, password } = req.body || {};
    if (!username || !name || !password || password.length < 6)
      return res.status(400).json({ error: 'Missing fields or password too short' });
    if (!['admin', 'employee'].includes(role))
      return res.status(400).json({ error: 'Invalid role' });
    const salt = newSalt();
    await pool.query(
      `INSERT INTO users (username, name, role, salt, hash, active, must_change, employee_id, created_by)
       VALUES ($1,$2,$3,$4,$5,TRUE,TRUE,$6,$7)`,
      [username.toLowerCase(), name, role, salt, sha256(salt + password), employeeId || null, req.user.username]);
    res.json({ ok: true });
  } catch (e) {
    if (e.code === '23505') return res.status(400).json({ error: 'Username already exists' });
    res.status(500).json({ error: e.message });
  }
});

app.put('/api/users/:username', auth('admin'), async (req, res) => {
  const un = req.params.username;
  const { name, role, employeeId, active, password } = req.body || {};
  if (!['admin', 'employee'].includes(role)) return res.status(400).json({ error: 'Invalid role' });
  try {
    if (password) {
      if (password.length < 6) return res.status(400).json({ error: 'Password too short' });
      const salt = newSalt();
      await pool.query('UPDATE users SET salt=$1, hash=$2, must_change=TRUE WHERE username=$3',
        [salt, sha256(salt + password), un]);
    }
    await pool.query(
      'UPDATE users SET name=$1, role=$2, employee_id=$3, active=$4 WHERE username=$5',
      [name, role, role === 'employee' ? (employeeId || null) : null, active !== false, un]);
    res.json({ ok: true });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.delete('/api/users/:username', auth('admin'), async (req, res) => {
  const un = req.params.username;
  if (un === req.user.username) return res.status(400).json({ error: 'Cannot delete yourself' });
  const r = await pool.query(
    'SELECT COUNT(*) FROM users WHERE role=$1 AND active=TRUE AND username!=$2', ['admin', un]);
  if (parseInt(r.rows[0].count, 10) === 0)
    return res.status(400).json({ error: 'At least one admin required' });
  await pool.query('DELETE FROM users WHERE username = $1', [un]);
  res.json({ ok: true });
});

// ===== Backup / Restore / Reset =====
app.get('/api/backup', auth('admin'), async (req, res) => {
  try {
    const [cats, emps, att, ot, rec, deds, bonuses, settings] = await Promise.all([
      pool.query('SELECT * FROM categories'),
      pool.query('SELECT * FROM employees'),
      pool.query(`SELECT to_char(attendance_date,'YYYY-MM-DD') AS d, employee_id, status FROM attendance`),
      pool.query('SELECT * FROM overtime'),
      pool.query('SELECT * FROM recovery'),
      pool.query('SELECT * FROM deductions'),
      pool.query('SELECT * FROM bonuses'),
      pool.query('SELECT * FROM settings')
    ]);
    const attendance = {}, overtime = {}, recovery = {};
    att.rows.forEach(r => { attendance[r.d + '|' + r.employee_id] = r.status; });
    ot.rows.forEach(r => { overtime[r.month + '|' + r.employee_id] = Number(r.hours); });
    rec.rows.forEach(r => { recovery[r.month + '|' + r.employee_id] = Number(r.amount); });
    const bonusesObj = {};
    bonuses.rows.forEach(r => {
      if (!bonusesObj[r.year]) bonusesObj[r.year] = {};
      bonusesObj[r.year][r.category_id] = Number(r.rate);
    });
    const settingsObj = {};
    settings.rows.forEach(r => { settingsObj[r.key] = r.value; });
    res.json({
      categories: cats.rows.map(c => ({ id: c.id, name: c.name, wage: Number(c.wage) })),
      employees: emps.rows.map(e => ({
        id: e.id, name: e.name, gender: e.gender || '', categoryId: e.category_id,
        bankName: e.bank_name || '', bankAccountNumber: e.bank_account_number || '',
        ifscCode: e.ifsc_code || '', designation: e.designation || '',
        address: e.address || '', esicNumber: e.esic_number || '', epfNumber: e.epf_number || ''
      })),
      attendance, overtime, recovery,
      deductions: deds.rows.map(d => ({ id: d.id, name: d.name, type: d.type, value: Number(d.value) })),
      bonuses: bonusesObj, settings: settingsObj
    });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/restore', auth('admin'), async (req, res) => {
  const data = req.body || {};
  if (!Array.isArray(data.categories) || !Array.isArray(data.employees))
    return res.status(400).json({ error: 'Invalid backup' });
  const c = await pool.connect();
  try {
    await c.query('BEGIN');
    for (const t of ['attendance', 'overtime', 'recovery', 'employees', 'categories', 'deductions', 'bonuses', 'settings'])
      await c.query('DELETE FROM ' + t);
    for (const x of data.categories)
      await c.query('INSERT INTO categories (id, name, wage) VALUES ($1,$2,$3)', [x.id, x.name, x.wage || 0]);
    for (const e of data.employees)
      await c.query(`INSERT INTO employees (id,name,gender,category_id,bank_name,bank_account_number,
        ifsc_code,designation,address,esic_number,epf_number) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
        [e.id, e.name, e.gender || null, e.categoryId, e.bankName || null, e.bankAccountNumber || null,
         e.ifscCode || null, e.designation || null, e.address || null, e.esicNumber || null, e.epfNumber || null]);
    for (const k of Object.keys(data.attendance || {})) {
      const [date, empId] = k.split('|');
      await c.query('INSERT INTO attendance (attendance_date, employee_id, status) VALUES ($1,$2,$3)',
        [date, empId, data.attendance[k]]);
    }
    for (const k of Object.keys(data.overtime || {})) {
      if (Number(data.overtime[k]) === 0) continue;
      const [m, empId] = k.split('|');
      await c.query('INSERT INTO overtime (month, employee_id, hours) VALUES ($1,$2,$3)', [m, empId, data.overtime[k]]);
    }
    for (const k of Object.keys(data.recovery || {})) {
      if (Number(data.recovery[k]) === 0) continue;
      const [m, empId] = k.split('|');
      await c.query('INSERT INTO recovery (month, employee_id, amount) VALUES ($1,$2,$3)', [m, empId, data.recovery[k]]);
    }
    for (const d of (data.deductions || []))
      await c.query('INSERT INTO deductions (id, name, type, value) VALUES ($1,$2,$3,$4)', [d.id, d.name, d.type, d.value]);
    for (const y of Object.keys(data.bonuses || {}))
      for (const cid of Object.keys(data.bonuses[y]))
        await c.query('INSERT INTO bonuses (year, category_id, rate) VALUES ($1,$2,$3)',
          [parseInt(y, 10), cid, Number(data.bonuses[y][cid]) || 0]);
    for (const k of Object.keys(data.settings || {}))
      await c.query('INSERT INTO settings (key, value) VALUES ($1,$2)', [k, JSON.stringify(data.settings[k])]);
    await c.query('COMMIT'); res.json({ ok: true });
  } catch (e) { await c.query('ROLLBACK'); res.status(500).json({ error: e.message }); }
  finally { c.release(); }
});

app.post('/api/reset', auth('admin'), async (req, res) => {
  const c = await pool.connect();
  try {
    await c.query('BEGIN');
    for (const t of ['attendance', 'overtime', 'recovery', 'employees', 'categories', 'deductions', 'bonuses', 'settings'])
      await c.query('DELETE FROM ' + t);
    await c.query('COMMIT'); res.json({ ok: true });
  } catch (e) { await c.query('ROLLBACK'); res.status(500).json({ error: e.message }); }
  finally { c.release(); }
});

app.get('/health', async (req, res) => {
  try { await pool.query('SELECT 1'); res.json({ ok: true }); }
  catch (e) { res.status(500).json({ error: e.message }); }
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log('Listening on', PORT));
