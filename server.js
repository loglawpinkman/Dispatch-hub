// server.js — MULTI-TENANT BACKEND (per-user data isolation)
require('dotenv').config();
const express = require('express');
const cookieSession = require('cookie-session');
const bcrypt = require('bcryptjs');
const multer = require('multer');
const path = require('path');
const fs = require('fs');

const { initDb, getDb, seedSampleData } = require('./db');
const google = require('./services/google');
const dat = require('./services/dat');
const ai = require('./services/ai');

const app = express();
const PORT = process.env.PORT || 3000;

app.use(express.json({ limit: '15mb' }));
app.use(express.urlencoded({ extended: true, limit: '15mb' }));
app.use(cookieSession({
  name: 'dispatch_sess',
  keys: [process.env.SESSION_SECRET || 'dispatch-secret-99'],
  maxAge: 7 * 24 * 60 * 60 * 1000
}));

const UPLOAD_DIR = path.join(process.env.DATA_DIR || path.join(__dirname, 'data'), 'uploads');
if (!fs.existsSync(UPLOAD_DIR)) fs.mkdirSync(UPLOAD_DIR, { recursive: true });
const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 10 * 1024 * 1024 } });

// ---------- Helpers ----------
async function currentUser(req) {
  if (!req.session || !req.session.uid) return null;
  return await getDb().get('SELECT * FROM users WHERE id = ?', req.session.uid);
}
async function requireAuth(req, res, next) {
  const u = await currentUser(req);
  if (!u) return res.status(401).json({ error: 'Auth needed' });
  req.user = u;
  next();
}
function requireAdmin(req, res, next) {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Admin only' });
  next();
}
const num = v => (v === undefined || v === null || v === '' ? 0 : Number(v) || 0);
const nul = v => (v === undefined || v === '' ? null : v);

async function ownedContactId(userId, contactId) {
  if (contactId === null || contactId === undefined || contactId === '') return null;
  const row = await getDb().get('SELECT id FROM contacts WHERE id = ? AND owner_id = ?', [contactId, userId]);
  return row ? row.id : null;
}
async function ownedLoad(userId, loadId) {
  return await getDb().get('SELECT * FROM loads WHERE id = ? AND owner_id = ?', [loadId, userId]);
}

/**
 * Fetch all document links for a load (only those that have a Drive URL).
 * Used to populate the Sheets "Document Links" cell.
 */
async function getLoadDocLinks(loadId) {
  const docs = await getDb().all(
    'SELECT filename, drive_file_id FROM documents WHERE load_id = ? ORDER BY id ASC',
    loadId
  );
  // We can't reconstruct webViewLink from drive_file_id alone without an API call,
  // so we store the full URL in drive_file_id using the standard Drive open URL.
  return docs
    .filter(d => d.drive_file_id)
    .map(d => ({
      filename: d.filename,
      webViewLink: `https://drive.google.com/file/d/${d.drive_file_id}/view`
    }));
}

// ---------- Auth ----------
app.post('/api/login', async (req, res) => {
  const { username, password } = req.body;
  const u = await getDb().get('SELECT * FROM users WHERE username = ?', (username || '').trim());
  if (!u || !bcrypt.compareSync(password || '', u.password_hash)) {
    return res.status(401).json({ error: 'Invalid username or password' });
  }
  req.session.uid = u.id;
  res.json({
    ok: true,
    user: { id: u.id, username: u.username, role: u.role, full_name: u.full_name, must_change_password: u.must_change_password }
  });
});

app.post('/api/logout', (req, res) => { req.session = null; res.json({ ok: true }); });

app.get('/api/me', requireAuth, (req, res) => {
  const u = req.user;
  res.json({ user: { id: u.id, username: u.username, role: u.role, full_name: u.full_name, email: u.email, phone: u.phone, must_change_password: u.must_change_password } });
});

app.post('/api/change-password', requireAuth, async (req, res) => {
  const { current_password, new_password } = req.body;
  if (!new_password || new_password.length < 6) return res.status(400).json({ error: 'New password must be at least 6 characters' });
  if (!req.user.must_change_password) {
    if (!bcrypt.compareSync(current_password || '', req.user.password_hash)) {
      return res.status(400).json({ error: 'Current password is incorrect' });
    }
  }
  await getDb().run('UPDATE users SET password_hash = ?, must_change_password = 0 WHERE id = ?', [bcrypt.hashSync(new_password, 10), req.user.id]);
  res.json({ ok: true });
});

app.put('/api/profile', requireAuth, async (req, res) => {
  const { full_name, email, phone } = req.body;
  await getDb().run('UPDATE users SET full_name = ?, email = ?, phone = ? WHERE id = ?', [nul(full_name), nul(email), nul(phone), req.user.id]);
  res.json({ ok: true });
});

// ---------- Users (admin) ----------
app.get('/api/users', requireAuth, requireAdmin, async (req, res) => {
  res.json(await getDb().all('SELECT id, username, full_name, email, phone, role, must_change_password, created_at FROM users ORDER BY id ASC'));
});

app.post('/api/users', requireAuth, requireAdmin, async (req, res) => {
  const { username, password, full_name, email, phone, role, seed_sample } = req.body;
  if (!username || !password) return res.status(400).json({ error: 'Username and password are required' });
  try {
    const info = await getDb().run(
      `INSERT INTO users (username, password_hash, full_name, email, phone, role, must_change_password) VALUES (?,?,?,?,?,?,1)`,
      [username.trim(), bcrypt.hashSync(password, 10), nul(full_name), nul(email), nul(phone), role || 'dispatcher']
    );
    if (seed_sample) await seedSampleData(info.lastID);
    res.json({ ok: true, id: info.lastID });
  } catch (e) { res.status(400).json({ error: 'That username already exists' }); }
});

app.post('/api/users/:id/reset-password', requireAuth, requireAdmin, async (req, res) => {
  const { password } = req.body;
  if (!password || password.length < 6) return res.status(400).json({ error: 'Password must be at least 6 characters' });
  await getDb().run('UPDATE users SET password_hash = ?, must_change_password = 1 WHERE id = ?', [bcrypt.hashSync(password, 10), req.params.id]);
  res.json({ ok: true });
});

app.delete('/api/users/:id', requireAuth, requireAdmin, async (req, res) => {
  if (Number(req.params.id) === req.user.id) return res.status(400).json({ error: 'You cannot delete your own account' });
  await getDb().run('DELETE FROM users WHERE id = ?', req.params.id);
  res.json({ ok: true });
});

// ---------- Contacts (per-user) ----------
app.get('/api/contacts', requireAuth, async (req, res) => {
  const { type } = req.query;
  if (type) return res.json(await getDb().all('SELECT * FROM contacts WHERE owner_id = ? AND type = ? ORDER BY name ASC', [req.user.id, type]));
  res.json(await getDb().all('SELECT * FROM contacts WHERE owner_id = ? ORDER BY name ASC', req.user.id));
});

app.post('/api/contacts', requireAuth, async (req, res) => {
  const b = req.body;
  if (!b.name) return res.status(400).json({ error: 'Name is required' });
  const parent = await ownedContactId(req.user.id, b.parent_carrier_id);
  const info = await getDb().run(
    `INSERT INTO contacts (owner_id, name, company, email, phone, type, manager_name, dispatch_pct, parent_carrier_id, has_hazmat, has_twic, has_tsa, cdl_type, truck_unit, truck_type, truck_length, truck_weight, driver_notes, notes)
     VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
    [req.user.id, b.name, nul(b.company), nul(b.email), nul(b.phone), b.type || 'broker', nul(b.manager_name), num(b.dispatch_pct),
     parent, num(b.has_hazmat), num(b.has_twic), num(b.has_tsa), nul(b.cdl_type), nul(b.truck_unit),
     nul(b.truck_type), num(b.truck_length), num(b.truck_weight), nul(b.driver_notes), nul(b.notes)]
  );

  // ── Sync to Google Sheets (fire-and-forget) ──
  const contactType = b.type || 'broker';
  if (contactType === 'carrier') {
    google.syncCarrier(req.user.id, b).catch(e => console.error('[Sheets] POST carrier:', e.message));
  } else if (contactType === 'driver') {
    // Resolve carrier name
    const carrierRow = parent ? await getDb().get('SELECT name FROM contacts WHERE id = ?', parent) : null;
    google.syncDriver(req.user.id, { ...b, carrier_name: carrierRow ? carrierRow.name : '' })
      .catch(e => console.error('[Sheets] POST driver:', e.message));
  } else if (contactType === 'broker') {
    google.syncBroker(req.user.id, b).catch(e => console.error('[Sheets] POST broker:', e.message));
  }

  res.json({ ok: true, id: info.lastID });
});

app.put('/api/contacts/:id', requireAuth, async (req, res) => {
  const b = req.body;
  const own = await getDb().get('SELECT id FROM contacts WHERE id = ? AND owner_id = ?', [req.params.id, req.user.id]);
  if (!own) return res.status(404).json({ error: 'Not found' });
  const parent = await ownedContactId(req.user.id, b.parent_carrier_id);
  await getDb().run(
    `UPDATE contacts SET name=?, company=?, email=?, phone=?, type=?, manager_name=?, dispatch_pct=?, parent_carrier_id=?, has_hazmat=?, has_twic=?, has_tsa=?, cdl_type=?, truck_unit=?, truck_type=?, truck_length=?, truck_weight=?, driver_notes=?, notes=? WHERE id=? AND owner_id=?`,
    [b.name, nul(b.company), nul(b.email), nul(b.phone), b.type, nul(b.manager_name), num(b.dispatch_pct),
     parent, num(b.has_hazmat), num(b.has_twic), num(b.has_tsa), nul(b.cdl_type), nul(b.truck_unit),
     nul(b.truck_type), num(b.truck_length), num(b.truck_weight), nul(b.driver_notes), nul(b.notes),
     req.params.id, req.user.id]
  );

  // ── Sync to Google Sheets (fire-and-forget) ──
  if (b.type === 'carrier') {
    google.syncCarrier(req.user.id, b).catch(e => console.error('[Sheets] PUT carrier:', e.message));
  } else if (b.type === 'driver') {
    const carrierRow = parent ? await getDb().get('SELECT name FROM contacts WHERE id = ?', parent) : null;
    google.syncDriver(req.user.id, { ...b, carrier_name: carrierRow ? carrierRow.name : '' })
      .catch(e => console.error('[Sheets] PUT driver:', e.message));
  } else if (b.type === 'broker') {
    google.syncBroker(req.user.id, b).catch(e => console.error('[Sheets] PUT broker:', e.message));
  }

  res.json({ ok: true });
});

app.delete('/api/contacts/:id', requireAuth, async (req, res) => {
  await getDb().run('DELETE FROM contacts WHERE id = ? AND owner_id = ?', [req.params.id, req.user.id]);
  res.json({ ok: true });
});

// ---------- Loads (per-user) ----------
app.get('/api/loads', requireAuth, async (req, res) => {
  const loads = await getDb().all(`
    SELECT l.*, c.name AS carrier_name, c.company AS carrier_company, d.name AS driver_name
    FROM loads l
    LEFT JOIN contacts c ON c.id = l.carrier_id
    LEFT JOIN contacts d ON d.id = l.driver_id
    WHERE l.owner_id = ?
    ORDER BY l.updated_at DESC, l.id DESC
  `, req.user.id);
  res.json(loads);
});

app.post('/api/loads', requireAuth, async (req, res) => {
  const b = req.body;
  try {
    const carrier = await ownedContactId(req.user.id, b.carrier_id);
    const driver  = await ownedContactId(req.user.id, b.driver_id);
    const info = await getDb().run(
      `INSERT INTO loads (owner_id, ref, status, broker, broker_email, broker_phone, origin, destination, pickup_date, delivery_date, equipment, miles, rate, dispatch_fee, carrier_id, driver_id, notes, assigned_user)
       VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
      [req.user.id, b.ref || 'L-' + Date.now(), b.status || 'booked', nul(b.broker), nul(b.broker_email), nul(b.broker_phone),
       nul(b.origin), nul(b.destination), nul(b.pickup_date), nul(b.delivery_date), nul(b.equipment),
       num(b.miles), num(b.rate), num(b.dispatch_fee), carrier, driver, nul(b.notes), req.user.id]
    );

    // ── Resolve carrier/driver names for Sheets ──
    const carrierRow = carrier ? await getDb().get('SELECT name FROM contacts WHERE id = ?', carrier) : null;
    const driverRow  = driver  ? await getDb().get('SELECT name FROM contacts WHERE id = ?', driver)  : null;

    // ── Log to Google Sheets (fire-and-forget) ──
    google.appendToSheet(req.user.id, {
      ...b,
      miles: num(b.miles), rate: num(b.rate), dispatch_fee: num(b.dispatch_fee),
      carrier_name: carrierRow ? carrierRow.name : '',
      driver_name:  driverRow  ? driverRow.name  : ''
    }, []).catch(e => console.error('[Sheets] POST /api/loads:', e.message));

    res.json({ ok: true, id: info.lastID });
  } catch (e) { res.status(400).json({ error: 'That load reference already exists' }); }
});

app.put('/api/loads/:id', requireAuth, async (req, res) => {
  const b = req.body;
  const own = await ownedLoad(req.user.id, req.params.id);
  if (!own) return res.status(404).json({ error: 'Not found' });
  const carrier = await ownedContactId(req.user.id, b.carrier_id);
  const driver  = await ownedContactId(req.user.id, b.driver_id);
  await getDb().run(
    `UPDATE loads SET ref=?, status=?, broker=?, broker_email=?, broker_phone=?, origin=?, destination=?, pickup_date=?, delivery_date=?, equipment=?, miles=?, rate=?, dispatch_fee=?, carrier_id=?, driver_id=?, notes=?, updated_at=datetime('now') WHERE id=? AND owner_id=?`,
    [b.ref, b.status, nul(b.broker), nul(b.broker_email), nul(b.broker_phone), nul(b.origin), nul(b.destination),
     nul(b.pickup_date), nul(b.delivery_date), nul(b.equipment), num(b.miles), num(b.rate), num(b.dispatch_fee),
     carrier, driver, nul(b.notes), req.params.id, req.user.id]
  );

  // ── Resolve carrier/driver names + existing doc links for Sheets ──
  const carrierRow = carrier ? await getDb().get('SELECT name FROM contacts WHERE id = ?', carrier) : null;
  const driverRow  = driver  ? await getDb().get('SELECT name FROM contacts WHERE id = ?', driver)  : null;
  const docLinks   = await getLoadDocLinks(req.params.id);

  google.appendToSheet(req.user.id, {
    ...b,
    miles: num(b.miles), rate: num(b.rate), dispatch_fee: num(b.dispatch_fee),
    carrier_name: carrierRow ? carrierRow.name : '',
    driver_name:  driverRow  ? driverRow.name  : ''
  }, docLinks).catch(e => console.error('[Sheets] PUT /api/loads:', e.message));

  res.json({ ok: true });
});

app.delete('/api/loads/:id', requireAuth, async (req, res) => {
  await getDb().run('DELETE FROM loads WHERE id = ? AND owner_id = ?', [req.params.id, req.user.id]);
  res.json({ ok: true });
});

// ---------- Documents (scoped through load ownership) ----------
app.get('/api/loads/:id/documents', requireAuth, async (req, res) => {
  const own = await ownedLoad(req.user.id, req.params.id);
  if (!own) return res.status(404).json({ error: 'Not found' });
  res.json(await getDb().all(
    'SELECT id, load_id, filename, mime, size, drive_file_id, created_at FROM documents WHERE load_id = ? ORDER BY id DESC',
    req.params.id
  ));
});

app.post('/api/loads/:id/documents', requireAuth, upload.single('file'), async (req, res) => {
  const own = await ownedLoad(req.user.id, req.params.id);
  if (!own) return res.status(404).json({ error: 'Not found' });
  if (!req.file) return res.status(400).json({ error: 'No file uploaded' });

  // Save to SQLite first — always succeeds even if Drive is not connected
  const info = await getDb().run(
    'INSERT INTO documents (load_id, filename, mime, size, data) VALUES (?,?,?,?,?)',
    [req.params.id, req.file.originalname, req.file.mimetype, req.file.size, req.file.buffer]
  );
  const docId = info.lastID;

  res.json({ ok: true, id: docId });

  // ── Priority 1: Upload to Google Drive, then refresh the Sheets link (async) ──
  const driveFilename = `${own.ref}_${req.file.originalname}`;
  google.uploadToDrive(req.user.id, driveFilename, req.file.buffer, req.file.mimetype)
    .then(async (result) => {
      if (!result || !result.fileId) return;

      // Save Drive file ID to the documents row
      await getDb().run('UPDATE documents SET drive_file_id = ? WHERE id = ?', [result.fileId, docId]);

      // Refresh the Document Links column in the Loads sheet row
      const allDocLinks = await getLoadDocLinks(req.params.id);
      await google.refreshLoadDocLinks(req.user.id, own.ref, allDocLinks)
        .catch(e => console.error('[Sheets] refreshLoadDocLinks:', e.message));
    })
    .catch(e => console.error('[Drive] POST /api/loads/:id/documents:', e.message));
});

app.get('/api/documents/:id', requireAuth, async (req, res) => {
  const doc = await getDb().get(`
    SELECT d.* FROM documents d
    JOIN loads l ON l.id = d.load_id
    WHERE d.id = ? AND l.owner_id = ?
  `, [req.params.id, req.user.id]);
  if (!doc) return res.status(404).json({ error: 'Not found' });
  res.setHeader('Content-Type', doc.mime || 'application/octet-stream');
  res.setHeader('Content-Disposition', `inline; filename="${doc.filename}"`);
  res.send(doc.data);
});

app.delete('/api/documents/:id', requireAuth, async (req, res) => {
  const doc = await getDb().get(`
    SELECT d.id FROM documents d
    JOIN loads l ON l.id = d.load_id
    WHERE d.id = ? AND l.owner_id = ?
  `, [req.params.id, req.user.id]);
  if (!doc) return res.status(404).json({ error: 'Not found' });
  await getDb().run('DELETE FROM documents WHERE id = ?', req.params.id);
  res.json({ ok: true });
});

// ---------- Performance / Dashboard (per-user) ----------
app.get('/api/performance', requireAuth, async (req, res) => {
  const loads = await getDb().all("SELECT * FROM loads WHERE owner_id = ? AND status != 'cancelled'", req.user.id);
  const weeks = {};
  const statusCounts = {};
  loads.forEach(l => {
    const d = new Date(l.pickup_date || l.created_at);
    const onejan = new Date(d.getFullYear(), 0, 1);
    const weekNum = Math.ceil(((d - onejan) / 86400000 + onejan.getDay() + 1) / 7);
    const w = `${d.getFullYear()}-W${String(weekNum).padStart(2, '0')}`;
    if (!weeks[w]) weeks[w] = { week: w, revenue: 0, fees: 0, miles: 0, count: 0 };
    weeks[w].revenue += l.rate || 0;
    weeks[w].fees += l.dispatch_fee || 0;
    weeks[w].miles += l.miles || 0;
    weeks[w].count += 1;
    statusCounts[l.status] = (statusCounts[l.status] || 0) + 1;
  });
  const series = Object.values(weeks).sort((a, b) => a.week.localeCompare(b.week));
  const totals = series.reduce((a, c) => ({
    revenue: a.revenue + c.revenue, fees: a.fees + c.fees, miles: a.miles + c.miles, count: a.count + c.count
  }), { revenue: 0, fees: 0, miles: 0, count: 0 });
  totals.rpm = totals.miles > 0 ? totals.revenue / totals.miles : 0;
  res.json({ series, totals, statusCounts });
});

// ---------- Integrations status + DAT + AI ----------
app.get('/api/settings/integrations', requireAuth, async (req, res) => {
  const gStatus = await google.userStatus(req.user.id);
  res.json({
    google: {
      configured: google.isConfigured(),
      connected: gStatus.connected,
      email: gStatus.email || null
    },
    dat: dat.isConfigured(),
    ai: ai.isConfigured()
  });
});

app.get('/api/dat/search', requireAuth, async (req, res) => {
  try {
    const loads = await dat.search(req.query || {});
    res.json({ loads, live: dat.isConfigured() });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/ai/draft', requireAuth, async (req, res) => {
  try {
    const draft = await ai.draft(req.body || {});
    res.json({ draft, ai: ai.isConfigured() });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ---------- Google OAuth (per-user) ----------
app.get('/auth/google', requireAuth, (req, res) => {
  if (!google.isConfigured()) return res.status(400).send('Google integration is not configured. Ask the admin to add GOOGLE_CLIENT_ID/SECRET in the server environment.');
  res.redirect(google.getAuthUrl(String(req.user.id)));
});

app.get('/auth/google/callback', requireAuth, async (req, res) => {
  try {
    const state = req.query.state || '';
    if (String(state) !== String(req.user.id)) return res.redirect('/?google=error');
    await google.handleCallback(req.query.code, req.user.id);
    res.redirect('/?google=connected');
  } catch (e) {
    console.error('Google callback error:', e.message);
    res.redirect('/?google=error');
  }
});

app.post('/api/google/disconnect', requireAuth, async (req, res) => {
  await google.disconnectUser(req.user.id);
  res.json({ ok: true });
});

// ---------- Static ----------
app.use(express.static(path.join(__dirname, 'public')));
app.get('*', (req, res) => res.sendFile(path.join(__dirname, 'public', 'index.html')));

initDb()
  .then(() => app.listen(PORT, () => console.log(`DISPATCH HUB (multi-tenant) RUNNING on :${PORT}`)))
  .catch(err => { console.error('FATAL: failed to start', err); process.exit(1); });
