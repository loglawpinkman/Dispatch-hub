// db.js — MULTI-TENANT SCHEMA (per-user data isolation)
const sqlite3 = require('sqlite3');
const { open } = require('sqlite');
const bcrypt = require('bcryptjs');
const path = require('path');
const fs = require('fs');

const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });

let db;

async function initDb() {
  db = await open({ filename: path.join(DATA_DIR, 'dispatch.db'), driver: sqlite3.Database });
  await db.exec('PRAGMA foreign_keys = ON');

  await db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      full_name TEXT,
      email TEXT,
      phone TEXT,
      role TEXT NOT NULL DEFAULT 'dispatcher',
      must_change_password INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS contacts (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      owner_id INTEGER NOT NULL,
      name TEXT NOT NULL,
      company TEXT,
      email TEXT,
      phone TEXT,
      type TEXT DEFAULT 'broker',
      manager_name TEXT,
      dispatch_pct REAL DEFAULT 0,
      parent_carrier_id INTEGER,
      has_hazmat INTEGER DEFAULT 0,
      has_twic INTEGER DEFAULT 0,
      has_tsa INTEGER DEFAULT 0,
      cdl_type TEXT,
      truck_unit TEXT,
      truck_type TEXT,
      truck_length INTEGER,
      truck_weight INTEGER,
      driver_notes TEXT,
      notes TEXT,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      FOREIGN KEY(owner_id) REFERENCES users(id) ON DELETE CASCADE,
      FOREIGN KEY(parent_carrier_id) REFERENCES contacts(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS loads (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      owner_id INTEGER NOT NULL,
      ref TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'booked',
      broker TEXT,
      broker_email TEXT,
      broker_phone TEXT,
      origin TEXT,
      destination TEXT,
      pickup_date TEXT,
      delivery_date TEXT,
      equipment TEXT,
      miles REAL DEFAULT 0,
      rate REAL DEFAULT 0,
      dispatch_fee REAL DEFAULT 0,
      carrier_id INTEGER,
      driver_id INTEGER,
      notes TEXT,
      assigned_user INTEGER,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      updated_at TEXT NOT NULL DEFAULT (datetime('now')),
      UNIQUE(owner_id, ref),
      FOREIGN KEY(owner_id) REFERENCES users(id) ON DELETE CASCADE,
      FOREIGN KEY(carrier_id) REFERENCES contacts(id),
      FOREIGN KEY(driver_id) REFERENCES contacts(id)
    );

    CREATE TABLE IF NOT EXISTS documents (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      load_id INTEGER NOT NULL,
      filename TEXT NOT NULL,
      mime TEXT,
      size INTEGER DEFAULT 0,
      data BLOB,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      FOREIGN KEY(load_id) REFERENCES loads(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS user_integrations (
      user_id INTEGER NOT NULL,
      provider TEXT NOT NULL,
      access_token TEXT,
      refresh_token TEXT,
      expiry_date INTEGER,
      scope TEXT,
      token_type TEXT,
      extra TEXT,
      updated_at TEXT NOT NULL DEFAULT (datetime('now')),
      PRIMARY KEY (user_id, provider),
      FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT);

    CREATE INDEX IF NOT EXISTS idx_contacts_owner ON contacts(owner_id);
    CREATE INDEX IF NOT EXISTS idx_contacts_owner_type ON contacts(owner_id, type);
    CREATE INDEX IF NOT EXISTS idx_loads_owner ON loads(owner_id);
    CREATE INDEX IF NOT EXISTS idx_loads_owner_status ON loads(owner_id, status);
  `);

  // --- Lightweight migrations: keep old DBs working ---
  await ensureColumn('users', 'email', 'TEXT');
  await ensureColumn('users', 'phone', 'TEXT');
  await ensureColumn('contacts', 'owner_id', 'INTEGER');
  await ensureColumn('loads', 'owner_id', 'INTEGER');
  // New: store Drive file ID on documents so we can link back from Sheets
  await ensureColumn('documents', 'drive_file_id', 'TEXT');

  // Backfill orphan rows to the first admin so nothing is lost after migration
  const firstAdmin = await db.get("SELECT id FROM users WHERE role='admin' ORDER BY id ASC LIMIT 1");
  if (firstAdmin && firstAdmin.id) {
    await db.run('UPDATE contacts SET owner_id = ? WHERE owner_id IS NULL', firstAdmin.id);
    await db.run('UPDATE loads SET owner_id = ? WHERE owner_id IS NULL', firstAdmin.id);
  }

  // --- Seed users ---
  const userCount = (await db.get('SELECT COUNT(*) AS c FROM users')).c;
  if (userCount === 0) {
    const adminPass = process.env.ADMIN_PASSWORD || 'ChangeMe123!';
    const info = await db.run(
      `INSERT INTO users (username, password_hash, full_name, role, must_change_password) VALUES (?, ?, ?, 'admin', 0)`,
      ['admin', bcrypt.hashSync(adminPass, 10), 'Administrator']
    );
    const dispatchPass = process.env.DISPATCHER_PASSWORD || 'Dispatch123!';
    await db.run(
      `INSERT INTO users (username, password_hash, full_name, role, must_change_password) VALUES (?, ?, ?, 'dispatcher', 1)`,
      ['dispatcher', bcrypt.hashSync(dispatchPass, 10), 'Dispatcher']
    );
    await seedSampleData(info.lastID);
  }

  return db;
}

async function seedSampleData(ownerId) {
  const carrier = await db.run(
    `INSERT INTO contacts (owner_id, name, company, email, phone, type, manager_name, dispatch_pct) VALUES (?,?,?,?,?,?,?,?)`,
    [ownerId, 'Mark Fleet', 'Apex Logistics', 'ops@apexlogistics.com', '(312) 555-0110', 'carrier', 'Mark Smith', 10.0]
  );
  const cid = carrier.lastID;
  const driver = await db.run(
    `INSERT INTO contacts (owner_id, name, phone, type, parent_carrier_id, cdl_type, has_hazmat, has_twic, truck_unit, truck_type, truck_length, truck_weight) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`,
    [ownerId, 'John D.', '(312) 555-0199', 'driver', cid, 'CDL-A', 1, 1, 'Unit 101', 'Flatbed', 48, 48000]
  );
  await db.run(
    `INSERT INTO contacts (owner_id, name, company, email, phone, type) VALUES (?,?,?,?,?,?)`,
    [ownerId, 'Sarah Broker', 'TQL', 'sarah@tql.com', '(800) 580-3101', 'broker']
  );
  await db.run(
    `INSERT INTO loads (owner_id, ref, status, broker, broker_email, broker_phone, origin, destination, pickup_date, delivery_date, equipment, miles, rate, dispatch_fee, carrier_id, driver_id) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
    [ownerId, 'L-SAMPLE', 'delivered', 'TQL', 'sarah@tql.com', '(800) 580-3101', 'Chicago, IL', 'Miami, FL', '2026-08-10', '2026-08-13', 'Flatbed', 1380, 3000, 300, cid, driver.lastID]
  );
}

async function ensureColumn(table, column, type) {
  const cols = await db.all(`PRAGMA table_info(${table})`);
  if (!cols.some(c => c.name === column)) {
    await db.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${type}`);
  }
}

module.exports = { initDb, getDb: () => db, seedSampleData };
