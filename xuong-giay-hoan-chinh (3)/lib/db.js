'use strict';
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const Database = require('better-sqlite3');
const bcrypt = require('bcryptjs');
const { ALL_KEYS } = require('./permissions');

const WEAK_PASSWORDS = ['123456', '12345678', 'password', 'password123', 'admin123', 'admin', '111111', '000000'];

function openDatabase(file) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const db = new Database(file);
  db.exec('PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 5000;');
  migrate(db);
  return db;
}

function tableSql(db, name) {
  const row = db.prepare("SELECT sql FROM sqlite_master WHERE type='table' AND name=?").get(name);
  return row ? row.sql : null;
}
function columns(db, table) {
  return db.prepare(`PRAGMA table_info(${table})`).all().map(c => c.name);
}

function migrate(db) {
  const usersSql = tableSql(db, 'users');
  const USERS_DDL = `(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    fullname TEXT NOT NULL,
    role TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1,
    must_change_password INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  )`;

  if (!usersSql) {
    db.exec(`CREATE TABLE users ${USERS_DDL}`);
  } else if (/CHECK\s*\(\s*role\s+IN/i.test(usersSql)) {
    // Bảng cũ có CHECK(role IN ('owner','warehouse','sales')) nên không thêm được vai trò mới.
    // SQLite không sửa được CHECK => tạo bảng mới rồi chép dữ liệu sang.
    db.exec('BEGIN IMMEDIATE');
    try {
      db.exec(`CREATE TABLE users_v2 ${USERS_DDL}`);
      db.exec(`INSERT INTO users_v2(id, username, password_hash, fullname, role, active, created_at)
               SELECT id, username, password_hash, fullname, role, active, created_at FROM users`);
      db.exec('DROP TABLE users');
      db.exec('ALTER TABLE users_v2 RENAME TO users');
      db.exec('COMMIT');
    } catch (e) { db.exec('ROLLBACK'); throw e; }
  } else {
    const cols = columns(db, 'users');
    if (!cols.includes('must_change_password')) db.exec('ALTER TABLE users ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 0');
    if (!cols.includes('updated_at')) db.exec('ALTER TABLE users ADD COLUMN updated_at TEXT');
  }

  db.exec(`
    CREATE TABLE IF NOT EXISTS app_data (
      id INTEGER PRIMARY KEY CHECK(id = 1),
      data_json TEXT NOT NULL,
      updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS sessions (
      token_hash TEXT PRIMARY KEY,
      user_id INTEGER NOT NULL,
      created_at INTEGER NOT NULL,
      expires_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
    CREATE TABLE IF NOT EXISTS audit_log (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      user_id INTEGER,
      username TEXT,
      action TEXT NOT NULL,
      detail TEXT
    );
    CREATE TABLE IF NOT EXISTS app_settings (
      key TEXT PRIMARY KEY,
      value_json TEXT NOT NULL,
      updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );
  `);

  if (!db.prepare('SELECT id FROM app_data WHERE id=1').get()) {
    db.prepare('INSERT INTO app_data(id, data_json) VALUES(1, ?)').run(JSON.stringify(emptyData()));
  }
  // Dọn dữ liệu cũ: xóa tài khoản/mật khẩu nhúng trong dữ liệu nghiệp vụ.
  const data = readData(db);
  let dirty = false;
  for (const k of ['userAccount', 'currentRole']) if (k in data) { delete data[k]; dirty = true; }
  if (dirty) writeData(db, data);
}

function emptyData() {
  const d = {};
  for (const k of ALL_KEYS) d[k] = [];
  return d;
}

function readData(db) {
  const row = db.prepare('SELECT data_json FROM app_data WHERE id=1').get();
  const data = JSON.parse(row.data_json);
  for (const k of ALL_KEYS) if (!Array.isArray(data[k])) data[k] = [];
  return data;
}
function writeData(db, data) {
  db.prepare('UPDATE app_data SET data_json=?, updated_at=CURRENT_TIMESTAMP WHERE id=1').run(JSON.stringify(data));
}

/**
 * Chạy fn(data) trong MỘT giao dịch ghi: đọc -> sửa -> ghi là nguyên tử.
 * Nếu fn ném lỗi thì không có gì được lưu.
 */
function mutate(db, fn) {
  db.exec('BEGIN IMMEDIATE');
  try {
    const data = readData(db);
    const result = fn(data);
    writeData(db, data);
    db.exec('COMMIT');
    return { result, data };
  } catch (e) {
    try { db.exec('ROLLBACK'); } catch (_) { /* đã rollback */ }
    throw e;
  }
}

function getSetting(db, key, fallback = null) {
  const row = db.prepare('SELECT value_json FROM app_settings WHERE key=?').get(key);
  if (!row) return fallback;
  try { return JSON.parse(row.value_json); } catch (_) { return fallback; }
}
function setSetting(db, key, value) {
  db.prepare(`INSERT INTO app_settings(key, value_json, updated_at) VALUES(?,?,CURRENT_TIMESTAMP)
              ON CONFLICT(key) DO UPDATE SET value_json=excluded.value_json, updated_at=CURRENT_TIMESTAMP`)
    .run(key, JSON.stringify(value));
  return value;
}

function audit(db, user, action, detail) {
  db.prepare('INSERT INTO audit_log(user_id, username, action, detail) VALUES(?,?,?,?)')
    .run(user ? user.id : null, user ? user.username : null, action, detail ? String(detail).slice(0, 500) : null);
}

/** Lần chạy đầu (chưa có người dùng): tạo chủ xưởng với mật khẩu ngẫu nhiên, bắt buộc đổi. */
function ensureOwner(db, log = console.log) {
  const n = db.prepare('SELECT COUNT(*) AS n FROM users').get().n;
  if (n > 0) return null;
  const password = crypto.randomBytes(9).toString('base64url');
  db.prepare('INSERT INTO users(username, password_hash, fullname, role, must_change_password) VALUES(?,?,?,?,1)')
    .run('chuxuong', bcrypt.hashSync(password, 10), 'Chủ xưởng', 'owner');
  log('========================================================');
  log(' Đã tạo tài khoản đầu tiên (chỉ hiển thị MỘT lần):');
  log(`   Tên đăng nhập: chuxuong`);
  log(`   Mật khẩu     : ${password}`);
  log(' Hệ thống sẽ yêu cầu đổi mật khẩu ngay khi đăng nhập.');
  log('========================================================');
  return password;
}

/** Tài khoản đang dùng mật khẩu mặc định/yếu thì bắt buộc đổi ở lần đăng nhập sau. */
function flagWeakPasswords(db, log = console.log) {
  const users = db.prepare('SELECT id, username, password_hash, must_change_password FROM users').all();
  const flagged = [];
  for (const u of users) {
    if (u.must_change_password) continue;
    if (WEAK_PASSWORDS.some(p => bcrypt.compareSync(p, u.password_hash))) {
      db.prepare('UPDATE users SET must_change_password=1 WHERE id=?').run(u.id);
      flagged.push(u.username);
    }
  }
  if (flagged.length) log(`[bảo mật] Các tài khoản đang dùng mật khẩu mặc định/yếu, sẽ bị buộc đổi khi đăng nhập: ${flagged.join(', ')}`);
  return flagged;
}

module.exports = {
  openDatabase, migrate, emptyData, readData, writeData, mutate, audit,
  getSetting, setSetting,
  ensureOwner, flagWeakPasswords, WEAK_PASSWORDS,
};
