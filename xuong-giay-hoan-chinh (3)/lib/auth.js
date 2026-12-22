'use strict';
const crypto = require('crypto');
const bcrypt = require('bcryptjs');
const { WEAK_PASSWORDS } = require('./db');

const SESSION_TTL_MS = 8 * 60 * 60 * 1000;
const COOKIE_NAME = 'xg.sid';

const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');

function parseCookies(header) {
  const out = {};
  if (!header) return out;
  for (const part of header.split(';')) {
    const i = part.indexOf('=');
    if (i < 0) continue;
    const k = part.slice(0, i).trim();
    if (!k) continue;
    try { out[k] = decodeURIComponent(part.slice(i + 1).trim()); } catch (_) { /* bỏ qua cookie hỏng */ }
  }
  return out;
}

function cookieHeader(token, { secure, maxAgeMs }) {
  const parts = [`${COOKIE_NAME}=${token}`, 'Path=/', 'HttpOnly', 'SameSite=Strict', `Max-Age=${Math.floor(maxAgeMs / 1000)}`];
  if (secure) parts.push('Secure');
  return parts.join('; ');
}

/** Token chỉ lưu dạng băm SHA-256 trong DB: lộ file DB cũng không dùng lại được phiên đăng nhập. */
function createSession(db, userId) {
  const token = crypto.randomBytes(32).toString('base64url');
  const now = Date.now();
  db.prepare('INSERT INTO sessions(token_hash, user_id, created_at, expires_at) VALUES(?,?,?,?)')
    .run(sha256(token), userId, now, now + SESSION_TTL_MS);
  db.prepare('DELETE FROM sessions WHERE expires_at < ?').run(now);
  return token;
}

/**
 * Lấy người dùng từ token, ĐỌC LẠI vai trò/trạng thái từ DB ở mỗi request.
 * Nhờ vậy khóa tài khoản hay đổi vai trò có hiệu lực ngay, không phải đợi hết phiên.
 */
function getSessionUser(db, token) {
  if (!token) return null;
  const row = db.prepare(`
    SELECT u.id, u.username, u.fullname, u.role, u.must_change_password, s.expires_at
    FROM sessions s JOIN users u ON u.id = s.user_id
    WHERE s.token_hash = ? AND u.active = 1`).get(sha256(token));
  if (!row) return null;
  if (row.expires_at < Date.now()) { destroySession(db, token); return null; }
  return { id: row.id, username: row.username, fullname: row.fullname, role: row.role, mustChangePassword: !!row.must_change_password };
}

function destroySession(db, token) {
  if (token) db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(sha256(token));
}
function destroyUserSessions(db, userId, exceptToken) {
  if (exceptToken) db.prepare('DELETE FROM sessions WHERE user_id = ? AND token_hash <> ?').run(userId, sha256(exceptToken));
  else db.prepare('DELETE FROM sessions WHERE user_id = ?').run(userId);
}

/** Giới hạn đăng nhập sai: chặn dò mật khẩu. Lưu trong bộ nhớ (đủ cho một máy chủ). */
class LoginLimiter {
  constructor({ max = 5, windowMs = 15 * 60 * 1000, now = () => Date.now() } = {}) {
    this.max = max; this.windowMs = windowMs; this.now = now; this.map = new Map();
  }
  _entry(key) {
    const e = this.map.get(key);
    if (e && e.resetAt <= this.now()) { this.map.delete(key); return null; }
    return e || null;
  }
  check(key) {
    const e = this._entry(key);
    if (e && e.count >= this.max) return { blocked: true, retryAfterSec: Math.ceil((e.resetAt - this.now()) / 1000) };
    return { blocked: false };
  }
  fail(key) {
    const e = this._entry(key) || { count: 0, resetAt: this.now() + this.windowMs };
    e.count += 1;
    this.map.set(key, e);
    if (this.map.size > 5000) for (const [k, v] of this.map) if (v.resetAt <= this.now()) this.map.delete(k);
  }
  success(key) { this.map.delete(key); }
}

const DUMMY_HASH = bcrypt.hashSync('khong-ton-tai-' + crypto.randomBytes(6).toString('hex'), 10);

/** So khớp mật khẩu; khi không có người dùng vẫn băm một lần để thời gian phản hồi không lộ tên tài khoản. */
function verifyPassword(user, password) {
  const hash = user ? user.password_hash : DUMMY_HASH;
  const ok = bcrypt.compareSync(String(password), hash);
  return !!user && ok;
}

function hashPassword(password) { return bcrypt.hashSync(password, 10); }

function passwordProblem(password, username) {
  if (typeof password !== 'string' || password.length < 8) return 'Mật khẩu phải có ít nhất 8 ký tự.';
  if (password.length > 72) return 'Mật khẩu tối đa 72 ký tự.';
  if (WEAK_PASSWORDS.includes(password.toLowerCase())) return 'Mật khẩu quá dễ đoán, hãy chọn mật khẩu khác.';
  if (username && password.toLowerCase() === String(username).toLowerCase()) return 'Mật khẩu không được trùng tên đăng nhập.';
  return null;
}

module.exports = {
  COOKIE_NAME, SESSION_TTL_MS, parseCookies, cookieHeader,
  createSession, getSessionUser, destroySession, destroyUserSessions,
  LoginLimiter, verifyPassword, hashPassword, passwordProblem,
};
