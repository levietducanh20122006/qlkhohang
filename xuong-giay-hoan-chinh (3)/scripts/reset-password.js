'use strict';
/**
 * Đặt lại mật khẩu từ dòng lệnh (khi chủ xưởng quên mật khẩu).
 *   node scripts/reset-password.js <tên_đăng_nhập> <mật_khẩu_mới>
 * Tài khoản sẽ bị buộc đổi mật khẩu ở lần đăng nhập kế tiếp.
 */
const path = require('path');
const { openDatabase } = require('../lib/db');
const A = require('../lib/auth');

const [username, password] = process.argv.slice(2);
if (!username || !password) {
  console.error('Cách dùng: node scripts/reset-password.js <tên_đăng_nhập> <mật_khẩu_mới>');
  process.exit(1);
}
const problem = A.passwordProblem(password, username);
if (problem) { console.error(problem); process.exit(1); }
const db = openDatabase(process.env.DB_PATH || path.join(__dirname, '..', 'data', 'xuong-giay.sqlite'));
const user = db.prepare('SELECT id FROM users WHERE username = ? COLLATE NOCASE').get(username);
if (!user) { console.error('Không tìm thấy tài khoản.'); process.exit(1); }
db.prepare('UPDATE users SET password_hash=?, must_change_password=1, active=1, updated_at=CURRENT_TIMESTAMP WHERE id=?').run(A.hashPassword(password), user.id);
db.prepare('DELETE FROM sessions WHERE user_id=?').run(user.id);
console.log(`Đã đặt lại mật khẩu cho "${username}".`);
