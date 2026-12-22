'use strict';

class AppError extends Error {
  constructor(status, message, code) {
    super(message);
    this.status = status;
    this.code = code;
  }
}
const bad = (msg) => new AppError(400, msg);
const forbidden = (msg) => new AppError(403, msg);
const notFound = (msg) => new AppError(404, msg);
const conflict = (msg) => new AppError(409, msg);
const unprocessable = (msg) => new AppError(422, msg);

/**
 * Văn bản người dùng nhập. Cấm < > và ký tự điều khiển để chặn chèn mã (XSS):
 * giao diện dùng innerHTML ở nhiều chỗ, một thủ kho đặt tên vật tư chứa <script>
 * sẽ chạy mã trong trình duyệt của chủ xưởng nếu không chặn ở server.
 */
function text(v, label, { max = 200, required = true } = {}) {
  if (v === undefined || v === null || v === '') {
    if (required) throw bad(`Thiếu "${label}".`);
    return '';
  }
  if (typeof v !== 'string') throw bad(`"${label}" phải là văn bản.`);
  const s = v.trim();
  if (required && !s) throw bad(`Thiếu "${label}".`);
  if (s.length > max) throw bad(`"${label}" tối đa ${max} ký tự.`);
  if (/[<>\u0000-\u001f]/.test(s)) throw bad(`"${label}" không được chứa ký tự < > hoặc ký tự điều khiển.`);
  return s;
}

function num(v, label, { min = 0, max = 1e12, int = false, required = true } = {}) {
  if (v === undefined || v === null || v === '') {
    if (required) throw bad(`Thiếu "${label}".`);
    return undefined;
  }
  const n = typeof v === 'number' ? v : Number(v);
  if (!Number.isFinite(n)) throw bad(`"${label}" phải là số.`);
  if (int && !Number.isInteger(n)) throw bad(`"${label}" phải là số nguyên.`);
  if (n < min) throw bad(`"${label}" không được nhỏ hơn ${min}.`);
  if (n > max) throw bad(`"${label}" quá lớn.`);
  return n;
}

function oneOf(v, label, list) {
  if (!list.includes(v)) throw bad(`"${label}" không hợp lệ.`);
  return v;
}

function date(v, label) {
  if (typeof v !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(v)) throw bad(`"${label}" phải có dạng YYYY-MM-DD.`);
  const d = new Date(v + 'T00:00:00Z');
  if (Number.isNaN(d.getTime()) || d.toISOString().slice(0, 10) !== v) throw bad(`"${label}" không phải ngày hợp lệ.`);
  return v;
}

/** Làm tròn như giao diện cũ để số tồn không lệch dấu phẩy động. */
const round2 = (n) => Number(n.toFixed(2));

module.exports = { AppError, bad, forbidden, notFound, conflict, unprocessable, text, num, oneOf, date, round2 };
