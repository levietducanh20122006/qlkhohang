'use strict';
const express = require('express');
const helmet = require('helmet');
const path = require('path');
const fs = require('fs');

const { openDatabase, readData, ensureOwner, flagWeakPasswords, audit, getSetting, setSetting } = require('./lib/db');
const { ROLE_CODES, publicRoleInfo, roleLabels, can, canOverride, OVERRIDE_ROLE } = require('./lib/permissions');
const A = require('./lib/auth');
const S = require('./lib/services');
const { VIETNAM_BANKS, findBank, generateVietQR } = require('./lib/vietqr');
const { AppError, bad, forbidden, notFound, conflict, text, num } = require('./lib/validate');

const PUBLIC_DIR = path.join(__dirname, 'public');

function createApp(db, opts = {}) {
  const app = express();
  const secureCookie = opts.secureCookie ?? process.env.COOKIE_SECURE === '1';
  const limiter = opts.limiter || new A.LoginLimiter({ max: 5, windowMs: 15 * 60 * 1000 });
  const ipLimiter = opts.ipLimiter || new A.LoginLimiter({ max: 30, windowMs: 15 * 60 * 1000 });

  if (process.env.TRUST_PROXY) app.set('trust proxy', process.env.TRUST_PROXY === '1' ? 1 : process.env.TRUST_PROXY);
  app.disable('x-powered-by');
  app.use(helmet({
    // Giao diện dùng script/style nội tuyến nên cho phép 'unsafe-inline', nhưng chặn mọi nguồn bên ngoài.
    contentSecurityPolicy: {
      useDefaults: false,
      directives: {
        'default-src': ["'self'"],
        'script-src': ["'self'", "'unsafe-inline'"],
        'script-src-attr': ["'unsafe-inline'"],
        'style-src': ["'self'", "'unsafe-inline'"],
        'img-src': ["'self'", 'data:'],
        'connect-src': ["'self'"],
        'object-src': ["'none'"],
        'base-uri': ["'self'"],
        'form-action': ["'self'"],
        'frame-ancestors': ["'none'"],
      },
    },
    hsts: secureCookie,
  }));

  // Giới hạn kích thước: chỉ route nạp dữ liệu mẫu được phép lớn.
  app.use('/api/admin/replace-data', express.json({ limit: '5mb' }));
  app.use(express.json({ limit: '200kb' }));

  // Chống CSRF: yêu cầu ghi từ trình duyệt phải cùng nguồn (cộng với cookie SameSite=Strict).
  app.use('/api', (req, res, next) => {
    if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return next();
    const origin = req.headers.origin;
    if (origin) {
      let host;
      try { host = new URL(origin).host; } catch (_) { host = null; }
      const allowed = (process.env.ALLOWED_ORIGINS || '').split(',').map(s => s.trim()).filter(Boolean);
      if (host !== req.headers.host && !allowed.includes(origin)) {
        return res.status(403).json({ message: 'Yêu cầu bị từ chối (nguồn không hợp lệ).' });
      }
    }
    next();
  });

  // Nhận diện người dùng từ cookie phiên (đọc lại DB ở mỗi request).
  app.use('/api', (req, res, next) => {
    const token = A.parseCookies(req.headers.cookie)[A.COOKIE_NAME];
    req.token = token;
    req.user = A.getSessionUser(db, token);
    next();
  });

  const ok = (res, user, result, extra = {}) => {
    const data = readData(db);
    res.json({ ok: true, result, data: S.view(user, data), ...extra });
  };

  const wrap = (fn) => (req, res) => {
    try { fn(req, res); } catch (e) {
      if (e instanceof AppError) return res.status(e.status).json({ message: e.message, code: e.code });
      console.error('[lỗi]', e);
      res.status(500).json({ message: 'Lỗi máy chủ.' });
    }
  };

  const PASSWORD_EXEMPT = new Set(['/api/me', '/api/logout', '/api/me/password']);
  const auth = (perm) => (req, res, next) => {
    if (!req.user) return res.status(401).json({ message: 'Vui lòng đăng nhập.' });
    if (req.user.mustChangePassword && !PASSWORD_EXEMPT.has(req.path)) {
      return res.status(403).json({ message: 'Bạn cần đổi mật khẩu trước khi tiếp tục.', code: 'PASSWORD_CHANGE_REQUIRED' });
    }
    if (perm && !can(req.user.role, perm)) {
      // Chủ xưởng không làm nghiệp vụ hằng ngày, trừ khi ghi đè khẩn cấp có lý do (ghi nhật ký).
      if (canOverride(req.user.role, perm)) {
        const reason = String((req.body && req.body.overrideReason) || '').trim();
        if (reason.length < 5) {
          return res.status(403).json({ message: 'Thao tác này thuộc nhân viên. Chủ xưởng chỉ làm thay khi bật ghi đè khẩn cấp và nhập lý do (ít nhất 5 ký tự).', code: 'OVERRIDE_REASON_REQUIRED' });
        }
        req.override = { perm, reason: reason.slice(0, 200) };
        return next();
      }
      return res.status(403).json({ message: 'Bạn không có quyền thực hiện chức năng này.' });
    }
    next();
  };
  const meBody = (user) => ({ ...user, ...publicRoleInfo(user.role), roleLabels: roleLabels() });

  /* ---------------- XÁC THỰC ---------------- */
  app.post('/api/login', wrap((req, res) => {
    const username = String((req.body && req.body.username) || '').trim();
    const password = (req.body && req.body.password);
    if (!username || !password || typeof password !== 'string') throw bad('Nhập đầy đủ tài khoản và mật khẩu.');
    const key = `${req.ip}|${username.toLowerCase()}`;
    for (const [lim, k] of [[limiter, key], [ipLimiter, req.ip]]) {
      const c = lim.check(k);
      if (c.blocked) {
        res.setHeader('Retry-After', String(c.retryAfterSec));
        return res.status(429).json({ message: `Đăng nhập sai quá nhiều lần. Thử lại sau ${Math.ceil(c.retryAfterSec / 60)} phút.` });
      }
    }
    const row = db.prepare('SELECT * FROM users WHERE username = ? COLLATE NOCASE AND active = 1').get(username);
    if (!A.verifyPassword(row, password)) {
      limiter.fail(key); ipLimiter.fail(req.ip);
      audit(db, null, 'login.fail', username);
      return res.status(401).json({ message: 'Tên đăng nhập hoặc mật khẩu không đúng.' });
    }
    limiter.success(key);
    A.destroySession(db, req.token); // luôn cấp phiên mới (chống session fixation)
    const token = A.createSession(db, row.id);
    const user = { id: row.id, username: row.username, fullname: row.fullname, role: row.role, mustChangePassword: !!row.must_change_password };
    res.setHeader('Set-Cookie', A.cookieHeader(token, { secure: secureCookie || req.secure, maxAgeMs: A.SESSION_TTL_MS }));
    audit(db, user, 'login.ok');
    res.json({ user: meBody(user) });
  }));

  app.post('/api/logout', auth(), wrap((req, res) => {
    A.destroySession(db, req.token);
    res.setHeader('Set-Cookie', A.cookieHeader('', { secure: secureCookie || req.secure, maxAgeMs: 0 }));
    res.json({ message: 'Đã đăng xuất.' });
  }));

  app.get('/api/me', auth(), wrap((req, res) => res.json({ user: meBody(req.user) })));

  app.patch('/api/me', auth(), wrap((req, res) => {
    const fullname = text(req.body && req.body.fullname, 'Họ và tên', { max: 80 });
    db.prepare('UPDATE users SET fullname=?, updated_at=CURRENT_TIMESTAMP WHERE id=?').run(fullname, req.user.id);
    req.user.fullname = fullname;
    res.json({ user: meBody(req.user) });
  }));

  app.post('/api/me/password', auth(), wrap((req, res) => {
    const { oldPassword, newPassword } = req.body || {};
    const row = db.prepare('SELECT * FROM users WHERE id=?').get(req.user.id);
    if (typeof oldPassword !== 'string' || !A.verifyPassword(row, oldPassword)) throw new AppError(400, 'Mật khẩu hiện tại không chính xác.');
    const problem = A.passwordProblem(newPassword, row.username);
    if (problem) throw bad(problem);
    if (newPassword === oldPassword) throw bad('Mật khẩu mới phải khác mật khẩu cũ.');
    db.prepare('UPDATE users SET password_hash=?, must_change_password=0, updated_at=CURRENT_TIMESTAMP WHERE id=?').run(A.hashPassword(newPassword), row.id);
    A.destroyUserSessions(db, row.id, req.token); // đăng xuất các thiết bị khác
    audit(db, req.user, 'password.change');
    req.user.mustChangePassword = false;
    res.json({ message: 'Đã đổi mật khẩu.', user: meBody(req.user) });
  }));

  /* ---------------- QUẢN LÝ NGƯỜI DÙNG ---------------- */
  const publicUser = (u) => ({ id: u.id, username: u.username, fullname: u.fullname, role: u.role, active: u.active, mustChangePassword: !!u.must_change_password, created_at: u.created_at });
  const activeOwners = (exceptId) => db.prepare("SELECT COUNT(*) AS n FROM users WHERE role='owner' AND active=1 AND id<>?").get(exceptId).n;

  app.get('/api/users', auth('user.manage'), wrap((req, res) => {
    res.json({ users: db.prepare('SELECT * FROM users ORDER BY id').all().map(publicUser), roles: roleLabels() });
  }));

  app.post('/api/users', auth('user.manage'), wrap((req, res) => {
    const b = req.body || {};
    const username = String(b.username || '').trim();
    if (!/^[A-Za-z0-9._-]{3,30}$/.test(username)) throw bad('Tên đăng nhập 3-30 ký tự, chỉ gồm chữ không dấu, số, dấu chấm, gạch ngang hoặc gạch dưới.');
    const fullname = text(b.fullname, 'Họ và tên', { max: 80 });
    if (!ROLE_CODES.includes(b.role)) throw bad('Vai trò không hợp lệ.');
    const problem = A.passwordProblem(b.password, username);
    if (problem) throw bad(problem);
    if (db.prepare('SELECT id FROM users WHERE username = ? COLLATE NOCASE').get(username)) throw conflict('Tên đăng nhập đã tồn tại.');
    const r = db.prepare('INSERT INTO users(username, password_hash, fullname, role, must_change_password) VALUES(?,?,?,?,1)')
      .run(username, A.hashPassword(b.password), fullname, b.role);
    audit(db, req.user, 'user.create', `${username} (${b.role})`);
    res.status(201).json({ id: Number(r.lastInsertRowid), message: 'Đã tạo tài khoản. Người dùng sẽ phải đổi mật khẩu ở lần đăng nhập đầu.' });
  }));

  app.patch('/api/users/:id', auth('user.manage'), wrap((req, res) => {
    const id = Number(req.params.id);
    const target = db.prepare('SELECT * FROM users WHERE id=?').get(id);
    if (!target) throw notFound('Không tìm thấy tài khoản.');
    const b = req.body || {};
    const next = { fullname: target.fullname, role: target.role, active: target.active };
    if (b.fullname !== undefined) next.fullname = text(b.fullname, 'Họ và tên', { max: 80 });
    if (b.role !== undefined) { if (!ROLE_CODES.includes(b.role)) throw bad('Vai trò không hợp lệ.'); next.role = b.role; }
    if (b.active !== undefined) next.active = b.active ? 1 : 0;
    const losesOwner = target.role === 'owner' && target.active === 1 && (next.role !== 'owner' || next.active === 0);
    if (id === req.user.id && (next.active === 0 || next.role !== target.role)) throw bad('Không thể tự khóa hoặc tự đổi vai trò của chính mình.');
    if (losesOwner && activeOwners(id) === 0) throw bad('Phải còn ít nhất một Chủ xưởng đang hoạt động.');
    db.prepare('UPDATE users SET fullname=?, role=?, active=?, updated_at=CURRENT_TIMESTAMP WHERE id=?').run(next.fullname, next.role, next.active, id);
    if (next.active === 0) A.destroyUserSessions(db, id); // khóa là có hiệu lực ngay
    audit(db, req.user, 'user.update', `${target.username}: role=${next.role} active=${next.active}`);
    res.json({ message: 'Đã cập nhật tài khoản.' });
  }));

  app.post('/api/users/:id/reset-password', auth('user.manage'), wrap((req, res) => {
    const id = Number(req.params.id);
    const target = db.prepare('SELECT * FROM users WHERE id=?').get(id);
    if (!target) throw notFound('Không tìm thấy tài khoản.');
    const problem = A.passwordProblem(req.body && req.body.password, target.username);
    if (problem) throw bad(problem);
    db.prepare('UPDATE users SET password_hash=?, must_change_password=1, updated_at=CURRENT_TIMESTAMP WHERE id=?').run(A.hashPassword(req.body.password), id);
    A.destroyUserSessions(db, id);
    audit(db, req.user, 'user.reset_password', target.username);
    res.json({ message: 'Đã đặt lại mật khẩu. Người dùng phải đổi mật khẩu khi đăng nhập.' });
  }));

  app.get('/api/audit', auth('audit.view'), wrap((req, res) => {
    const limit = Math.min(Math.max(parseInt(req.query.limit, 10) || 100, 1), 500);
    res.json({ logs: db.prepare('SELECT id, at, username, action, detail FROM audit_log ORDER BY id DESC LIMIT ?').all(limit) });
  }));

  /* ---------------- GHI ĐÈ KHẨN CẤP: BẬT/TẮT VÀ LỊCH SỬ ---------------- */
  const canUseOverride = (user) => ((publicRoleInfo(user.role) || {}).overridable || []).length > 0;

  app.post('/api/override', auth(), wrap((req, res) => {
    if (!canUseOverride(req.user)) throw forbidden('Bạn không có quyền ghi đè khẩn cấp.');
    const body = req.body || {};
    if (typeof body.on !== 'boolean') throw bad('Thiếu trạng thái bật/tắt.');
    const reason = text(body.reason, 'Lý do', { max: 200, required: body.on });
    if (body.on && reason.length < 5) throw bad('Lý do phải có ít nhất 5 ký tự.');
    audit(db, req.user, body.on ? 'override.on' : 'override.off', reason);
    res.json({ ok: true, reason });
  }));

  app.get('/api/override/history', auth(), wrap((req, res) => {
    if (!canUseOverride(req.user)) throw forbidden('Bạn không có quyền xem lịch sử ghi đè.');
    const logs = db.prepare("SELECT id, at, username, action, detail FROM audit_log WHERE action IN ('override', 'override.on', 'override.off') ORDER BY id DESC LIMIT 100").all();
    res.json({ logs });
  }));

  /* ---------------- DỮ LIỆU NGHIỆP VỤ ---------------- */
  app.get('/api/data', auth(), wrap((req, res) => {
    res.json({ data: S.view(req.user, readData(db)), user: meBody(req.user) });
  }));

  const route = (method, p, perm, handler) => app[method](p, auth(perm), wrap((req, res) => {
    let hreq = req;
    if (req.override) {
      // Chạy nghiệp vụ với quyền ghi đè, nhưng dữ liệu trả về vẫn lọc theo vai trò thật (chủ xưởng).
      hreq = { params: req.params, body: req.body, user: { ...req.user, role: OVERRIDE_ROLE } };
      audit(db, req.user, 'override', `${req.override.perm} ${req.method} ${req.path} | lý do: ${req.override.reason}`);
    }
    const out = handler(hreq);
    ok(res, req.user, out.result);
  }));
  const b = (req) => req.body || {};

  route('post', '/api/materials', 'catalog.material.edit', (req) => S.createMaterial(db, req.user, b(req)));
  route('patch', '/api/materials/:id', 'catalog.material.edit', (req) => S.updateMaterial(db, req.user, req.params.id, b(req)));
  route('post', '/api/products', 'catalog.product.edit', (req) => S.createProduct(db, req.user, b(req)));
  route('patch', '/api/products/:id', 'catalog.product.edit', (req) => S.updateProduct(db, req.user, req.params.id, b(req)));
  route('post', '/api/partners', 'catalog.partner.edit', (req) => S.createPartner(db, req.user, b(req)));
  route('patch', '/api/partners/:id', 'catalog.partner.edit', (req) => S.updatePartner(db, req.user, req.params.id, b(req)));
  route('post', '/api/boms', 'bom.edit', (req) => S.createBom(db, req.user, b(req)));
  route('put', '/api/boms/:id', 'bom.edit', (req) => S.updateBom(db, req.user, req.params.id, b(req)));

  route('post', '/api/stock-in', 'stock.in', (req) => S.stockIn(db, req.user, b(req)));
  route('post', '/api/sales-orders', 'sales.create', (req) => S.createSalesOrder(db, req.user, b(req)));

  // Thu tiền / thanh toán công nợ cho đơn hàng (nhân viên bán hàng thu đơn mình, chủ xưởng thu mọi đơn).
  app.post('/api/sales-orders/:id/pay', auth(), wrap((req, res) => {
    const out = S.recordSalesPayment(db, req.user, req.params.id, b(req));
    ok(res, req.user, out.result);
  }));

  /* ---------------- CẤU HÌNH THANH TOÁN & MÃ VIETQR ---------------- */
  const canUseSalesPay = (user) => can(user.role, 'sales.create') || can(user.role, 'cashflow.manage');

  app.get('/api/payment-config', auth(), wrap((req, res) => {
    if (!canUseSalesPay(req.user)) throw forbidden('Bạn không có quyền xem cấu hình thanh toán.');
    const config = getSetting(db, 'paymentBank', null);
    res.json({ ok: true, config, banks: VIETNAM_BANKS });
  }));

  app.put('/api/payment-config', auth('cashflow.manage'), wrap((req, res) => {
    const body = b(req);
    const bankBin = text(body.bankBin, 'Ngân hàng', { max: 10 });
    const bank = findBank(bankBin);
    if (!bank) throw bad('Ngân hàng không có trong danh sách hỗ trợ VietQR.');
    const accountNo = text(body.accountNo, 'Số tài khoản', { max: 30 }).replace(/\s+/g, '').toUpperCase();
    if (!/^[A-Z0-9]{4,25}$/.test(accountNo)) throw bad('Số tài khoản chỉ gồm chữ/số không dấu (4–25 ký tự).');
    const accountName = text(body.accountName, 'Tên chủ tài khoản', { max: 100 });
    const saved = { bankBin: bank.bin, bankCode: bank.code, bankName: bank.name, accountNo, accountName };
    setSetting(db, 'paymentBank', saved);
    audit(db, req.user, 'settings.payment_bank', `${bank.code} - ${accountNo} (${accountName})`);
    res.json({ ok: true, config: saved, banks: VIETNAM_BANKS });
  }));

  app.post('/api/vietqr', auth(), async (req, res) => {
    try {
      if (!canUseSalesPay(req.user)) return res.status(403).json({ message: 'Bạn không có quyền tạo mã chuyển khoản.' });
      const body = b(req);
      const saved = getSetting(db, 'paymentBank', null);
      let bankBin, accountNo, accountName;

      // Chỉ Chủ xưởng (cashflow.manage) mới được truyền tài khoản khác để xem trước khi cài đặt.
      if (can(req.user.role, 'cashflow.manage') && body.bankBin && body.accountNo) {
        bankBin = text(body.bankBin, 'Ngân hàng', { max: 10 });
        if (!findBank(bankBin)) throw bad('Ngân hàng không có trong danh sách hỗ trợ VietQR.');
        accountNo = text(body.accountNo, 'Số tài khoản', { max: 30 }).replace(/\s+/g, '').toUpperCase();
        if (!/^[A-Z0-9]{4,25}$/.test(accountNo)) throw bad('Số tài khoản chỉ gồm chữ/số không dấu (4–25 ký tự).');
        accountName = text(body.accountName, 'Tên chủ tài khoản', { max: 100, required: false });
      } else {
        if (!saved || !saved.bankBin || !saved.accountNo) {
          return res.status(400).json({
            code: 'PAYMENT_BANK_NOT_CONFIGURED',
            message: 'Chưa cấu hình tài khoản ngân hàng nhận tiền. Vui lòng nhờ Chủ xưởng bấm "Cài đặt TK nhận tiền" ở mục Bán hàng.',
          });
        }
        bankBin = saved.bankBin;
        accountNo = saved.accountNo;
        accountName = saved.accountName;
      }

      const amount = body.amount !== undefined && body.amount !== null && body.amount !== ''
        ? num(body.amount, 'Số tiền', { min: 0, max: 1e12 })
        : 0;
      const addInfo = text(body.addInfo, 'Nội dung chuyển khoản', { max: 80, required: false });
      const qr = await generateVietQR({ bankBin, accountNo, accountName, amount, addInfo });
      res.json({ ok: true, ...qr });
    } catch (e) {
      if (e instanceof AppError) return res.status(e.status).json({ message: e.message, code: e.code });
      console.error('[vietqr]', e);
      res.status(400).json({ message: e.message || 'Không thể tạo mã VietQR.' });
    }
  });

  route('post', '/api/production-orders', 'production.create', (req) => S.createProductionOrder(db, req.user, b(req)));
  route('post', '/api/production-orders/:id/cancel', 'production.cancel', (req) => S.cancelProductionOrder(db, req.user, req.params.id));
  route('post', '/api/production-orders/:id/issue', 'production.issue', (req) => S.issueMaterials(db, req.user, req.params.id));
  route('post', '/api/production-orders/:id/finish', 'production.finish', (req) => S.finishProduction(db, req.user, req.params.id));
  route('post', '/api/production-orders/:id/receive', 'production.receive', (req) => S.receiveFinished(db, req.user, req.params.id));

  route('post', '/api/purchase-requests', 'purchase.request', (req) => S.createPurchaseRequest(db, req.user, b(req)));
  route('post', '/api/purchase-requests/:id/review', 'purchase.approve', (req) => S.reviewPurchaseRequest(db, req.user, req.params.id, b(req)));
  route('post', '/api/purchase-requests/:id/order', 'purchase.order', (req) => S.placePurchaseOrder(db, req.user, req.params.id, b(req)));
  route('post', '/api/purchase-requests/:id/receive', 'purchase.receive', (req) => S.receivePurchaseRequest(db, req.user, req.params.id, b(req)));
  route('post', '/api/purchase-requests/:id/cancel', 'purchase.cancel', (req) => S.cancelPurchaseRequest(db, req.user, req.params.id, b(req)));

  route('post', '/api/cashflows', 'cashflow.manage', (req) => S.createCashflow(db, req.user, b(req)));
  route('post', '/api/admin/replace-data', 'data.replace', (req) => S.replaceAllData(db, req.user, b(req).data));

  app.get('/api/health', (req, res) => res.json({ status: 'ok', service: 'Xưởng giày backend' }));
  app.use('/api', (req, res) => res.status(404).json({ message: 'Không tìm thấy API.' }));

  /* ---------------- GIAO DIỆN (CHỈ THƯ MỤC public/) ---------------- */
  // Quan trọng: chỉ phục vụ public/. Trước đây phục vụ cả thư mục dự án nên tải được file .sqlite và server.js.
  app.use(express.static(PUBLIC_DIR, { dotfiles: 'ignore', index: 'index.html', maxAge: 0 }));
  app.get('*', (req, res) => res.sendFile(path.join(PUBLIC_DIR, 'index.html')));

  return app;
}

function start() {
  const dbFile = process.env.DB_PATH || path.join(__dirname, 'data', 'xuong-giay.sqlite');
  const legacy = path.join(__dirname, 'xuong-giay.sqlite');
  if (!fs.existsSync(dbFile) && fs.existsSync(legacy)) {
    console.warn(`[chú ý] Tìm thấy CSDL cũ ở ${legacy}. Hãy sao chép nó (cùng file -wal, -shm nếu có) vào ${dbFile} rồi chạy lại để giữ dữ liệu cũ.`);
  }
  const db = openDatabase(dbFile);
  ensureOwner(db);
  flagWeakPasswords(db);
  const app = createApp(db);
  const PORT = process.env.PORT || 3000;
  const HOST = process.env.HOST || '0.0.0.0';
  app.listen(PORT, HOST, () => console.log(`Xưởng giày đang chạy tại http://localhost:${PORT}`));
}

if (require.main === module) start();

module.exports = { createApp };
