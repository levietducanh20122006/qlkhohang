'use strict';
// Chạy: npm install && npm test
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');

const { openDatabase, flagWeakPasswords, readData } = require('../lib/db');
const A = require('../lib/auth');
const { createApp } = require('../server');

const PUBLIC = path.join(__dirname, '..', 'public');
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'xg-'));
const dbFile = path.join(tmp, 'test.sqlite');

function client(base) {
  let cookie = '';
  async function call(method, url, body, headers = {}) {
    const res = await fetch(base + url, {
      method,
      headers: { 'Content-Type': 'application/json', ...(cookie ? { Cookie: cookie } : {}), ...headers },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const set = res.headers.getSetCookie ? res.headers.getSetCookie() : [];
    if (set.length) cookie = set[0].split(';')[0].endsWith('=') ? '' : set[0].split(';')[0];
    let json = null; const raw = await res.text();
    try { json = JSON.parse(raw); } catch (_) { /* không phải JSON */ }
    return { status: res.status, json, raw, headers: res.headers };
  }
  return {
    get: (u, h) => call('GET', u, undefined, h), post: (u, b, h) => call('POST', u, b ?? {}, h),
    patch: (u, b) => call('PATCH', u, b), put: (u, b) => call('PUT', u, b),
    async login(username, password) { return call('POST', '/api/login', { username, password }); },
  };
}

let server, base, db, owner;
const PW = 'Mat-khau-manh-1';

test.before(async () => {
  db = openDatabase(dbFile);
  db.prepare('INSERT INTO users(username,password_hash,fullname,role,must_change_password) VALUES(?,?,?,?,0)')
    .run('chuxuong', A.hashPassword(PW), 'Chủ xưởng', 'owner');
  const app = createApp(db, { limiter: new A.LoginLimiter({ max: 1000 }), ipLimiter: new A.LoginLimiter({ max: 1000 }) });
  await new Promise(r => { server = app.listen(0, '127.0.0.1', r); });
  base = `http://127.0.0.1:${server.address().port}`;
  owner = client(base);
  assert.equal((await owner.login('chuxuong', PW)).status, 200);
});
test.after(() => { server.close(); });

/** Tạo người dùng qua API chủ xưởng rồi đổi mật khẩu lần đầu, trả về client đã đăng nhập. */
async function makeUser(username, role) {
  const r = await owner.post('/api/users', { username, fullname: 'NV ' + username, password: 'Tam-thoi-123', role });
  assert.equal(r.status, 201, JSON.stringify(r.json));
  const c = client(base);
  assert.equal((await c.login(username, 'Tam-thoi-123')).status, 200);
  assert.equal((await c.post('/api/me/password', { oldPassword: 'Tam-thoi-123', newPassword: PW + username })).status, 200);
  return c;
}

let wh, pr, sa, ids = {};

test('1. File nhạy cảm KHÔNG còn tải được qua web', async () => {
  fs.writeFileSync(path.join(__dirname, '..', 'data', '_probe.txt'), 'bí mật');
  for (const p of ['/xuong-giay.sqlite', '/data/xuong-giay.sqlite', '/data/_probe.txt', '/server.js', '/lib/db.js', '/package.json', '/../server.js', '/..%2fserver.js']) {
    const r = await fetch(base + p);
    const body = await r.text();
    assert.ok(!body.includes('SQLite format 3') && !body.includes('password_hash') && !body.includes('bí mật') && !body.includes('createApp'), `lộ nội dung ở ${p}`);
  }
  fs.unlinkSync(path.join(__dirname, '..', 'data', '_probe.txt'));
  const home = await fetch(base + '/');
  assert.equal(home.status, 200);
  assert.ok((await home.text()).includes('Hệ Thống Quản Lý Xưởng Giày'));
});

test('2. Đăng nhập: sai mật khẩu, giới hạn dò mật khẩu', async () => {
  const c = client(base);
  assert.equal((await c.login('chuxuong', 'sai-mat-khau')).status, 401);
  assert.equal((await c.login('khong-co', 'x')).status, 401);
  assert.equal((await c.get('/api/data')).status, 401);
  const lim = new A.LoginLimiter({ max: 3 });
  const app2 = createApp(db, { limiter: lim, ipLimiter: new A.LoginLimiter({ max: 1000 }) });
  const s2 = await new Promise(r => { const s = app2.listen(0, '127.0.0.1', () => r(s)); });
  const c2 = client(`http://127.0.0.1:${s2.address().port}`);
  for (let i = 0; i < 3; i++) assert.equal((await c2.login('chuxuong', 'sai' + i)).status, 401);
  const blocked = await c2.login('chuxuong', PW); // đúng mật khẩu nhưng đã bị khóa tạm
  assert.equal(blocked.status, 429);
  assert.ok(blocked.headers.get('retry-after'));
  s2.close();
});

test('3. Chống CSRF: yêu cầu ghi từ nguồn lạ bị chặn', async () => {
  const r = await owner.post('/api/materials', { code: 'X', name: 'X', unit: 'm' }, { Origin: 'http://evil.example' });
  assert.equal(r.status, 403);
});

test('4. Chủ xưởng dựng dữ liệu nền; vai trò mới "production" tồn tại', async () => {
  wh = await makeUser('thukho', 'warehouse');
  pr = await makeUser('sanxuat', 'production');
  sa = await makeUser('banhang', 'sales');
  const me = await pr.get('/api/me');
  assert.equal(me.json.user.role, 'production');
  assert.deepEqual(me.json.user.sections, ['dashboard', 'bom', 'production', 'account']);

  const m1 = await owner.post('/api/materials', { code: 'NVL-DA', name: 'Da bò', unit: 'm²', price: 100000, stock: 50, minStock: 10 });
  const m2 = await owner.post('/api/materials', { code: 'NVL-KEO', name: 'Keo', unit: 'kg', price: 50000, stock: 20, minStock: 5 });
  ids.m1 = m1.json.result.id; ids.m2 = m2.json.result.id;
  const p = await owner.post('/api/products', { code: 'G1', name: 'Giày da', size: '42', color: 'Đen', price: 800000, stock: 5 });
  ids.p = p.json.result.id;
  const c = await owner.post('/api/partners', { type: 'customer', name: 'Đại lý A', phone: '0900', address: 'HCM', debt: 0 });
  const s = await owner.post('/api/partners', { type: 'supplier', name: 'NCC Da', phone: '0911', address: 'BD', debt: 0 });
  ids.cust = c.json.result.id; ids.sup = s.json.result.id;
  const bom = await owner.post('/api/boms', { productId: ids.p, version: '1.0', status: 'draft', items: [{ materialId: ids.m1, norm: 0.5 }, { materialId: ids.m2, norm: 0.1 }] });
  assert.equal(bom.status, 200, JSON.stringify(bom.json));
  ids.bom = bom.json.result.id;
  // tồn đầu kỳ do chủ nhập được ghi nhật ký "Điều chỉnh"
  assert.ok(readData(db).warehouseHistory.some(h => h.type === 'Điều chỉnh' && h.itemName === 'Da bò'));
});

test('5. Quyền ĐỌC: mỗi vai trò chỉ nhận dữ liệu của mình', async () => {
  await owner.post('/api/cashflows', { type: 'Chi', date: '2026-11-01', amount: 1000, desc: 'Điện' });
  const o = (await owner.get('/api/data')).json.data;
  assert.ok(o.cashflows.length >= 1 && o.boms.length === 1);

  const s = (await sa.get('/api/data')).json.data;
  assert.deepEqual(Object.keys(s).sort(), ['partners', 'products', 'purchaseRequests', 'salesOrders']);
  assert.ok(s.partners.filter(x => x.type === 'supplier').every(x => !('debt' in x)));

  const w = (await wh.get('/api/data')).json.data;
  assert.ok(!('cashflows' in w) && !('salesOrders' in w));
  assert.ok(w.partners.every(x => x.type === 'supplier' && !('debt' in x)));

  const p = (await pr.get('/api/data')).json.data;
  assert.ok(!('cashflows' in p) && !('warehouseHistory' in p) && !('partners' in p));
  assert.ok(p.materials.every(m => !('price' in m)));
});

test('6. Quyền GHI: các hành động ngoài vai trò bị 403', async () => {
  const denied = [
    [sa, 'post', '/api/stock-in', { date: '2026-11-02', materialId: ids.m1, qty: 1, price: 100000, payStatus: 'paid' }],
    [sa, 'post', '/api/cashflows', { type: 'Thu', date: '2026-11-02', amount: 5, desc: 'x' }],
    [sa, 'patch', `/api/products/${ids.p}`, { price: 1 }],
    [sa, 'patch', `/api/partners/${ids.cust}`, { debt: -999999 }],
    [sa, 'post', '/api/materials', { code: 'Z', name: 'Z', unit: 'm' }],
    [wh, 'post', '/api/cashflows', { type: 'Chi', date: '2026-11-02', amount: 5, desc: 'x' }],
    [wh, 'post', '/api/stock-in', { date: '2026-11-02', materialId: ids.m1, qty: 1, price: 100000, payStatus: 'paid' }],
    [sa, 'post', '/api/purchase-requests', { lines: [{ materialId: ids.m1, qty: 1 }] }],
    [pr, 'post', '/api/purchase-requests', { lines: [{ materialId: ids.m1, qty: 1 }] }],
    [wh, 'post', '/api/sales-orders', { date: '2026-11-02', productId: ids.p, qty: 1, price: 800000, deliveryStatus: 'Chờ giao' }],
    [wh, 'post', '/api/boms', { productId: ids.p, version: '2', status: 'draft', items: [{ materialId: ids.m1, norm: 1 }] }],
    [wh, 'post', '/api/products', { code: 'H', name: 'H', price: 1 }],
    [wh, 'post', '/api/admin/replace-data', { data: {} }],
    [wh, 'get', '/api/users'],
    [wh, 'get', '/api/audit'],
    [pr, 'post', '/api/stock-in', { date: '2026-11-02', materialId: ids.m1, qty: 1, price: 100000, payStatus: 'paid' }],
    [pr, 'post', '/api/production-orders/x/issue'],
    [pr, 'post', '/api/production-orders/x/receive'],
    [pr, 'patch', `/api/materials/${ids.m1}`, { stock: 9999 }],
    [pr, 'post', '/api/boms', { productId: ids.p, version: '2', status: 'draft', items: [{ materialId: ids.m1, norm: 1 }] }],
  ];
  for (const [c, m, u, b] of denied) {
    const r = m === 'get' ? await c.get(u) : await c[m](u, b);
    assert.equal(r.status, 403, `${m.toUpperCase()} ${u} phải bị chặn, nhận ${r.status}`);
  }
});

test('7. Thủ kho: sửa vật tư nhưng không được sửa giá/tồn trực tiếp', async () => {
  assert.equal((await wh.patch(`/api/materials/${ids.m1}`, { name: 'Da bò thuộc' })).status, 200);
  assert.equal((await wh.patch(`/api/materials/${ids.m1}`, { price: 1 })).status, 403);
  assert.equal((await wh.patch(`/api/materials/${ids.m1}`, { stock: 9999 })).status, 403);
  assert.equal((await wh.post('/api/materials', { code: 'NEW', name: 'Mới', unit: 'm', stock: 100 })).status, 403);
  const created = await wh.post('/api/materials', { code: 'NEW', name: 'Mới', unit: 'm', minStock: 3 });
  assert.equal(created.status, 200);
  assert.equal(created.json.result.stock, 0);
  assert.equal(readData(db).materials.find(m => m.id === ids.m1).stock, 50);
});

test('8. Chống chèn mã (XSS) trong tên/ghi chú', async () => {
  for (const [c, u, b] of [
    [wh, '/api/materials', { code: 'XSS', name: '<img src=x onerror=alert(1)>', unit: 'm' }],
    [owner, '/api/partners', { type: 'customer', name: '<script>x</script>' }],
    [owner, '/api/cashflows', { type: 'Chi', date: '2026-11-02', amount: 1, desc: 'a<b' }],
  ]) assert.equal((await c.post(u, b)).status, 400, u);
  assert.equal((await owner.post('/api/admin/replace-data', { data: { materials: [{ id: 'a', name: '<b>' }] } })).status, 400);
});

test('9. Nhập kho trực tiếp (chỉ chủ xưởng, ghi đè khẩn cấp): server tự tính tồn, lịch sử, chi phí, công nợ', async () => {
  const noReason = await owner.post('/api/stock-in', { date: '2026-11-02', supplierId: ids.sup, materialId: ids.m1, qty: 1, price: 100000, payStatus: 'paid' });
  assert.equal(noReason.status, 403);
  assert.equal(noReason.json.code, 'OVERRIDE_REASON_REQUIRED');
  assert.equal(readData(db).materials.find(m => m.id === ids.m1).stock, 50);
  const ok = await owner.post('/api/stock-in', { overrideReason: 'Thủ kho nghỉ ốm', code: 'PNK-T1', date: '2026-11-02', supplierId: ids.sup, materialId: ids.m1, qty: 10, price: 100000, payStatus: 'paid' });
  assert.equal(ok.status, 200, JSON.stringify(ok.json));
  assert.equal(readData(db).materials.find(m => m.id === ids.m1).stock, 60);
  const d = readData(db);
  assert.ok(d.cashflows.some(c => c.type === 'Chi' && c.amount === 1000000 && c.desc.includes('PNK-T1')));
  assert.ok(d.warehouseHistory.some(h => h.code === 'PNK-T1' && h.beforeQty === 50 && h.afterQty === 60 && h.createdByName));

  const debt = await owner.post('/api/stock-in', { overrideReason: 'Thủ kho nghỉ ốm', date: '2026-11-02', supplierId: ids.sup, materialId: ids.m2, qty: 4, price: 50000, payStatus: 'debt' });
  assert.equal(debt.status, 200);
  assert.equal(readData(db).partners.find(p => p.id === ids.sup).debt, -200000);

  const base_ = { date: '2026-11-02', materialId: ids.m1, price: 100000, payStatus: 'paid' };
  for (const bad of [{ qty: -5 }, { qty: 0 }, { qty: 'abc' }, { qty: 1, price: -1 }, { qty: 1, date: '2026-13-40' }, { qty: 1, materialId: 'khong-co' }, { qty: 1, payStatus: 'debt' }]) {
    const r = await owner.post('/api/stock-in', { overrideReason: 'Thủ kho nghỉ ốm', ...base_, ...bad });
    assert.ok([400, 404].includes(r.status), `${JSON.stringify(bad)} -> ${r.status}`);
  }
  assert.equal(readData(db).materials.find(m => m.id === ids.m1).stock, 60);
});

test('10. Bán hàng: kiểm tra tồn, giá niêm yết, tính tiền, công nợ; chỉ thấy đơn của mình', async () => {
  const order = { date: '2026-11-03', customerId: ids.cust, productId: ids.p, qty: 2, price: 800000, discount: 100000, paid: 1000000, deliveryStatus: 'Đã giao hàng' };
  const ok = await sa.post('/api/sales-orders', order);
  assert.equal(ok.status, 200, JSON.stringify(ok.json));
  const o = ok.json.result;
  assert.equal(o.total, 1500000); assert.equal(o.remaining, 500000); assert.equal(o.payStatus, 'Còn thiếu');
  const d = readData(db);
  assert.equal(d.products.find(p => p.id === ids.p).stock, 3);
  assert.equal(d.partners.find(p => p.id === ids.cust).debt, 500000);
  assert.ok(d.cashflows.some(c => c.type === 'Thu' && c.amount === 1000000));
  assert.ok(d.warehouseHistory.some(h => h.type === 'Bán' && h.beforeQty === 5 && h.afterQty === 3));

  assert.equal((await sa.post('/api/sales-orders', { ...order, price: 1 })).status, 422);          // bán phá giá
  assert.equal((await sa.post('/api/sales-orders', { ...order, qty: 99 })).status, 422);           // quá tồn
  assert.equal((await sa.post('/api/sales-orders', { ...order, qty: -1 })).status, 400);
  assert.equal((await sa.post('/api/sales-orders', { ...order, qty: 1.5 })).status, 400);
  assert.equal((await sa.post('/api/sales-orders', { ...order, discount: 99999999 })).status, 400);
  assert.equal((await sa.post('/api/sales-orders', { ...order, paid: 99999999 })).status, 400);
  assert.equal((await sa.post('/api/sales-orders', { ...order, customerId: ids.sup })).status, 400); // không phải khách hàng
  assert.equal(readData(db).products.find(p => p.id === ids.p).stock, 3);                           // lỗi thì không đổi tồn

  const mine = (await sa.get('/api/data')).json.data.salesOrders;
  assert.equal(mine.length, 1);
  const sa2 = await makeUser('banhang2', 'sales');
  assert.equal((await sa2.get('/api/data')).json.data.salesOrders.length, 0);
  assert.equal((await owner.get('/api/data')).json.data.salesOrders.length, 1);
});

test('11. Sản xuất: sản xuất tạo -> thủ kho xuất NVL -> sản xuất báo xong -> thủ kho nhập thành phẩm', async () => {
  const mk = await pr.post('/api/production-orders', { code: 'LSX-1', startDate: '2026-11-04', productId: ids.p, qty: 10 });
  assert.equal(mk.status, 200, JSON.stringify(mk.json));
  const po = mk.json.result.id;
  assert.equal((await pr.post('/api/production-orders', { code: 'LSX-1', startDate: '2026-11-04', productId: ids.p, qty: 1 })).status, 409);
  assert.equal((await pr.post(`/api/production-orders/${po}/finish`)).status, 409);   // chưa xuất kho
  assert.equal((await wh.post(`/api/production-orders/${po}/receive`)).status, 409);  // chưa sản xuất xong

  const m1Before = readData(db).materials.find(m => m.id === ids.m1).stock;
  const issue = await wh.post(`/api/production-orders/${po}/issue`);
  assert.equal(issue.status, 200, JSON.stringify(issue.json));
  const d = readData(db);
  assert.equal(d.materials.find(m => m.id === ids.m1).stock, Number((m1Before - 5).toFixed(2)));
  assert.equal(d.productionOrders.find(x => x.id === po).status, 'Đang sản xuất');
  assert.equal((await wh.post(`/api/production-orders/${po}/issue`)).status, 409);      // không xuất hai lần
  assert.equal((await pr.post(`/api/production-orders/${po}/cancel`)).status, 409);    // đã xuất không hủy được

  assert.equal((await pr.post(`/api/production-orders/${po}/finish`)).status, 200);
  assert.equal(readData(db).productionOrders.find(x => x.id === po).status, 'Chờ nhập kho');
  assert.equal((await pr.post(`/api/production-orders/${po}/receive`)).status, 403);    // sản xuất không tự nhập kho
  const before = readData(db).products.find(p => p.id === ids.p).stock;
  assert.equal((await wh.post(`/api/production-orders/${po}/receive`)).status, 200);
  assert.equal(readData(db).products.find(p => p.id === ids.p).stock, before + 10);
  assert.equal(readData(db).productionOrders.find(x => x.id === po).status, 'Hoàn thành');
  assert.equal((await wh.post(`/api/production-orders/${po}/receive`)).status, 409);    // không nhập hai lần
});

test('12. Thiếu vật tư: không xuất kho âm và không đổi gì (rollback)', async () => {
  const mk = await pr.post('/api/production-orders', { code: 'LSX-BIG', startDate: '2026-11-05', productId: ids.p, qty: 100000 });
  const before = JSON.stringify(readData(db).materials);
  const histBefore = readData(db).warehouseHistory.length;
  const r = await wh.post(`/api/production-orders/${mk.json.result.id}/issue`);
  assert.equal(r.status, 422);
  assert.equal(JSON.stringify(readData(db).materials), before);
  assert.equal(readData(db).warehouseHistory.length, histBefore);
  assert.equal((await pr.post(`/api/production-orders/${mk.json.result.id}/cancel`)).status, 200);
});

test('12b. Đề nghị nhập vật liệu: thủ kho lập -> chủ duyệt -> bán hàng nhập phiếu mua -> thủ kho nhận hàng', async () => {
  const stock0 = readData(db).materials.find(m => m.id === ids.m2).stock;
  const cash0 = readData(db).cashflows.length;
  const mk = await wh.post('/api/purchase-requests', { note: 'Keo sắp hết', lines: [{ materialId: ids.m2, qty: 10 }, { materialId: ids.m1, qty: 20 }] });
  assert.equal(mk.status, 200, JSON.stringify(mk.json));
  const prId = mk.json.result.id;
  assert.equal(mk.json.result.status, 'Chờ duyệt');

  // Bán hàng chưa thấy phiếu khi chủ chưa duyệt, và chưa thao tác được
  assert.equal((await sa.get('/api/data')).json.data.purchaseRequests.length, 0);
  assert.equal((await sa.post(`/api/purchase-requests/${prId}/order`, { supplierId: ids.sup, payStatus: 'paid', lines: [] })).status, 409);
  assert.equal((await wh.post(`/api/purchase-requests/${prId}/review`, { decision: 'approve' })).status, 403);   // thủ kho không tự duyệt
  assert.equal((await wh.post(`/api/purchase-requests/${prId}/receive`, {})).status, 409);                       // chưa duyệt/đặt mua
  // Lỗi dữ liệu
  for (const bad of [{ lines: [] }, { lines: [{ materialId: ids.m1, qty: 0 }] }, { lines: [{ materialId: 'x', qty: 1 }] }, { lines: [{ materialId: ids.m1, qty: 1 }, { materialId: ids.m1, qty: 2 }] }, { lines: [{ materialId: ids.m1, qty: 1 }], note: '<b>' }]) {
    assert.equal((await wh.post('/api/purchase-requests', bad)).status, 400, JSON.stringify(bad));
  }

  // Chủ xưởng từ chối một phiếu khác (cần lý do) rồi duyệt phiếu này
  const mk2 = await wh.post('/api/purchase-requests', { lines: [{ materialId: ids.m1, qty: 1 }] });
  assert.equal((await owner.post(`/api/purchase-requests/${mk2.json.result.id}/review`, { decision: 'reject' })).status, 400);
  assert.equal((await owner.post(`/api/purchase-requests/${mk2.json.result.id}/review`, { decision: 'reject', reason: 'Chưa cần' })).status, 200);
  assert.equal((await sa.get('/api/data')).json.data.purchaseRequests.length, 0);                                // phiếu bị từ chối không tới bán hàng
  assert.equal((await owner.post(`/api/purchase-requests/${prId}/review`, { decision: 'approve', lines: [{ materialId: ids.m2, qty: 8 }] })).status, 200);
  assert.equal((await owner.post(`/api/purchase-requests/${prId}/review`, { decision: 'approve' })).status, 409); // không duyệt hai lần

  // Bán hàng thấy phiếu đã duyệt, nhập phiếu mua
  const seen = (await sa.get('/api/data')).json.data.purchaseRequests;
  assert.equal(seen.length, 1); assert.equal(seen[0].lines.find(l => l.materialId === ids.m2).qty, 8);
  const order = { supplierId: ids.sup, supplierInvoice: 'HD-0099', payStatus: 'debt', lines: [{ materialId: ids.m2, price: 50000 }, { materialId: ids.m1, price: 100000 }] };
  assert.equal((await sa.post(`/api/purchase-requests/${prId}/order`, { ...order, supplierId: ids.cust })).status, 400);                // không phải nhà cung cấp
  assert.equal((await sa.post(`/api/purchase-requests/${prId}/order`, { ...order, lines: [{ materialId: ids.m2, price: 50000 }] })).status, 400); // thiếu dòng
  assert.equal((await sa.post(`/api/purchase-requests/${prId}/order`, { ...order, lines: [{ materialId: ids.m2, price: 50000 }, { materialId: ids.m1, price: -1 }] })).status, 400);
  const high = await sa.post(`/api/purchase-requests/${prId}/order`, { ...order, lines: [{ materialId: ids.m2, price: 99999 }, { materialId: ids.m1, price: 100000 }] });
  assert.equal(high.status, 422);
  assert.ok(!/50000/.test(high.json.message), 'không được lộ giá chuẩn cho bán hàng');
  const placed = await sa.post(`/api/purchase-requests/${prId}/order`, order);
  assert.equal(placed.status, 200, JSON.stringify(placed.json));
  assert.equal(placed.json.result.orderTotal, 8 * 50000 + 20 * 100000);
  assert.equal(readData(db).materials.find(m => m.id === ids.m2).stock, stock0);        // chưa có hàng: tồn chưa đổi
  assert.equal(readData(db).cashflows.length, cash0);                                   // chưa phát sinh thu chi
  assert.equal((await sa.post(`/api/purchase-requests/${prId}/order`, order)).status, 409);
  assert.equal((await sa.post(`/api/purchase-requests/${prId}/receive`, {})).status, 403); // bán hàng không nhận hàng

  // Thủ kho nhận hàng (nhận thiếu 1 dòng) -> tồn tăng, công nợ NCC tăng
  const m1Before = readData(db).materials.find(m => m.id === ids.m1).stock;
  const debtBefore = readData(db).partners.find(p => p.id === ids.sup).debt;
  assert.equal((await wh.post(`/api/purchase-requests/${prId}/receive`, { lines: [{ materialId: ids.m2, qty: 9 }] })).status, 400); // vượt số đặt
  assert.equal((await wh.post(`/api/purchase-requests/${prId}/receive`, { lines: [] })).status, 400);                               // không nhận gì
  const got = await wh.post(`/api/purchase-requests/${prId}/receive`, { lines: [{ materialId: ids.m2, qty: 8 }, { materialId: ids.m1, qty: 15 }] });
  assert.equal(got.status, 200, JSON.stringify(got.json));
  const d = readData(db);
  assert.equal(d.materials.find(m => m.id === ids.m2).stock, stock0 + 8);
  assert.equal(d.materials.find(m => m.id === ids.m1).stock, m1Before + 15);
  assert.equal(d.partners.find(p => p.id === ids.sup).debt, debtBefore - (8 * 50000 + 15 * 100000));
  assert.equal(d.cashflows.length, cash0);                                               // mua chịu: chưa chi tiền
  assert.ok(d.warehouseHistory.some(h => h.code === got.json.result.code && h.type === 'Nhập' && h.createdByName === 'NV thukho'));
  assert.equal((await wh.post(`/api/purchase-requests/${prId}/receive`, {})).status, 409);   // không nhận hai lần
  assert.equal((await owner.post(`/api/purchase-requests/${prId}/cancel`, {})).status, 409); // đã nhập kho không hủy được
});

test('12c. Phiếu mua trả tiền ngay phát sinh khoản Chi khi nhận hàng; hủy phiếu đúng quyền', async () => {
  const mk = await wh.post('/api/purchase-requests', { lines: [{ materialId: ids.m1, qty: 2 }] });
  const id = mk.json.result.id;
  const sa2 = client(base); await sa2.login('banhang2', PW + 'banhang2');
  // Thủ kho hủy phiếu của mình khi chưa duyệt; không hủy được phiếu đã duyệt
  const mk2 = await wh.post('/api/purchase-requests', { lines: [{ materialId: ids.m1, qty: 1 }] });
  assert.equal((await wh.post(`/api/purchase-requests/${mk2.json.result.id}/cancel`, { reason: 'Nhầm' })).status, 200);
  await owner.post(`/api/purchase-requests/${id}/review`, { decision: 'approve' });
  assert.equal((await wh.post(`/api/purchase-requests/${id}/cancel`, {})).status, 403);
  assert.equal((await sa2.post(`/api/purchase-requests/${id}/cancel`, {})).status, 403);

  const cash0 = readData(db).cashflows.length;
  assert.equal((await sa2.post(`/api/purchase-requests/${id}/order`, { supplierId: ids.sup, payStatus: 'paid', lines: [{ materialId: ids.m1, price: 100000 }] })).status, 200);
  assert.equal((await wh.post(`/api/purchase-requests/${id}/receive`, {})).status, 200);
  const d = readData(db);
  assert.equal(d.cashflows.length, cash0 + 1);
  const cf = d.cashflows[d.cashflows.length - 1];
  assert.equal(cf.type, 'Chi'); assert.equal(cf.amount, 200000);

  // Chủ xưởng hủy được phiếu đang chờ nhận hàng
  const mk3 = await wh.post('/api/purchase-requests', { lines: [{ materialId: ids.m1, qty: 1 }] });
  await owner.post(`/api/purchase-requests/${mk3.json.result.id}/review`, { decision: 'approve' });
  assert.equal((await owner.post(`/api/purchase-requests/${mk3.json.result.id}/cancel`, { reason: 'Đổi kế hoạch' })).status, 200);
  assert.equal(readData(db).purchaseRequests.find(r => r.id === mk3.json.result.id).status, 'Đã hủy');
});

test('12d. Chủ xưởng chỉ xem/xác nhận: nghiệp vụ nhân viên cần ghi đè khẩn cấp có lý do và vào nhật ký', async () => {
  const me = (await owner.get('/api/me')).json.user;
  for (const perm of ['stock.in', 'purchase.request', 'purchase.order', 'purchase.receive', 'sales.create', 'production.create', 'production.issue', 'production.finish', 'production.receive']) {
    assert.ok(!me.permissions.includes(perm), 'chủ xưởng không được có sẵn ' + perm);
    assert.ok(me.overridable.includes(perm), 'chủ xưởng phải ghi đè được ' + perm);
  }
  for (const perm of ['purchase.approve', 'purchase.cancel', 'cashflow.manage', 'user.manage', 'bom.edit', 'catalog.material.price']) assert.ok(me.permissions.includes(perm), 'thiếu ' + perm);

  const order = { date: '2026-11-03', customerId: ids.cust, productId: ids.p, qty: 1, price: 800000, discount: 0, paid: 800000, deliveryStatus: 'Đã giao hàng' };
  const before = readData(db).salesOrders.length;
  assert.equal((await owner.post('/api/sales-orders', order)).status, 403);
  assert.equal((await owner.post('/api/sales-orders', { ...order, overrideReason: 'abc' })).status, 403);   // lý do quá ngắn
  assert.equal(readData(db).salesOrders.length, before);
  // Nhân viên không ghi đè được (kể cả gửi kèm lý do)
  assert.equal((await wh.post('/api/sales-orders', { ...order, overrideReason: 'Tôi muốn bán thử' })).status, 403);

  const ok = await owner.post('/api/sales-orders', { ...order, overrideReason: 'Nhân viên bán hàng nghỉ, khách đang chờ' });
  assert.equal(ok.status, 200, JSON.stringify(ok.json));
  assert.equal(readData(db).salesOrders.length, before + 1);
  assert.ok(Array.isArray(ok.json.data.salesOrders));                 // dữ liệu trả về lọc theo vai trò chủ xưởng
  const log = db.prepare("SELECT username, detail FROM audit_log WHERE action = 'override' ORDER BY id DESC").get();
  assert.ok(log && log.username === 'chuxuong' && log.detail.includes('sales.create') && log.detail.includes('khách đang chờ'));

  // Việc chủ xưởng làm được bình thường thì không cần lý do
  const fin = await owner.post('/api/cashflows', { type: 'Thu', date: '2026-11-05', amount: 1000, desc: 'Thu thử' });
  assert.equal(fin.status, 200, JSON.stringify(fin.json));
});

test('12e. Ghi đè khẩn cấp: bật/tắt được lưu vào lịch sử, chỉ chủ xưởng', async () => {
  assert.equal((await owner.post('/api/override', { on: true, reason: 'abc' })).status, 400);
  assert.equal((await wh.post('/api/override', { on: true, reason: 'Tôi muốn bật' })).status, 403);
  assert.equal((await wh.get('/api/override/history')).status, 403);
  assert.equal((await owner.post('/api/override', { on: true, reason: 'Thủ kho vắng' })).status, 200);
  assert.equal((await owner.post('/api/override', { on: false, reason: 'Thủ kho vắng' })).status, 200);
  const logs = (await owner.get('/api/override/history')).json.logs;
  assert.deepEqual(logs.slice(0, 2).map(l => l.action), ['override.off', 'override.on']);
  assert.equal(logs[1].detail, 'Thủ kho vắng');
  assert.ok(logs.some(l => l.action === 'override'));
});

test('13. Khóa tài khoản và đổi vai trò có hiệu lực NGAY (không chờ hết phiên)', async () => {
  const tmpUser = await makeUser('tam', 'sales');
  assert.equal((await tmpUser.get('/api/data')).status, 200);
  const list = (await owner.get('/api/users')).json.users;
  const id = list.find(u => u.username === 'tam').id;
  assert.equal((await owner.patch(`/api/users/${id}`, { role: 'warehouse' })).status, 200);
  const after = await tmpUser.get('/api/me');
  assert.equal(after.json.user.role, 'warehouse');                 // vai trò mới ngay lập tức
  assert.equal((await tmpUser.post('/api/sales-orders', {})).status, 403);
  assert.equal((await owner.patch(`/api/users/${id}`, { active: false })).status, 200);
  assert.equal((await tmpUser.get('/api/data')).status, 401);      // bị khóa là mất phiên ngay
  assert.equal((await client(base).login('tam', PW + 'tam')).status, 401);
});

test('14. Bảo vệ chủ xưởng: không tự khóa/hạ quyền, phải còn ít nhất một chủ', async () => {
  const me = (await owner.get('/api/me')).json.user;
  assert.equal((await owner.patch(`/api/users/${me.id}`, { active: false })).status, 400);
  assert.equal((await owner.patch(`/api/users/${me.id}`, { role: 'sales' })).status, 400);
  assert.equal((await owner.patch('/api/users/9999', { active: false })).status, 404);
  assert.equal((await owner.post('/api/users', { username: 'x', fullname: 'a', password: 'Abcdefg1', role: 'owner' })).status, 400); // tên quá ngắn
  assert.equal((await owner.post('/api/users', { username: 'abc', fullname: 'a', password: '123456', role: 'sales' })).status, 400); // mật khẩu yếu
  assert.equal((await owner.post('/api/users', { username: 'abc', fullname: 'a', password: 'Abcdefg1', role: 'hacker' })).status, 400);
  assert.equal((await owner.post('/api/users', { username: 'THUKHO', fullname: 'a', password: 'Abcdefg1', role: 'sales' })).status, 409); // trùng không phân biệt hoa thường
});

test('15. Mật khẩu: tài khoản mới/được đặt lại bị buộc đổi; đổi xong mới dùng được', async () => {
  await owner.post('/api/users', { username: 'moi', fullname: 'Mới', password: 'Tam-thoi-123', role: 'sales' });
  const c = client(base);
  const login = await c.login('moi', 'Tam-thoi-123');
  assert.equal(login.json.user.mustChangePassword, true);
  const blocked = await c.get('/api/data');
  assert.equal(blocked.status, 403); assert.equal(blocked.json.code, 'PASSWORD_CHANGE_REQUIRED');
  assert.equal((await c.get('/api/me')).status, 200);
  assert.equal((await c.post('/api/me/password', { oldPassword: 'sai', newPassword: 'Matkhau-moi-9' })).status, 400);
  assert.equal((await c.post('/api/me/password', { oldPassword: 'Tam-thoi-123', newPassword: '123456' })).status, 400);
  assert.equal((await c.post('/api/me/password', { oldPassword: 'Tam-thoi-123', newPassword: 'Tam-thoi-123' })).status, 400);
  assert.equal((await c.post('/api/me/password', { oldPassword: 'Tam-thoi-123', newPassword: 'Matkhau-moi-9' })).status, 200);
  assert.equal((await c.get('/api/data')).status, 200);

  // Đổi mật khẩu đăng xuất thiết bị khác
  const other = client(base); await other.login('moi', 'Matkhau-moi-9');
  assert.equal((await other.get('/api/data')).status, 200);
  assert.equal((await c.post('/api/me/password', { oldPassword: 'Matkhau-moi-9', newPassword: 'Matkhau-moi-10' })).status, 200);
  assert.equal((await other.get('/api/data')).status, 401);

  // Chủ xưởng đặt lại mật khẩu -> bị buộc đổi và mất phiên
  const id = (await owner.get('/api/users')).json.users.find(u => u.username === 'moi').id;
  assert.equal((await owner.post(`/api/users/${id}/reset-password`, { password: 'Dat-lai-1234' })).status, 200);
  assert.equal((await c.get('/api/data')).status, 401);
  const again = client(base);
  assert.equal((await again.login('moi', 'Dat-lai-1234')).json.user.mustChangePassword, true);
});

test('16. Đăng xuất hủy phiên; token chỉ lưu dạng băm', async () => {
  const c = client(base); await c.login('chuxuong', PW);
  assert.equal((await c.get('/api/me')).status, 200);
  const stored = db.prepare('SELECT token_hash FROM sessions').all().map(r => r.token_hash);
  assert.ok(stored.every(h => /^[0-9a-f]{64}$/.test(h)));
  assert.equal((await c.post('/api/logout')).status, 200);
  assert.equal((await c.get('/api/me')).status, 401);
});

test('17. Nạp dữ liệu mẫu / xóa tất cả: chỉ chủ xưởng, kiểm tra cấu trúc', async () => {
  assert.equal((await owner.post('/api/admin/replace-data', { data: 'x' })).status, 400);
  assert.equal((await owner.post('/api/admin/replace-data', { data: { materials: [{ id: 'a' }, { id: 'a' }] } })).status, 400);
  assert.equal((await owner.post('/api/admin/replace-data', { data: { materials: [{ name: 'thiếu id' }] } })).status, 400);
  const snap = JSON.stringify(readData(db));
  const ok = await owner.post('/api/admin/replace-data', { data: { materials: [{ id: 'M1', code: 'A', name: 'A', unit: 'm', price: 1, stock: 1, minStock: 0, disabled: false }], userAccount: { password: 'x' } } });
  assert.equal(ok.status, 200);
  const d = readData(db);
  assert.equal(d.materials.length, 1); assert.equal(d.cashflows.length, 0); assert.ok(!('userAccount' in d));
  assert.notEqual(JSON.stringify(d), snap);
});

test('18. Nhật ký thao tác ghi đủ người làm', async () => {
  const logs = (await owner.get('/api/audit?limit=500')).json.logs;
  const actions = new Set(logs.map(l => l.action));
  for (const a of ['stock.in', 'purchase.request', 'purchase.approve', 'purchase.order', 'purchase.receive', 'sales.create', 'production.issue', 'production.receive', 'user.create', 'login.ok', 'login.fail', 'data.replace', 'override']) assert.ok(actions.has(a), 'thiếu ' + a);
  assert.ok(logs.some(l => l.action === 'purchase.receive' && l.username === 'thukho'));
});

test('19. Di chuyển dữ liệu cũ: bỏ CHECK vai trò, xóa mật khẩu chữ thường, buộc đổi mật khẩu yếu', () => {
  const Database = require('better-sqlite3');
  const f = path.join(tmp, 'old.sqlite');
  const old = new Database(f);
  old.exec(`CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL, fullname TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('owner','warehouse','sales')), active INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
    CREATE TABLE app_data (id INTEGER PRIMARY KEY CHECK(id = 1), data_json TEXT NOT NULL, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);`);
  const ins = old.prepare('INSERT INTO users(username,password_hash,fullname,role) VALUES(?,?,?,?)');
  ins.run('chuxuong', A.hashPassword('123456'), 'Chủ xưởng', 'owner');
  ins.run('thukho', A.hashPassword('MatKhau-Rieng-77'), 'Quản lý kho', 'warehouse');
  old.prepare('INSERT INTO app_data(id,data_json) VALUES(1,?)').run(JSON.stringify({
    materials: [{ id: 'M1', name: 'Da' }], currentRole: 'owner', userAccount: { username: 'admin', password: 'password123' },
  }));
  old.close();
  const mig = openDatabase(f);
  mig.prepare('INSERT INTO users(username,password_hash,fullname,role) VALUES(?,?,?,?)').run('sx', 'h', 'SX', 'production'); // trước đây bị CHECK chặn
  assert.equal(mig.prepare('SELECT COUNT(*) n FROM users').get().n, 3);
  const d = readData(mig);
  assert.equal(d.materials.length, 1);
  assert.ok(!('userAccount' in d) && !('currentRole' in d));
  const flagged = flagWeakPasswords(mig, () => {});
  assert.deepEqual(flagged, ['chuxuong']);
  assert.equal(mig.prepare("SELECT must_change_password m FROM users WHERE username='thukho'").get().m, 0);
});

test('20. Cấu hình TK ngân hàng & mã VietQR hoạt động thật, chặn nhân viên đổi STK', async () => {
  const { crc16CcittFalse } = require('../lib/vietqr');
  // Chưa cấu hình -> báo lỗi rõ ràng
  const emptyQr = await sa.post('/api/vietqr', { amount: 500000, addInfo: 'DH-TEST' });
  assert.equal(emptyQr.status, 400);
  assert.equal(emptyQr.json.code, 'PAYMENT_BANK_NOT_CONFIGURED');

  // Thủ kho và sản xuất không được xem hoặc sửa cấu hình thanh toán
  assert.equal((await wh.get('/api/payment-config')).status, 403);
  assert.equal((await pr.get('/api/payment-config')).status, 403);
  assert.equal((await sa.put('/api/payment-config', { bankBin: '970436', accountNo: '99999999', accountName: 'GIAN LAN' })).status, 403);

  // Chủ xưởng lưu tài khoản nhận tiền thật
  const saveCfg = await owner.put('/api/payment-config', { bankBin: '970436', accountNo: '0123456789', accountName: 'XUONG GIAY THANH PHAT' });
  assert.equal(saveCfg.status, 200);
  assert.equal(saveCfg.json.config.bankCode, 'VCB');

  // Nhân viên bán hàng tạo VietQR: dù cố truyền STK khác vẫn bị ép dùng STK chủ xưởng
  const qrRes = await sa.post('/api/vietqr', { amount: 1500000, addInfo: 'THANH TOAN DH-1001', bankBin: '970422', accountNo: '8888888888' });
  assert.equal(qrRes.status, 200);
  assert.equal(qrRes.json.bankBin, '970436');
  assert.equal(qrRes.json.accountNo, '0123456789');
  assert.equal(qrRes.json.amount, 1500000);
  assert.ok(qrRes.json.qrDataUrl.startsWith('data:image/svg+xml;base64,'));
  const payload = qrRes.json.payload;
  assert.ok(payload.startsWith('000201010212'));
  assert.ok(payload.includes('A000000727'));
  assert.ok(payload.includes('970436'));
  assert.ok(payload.includes('0123456789'));
  assert.ok(payload.includes('QRIBFTTA'));
  assert.ok(payload.includes('5303704'));
  assert.ok(payload.includes('54071500000'));
  assert.ok(payload.includes('5802VN'));
  const expectedCrc = crc16CcittFalse(payload.slice(0, -4));
  assert.equal(payload.slice(-4), expectedCrc);
});

test('21. Bán hàng: ghi nợ, thanh toán tiền mặt, chuyển khoản QR và thu nợ từng đợt', async () => {
  // Dựng dữ liệu riêng sạch để kiểm tra chính xác tồn, nợ, sổ quỹ
  const mProd = await owner.post('/api/products', { code: 'G-PAY', name: 'Giày Thanh Toán', size: '41', color: 'Trắng', price: 500000, stock: 10 });
  const mCust = await owner.post('/api/partners', { type: 'customer', name: 'Khách Thanh Toán', phone: '0912345678', address: 'HN', debt: 0 });
  const pid = mProd.json.result.id;
  const cid = mCust.json.result.id;

  // 1) Thanh toán ngay bằng Tiền mặt
  const cashRes = await sa.post('/api/sales-orders', {
    date: '2026-11-10', customerId: cid, productId: pid, qty: 1, price: 500000,
    discount: 0, paymentMethod: 'cash', deliveryStatus: 'Đã giao hàng',
  });
  assert.equal(cashRes.status, 200);
  assert.equal(cashRes.json.result.paid, 500000);
  assert.equal(cashRes.json.result.remaining, 0);
  assert.equal(cashRes.json.result.paymentMethod, 'cash');
  assert.equal(cashRes.json.result.payments.length, 1);

  // 2) Thanh toán ngay bằng Chuyển khoản QR
  const qrOrderRes = await sa.post('/api/sales-orders', {
    date: '2026-11-10', customerId: cid, productId: pid, qty: 1, price: 500000,
    discount: 0, paymentMethod: 'transfer', deliveryStatus: 'Đã giao hàng',
  });
  assert.equal(qrOrderRes.status, 200);
  assert.equal(qrOrderRes.json.result.paid, 500000);
  assert.equal(qrOrderRes.json.result.remaining, 0);
  assert.equal(qrOrderRes.json.result.paymentMethodLabel, 'Chuyển khoản QR');

  // 3) Ghi nợ (trả trước 0đ, có hạn thanh toán)
  const debtRes = await sa.post('/api/sales-orders', {
    date: '2026-11-10', customerId: cid, productId: pid, qty: 2, price: 500000,
    discount: 0, paymentMethod: 'debt', dueDate: '2026-12-10', paymentNote: 'Hẹn tháng sau', deliveryStatus: 'Đã giao hàng',
  });
  assert.equal(debtRes.status, 200);
  const debtOrderId = debtRes.json.result.id;
  assert.equal(debtRes.json.result.paid, 0);
  assert.equal(debtRes.json.result.remaining, 1000000);
  assert.equal(debtRes.json.result.payStatus, 'Còn thiếu');
  assert.equal(debtRes.json.result.dueDate, '2026-12-10');
  assert.equal(readData(db).partners.find(p => p.id === cid).debt, 1000000);

  // Ghi nợ không chọn khách hàng -> 400
  const noCust = await sa.post('/api/sales-orders', {
    date: '2026-11-10', productId: pid, qty: 1, price: 500000,
    discount: 0, paymentMethod: 'debt', deliveryStatus: 'Đã giao hàng',
  });
  assert.equal(noCust.status, 400);

  // Nhân viên khác/vai trò khác không được thu tiền đơn này
  assert.equal((await wh.post(`/api/sales-orders/${debtOrderId}/pay`, { method: 'cash', amount: 100000 })).status, 403);
  assert.equal((await pr.post(`/api/sales-orders/${debtOrderId}/pay`, { method: 'cash', amount: 100000 })).status, 403);
  // Chặn trả vượt số còn nợ
  assert.equal((await sa.post(`/api/sales-orders/${debtOrderId}/pay`, { method: 'cash', amount: 2000000 })).status, 400);

  // Thu đợt 1: Tiền mặt 400.000đ
  const p1 = await sa.post(`/api/sales-orders/${debtOrderId}/pay`, { method: 'cash', amount: 400000, date: '2026-11-11', note: 'Đợt 1' });
  assert.equal(p1.status, 200);
  assert.equal(p1.json.result.order.paid, 400000);
  assert.equal(p1.json.result.order.remaining, 600000);
  assert.equal(readData(db).partners.find(p => p.id === cid).debt, 600000);

  // Thu đợt 2: Chủ xưởng xác nhận khách Chuyển khoản QR 600.000đ (tất toán)
  const p2 = await owner.post(`/api/sales-orders/${debtOrderId}/pay`, { method: 'transfer', amount: 600000, date: '2026-11-12', note: 'Tất toán CK' });
  assert.equal(p2.status, 200);
  assert.equal(p2.json.result.order.paid, 1000000);
  assert.equal(p2.json.result.order.remaining, 0);
  assert.equal(p2.json.result.order.payStatus, 'Đã thanh toán');
  assert.equal(p2.json.result.order.payments.length, 2);
  assert.equal(readData(db).partners.find(p => p.id === cid).debt, 0);

  // Đã trả hết -> trả thêm bị chặn 409
  assert.equal((await owner.post(`/api/sales-orders/${debtOrderId}/pay`, { method: 'cash', amount: 1000 })).status, 409);

  // Kiểm tra sổ quỹ ghi đủ cả Tiền mặt và Chuyển khoản QR
  const cfs = readData(db).cashflows;
  assert.ok(cfs.some(c => c.type === 'Thu' && c.amount === 500000 && c.desc.includes('Tiền mặt')));
  assert.ok(cfs.some(c => c.type === 'Thu' && c.amount === 500000 && c.desc.includes('Chuyển khoản QR')));
  assert.ok(cfs.some(c => c.type === 'Thu' && c.amount === 400000 && c.desc.includes('Đợt 1')));
  assert.ok(cfs.some(c => c.type === 'Thu' && c.amount === 600000 && c.desc.includes('Tất toán CK')));
});
