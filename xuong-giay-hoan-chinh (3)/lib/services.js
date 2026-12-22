'use strict';
/**
 * Toàn bộ nghiệp vụ kho/bán hàng/sản xuất chạy Ở SERVER.
 * Trình duyệt chỉ gửi "ý định" (vd: nhập 10m da loại A), server tự tính tồn kho,
 * công nợ, thu chi và lịch sử rồi kiểm tra quyền + ràng buộc. Nhờ vậy không ai có thể
 * tự ghi số tồn hay số tiền tùy ý bằng cách gọi API trực tiếp.
 */
const { mutate, audit, emptyData } = require('./db');
const { can, ALL_KEYS, filterDataForUser } = require('./permissions');
const V = require('./validate');
const { AppError, bad, forbidden, notFound, conflict, unprocessable, text, num, oneOf, date, round2 } = V;

const CONFIG = {
  // Vai trò không có quyền sửa giá (vd: bán hàng) phải bán đúng giá niêm yết của mẫu giày.
  SALES_PRICE_MUST_MATCH_LIST: process.env.SALES_PRICE_MUST_MATCH_LIST !== '0',
  // Thủ kho chỉ được nhập kho với giá lệch tối đa x% so với giá chuẩn của vật tư (0.2 = 20%).
  // Đặt 0 hoặc để trống giá chuẩn (price = 0) để tắt.
  STOCK_IN_PRICE_TOLERANCE: Number(process.env.STOCK_IN_PRICE_TOLERANCE ?? 0.2),
  TIMEZONE: process.env.APP_TIMEZONE || 'Asia/Ho_Chi_Minh',
};

let seq = 0;
function newId(prefix, list) {
  let id;
  do {
    seq = (seq + 1) % 1000;
    id = `${prefix}_${Date.now()}${String(seq).padStart(3, '0')}`;
  } while (list.some(x => x.id === id));
  return id;
}
function today() {
  return new Date().toLocaleDateString('en-CA', { timeZone: CONFIG.TIMEZONE });
}
function need(user, perm) {
  if (!can(user.role, perm)) throw forbidden('Bạn không có quyền thực hiện chức năng này.');
}
const find = (list, id) => list.find(x => x.id === id);

function pushHistory(data, user, h) {
  const entry = {
    id: newId('WH', data.warehouseHistory),
    code: h.code, date: h.date || today(), type: h.type, itemName: h.itemName,
    qty: h.qty, beforeQty: h.beforeQty, afterQty: h.afterQty, note: h.note,
    createdBy: user.id, createdByName: user.fullname,
  };
  data.warehouseHistory.push(entry);
  return entry;
}
function pushCashflow(data, user, c) {
  const entry = {
    id: newId('CF', data.cashflows),
    date: c.date, type: c.type, desc: c.desc, amount: c.amount, ref: c.ref || '',
    createdBy: user.id, createdByName: user.fullname,
  };
  data.cashflows.push(entry);
  return entry;
}

/** Ghi nhật ký điều chỉnh khi chủ xưởng sửa trực tiếp số tồn. */
function logAdjust(data, user, kind, item, before, after) {
  if (before === after) return;
  const label = kind === 'products' ? `${item.name} (Size ${item.size}, ${item.color})` : item.name;
  pushHistory(data, user, {
    code: 'DC-' + Date.now().toString(36).toUpperCase(),
    type: 'Điều chỉnh', itemName: label,
    qty: round2(Math.abs(after - before)), beforeQty: before, afterQty: after,
    note: `Điều chỉnh tồn trực tiếp bởi ${user.fullname}`,
  });
}

function view(user, data) { return filterDataForUser(user, data); }

/* ============================ DANH MỤC ============================ */

function createMaterial(db, user, b) {
  need(user, 'catalog.material.edit');
  return mutate(db, (data) => {
    const code = text(b.code, 'Mã nguyên vật liệu', { max: 40 });
    const name = text(b.name, 'Tên nguyên vật liệu');
    const unit = text(b.unit, 'Đơn vị tính', { max: 20 });
    const minStock = num(b.minStock, 'Tồn tối thiểu', { required: false }) ?? 0;
    const price = num(b.price, 'Đơn giá', { required: false }) ?? 0;
    const stock = num(b.stock, 'Tồn kho', { required: false }) ?? 0;
    if (price !== 0 && !can(user.role, 'catalog.material.price')) throw forbidden('Chỉ Chủ xưởng được đặt đơn giá nguyên vật liệu.');
    if (stock !== 0 && !can(user.role, 'stock.adjust')) throw forbidden('Tồn đầu kỳ chỉ Chủ xưởng được nhập. Hãy dùng chức năng Nhập kho.');
    if (data.materials.some(m => m.code.toLowerCase() === code.toLowerCase())) throw conflict(`Mã "${code}" đã tồn tại.`);
    const m = { id: newId('M', data.materials), code, name, unit, price, stock: 0, minStock, disabled: !!b.disabled };
    data.materials.push(m);
    if (stock > 0) { m.stock = round2(stock); logAdjust(data, user, 'materials', m, 0, m.stock); }
    audit(db, user, 'material.create', `${code} - ${name}`);
    return m;
  });
}

function updateMaterial(db, user, id, b) {
  need(user, 'catalog.material.edit');
  return mutate(db, (data) => {
    const m = find(data.materials, id);
    if (!m) throw notFound('Không tìm thấy nguyên vật liệu.');
    const next = { ...m };
    if (b.code !== undefined) next.code = text(b.code, 'Mã nguyên vật liệu', { max: 40 });
    if (b.name !== undefined) next.name = text(b.name, 'Tên nguyên vật liệu');
    if (b.unit !== undefined) next.unit = text(b.unit, 'Đơn vị tính', { max: 20 });
    if (b.minStock !== undefined) next.minStock = num(b.minStock, 'Tồn tối thiểu');
    if (b.disabled !== undefined) next.disabled = !!b.disabled;
    if (b.price !== undefined) {
      const price = num(b.price, 'Đơn giá');
      if (price !== m.price && !can(user.role, 'catalog.material.price')) throw forbidden('Chỉ Chủ xưởng được sửa đơn giá nguyên vật liệu.');
      next.price = price;
    }
    let newStock;
    if (b.stock !== undefined) {
      newStock = round2(num(b.stock, 'Tồn kho'));
      if (newStock !== m.stock && !can(user.role, 'stock.adjust')) throw forbidden('Không được sửa trực tiếp số tồn. Hãy dùng Nhập kho/Xuất kho.');
    }
    if (next.code.toLowerCase() !== m.code.toLowerCase() && data.materials.some(x => x.id !== id && x.code.toLowerCase() === next.code.toLowerCase())) {
      throw conflict(`Mã "${next.code}" đã tồn tại.`);
    }
    const before = m.stock;
    Object.assign(m, next);
    if (newStock !== undefined && newStock !== before) { m.stock = newStock; logAdjust(data, user, 'materials', m, before, newStock); }
    audit(db, user, 'material.update', `${m.code}`);
    return m;
  });
}

function productFields(b, partial, existing) {
  const f = {};
  if (!partial || b.code !== undefined) f.code = text(b.code, 'Mã sản phẩm', { max: 40 });
  if (!partial || b.name !== undefined) f.name = text(b.name, 'Tên sản phẩm');
  if (!partial || b.size !== undefined) f.size = text(b.size, 'Size', { max: 20, required: false });
  if (!partial || b.color !== undefined) f.color = text(b.color, 'Màu', { max: 40, required: false });
  if (!partial || b.price !== undefined) f.price = num(b.price, 'Giá bán', { required: !partial });
  return f;
}

function createProduct(db, user, b) {
  need(user, 'catalog.product.edit');
  return mutate(db, (data) => {
    const f = productFields(b, false);
    const stock = num(b.stock, 'Tồn kho', { required: false }) ?? 0;
    if (stock !== 0) need(user, 'stock.adjust');
    const p = { id: newId('P', data.products), code: f.code, name: f.name, size: f.size, color: f.color, price: f.price ?? 0, stock: 0 };
    data.products.push(p);
    if (stock > 0) { p.stock = round2(stock); logAdjust(data, user, 'products', p, 0, p.stock); }
    audit(db, user, 'product.create', `${p.code} - ${p.name}`);
    return p;
  });
}

function updateProduct(db, user, id, b) {
  need(user, 'catalog.product.edit');
  return mutate(db, (data) => {
    const p = find(data.products, id);
    if (!p) throw notFound('Không tìm thấy sản phẩm.');
    Object.assign(p, productFields(b, true));
    if (b.stock !== undefined) {
      const newStock = round2(num(b.stock, 'Tồn kho'));
      if (newStock !== p.stock) {
        need(user, 'stock.adjust');
        const before = p.stock;
        p.stock = newStock;
        logAdjust(data, user, 'products', p, before, newStock);
      }
    }
    audit(db, user, 'product.update', `${p.code}`);
    return p;
  });
}

function partnerFields(b, partial) {
  const f = {};
  if (!partial || b.type !== undefined) f.type = oneOf(b.type, 'Loại đối tác', ['supplier', 'customer']);
  if (!partial || b.name !== undefined) f.name = text(b.name, 'Tên đối tác');
  if (!partial || b.phone !== undefined) f.phone = text(b.phone, 'Điện thoại', { max: 30, required: false });
  if (!partial || b.address !== undefined) f.address = text(b.address, 'Địa chỉ', { max: 200, required: false });
  if (!partial || b.debt !== undefined) f.debt = num(b.debt, 'Công nợ', { min: -1e12, required: false }) ?? 0;
  return f;
}
function createPartner(db, user, b) {
  need(user, 'catalog.partner.edit');
  return mutate(db, (data) => {
    const p = { id: newId('PT', data.partners), ...partnerFields(b, false) };
    data.partners.push(p);
    audit(db, user, 'partner.create', p.name);
    return p;
  });
}
function updatePartner(db, user, id, b) {
  need(user, 'catalog.partner.edit');
  return mutate(db, (data) => {
    const p = find(data.partners, id);
    if (!p) throw notFound('Không tìm thấy đối tác.');
    Object.assign(p, partnerFields(b, true));
    audit(db, user, 'partner.update', p.name);
    return p;
  });
}

function bomFields(b, data) {
  const productId = text(b.productId, 'Sản phẩm', { max: 80 });
  if (!find(data.products, productId)) throw bad('Sản phẩm của BOM không tồn tại.');
  const version = text(b.version, 'Phiên bản', { max: 20 });
  const status = oneOf(b.status, 'Trạng thái BOM', ['draft', 'locked']);
  if (!Array.isArray(b.items) || b.items.length < 1 || b.items.length > 100) throw bad('BOM cần từ 1 đến 100 dòng nguyên vật liệu.');
  const seen = new Set();
  const items = b.items.map((it) => {
    const materialId = text(it && it.materialId, 'Nguyên vật liệu', { max: 80 });
    if (!find(data.materials, materialId)) throw bad('Nguyên vật liệu trong BOM không tồn tại.');
    if (seen.has(materialId)) throw bad('Một nguyên vật liệu không được xuất hiện hai lần trong BOM.');
    seen.add(materialId);
    return { materialId, norm: num(it.norm, 'Định mức', { min: 0.0001, max: 1e6 }) };
  });
  return { productId, version, status, items };
}
function createBom(db, user, b) {
  need(user, 'bom.edit');
  return mutate(db, (data) => {
    const bom = { id: newId('BOM', data.boms), ...bomFields(b, data) };
    data.boms.push(bom);
    audit(db, user, 'bom.create', `${bom.productId} v${bom.version}`);
    return bom;
  });
}
function updateBom(db, user, id, b) {
  need(user, 'bom.edit');
  return mutate(db, (data) => {
    const bom = find(data.boms, id);
    if (!bom) throw notFound('Không tìm thấy BOM.');
    if (data.productionOrders.some(po => po.bomId === id && po.exportedMaterials)) {
      throw conflict('Không thể lưu! Định mức này đã được áp dụng cho lệnh sản xuất đã xuất kho.');
    }
    Object.assign(bom, bomFields(b, data));
    audit(db, user, 'bom.update', `${bom.productId} v${bom.version}`);
    return bom;
  });
}

/* ============================ NHẬP KHO ============================ */

function stockIn(db, user, b) {
  need(user, 'stock.in');
  return mutate(db, (data) => {
    const date_ = date(b.date, 'Ngày nhập');
    const mat = find(data.materials, text(b.materialId, 'Nguyên vật liệu', { max: 80 }));
    if (!mat) throw notFound('Không tìm thấy nguyên vật liệu.');
    if (mat.disabled) throw bad('Nguyên vật liệu này đang bị vô hiệu hóa.');
    const qty = num(b.qty, 'Số lượng', { min: 0.01, max: 1e7 });
    const price = num(b.price, 'Đơn giá nhập', { max: 1e10 });
    const payStatus = oneOf(b.payStatus, 'Hình thức thanh toán', ['paid', 'debt']);
    const code = text(b.code, 'Mã phiếu nhập', { max: 40, required: false }) || 'PNK-' + Date.now().toString(36).toUpperCase();

    let supplier = null;
    if (b.supplierId) {
      supplier = find(data.partners, String(b.supplierId));
      if (!supplier || supplier.type !== 'supplier') throw bad('Nhà cung cấp không hợp lệ.');
    }
    if (payStatus === 'debt' && !supplier) throw bad('Cần chọn nhà cung cấp khi ghi nhận công nợ.');

    // Kiểm soát gian lận giá: người không có quyền sửa giá chỉ được nhập trong dung sai quanh giá chuẩn.
    const tol = CONFIG.STOCK_IN_PRICE_TOLERANCE;
    if (!can(user.role, 'catalog.material.price') && tol > 0 && mat.price > 0) {
      if (Math.abs(price - mat.price) > mat.price * tol) {
        throw unprocessable(`Đơn giá nhập lệch quá ${Math.round(tol * 100)}% so với giá chuẩn (${mat.price}). Hãy nhờ Chủ xưởng cập nhật giá chuẩn hoặc nhập phiếu.`);
      }
    }
    const total = round2(qty * price);
    const before = mat.stock;
    mat.stock = round2(mat.stock + qty);
    pushHistory(data, user, {
      code, date: date_, type: 'Nhập', itemName: mat.name, qty, beforeQty: before, afterQty: mat.stock,
      note: `Nhập từ NCC: ${supplier ? supplier.name : 'NCC lẻ'}`,
    });
    if (payStatus === 'paid') {
      pushCashflow(data, user, { date: date_, type: 'Chi', desc: `Thanh toán tiền nhập kho ${mat.name} (${code})`, amount: total, ref: supplier ? supplier.name : '' });
    } else {
      supplier.debt = round2((supplier.debt || 0) - total);
    }
    audit(db, user, 'stock.in', `${code}: +${qty} ${mat.name}, ${total}đ, ${payStatus}`);
    return { material: mat, total };
  });
}

/* ============================ BÁN HÀNG ============================ */

const PAYMENT_METHOD_LABELS = {
  cash: 'Tiền mặt',
  transfer: 'Chuyển khoản QR',
  debt: 'Ghi nợ',
};

function createSalesOrder(db, user, b) {
  need(user, 'sales.create');
  return mutate(db, (data) => {
    const date_ = date(b.date, 'Ngày bán');
    const prod = find(data.products, text(b.productId, 'Sản phẩm', { max: 80 }));
    if (!prod) throw notFound('Không tìm thấy sản phẩm.');
    const qty = num(b.qty, 'Số lượng', { min: 1, max: 1e6, int: true });
    const price = num(b.price, 'Đơn giá', { max: 1e10 });
    const discount = num(b.discount, 'Chiết khấu', { required: false }) ?? 0;
    const deliveryStatus = oneOf(b.deliveryStatus, 'Trạng thái giao hàng', ['Đã giao hàng', 'Chờ giao']);
    const code = text(b.code, 'Mã đơn', { max: 40, required: false }) || 'DH-' + Date.now().toString(36).toUpperCase();
    if (data.salesOrders.some(o => o.code === code)) throw conflict(`Mã đơn "${code}" đã tồn tại.`);

    let paymentMethod = null;
    if (b.paymentMethod !== undefined && b.paymentMethod !== null && b.paymentMethod !== '') {
      paymentMethod = oneOf(b.paymentMethod, 'Hình thức thanh toán', ['cash', 'transfer', 'debt']);
    }
    let depositMethod = 'cash';
    if (b.depositMethod !== undefined && b.depositMethod !== null && b.depositMethod !== '') {
      depositMethod = oneOf(b.depositMethod, 'Hình thức trả trước', ['cash', 'transfer']);
    }
    const dueDate = b.dueDate ? date(b.dueDate, 'Hạn thanh toán') : '';
    const paymentNote = text(b.paymentNote, 'Ghi chú thanh toán', { max: 200, required: false });

    let cust = null;
    if (b.customerId) {
      cust = find(data.partners, String(b.customerId));
      if (!cust || cust.type !== 'customer') throw bad('Khách hàng không hợp lệ.');
    }
    if (CONFIG.SALES_PRICE_MUST_MATCH_LIST && !can(user.role, 'catalog.product.edit') && price !== prod.price) {
      throw unprocessable(`Đơn giá phải đúng giá niêm yết (${prod.price}). Cần Chủ xưởng duyệt nếu muốn bán giá khác.`);
    }
    if (prod.stock < qty) throw unprocessable(`KHÔNG ĐỦ HÀNG TRONG KHO! Tồn hiện tại chỉ còn ${prod.stock} đôi, yêu cầu bán ${qty} đôi.`);
    const gross = round2(qty * price);
    if (discount > gross) throw bad('Chiết khấu không được lớn hơn thành tiền.');
    const total = round2(gross - discount);

    const hasPaidInput = b.paid !== undefined && b.paid !== null && b.paid !== '';
    let paid;
    if (hasPaidInput) {
      paid = num(b.paid, 'Đã thanh toán');
    } else if (paymentMethod === 'cash' || paymentMethod === 'transfer') {
      paid = total;
    } else {
      paid = 0;
    }
    if (paid > total) throw bad('Số tiền đã thanh toán không được lớn hơn tổng tiền.');
    const remaining = round2(total - paid);
    if ((remaining > 0 || paymentMethod === 'debt') && !cust) throw bad('Cần chọn khách hàng khi ghi nợ hoặc đơn còn thiếu tiền.');

    const effectiveMethod = paymentMethod || (paid === 0 ? 'debt' : 'cash');
    const paidMethod = effectiveMethod === 'debt' ? depositMethod : effectiveMethod;
    const paidMethodLabel = PAYMENT_METHOD_LABELS[paidMethod];
    const orderMethodLabel = remaining === 0
      ? PAYMENT_METHOD_LABELS[paidMethod]
      : (paid > 0 ? `${PAYMENT_METHOD_LABELS[paidMethod]} + Ghi nợ` : PAYMENT_METHOD_LABELS.debt);

    const before = prod.stock;
    prod.stock = before - qty;
    pushHistory(data, user, {
      code: 'PXK-BAN-' + code, date: date_, type: 'Bán',
      itemName: `${prod.name} (${prod.size}, ${prod.color})`, qty, beforeQty: before, afterQty: prod.stock,
      note: `Bán hàng theo đơn ${code} cho ${cust ? cust.name : 'Khách'}`,
    });
    if (cust && remaining > 0) cust.debt = round2((cust.debt || 0) + remaining);
    const payments = [];
    if (paid > 0) {
      pushCashflow(data, user, {
        date: date_, type: 'Thu',
        desc: `Thu tiền bán giày đơn hàng ${code} (${paidMethodLabel})${paymentNote ? ' - ' + paymentNote : ''}`,
        amount: paid, ref: cust ? cust.name : 'Khách hàng',
      });
      payments.push({
        id: newId('PAY', payments),
        date: date_,
        amount: paid,
        method: paidMethod,
        methodLabel: paidMethodLabel,
        note: paymentNote || (remaining > 0 ? 'Trả trước khi lập đơn' : 'Thanh toán khi lập đơn'),
        createdBy: user.id,
        createdByName: user.fullname,
      });
    }
    const order = {
      id: newId('SO', data.salesOrders), code, date: date_, customerId: cust ? cust.id : '', productId: prod.id,
      qty, price, discount, total, paid, remaining,
      payStatus: remaining === 0 ? 'Đã thanh toán' : 'Còn thiếu', deliveryStatus,
      paymentMethod: effectiveMethod,
      paymentMethodLabel: orderMethodLabel,
      dueDate: remaining > 0 ? dueDate : '',
      paymentNote,
      payments,
      createdBy: user.id, createdByName: user.fullname,
    };
    data.salesOrders.push(order);
    audit(db, user, 'sales.create', `${code}: ${qty} x ${prod.name}, tổng ${total}đ, ${orderMethodLabel}, đã thu ${paid}đ`);
    return order;
  });
}

function recordSalesPayment(db, user, orderId, b) {
  const canManageAll = can(user.role, 'cashflow.manage');
  if (!canManageAll && !can(user.role, 'sales.create')) {
    throw forbidden('Bạn không có quyền thu tiền cho đơn hàng.');
  }
  return mutate(db, (data) => {
    const order = find(data.salesOrders, orderId);
    if (!order) throw notFound('Không tìm thấy đơn bán hàng.');
    if (!canManageAll && order.createdBy !== user.id) {
      throw forbidden('Bạn chỉ được thu tiền cho đơn hàng do mình lập.');
    }
    const currentRemaining = round2(order.remaining || 0);
    if (currentRemaining <= 0) throw conflict('Đơn hàng này đã thanh toán đủ.');

    const method = oneOf(b.method, 'Hình thức thanh toán', ['cash', 'transfer']);
    const methodLabel = PAYMENT_METHOD_LABELS[method];
    const amount = round2(num(b.amount, 'Số tiền thanh toán', { min: 1, max: currentRemaining }));
    const payDate = b.date ? date(b.date, 'Ngày thanh toán') : today();
    const note = text(b.note, 'Ghi chú', { max: 200, required: false });

    const cust = order.customerId ? find(data.partners, order.customerId) : null;
    if (!Array.isArray(order.payments)) order.payments = [];

    const payment = {
      id: newId('PAY', order.payments),
      date: payDate,
      amount,
      method,
      methodLabel,
      note: note || `Thu tiền công nợ đơn ${order.code}`,
      createdBy: user.id,
      createdByName: user.fullname,
    };
    order.payments.push(payment);
    order.paid = round2((order.paid || 0) + amount);
    order.remaining = Math.max(0, round2((order.total || 0) - order.paid));
    order.payStatus = order.remaining === 0 ? 'Đã thanh toán' : 'Còn thiếu';
    order.paymentMethodLabel = order.remaining === 0
      ? methodLabel
      : `${methodLabel} + Ghi nợ`;

    if (cust) {
      cust.debt = round2((cust.debt || 0) - amount);
    }
    pushCashflow(data, user, {
      date: payDate,
      type: 'Thu',
      desc: `Thu tiền công nợ đơn hàng ${order.code} (${methodLabel})${note ? ' - ' + note : ''}`,
      amount,
      ref: cust ? cust.name : 'Khách hàng',
    });
    audit(db, user, 'sales.pay', `${order.code}: +${amount}đ (${methodLabel}), còn nợ ${order.remaining}đ`);
    return { order, payment };
  });
}

/* ============================ SẢN XUẤT ============================ */

function createProductionOrder(db, user, b) {
  need(user, 'production.create');
  return mutate(db, (data) => {
    const code = text(b.code, 'Mã lệnh', { max: 40 });
    if (data.productionOrders.some(o => o.code === code)) throw conflict(`Mã lệnh "${code}" đã tồn tại.`);
    const startDate = date(b.startDate, 'Ngày bắt đầu');
    const productId = text(b.productId, 'Sản phẩm', { max: 80 });
    if (!find(data.products, productId)) throw notFound('Không tìm thấy sản phẩm.');
    const qty = num(b.qty, 'Số lượng', { min: 1, max: 1e6, int: true });
    const bom = data.boms.find(x => x.productId === productId);
    if (!bom) throw unprocessable('Sản phẩm này chưa có định mức BOM!');
    const po = {
      id: newId('PO', data.productionOrders), code, startDate, productId, qty, bomId: bom.id,
      status: 'Chờ duyệt', exportedMaterials: false, actualExported: [],
      createdBy: user.id, createdByName: user.fullname,
    };
    data.productionOrders.push(po);
    audit(db, user, 'production.create', `${code}: ${qty}`);
    return po;
  });
}

function getPO(data, id) {
  const po = find(data.productionOrders, id);
  if (!po) throw notFound('Không tìm thấy lệnh sản xuất.');
  return po;
}

function cancelProductionOrder(db, user, id) {
  need(user, 'production.cancel');
  return mutate(db, (data) => {
    const po = getPO(data, id);
    if (po.exportedMaterials) throw conflict('Không thể hủy lệnh sản xuất đã xuất kho nguyên liệu!');
    if (po.status !== 'Chờ duyệt') throw conflict(`Không thể hủy lệnh đang ở trạng thái "${po.status}".`);
    po.status = 'Đã hủy';
    audit(db, user, 'production.cancel', po.code);
    return po;
  });
}

function issueMaterials(db, user, id) {
  need(user, 'production.issue');
  return mutate(db, (data) => {
    const po = getPO(data, id);
    if (po.status !== 'Chờ duyệt') throw conflict(`Lệnh đang ở trạng thái "${po.status}", không thể xuất kho.`);
    const bom = find(data.boms, po.bomId);
    if (!bom) throw notFound('Không tìm thấy BOM tương ứng!');
    const shortages = [];
    for (const it of bom.items) {
      const mat = find(data.materials, it.materialId);
      const needQty = round2(it.norm * po.qty);
      if (!mat || mat.stock < needQty) shortages.push(`${mat ? mat.name : 'Vật tư'}: cần ${needQty}, chỉ có ${mat ? mat.stock : 0}`);
    }
    if (shortages.length) throw unprocessable('KHÔNG THỂ XUẤT KHO! ' + shortages.join('; ') + '. Hệ thống cấm xuất kho âm.');

    const actualExported = [];
    for (const it of bom.items) {
      const mat = find(data.materials, it.materialId);
      const needQty = round2(it.norm * po.qty);
      const before = mat.stock;
      mat.stock = round2(mat.stock - needQty);
      actualExported.push({ materialId: mat.id, qty: needQty });
      pushHistory(data, user, {
        code: 'PXK-' + po.code, type: 'Xuất', itemName: mat.name, qty: needQty, beforeQty: before, afterQty: mat.stock,
        note: `Xuất xưởng may Lệnh ${po.code}`,
      });
    }
    po.exportedMaterials = true;
    po.status = 'Đang sản xuất';
    po.actualExported = actualExported;
    po.issuedBy = user.id;
    audit(db, user, 'production.issue', po.code);
    return po;
  });
}

function finishProduction(db, user, id) {
  need(user, 'production.finish');
  return mutate(db, (data) => {
    const po = getPO(data, id);
    if (po.status !== 'Đang sản xuất') throw conflict(`Lệnh đang ở trạng thái "${po.status}", không thể báo hoàn thành.`);
    po.status = 'Chờ nhập kho';
    po.finishedBy = user.id;
    audit(db, user, 'production.finish', po.code);
    return po;
  });
}

function receiveFinished(db, user, id) {
  need(user, 'production.receive');
  return mutate(db, (data) => {
    const po = getPO(data, id);
    // Chủ xưởng được nhập thẳng từ "Đang sản xuất"; thủ kho chỉ nhập lệnh đã được báo hoàn thành.
    const okStatus = po.status === 'Chờ nhập kho' || (po.status === 'Đang sản xuất' && can(user.role, 'production.finish'));
    if (!okStatus) throw conflict(`Lệnh đang ở trạng thái "${po.status}", không thể nhập kho thành phẩm.`);
    const prod = find(data.products, po.productId);
    if (!prod) throw notFound('Không tìm thấy sản phẩm thành phẩm tương ứng!');
    const before = prod.stock || 0;
    prod.stock = before + po.qty;
    pushHistory(data, user, {
      code: 'PNK-TP-' + po.code, type: 'Nhập', itemName: `${prod.name} (Size ${prod.size}, ${prod.color})`,
      qty: po.qty, beforeQty: before, afterQty: prod.stock, note: `Nhập kho thành phẩm hoàn thành từ Lệnh ${po.code}`,
    });
    po.status = 'Hoàn thành';
    po.receivedBy = user.id;
    audit(db, user, 'production.receive', po.code);
    return po;
  });
}


/* ============================ ĐỀ NGHỊ NHẬP VẬT LIỆU ============================
 * Quy trình: Thủ kho lập phiếu đề nghị (Chờ duyệt) -> Chủ xưởng duyệt (Đã duyệt)
 * -> Bán hàng nhập phiếu mua: nhà cung cấp, đơn giá, hình thức thanh toán (Đã đặt mua)
 * -> Thủ kho nhận hàng, nhập kho (Đã nhập kho). Tiền/công nợ chỉ phát sinh khi hàng về kho.
 */
const nowIso = () => new Date().toISOString();

function getPR(data, id) {
  const r = find(data.purchaseRequests, id);
  if (!r) throw notFound('Không tìm thấy phiếu đề nghị nhập vật liệu.');
  return r;
}
const stamp = (user) => ({ by: user.id, byName: user.fullname, at: nowIso() });

function createPurchaseRequest(db, user, b) {
  need(user, 'purchase.request');
  return mutate(db, (data) => {
    if (!Array.isArray(b.lines) || b.lines.length < 1 || b.lines.length > 50) throw bad('Phiếu cần từ 1 đến 50 dòng vật liệu.');
    const seen = new Set();
    const lines = b.lines.map((l) => {
      const mat = find(data.materials, text(l && l.materialId, 'Vật liệu', { max: 80 }));
      if (!mat) throw bad('Có vật liệu không tồn tại trong danh mục.');
      if (mat.disabled) throw bad(`Vật liệu "${mat.name}" đang bị vô hiệu hóa.`);
      if (seen.has(mat.id)) throw bad(`Vật liệu "${mat.name}" bị trùng trong phiếu.`);
      seen.add(mat.id);
      return { materialId: mat.id, name: mat.name, unit: mat.unit, qty: num(l.qty, 'Số lượng cần nhập', { min: 0.01, max: 1e7 }) };
    });
    const r = {
      id: newId('PR', data.purchaseRequests),
      code: 'DNN-' + Date.now().toString(36).toUpperCase(),
      status: 'Chờ duyệt', note: text(b.note, 'Ghi chú', { max: 300, required: false }), lines,
      createdBy: user.id, createdByName: user.fullname, createdAt: nowIso(),
    };
    data.purchaseRequests.push(r);
    audit(db, user, 'purchase.request', `${r.code}: ${lines.length} dòng`);
    return r;
  });
}

function reviewPurchaseRequest(db, user, id, b) {
  need(user, 'purchase.approve');
  return mutate(db, (data) => {
    const r = getPR(data, id);
    if (r.status !== 'Chờ duyệt') throw conflict(`Phiếu đang ở trạng thái "${r.status}", không thể duyệt.`);
    const decision = oneOf(b.decision, 'Quyết định', ['approve', 'reject']);
    const s = stamp(user);
    if (decision === 'reject') {
      r.status = 'Từ chối';
      r.rejectReason = text(b.reason, 'Lý do từ chối', { max: 300 });
      r.reviewedBy = s.by; r.reviewedByName = s.byName; r.reviewedAt = s.at;
      audit(db, user, 'purchase.reject', `${r.code}: ${r.rejectReason}`);
      return r;
    }
    if (b.lines !== undefined) { // chủ xưởng có thể chỉnh số lượng khi duyệt
      if (!Array.isArray(b.lines)) throw bad('Danh sách dòng không hợp lệ.');
      for (const l of b.lines) {
        const line = r.lines.find(x => x.materialId === (l && l.materialId));
        if (!line) throw bad('Dòng vật liệu không thuộc phiếu này.');
        line.qty = num(l.qty, 'Số lượng duyệt', { min: 0.01, max: 1e7 });
      }
    }
    r.status = 'Đã duyệt';
    r.reviewedBy = s.by; r.reviewedByName = s.byName; r.reviewedAt = s.at;
    audit(db, user, 'purchase.approve', r.code);
    return r;
  });
}

function placePurchaseOrder(db, user, id, b) {
  need(user, 'purchase.order');
  return mutate(db, (data) => {
    const r = getPR(data, id);
    if (r.status !== 'Đã duyệt') throw conflict(`Phiếu đang ở trạng thái "${r.status}", chỉ phiếu "Đã duyệt" mới nhập phiếu mua được.`);
    const supplier = find(data.partners, text(b.supplierId, 'Nhà cung cấp', { max: 80 }));
    if (!supplier || supplier.type !== 'supplier') throw bad('Nhà cung cấp không hợp lệ.');
    const payStatus = oneOf(b.payStatus, 'Hình thức thanh toán', ['paid', 'debt']);
    if (!Array.isArray(b.lines) || b.lines.length !== r.lines.length) throw bad('Cần nhập đơn giá cho tất cả các dòng của phiếu.');
    const tol = CONFIG.STOCK_IN_PRICE_TOLERANCE;
    const priced = r.lines.map((line) => {
      const input = b.lines.find(l => l && l.materialId === line.materialId);
      if (!input) throw bad(`Thiếu đơn giá cho "${line.name}".`);
      const price = num(input.price, `Đơn giá "${line.name}"`, { max: 1e10 });
      const mat = find(data.materials, line.materialId);
      if (mat && !can(user.role, 'catalog.material.price') && tol > 0 && mat.price > 0 && Math.abs(price - mat.price) > mat.price * tol) {
        throw unprocessable(`Đơn giá "${line.name}" lệch quá ${Math.round(tol * 100)}% so với giá chuẩn của xưởng. Hãy báo Chủ xưởng kiểm tra hoặc cập nhật giá chuẩn.`);
      }
      return { ...line, price };
    });
    const s = stamp(user);
    r.lines = priced;
    r.supplierId = supplier.id; r.supplierName = supplier.name;
    r.supplierInvoice = text(b.supplierInvoice, 'Số hóa đơn nhà cung cấp', { max: 60, required: false });
    r.payStatus = payStatus;
    r.orderTotal = round2(priced.reduce((sum, l) => sum + l.qty * l.price, 0));
    r.status = 'Đã đặt mua';
    r.orderedBy = s.by; r.orderedByName = s.byName; r.orderedAt = s.at;
    audit(db, user, 'purchase.order', `${r.code}: ${supplier.name}, ${r.orderTotal}đ, ${payStatus}`);
    return r;
  });
}

function receivePurchaseRequest(db, user, id, b) {
  need(user, 'purchase.receive');
  return mutate(db, (data) => {
    const r = getPR(data, id);
    if (r.status !== 'Đã đặt mua') throw conflict(`Phiếu đang ở trạng thái "${r.status}", chưa thể nhận hàng.`);
    const date_ = b.date ? date(b.date, 'Ngày nhận hàng') : today();
    const supplier = find(data.partners, r.supplierId);
    if (!supplier) throw notFound('Không tìm thấy nhà cung cấp của phiếu.');
    // Mặc định nhận đủ số lượng đã đặt; thủ kho có thể nhập số thực nhận (không vượt số đã đặt).
    const received = r.lines.map((line) => {
      let qty = line.qty;
      if (b.lines !== undefined) {
        if (!Array.isArray(b.lines)) throw bad('Danh sách dòng không hợp lệ.');
        const input = b.lines.find(l => l && l.materialId === line.materialId);
        qty = input ? num(input.qty, `Số lượng thực nhận "${line.name}"`, { min: 0, max: 1e7 }) : 0;
      }
      if (qty > line.qty) throw bad(`Số thực nhận "${line.name}" không được vượt số đã đặt (${line.qty}).`);
      return { line, qty: round2(qty) };
    });
    if (!received.some(x => x.qty > 0)) throw bad('Chưa nhập số lượng thực nhận cho dòng nào.');
    let total = 0;
    for (const { line, qty } of received) {
      line.receivedQty = qty;
      if (qty === 0) continue;
      const mat = find(data.materials, line.materialId);
      if (!mat) throw notFound(`Vật liệu "${line.name}" không còn trong danh mục.`);
      const before = mat.stock;
      mat.stock = round2(mat.stock + qty);
      total += qty * line.price;
      pushHistory(data, user, {
        code: r.code, date: date_, type: 'Nhập', itemName: mat.name, qty, beforeQty: before, afterQty: mat.stock,
        note: `Nhập theo phiếu ${r.code} từ NCC: ${supplier.name}${r.supplierInvoice ? ' (HĐ ' + r.supplierInvoice + ')' : ''}`,
      });
    }
    total = round2(total);
    if (r.payStatus === 'paid') {
      pushCashflow(data, user, { date: date_, type: 'Chi', desc: `Thanh toán tiền nhập vật liệu theo phiếu ${r.code}`, amount: total, ref: supplier.name });
    } else {
      supplier.debt = round2((supplier.debt || 0) - total);
    }
    const s = stamp(user);
    r.status = 'Đã nhập kho'; r.receivedTotal = total; r.receivedDate = date_;
    r.receivedBy = s.by; r.receivedByName = s.byName; r.receivedAt = s.at;
    audit(db, user, 'purchase.receive', `${r.code}: ${total}đ, ${r.payStatus}`);
    return r;
  });
}

function cancelPurchaseRequest(db, user, id, b) {
  need(user, 'purchase.cancel');
  return mutate(db, (data) => {
    const r = getPR(data, id);
    if (['Đã nhập kho', 'Đã hủy', 'Từ chối'].includes(r.status)) throw conflict(`Phiếu đang ở trạng thái "${r.status}", không thể hủy.`);
    const isOwner = can(user.role, 'purchase.approve');
    if (!isOwner && !(r.status === 'Chờ duyệt' && r.createdBy === user.id)) {
      throw forbidden('Bạn chỉ được hủy phiếu do mình lập khi chưa được duyệt.');
    }
    r.status = 'Đã hủy';
    r.cancelReason = text(b && b.reason, 'Lý do hủy', { max: 300, required: false });
    r.cancelledBy = user.id; r.cancelledByName = user.fullname; r.cancelledAt = nowIso();
    audit(db, user, 'purchase.cancel', r.code);
    return r;
  });
}

/* ============================ THU CHI & DỮ LIỆU ============================ */

function createCashflow(db, user, b) {
  need(user, 'cashflow.manage');
  return mutate(db, (data) => {
    const entry = pushCashflow(data, user, {
      type: oneOf(b.type, 'Loại', ['Thu', 'Chi']),
      date: date(b.date, 'Ngày'),
      amount: num(b.amount, 'Số tiền', { min: 0.01, max: 1e12 }),
      desc: text(b.desc, 'Nội dung'),
      ref: text(b.ref, 'Đối tượng', { max: 100, required: false }),
    });
    audit(db, user, 'cashflow.create', `${entry.type} ${entry.amount}: ${entry.desc}`);
    return entry;
  });
}

function assertNoMarkup(value, path = 'data', depth = 0) {
  if (depth > 12) throw bad('Dữ liệu lồng quá sâu.');
  if (typeof value === 'string') {
    if (/[<>]/.test(value)) throw bad(`Dữ liệu chứa ký tự < hoặc > tại ${path}.`);
  } else if (Array.isArray(value)) {
    value.forEach((v, i) => assertNoMarkup(v, `${path}[${i}]`, depth + 1));
  } else if (value && typeof value === 'object') {
    for (const [k, v] of Object.entries(value)) assertNoMarkup(v, `${path}.${k}`, depth + 1);
  }
}

/** Chỉ chủ xưởng: nạp dữ liệu mẫu hoặc xóa toàn bộ (thay thế cả bộ dữ liệu). */
function replaceAllData(db, user, incoming) {
  need(user, 'data.replace');
  if (!incoming || typeof incoming !== 'object' || Array.isArray(incoming)) throw bad('Dữ liệu gửi lên không hợp lệ.');
  const clean = emptyData();
  for (const key of ALL_KEYS) {
    const list = incoming[key];
    if (list === undefined) continue;
    if (!Array.isArray(list) || list.length > 20000) throw bad(`Nhóm dữ liệu "${key}" không hợp lệ.`);
    const ids = new Set();
    for (const row of list) {
      if (!row || typeof row !== 'object' || Array.isArray(row) || typeof row.id !== 'string' || !row.id) throw bad(`Mỗi dòng của "${key}" cần có id.`);
      if (ids.has(row.id)) throw bad(`Trùng id "${row.id}" trong "${key}".`);
      ids.add(row.id);
    }
    assertNoMarkup(list, key);
    clean[key] = list;
  }
  return mutate(db, (data) => {
    for (const key of ALL_KEYS) data[key] = clean[key];
    audit(db, user, 'data.replace', ALL_KEYS.map(k => `${k}:${clean[k].length}`).join(' '));
    return true;
  });
}

module.exports = {
  CONFIG, PAYMENT_METHOD_LABELS, view,
  createMaterial, updateMaterial, createProduct, updateProduct, createPartner, updatePartner, createBom, updateBom,
  stockIn, createSalesOrder, recordSalesPayment,
  createProductionOrder, cancelProductionOrder, issueMaterials, finishProduction, receiveFinished,
  createPurchaseRequest, reviewPurchaseRequest, placePurchaseOrder, receivePurchaseRequest, cancelPurchaseRequest,
  createCashflow, replaceAllData,
};
