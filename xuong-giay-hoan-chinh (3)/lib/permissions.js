'use strict';
/**
 * NGUỒN SỰ THẬT DUY NHẤT CHO PHÂN QUYỀN.
 * Muốn thêm vai trò / đổi quyền: chỉ sửa file này. Giao diện lấy danh sách
 * menu và quyền từ /api/me nên không cần sửa ở frontend.
 */

const PERMISSIONS = [
  'catalog.material.edit', // thêm/sửa thông tin nguyên vật liệu
  'catalog.material.price', // sửa giá chuẩn nguyên vật liệu và giá nhập ngoài dung sai
  'catalog.product.edit',
  'catalog.partner.edit',
  'bom.edit',
  'stock.in',              // nhập kho trực tiếp (không qua phiếu đề nghị) - chỉ chủ xưởng
  'purchase.request',      // thủ kho lập phiếu đề nghị nhập vật liệu
  'purchase.approve',      // chủ xưởng duyệt / từ chối phiếu đề nghị
  'purchase.order',        // bán hàng nhập phiếu mua (nhà cung cấp, đơn giá, thanh toán)
  'purchase.receive',      // thủ kho nhận hàng và nhập kho theo phiếu đã đặt mua
  'purchase.cancel',       // hủy phiếu đề nghị (thủ kho: phiếu của mình khi chưa duyệt)
  'stock.adjust',          // sửa trực tiếp số tồn (có ghi nhật ký điều chỉnh)
  'sales.create',
  'production.create',
  'production.cancel',
  'production.issue',      // xuất NVL cho lệnh sản xuất (thủ kho)
  'production.finish',     // báo hoàn thành sản xuất (sản xuất)
  'production.receive',    // nhập kho thành phẩm (thủ kho)
  'cashflow.manage',
  'data.replace',          // nạp dữ liệu mẫu / xóa toàn bộ
  'user.manage',
  'audit.view',
];

const ALL_KEYS = [
  'materials', 'products', 'partners', 'boms',
  'productionOrders', 'warehouseHistory', 'salesOrders', 'cashflows', 'purchaseRequests',
];

// Thao tác nghiệp vụ hằng ngày: chủ xưởng KHÔNG làm trực tiếp (để nhân viên làm và đối chiếu lẫn nhau).
// Chủ xưởng chỉ làm được khi bật "ghi đè khẩn cấp" và nhập lý do; mọi lần ghi đè đều vào nhật ký.
const OVERRIDE_PERMISSIONS = [
  'stock.in', 'purchase.request', 'purchase.order', 'purchase.receive',
  'sales.create', 'production.create', 'production.cancel', 'production.issue', 'production.finish', 'production.receive',
];

const ROLES = {
  owner: {
    label: 'Chủ xưởng',
    sections: ['dashboard', 'categories', 'bom', 'production', 'warehouse', 'purchase', 'sales', 'cashflow', 'reports', 'account'],
    permissions: PERMISSIONS.filter(p => !OVERRIDE_PERMISSIONS.includes(p)),
    override: OVERRIDE_PERMISSIONS.slice(),
    read: ALL_KEYS.slice(),
  },
  warehouse: {
    label: 'Quản lý kho',
    sections: ['dashboard', 'categories', 'warehouse', 'purchase', 'production', 'account'],
    permissions: ['catalog.material.edit', 'purchase.request', 'purchase.receive', 'purchase.cancel', 'production.issue', 'production.receive'],
    read: ['materials', 'products', 'partners', 'boms', 'productionOrders', 'warehouseHistory', 'purchaseRequests'],
  },
  production: {
    label: 'Sản xuất',
    sections: ['dashboard', 'bom', 'production', 'account'],
    permissions: ['production.create', 'production.cancel', 'production.finish'],
    read: ['materials', 'products', 'boms', 'productionOrders'],
  },
  sales: {
    label: 'Bán hàng',
    sections: ['dashboard', 'sales', 'purchase', 'account'],
    permissions: ['sales.create', 'purchase.order'],
    read: ['products', 'partners', 'salesOrders', 'purchaseRequests'],
  },
};

const ROLE_CODES = Object.keys(ROLES);

// Vai trò nội bộ, không gán được cho người dùng: chủ xưởng đang ghi đè khẩn cấp (đủ mọi quyền).
const OVERRIDE_ROLE = 'owner_override';
const INTERNAL_ROLES = { [OVERRIDE_ROLE]: { permissions: PERMISSIONS.slice() } };

function roleInfo(role) { return ROLES[role] || null; }
function can(role, perm) {
  const r = ROLES[role] || INTERNAL_ROLES[role];
  return !!r && r.permissions.includes(perm);
}
/** Vai trò này có được ghi đè khẩn cấp quyền perm không (kèm lý do)? */
function canOverride(role, perm) {
  const r = ROLES[role];
  return !!r && Array.isArray(r.override) && r.override.includes(perm);
}

/** Thông tin vai trò gửi cho giao diện (không chứa bí mật). */
function publicRoleInfo(role) {
  const r = ROLES[role];
  if (!r) return null;
  return { role, roleLabel: r.label, sections: r.sections, permissions: r.permissions, overridable: r.override || [], readable: r.read };
}

/** Bảng nhãn vai trò cho giao diện (hiển thị danh sách người dùng). */
function roleLabels() {
  const out = {};
  for (const code of ROLE_CODES) out[code] = ROLES[code].label;
  return out;
}

const pick = (obj, keys) => {
  const out = {};
  for (const k of keys) if (obj[k] !== undefined) out[k] = obj[k];
  return out;
};
const omit = (obj, keys) => {
  const out = { ...obj };
  for (const k of keys) delete out[k];
  return out;
};

/**
 * Lọc dữ liệu theo vai trò: chỉ trả về nhóm dữ liệu và trường mà vai trò được xem.
 * Đây là lớp bảo vệ quyền ĐỌC (trước đây ai đăng nhập cũng nhận toàn bộ).
 */
function filterDataForUser(user, data) {
  const role = ROLES[user.role];
  if (!role) return {};
  const out = {};
  for (const key of role.read) {
    let list = Array.isArray(data[key]) ? data[key] : [];
    if (user.role === 'warehouse') {
      if (key === 'partners') list = list.filter(p => p.type === 'supplier').map(p => pick(p, ['id', 'type', 'name', 'phone', 'address']));
    } else if (user.role === 'sales') {
      // Khách hàng: đầy đủ. Nhà cung cấp: chỉ tên/liên hệ (để chọn khi nhập phiếu mua), không thấy công nợ.
      if (key === 'partners') list = list.map(p => (p.type === 'supplier' ? pick(p, ['id', 'type', 'name', 'phone', 'address']) : p));
      if (key === 'salesOrders') list = list.filter(o => o.createdBy === user.id);
      // Bán hàng chỉ thấy phiếu đề nghị SAU khi chủ xưởng đã duyệt.
      if (key === 'purchaseRequests') list = list.filter(r => ['Đã duyệt', 'Đã đặt mua', 'Đã nhập kho'].includes(r.status));
    } else if (user.role === 'production') {
      if (key === 'materials') list = list.map(m => omit(m, ['price']));
    }
    out[key] = list;
  }
  return out;
}

module.exports = {
  PERMISSIONS, ALL_KEYS, ROLES, ROLE_CODES,
  roleInfo, can, canOverride, OVERRIDE_ROLE, OVERRIDE_PERMISSIONS, publicRoleInfo, roleLabels, filterDataForUser,
};
