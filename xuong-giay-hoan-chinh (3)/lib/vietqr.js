'use strict';
/**
 * Sinh chuỗi thanh toán VietQR theo chuẩn EMVCo / NAPAS 247 (QRIBFTTA)
 * và kết xuất ảnh QR code (data URL PNG) hoàn toàn cục bộ, không cần internet,
 * tương thích với chính sách CSP (img-src 'self' data:).
 */
const { toSvgDataUrl } = require('./qrcode-svg');

// Danh sách ngân hàng Việt Nam phổ biến kèm mã BIN NAPAS chuẩn (6 chữ số).
const VIETNAM_BANKS = [
  { bin: '970436', code: 'VCB', name: 'Vietcombank' },
  { bin: '970415', code: 'ICB', name: 'VietinBank' },
  { bin: '970418', code: 'BIDV', name: 'BIDV' },
  { bin: '970405', code: 'VBA', name: 'Agribank' },
  { bin: '970407', code: 'TCB', name: 'Techcombank' },
  { bin: '970422', code: 'MB', name: 'MB Bank' },
  { bin: '970416', code: 'ACB', name: 'ACB' },
  { bin: '970432', code: 'VPB', name: 'VPBank' },
  { bin: '970423', code: 'TPB', name: 'TPBank' },
  { bin: '970403', code: 'STB', name: 'Sacombank' },
  { bin: '970437', code: 'HDB', name: 'HDBank' },
  { bin: '970441', code: 'VIB', name: 'VIB' },
  { bin: '970443', code: 'SHB', name: 'SHB' },
  { bin: '970426', code: 'MSB', name: 'MSB' },
  { bin: '970448', code: 'OCB', name: 'OCB' },
  { bin: '970440', code: 'SEAB', name: 'SeABank' },
  { bin: '970431', code: 'EIB', name: 'Eximbank' },
  { bin: '970449', code: 'LPB', name: 'LPBank' },
  { bin: '970428', code: 'NAB', name: 'Nam A Bank' },
  { bin: '970454', code: 'VCCB', name: 'BVBank (Bản Việt)' },
  { bin: '970409', code: 'BAB', name: 'Bac A Bank' },
  { bin: '970412', code: 'PVCB', name: 'PVcomBank' },
  { bin: '970419', code: 'NCB', name: 'NCB' },
  { bin: '970452', code: 'KLB', name: 'KienlongBank' },
  { bin: '970425', code: 'ABB', name: 'ABBANK' },
  { bin: '970400', code: 'SGICB', name: 'SaigonBank' },
  { bin: '970427', code: 'VAB', name: 'VietABank' },
  { bin: '970430', code: 'PGB', name: 'PG Bank' },
  { bin: '970406', code: 'DOB', name: 'Vikki (DongA Bank)' },
  { bin: '970414', code: 'OJB', name: 'MBV (OceanBank)' },
  { bin: '970424', code: 'SHBVN', name: 'Shinhan Bank' },
  { bin: '970457', code: 'WVN', name: 'Woori Bank' },
  { bin: '970410', code: 'SCVN', name: 'Standard Chartered' },
  { bin: '546034', code: 'CAKE', name: 'CAKE by VPBank' },
  { bin: '546035', code: 'Ubank', name: 'Ubank by VPBank' },
  { bin: '963388', code: 'TIMO', name: 'Timo by BVBank' },
];

function findBank(bin) {
  return VIETNAM_BANKS.find(b => b.bin === String(bin || '').trim()) || null;
}

/** Chuyển tiếng Việt có dấu sang ASCII an toàn cho nội dung chuyển khoản EMVCo. */
function stripVietnamese(input) {
  return String(input || '')
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .replace(/đ/g, 'd')
    .replace(/Đ/g, 'D')
    .replace(/[^A-Za-z0-9 .\-]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

function tlv(id, value) {
  const s = String(value);
  const len = String(s.length).padStart(2, '0');
  return `${id}${len}${s}`;
}

/** CRC-16/CCITT-FALSE (poly 0x1021, init 0xFFFF). */
function crc16CcittFalse(str) {
  let crc = 0xFFFF;
  for (let i = 0; i < str.length; i++) {
    crc ^= (str.charCodeAt(i) << 8);
    for (let j = 0; j < 8; j++) {
      if (crc & 0x8000) crc = ((crc << 1) ^ 0x1021) & 0xFFFF;
      else crc = (crc << 1) & 0xFFFF;
    }
  }
  return crc.toString(16).toUpperCase().padStart(4, '0');
}

/**
 * Tạo chuỗi EMVCo VietQR chuẩn NAPAS 247 (QRIBFTTA - chuyển khoản tới tài khoản).
 */
function buildVietQRPayload({ bankBin, accountNo, amount, addInfo }) {
  const bin = String(bankBin || '').trim();
  if (!/^\d{6}$/.test(bin)) throw new Error('Mã BIN ngân hàng không hợp lệ.');

  const acct = String(accountNo || '').replace(/\s+/g, '').toUpperCase();
  if (!/^[A-Z0-9]{4,25}$/.test(acct)) throw new Error('Số tài khoản không hợp lệ (chỉ gồm chữ/số, 4-25 ký tự).');

  const amt = Number(amount);
  const hasAmount = Number.isFinite(amt) && amt > 0;
  const roundedAmt = hasAmount ? Math.round(amt) : 0;

  // Template 38: Merchant Account Information (NAPAS)
  const beneficiary = tlv('00', bin) + tlv('01', acct);
  const merchantInfo = tlv('00', 'A000000727') + tlv('01', beneficiary) + tlv('02', 'QRIBFTTA');

  let body = '';
  body += tlv('00', '01');                     // Payload Format Indicator
  body += tlv('01', hasAmount ? '12' : '11');  // 12 = Dynamic QR, 11 = Static QR
  body += tlv('38', merchantInfo);             // NAPAS VietQR
  body += tlv('53', '704');                    // Currency: VND (ISO 4217)
  if (hasAmount) body += tlv('54', String(roundedAmt));
  body += tlv('58', 'VN');                     // Country code

  const cleanInfo = stripVietnamese(addInfo).slice(0, 25);
  if (cleanInfo) {
    body += tlv('62', tlv('08', cleanInfo));   // Purpose of Transaction
  }

  const withCrcTag = body + '6304';
  return withCrcTag + crc16CcittFalse(withCrcTag);
}

async function generateVietQR({ bankBin, accountNo, accountName, amount, addInfo }) {
  const cleanInfo = stripVietnamese(addInfo).slice(0, 25);
  const cleanAcct = String(accountNo || '').replace(/\s+/g, '').toUpperCase();
  const amt = Number(amount);
  const roundedAmt = Number.isFinite(amt) && amt > 0 ? Math.round(amt) : 0;
  const payload = buildVietQRPayload({
    bankBin,
    accountNo: cleanAcct,
    amount: roundedAmt,
    addInfo: cleanInfo,
  });
  const qrDataUrl = toSvgDataUrl(payload, {
    margin: 4,
    darkColor: '#0f172a',
    lightColor: '#ffffff',
  });
  const bank = findBank(bankBin);
  return {
    payload,
    qrDataUrl,
    bankBin: String(bankBin),
    bankCode: bank ? bank.code : '',
    bankName: bank ? bank.name : '',
    accountNo: cleanAcct,
    accountName: String(accountName || '').trim(),
    amount: roundedAmt,
    addInfo: cleanInfo,
  };
}

module.exports = {
  VIETNAM_BANKS,
  findBank,
  stripVietnamese,
  crc16CcittFalse,
  buildVietQRPayload,
  generateVietQR,
};
