'use strict';
/**
 * Bộ tạo mã QR thuần JavaScript (không phụ thuộc thư viện ngoài),
 * tuân thủ chuẩn ISO/IEC 18004:2015 cho Byte Mode, mức sửa lỗi M (15%),
 * Phiên bản 1–12 (tối đa 286 byte — dư cho mọi chuỗi VietQR/NAPAS 247).
 */

// Bảng mã sửa lỗi Level M: [totalDataCW, ecPerBlock, g1Blocks, g1Data, g2Blocks, g2Data]
const EC_TABLE_M = {
  1:  [16,  10, 1, 16, 0, 0],
  2:  [28,  16, 1, 28, 0, 0],
  3:  [44,  26, 1, 44, 0, 0],
  4:  [64,  18, 2, 32, 0, 0],
  5:  [86,  24, 2, 43, 0, 0],
  6:  [108, 16, 4, 27, 0, 0],
  7:  [124, 18, 4, 31, 0, 0],
  8:  [154, 22, 2, 38, 2, 39],
  9:  [182, 22, 3, 36, 2, 37],
  10: [216, 26, 4, 43, 1, 44],
  11: [254, 30, 1, 50, 4, 51],
  12: [290, 22, 6, 36, 2, 37],
};

// Vị trí tâm hoa văn căn chỉnh (Alignment Pattern) theo ISO/IEC 18004 Table E.1
const ALIGN_POS = {
  1:  [],
  2:  [6, 18],
  3:  [6, 22],
  4:  [6, 26],
  5:  [6, 30],
  6:  [6, 34],
  7:  [6, 22, 38],
  8:  [6, 24, 42],
  9:  [6, 26, 46],
  10: [6, 28, 50],
  11: [6, 30, 54],
  12: [6, 32, 58],
};

const REMINDER_BITS = { 1: 0, 2: 7, 3: 7, 4: 7, 5: 7, 6: 7, 7: 0, 8: 0, 9: 0, 10: 0, 11: 0, 12: 0 };

// Bảng mũ/log trong trường Galois GF(256) với đa thức nguyên thủy 0x11D
const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
(() => {
  let x = 1;
  for (let i = 0; i < 255; i++) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11D;
  }
  for (let i = 255; i < 512; i++) GF_EXP[i] = GF_EXP[i - 255];
})();

function gfMul(a, b) {
  if (a === 0 || b === 0) return 0;
  return GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

function polyMul(p, q) {
  const out = new Uint8Array(p.length + q.length - 1);
  for (let i = 0; i < p.length; i++) {
    for (let j = 0; j < q.length; j++) {
      out[i + j] ^= gfMul(p[i], q[j]);
    }
  }
  return out;
}

function rsGeneratorPoly(ecCount) {
  let g = Uint8Array.from([1]);
  for (let i = 0; i < ecCount; i++) {
    g = polyMul(g, Uint8Array.from([1, GF_EXP[i]]));
  }
  return g;
}

function rsComputeEc(data, ecCount) {
  const gen = rsGeneratorPoly(ecCount);
  const rem = new Uint8Array(ecCount);
  for (let i = 0; i < data.length; i++) {
    const factor = data[i] ^ rem[0];
    for (let j = 0; j < ecCount - 1; j++) rem[j] = rem[j + 1];
    rem[ecCount - 1] = 0;
    for (let j = 0; j < ecCount; j++) {
      rem[j] ^= gfMul(gen[j + 1], factor);
    }
  }
  return Array.from(rem);
}

function chooseVersion(byteLen) {
  for (let v = 1; v <= 12; v++) {
    const countBits = v <= 9 ? 8 : 16;
    const totalBits = EC_TABLE_M[v][0] * 8;
    if (4 + countBits + byteLen * 8 <= totalBits) return v;
  }
  throw new Error('Nội dung mã QR quá dài (tối đa 286 byte).');
}

function encodeDataCodewords(bytes, version) {
  const totalDataCW = EC_TABLE_M[version][0];
  const bits = [];
  const pushBits = (val, len) => {
    for (let i = len - 1; i >= 0; i--) bits.push((val >>> i) & 1);
  };
  // Mode indicator: Byte mode = 0100
  pushBits(0b0100, 4);
  // Character count indicator
  pushBits(bytes.length, version <= 9 ? 8 : 16);
  // Payload bytes
  for (const b of bytes) pushBits(b, 8);
  // Terminator (tối đa 4 bit 0)
  const capBits = totalDataCW * 8;
  const termLen = Math.min(4, capBits - bits.length);
  pushBits(0, termLen);
  // Pad đến bội số của 8
  while (bits.length % 8 !== 0) bits.push(0);
  // Chuyển sang byte
  const cw = [];
  for (let i = 0; i < bits.length; i += 8) {
    let val = 0;
    for (let j = 0; j < 8; j++) val = (val << 1) | bits[i + j];
    cw.push(val);
  }
  // Pad bytes xen kẽ 0xEC, 0x11
  let toggle = true;
  while (cw.length < totalDataCW) {
    cw.push(toggle ? 0xEC : 0x11);
    toggle = !toggle;
  }
  return cw;
}

function interleaveCodewords(dataCW, version) {
  const [, ecCount, g1Blocks, g1Data, g2Blocks, g2Data] = EC_TABLE_M[version];
  const dataBlocks = [];
  const ecBlocks = [];
  let offset = 0;
  for (let i = 0; i < g1Blocks; i++) {
    const blk = dataCW.slice(offset, offset + g1Data);
    offset += g1Data;
    dataBlocks.push(blk);
    ecBlocks.push(rsComputeEc(blk, ecCount));
  }
  for (let i = 0; i < g2Blocks; i++) {
    const blk = dataCW.slice(offset, offset + g2Data);
    offset += g2Data;
    dataBlocks.push(blk);
    ecBlocks.push(rsComputeEc(blk, ecCount));
  }
  const out = [];
  const maxDataLen = Math.max(g1Data, g2Data);
  for (let i = 0; i < maxDataLen; i++) {
    for (const blk of dataBlocks) if (i < blk.length) out.push(blk[i]);
  }
  for (let i = 0; i < ecCount; i++) {
    for (const blk of ecBlocks) out.push(blk[i]);
  }
  return out;
}

function bchEncode(data, dataBits, totalBits, poly) {
  const shift = totalBits - dataBits;
  let d = data << shift;
  const polyMsb = 1 << shift;
  for (let i = dataBits - 1; i >= 0; i--) {
    if (d & (polyMsb << i)) d ^= poly << i;
  }
  return (data << shift) | d;
}

function getFormatBits(maskPattern) {
  // Level M = 00
  const data = (0b00 << 3) | (maskPattern & 7);
  return bchEncode(data, 5, 15, 0x537) ^ 0x5412;
}

function getVersionBits(version) {
  return bchEncode(version, 6, 18, 0x1F25);
}

function makeBaseMatrix(version) {
  const size = 17 + 4 * version;
  const mod = Array.from({ length: size }, () => new Uint8Array(size));     // 0=trắng, 1=đen
  const isFn = Array.from({ length: size }, () => new Uint8Array(size));    // 1=module chức năng

  const setFn = (r, c, dark) => {
    if (r < 0 || r >= size || c < 0 || c >= size) return;
    mod[r][c] = dark ? 1 : 0;
    isFn[r][c] = 1;
  };

  // Finder patterns + separators (7x7 + 1 viền trắng)
  const placeFinder = (top, left) => {
    for (let dy = -1; dy <= 7; dy++) {
      for (let dx = -1; dx <= 7; dx++) {
        const r = top + dy, c = left + dx;
        if (r < 0 || r >= size || c < 0 || c >= size) continue;
        const inOuter = dy >= 0 && dy <= 6 && dx >= 0 && dx <= 6;
        const isDark = inOuter && (
          dy === 0 || dy === 6 || dx === 0 || dx === 6 ||
          (dy >= 2 && dy <= 4 && dx >= 2 && dx <= 4)
        );
        setFn(r, c, isDark);
      }
    }
  };
  placeFinder(0, 0);
  placeFinder(0, size - 7);
  placeFinder(size - 7, 0);

  // Timing patterns
  for (let i = 8; i < size - 8; i++) {
    setFn(6, i, i % 2 === 0);
    setFn(i, 6, i % 2 === 0);
  }

  // Alignment patterns
  const pos = ALIGN_POS[version];
  for (let i = 0; i < pos.length; i++) {
    for (let j = 0; j < pos.length; j++) {
      if ((i === 0 && j === 0) || (i === 0 && j === pos.length - 1) || (i === pos.length - 1 && j === 0)) continue;
      const cr = pos[i], cc = pos[j];
      for (let dy = -2; dy <= 2; dy++) {
        for (let dx = -2; dx <= 2; dx++) {
          const dist = Math.max(Math.abs(dy), Math.abs(dx));
          setFn(cr + dy, cc + dx, dist !== 1);
        }
      }
    }
  }

  // Reserve format info areas
  for (let i = 0; i <= 8; i++) {
    if (i !== 6) {
      if (!isFn[8][i]) setFn(8, i, false);
      if (!isFn[i][8]) setFn(i, 8, false);
    }
  }
  for (let i = 0; i < 8; i++) {
    setFn(8, size - 1 - i, false);
    if (i < 7) setFn(size - 1 - i, 8, false);
  }
  // Dark module cố định
  setFn(4 * version + 9, 8, true);

  // Version info (phiên bản >= 7)
  if (version >= 7) {
    const vbits = getVersionBits(version);
    for (let i = 0; i < 18; i++) {
      const bit = ((vbits >>> i) & 1) === 1;
      const r = Math.floor(i / 3);
      const c = size - 11 + (i % 3);
      setFn(r, c, bit);
      setFn(c, r, bit);
    }
  }

  return { size, mod, isFn };
}

function drawFormatInfo(mod, size, maskPattern) {
  const bits = getFormatBits(maskPattern);
  const getBit = (i) => (bits >>> i) & 1; // i=0: LSB, i=14: MSB (chuẩn ISO/IEC 18004 Figure 25)

  // Copy 1: quanh finder góc trên-trái
  // Dọc cột 8 từ (0,8)=bit 0 đến (5,8)=bit 5, (7,8)=bit 6, (8,8)=bit 7
  for (let i = 0; i <= 5; i++) mod[i][8] = getBit(i);
  mod[7][8] = getBit(6);
  mod[8][8] = getBit(7);
  // Ngang hàng 8 từ (8,7)=bit 8, (8,5)=bit 9 ... (8,0)=bit 14
  mod[8][7] = getBit(8);
  for (let i = 9; i < 15; i++) mod[8][14 - i] = getBit(i);

  // Copy 2: ngang dưới finder trên-phải (bit 0..7) và dọc bên phải finder dưới-trái (bit 8..14)
  for (let i = 0; i < 8; i++) mod[8][size - 1 - i] = getBit(i);
  for (let i = 8; i < 15; i++) mod[size - 15 + i][8] = getBit(i);
  mod[size - 8][8] = 1; // Dark module cố định (4*version + 9, 8)
}

function placeDataBits(mod, isFn, size, codewords, version) {
  const bits = [];
  for (const cw of codewords) {
    for (let i = 7; i >= 0; i--) bits.push((cw >>> i) & 1);
  }
  const rem = REMINDER_BITS[version] || 0;
  for (let i = 0; i < rem; i++) bits.push(0);

  let idx = 0;
  let upward = true;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5; // bỏ qua cột timing pattern
    for (let vert = 0; vert < size; vert++) {
      const r = upward ? size - 1 - vert : vert;
      for (let j = 0; j < 2; j++) {
        const c = right - j;
        if (isFn[r][c]) continue;
        mod[r][c] = idx < bits.length ? bits[idx++] : 0;
      }
    }
    upward = !upward;
  }
}

function maskBit(pattern, r, c) {
  switch (pattern) {
    case 0: return (r + c) % 2 === 0;
    case 1: return r % 2 === 0;
    case 2: return c % 3 === 0;
    case 3: return (r + c) % 3 === 0;
    case 4: return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0;
    case 5: return ((r * c) % 2) + ((r * c) % 3) === 0;
    case 6: return (((r * c) % 2) + ((r * c) % 3)) % 2 === 0;
    case 7: return (((r + c) % 2) + ((r * c) % 3)) % 2 === 0;
    default: return false;
  }
}

function applyMask(mod, isFn, size, pattern) {
  const out = mod.map(row => Uint8Array.from(row));
  for (let r = 0; r < size; r++) {
    for (let c = 0; c < size; c++) {
      if (!isFn[r][c] && maskBit(pattern, r, c)) out[r][c] ^= 1;
    }
  }
  drawFormatInfo(out, size, pattern);
  return out;
}

function penaltyScore(mat, size) {
  let score = 0;
  // Quy tắc 1: 5+ ô liên tiếp cùng màu theo hàng / cột
  const checkRuns = (isRow) => {
    for (let i = 0; i < size; i++) {
      let runColor = -1, runLen = 0;
      for (let j = 0; j < size; j++) {
        const val = isRow ? mat[i][j] : mat[j][i];
        if (val === runColor) {
          runLen++;
        } else {
          if (runLen >= 5) score += 3 + (runLen - 5);
          runColor = val;
          runLen = 1;
        }
      }
      if (runLen >= 5) score += 3 + (runLen - 5);
    }
  };
  checkRuns(true);
  checkRuns(false);

  // Quy tắc 2: khối 2x2 cùng màu
  for (let r = 0; r < size - 1; r++) {
    for (let c = 0; c < size - 1; c++) {
      const v = mat[r][c];
      if (v === mat[r][c + 1] && v === mat[r + 1][c] && v === mat[r + 1][c + 1]) score += 3;
    }
  }

  // Quy tắc 3: mẫu 1:1:3:1:1 kèm 4 trắng trước hoặc sau
  const hasFinderLike = (get, len) => {
    let found = 0;
    for (let i = 0; i <= len - 11; i++) {
      const p1 = get(i) === 1 && get(i + 1) === 0 && get(i + 2) === 1 && get(i + 3) === 1 &&
                 get(i + 4) === 1 && get(i + 5) === 0 && get(i + 6) === 1 &&
                 get(i + 7) === 0 && get(i + 8) === 0 && get(i + 9) === 0 && get(i + 10) === 0;
      const p2 = get(i) === 0 && get(i + 1) === 0 && get(i + 2) === 0 && get(i + 3) === 0 &&
                 get(i + 4) === 1 && get(i + 5) === 0 && get(i + 6) === 1 &&
                 get(i + 7) === 1 && get(i + 8) === 1 && get(i + 9) === 0 && get(i + 10) === 1;
      if (p1 || p2) found++;
    }
    return found * 40;
  };
  for (let i = 0; i < size; i++) {
    score += hasFinderLike(j => mat[i][j], size);
    score += hasFinderLike(j => mat[j][i], size);
  }

  // Quy tắc 4: tỷ lệ ô đen lệch khỏi 50%
  let dark = 0;
  for (let r = 0; r < size; r++) for (let c = 0; c < size; c++) dark += mat[r][c];
  const pct = (dark * 100) / (size * size);
  const k = Math.floor(Math.abs(pct - 50) / 5);
  score += k * 10;

  return score;
}

function encodeMatrix(text) {
  const bytes = Array.from(Buffer.from(String(text), 'utf8'));
  const version = chooseVersion(bytes.length);
  const dataCW = encodeDataCodewords(bytes, version);
  const allCW = interleaveCodewords(dataCW, version);
  const { size, mod, isFn } = makeBaseMatrix(version);
  placeDataBits(mod, isFn, size, allCW, version);

  let bestMat = null;
  let bestScore = Infinity;
  let bestMask = 0;
  for (let p = 0; p < 8; p++) {
    const candidate = applyMask(mod, isFn, size, p);
    const s = penaltyScore(candidate, size);
    if (s < bestScore) {
      bestScore = s;
      bestMat = candidate;
      bestMask = p;
    }
  }
  return { version, size, mask: bestMask, matrix: bestMat };
}

function toSvg(text, { margin = 4, darkColor = '#0f172a', lightColor = '#ffffff' } = {}) {
  const { size, matrix } = encodeMatrix(text);
  const dim = size + margin * 2;
  const parts = [];
  for (let r = 0; r < size; r++) {
    let c = 0;
    while (c < size) {
      if (matrix[r][c]) {
        const start = c;
        while (c < size && matrix[r][c]) c++;
        parts.push(`M${start + margin},${r + margin}h${c - start}v1h-${c - start}z`);
      } else {
        c++;
      }
    }
  }
  return `<svg xmlns="http://www.w3.org/2000/svg" width="320" height="320" viewBox="0 0 ${dim} ${dim}" shape-rendering="crispEdges"><rect width="${dim}" height="${dim}" fill="${lightColor}"/><path fill="${darkColor}" d="${parts.join('')}"/></svg>`;
}

function toSvgDataUrl(text, opts) {
  const svg = toSvg(text, opts);
  return 'data:image/svg+xml;base64,' + Buffer.from(svg, 'utf8').toString('base64');
}

module.exports = {
  encodeMatrix,
  toSvg,
  toSvgDataUrl,
  EC_TABLE_M,
  ALIGN_POS,
  getFormatBits,
  getVersionBits,
  maskBit,
  rsComputeEc,
  GF_EXP,
  GF_LOG,
  gfMul,
};
