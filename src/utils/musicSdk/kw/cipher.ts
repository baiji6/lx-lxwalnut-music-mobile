// 酷我 `f=ar` 协议编解码 —— DES 变体（LSB-first）+ Base64
//
// 移植自 baiji-music（lib/network/kuwo/kuwo_cipher.dart + qmc_cipher.dart 的
// EkeyCipher）。与标准 DES 的表不同，这里沿用同一套 iperm/fperm/exp/roundP/
// kpc1/kpc2/sbox 表，实现与线上酷我客户端一致的加解密：
//
//   q 参数  = base64(DES-ECB(query,  key = "kwks&@69"))
//   响应体  = base64(DES-ECB(JSON,   key = sx))，sx 是请求里自带的 8 位纯数字
//
// 填充规则（酷我官方客户端行为）：
//   - 加密：明文补 \0 到 8 的倍数；长度恰为 8 的倍数时也补满一整块（1..8 字节）；
//   - 解密：按尾部 \0 的数量（1..8）截断，数量不在该区间视为坏响应。
//
// 注意：原始 Dart 实现依赖 64 位整数，JS 里没有 64 位整数（Hermes 也不保证
// BigInt），这里把 64 位值拆成 [lo, hi] 两个 uint32 做位运算。

type U64 = [number, number]

const iperm = [
  57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3, 61, 53, 45, 37, 29, 21, 13, 5, 63,
  55, 47, 39, 31, 23, 15, 7, 56, 48, 40, 32, 24, 16, 8, 0, 58, 50, 42, 34, 26, 18, 10, 2, 60, 52,
  44, 36, 28, 20, 12, 4, 62, 54, 46, 38, 30, 22, 14, 6,
]
const fperm = [
  39, 7, 47, 15, 55, 23, 63, 31, 38, 6, 46, 14, 54, 22, 62, 30, 37, 5, 45, 13, 53, 21, 61, 29, 36,
  4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27, 34, 2, 42, 10, 50, 18, 58, 26, 33, 1,
  41, 9, 49, 17, 57, 25, 32, 0, 40, 8, 48, 16, 56, 24,
]
const exp = [
  31, 0, 1, 2, 3, 4, -1, -1, 3, 4, 5, 6, 7, 8, -1, -1, 7, 8, 9, 10, 11, 12, -1, -1, 11, 12, 13, 14,
  15, 16, -1, -1, 15, 16, 17, 18, 19, 20, -1, -1, 19, 20, 21, 22, 23, 24, -1, -1, 23, 24, 25, 26,
  27, 28, -1, -1, 27, 28, 29, 30, 31, 30, -1, -1,
]
const roundP = [
  15, 6, 19, 20, 28, 11, 27, 16, 0, 14, 22, 25, 4, 17, 30, 9, 1, 7, 23, 13, 31, 26, 2, 8, 18, 12,
  29, 5, 21, 10, 3, 24,
]
const kpc1 = [
  56, 48, 40, 32, 24, 16, 8, 0, 57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59,
  51, 43, 35, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 60, 52, 44, 36, 28, 20,
  12, 4, 27, 19, 11, 3,
]
const kpc2 = [
  13, 16, 10, 23, 0, 4, -1, -1, 2, 27, 14, 5, 20, 9, -1, -1, 22, 18, 11, 3, 25, 7, -1, -1, 15, 6,
  26, 19, 12, 1, -1, -1, 40, 51, 30, 36, 46, 54, -1, -1, 29, 39, 50, 44, 32, 47, -1, -1, 43, 48, 38,
  55, 33, 52, -1, -1, 45, 41, 49, 35, 28, 31, -1, -1,
]
const rot = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1]
const rotMask = [0, 0x100001, 0x300003]
const sbox = [
  [
    14, 4, 3, 15, 2, 13, 5, 3, 13, 14, 6, 9, 11, 2, 0, 5, 4, 1, 10, 12, 15, 6, 9, 10, 1, 8, 12, 7,
    8, 11, 7, 0, 0, 15, 10, 5, 14, 4, 9, 10, 7, 8, 12, 3, 13, 1, 3, 6, 15, 12, 6, 11, 2, 9, 5, 0,
    4, 2, 11, 14, 1, 7, 8, 13,
  ],
  [
    15, 0, 9, 5, 6, 10, 12, 9, 8, 7, 2, 12, 3, 13, 5, 2, 1, 14, 7, 8, 11, 4, 0, 3, 14, 11, 13, 6,
    4, 1, 10, 15, 3, 13, 12, 11, 15, 3, 6, 0, 4, 10, 1, 7, 8, 4, 11, 14, 13, 8, 0, 6, 2, 15, 9,
    5, 7, 1, 10, 12, 14, 2, 5, 9,
  ],
  [
    10, 13, 1, 11, 6, 8, 11, 5, 9, 4, 12, 2, 15, 3, 2, 14, 0, 6, 13, 1, 3, 15, 4, 10, 14, 9, 7,
    12, 5, 0, 8, 7, 13, 1, 2, 4, 3, 6, 12, 11, 0, 13, 5, 14, 6, 8, 15, 2, 7, 10, 8, 15, 4, 9, 11,
    5, 9, 0, 14, 3, 10, 7, 1, 12,
  ],
  [
    7, 10, 1, 15, 0, 12, 11, 5, 14, 9, 8, 3, 9, 7, 4, 8, 13, 6, 2, 1, 6, 11, 12, 2, 3, 0, 5, 14,
    10, 13, 15, 4, 13, 3, 4, 9, 6, 10, 1, 12, 11, 0, 2, 5, 0, 13, 14, 2, 8, 15, 7, 4, 15, 1, 10,
    7, 5, 6, 12, 11, 3, 8, 9, 14,
  ],
  [
    2, 4, 8, 15, 7, 10, 13, 6, 4, 1, 3, 12, 11, 7, 14, 0, 12, 2, 5, 9, 10, 13, 0, 3, 1, 11, 15,
    5, 6, 8, 9, 14, 14, 11, 5, 6, 4, 1, 3, 10, 2, 12, 15, 0, 13, 2, 8, 5, 11, 8, 0, 15, 7, 14, 9,
    4, 12, 7, 10, 9, 1, 13, 6, 3,
  ],
  [
    12, 9, 0, 7, 9, 2, 14, 1, 10, 15, 3, 4, 6, 12, 5, 11, 1, 14, 13, 0, 2, 8, 7, 13, 15, 5, 4,
    10, 8, 3, 11, 6, 10, 4, 6, 11, 7, 9, 0, 6, 4, 2, 13, 1, 9, 15, 3, 8, 15, 3, 1, 14, 12, 5, 11,
    0, 2, 12, 14, 7, 5, 10, 8, 13,
  ],
  [
    4, 1, 3, 10, 15, 12, 5, 0, 2, 11, 9, 6, 8, 7, 6, 9, 11, 4, 12, 15, 0, 3, 10, 5, 14, 13, 7, 8,
    13, 14, 1, 2, 13, 6, 14, 9, 4, 1, 2, 14, 11, 13, 5, 0, 1, 10, 8, 3, 0, 11, 3, 5, 9, 4, 15, 2,
    7, 8, 12, 15, 10, 7, 6, 12,
  ],
  [
    13, 7, 10, 0, 6, 9, 5, 15, 8, 4, 3, 10, 11, 14, 12, 5, 2, 11, 9, 6, 15, 12, 0, 3, 4, 1, 14,
    13, 1, 2, 7, 8, 1, 2, 12, 15, 10, 4, 0, 3, 13, 14, 6, 9, 7, 8, 9, 6, 15, 1, 5, 12, 3, 10, 14,
    5, 8, 7, 11, 0, 4, 13, 2, 11,
  ],
]

const bitOf = (v: U64, s: number): number =>
  s < 32 ? (v[0] >>> s) & 1 : (v[1] >>> (s - 32)) & 1

const shuffle64 = (tbl: number[], val: U64, bits: number): U64 => {
  const out: U64 = [0, 0]
  for (let p = 0; p < bits; p++) {
    const s = tbl[p]
    if (s >= 0 && bitOf(val, s)) {
      if (p < 32) out[0] = (out[0] | (1 << p)) >>> 0
      else out[1] = (out[1] | (1 << (p - 32))) >>> 0
    }
  }
  return out
}

const shuffle32 = (tbl: number[], val: number): number => {
  let r = 0
  for (let p = 0; p < 32; p++) {
    const s = tbl[p]
    if (s >= 0 && ((val >>> s) & 1)) r = (r | (1 << p)) >>> 0
  }
  return r
}

const readU64LE = (b: Uint8Array, off: number): U64 => [
  (b[off] | (b[off + 1] << 8) | (b[off + 2] << 16) | (b[off + 3] << 24)) >>> 0,
  (b[off + 4] | (b[off + 5] << 8) | (b[off + 6] << 16) | (b[off + 7] << 24)) >>> 0,
]

const writeU64LE = (b: Uint8Array, off: number, v: U64) => {
  for (let i = 0; i < 4; i++) {
    b[off + i] = (v[0] >>> (i * 8)) & 0xff
    b[off + 4 + i] = (v[1] >>> (i * 8)) & 0xff
  }
}

const execBlock = (blk: U64, rkeys: U64[]): U64 => {
  const v = shuffle64(iperm, blk, 64)
  let lo = v[0]
  let hi = v[1]
  for (const rk of rkeys) {
    const e = shuffle64(exp, [hi, 0], 64)
    const eLo = (e[0] ^ rk[0]) >>> 0
    const eHi = (e[1] ^ rk[1]) >>> 0
    let s = 0
    for (let b = 0; b < 8; b++) {
      const shift = b * 8
      const six = shift < 32 ? (eLo >>> shift) & 0x3f : (eHi >>> (shift - 32)) & 0x3f
      s = (s | (sbox[b][six] << (b * 4))) >>> 0
    }
    const p = shuffle32(roundP, s)
    const newHi = (lo ^ p) >>> 0
    lo = hi
    hi = newHi
  }
  // Dart: ((lo << 32) | hi) —— lo 在高 32 位，hi 在低 32 位
  return shuffle64(fperm, [hi, lo], 64)
}

const shrU64 = (v: U64, k: number): U64 => {
  if (k === 0) return [v[0], v[1]]
  if (k < 32) {
    return [((v[0] >>> k) | (v[1] << (32 - k))) >>> 0, v[1] >>> k]
  }
  return [v[1] >>> (k - 32), 0]
}

const shlU64 = (v: U64, k: number): U64 => {
  if (k === 0) return [v[0], v[1]]
  if (k < 32) {
    return [(v[0] << k) >>> 0, ((v[1] << k) | (v[0] >>> (32 - k))) >>> 0]
  }
  return [0, v[0] << (k - 32)]
}

const buildRoundKeys = (keyVal: U64, forDecrypt: boolean): U64[] => {
  let cv = shuffle64(kpc1, keyVal, 56)
  const keys: U64[] = []
  for (let r = 0; r < 16; r++) {
    const amt = rot[r]
    const m = rotMask[amt]
    const masked: U64 = [(cv[0] & m) >>> 0, 0]
    const cleared: U64 = [cv[0] & ~m, cv[1]]
    const left = shlU64(masked, 28 - amt)
    const right = shrU64(cleared, amt)
    cv = [(left[0] | right[0]) >>> 0, (left[1] | right[1]) >>> 0]
    keys.push(shuffle64(kpc2, cv, 64))
  }
  return forDecrypt ? keys.reverse() : keys
}

/** 酷我 `f=ar` 协议使用的 DES 变体（LSB-first），ECB 模式、8 字节分组。 */
export const ekeyEncrypt = (plain: Uint8Array, key: Uint8Array): Uint8Array => {
  if (key.length !== 8) throw new Error('酷我 DES 密钥必须是 8 字节')
  // 与酷我官方客户端一致：len%8===0 时也补满一整块，填充恒为 1..8
  const padded = new Uint8Array(plain.length + 8 - (plain.length % 8))
  padded.set(plain)
  const rk = buildRoundKeys(readU64LE(key, 0), false)
  for (let i = 0; i < padded.length; i += 8) {
    writeU64LE(padded, i, execBlock(readU64LE(padded, i), rk))
  }
  return padded
}

/** 解密 8 字节对齐的密文（不去填充）。 */
export const ekeyDecrypt = (cipher: Uint8Array, key: Uint8Array): Uint8Array => {
  if (cipher.length % 8 !== 0) throw new Error('密文长度必须是 8 的倍数')
  if (key.length !== 8) throw new Error('酷我 DES 密钥必须是 8 字节')
  const rk = buildRoundKeys(readU64LE(key, 0), true)
  const out = new Uint8Array(cipher.length)
  for (let i = 0; i < cipher.length; i += 8) {
    writeU64LE(out, i, execBlock(readU64LE(cipher, i), rk))
  }
  return out
}

/** q 参数的 DES 密钥（酷我公开常量）。 */
export const KW_QUERY_KEY = 'kwks&@69'

/** 明文 / 密文大小上限（与官方客户端预算一致）。 */
const MAX_PLAIN = 64 * 1024
const MAX_RESPONSE = 256 * 1024

const keyBytes = (key: string): Uint8Array => {
  const bytes = new Uint8Array(key.length)
  for (let i = 0; i < key.length; i++) bytes[i] = key.charCodeAt(i) & 0xff
  return bytes
}

const B64_CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'

/** 纯 JS Base64 编码，避免依赖运行时的 Node Buffer polyfill。 */
const u8ToBase64 = (bytes: Uint8Array): string => {
  let out = ''
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i]
    const b1 = i + 1 < bytes.length ? bytes[i + 1] : 0
    const b2 = i + 2 < bytes.length ? bytes[i + 2] : 0
    out +=
      B64_CHARS[b0 >> 2] +
      B64_CHARS[((b0 & 3) << 4) | (b1 >> 4)] +
      (i + 1 < bytes.length ? B64_CHARS[((b1 & 15) << 2) | (b2 >> 6)] : '=') +
      (i + 2 < bytes.length ? B64_CHARS[b2 & 63] : '=')
  }
  return out
}

/** 纯 JS Base64 解码。 */
const base64ToU8 = (b64: string): Uint8Array => {
  const clean = b64.replace(/[^A-Za-z0-9+/=]/g, '')
  const len = clean.length
  if (len % 4 !== 0) throw new Error('酷我响应体 Base64 格式不正确')
  const outLen = (len / 4) * 3 - (clean.endsWith('==') ? 2 : clean.endsWith('=') ? 1 : 0)
  const out = new Uint8Array(outLen)
  let p = 0
  for (let i = 0; i < len; i += 4) {
    const c0 = B64_CHARS.indexOf(clean[i])
    const c1 = B64_CHARS.indexOf(clean[i + 1])
    const c2 = clean[i + 2] === '=' ? 0 : B64_CHARS.indexOf(clean[i + 2])
    const c3 = clean[i + 3] === '=' ? 0 : B64_CHARS.indexOf(clean[i + 3])
    if (c0 < 0 || c1 < 0 || c2 < 0 || c3 < 0) throw new Error('酷我响应体 Base64 格式不正确')
    const n = (c0 << 18) | (c1 << 12) | (c2 << 6) | c3
    if (p < outLen) out[p++] = (n >> 16) & 0xff
    if (p < outLen) out[p++] = (n >> 8) & 0xff
    if (p < outLen) out[p++] = n & 0xff
  }
  return out
}

const utf8Encode = (text: string): Uint8Array => {
  const bytes: number[] = []
  for (let i = 0; i < text.length; i++) {
    let c = text.charCodeAt(i)
    if (c < 0x80) bytes.push(c)
    else if (c < 0x800) {
      bytes.push(0xc0 | (c >> 6), 0x80 | (c & 0x3f))
    } else if (c >= 0xd800 && c <= 0xdbff && i + 1 < text.length) {
      const c2 = text.charCodeAt(++i)
      const cp = 0x10000 + ((c - 0xd800) << 10) + (c2 - 0xdc00)
      bytes.push(
        0xf0 | (cp >> 18),
        0x80 | ((cp >> 12) & 0x3f),
        0x80 | ((cp >> 6) & 0x3f),
        0x80 | (cp & 0x3f)
      )
    } else {
      bytes.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f))
    }
  }
  return new Uint8Array(bytes)
}

const utf8Decode = (bytes: Uint8Array): string => {
  let out = ''
  let i = 0
  while (i < bytes.length) {
    const b = bytes[i++]
    if (b < 0x80) out += String.fromCharCode(b)
    else if (b < 0xe0) out += String.fromCharCode(((b & 0x1f) << 6) | (bytes[i++] & 0x3f))
    else if (b < 0xf0) {
      out += String.fromCharCode(
        ((b & 0x0f) << 12) | ((bytes[i++] & 0x3f) << 6) | (bytes[i++] & 0x3f)
      )
    } else {
      const cp =
        ((b & 0x07) << 18) |
        ((bytes[i++] & 0x3f) << 12) |
        ((bytes[i++] & 0x3f) << 6) |
        (bytes[i++] & 0x3f)
      const off = cp - 0x10000
      out += String.fromCharCode(0xd800 + (off >> 10), 0xdc00 + (off & 0x3ff))
    }
  }
  return out
}

/** 生成 8 位纯数字响应密钥 sx（毫秒时间戳前 8 位，和官方客户端一致）。 */
export const newResponseKey = (nowMs = Date.now()): string => String(nowMs).slice(0, 8)

/** 校验 sx 形制：8 位纯数字。 */
export const isValidResponseKey = (sx: string): boolean => /^\d{8}$/.test(sx)

/** 加密查询串：base64(DES-ECB(plain, "kwks&@69"))。 */
export const sealQuery = (plain: string): string => {
  if (plain.length > MAX_PLAIN) throw new Error(`酷我查询串过长: ${plain.length}`)
  const out = ekeyEncrypt(utf8Encode(plain), keyBytes(KW_QUERY_KEY))
  return u8ToBase64(out)
}

/** 解密响应体：base64 -> DES-ECB(body, sx) -> 去尾部 \0。 */
export const openResponse = (body: string, sx: string): string => {
  if (body.length > MAX_RESPONSE) throw new Error('酷我响应体超出大小预算')
  if (!isValidResponseKey(sx)) throw new Error('酷我响应密钥 sx 必须是 8 位纯数字')
  const cipher = base64ToU8(body.trim())
  if (!cipher.length || cipher.length % 8 !== 0) {
    throw new Error('酷我响应体长度不是 8 的倍数')
  }
  const dec = ekeyDecrypt(cipher, keyBytes(sx))
  let end = dec.length
  while (end > 0 && dec[end - 1] === 0) end--
  const padding = dec.length - end
  if (padding < 1 || padding > 8) throw new Error('酷我响应体填充量异常')
  return utf8Decode(dec.subarray(0, end))
}
