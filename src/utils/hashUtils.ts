function bytesToHex(bytes: Uint8Array): string {
  const hex: string[] = new Array(bytes.byteLength);
  for (let i = 0; i < bytes.byteLength; i++) {
    hex[i] = bytes[i].toString(16).padStart(2, '0');
  }
  return hex.join('');
}

/**
 * Computes SHA-256 hex digest via native Web Crypto API.
 */
export async function computeSha256Hex(bytes: Uint8Array): Promise<string> {
  const copy = new Uint8Array(new ArrayBuffer(bytes.byteLength));
  copy.set(bytes);
  const hashBuffer = await globalThis.crypto.subtle.digest('SHA-256', copy);
  return bytesToHex(new Uint8Array(hashBuffer));
}

export async function computeStringSha256Hex(text: string): Promise<string> {
  return computeSha256Hex(new TextEncoder().encode(text));
}

// RFC 1321 MD5 implementation (chunk-safe, pure TypeScript, zero dependencies)
const MD5_S = [
  7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
  5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
  4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
  6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

const MD5_K = new Uint32Array(64);
for (let i = 0; i < 64; i++) {
  MD5_K[i] = Math.floor(Math.abs(Math.sin(i + 1)) * 0x100000000) >>> 0;
}

function leftRotate32(x: number, c: number): number {
  return ((x << c) | (x >>> (32 - c))) >>> 0;
}

/**
 * Computes standard RFC 1321 MD5 hex digest over arbitrary Uint8Array buffers.
 */
export function computeMd5Hex(input: Uint8Array): string {
  const origLen = input.byteLength;
  const bitLen = origLen * 8;
  const padLen = ((56 - ((origLen + 1) % 64)) + 64) % 64;
  const totalLen = origLen + 1 + padLen + 8;

  const padded = new Uint8Array(totalLen);
  padded.set(input, 0);
  padded[origLen] = 0x80;

  const view = new DataView(padded.buffer);
  const lowBits = bitLen >>> 0;
  const highBits = Math.floor(bitLen / 0x100000000) >>> 0;
  view.setUint32(totalLen - 8, lowBits, true);
  view.setUint32(totalLen - 4, highBits, true);

  let a0 = 0x67452301;
  let b0 = 0xefcdab89;
  let c0 = 0x98badcfe;
  let d0 = 0x10325476;

  const M = new Uint32Array(16);

  for (let offset = 0; offset < totalLen; offset += 64) {
    for (let j = 0; j < 16; j++) {
      M[j] = view.getUint32(offset + j * 4, true);
    }

    let A = a0;
    let B = b0;
    let C = c0;
    let D = d0;

    for (let i = 0; i < 64; i++) {
      let F = 0;
      let g = 0;

      if (i < 16) {
        F = (B & C) | (~B & D);
        g = i;
      } else if (i < 32) {
        F = (D & B) | (~D & C);
        g = (5 * i + 1) % 16;
      } else if (i < 48) {
        F = B ^ C ^ D;
        g = (3 * i + 5) % 16;
      } else {
        F = C ^ (B | ~D);
        g = (7 * i) % 16;
      }

      const sum = (F + A + MD5_K[i] + M[g]) >>> 0;
      A = D;
      D = C;
      C = B;
      B = (B + leftRotate32(sum, MD5_S[i])) >>> 0;
    }

    a0 = (a0 + A) >>> 0;
    b0 = (b0 + B) >>> 0;
    c0 = (c0 + C) >>> 0;
    d0 = (d0 + D) >>> 0;
  }

  const out = new Uint8Array(16);
  const outView = new DataView(out.buffer);
  outView.setUint32(0, a0, true);
  outView.setUint32(4, b0, true);
  outView.setUint32(8, c0, true);
  outView.setUint32(12, d0, true);
  return bytesToHex(out);
}

// ============================================================================
// Pure BigInt Keccak-512 (rate = 576 bits / 72 bytes, output = 512 bits / 64 bytes)
// XposedOrNot k-anonymity password API uses Keccak-512 (domain suffix 0x01).
// Pass domainByte = 0x06 for NIST FIPS 202 SHA3-512.
// ============================================================================

const MASK_64 = (1n << 64n) - 1n;

// Deterministic FIPS 202 Section 3.2.5 iota (rc) LFSR round constants
const KECCAK_RC: bigint[] = (() => {
  const rcs: bigint[] = [];
  let lfsr = 0x01;
  for (let round = 0; round < 24; round++) {
    let rc = 0n;
    for (let j = 0; j < 7; j++) {
      const bitPos = (1 << j) - 1;
      if ((lfsr & 1) !== 0) {
        rc |= 1n << BigInt(bitPos);
      }
      const hi = (lfsr & 0x80) !== 0;
      lfsr = ((lfsr << 1) & 0xff) ^ (hi ? 0x71 : 0x00);
    }
    rcs.push(rc);
  }
  return rcs;
})();

const KECCAK_ROT = [
  0, 1, 62, 28, 27,
  36, 44, 6, 55, 20,
  3, 10, 43, 25, 39,
  41, 45, 15, 21, 8,
  18, 2, 61, 56, 14,
];

function rotl64(val: bigint, shift: number): bigint {
  if (shift === 0) return val;
  const s = BigInt(shift);
  return ((val << s) | (val >> (64n - s))) & MASK_64;
}

function keccakF1600(state: bigint[]): void {
  const C = new Array<bigint>(5);
  const D = new Array<bigint>(5);
  const B = new Array<bigint>(25);

  for (let round = 0; round < 24; round++) {
    for (let x = 0; x < 5; x++) {
      C[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
    }
    for (let x = 0; x < 5; x++) {
      D[x] = C[(x + 4) % 5] ^ rotl64(C[(x + 1) % 5], 1);
    }
    for (let i = 0; i < 25; i++) {
      state[i] ^= D[i % 5];
    }

    for (let x = 0; x < 5; x++) {
      for (let y = 0; y < 5; y++) {
        const idx = x + 5 * y;
        const newX = y;
        const newY = (2 * x + 3 * y) % 5;
        B[newX + 5 * newY] = rotl64(state[idx], KECCAK_ROT[idx]);
      }
    }

    for (let y = 0; y < 5; y++) {
      const row = 5 * y;
      for (let x = 0; x < 5; x++) {
        state[row + x] =
          B[row + x] ^ ((~B[row + ((x + 1) % 5)] & MASK_64) & B[row + ((x + 2) % 5)]);
      }
    }

    state[0] ^= KECCAK_RC[round];
  }
}

export function computeKeccak512Hex(
  input: Uint8Array | string,
  domainByte = 0x01
): string {
  const bytes =
    typeof input === 'string' ? new TextEncoder().encode(input) : input;
  const rateBytes = 72;
  const state = new Array<bigint>(25).fill(0n);

  const rem = bytes.byteLength % rateBytes;
  const padSize = rateBytes - rem;
  const padded = new Uint8Array(bytes.byteLength + padSize);
  padded.set(bytes, 0);
  padded[bytes.byteLength] = domainByte;
  padded[padded.byteLength - 1] |= 0x80;

  for (let offset = 0; offset < padded.byteLength; offset += rateBytes) {
    for (let lane = 0; lane < rateBytes / 8; lane++) {
      let laneVal = 0n;
      const base = offset + lane * 8;
      for (let b = 0; b < 8; b++) {
        laneVal |= BigInt(padded[base + b]) << BigInt(b * 8);
      }
      state[lane] ^= laneVal;
    }
    keccakF1600(state);
  }

  let hex = '';
  for (let lane = 0; lane < 8; lane++) {
    const val = state[lane];
    for (let b = 0; b < 8; b++) {
      const byteVal = Number((val >> BigInt(b * 8)) & 0xffn);
      hex += byteVal.toString(16).padStart(2, '0');
    }
  }
  return hex;
}

