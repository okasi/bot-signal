export interface Sha256 {
  sha256Words(message: string): Uint32Array;
  leadingZeroBits(words: Uint32Array): number;
  leadingZeroBitsOf(message: string): number;
}

/**
 * Builds the hasher. The puzzle's Web Worker runs this function's own source
 * text, so it must not use anything declared outside its body.
 */
export function createSha256(): Sha256 {
  const K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ]);

  const W = new Uint32Array(64);
  const hash = new Uint32Array(8);
  const scratch = new Uint8Array(128);
  const encoder = new TextEncoder();

  /** Writes padded SHA-256 input into a reusable buffer for short ASCII strings. */
  function computeHash(message: string): void {
    const length = message.length;
    let paddedLength: number;
    let byteLength: number;
    let data: Uint8Array;

    if (length <= 119) {
      let ascii = true;
      for (let i = 0; i < length; i += 1) {
        const code = message.charCodeAt(i);
        if (code >= 0x80) {
          ascii = false;
          break;
        }
        scratch[i] = code;
      }
      if (ascii) {
        byteLength = length;
        paddedLength = byteLength < 56 ? 64 : 128;
        data = scratch;
        data.fill(0, byteLength, paddedLength);
      } else {
        const bytes = encoder.encode(message);
        byteLength = bytes.length;
        paddedLength = ((byteLength + 9 + 63) >> 6) << 6;
        data = new Uint8Array(paddedLength);
        data.set(bytes);
      }
    } else {
      const bytes = encoder.encode(message);
      byteLength = bytes.length;
      paddedLength = ((byteLength + 9 + 63) >> 6) << 6;
      data = new Uint8Array(paddedLength);
      data.set(bytes);
    }

    data[byteLength] = 0x80;
    const bitLengthLow = (byteLength * 8) >>> 0;
    const bitLengthHigh = Math.floor((byteLength * 8) / 0x1_0000_0000);
    const lenOff = paddedLength - 8;
    data[lenOff] = (bitLengthHigh >>> 24) & 0xff;
    data[lenOff + 1] = (bitLengthHigh >>> 16) & 0xff;
    data[lenOff + 2] = (bitLengthHigh >>> 8) & 0xff;
    data[lenOff + 3] = bitLengthHigh & 0xff;
    data[lenOff + 4] = (bitLengthLow >>> 24) & 0xff;
    data[lenOff + 5] = (bitLengthLow >>> 16) & 0xff;
    data[lenOff + 6] = (bitLengthLow >>> 8) & 0xff;
    data[lenOff + 7] = bitLengthLow & 0xff;

    let h0 = 0x6a09e667;
    let h1 = 0xbb67ae85;
    let h2 = 0x3c6ef372;
    let h3 = 0xa54ff53a;
    let h4 = 0x510e527f;
    let h5 = 0x9b05688c;
    let h6 = 0x1f83d9ab;
    let h7 = 0x5be0cd19;

    for (let offset = 0; offset < paddedLength; offset += 64) {
      for (let i = 0; i < 16; i += 1) {
        const j = offset + i * 4;
        W[i] = (data[j]! << 24) | (data[j + 1]! << 16) | (data[j + 2]! << 8) | data[j + 3]!;
      }
      for (let i = 16; i < 64; i += 1) {
        const w15 = W[i - 15]!;
        const w2 = W[i - 2]!;
        const s0 = ((w15 >>> 7) | (w15 << 25)) ^ ((w15 >>> 18) | (w15 << 14)) ^ (w15 >>> 3);
        const s1 = ((w2 >>> 17) | (w2 << 15)) ^ ((w2 >>> 19) | (w2 << 13)) ^ (w2 >>> 10);
        W[i] = (W[i - 16]! + s0 + W[i - 7]! + s1) | 0;
      }

      let a = h0, b = h1, c = h2, d = h3;
      let e = h4, f = h5, g = h6, h = h7;
      for (let i = 0; i < 64; i += 1) {
        const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
        const ch = (e & f) ^ (~e & g);
        const t1 = (h + S1 + ch + K[i]! + W[i]!) | 0;
        const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const t2 = (S0 + maj) | 0;
        h = g; g = f; f = e; e = (d + t1) | 0;
        d = c; c = b; b = a; a = (t1 + t2) | 0;
      }
      h0 = (h0 + a) | 0; h1 = (h1 + b) | 0;
      h2 = (h2 + c) | 0; h3 = (h3 + d) | 0;
      h4 = (h4 + e) | 0; h5 = (h5 + f) | 0;
      h6 = (h6 + g) | 0; h7 = (h7 + h) | 0;
    }

    hash[0] = h0; hash[1] = h1; hash[2] = h2; hash[3] = h3;
    hash[4] = h4; hash[5] = h5; hash[6] = h6; hash[7] = h7;
  }

  /**
   * Synchronous SHA-256 of a UTF-8 string, returning the 8 big-endian 32-bit
   * words of the digest. Used for proof-of-work, where WebCrypto's per-call
   * promise overhead is far slower than hashing in place.
   */
  function sha256Words(message: string): Uint32Array {
    computeHash(message);
    return new Uint32Array(hash);
  }

  /** Number of leading zero bits in a digest. */
  function leadingZeroBits(words: Uint32Array): number {
    let bits = 0;
    for (let i = 0; i < words.length; i += 1) {
      const word = words[i]!;
      if (word === 0) {
        bits += 32;
        continue;
      }
      return bits + Math.clz32(word);
    }
    return bits;
  }

  /** Zero-allocation leading-zero-bit count for proof-of-work loops. */
  function leadingZeroBitsOf(message: string): number {
    computeHash(message);
    return leadingZeroBits(hash);
  }

  return { sha256Words, leadingZeroBits, leadingZeroBitsOf };
}

const hasher = /* @__PURE__ */ createSha256();

/** Synchronous SHA-256 of a UTF-8 string as 8 big-endian 32-bit words. */
export function sha256Words(message: string): Uint32Array {
  return hasher.sha256Words(message);
}

/** Number of leading zero bits in a digest. */
export function leadingZeroBits(words: Uint32Array): number {
  return hasher.leadingZeroBits(words);
}

/** Zero-allocation leading-zero-bit count for `sha256(message)`. */
export function sha256LeadingZeroBits(message: string): number {
  return hasher.leadingZeroBitsOf(message);
}

export function sha256Hex(message: string): string {
  return Array.from(sha256Words(message), (word) => (word >>> 0).toString(16).padStart(8, "0")).join("");
}
