/**
 * Web Worker لحساب لغز Proof-of-Work عبر SHA-256 متزامن باستخدام Uint32Array
 * بدون أي Promise overhead داخل حلقة البحث (لا يجمّد الواجهة الأمامية).
 *
 * البروتوكول:
 *   المدخل:  { challenge: string, contentHash: string, difficulty: number }
 *   المخرج:  { nonce: number, hashHex: string, elapsedMs: number }
 */

const K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
]);

const W = new Uint32Array(64);
const encoder = new TextEncoder();

function sha256Sync(inputBytes: Uint8Array, outWords: Uint32Array): void {
  const len = inputBytes.length;
  const bitLen = len * 8;
  const paddedLen = ((len + 9 + 63) >> 6) << 6;
  const padded = new Uint8Array(paddedLen);
  padded.set(inputBytes);
  padded[len] = 0x80;

  const dv = new DataView(padded.buffer);
  const hi = Math.floor(bitLen / 0x100000000);
  const lo = bitLen >>> 0;
  dv.setUint32(paddedLen - 8, hi, false);
  dv.setUint32(paddedLen - 4, lo, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i++) {
      W[i] = dv.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i++) {
      const w15 = W[i - 15];
      const s0 = ((w15 >>> 7) | (w15 << 25)) ^ ((w15 >>> 18) | (w15 << 14)) ^ (w15 >>> 3);
      const w2 = W[i - 2];
      const s1 = ((w2 >>> 17) | (w2 << 15)) ^ ((w2 >>> 19) | (w2 << 13)) ^ (w2 >>> 10);
      W[i] = (W[i - 16] + s0 + W[i - 7] + s1) >>> 0;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + K[i] + W[i]) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  outWords[0] = h0;
  outWords[1] = h1;
  outWords[2] = h2;
  outWords[3] = h3;
  outWords[4] = h4;
  outWords[5] = h5;
  outWords[6] = h6;
  outWords[7] = h7;
}

function hasLeadingZeroBitsWords(words: Uint32Array, difficulty: number): boolean {
  let remaining = difficulty;
  for (let i = 0; i < 8 && remaining > 0; i++) {
    const word = words[i];
    if (remaining >= 32) {
      if (word !== 0) return false;
      remaining -= 32;
    } else {
      const mask = (0xffffffff << (32 - remaining)) >>> 0;
      return (word & mask) === 0;
    }
  }
  return true;
}

function wordsToHex(words: Uint32Array): string {
  let hex = "";
  for (let i = 0; i < 8; i++) {
    hex += words[i].toString(16).padStart(8, "0");
  }
  return hex;
}

interface PowRequest {
  challenge: string;
  contentHash: string;
  difficulty: number;
}

self.onmessage = (event: MessageEvent<PowRequest>) => {
  const { challenge, contentHash, difficulty } = event.data;
  const start = performance.now();
  const prefix = `${challenge}:${contentHash}:`;
  const words = new Uint32Array(8);

  let nonce = 0;
  while (true) {
    const bytes = encoder.encode(prefix + nonce);
    sha256Sync(bytes, words);
    if (hasLeadingZeroBitsWords(words, difficulty)) {
      const elapsedMs = Math.round(performance.now() - start);
      self.postMessage({
        nonce,
        hashHex: wordsToHex(words),
        elapsedMs
      });
      return;
    }
    nonce++;
  }
};
