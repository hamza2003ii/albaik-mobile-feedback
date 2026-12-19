/**
 * عمليات التشفير وتطبيع عناوين IP باستخدام Web Crypto API القياسية فقط.
 */

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function hexToBytes(hex: string): Uint8Array {
  const clean = hex.trim().toLowerCase();
  const len = clean.length;
  const out = new Uint8Array(Math.floor(len / 2));
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function base64UrlEncode(input: Uint8Array | string): string {
  const bytes = typeof input === "string" ? textEncoder.encode(input) : input;
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function base64UrlDecodeToBytes(b64u: string): Uint8Array | null {
  if (!b64u || !/^[A-Za-z0-9\-_]+$/.test(b64u)) return null;
  try {
    const padLen = (4 - (b64u.length % 4)) % 4;
    const b64 = b64u.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat(padLen);
    const binary = atob(b64);
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      out[i] = binary.charCodeAt(i);
    }
    return out;
  } catch {
    return null;
  }
}

export function base64UrlDecodeToString(b64u: string): string | null {
  const bytes = base64UrlDecodeToBytes(b64u);
  if (!bytes) return null;
  try {
    return textDecoder.decode(bytes);
  } catch {
    return null;
  }
}

async function importHmacKey(secret: string): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    "raw",
    textEncoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"]
  );
}

export async function sha256Bytes(message: string): Promise<Uint8Array> {
  const digest = await crypto.subtle.digest("SHA-256", textEncoder.encode(message));
  return new Uint8Array(digest);
}

export async function sha256Hex(message: string): Promise<string> {
  return bytesToHex(await sha256Bytes(message));
}

export async function hmacSha256Bytes(message: string, secret: string): Promise<Uint8Array> {
  const key = await importHmacKey(secret);
  const sig = await crypto.subtle.sign("HMAC", key, textEncoder.encode(message));
  return new Uint8Array(sig);
}

export async function hmacSha256Hex(message: string, secret: string): Promise<string> {
  return bytesToHex(await hmacSha256Bytes(message, secret));
}

export async function hmacSha256Base64Url(message: string, secret: string): Promise<string> {
  return base64UrlEncode(await hmacSha256Bytes(message, secret));
}

/**
 * مقارنة توقيع HMAC ثابتة الزمن عبر crypto.subtle.verify (ممنوع استخدام ===).
 */
export async function verifyHmacSha256Base64Url(
  message: string,
  signatureB64u: string,
  secret: string
): Promise<boolean> {
  const sigBytes = base64UrlDecodeToBytes(signatureB64u);
  if (!sigBytes || sigBytes.length !== 32) return false;
  try {
    const key = await importHmacKey(secret);
    return await crypto.subtle.verify("HMAC", key, sigBytes, textEncoder.encode(message));
  } catch {
    return false;
  }
}

export function randomHex(byteLength = 16): string {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return bytesToHex(bytes);
}

export function generateReferenceId(): string {
  const bytes = new Uint8Array(3);
  crypto.getRandomValues(bytes);
  const num = ((bytes[0] << 16) | (bytes[1] << 8) | bytes[2]) % 1_000_000;
  return `CMP-${String(num).padStart(6, "0")}`;
}

export type IpFamily = "ipv4" | "ipv6";

export interface NormalizedIp {
  prefix: string;
  family: IpFamily;
}

function expandIpv6To8Groups(ip: string): string[] | null {
  const lower = ip.toLowerCase();
  if (!lower.includes(":")) return null;

  const parts = lower.split("::");
  if (parts.length > 2) return null;

  const left = parts[0] ? parts[0].split(":").filter(Boolean) : [];
  const right = parts.length === 2 && parts[1] ? parts[1].split(":").filter(Boolean) : [];

  const missing = 8 - (left.length + right.length);
  if (missing < 0) return null;
  if (parts.length === 1 && missing !== 0) return null;

  const full = [...left, ...Array<string>(missing).fill("0"), ...right];
  if (full.length !== 8) return null;

  for (const g of full) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
  }
  return full.map((g) => g.padStart(4, "0"));
}

/**
 * تطبيع IP من CF-Connecting-IP:
 *  - تحويل IPv4-mapped IPv6 (::ffff:a.b.c.d) إلى IPv4 عادي.
 *  - توسيع IPv6 إلى 8 مجموعات وقطعه على بادئة /64.
 */
export function normalizeIp(rawIp: string | null | undefined): NormalizedIp {
  const ip = (rawIp || "").trim().toLowerCase();
  if (!ip || ip === "unknown") {
    return { prefix: "0.0.0.0", family: "ipv4" };
  }

  // IPv4-mapped IPv6: ::ffff:a.b.c.d
  const mappedMatch = ip.match(/^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/);
  if (mappedMatch) {
    return { prefix: mappedMatch[1], family: "ipv4" };
  }

  // IPv4 عادي
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(ip)) {
    return { prefix: ip, family: "ipv4" };
  }

  // IPv6 → توسيع ثم /64
  const groups = expandIpv6To8Groups(ip);
  if (groups) {
    return { prefix: `${groups.slice(0, 4).join(":")}::/64`, family: "ipv6" };
  }

  // fallback آمن
  return { prefix: ip.slice(0, 45), family: "ipv4" };
}

export interface SignedChallengePayload {
  t: number; // issued unix seconds
  d: number; // PoW difficulty (leading zero bits)
  n: string; // random nonce
  iph: string; // hashed IP prefix (truncated HMAC-SHA256)
}

export async function signChallenge(
  payload: SignedChallengePayload,
  secret: string
): Promise<string> {
  const encoded = base64UrlEncode(JSON.stringify(payload));
  const sig = await hmacSha256Base64Url(encoded, secret);
  return `${encoded}.${sig}`;
}

export async function verifyChallengeToken(
  token: string,
  secret: string
): Promise<SignedChallengePayload | null> {
  if (!token || typeof token !== "string") return null;
  const dotIdx = token.indexOf(".");
  if (dotIdx <= 0 || dotIdx !== token.lastIndexOf(".")) return null;

  const encoded = token.slice(0, dotIdx);
  const sig = token.slice(dotIdx + 1);
  const valid = await verifyHmacSha256Base64Url(encoded, sig, secret);
  if (!valid) return null;

  const decoded = base64UrlDecodeToString(encoded);
  if (!decoded) return null;

  try {
    const obj = JSON.parse(decoded) as Partial<SignedChallengePayload>;
    if (
      typeof obj.t !== "number" ||
      !Number.isFinite(obj.t) ||
      typeof obj.d !== "number" ||
      !Number.isInteger(obj.d) ||
      obj.d < 0 ||
      obj.d > 32 ||
      typeof obj.n !== "string" ||
      obj.n.length < 8 ||
      typeof obj.iph !== "string" ||
      obj.iph.length < 8
    ) {
      return null;
    }
    return { t: obj.t, d: obj.d, n: obj.n, iph: obj.iph };
  } catch {
    return null;
  }
}

export function parseCookie(cookieHeader: string | null, name: string): string | null {
  if (!cookieHeader) return null;
  const parts = cookieHeader.split(";");
  for (const part of parts) {
    const eq = part.indexOf("=");
    if (eq === -1) continue;
    const k = part.slice(0, eq).trim();
    if (k === name) {
      return part.slice(eq + 1).trim() || null;
    }
  }
  return null;
}

export async function signDeviceCookie(deviceId: string, secret: string): Promise<string> {
  const sig = await hmacSha256Base64Url(deviceId, secret);
  return `${deviceId}.${sig}`;
}

export async function verifyDeviceCookie(
  value: string | null,
  secret: string
): Promise<string | null> {
  if (!value) return null;
  const dot = value.indexOf(".");
  if (dot <= 0 || dot !== value.lastIndexOf(".")) return null;
  const deviceId = value.slice(0, dot);
  const sig = value.slice(dot + 1);
  const ok = await verifyHmacSha256Base64Url(deviceId, sig, secret);
  return ok ? deviceId : null;
}
