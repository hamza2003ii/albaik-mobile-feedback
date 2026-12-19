/**
 * Aegis-6 — المحرك الخوارزمي النقي (صفر مكتبات خارجية، قابل لاختبار الوحدة بالكامل).
 */

import { AEGIS_CONFIG } from "./config.ts";
import type { IpFamily } from "./crypto.ts";

const FNV1A_64_OFFSET = 0xcbf29ce484222325n;
const FNV1A_64_PRIME = 0x100000001b3n;
const MASK_64 = 0xffffffffffffffffn;

/**
 * تطبيع النص العربي (المرحلة 2):
 * 1. NFKC
 * 2. إزالة التشكيل والتطويل والأحرف الصفرية
 * 3. توحيد إأآٱ -> ا، ى -> ي، ة -> ه، ؤ -> و، ئ -> ي
 * 4. استبدال جميع الأرقام (العربية/الهندية/الفارسية/الإنجليزية) بالرمز #
 * 5. حذف الإيموجي والترقيم، تحويل اللاتيني لصغير، تقليص تكرار الحرف (3+) إلى حرفين، ودمج المسافات
 */
export function normalizeArabic(input: string): string {
  if (!input) return "";

  let s = input.normalize("NFKC");

  // إزالة التشكيل والتطويل والأحرف الصفرية وعلامات الاتجاه
  s = s.replace(/[\u0610-\u061A\u064B-\u065F\u0670\u06D6-\u06ED\u0640]/g, "");
  s = s.replace(/[\u200B-\u200F\u202A-\u202E\u2060\uFEFF]/g, "");

  // توحيد الهمزات والألف المقصورة والتاء المربوطة
  s = s
    .replace(/[إأآٱ]/g, "ا")
    .replace(/ى/g, "ي")
    .replace(/ة/g, "ه")
    .replace(/ؤ/g, "و")
    .replace(/ئ/g, "ي");

  // استبدال الأرقام العربية والإنجليزية والفارسية بـ #
  s = s.replace(/[\u0660-\u0669\u06F0-\u06F9]|\p{N}/gu, "#");

  // تحويل اللاتينية لأحرف صغيرة
  s = s.toLowerCase();

  // حذف الإيموجي وعلامات الترقيم والرموز مع الإبقاء على الحروف و # والمسافات
  s = s.replace(/[^\p{L}#\s]/gu, " ");

  // تقليص تكرار أي حرف (3+) إلى حرفين (مع إبقاء رموز الأرقام # كما هي)
  s = s.replace(/(\p{L})\1{2,}/gu, "$1$1");

  // دمج المسافات الزائدة
  s = s.replace(/\s+/g, " ").trim();

  return s;
}

/**
 * كشف وجود روابط في النص.
 */
export function hasUrl(text: string): boolean {
  if (!text) return false;
  return /(?:https?:\/\/|www\.|[a-z0-9-]+\.(?:com|net|org|io|me|info|biz|co|app|dev|xyz|link|ly|gg|tk|ru|sa|ae|eg|jo|ps)(?:\/|\b))/i.test(
    text
  );
}

/**
 * salted FNV-1a 64-bit hash.
 */
export function fnv1a64Salted(token: string, salt: string): bigint {
  let hash = FNV1A_64_OFFSET;
  const combined = `${salt}\0${token}`;
  const encoder = new TextEncoder();
  const bytes = encoder.encode(combined);
  for (let i = 0; i < bytes.length; i++) {
    hash ^= BigInt(bytes[i]);
    hash = (hash * FNV1A_64_PRIME) & MASK_64;
  }
  return hash;
}

/**
 * 64-bit Charikar SimHash على overlapping character shingles (k=4)
 * بأوزان ln(1 + count) ودالة salted FNV-1a 64-bit.
 */
export function simhash64(
  normalizedText: string,
  salt: string,
  k: number = AEGIS_CONFIG.SHINGLE_SIZE
): bigint {
  const clean = normalizedText.trim();
  if (!clean) return 0n;

  const counts = new Map<string, number>();
  const chars = Array.from(clean);

  if (chars.length <= k) {
    counts.set(clean, 1);
  } else {
    for (let i = 0; i <= chars.length - k; i++) {
      const shingle = chars.slice(i, i + k).join("");
      counts.set(shingle, (counts.get(shingle) || 0) + 1);
    }
  }

  const weights = new Float64Array(64);
  for (const [shingle, count] of counts.entries()) {
    const w = Math.log(1 + count);
    const h = fnv1a64Salted(shingle, salt);
    for (let bit = 0; bit < 64; bit++) {
      if ((h & (1n << BigInt(bit))) !== 0n) {
        weights[bit] += w;
      } else {
        weights[bit] -= w;
      }
    }
  }

  let fingerprint = 0n;
  for (let bit = 0; bit < 64; bit++) {
    if (weights[bit] > 0) {
      fingerprint |= 1n << BigInt(bit);
    }
  }
  return fingerprint;
}

export function simhashToHex16(fp: bigint): string {
  return (fp & MASK_64).toString(16).padStart(16, "0");
}

export function hex16ToSimhash(hex: string): bigint {
  return BigInt(`0x${hex.padStart(16, "0")}`) & MASK_64;
}

/**
 * مسافة Hamming بين بصمتين 64-bit.
 */
export function hamming64(a: bigint, b: bigint): number {
  let x = (a ^ b) & MASK_64;
  let count = 0;
  while (x !== 0n) {
    x &= x - 1n;
    count++;
  }
  return count;
}

/**
 * تقسيم بصمة 64-bit إلى 4 أشرطة × 16 بت (LSH Banding).
 * بمبدأ برج الحمام: إذا كانت مسافة Hamming <= 3 فيُضمن تطابق شريط واحد على الأقل.
 */
export function splitLshBands4(fp: bigint): [string, string, string, string] {
  const v = fp & MASK_64;
  const b0 = ((v >> 48n) & 0xffffn).toString(16).padStart(4, "0");
  const b1 = ((v >> 32n) & 0xffffn).toString(16).padStart(4, "0");
  const b2 = ((v >> 16n) & 0xffffn).toString(16).padStart(4, "0");
  const b3 = (v & 0xffffn).toString(16).padStart(4, "0");
  return [b0, b1, b2, b3];
}

/**
 * Shannon Entropy: H = -Σ p log2(p)
 */
export function shannonEntropy(text: string): number {
  const chars = Array.from(text.replace(/\s+/g, ""));
  const len = chars.length;
  if (len === 0) return 0;

  const freq = new Map<string, number>();
  for (const ch of chars) {
    freq.set(ch, (freq.get(ch) || 0) + 1);
  }

  let entropy = 0;
  for (const count of freq.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

/**
 * Bigram Uniqueness: نسبة الثنائيات الفريدة من إجمالي الثنائيات.
 */
export function bigramUniqueness(text: string): number {
  const chars = Array.from(text.replace(/\s+/g, ""));
  if (chars.length < 2) return 1;

  const total = chars.length - 1;
  const seen = new Set<string>();
  for (let i = 0; i < total; i++) {
    seen.add(chars[i] + chars[i + 1]);
  }
  return seen.size / total;
}

/**
 * فحص أن digest البايتات يبدأ بعدد `difficulty` من الأصفار الثنائية.
 */
export function hasLeadingZeroBits(digest: Uint8Array, difficulty: number): boolean {
  if (difficulty <= 0) return true;
  const fullBytes = Math.floor(difficulty / 8);
  const remBits = difficulty % 8;

  if (fullBytes > digest.length) return false;
  for (let i = 0; i < fullBytes; i++) {
    if (digest[i] !== 0) return false;
  }
  if (remBits === 0) return true;

  const mask = (0xff << (8 - remBits)) & 0xff;
  return (digest[fullBytes] & mask) === 0;
}

/**
 * حساب الصعوبة التكيّفية لـ PoW:
 *   d = Math.min(dMax, dMin + Math.floor(alpha * Math.max(0, decayedRisk)))
 */
export function computePowDifficulty(
  decayedRisk: number,
  dMin: number = AEGIS_CONFIG.POW_MIN_DIFFICULTY,
  dMax: number = AEGIS_CONFIG.POW_MAX_DIFFICULTY,
  alpha: number = AEGIS_CONFIG.POW_ALPHA
): number {
  const computed = dMin + Math.floor(alpha * Math.max(0, decayedRisk));
  return Math.max(dMin, Math.min(dMax, computed));
}

/**
 * تلاشي الخطر الأسّي (نصف عمر = ساعة واحدة افتراضياً).
 */
export function decayRisk(
  risk: number,
  lastTs: number,
  nowSec: number,
  halfLifeSec: number = AEGIS_CONFIG.RISK_HALF_LIFE_SEC
): number {
  if (risk <= 0) return 0;
  const elapsed = Math.max(0, nowSec - lastTs);
  return risk * Math.exp(-(Math.LN2 / halfLifeSec) * elapsed);
}

export interface GcraResult {
  allowed: boolean;
  nextTat: number;
  retryAfter: number;
}

/**
 * خوارزمية GCRA (Generic Cell Rate Algorithm):
 *  - T = windowSec / limit
 *  - tau = windowSec (يسمح بـ limit طلبات متتالية قبل الرفض)
 *  - nextTat = Math.max(tat, nowSec) + cost * T
 *  - المسموح: nextTat <= nowSec + tau
 */
export function evaluateGcra(
  tat: number,
  nowSec: number,
  limit: number,
  windowSec: number,
  cost = 1
): GcraResult {
  const safeLimit = Math.max(1, limit);
  const T = windowSec / safeLimit;
  const tau = windowSec;
  const base = Math.max(Number.isFinite(tat) ? tat : 0, nowSec);
  const nextTat = base + Math.max(1, cost) * T;

  if (nextTat <= nowSec + tau) {
    return { allowed: true, nextTat, retryAfter: 0 };
  }

  const retryAfter = Math.max(1, Math.ceil(nextTat - (nowSec + tau)));
  return { allowed: false, nextTat: tat, retryAfter };
}

export interface AnchorSet {
  ckHash: string | null;
  hwHash: string;
  swHash: string;
  netHash: string;
}

export interface StoredAnchorRecord {
  tat: number;
  risk: number;
  lastTs: number;
  cks: string[];
  hw?: string;
  sw?: string;
  net?: string;
}

/**
 * Multi-Anchor Correlation:
 *   M(u, v) = 0.25*ck + 0.30*hw + 0.25*sw + 0.20*net
 */
export function correlateAnchors(
  current: AnchorSet,
  stored: StoredAnchorRecord | null
): number {
  if (!stored) return 0;
  const w = AEGIS_CONFIG.ANCHOR_WEIGHTS;
  let score = 0;

  if (current.ckHash && stored.cks && stored.cks.includes(current.ckHash)) {
    score += w.ck;
  }
  if (current.hwHash && stored.hw && current.hwHash === stored.hw) {
    score += w.hw;
  }
  if (current.swHash && stored.sw && current.swHash === stored.sw) {
    score += w.sw;
  }
  if (current.netHash && stored.net && current.netHash === stored.net) {
    score += w.net;
  }

  return Math.min(1, Number(score.toFixed(4)));
}

/**
 * كشف تدوير الكوكيز (Cookie-Churn Detection).
 */
export function detectCookieChurn(params: {
  ipFamily: IpFamily;
  distinctCkCount: number;
  cookieMissingWithDevMatch: boolean;
}): boolean {
  const maxAllowed =
    params.ipFamily === "ipv6"
      ? AEGIS_CONFIG.COOKIE_CHURN_IPV6_MAX
      : AEGIS_CONFIG.COOKIE_CHURN_IPV4_MAX;
  return params.cookieMissingWithDevMatch || params.distinctCkCount > maxAllowed;
}

export interface RiskFeatures {
  anchorMatch: number; // 0..1
  cookieChurned: boolean;
  simhashNearHit: boolean;
  lowEntropy: boolean;
  lowBigramRatio: boolean;
  fastDwell: boolean; // 3s <= dwell < 4.5s
  roboticIki: boolean; // iki_cv < 0.12 with key_count >= 10
  fullPaste: boolean; // paste_ratio > 0.90
  webdriverFlag: boolean;
  hasUrl: boolean;
  turnstilePassed: boolean;
  ipPrefixChanged?: boolean;
  isStepUpRetry?: boolean;
}

export type AegisDecision = "allow" | "step_up_pow" | "deliver_flagged" | "shadow_drop";

export interface RiskEvaluation {
  logit: number;
  probability: number;
  decision: AegisDecision;
  gcraCost: number;
  reasons: string[];
}

/**
 * دمج الخطر اللوجستي (Log-Odds Sigmoid Fusion) ومصفوفة القرار (المرحلة 7).
 */
export function evaluateRisk(features: RiskFeatures): RiskEvaluation {
  const w = AEGIS_CONFIG.RISK_WEIGHTS;
  const reasons: string[] = [];

  let z = w.BIAS;

  if (features.anchorMatch > 0) {
    z += features.anchorMatch * w.ANCHOR_MATCH;
    reasons.push(`anchor:${features.anchorMatch.toFixed(2)}`);
  }
  if (features.cookieChurned) {
    z += w.COOKIE_CHURNED;
    reasons.push("cookie_churned");
  }
  if (features.simhashNearHit) {
    z += w.SIMHASH_NEAR_HIT;
    reasons.push("simhash_near_hit");
  }
  if (features.lowEntropy) {
    z += w.LOW_ENTROPY;
    reasons.push("low_entropy");
  }
  if (features.lowBigramRatio) {
    z += w.LOW_BIGRAM_RATIO;
    reasons.push("low_bigram_ratio");
  }
  if (features.fastDwell) {
    z += w.FAST_DWELL;
    reasons.push("fast_dwell");
  }
  if (features.roboticIki) {
    z += w.ROBOTIC_IKI;
    reasons.push("robotic_iki");
  }
  if (features.fullPaste) {
    z += w.FULL_PASTE;
    reasons.push("full_paste");
  }
  if (features.webdriverFlag) {
    z += w.WEBDRIVER_FLAG;
    reasons.push("webdriver");
  }
  if (features.hasUrl) {
    z += w.HAS_URL;
    reasons.push("has_url");
  }
  if (features.ipPrefixChanged) {
    z += w.IP_PREFIX_CHANGED;
    reasons.push("ip_prefix_changed");
  }
  if (features.turnstilePassed) {
    z += w.TURNSTILE_PASSED;
  }

  const clampedZ = Math.max(-20, Math.min(20, z));
  const probability = 1 / (1 + Math.exp(-clampedZ));

  const t = AEGIS_CONFIG.DECISION_THRESHOLDS;
  let decision: AegisDecision;
  let gcraCost = 1;

  if (probability < t.ALLOW_MAX) {
    decision = "allow";
  } else if (probability < t.STEP_UP_MAX) {
    decision = features.isStepUpRetry ? "deliver_flagged" : "step_up_pow";
    if (decision === "deliver_flagged") gcraCost = 2;
  } else if (probability < t.FLAGGED_MAX) {
    decision = "deliver_flagged";
    gcraCost = 2;
  } else {
    decision = "shadow_drop";
  }

  return {
    logit: Number(z.toFixed(4)),
    probability: Number(probability.toFixed(4)),
    decision,
    gcraCost,
    reasons
  };
}
