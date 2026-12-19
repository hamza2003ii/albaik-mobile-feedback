/**
 * غلاف آمن لـ Cloudflare Workers KV يحترم:
 *  - أقل expirationTtl >= 60 ثانية
 *  - التقاط أخطاء 429/quota دون إسقاط الـ Worker
 *  - ضغط مصفوفات LSH (حد 20 عنصراً) وسجلات المراسي (حد 12 ckHash)
 *  - ميزانية الكتابة الصارمة: <= 8 كتابات لكل شكوى مقبولة فقط!
 */

import { AEGIS_CONFIG } from "./config.ts";
import type { StoredAnchorRecord } from "./aegis-core.ts";

export interface KvLike {
  get(key: string): Promise<string | null>;
  put(key: string, value: string, options?: { expirationTtl?: number }): Promise<void>;
}

export interface LshBandEntry {
  f: string; // 16-hex SimHash
  t: number; // unix seconds
}

function clampTtl(ttl: number): number {
  return Math.max(AEGIS_CONFIG.KV_TTL.MIN_TTL, Math.floor(ttl));
}

export async function safeKvGet<T = string>(
  kv: KvLike | undefined,
  key: string,
  parseJson = false
): Promise<T | null> {
  if (!kv) return null;
  try {
    const raw = await kv.get(key);
    if (raw === null) return null;
    if (!parseJson) return raw as unknown as T;
    return JSON.parse(raw) as T;
  } catch (err) {
    console.log(
      JSON.stringify({
        event: "kv_get_error",
        keyPrefix: key.split(":")[0],
        message: err instanceof Error ? err.message : "unknown"
      })
    );
    return null;
  }
}

export async function safeKvPut(
  kv: KvLike | undefined,
  key: string,
  value: string,
  expirationTtl: number
): Promise<boolean> {
  if (!kv) return false;
  try {
    await kv.put(key, value, { expirationTtl: clampTtl(expirationTtl) });
    return true;
  } catch (err) {
    console.log(
      JSON.stringify({
        event: "kv_put_error",
        keyPrefix: key.split(":")[0],
        message: err instanceof Error ? err.message : "unknown"
      })
    );
    return false;
  }
}

export interface Phase6ReadResult {
  powUsed: boolean;
  exactDup: boolean;
  lshBands: [LshBandEntry[], LshBandEntry[], LshBandEntry[], LshBandEntry[]];
  netAnchor: StoredAnchorRecord | null;
  devAnchor: StoredAnchorRecord | null;
}

/**
 * تنفيذ قراءات المرحلة 6 بالتوازي عبر Promise.all (8 قراءات فقط لكل طلب يجتاز 0–5).
 */
export async function readPhase6State(
  kv: KvLike | undefined,
  keys: {
    nonceHash: string;
    contentHash: string;
    bandKeys: [string, string, string, string];
    netHash: string;
    devHash: string;
  }
): Promise<Phase6ReadResult> {
  const [powRaw, dupRaw, b0, b1, b2, b3, netAnchor, devAnchor] = await Promise.all([
    safeKvGet<string>(kv, `pow:${keys.nonceHash}`, false),
    safeKvGet<string>(kv, `dup:${keys.contentHash}`, false),
    safeKvGet<LshBandEntry[]>(kv, `lsh:b0:${keys.bandKeys[0]}`, true),
    safeKvGet<LshBandEntry[]>(kv, `lsh:b1:${keys.bandKeys[1]}`, true),
    safeKvGet<LshBandEntry[]>(kv, `lsh:b2:${keys.bandKeys[2]}`, true),
    safeKvGet<LshBandEntry[]>(kv, `lsh:b3:${keys.bandKeys[3]}`, true),
    safeKvGet<StoredAnchorRecord>(kv, `anc:${keys.netHash}`, true),
    safeKvGet<StoredAnchorRecord>(kv, `dev:${keys.devHash}`, true)
  ]);

  return {
    powUsed: powRaw !== null,
    exactDup: dupRaw !== null,
    lshBands: [
      Array.isArray(b0) ? b0 : [],
      Array.isArray(b1) ? b1 : [],
      Array.isArray(b2) ? b2 : [],
      Array.isArray(b3) ? b3 : []
    ],
    netAnchor,
    devAnchor
  };
}

export function appendLshEntry(
  existing: LshBandEntry[],
  fpHex16: string,
  nowSec: number
): LshBandEntry[] {
  const cutoff = nowSec - AEGIS_CONFIG.SIMHASH_WINDOW_SECONDS;
  const fresh = existing.filter((e) => e && typeof e.f === "string" && e.t >= cutoff && e.f !== fpHex16);
  fresh.push({ f: fpHex16, t: nowSec });
  if (fresh.length > AEGIS_CONFIG.SIMHASH_MAX_BAND_ENTRIES) {
    return fresh.slice(fresh.length - AEGIS_CONFIG.SIMHASH_MAX_BAND_ENTRIES);
  }
  return fresh;
}

export function mergeAnchorRecord(params: {
  existing: StoredAnchorRecord | null;
  newTat: number;
  newRisk: number;
  nowSec: number;
  ckHash: string;
  hwHash: string;
  swHash: string;
  netHash: string;
}): StoredAnchorRecord {
  const existingCks = params.existing?.cks ? [...params.existing.cks] : [];
  if (params.ckHash && !existingCks.includes(params.ckHash)) {
    existingCks.push(params.ckHash);
  }
  const cks =
    existingCks.length > AEGIS_CONFIG.ANCHOR_MAX_CKS
      ? existingCks.slice(existingCks.length - AEGIS_CONFIG.ANCHOR_MAX_CKS)
      : existingCks;

  return {
    tat: params.newTat,
    risk: Number(Math.max(0, params.newRisk).toFixed(4)),
    lastTs: params.nowSec,
    cks,
    hw: params.hwHash,
    sw: params.swHash,
    net: params.netHash
  };
}

/**
 * المرحلة 8: كتابة 8 مفاتيح KV فقط كحد أقصى بعد قبول الشكوى.
 * (1,000 كتابة مجانية/يوم ÷ 8 = حتى 125 شكوى مقبولة يومياً)
 */
export async function commitAcceptedComplaint(
  kv: KvLike | undefined,
  params: {
    nonceHash: string;
    contentHash: string;
    bandKeys: [string, string, string, string];
    fpHex16: string;
    lshBands: [LshBandEntry[], LshBandEntry[], LshBandEntry[], LshBandEntry[]];
    netHash: string;
    devHash: string;
    netRecord: StoredAnchorRecord;
    devRecord: StoredAnchorRecord;
    nowSec: number;
  }
): Promise<number> {
  const ttl = AEGIS_CONFIG.KV_TTL;
  const writes: Array<Promise<boolean>> = [
    safeKvPut(kv, `pow:${params.nonceHash}`, "1", ttl.POW_USED),
    safeKvPut(kv, `dup:${params.contentHash}`, "1", ttl.EXACT_DUP),
    safeKvPut(
      kv,
      `lsh:b0:${params.bandKeys[0]}`,
      JSON.stringify(appendLshEntry(params.lshBands[0], params.fpHex16, params.nowSec)),
      ttl.LSH_BAND
    ),
    safeKvPut(
      kv,
      `lsh:b1:${params.bandKeys[1]}`,
      JSON.stringify(appendLshEntry(params.lshBands[1], params.fpHex16, params.nowSec)),
      ttl.LSH_BAND
    ),
    safeKvPut(
      kv,
      `lsh:b2:${params.bandKeys[2]}`,
      JSON.stringify(appendLshEntry(params.lshBands[2], params.fpHex16, params.nowSec)),
      ttl.LSH_BAND
    ),
    safeKvPut(
      kv,
      `lsh:b3:${params.bandKeys[3]}`,
      JSON.stringify(appendLshEntry(params.lshBands[3], params.fpHex16, params.nowSec)),
      ttl.LSH_BAND
    ),
    safeKvPut(kv, `anc:${params.netHash}`, JSON.stringify(params.netRecord), ttl.ANCHOR_NET),
    safeKvPut(kv, `dev:${params.devHash}`, JSON.stringify(params.devRecord), ttl.ANCHOR_DEV)
  ];

  const results = await Promise.all(writes);
  return results.filter(Boolean).length;
}
