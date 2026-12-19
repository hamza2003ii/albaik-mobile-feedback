/**
 * Aegis-6 Cloudflare Worker — نقطة الدخول الرئيسية.
 * نقاط النهاية:
 *   - OPTIONS *
 *   - GET  /api/challenge
 *   - POST /api/submit
 *
 * ترتيب التنفيذ الصارم (من الأرخص للأغلى):
 *   المرحلة 0: البوابة الأولية (CORS + Origin + حجم الجسم)
 *   المرحلة 1: الفخاخ الساكنة (Honeypot + HMAC Challenge + الزمن)
 *   المرحلة 2: التحقق من النص والتطبيع العربي والإنتروبيا وSimHash
 *   المرحلة 3: تطبيع IP + Rate Limiting API المدمج (مجاني قبل KV/Turnstile)
 *   المرحلة 4: التحقق من لغز PoW (عملية SHA-256 واحدة)
 *   المرحلة 5: التحقق الخلفي من Cloudflare Turnstile
 *   المرحلة 6: Workers KV + Multi-Anchor + GCRA + SimHash LSH
 *   المرحلة 7: Log-Odds Sigmoid Fusion ومصفوفة القرار (+ SHADOW_MODE)
 *   المرحلة 8: كتابة <= 8 مفاتيح KV عبر ctx.waitUntil + Set-Cookie + تسليم لـ Web3Forms
 */

import { AEGIS_CONFIG, BRANCHES, DEPTS, SUCCESS_MESSAGE_AR } from "./config.ts";
import {
  generateReferenceId,
  hmacSha256Hex,
  normalizeIp,
  parseCookie,
  randomHex,
  sha256Bytes,
  sha256Hex,
  signChallenge,
  signDeviceCookie,
  verifyChallengeToken,
  verifyDeviceCookie
} from "./crypto.ts";
import {
  bigramUniqueness,
  computePowDifficulty,
  correlateAnchors,
  decayRisk,
  detectCookieChurn,
  evaluateGcra,
  evaluateRisk,
  hamming64,
  hasLeadingZeroBits,
  hasUrl,
  hex16ToSimhash,
  normalizeArabic,
  shannonEntropy,
  simhash64,
  simhashToHex16,
  splitLshBands4,
  type StoredAnchorRecord
} from "./aegis-core.ts";
import {
  commitAcceptedComplaint,
  mergeAnchorRecord,
  readPhase6State,
  safeKvGet,
  type KvLike
} from "./kv-store.ts";
import { verifyTurnstile } from "./turnstile.ts";
import { deliverToWeb3Forms } from "./delivery.ts";

export interface RateLimiterLike {
  limit(options: { key: string }): Promise<{ success: boolean }>;
}

export interface AegisEnv {
  AEGIS_KV?: KvLike;
  SUBMIT_LIMITER?: RateLimiterLike;

  // vars
  ALLOWED_ORIGINS?: string;
  ALLOWED_HOSTNAMES?: string;
  TURNSTILE_ENABLED?: string;
  SHADOW_MODE?: string;
  POW_MIN_DIFFICULTY?: string;
  POW_MAX_DIFFICULTY?: string;
  STRICT_IP_BINDING?: string;
  ALLOW_EMPTY_NOTES?: string;
  ALLOW_LOCALHOST?: string;

  // secrets
  FORM_HMAC_SECRET: string;
  HASH_SECRET: string;
  SIMHASH_SALT: string;
  TURNSTILE_SECRET_KEY?: string;
  WEB3FORMS_KEY: string;
}

export interface ExecutionContextLike {
  waitUntil(promise: Promise<unknown>): void;
}

interface SubmitPayload {
  website?: string; // Honeypot
  challenge?: string;
  pow_nonce?: string | number;
  content_hash?: string;
  cf_turnstile_response?: string;
  step_up?: boolean;

  branch?: string;
  dept?: string;
  emp?: string;
  rating?: number | string;
  notes?: string;
  cname?: string;
  cphone?: string;

  hw_hash?: string;
  sw_hash?: string;

  behavior?: {
    t_dwell?: number;
    iki_cv?: number;
    key_count?: number;
    paste_ratio?: number;
    webdriver?: boolean;
  };
}

export interface HandlerDeps {
  nowSec?: () => number;
  fetchImpl?: typeof fetch;
}

function parseBool(value: string | undefined, fallback: boolean): boolean {
  if (value === undefined || value === "") return fallback;
  return value.toLowerCase() === "true" || value === "1";
}

function parseIntOr(value: string | undefined, fallback: number): number {
  const n = Number.parseInt(value || "", 10);
  return Number.isFinite(n) ? n : fallback;
}

function parseCsvList(value: string | undefined): string[] {
  return (value || "")
    .split(",")
    .map((s) => s.trim().replace(/\/+$/, ""))
    .filter(Boolean);
}

function isLocalhostOrigin(origin: string): boolean {
  return /^https?:\/\/(?:localhost|127\.0\.0\.1)(?::\d+)?$/i.test(origin);
}

function isOriginAllowed(origin: string, allowedOrigins: string[], allowLocalhost: boolean): boolean {
  if (!origin) return false;
  const clean = origin.replace(/\/+$/, "");
  if (allowedOrigins.includes(clean)) return true;
  if (allowLocalhost && isLocalhostOrigin(clean)) return true;
  return false;
}

function extractRefererOrigin(referer: string | null): string {
  if (!referer) return "";
  try {
    return new URL(referer).origin;
  } catch {
    return "";
  }
}

function buildCorsHeaders(origin: string, allowed: boolean): Record<string, string> {
  if (!allowed || !origin) return { Vary: "Origin" };
  return {
    "Access-Control-Allow-Origin": origin,
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Accept",
    "Access-Control-Allow-Credentials": "true",
    "Access-Control-Max-Age": "86400",
    Vary: "Origin"
  };
}

function jsonResponse(
  body: Record<string, unknown>,
  status: number,
  extraHeaders: Record<string, string> = {}
): Response {
  const headers = new Headers({
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    ...extraHeaders
  });
  return new Response(JSON.stringify(body), { status, headers });
}

/**
 * استجابة نجاح مطابقة تماماً للحقيقية (تُستخدم للقبول الفعلي والإسقاط الصامت).
 */
function buildSuccessResponse(
  referenceId: string,
  extraHeaders: Record<string, string> = {},
  cookieHeader?: string
): Response {
  const headers = new Headers({
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    ...extraHeaders
  });
  if (cookieHeader) {
    headers.append("Set-Cookie", cookieHeader);
  }
  return new Response(
    JSON.stringify({
      ok: true,
      success: true,
      referenceId,
      message: SUCCESS_MESSAGE_AR
    }),
    { status: 200, headers }
  );
}

function makeDeviceCookieHeader(signedValue: string, isSecure: boolean): string {
  const parts = [
    `${AEGIS_CONFIG.DEVICE_COOKIE_NAME}=${signedValue}`,
    "HttpOnly",
    "SameSite=Lax",
    "Path=/",
    `Max-Age=${AEGIS_CONFIG.DEVICE_COOKIE_MAX_AGE}`
  ];
  if (isSecure) parts.push("Secure");
  return parts.join("; ");
}

async function issueNewChallenge(
  env: AegisEnv,
  netHash: string,
  nowSec: number,
  difficultyOverride?: number
): Promise<{ challenge: string; d: number; t: number }> {
  const dMin = parseIntOr(env.POW_MIN_DIFFICULTY, AEGIS_CONFIG.POW_MIN_DIFFICULTY);
  const dMax = parseIntOr(env.POW_MAX_DIFFICULTY, AEGIS_CONFIG.POW_MAX_DIFFICULTY);

  let difficulty = difficultyOverride;
  if (difficulty === undefined) {
    const netRecord = await safeKvGet<StoredAnchorRecord>(env.AEGIS_KV, `anc:${netHash}`, true);
    const decayed = netRecord ? decayRisk(netRecord.risk, netRecord.lastTs, nowSec) : 0;
    difficulty = computePowDifficulty(decayed, dMin, dMax, AEGIS_CONFIG.POW_ALPHA);
  } else {
    difficulty = Math.max(dMin, Math.min(dMax + 4, difficulty));
  }

  const nonce = randomHex(16);
  const iph = netHash.slice(0, 24);
  const challenge = await signChallenge({ t: nowSec, d: difficulty, n: nonce, iph }, env.FORM_HMAC_SECRET);
  return { challenge, d: difficulty, t: nowSec };
}

function cleanHexDigest(val: unknown): string {
  if (typeof val !== "string") return "";
  const clean = val.trim().toLowerCase();
  return /^[0-9a-f]{32,128}$/.test(clean) ? clean : "";
}

export async function handleAegisRequest(
  request: Request,
  env: AegisEnv,
  ctx: ExecutionContextLike,
  deps: HandlerDeps = {}
): Promise<Response> {
  const nowSec = deps.nowSec ? deps.nowSec() : Math.floor(Date.now() / 1000);
  const fetchImpl = deps.fetchImpl ?? fetch;

  const url = new URL(request.url);
  const path = url.pathname.replace(/\/+$/, "") || "/";
  const method = request.method.toUpperCase();

  const allowedOrigins = parseCsvList(env.ALLOWED_ORIGINS);
  const allowLocalhost = parseBool(env.ALLOW_LOCALHOST, false);
  const allowedHostnames = parseCsvList(env.ALLOWED_HOSTNAMES);
  const turnstileEnabled = parseBool(env.TURNSTILE_ENABLED, true);
  const shadowMode = parseBool(env.SHADOW_MODE, true);
  const strictIpBinding = parseBool(env.STRICT_IP_BINDING, false);
  const allowEmptyNotes = parseBool(env.ALLOW_EMPTY_NOTES, true);

  const reqOrigin = request.headers.get("Origin") || "";
  const refOrigin = extractRefererOrigin(request.headers.get("Referer"));
  const effectiveOrigin = reqOrigin || refOrigin;
  const originAllowed = isOriginAllowed(effectiveOrigin, allowedOrigins, allowLocalhost);
  const cors = buildCorsHeaders(effectiveOrigin, originAllowed);

  // =========================================================================
  // المرحلة 0: البوابة الأولية (صفر كلفة)
  // =========================================================================
  if (method === "OPTIONS") {
    if (effectiveOrigin && !originAllowed) {
      return new Response(null, { status: 403 });
    }
    return new Response(null, { status: 204, headers: cors });
  }

  const isChallengeRoute = method === "GET" && path === "/api/challenge";
  const isSubmitRoute = method === "POST" && path === "/api/submit";

  if (!isChallengeRoute && !isSubmitRoute) {
    return jsonResponse({ ok: false, success: false, message: "الطريقة أو المسار غير مسموح." }, 405, cors);
  }

  if (!originAllowed) {
    return jsonResponse({ ok: false, success: false, message: "تم رفض الطلب من هذا المصدر." }, 403, cors);
  }

  // استخراج وتطبيع IP (IPv4-mapped → IPv4، IPv6 → /64)
  const rawIp =
    request.headers.get("CF-Connecting-IP") ||
    (request.headers.get("X-Forwarded-For") || "").split(",")[0] ||
    "0.0.0.0";
  const normalizedIp = normalizeIp(rawIp);
  const netHash = await hmacSha256Hex(normalizedIp.prefix, env.HASH_SECRET);

  // مسار إصدار التحدي الموقّع GET /api/challenge
  if (isChallengeRoute) {
    const issued = await issueNewChallenge(env, netHash, nowSec);
    return jsonResponse(
      {
        ok: true,
        challenge: issued.challenge,
        t_issued: issued.t,
        d: issued.d
      },
      200,
      cors
    );
  }

  // التحقق من Content-Length وحجم الجسم (<= 16 KB)
  const contentLength = Number.parseInt(request.headers.get("Content-Length") || "0", 10);
  if (Number.isFinite(contentLength) && contentLength > AEGIS_CONFIG.MAX_BODY_BYTES) {
    return jsonResponse({ ok: false, success: false, message: "حجم الطلب أكبر من المسموح." }, 413, cors);
  }

  let rawBody: string;
  try {
    rawBody = await request.text();
  } catch {
    return jsonResponse({ ok: false, success: false, message: "تعذر قراءة البيانات." }, 400, cors);
  }

  if (new TextEncoder().encode(rawBody).byteLength > AEGIS_CONFIG.MAX_BODY_BYTES) {
    return jsonResponse({ ok: false, success: false, message: "حجم الطلب أكبر من المسموح." }, 413, cors);
  }

  let body: SubmitPayload;
  try {
    body = JSON.parse(rawBody) as SubmitPayload;
    if (!body || typeof body !== "object") throw new Error("not object");
  } catch {
    return jsonResponse({ ok: false, success: false, message: "بيانات JSON غير صالحة." }, 400, cors);
  }

  // =========================================================================
  // المرحلة 1: الفخاخ الساكنة وتوقيع التحدي (صفر كلفة KV / Turnstile)
  // =========================================================================
  if (typeof body.website === "string" && body.website.trim().length > 0) {
    const fakeRef = generateReferenceId();
    console.log(
      JSON.stringify({
        event: "shadow_drop",
        reason: "honeypot",
        ref: fakeRef,
        ipFamily: normalizedIp.family
      })
    );
    return buildSuccessResponse(fakeRef, cors);
  }

  const challengeToken = typeof body.challenge === "string" ? body.challenge.trim() : "";
  const verifiedChallenge = await verifyChallengeToken(challengeToken, env.FORM_HMAC_SECRET);
  if (!verifiedChallenge) {
    return jsonResponse(
      {
        ok: false,
        success: false,
        code: "CHALLENGE_INVALID",
        message: "انتهت صلاحية الجلسة أو تعذر التحقق. يرجى تحديث الصفحة والمحاولة مرة أخرى."
      },
      403,
      cors
    );
  }

  const challengeAge = nowSec - verifiedChallenge.t;
  if (challengeAge < 0 || challengeAge > AEGIS_CONFIG.FORM_MAX_AGE_SECONDS) {
    return jsonResponse(
      {
        ok: false,
        success: false,
        code: "CHALLENGE_EXPIRED",
        message: "انتهت صلاحية الصفحة. يرجى تحديث الصفحة والمحاولة مرة أخرى."
      },
      403,
      cors
    );
  }

  // التحقق من بادئة IP المرتبطة بالتحدي
  const expectedIph = netHash.slice(0, 24);
  const ipPrefixChanged = verifiedChallenge.iph !== expectedIph;
  if (ipPrefixChanged && strictIpBinding) {
    return jsonResponse(
      {
        ok: false,
        success: false,
        code: "CHALLENGE_IP_MISMATCH",
        message: "تغيّر اتصال الشبكة. يرجى تحديث الصفحة والمحاولة مرة أخرى."
      },
      403,
      cors
    );
  }

  // فحص أقل زمن إرسال (< 3 ثوانٍ) → استجابة نجاح وهمية صامتة بلا KV أو إرسال
  if (challengeAge < AEGIS_CONFIG.MIN_SUBMIT_SECONDS) {
    const fakeRef = generateReferenceId();
    console.log(
      JSON.stringify({
        event: "shadow_drop",
        reason: "too_fast",
        ageSec: challengeAge,
        ref: fakeRef,
        ipFamily: normalizedIp.family
      })
    );
    return buildSuccessResponse(fakeRef, cors);
  }

  // =========================================================================
  // المرحلة 2: التحقق من النص والتطبيع العربي والإنتروبيا (صفر كلفة KV)
  // =========================================================================
  const branchKey = typeof body.branch === "string" ? body.branch.trim() : "";
  const deptKey = typeof body.dept === "string" ? body.dept.trim() : "";
  const emp = typeof body.emp === "string" ? body.emp.trim() : "";
  const notes = typeof body.notes === "string" ? body.notes.trim() : "";
  const cname = typeof body.cname === "string" ? body.cname.trim() : "";
  const cphone = typeof body.cphone === "string" ? body.cphone.trim() : "";
  const rating = Number.parseInt(String(body.rating ?? ""), 10);

  if (!BRANCHES[branchKey] || !DEPTS[deptKey]) {
    return jsonResponse({ ok: false, success: false, message: "يرجى اختيار الفرع والقسم بشكل صحيح." }, 400, cors);
  }
  if (emp.length > 60 || (emp.length > 0 && emp.length < 2)) {
    return jsonResponse({ ok: false, success: false, message: "اكتب اسم الموظف بشكل صحيح." }, 400, cors);
  }
  if (!Number.isInteger(rating) || rating < 1 || rating > 5) {
    return jsonResponse({ ok: false, success: false, message: "اختر عدد النجوم من 1 إلى 5." }, 400, cors);
  }
  if (cphone && cphone.replace(/[^0-9]/g, "").length < 7) {
    return jsonResponse(
      { ok: false, success: false, message: "تأكد من كتابة رقم الهاتف بشكل صحيح أو اتركه فارغاً." },
      400,
      cors
    );
  }

  if (notes.length > AEGIS_CONFIG.MAX_LENGTH) {
    return jsonResponse({ ok: false, success: false, message: "نص الملاحظات طويل جداً." }, 400, cors);
  }
  if (!allowEmptyNotes && notes.length < AEGIS_CONFIG.MIN_LENGTH) {
    return jsonResponse(
      {
        ok: false,
        success: false,
        message: `يرجى كتابة ملاحظة لا تقل عن ${AEGIS_CONFIG.MIN_LENGTH} حرفاً.`
      },
      400,
      cors
    );
  }
  if (allowEmptyNotes && notes.length > 0 && notes.length < AEGIS_CONFIG.MIN_LENGTH) {
    // في الوضع المرن نسمح بنص قصير لكن لا نتركه يتجاوز حد الإرسال
    if (notes.length < 3) {
      return jsonResponse({ ok: false, success: false, message: "اكتب ملاحظة واضحة أو اترك الحقل فارغاً." }, 400, cors);
    }
  }

  const textForFingerprint = notes.length > 0 ? notes : `${branchKey} ${deptKey} ${emp} ${rating}`;
  const normalizedText = normalizeArabic(textForFingerprint);
  const contentHash = await sha256Hex(normalizedText);
  const fp = simhash64(normalizedText, env.SIMHASH_SALT, AEGIS_CONFIG.SHINGLE_SIZE);
  const fpHex16 = simhashToHex16(fp);
  const bandKeys = splitLshBands4(fp);

  const normalizedNotes = notes.length > 0 ? normalizeArabic(notes) : "";
  const notesLen = Array.from(normalizedNotes).length;
  const rawNotesLen = Array.from(notes).length;
  const entropyNorm = notesLen > 0 ? shannonEntropy(normalizedNotes) : 3.5;
  const entropyRaw = rawNotesLen > 0 ? shannonEntropy(notes) : 3.5;
  const bigramRatio = notesLen > 0 ? bigramUniqueness(normalizedNotes) : 1.0;

  const lowEntropy =
    (notesLen > AEGIS_CONFIG.LOW_ENTROPY_MIN_LEN && entropyNorm < AEGIS_CONFIG.LOW_ENTROPY_THRESHOLD) ||
    (rawNotesLen > AEGIS_CONFIG.LOW_ENTROPY_MIN_LEN && entropyRaw < AEGIS_CONFIG.LOW_ENTROPY_THRESHOLD);
  const lowBigramRatio =
    notesLen > AEGIS_CONFIG.LOW_BIGRAM_MIN_LEN && bigramRatio < AEGIS_CONFIG.LOW_BIGRAM_THRESHOLD;
  const containsUrl = hasUrl(notes);

  // =========================================================================
  // المرحلة 3: تطبيع IP + Rate Limiting API المدمج (مجاني قبل KV/Turnstile)
  // =========================================================================
  if (env.SUBMIT_LIMITER) {
    const rl = await env.SUBMIT_LIMITER.limit({ key: netHash });
    if (!rl.success) {
      return jsonResponse(
        {
          ok: false,
          success: false,
          code: "RATE_LIMITED",
          message: "تم إرسال عدة طلبات بسرعة. يرجى الانتظار دقيقة والمحاولة مرة أخرى."
        },
        429,
        { ...cors, "Retry-After": "60" }
      );
    }
  }

  // =========================================================================
  // المرحلة 4: التحقق من لغز PoW (عملية SHA-256 واحدة فقط)
  // =========================================================================
  const clientContentHash = cleanHexDigest(body.content_hash);
  const powNonce = body.pow_nonce !== undefined && body.pow_nonce !== null ? String(body.pow_nonce) : "";

  if (!clientContentHash || clientContentHash !== contentHash || !powNonce) {
    const next = await issueNewChallenge(env, netHash, nowSec, verifiedChallenge.d);
    return jsonResponse(
      {
        ok: false,
        success: false,
        code: "POW_INVALID",
        challenge: next.challenge,
        d: next.d,
        message: "تعذر إتمام التحقق الأمني، يرجى إعادة المحاولة."
      },
      422,
      cors
    );
  }

  const powDigest = await sha256Bytes(`${challengeToken}:${contentHash}:${powNonce}`);
  if (!hasLeadingZeroBits(powDigest, verifiedChallenge.d)) {
    const next = await issueNewChallenge(env, netHash, nowSec, verifiedChallenge.d);
    return jsonResponse(
      {
        ok: false,
        success: false,
        code: "POW_FAILED",
        challenge: next.challenge,
        d: next.d,
        message: "تعذر إتمام التحقق الأمني، يرجى إعادة المحاولة."
      },
      422,
      cors
    );
  }

  // =========================================================================
  // المرحلة 5: التحقق الخلفي من Cloudflare Turnstile
  // =========================================================================
  let turnstilePassed = false;
  if (turnstileEnabled) {
    if (!env.TURNSTILE_SECRET_KEY) {
      return jsonResponse(
        { ok: false, success: false, message: "إعدادات التحقق الأمني غير مكتملة." },
        500,
        cors
      );
    }
    const tsResult = await verifyTurnstile({
      token: body.cf_turnstile_response,
      secretKey: env.TURNSTILE_SECRET_KEY,
      remoteIp: normalizedIp.prefix,
      allowedHostnames: allowedHostnames,
      allowTestHostname: allowLocalhost,
      fetchImpl
    });
    if (!tsResult.ok) {
      return jsonResponse(
        {
          ok: false,
          success: false,
          code: "CHALLENGE_FAILED",
          reset_turnstile: true,
          message: "فشل التحقق الأمني. يرجى المحاولة مرة أخرى."
        },
        422,
        cors
      );
    }
    turnstilePassed = true;
  }

  // تحضير تجزئات المراسي بـ HMAC-SHA256
  const cookieRaw = parseCookie(request.headers.get("Cookie"), AEGIS_CONFIG.DEVICE_COOKIE_NAME);
  const existingDeviceId = await verifyDeviceCookie(cookieRaw, env.FORM_HMAC_SECRET);
  const deviceId = existingDeviceId || randomHex(16);
  const ckHash = await hmacSha256Hex(deviceId, env.HASH_SECRET);
  const existingCkHash = existingDeviceId ? ckHash : null;

  const hwRaw = cleanHexDigest(body.hw_hash) || "missing_hw";
  const swRaw = cleanHexDigest(body.sw_hash) || "missing_sw";
  const hwHash = await hmacSha256Hex(hwRaw, env.HASH_SECRET);
  const swHash = await hmacSha256Hex(swRaw, env.HASH_SECRET);
  const devHash = await hmacSha256Hex(`${hwHash}:${swHash}`, env.HASH_SECRET);
  const nonceHash = await hmacSha256Hex(verifiedChallenge.n, env.HASH_SECRET);

  // =========================================================================
  // المرحلة 6: Workers KV + Multi-Anchor + GCRA + SimHash LSH
  // =========================================================================
  const kvState = await readPhase6State(env.AEGIS_KV, {
    nonceHash,
    contentHash,
    bandKeys,
    netHash,
    devHash
  });

  // 1) منع إعادة استخدام التحدي/التوكن (يغلق ثغرة انتشار Turnstile)
  if (kvState.powUsed) {
    const fakeRef = generateReferenceId();
    console.log(
      JSON.stringify({ event: "shadow_drop", reason: "pow_replay", ref: fakeRef, ipFamily: normalizedIp.family })
    );
    return buildSuccessResponse(fakeRef, cors);
  }

  // 2) منع تكرار النص المطابق (يحمي أيضاً النصوص القصيرة < 35 حرفاً)
  if (kvState.exactDup) {
    return jsonResponse(
      {
        ok: false,
        success: false,
        code: "DUPLICATE",
        reset_turnstile: true,
        message: "تم استلام نفس هذه الملاحظة مؤخراً. يرجى عدم تكرار الإرسال."
      },
      409,
      cors
    );
  }

  // 3) فحص SimHash LSH Bands (مسافة Hamming <= 3 → silent drop؛ 4..10 → near hit)
  const lshCutoff = nowSec - AEGIS_CONFIG.SIMHASH_WINDOW_SECONDS;
  let simhashExactHit = false;
  let simhashNearHit = false;
  if (normalizedText.length >= AEGIS_CONFIG.SHORT_TEXT_SIMHASH_GUARD) {
    for (const band of kvState.lshBands) {
      for (const entry of band) {
        if (!entry || entry.t < lshCutoff) continue;
        const dist = hamming64(fp, hex16ToSimhash(entry.f));
        if (dist <= AEGIS_CONFIG.SIMHASH_EXACT_HAMMING) {
          simhashExactHit = true;
          break;
        }
        if (
          dist >= AEGIS_CONFIG.SIMHASH_NEAR_HAMMING_MIN &&
          dist <= AEGIS_CONFIG.SIMHASH_NEAR_HAMMING_MAX
        ) {
          simhashNearHit = true;
        }
      }
      if (simhashExactHit) break;
    }
  }

  if (simhashExactHit) {
    const fakeRef = generateReferenceId();
    console.log(
      JSON.stringify({
        event: "shadow_drop",
        reason: "simhash_duplicate",
        ref: fakeRef,
        ipFamily: normalizedIp.family
      })
    );
    return buildSuccessResponse(fakeRef, cors);
  }

  // 4) Multi-Anchor Correlation + Cookie-Churn Detection
  const currentAnchors = { ckHash: existingCkHash, hwHash, swHash, netHash };
  const anchorMatch = Math.max(
    correlateAnchors(currentAnchors, kvState.netAnchor),
    correlateAnchors(currentAnchors, kvState.devAnchor)
  );

  const cookieMissingWithDevMatch = !existingDeviceId && kvState.devAnchor !== null;
  const distinctCkCount = new Set([...(kvState.netAnchor?.cks || []), ckHash]).size;
  const cookieChurned = detectCookieChurn({
    ipFamily: normalizedIp.family,
    distinctCkCount,
    cookieMissingWithDevMatch
  });

  // 5) استخراج إشارات السلوك الصامت (ممنوع الحظر بسبب غياب حركة الماوس)
  const behavior = body.behavior || {};
  const dwellSec =
    typeof behavior.t_dwell === "number" && Number.isFinite(behavior.t_dwell)
      ? behavior.t_dwell / 1000
      : challengeAge;
  const fastDwell = dwellSec >= AEGIS_CONFIG.MIN_SUBMIT_SECONDS && dwellSec < AEGIS_CONFIG.FAST_DWELL_SECONDS;
  const roboticIki =
    typeof behavior.key_count === "number" &&
    behavior.key_count >= AEGIS_CONFIG.ROBOTIC_IKI_MIN_KEYS &&
    typeof behavior.iki_cv === "number" &&
    behavior.iki_cv >= 0 &&
    behavior.iki_cv < AEGIS_CONFIG.ROBOTIC_IKI_CV_THRESHOLD;
  const fullPaste =
    typeof behavior.paste_ratio === "number" &&
    behavior.paste_ratio > AEGIS_CONFIG.FULL_PASTE_RATIO_THRESHOLD &&
    notes.length >= 20;
  const webdriverFlag = behavior.webdriver === true;

  // =========================================================================
  // المرحلة 7: دمج الخطر اللوجستي (Log-Odds Sigmoid Fusion) ومصفوفة القرار
  // =========================================================================
  const riskEval = evaluateRisk({
    anchorMatch,
    cookieChurned,
    simhashNearHit,
    lowEntropy,
    lowBigramRatio,
    fastDwell,
    roboticIki,
    fullPaste,
    webdriverFlag,
    hasUrl: containsUrl,
    turnstilePassed,
    ipPrefixChanged,
    isStepUpRetry: body.step_up === true
  });

  // فحص GCRA على الجهاز والشبكة
  const devLimit = AEGIS_CONFIG.GCRA.DEV_LIMIT_HOUR;
  const devWindow = AEGIS_CONFIG.GCRA.DEV_WINDOW_SEC;
  const netLimit =
    normalizedIp.family === "ipv6" ? AEGIS_CONFIG.GCRA.IPV6_LIMIT_HOUR : AEGIS_CONFIG.GCRA.IPV4_LIMIT_HOUR;
  const netWindow =
    normalizedIp.family === "ipv6" ? AEGIS_CONFIG.GCRA.IPV6_WINDOW_SEC : AEGIS_CONFIG.GCRA.IPV4_WINDOW_SEC;

  const devGcra = evaluateGcra(kvState.devAnchor?.tat || 0, nowSec, devLimit, devWindow, riskEval.gcraCost);
  const netGcra = evaluateGcra(kvState.netAnchor?.tat || 0, nowSec, netLimit, netWindow, riskEval.gcraCost);

  if (!devGcra.allowed) {
    const mins = Math.max(1, Math.ceil(devGcra.retryAfter / 60));
    return jsonResponse(
      {
        ok: false,
        success: false,
        code: "RATE_LIMITED_DEVICE",
        reset_turnstile: true,
        message: `تم إرسال الحد الأقصى من التقييمات من هذا الجهاز. يرجى المحاولة بعد ${mins} دقيقة.`
      },
      429,
      { ...cors, "Retry-After": String(devGcra.retryAfter) }
    );
  }

  let shadowNote: string | undefined;
  if (!netGcra.allowed) {
    if (shadowMode && normalizedIp.family === "ipv4") {
      console.log(
        JSON.stringify({
          shadow: true,
          decision: "rate_limit_ipv4",
          prob: riskEval.probability,
          reasons: riskEval.reasons,
          ipFamily: normalizedIp.family,
          retryAfter: netGcra.retryAfter
        })
      );
      shadowNote = "ipv4_gcra";
    } else {
      const mins = Math.max(1, Math.ceil(netGcra.retryAfter / 60));
      return jsonResponse(
        {
          ok: false,
          success: false,
          code: "RATE_LIMITED_NETWORK",
          reset_turnstile: true,
          message: `وصلت هذه الشبكة للحد الأقصى مؤقتاً. يرجى المحاولة بعد ${mins} دقيقة.`
        },
        429,
        { ...cors, "Retry-After": String(netGcra.retryAfter) }
      );
    }
  }

  let finalDecision = riskEval.decision;
  if (shadowMode && (finalDecision === "step_up_pow" || finalDecision === "shadow_drop")) {
    console.log(
      JSON.stringify({
        shadow: true,
        decision: finalDecision,
        prob: riskEval.probability,
        reasons: riskEval.reasons,
        ipFamily: normalizedIp.family
      })
    );
    shadowNote = shadowNote || finalDecision;
    finalDecision = "deliver_flagged";
  }

  if (finalDecision === "step_up_pow") {
    const stepped = await issueNewChallenge(
      env,
      netHash,
      nowSec,
      verifiedChallenge.d + AEGIS_CONFIG.POW_STEP_UP_DELTA
    );
    return jsonResponse(
      {
        ok: false,
        success: false,
        code: "STEP_UP_POW",
        challenge: stepped.challenge,
        d: stepped.d,
        reset_turnstile: true,
        message: "جاري إتمام تحقق إضافي..."
      },
      428,
      cors
    );
  }

  if (finalDecision === "shadow_drop") {
    const fakeRef = generateReferenceId();
    console.log(
      JSON.stringify({
        event: "shadow_drop",
        reason: "logistic_risk",
        prob: riskEval.probability,
        reasons: riskEval.reasons,
        ref: fakeRef,
        ipFamily: normalizedIp.family
      })
    );
    return buildSuccessResponse(fakeRef, cors);
  }

  // =========================================================================
  // المرحلة 8: التسليم النهائي + كتابة <= 8 مفاتيح KV عبر ctx.waitUntil
  // =========================================================================
  const referenceId = generateReferenceId();
  const delivery = await deliverToWeb3Forms(
    {
      referenceId,
      branchKey,
      deptKey,
      emp,
      rating,
      notes,
      cname,
      cphone,
      flagged: !shadowMode && finalDecision === "deliver_flagged",
      riskProb: riskEval.probability,
      shadowNote: shadowMode ? shadowNote : undefined
    },
    env.WEB3FORMS_KEY,
    fetchImpl
  );

  if (!delivery.ok) {
    return jsonResponse(
      {
        ok: false,
        success: false,
        reset_turnstile: true,
        message: "تعذر الإرسال حالياً، تأكد من الاتصال وحاول مرة أخرى."
      },
      delivery.status,
      cors
    );
  }

  const decayedNetRisk = kvState.netAnchor
    ? decayRisk(kvState.netAnchor.risk, kvState.netAnchor.lastTs, nowSec)
    : 0;
  const decayedDevRisk = kvState.devAnchor
    ? decayRisk(kvState.devAnchor.risk, kvState.devAnchor.lastTs, nowSec)
    : 0;

  const netRecord = mergeAnchorRecord({
    existing: kvState.netAnchor,
    newTat: netGcra.nextTat,
    newRisk: decayedNetRisk + riskEval.probability,
    nowSec,
    ckHash,
    hwHash,
    swHash,
    netHash
  });
  const devRecord = mergeAnchorRecord({
    existing: kvState.devAnchor,
    newTat: devGcra.nextTat,
    newRisk: decayedDevRisk + riskEval.probability,
    nowSec,
    ckHash,
    hwHash,
    swHash,
    netHash
  });

  ctx.waitUntil(
    commitAcceptedComplaint(env.AEGIS_KV, {
      nonceHash,
      contentHash,
      bandKeys,
      fpHex16,
      lshBands: kvState.lshBands,
      netHash,
      devHash,
      netRecord,
      devRecord,
      nowSec
    })
  );

  const signedCookie = await signDeviceCookie(deviceId, env.FORM_HMAC_SECRET);
  const isSecure = url.protocol === "https:";
  const setCookie = makeDeviceCookieHeader(signedCookie, isSecure);

  return buildSuccessResponse(referenceId, cors, setCookie);
}

export default {
  async fetch(request: Request, env: AegisEnv, ctx: ExecutionContextLike): Promise<Response> {
    return handleAegisRequest(request, env, ctx);
  }
};
