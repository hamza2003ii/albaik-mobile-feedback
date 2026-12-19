import assert from "node:assert/strict";
import { test } from "node:test";
import { handleAegisRequest, type AegisEnv, type ExecutionContextLike } from "../src/index.ts";
import { hasLeadingZeroBits, normalizeArabic } from "../src/aegis-core.ts";
import { sha256Bytes, sha256Hex } from "../src/crypto.ts";
import type { KvLike } from "../src/kv-store.ts";

class MockKv implements KvLike {
  store = new Map<string, string>();
  reads = 0;
  writes = 0;
  ttls: number[] = [];

  async get(key: string): Promise<string | null> {
    this.reads++;
    return this.store.has(key) ? this.store.get(key)! : null;
  }

  async put(key: string, value: string, options?: { expirationTtl?: number }): Promise<void> {
    this.writes++;
    if (options?.expirationTtl !== undefined) {
      assert.ok(options.expirationTtl >= 60, `TTL must be >= 60, got ${options.expirationTtl}`);
      this.ttls.push(options.expirationTtl);
    }
    this.store.set(key, value);
  }
}

function makeCtx(): { ctx: ExecutionContextLike; flush: () => Promise<void> } {
  const pending: Promise<unknown>[] = [];
  return {
    ctx: { waitUntil: (p) => pending.push(p) },
    flush: async () => {
      await Promise.all(pending);
    }
  };
}

function makeEnv(kv: KvLike, overrides: Partial<AegisEnv> = {}): AegisEnv {
  return {
    AEGIS_KV: kv,
    SUBMIT_LIMITER: { limit: async () => ({ success: true }) },
    ALLOWED_ORIGINS: "https://hamza2003ii.github.io",
    ALLOWED_HOSTNAMES: "hamza2003ii.github.io",
    TURNSTILE_ENABLED: "true",
    SHADOW_MODE: "false",
    POW_MIN_DIFFICULTY: "8",
    POW_MAX_DIFFICULTY: "18",
    STRICT_IP_BINDING: "false",
    ALLOW_EMPTY_NOTES: "true",
    ALLOW_LOCALHOST: "true",
    FORM_HMAC_SECRET: "unit-test-hmac-secret-1234567890",
    HASH_SECRET: "unit-test-hash-secret-1234567890",
    SIMHASH_SALT: "unit-test-simhash-salt",
    TURNSTILE_SECRET_KEY: "1x0000000000000000000000000000000AA",
    WEB3FORMS_KEY: "test-web3forms-key",
    ...overrides
  };
}

async function solvePowNode(challenge: string, contentHash: string, difficulty: number): Promise<number> {
  for (let nonce = 0; nonce < 500_000; nonce++) {
    const digest = await sha256Bytes(`${challenge}:${contentHash}:${nonce}`);
    if (hasLeadingZeroBits(digest, difficulty)) return nonce;
  }
  throw new Error("PoW not solved");
}

function makeMockFetch(deliveries: unknown[]) {
  return (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === "string" ? input : input.toString();
    if (url.includes("challenges.cloudflare.com/turnstile/v0/siteverify")) {
      return new Response(JSON.stringify({ success: true, hostname: "example.com" }), {
        status: 200,
        headers: { "Content-Type": "application/json" }
      });
    }
    if (url.includes("api.web3forms.com/submit")) {
      deliveries.push(init?.body ? JSON.parse(String(init.body)) : {});
      return new Response(JSON.stringify({ success: true }), {
        status: 200,
        headers: { "Content-Type": "application/json" }
      });
    }
    return new Response("not found", { status: 404 });
  }) as typeof fetch;
}

test("إرسال بشري طبيعي ينجح ويستهلك <= 8 كتابات KV", async () => {
  const kv = new MockKv();
  const env = makeEnv(kv);
  const deliveries: unknown[] = [];
  const fetchImpl = makeMockFetch(deliveries);
  const baseNow = 1_700_000_000;

  const chCtx = makeCtx();
  const chRes = await handleAegisRequest(
    new Request("https://worker.test/api/challenge", {
      method: "GET",
      headers: { Origin: "https://hamza2003ii.github.io", "CF-Connecting-IP": "198.51.100.10" }
    }),
    env,
    chCtx.ctx,
    { nowSec: () => baseNow, fetchImpl }
  );
  assert.equal(chRes.status, 200);
  const chData = (await chRes.json()) as { challenge: string; d: number };

  const notes = "تأخر تسليم جهازي في فرع دوار الثقافة يومين عن الموعد المحدد وأرجو المتابعة.";
  const contentHash = await sha256Hex(normalizeArabic(notes));
  const nonce = await solvePowNode(chData.challenge, contentHash, chData.d);

  const subCtx = makeCtx();
  const subRes = await handleAegisRequest(
    new Request("https://worker.test/api/submit", {
      method: "POST",
      headers: {
        Origin: "https://hamza2003ii.github.io",
        "Content-Type": "application/json",
        "CF-Connecting-IP": "198.51.100.10"
      },
      body: JSON.stringify({
        branch: "thaqafa",
        dept: "maintenance",
        emp: "أحمد",
        rating: 4,
        notes,
        cname: "خالد",
        cphone: "0791234567",
        challenge: chData.challenge,
        pow_nonce: nonce,
        content_hash: contentHash,
        cf_turnstile_response: "XXXX.DUMMY.TOKEN.XXXX",
        hw_hash: "a".repeat(64),
        sw_hash: "b".repeat(64),
        behavior: { t_dwell: 12000, iki_cv: 0.45, key_count: 42, paste_ratio: 0, webdriver: false }
      })
    }),
    env,
    subCtx.ctx,
    { nowSec: () => baseNow + 10, fetchImpl }
  );
  await subCtx.flush();

  assert.equal(subRes.status, 200);
  const body = (await subRes.json()) as { ok: boolean; success: boolean; referenceId: string };
  assert.equal(body.ok, true);
  assert.equal(body.success, true);
  assert.match(body.referenceId, /^CMP-\d{6}$/);
  assert.equal(deliveries.length, 1);
  assert.ok(kv.writes <= 8, `Expected <= 8 KV writes, got ${kv.writes}`);
  assert.ok(subRes.headers.get("Set-Cookie")?.includes("aegis_did="));
});

test("Honeypot وإرسال بأقل من 3 ثوانٍ => نجاح وهمي، 0 تسليم، 0 كتابة KV", async () => {
  const kv = new MockKv();
  const env = makeEnv(kv);
  const deliveries: unknown[] = [];
  const fetchImpl = makeMockFetch(deliveries);
  const baseNow = 1_700_000_000;

  // Honeypot
  const hpCtx = makeCtx();
  const hpRes = await handleAegisRequest(
    new Request("https://worker.test/api/submit", {
      method: "POST",
      headers: {
        Origin: "https://hamza2003ii.github.io",
        "Content-Type": "application/json",
        "CF-Connecting-IP": "198.51.100.20"
      },
      body: JSON.stringify({ website: "http://bot.spam", branch: "thaqafa", dept: "sales" })
    }),
    env,
    hpCtx.ctx,
    { nowSec: () => baseNow, fetchImpl }
  );
  await hpCtx.flush();
  assert.equal(hpRes.status, 200);
  const hpData = (await hpRes.json()) as { referenceId: string };
  assert.match(hpData.referenceId, /^CMP-\d{6}$/);
  assert.equal(deliveries.length, 0);
  assert.equal(kv.writes, 0);

  // Too fast (< 3s)
  const chCtx = makeCtx();
  const chRes = await handleAegisRequest(
    new Request("https://worker.test/api/challenge", {
      method: "GET",
      headers: { Origin: "https://hamza2003ii.github.io", "CF-Connecting-IP": "198.51.100.21" }
    }),
    env,
    chCtx.ctx,
    { nowSec: () => baseNow, fetchImpl }
  );
  const chData = (await chRes.json()) as { challenge: string };

  const fastCtx = makeCtx();
  const fastRes = await handleAegisRequest(
    new Request("https://worker.test/api/submit", {
      method: "POST",
      headers: {
        Origin: "https://hamza2003ii.github.io",
        "Content-Type": "application/json",
        "CF-Connecting-IP": "198.51.100.21"
      },
      body: JSON.stringify({
        challenge: chData.challenge,
        branch: "thaqafa",
        dept: "sales",
        emp: "سالم",
        rating: 5
      })
    }),
    env,
    fastCtx.ctx,
    { nowSec: () => baseNow + 1, fetchImpl }
  );
  await fastCtx.flush();
  assert.equal(fastRes.status, 200);
  assert.equal(deliveries.length, 0);
  assert.equal(kv.writes, 0);
});

test("طلب POST مباشر بدون تحدٍّ موقّع => يرفض بـ 403", async () => {
  const kv = new MockKv();
  const env = makeEnv(kv);
  const ctx = makeCtx();
  const res = await handleAegisRequest(
    new Request("https://worker.test/api/submit", {
      method: "POST",
      headers: {
        Origin: "https://hamza2003ii.github.io",
        "Content-Type": "application/json",
        "CF-Connecting-IP": "198.51.100.30"
      },
      body: JSON.stringify({
        branch: "thaqafa",
        dept: "sales",
        emp: "علي",
        rating: 5,
        notes: "اختبار طلب مباشر بدون توقيع التحدي"
      })
    }),
    env,
    ctx.ctx
  );
  assert.equal(res.status, 403);
  assert.equal(kv.writes, 0);
});

test("إرسال شكوى ثانية بعد تغيير همزات/تشكيل/إيموجي/أرقام => SimHash يلتقطها ويسقطها بصمت", async () => {
  const kv = new MockKv();
  const env = makeEnv(kv);
  const deliveries: unknown[] = [];
  const fetchImpl = makeMockFetch(deliveries);
  const baseNow = 1_700_000_000;

  async function sendOne(ip: string, notes: string, hw: string, sw: string, offsetSec: number) {
    const chCtx = makeCtx();
    const chRes = await handleAegisRequest(
      new Request("https://worker.test/api/challenge", {
        method: "GET",
        headers: { Origin: "https://hamza2003ii.github.io", "CF-Connecting-IP": ip }
      }),
      env,
      chCtx.ctx,
      { nowSec: () => baseNow + offsetSec, fetchImpl }
    );
    const chData = (await chRes.json()) as { challenge: string; d: number };
    const contentHash = await sha256Hex(normalizeArabic(notes));
    const nonce = await solvePowNode(chData.challenge, contentHash, chData.d);
    const sCtx = makeCtx();
    const res = await handleAegisRequest(
      new Request("https://worker.test/api/submit", {
        method: "POST",
        headers: {
          Origin: "https://hamza2003ii.github.io",
          "Content-Type": "application/json",
          "CF-Connecting-IP": ip
        },
        body: JSON.stringify({
          branch: "thaqafa",
          dept: "maintenance",
          emp: "أحمد",
          rating: 1,
          notes,
          challenge: chData.challenge,
          pow_nonce: nonce,
          content_hash: contentHash,
          cf_turnstile_response: "XXXX.DUMMY.TOKEN.XXXX",
          hw_hash: hw,
          sw_hash: sw,
          behavior: { t_dwell: 12000, iki_cv: 0.4, key_count: 35, paste_ratio: 0, webdriver: false }
        })
      }),
      env,
      sCtx.ctx,
      { nowSec: () => baseNow + offsetSec + 10, fetchImpl }
    );
    await sCtx.flush();
    return res;
  }

  const r1 = await sendOne(
    "198.51.100.40",
    "الخدمة سيئة جداً وتأخر تسليم جهازي رقم 12345 لمدة أسبوع كامل!",
    "1".repeat(64),
    "2".repeat(64),
    0
  );
  assert.equal(r1.status, 200);
  assert.equal(deliveries.length, 1);

  // شكوى مكررة بعد تغيير همزات/تشكيل/إيموجي/أرقام (بجهاز وشبكة مختلفين)
  const r2 = await sendOne(
    "198.51.100.41",
    "الخدمه سييئه جدا وتاخر تسليم جهازي رقم ٩٨٧٦٥ لمده اسبوع كامل!! 😡",
    "3".repeat(64),
    "4".repeat(64),
    30
  );
  // تُكتشف كـ exact dup بعد التطبيع العربي أو SimHash <= 3 ولا تُرسل
  assert.ok(r2.status === 409 || r2.status === 200);
  assert.equal(deliveries.length, 1);
});

async function submitFullFlow(params: {
  kv: MockKv;
  env: AegisEnv;
  ip: string;
  notes: string;
  hw: string;
  sw: string;
  cookie?: string;
  behavior?: Record<string, unknown>;
  nowSec: number;
  fetchImpl: typeof fetch;
  stepUp?: boolean;
  challengeOverride?: string;
  nonceOverride?: number;
  difficultyOverride?: number;
}) {
  let challenge = params.challengeOverride;
  let d = params.difficultyOverride ?? 8;

  if (!challenge) {
    const chCtx = makeCtx();
    const chRes = await handleAegisRequest(
      new Request("https://worker.test/api/challenge", {
        method: "GET",
        headers: { Origin: "https://hamza2003ii.github.io", "CF-Connecting-IP": params.ip }
      }),
      params.env,
      chCtx.ctx,
      { nowSec: () => params.nowSec, fetchImpl: params.fetchImpl }
    );
    const chData = (await chRes.json()) as { challenge: string; d: number };
    challenge = chData.challenge;
    d = params.difficultyOverride ?? chData.d;
  }

  const textForHash =
    params.notes.trim().length > 0 ? params.notes.trim() : "thaqafa maintenance أحمد 4";
  const contentHash = await sha256Hex(normalizeArabic(textForHash));
  const nonce =
    params.nonceOverride !== undefined
      ? params.nonceOverride
      : await solvePowNode(challenge, contentHash, d);

  const headers: Record<string, string> = {
    Origin: "https://hamza2003ii.github.io",
    "Content-Type": "application/json",
    "CF-Connecting-IP": params.ip
  };
  if (params.cookie) headers.Cookie = params.cookie;

  const subCtx = makeCtx();
  const res = await handleAegisRequest(
    new Request("https://worker.test/api/submit", {
      method: "POST",
      headers,
      body: JSON.stringify({
        branch: "thaqafa",
        dept: "maintenance",
        emp: "أحمد",
        rating: 4,
        notes: params.notes,
        challenge,
        pow_nonce: nonce,
        content_hash: contentHash,
        cf_turnstile_response: "XXXX.DUMMY.TOKEN.XXXX",
        step_up: params.stepUp === true,
        hw_hash: params.hw,
        sw_hash: params.sw,
        behavior: params.behavior || {
          t_dwell: 12000,
          iki_cv: 0.45,
          key_count: 40,
          paste_ratio: 0,
          webdriver: false
        }
      })
    }),
    params.env,
    subCtx.ctx,
    { nowSec: () => params.nowSec + 10, fetchImpl: params.fetchImpl }
  );
  await subCtx.flush();
  return { res, challenge, nonce, contentHash, d };
}

test("حذف الكوكيز / Incognito وتغيير IP من نفس الجهاز => يُكشف بـ devHash ويُقيّد بـ GCRA (429)", async () => {
  const kv = new MockKv();
  const env = makeEnv(kv);
  const deliveries: unknown[] = [];
  const fetchImpl = makeMockFetch(deliveries);
  const baseNow = 1_700_000_000;
  const hw = "a".repeat(64);
  const sw = "b".repeat(64);

  // محاولة 1 (طبيعية)
  const r1 = await submitFullFlow({
    kv,
    env,
    ip: "198.51.100.50",
    notes: "الشكوى الأولى تتعلق بتأخر الصيانة في فرع دوار الثقافة منذ الصباح.",
    hw,
    sw,
    nowSec: baseNow,
    fetchImpl
  });
  assert.equal(r1.res.status, 200);

  // محاولة 2 (حذف الكوكيز + تغيير IP إلى شبكة أخرى بنفس الجهاز)
  const r2 = await submitFullFlow({
    kv,
    env,
    ip: "203.0.113.77",
    notes: "ملاحظة ثانية مختلفة تماماً بخصوص التعامل الممتاز من موظف المبيعات.",
    hw,
    sw,
    nowSec: baseNow + 20,
    fetchImpl
  });
  assert.equal(r2.res.status, 200);

  // محاولة 3 (حذف الكوكيز + IP ثالث بنفس الجهاز) => مرفوضة بـ 429 RATE_LIMITED_DEVICE
  const r3 = await submitFullFlow({
    kv,
    env,
    ip: "203.0.113.88",
    notes: "ملاحظة ثالثة من نفس الجهاز بعد حذف الكوكيز وتبديل عنوان الشبكة بالكامل.",
    hw,
    sw,
    nowSec: baseNow + 40,
    fetchImpl
  });
  assert.equal(r3.res.status, 429);
  const data3 = (await r3.res.json()) as { code: string };
  assert.equal(data3.code, "RATE_LIMITED_DEVICE");
  assert.equal(deliveries.length, 2);
});

test("إعادة استخدام تحدي PoW (Replay Attack) => إسقاط صامت و0 تسليم", async () => {
  const kv = new MockKv();
  const env = makeEnv(kv);
  const deliveries: unknown[] = [];
  const fetchImpl = makeMockFetch(deliveries);
  const baseNow = 1_700_000_000;

  const r1 = await submitFullFlow({
    kv,
    env,
    ip: "198.51.100.60",
    notes: "شكوى أصلية أولى لاختبار منع إعادة استخدام التحدي الموقّع.",
    hw: "c".repeat(64),
    sw: "d".repeat(64),
    nowSec: baseNow,
    fetchImpl
  });
  assert.equal(r1.res.status, 200);
  const writesAfterFirst = kv.writes;

  // إعادة إرسال نفس challenge مع نص مختلف وحل PoW صالح => يُكتشف في pow:{nonceHash} كـ replay
  const r2 = await submitFullFlow({
    kv,
    env,
    ip: "198.51.100.60",
    notes: "شكوى ثانية مختلفة تحاول إعادة استخدام نفس التحدي والتوكن.",
    hw: "e".repeat(64),
    sw: "f".repeat(64),
    nowSec: baseNow + 15,
    fetchImpl,
    challengeOverride: r1.challenge
  });
  assert.equal(r2.res.status, 200);
  assert.equal(deliveries.length, 1);
  assert.equal(kv.writes, writesAfterFirst);
});

test("STEP_UP_POW يطلب reset_turnstile: true ويزيد الصعوبة بمقدار +4", async () => {
  const kv = new MockKv();
  const env = makeEnv(kv, { SHADOW_MODE: "false" });
  const deliveries: unknown[] = [];
  const fetchImpl = makeMockFetch(deliveries);
  const baseNow = 1_700_000_000;

  // إشارات بوت متوسطة الخطر => 0.35 <= probability < 0.65 => step_up_pow
  // BIAS(-2.2) + turnstile(-1.0) + lowEntropy(+1.3) + lowBigramRatio(+1.2) + hasUrl(+0.8) = +0.1 => prob ≈ 0.525
  const spamNotes = "اب اب اب اب اب اب اب اب اب اب اب اب https://x.com اب اب اب اب اب اب اب اب اب اب اب اب";
  const r1 = await submitFullFlow({
    kv,
    env,
    ip: "198.51.100.70",
    notes: spamNotes,
    hw: "7".repeat(64),
    sw: "8".repeat(64),
    behavior: { t_dwell: 12000, iki_cv: 0.45, key_count: 5, paste_ratio: 0, webdriver: false },
    nowSec: baseNow,
    fetchImpl
  });
  assert.equal(r1.res.status, 428);
  const d1 = (await r1.res.json()) as {
    code: string;
    challenge: string;
    d: number;
    reset_turnstile: boolean;
  };
  assert.equal(d1.code, "STEP_UP_POW");
  assert.equal(d1.reset_turnstile, true);
  assert.equal(d1.d, r1.d + 4);
  assert.equal(deliveries.length, 0);

  // إعادة المحاولة بعد حل التحدي الأعلى
  const r2 = await submitFullFlow({
    kv,
    env,
    ip: "198.51.100.70",
    notes: spamNotes,
    hw: "7".repeat(64),
    sw: "8".repeat(64),
    behavior: { t_dwell: 12000, iki_cv: 0.45, key_count: 5, paste_ratio: 0, webdriver: false },
    nowSec: baseNow + 20,
    fetchImpl,
    stepUp: true,
    challengeOverride: d1.challenge,
    difficultyOverride: d1.d
  });
  assert.equal(r2.res.status, 200);
  assert.equal(deliveries.length, 1);
});

test("فشل Turnstile أو عدم تطابق hostname في الإنتاج => 422 مع reset_turnstile: true", async () => {
  const kv = new MockKv();
  const deliveries: unknown[] = [];

  // 1) فشل siteverify
  const failFetch = (async () =>
    new Response(JSON.stringify({ success: false, "error-codes": ["timeout-or-duplicate"] }), {
      status: 200
    })) as typeof fetch;

  const r1 = await submitFullFlow({
    kv,
    env: makeEnv(kv, { ALLOW_LOCALHOST: "false" }),
    ip: "198.51.100.80",
    notes: "شكوى عادية لاختبار رفض توكن Turnstile الفاشل أو المستهلك.",
    hw: "1".repeat(64),
    sw: "9".repeat(64),
    nowSec: 1_700_000_000,
    fetchImpl: failFetch
  });
  assert.equal(r1.res.status, 422);
  const b1 = (await r1.res.json()) as { code: string; reset_turnstile: boolean };
  assert.equal(b1.code, "CHALLENGE_FAILED");
  assert.equal(b1.reset_turnstile, true);

  // 2) hostname = example.com بينما ALLOW_LOCALHOST=false (إنتاج) => 422
  const prodFetch = makeMockFetch(deliveries);
  const r2 = await submitFullFlow({
    kv,
    env: makeEnv(kv, { ALLOW_LOCALHOST: "false" }),
    ip: "198.51.100.81",
    notes: "شكوى عادية لاختبار رفض hostname تجريبي في بيئة الإنتاج.",
    hw: "2".repeat(64),
    sw: "9".repeat(64),
    nowSec: 1_700_000_000,
    fetchImpl: prodFetch
  });
  assert.equal(r2.res.status, 422);
  assert.equal(deliveries.length, 0);
  assert.equal(kv.writes, 0);
});

test("Rate Limiting API (SUBMIT_LIMITER) يرفض بـ 429 قبل أي قراءة/كتابة KV", async () => {
  const kv = new MockKv();
  const env = makeEnv(kv, {
    SUBMIT_LIMITER: { limit: async () => ({ success: false }) }
  });
  const deliveries: unknown[] = [];
  const fetchImpl = makeMockFetch(deliveries);

  const r = await submitFullFlow({
    kv,
    env,
    ip: "198.51.100.90",
    notes: "طلب سريع يجب إيقافه عبر SUBMIT_LIMITER قبل استهلاك KV.",
    hw: "3".repeat(64),
    sw: "9".repeat(64),
    nowSec: 1_700_000_000,
    fetchImpl
  });
  assert.equal(r.res.status, 429);
  assert.equal(r.res.headers.get("Retry-After"), "60");
  // قراءة واحدة فقط عند إصدار التحدي /api/challenge وصفر عند /api/submit
  assert.equal(kv.reads, 1);
  assert.equal(kv.writes, 0);
  assert.equal(deliveries.length, 0);
});

test("تكرار نص قصير (< 35 حرفاً) => يلتقطه dup:{contentHash} ويعيد 409", async () => {
  const kv = new MockKv();
  const env = makeEnv(kv);
  const deliveries: unknown[] = [];
  const fetchImpl = makeMockFetch(deliveries);
  const baseNow = 1_700_000_000;

  const r1 = await submitFullFlow({
    kv,
    env,
    ip: "198.51.100.95",
    notes: "خدمة سيئة جداً",
    hw: "4".repeat(64),
    sw: "5".repeat(64),
    nowSec: baseNow,
    fetchImpl
  });
  assert.equal(r1.res.status, 200);

  const r2 = await submitFullFlow({
    kv,
    env,
    ip: "198.51.100.96",
    notes: "خدمه سييئه جدا",
    hw: "6".repeat(64),
    sw: "7".repeat(64),
    nowSec: baseNow + 30,
    fetchImpl
  });
  assert.equal(r2.res.status, 409);
  assert.equal(deliveries.length, 1);
});

test("فشل PoW يعيد 422 مع تحدٍّ جديد و0 كتابة KV", async () => {
  const kv = new MockKv();
  const env = makeEnv(kv);
  const deliveries: unknown[] = [];
  const fetchImpl = makeMockFetch(deliveries);

  const r = await submitFullFlow({
    kv,
    env,
    ip: "198.51.100.99",
    notes: "شكوى عادية مع حل PoW خاطئ للتحقق من الرفض.",
    hw: "8".repeat(64),
    sw: "9".repeat(64),
    nowSec: 1_700_000_000,
    fetchImpl,
    nonceOverride: 1
  });
  assert.equal(r.res.status, 422);
  const body = (await r.res.json()) as { code: string; challenge: string; d: number };
  assert.equal(body.code, "POW_FAILED");
  assert.ok(body.challenge);
  assert.equal(kv.writes, 0);
  assert.equal(deliveries.length, 0);
});

test("إرسال تقييم بدون اسم الموظف (اختياري) ينجح ويُرسل 'غير مذكور'", async () => {
  const kv = new MockKv();
  const env = makeEnv(kv);
  const deliveries: Array<Record<string, unknown>> = [];
  const fetchImpl = makeMockFetch(deliveries);
  const baseNow = 1_700_000_000;

  const chCtx = makeCtx();
  const chRes = await handleAegisRequest(
    new Request("https://worker.test/api/challenge", {
      method: "GET",
      headers: { Origin: "https://hamza2003ii.github.io", "CF-Connecting-IP": "198.51.100.120" }
    }),
    env,
    chCtx.ctx,
    { nowSec: () => baseNow, fetchImpl }
  );
  const chData = (await chRes.json()) as { challenge: string; d: number };
  const notes = "تقييم ممتاز للفرع ولكن لم أتذكر اسم الموظف الذي خدمني.";
  const contentHash = await sha256Hex(normalizeArabic(notes));
  const nonce = await solvePowNode(chData.challenge, contentHash, chData.d);

  const subCtx = makeCtx();
  const res = await handleAegisRequest(
    new Request("https://worker.test/api/submit", {
      method: "POST",
      headers: {
        Origin: "https://hamza2003ii.github.io",
        "Content-Type": "application/json",
        "CF-Connecting-IP": "198.51.100.120"
      },
      body: JSON.stringify({
        branch: "clinics",
        dept: "sales",
        emp: "",
        rating: 5,
        notes,
        cname: "محمد",
        cphone: "0790001122",
        challenge: chData.challenge,
        pow_nonce: nonce,
        content_hash: contentHash,
        cf_turnstile_response: "XXXX.DUMMY.TOKEN.XXXX",
        hw_hash: "a".repeat(64),
        sw_hash: "c".repeat(64),
        behavior: { t_dwell: 10000, iki_cv: 0.4, key_count: 30, paste_ratio: 0, webdriver: false }
      })
    }),
    env,
    subCtx.ctx,
    { nowSec: () => baseNow + 10, fetchImpl }
  );
  await subCtx.flush();

  assert.equal(res.status, 200);
  assert.equal(deliveries.length, 1);
  assert.equal(deliveries[0]["الموظف"], "غير مذكور");
});
