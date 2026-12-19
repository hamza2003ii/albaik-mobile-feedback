/**
 * Aegis-6 Client — جامع المراسي المحلية + السلوك الصامت + Turnstile + PoW
 * صفر تعديل مرئي على التصميم (UI Freeze).
 * يستخدم @thumbmarkjs/thumbmarkjs محلياً (رخصة MIT، بدون api_key وبدون CDN).
 */

import { Thumbmark } from "@thumbmarkjs/thumbmarkjs";

interface AegisClientConfig {
  workerUrl: string;
  turnstileSiteKey?: string;
  turnstileMode?: "invisible" | "managed";
  powWorkerUrl?: string;
  formSelector?: string;
}

interface TurnstileApi {
  render: (
    container: HTMLElement | string,
    options: {
      sitekey: string;
      size?: "invisible" | "normal" | "compact";
      appearance?: "always" | "execute" | "interaction-only";
      execution?: "render" | "execute";
      callback?: (token: string) => void;
      "error-callback"?: () => void;
      "expired-callback"?: () => void;
    }
  ) => string;
  reset: (widgetId?: string) => void;
  execute?: (containerOrId?: HTMLElement | string) => void;
  getResponse?: (widgetId?: string) => string;
}

declare global {
  interface Window {
    turnstile?: TurnstileApi;
    AEGIS_CONFIG?: Partial<AegisClientConfig>;
    AegisClient?: ReturnType<typeof createAegisClient>;
  }
}

const textEncoder = new TextEncoder();

async function sha256Hex(value: string): Promise<string> {
  if (window.crypto && window.crypto.subtle) {
    const buf = await window.crypto.subtle.digest("SHA-256", textEncoder.encode(value));
    const bytes = new Uint8Array(buf);
    let out = "";
    for (let i = 0; i < bytes.length; i++) {
      out += bytes[i].toString(16).padStart(2, "0");
    }
    return out;
  }
  return "";
}

/**
 * نفس خوارزمية التطبيع العربي داخل السيرفر (لضمان تطابق content_hash).
 */
export function normalizeArabic(input: string): string {
  if (!input) return "";
  let s = input.normalize("NFKC");
  s = s.replace(/[\u0610-\u061A\u064B-\u065F\u0670\u06D6-\u06ED\u0640]/g, "");
  s = s.replace(/[\u200B-\u200F\u202A-\u202E\u2060\uFEFF]/g, "");
  s = s
    .replace(/[إأآٱ]/g, "ا")
    .replace(/ى/g, "ي")
    .replace(/ة/g, "ه")
    .replace(/ؤ/g, "و")
    .replace(/ئ/g, "ي");
  s = s.replace(/[\u0660-\u0669\u06F0-\u06F9]|\p{N}/gu, "#");
  s = s.toLowerCase();
  s = s.replace(/[^\p{L}#\s]/gu, " ");
  s = s.replace(/(\p{L})\1{2,}/gu, "$1$1");
  s = s.replace(/\s+/g, " ").trim();
  return s;
}

function safeGet<T>(fn: () => T, fallback: T): T {
  try {
    const val = fn();
    return val === undefined || val === null ? fallback : val;
  } catch {
    return fallback;
  }
}

async function collectHardwareHash(): Promise<string> {
  const parts: string[] = [];
  parts.push(String(safeGet(() => navigator.hardwareConcurrency, 0)));
  parts.push(String(safeGet(() => (navigator as Navigator & { deviceMemory?: number }).deviceMemory, 0)));
  parts.push(String(safeGet(() => screen.width, 0)));
  parts.push(String(safeGet(() => screen.height, 0)));
  parts.push(String(safeGet(() => screen.colorDepth, 0)));
  parts.push(String(safeGet(() => window.devicePixelRatio, 1)));

  const webglInfo = safeGet(() => {
    const canvas = document.createElement("canvas");
    const gl = canvas.getContext("webgl") || canvas.getContext("experimental-webgl");
    if (!gl) return "";
    const ctx = gl as WebGLRenderingContext;
    const dbg = ctx.getExtension("WEBGL_debug_renderer_info");
    if (!dbg) return String(ctx.getParameter(ctx.RENDERER) || "");
    const vendor = ctx.getParameter(dbg.UNMASKED_VENDOR_WEBGL) || "";
    const renderer = ctx.getParameter(dbg.UNMASKED_RENDERER_WEBGL) || "";
    return `${vendor}|${renderer}`;
  }, "");
  parts.push(webglInfo);

  return sha256Hex(`hw:${parts.join("|")}`);
}

async function collectSoftwareHash(): Promise<string> {
  // استخدام @thumbmarkjs/thumbmarkjs محلياً (بدون api_key إطلاقاً)
  try {
    const tm = new Thumbmark({
      options: {
        // نكتفي بالبصمة المحلية الخالصة دون أي طلب شبكة
        exclude: []
      }
    });
    const res = await tm.get();
    if (res && typeof res.thumbmark === "string" && res.thumbmark.length > 0) {
      return sha256Hex(`sw:tm:${res.thumbmark}`);
    }
  } catch {
    // fallback لبيئة المتصفح في حال قيود خصوصية صارمة
  }

  const tz = safeGet(() => Intl.DateTimeFormat().resolvedOptions().timeZone, "");
  const langs = safeGet(() => (navigator.languages || [navigator.language]).join(","), "");
  const plat = safeGet(() => navigator.platform, "");
  return sha256Hex(`sw:fb:${tz}|${langs}|${plat}`);
}

// =========================================================================
// حل لغز PoW عبر Web Worker مع fallback مقسّم بدفعات setTimeout
// =========================================================================
interface PowResult {
  nonce: number;
  hashHex: string;
  elapsedMs: number;
}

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

function sha256SyncFallback(inputBytes: Uint8Array, outWords: Uint32Array): void {
  const W = new Uint32Array(64);
  const len = inputBytes.length;
  const bitLen = len * 8;
  const paddedLen = ((len + 9 + 63) >> 6) << 6;
  const padded = new Uint8Array(paddedLen);
  padded.set(inputBytes);
  padded[len] = 0x80;
  const dv = new DataView(padded.buffer);
  dv.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
  dv.setUint32(paddedLen - 4, bitLen >>> 0, false);

  let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
  let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;

  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i++) W[i] = dv.getUint32(offset + i * 4, false);
    for (let i = 16; i < 64; i++) {
      const w15 = W[i - 15], w2 = W[i - 2];
      const s0 = ((w15 >>> 7) | (w15 << 25)) ^ ((w15 >>> 18) | (w15 << 14)) ^ (w15 >>> 3);
      const s1 = ((w2 >>> 17) | (w2 << 15)) ^ ((w2 >>> 19) | (w2 << 13)) ^ (w2 >>> 10);
      W[i] = (W[i - 16] + s0 + W[i - 7] + s1) >>> 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + K[i] + W[i]) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
  }
  outWords[0] = h0; outWords[1] = h1; outWords[2] = h2; outWords[3] = h3;
  outWords[4] = h4; outWords[5] = h5; outWords[6] = h6; outWords[7] = h7;
}

function solvePowFallback(challenge: string, contentHash: string, difficulty: number): Promise<PowResult> {
  return new Promise((resolve) => {
    const start = performance.now();
    const prefix = `${challenge}:${contentHash}:`;
    const words = new Uint32Array(8);
    let nonce = 0;
    const batch = 250;

    function step() {
      for (let b = 0; b < batch; b++) {
        sha256SyncFallback(textEncoder.encode(prefix + nonce), words);
        let rem = difficulty;
        let ok = true;
        for (let i = 0; i < 8 && rem > 0; i++) {
          if (rem >= 32) {
            if (words[i] !== 0) { ok = false; break; }
            rem -= 32;
          } else {
            const mask = (0xffffffff << (32 - rem)) >>> 0;
            if ((words[i] & mask) !== 0) { ok = false; break; }
            rem = 0;
          }
        }
        if (ok) {
          let hex = "";
          for (let i = 0; i < 8; i++) hex += words[i].toString(16).padStart(8, "0");
          resolve({ nonce, hashHex: hex, elapsedMs: Math.round(performance.now() - start) });
          return;
        }
        nonce++;
      }
      setTimeout(step, 0);
    }
    step();
  });
}

function solvePow(
  challenge: string,
  contentHash: string,
  difficulty: number,
  workerUrl: string
): Promise<PowResult> {
  if (typeof Worker === "undefined") {
    return solvePowFallback(challenge, contentHash, difficulty);
  }
  return new Promise((resolve) => {
    let settled = false;
    try {
      const worker = new Worker(workerUrl);
      worker.onmessage = (event: MessageEvent<PowResult>) => {
        if (settled) return;
        settled = true;
        worker.terminate();
        resolve(event.data);
      };
      worker.onerror = () => {
        if (settled) return;
        settled = true;
        worker.terminate();
        solvePowFallback(challenge, contentHash, difficulty).then(resolve);
      };
      worker.postMessage({ challenge, contentHash, difficulty });
    } catch {
      solvePowFallback(challenge, contentHash, difficulty).then(resolve);
    }
  });
}

function createAegisClient(cfg: Partial<AegisClientConfig> = {}) {
  const config: AegisClientConfig = {
    workerUrl: (cfg.workerUrl || "").replace(/\/+$/, ""),
    turnstileSiteKey: cfg.turnstileSiteKey || "",
    turnstileMode: cfg.turnstileMode || "invisible",
    powWorkerUrl: cfg.powWorkerUrl || "pow-worker.js",
    formSelector: cfg.formSelector || "#form"
  };

  const pageLoadedAt = Date.now();
  let currentChallenge: { challenge: string; d: number; t_issued: number } | null = null;
  let challengePromise: Promise<{ challenge: string; d: number; t_issued: number } | null> | null = null;
  let anchorsPromise: Promise<{ hw_hash: string; sw_hash: string }> | null = null;

  // متتبع السلوك الصامت (صفر اعتماد على حركة الماوس)
  let lastKeyTime = 0;
  const keyIntervals: number[] = [];
  let keyCount = 0;
  let pastedChars = 0;

  let turnstileWidgetId: string | null = null;
  let turnstileToken = "";
  let turnstileNeedsReset = false;
  let turnstileWaiters: Array<(token: string) => void> = [];

  function bindBehaviorListeners() {
    const root = document.querySelector(config.formSelector || "#form") || document;
    root.addEventListener(
      "keydown",
      () => {
        const now = performance.now();
        keyCount++;
        if (lastKeyTime > 0) {
          const dt = now - lastKeyTime;
          if (dt > 0 && dt < 10000) keyIntervals.push(dt);
        }
        lastKeyTime = now;
      },
      { passive: true }
    );
    root.addEventListener(
      "paste",
      (ev) => {
        const pe = ev as ClipboardEvent;
        const text = pe.clipboardData?.getData("text") || "";
        pastedChars += text.length;
      },
      { passive: true }
    );
  }

  function getBehaviorVector(notesLength: number) {
    let ikiCv = 0;
    if (keyIntervals.length >= 2) {
      const mean = keyIntervals.reduce((a, b) => a + b, 0) / keyIntervals.length;
      if (mean > 0) {
        const variance = keyIntervals.reduce((a, b) => a + (b - mean) ** 2, 0) / keyIntervals.length;
        ikiCv = Math.sqrt(variance) / mean;
      }
    }
    const denom = Math.max(1, notesLength);
    return {
      t_dwell: Math.max(0, Date.now() - pageLoadedAt),
      iki_cv: Number(ikiCv.toFixed(4)),
      key_count: keyCount,
      paste_ratio: Number(Math.min(1, pastedChars / denom).toFixed(4)),
      webdriver: safeGet(() => navigator.webdriver === true, false)
    };
  }

  function getAnchors() {
    if (!anchorsPromise) {
      anchorsPromise = Promise.all([collectHardwareHash(), collectSoftwareHash()]).then(([hw_hash, sw_hash]) => ({
        hw_hash,
        sw_hash
      }));
    }
    return anchorsPromise;
  }

  async function fetchChallenge(force = false) {
    if (!config.workerUrl) return null;
    if (currentChallenge && !force) return currentChallenge;
    if (challengePromise && !force) return challengePromise;

    challengePromise = fetch(`${config.workerUrl}/api/challenge`, {
      method: "GET",
      credentials: "include",
      headers: { Accept: "application/json" }
    })
      .then((res) => (res.ok ? res.json() : null))
      .then((data: { ok?: boolean; challenge?: string; d?: number; t_issued?: number } | null) => {
        if (data && data.ok && data.challenge && typeof data.d === "number") {
          currentChallenge = {
            challenge: data.challenge,
            d: data.d,
            t_issued: data.t_issued || Math.floor(Date.now() / 1000)
          };
          return currentChallenge;
        }
        return null;
      })
      .catch(() => null)
      .finally(() => {
        challengePromise = null;
      });

    return challengePromise;
  }

  function resolveTurnstileWaiters(token: string) {
    turnstileToken = token;
    const list = turnstileWaiters.splice(0, turnstileWaiters.length);
    for (const fn of list) fn(token);
  }

  function ensureTurnstileWidget() {
    if (!config.turnstileSiteKey || turnstileWidgetId !== null) return;
    if (!window.turnstile || typeof window.turnstile.render !== "function") return;

    const container = document.getElementById("aegis-turnstile");
    if (!container) return;

    const isManaged = config.turnstileMode === "managed";
    turnstileWidgetId = window.turnstile.render(container, {
      sitekey: config.turnstileSiteKey,
      size: isManaged ? "normal" : "invisible",
      appearance: isManaged ? "interaction-only" : undefined,
      callback: (token: string) => {
        turnstileNeedsReset = false;
        resolveTurnstileWaiters(token);
      },
      "error-callback": () => {
        turnstileNeedsReset = true;
        resolveTurnstileWaiters("");
      },
      "expired-callback": () => {
        turnstileToken = "";
        turnstileNeedsReset = true;
      }
    });
  }

  function resetTurnstile() {
    turnstileToken = "";
    turnstileNeedsReset = false;
    if (turnstileWidgetId !== null && window.turnstile && typeof window.turnstile.reset === "function") {
      try {
        window.turnstile.reset(turnstileWidgetId);
      } catch {
        // ignore
      }
    }
  }

  async function getTurnstileToken(timeoutMs = 8000): Promise<string> {
    if (!config.turnstileSiteKey) return "";
    ensureTurnstileWidget();
    if (turnstileNeedsReset) {
      resetTurnstile();
    }
    if (turnstileToken) return turnstileToken;
    if (turnstileWidgetId !== null && window.turnstile?.getResponse) {
      const existing = window.turnstile.getResponse(turnstileWidgetId);
      if (existing) {
        turnstileToken = existing;
        return existing;
      }
    }
    return new Promise((resolve) => {
      const timer = setTimeout(() => resolve(""), timeoutMs);
      turnstileWaiters.push((token) => {
        clearTimeout(timer);
        resolve(token);
      });
    });
  }

  async function submitProtected(formData: {
    branch: string;
    dept: string;
    emp: string;
    rating: number;
    notes: string;
    cname: string;
    cphone: string;
  }) {
    if (!config.workerUrl) {
      throw new Error("Aegis workerUrl is not configured");
    }

    const honeypotEl = document.querySelector<HTMLInputElement>('input[name="website"]');
    const website = honeypotEl ? honeypotEl.value : "";

    const textForHash =
      formData.notes.trim().length > 0
        ? formData.notes.trim()
        : `${formData.branch} ${formData.dept} ${formData.emp} ${formData.rating}`;
    const normalizedText = normalizeArabic(textForHash);
    const contentHash = await sha256Hex(normalizedText);

    const [anchors, ch, tsToken] = await Promise.all([
      getAnchors(),
      fetchChallenge(false),
      getTurnstileToken()
    ]);

    if (!ch) {
      throw new Error("CHALLENGE_FETCH_FAILED");
    }

    const pow = await solvePow(ch.challenge, contentHash, ch.d, config.powWorkerUrl || "pow-worker.js");

    const buildBody = (challengeStr: string, nonce: number, isStepUp: boolean, token: string) => ({
      ...formData,
      website,
      challenge: challengeStr,
      pow_nonce: nonce,
      content_hash: contentHash,
      cf_turnstile_response: token,
      step_up: isStepUp,
      hw_hash: anchors.hw_hash,
      sw_hash: anchors.sw_hash,
      behavior: getBehaviorVector(formData.notes.trim().length)
    });

    const post = async (payload: Record<string, unknown>) => {
      const res = await fetch(`${config.workerUrl}/api/submit`, {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify(payload)
      });
      const data = await res.json().catch(() => ({}));
      return { res, data };
    };

    let { res, data } = await post(buildBody(ch.challenge, pow.nonce, false, tsToken));

    // إعادة المحاولة الصامتة مرة واحدة عند step_up_pow (مع تصفير توكن Turnstile لأنه أحادي الاستخدام)
    if (res.status === 428 && data && data.code === "STEP_UP_POW" && data.challenge && typeof data.d === "number") {
      const nextPowPromise = solvePow(
        data.challenge,
        contentHash,
        data.d,
        config.powWorkerUrl || "pow-worker.js"
      );
      let nextToken = tsToken;
      if (config.turnstileSiteKey) {
        resetTurnstile();
        nextToken = await getTurnstileToken();
      }
      const nextPow = await nextPowPromise;
      ({ res, data } = await post(buildBody(data.challenge, nextPow.nonce, true, nextToken)));
    }

    if (data && data.challenge && typeof data.d === "number" && !res.ok) {
      currentChallenge = {
        challenge: data.challenge,
        d: data.d,
        t_issued: Math.floor(Date.now() / 1000)
      };
    } else if (
      data &&
      (data.code === "CHALLENGE_INVALID" || data.code === "CHALLENGE_EXPIRED" || data.code === "CHALLENGE_IP_MISMATCH")
    ) {
      currentChallenge = null;
      void fetchChallenge(true);
    }

    if (data && data.reset_turnstile) {
      resetTurnstile();
    } else if (res.ok) {
      resetTurnstile();
      currentChallenge = null;
      void fetchChallenge(true);
    }

    return { res, data };
  }

  function init() {
    bindBehaviorListeners();
    // دعم العودة من bfcache
    window.addEventListener("pageshow", (event) => {
      if ((event as PageTransitionEvent).persisted) {
        resetTurnstile();
        currentChallenge = null;
        void fetchChallenge(true);
      }
    });
    if (config.workerUrl) {
      void fetchChallenge(false);
    }
    if (config.turnstileSiteKey) {
      const tryRender = () => {
        if (window.turnstile) {
          ensureTurnstileWidget();
        } else {
          setTimeout(tryRender, 250);
        }
      };
      tryRender();
    }
  }

  return {
    init,
    fetchChallenge,
    resetTurnstile,
    submitProtected
  };
}

if (typeof window !== "undefined") {
  window.AegisClient = createAegisClient(window.AEGIS_CONFIG || {});
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", () => window.AegisClient?.init());
  } else {
    window.AegisClient.init();
  }
}
