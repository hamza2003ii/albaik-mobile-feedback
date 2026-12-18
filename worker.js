/**
 * Cloudflare Worker — حماية صندوق شكاوي البيك موبايل
 * - حد أقصى: 3 محاولات لكل IP خلال الساعة الواحدة
 * - كشف وحظر البوتات (User-Agent + Origin + Honeypot + سرعة التعبئة + Turnstile اختياري)
 * - إخفاء مفتاح Web3Forms في السيرفر (لا يظهر في المتصفح)
 *
 * متغيرات البيئة (Environment Variables / Secrets) في لوحة Cloudflare:
 * - WEB3FORMS_KEY     (مطلوب - Secret): مفتاح Web3Forms
 * - ALLOWED_ORIGIN    (اختياري): رابط موقعك، الافتراضي https://hamza2003ii.github.io
 * - TURNSTILE_SECRET  (اختياري - Secret): مفتاح Cloudflare Turnstile السري
 *
 * ربط KV (اختياري لكن مُوصى به لدقة العد عالمياً):
 * - الاسم (Variable name): RATE_LIMIT_KV
 */

const DEFAULT_ALLOWED_ORIGIN = "https://hamza2003ii.github.io";
const RATE_LIMIT_MAX = 3;            // عدد المحاولات المسموح بها لكل IP
const RATE_LIMIT_WINDOW_SEC = 3600;  // المدة بالثواني (3600 = ساعة واحدة)
const MIN_ELAPSED_MS = 2000;         // أقل مدة طبيعية لتعبئة النموذج
const MAX_BODY_BYTES = 8192;         // أقصى حجم مسموح للطلب

const BRANCHES = {
  clinics: "فرع دوار العيادات",
  thaqafa: "فرع دوار الثقافة",
  badeaa: "فرع مستشفى بديعة",
  yousfi: "فرع دوار اليوسفي",
  naasan: "فرع النعسان"
};

const DEPTS = {
  maintenance: "الصيانة",
  sales: "المبيعات"
};

const RATING_LABELS = ["", "سيئ جداً", "سيئ", "مقبول", "جيد", "ممتاز"];

// أنماط User-Agent المعروفة للبوتات وأدوات السكربت
const BOT_UA_PATTERN = /(curl|wget|python|requests|scrapy|httpx|aiohttp|go-http-client|java\/|libwww|perl|ruby|php|node-fetch|axios|undici|postman|insomnia|headless|phantomjs|selenium|webdriver|puppeteer|playwright|bot|spider|crawler|slurp|scraper)/i;

// ذاكرة احتياطية داخل مثيل الـ Worker إذا لم يتم ربط RATE_LIMIT_KV بعد
const memoryLimits = new Map();

function corsHeaders(origin, allowedOrigin) {
  const allow = origin === allowedOrigin ? origin : allowedOrigin;
  return {
    "Access-Control-Allow-Origin": allow,
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Accept",
    "Access-Control-Max-Age": "86400",
    "Vary": "Origin"
  };
}

function jsonResponse(payload, status, extraHeaders = {}) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...extraHeaders
    }
  });
}

function getClientIp(request) {
  const cfIp = request.headers.get("CF-Connecting-IP");
  if (cfIp) return cfIp.trim();
  const xff = request.headers.get("X-Forwarded-For");
  if (xff) return xff.split(",")[0].trim();
  return "unknown";
}

function isBotRequest(request, allowedOrigin) {
  const ua = (request.headers.get("User-Agent") || "").trim();
  if (!ua || ua.length < 10 || BOT_UA_PATTERN.test(ua)) {
    return { blocked: true, reason: "suspicious_user_agent" };
  }

  const origin = request.headers.get("Origin") || "";
  if (origin !== allowedOrigin) {
    return { blocked: true, reason: "invalid_origin" };
  }

  return { blocked: false };
}

async function checkAndIncrementRateLimit(ip, env) {
  const nowSec = Math.floor(Date.now() / 1000);
  const windowId = Math.floor(nowSec / RATE_LIMIT_WINDOW_SEC);
  const resetInSec = (windowId + 1) * RATE_LIMIT_WINDOW_SEC - nowSec;
  const key = `rl:${ip}:${windowId}`;

  if (env.RATE_LIMIT_KV) {
    const raw = await env.RATE_LIMIT_KV.get(key);
    const count = raw ? parseInt(raw, 10) : 0;

    if (count >= RATE_LIMIT_MAX) {
      return { allowed: false, count, retryAfter: resetInSec };
    }

    await env.RATE_LIMIT_KV.put(key, String(count + 1), {
      expirationTtl: resetInSec + 60
    });
    return { allowed: true, count: count + 1, retryAfter: 0 };
  }

  // Fallback مؤقت في الذاكرة إن لم يتم ربط KV
  const entry = memoryLimits.get(key) || 0;
  if (entry >= RATE_LIMIT_MAX) {
    return { allowed: false, count: entry, retryAfter: resetInSec };
  }
  memoryLimits.set(key, entry + 1);
  if (memoryLimits.size > 5000) {
    memoryLimits.clear();
  }
  return { allowed: true, count: entry + 1, retryAfter: 0 };
}

async function verifyTurnstile(token, ip, secret) {
  if (!token || typeof token !== "string") return false;
  const formData = new FormData();
  formData.append("secret", secret);
  formData.append("response", token);
  if (ip && ip !== "unknown") formData.append("remoteip", ip);

  const res = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", {
    method: "POST",
    body: formData
  });
  const data = await res.json();
  return Boolean(data && data.success);
}

function cleanText(val, maxLen) {
  if (typeof val !== "string") return "";
  return val.trim().slice(0, maxLen);
}

export default {
  async fetch(request, env) {
    const allowedOrigin = (env.ALLOWED_ORIGIN || DEFAULT_ALLOWED_ORIGIN).replace(/\/$/, "");
    const origin = request.headers.get("Origin") || "";
    const headers = corsHeaders(origin, allowedOrigin);

    // رد على طلب CORS Preflight
    if (request.method === "OPTIONS") {
      if (origin && origin !== allowedOrigin) {
        return new Response(null, { status: 403 });
      }
      return new Response(null, { status: 204, headers });
    }

    if (request.method !== "POST") {
      return jsonResponse({ success: false, message: "الطريقة غير مسموحة." }, 405, headers);
    }

    // 1) كشف البوتات عبر Origin و User-Agent
    const botCheck = isBotRequest(request, allowedOrigin);
    if (botCheck.blocked) {
      return jsonResponse({ success: false, message: "تم رفض الطلب." }, 403, headers);
    }

    // 2) التحقق من حجم الطلب ونوع المحتوى
    const contentType = request.headers.get("Content-Type") || "";
    if (!contentType.includes("application/json")) {
      return jsonResponse({ success: false, message: "صيغة البيانات غير صحيحة." }, 415, headers);
    }

    const contentLength = parseInt(request.headers.get("Content-Length") || "0", 10);
    if (contentLength > MAX_BODY_BYTES) {
      return jsonResponse({ success: false, message: "حجم الرسالة كبير جداً." }, 413, headers);
    }

    let rawBody;
    try {
      rawBody = await request.text();
    } catch {
      return jsonResponse({ success: false, message: "تعذر قراءة البيانات." }, 400, headers);
    }
    if (rawBody.length > MAX_BODY_BYTES) {
      return jsonResponse({ success: false, message: "حجم الرسالة كبير جداً." }, 413, headers);
    }

    let body;
    try {
      body = JSON.parse(rawBody);
    } catch {
      return jsonResponse({ success: false, message: "بيانات JSON غير صالحة." }, 400, headers);
    }

    // 3) Honeypot: لو بوت عبّأ الحقل المخفي، نرد بنجاح وهمي دون إرسال
    if (body.botcheck) {
      return jsonResponse({ success: true }, 200, headers);
    }

    // 4) فحص سرعة التعبئة (أقل من ثانيتين غالباً بوت)
    if (typeof body.elapsed_ms === "number" && body.elapsed_ms < MIN_ELAPSED_MS) {
      return jsonResponse({ success: false, message: "يرجى التمهل قليلاً ثم المحاولة مرة أخرى." }, 429, headers);
    }

    const ip = getClientIp(request);

    // 5) تحقق Cloudflare Turnstile (اختياري إذا تم ضبط TURNSTILE_SECRET)
    if (env.TURNSTILE_SECRET) {
      const ok = await verifyTurnstile(body.cf_turnstile_response, ip, env.TURNSTILE_SECRET);
      if (!ok) {
        return jsonResponse({ success: false, message: "فشل التحقق الأمني، يرجى المحاولة مرة أخرى." }, 403, headers);
      }
    }

    // 6) التحقق من صحة المدخلات قبل حساب المحاولة
    const branchKey = cleanText(body.branch, 30);
    const deptKey = cleanText(body.dept, 30);
    const emp = cleanText(body.emp, 60);
    const notes = cleanText(body.notes, 1000);
    const cname = cleanText(body.cname, 60);
    const cphone = cleanText(body.cphone, 20);
    const rating = parseInt(body.rating, 10);

    if (!BRANCHES[branchKey] || !DEPTS[deptKey]) {
      return jsonResponse({ success: false, message: "يرجى اختيار الفرع والقسم بشكل صحيح." }, 400, headers);
    }
    if (emp.length < 2) {
      return jsonResponse({ success: false, message: "اكتب اسم الموظف بشكل صحيح." }, 400, headers);
    }
    if (!Number.isInteger(rating) || rating < 1 || rating > 5) {
      return jsonResponse({ success: false, message: "اختر عدد النجوم من 1 إلى 5." }, 400, headers);
    }
    if (cphone && cphone.replace(/[^0-9]/g, "").length < 7) {
      return jsonResponse({ success: false, message: "تأكد من كتابة رقم الهاتف بشكل صحيح أو اتركه فارغاً." }, 400, headers);
    }

    // 7) حد 3 محاولات لكل IP خلال ساعة
    const limit = await checkAndIncrementRateLimit(ip, env);
    if (!limit.allowed) {
      const mins = Math.max(1, Math.ceil(limit.retryAfter / 60));
      return jsonResponse(
        {
          success: false,
          message: `وصلت للحد الأقصى (3 محاولات في الساعة). يرجى المحاولة بعد ${mins} دقيقة.`
        },
        429,
        { ...headers, "Retry-After": String(limit.retryAfter) }
      );
    }

    // 8) الإرسال الآمن إلى Web3Forms باستخدام المفتاح السري
    if (!env.WEB3FORMS_KEY) {
      return jsonResponse({ success: false, message: "إعدادات الخادم غير مكتملة." }, 500, headers);
    }

    const bn = BRANCHES[branchKey];
    const dn = DEPTS[deptKey];
    const subject = `البيك موبايل - تقييم جديد - ${bn} - قسم ${dn} - ${emp} (${rating}/5)`;

    const w3Res = await fetch("https://api.web3forms.com/submit", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Accept": "application/json"
      },
      body: JSON.stringify({
        access_key: env.WEB3FORMS_KEY,
        subject,
        from_name: "البيك موبايل - صندوق الشكاوى",
        "الفرع": bn,
        "القسم": dn,
        "الموظف": emp,
        "التقييم": `${rating} / 5 (${RATING_LABELS[rating]})`,
        "الملاحظات": notes || "لا يوجد",
        "اسم الزبون": cname || "غير مذكور",
        "رقم الهاتف": cphone || "غير مذكور"
      })
    });

    const w3Data = await w3Res.json().catch(() => null);
    if (!w3Res.ok || !w3Data || !w3Data.success) {
      return jsonResponse({ success: false, message: "تعذر الإرسال حالياً، حاول مرة أخرى لاحقاً." }, 502, headers);
    }

    return jsonResponse({ success: true, message: "تم الإرسال بنجاح." }, 200, headers);
  }
};
