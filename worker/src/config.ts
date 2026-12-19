/**
 * Aegis-6 — مصدر الحقيقة الوحيد لكل الحدود والأوزان والـ TTLs والـ Flags.
 *
 * ملاحظة الميزانية المجانية لـ Cloudflare Workers KV:
 *   - 100,000 قراءة/يوم + 1,000 كتابة/يوم (حد أقصى 1 كتابة/ثانية لكل مفتاح، أقل TTL = 60 ثانية).
 *   - كل شكوى مقبولة تكتب 8 مفاتيح فقط كحد أقصى:
 *       pow:{nonceHash} + dup:{contentHash} + lsh:b0..b3 (4) + anc:{netHash} + dev:{devHash}
 *   - 1,000 ÷ 8 = حتى 125 شكوى مقبولة يومياً مجاناً بالكامل!
 *   - البوتات المرفوضة قبل المرحلة 8 تستهلك 0 كتابة KV.
 *   - عند تجاوز 125 شكوى/يوم مستقبلاً، يمكن الترقية المجانية إلى:
 *       * Cloudflare D1 (100,000 صف مكتوب/يوم، 5 GB تخزين)
 *       * أو SQLite-backed Durable Objects (100,000 صف مكتوب/يوم، 5 GB تخزين)
 *     لتحقيق اتساق ذري عالمي.
 */

export const AEGIS_CONFIG = {
  // البوابة الأولية (المرحلة 0)
  MAX_BODY_BYTES: 16 * 1024, // 16 KB
  TURNSTILE_TIMEOUT_MS: 4000,

  // التحدي الموقّع والزمن (المرحلة 1)
  MIN_SUBMIT_SECONDS: 3,
  FORM_MAX_AGE_SECONDS: 7200, // ساعتان
  FAST_DWELL_SECONDS: 4.5,

  // التحقق من النص (المرحلة 2)
  MIN_LENGTH: 15,
  MAX_LENGTH: 2000,
  SHORT_TEXT_SIMHASH_GUARD: 35, // دون ذلك يعتمد على dup:{contentHash} بقوة
  SHINGLE_SIZE: 4, // k = 4 overlapping character shingles
  LOW_ENTROPY_THRESHOLD: 2.2,
  LOW_ENTROPY_MIN_LEN: 30,
  LOW_BIGRAM_THRESHOLD: 0.45,
  LOW_BIGRAM_MIN_LEN: 25,

  // PoW التكيّفي (المرحلة 4)
  POW_MIN_DIFFICULTY: 14,
  POW_MAX_DIFFICULTY: 22,
  POW_ALPHA: 2,
  POW_STEP_UP_DELTA: 4,

  // SimHash / LSH (المرحلة 6)
  SIMHASH_EXACT_HAMMING: 3, // <= 3 → silent drop
  SIMHASH_NEAR_HAMMING_MIN: 4,
  SIMHASH_NEAR_HAMMING_MAX: 10,
  SIMHASH_WINDOW_SECONDS: 86400, // 24 ساعة
  SIMHASH_MAX_BAND_ENTRIES: 20,

  // Multi-Anchor Correlation (المرحلة 6)
  ANCHOR_WEIGHTS: {
    ck: 0.25,
    hw: 0.3,
    sw: 0.25,
    net: 0.2
  },
  ANCHOR_MAX_CKS: 12,
  COOKIE_CHURN_IPV4_MAX: 10,
  COOKIE_CHURN_IPV6_MAX: 3,

  // GCRA + Exponential Risk Decay (المرحلة 6)
  GCRA: {
    DEV_LIMIT_HOUR: 2,
    DEV_WINDOW_SEC: 3600,
    IPV4_LIMIT_HOUR: 15,
    IPV4_WINDOW_SEC: 3600,
    IPV6_LIMIT_HOUR: 4,
    IPV6_WINDOW_SEC: 3600
  },
  RISK_HALF_LIFE_SEC: 3600, // ساعة واحدة

  // Log-Odds Sigmoid Fusion (المرحلة 7)
  RISK_WEIGHTS: {
    BIAS: -2.2,
    ANCHOR_MATCH: 1.6,
    COOKIE_CHURNED: 1.4,
    SIMHASH_NEAR_HIT: 2.1,
    LOW_ENTROPY: 1.3,
    LOW_BIGRAM_RATIO: 1.2,
    FAST_DWELL: 1.1,
    ROBOTIC_IKI: 1.5,
    FULL_PASTE: 0.7,
    WEBDRIVER_FLAG: 2.2,
    HAS_URL: 0.8,
    TURNSTILE_PASSED: -1.0,
    IP_PREFIX_CHANGED: 0.9
  },
  ROBOTIC_IKI_CV_THRESHOLD: 0.12,
  ROBOTIC_IKI_MIN_KEYS: 10,
  FULL_PASTE_RATIO_THRESHOLD: 0.9,

  // عتبات القرار (المرحلة 7)
  DECISION_THRESHOLDS: {
    ALLOW_MAX: 0.35, // < 0.35 → allow
    STEP_UP_MAX: 0.65, // 0.35..0.65 → step_up_pow
    FLAGGED_MAX: 0.85 // 0.65..0.85 → deliver_flagged, >= 0.85 → shadow_drop
  },

  // مدد صلاحية مفاتيح KV بالثواني (كلها >= 60 وفق قيود Cloudflare KV)
  KV_TTL: {
    MIN_TTL: 60,
    POW_USED: 7200,
    EXACT_DUP: 3600,
    LSH_BAND: 86400,
    ANCHOR_NET: 86400,
    ANCHOR_DEV: 86400
  },

  // كوكي مرساة الجهاز الموقّعة من السيرفر (تتفادى مسح Safari ITP عبر JS)
  DEVICE_COOKIE_NAME: "aegis_did",
  DEVICE_COOKIE_MAX_AGE: 2592000 // 30 يوماً
} as const;

export const BRANCHES: Record<string, string> = {
  clinics: "فرع دوار العيادات",
  thaqafa: "فرع دوار الثقافة",
  badeaa: "فرع مستشفى بديعة",
  yousfi: "فرع دوار اليوسفي",
  naasan: "فرع النعسان"
};

export const DEPTS: Record<string, string> = {
  maintenance: "الصيانة",
  sales: "المبيعات"
};

export const RATING_LABELS: readonly string[] = [
  "",
  "سيئ جداً",
  "سيئ",
  "مقبول",
  "جيد",
  "ممتاز"
];

export const SUCCESS_MESSAGE_AR = "تم إرسال تقييمك وملاحظاتك مباشرةً إلى إدارة البيك موبايل بنجاح.";
