# دليل تشغيل ونشر محرك الحماية **Aegis-6**

هذا الدليل يشرح خطوات تجميع الواجهة الصامتة، التطوير المحلي، المعايرة بوضع **Shadow Mode**، والنشر المجاني الكامل على **Cloudflare Workers Free + Rate Limiting API + Workers KV Free + Turnstile Free** بدون قاعدة بيانات تقليدية وبدون سيرفر Backend تديره بنفسك.

---

## 1. الأمان: تدوير مفتاح Web3Forms فوراً

> **مهم جداً:** تم حذف `WEB3FORMS_KEY` المكشوف من `script.js` بالكامل ونقله إلى **Worker Secrets**.
> لأن المفتاح القديم كان ظاهراً سابقاً في JavaScript المتصفح، يُنصح بشدة بإنشاء مفتاح **Web3Forms** جديد من لوحة التحكم ووضعه فقط داخل `wrangler secret put WEB3FORMS_KEY`.

---

## 2. تجميع ملفات الواجهة الصامتة (`src-anti-spam/`)

بما أن الموقع مستضاف على **GitHub Pages** (ملفات ثابتة بدون خطوة بناء)، يجب تجميع `aegis-client.ts` و`pow-worker.ts` محلياً وإخراج `aegis-bundle.js` و`pow-worker.js` في جذر المشروع:

```bash
cd src-anti-spam
npm install
npm run build
```

سيُنتج الأمر:
- `aegis-bundle.js` (يتضمن مكتبة `@thumbmarkjs/thumbmarkjs` المحلية المرخّصة MIT بدون `api_key` وبدون أي CDN).
- `pow-worker.js` (Web Worker لحساب `SHA-256` متزامن عبر `Uint32Array`).

---

## 3. التطوير المحلي واختبار Turnstile

1. ثبّت اعتماديات الـ Worker وولّد تعريفات `Env`:
   ```bash
   cd worker
   npm install
   npx wrangler types
   ```
2. انسخ ملف أسرار التطوير المحلي:
   ```bash
   copy .dev.vars.example .dev.vars
   ```
   *(ملف `.dev.vars` مضاف في `.gitignore` ولن يُرفع إلى Git).*
3. مفاتيح اختبار Cloudflare Turnstile الرسمية (للتطوير المحلي فقط):
   - **Invisible Always Pass sitekey:** `1x00000000000000000000BB`
   - **Invisible Always Fail sitekey:** `2x00000000000000000000BB`
   - **Always Pass secret:** `1x0000000000000000000000000000000AA`
   - **Always Fail secret:** `2x0000000000000000000000000000000AA`
   - **Already Spent (`timeout-or-duplicate`) secret:** `3x0000000000000000000000000000000AA`
   > **تحذير:** مفاتيح الاختبار تعيد دائماً `hostname = "example.com"` ولا تعمل في الإنتاج، ومفاتيح الإنتاج ترفض التوكنز التجريبية.
4. لتشغيل السيرفر محلياً (مع ضبط `ALLOW_LOCALHOST = "true"` مؤقتاً أثناء الاختبار المحلي فقط):
   ```bash
   npx wrangler dev
   ```
5. لتشغيل اختبارات الوحدة والتكامل:
   ```bash
   npm test
   ```

---

## 4. خطوات النشر المجاني الكاملة على Cloudflare

```bash
cd worker

# 1) تسجيل الدخول لحساب Cloudflare المجاني
npx wrangler login

# 2) إنشاء مساحة Workers KV مجانية
npx wrangler kv namespace create AEGIS_KV
# انسخ قيمة id الناتجة وضعها مكان "<REPLACE_WITH_KV_ID>" في worker/wrangler.jsonc

# 3) ضبط الأسرار المطلوبة (secrets.required)
npx wrangler secret put FORM_HMAC_SECRET
npx wrangler secret put HASH_SECRET
npx wrangler secret put SIMHASH_SALT
npx wrangler secret put TURNSTILE_SECRET_KEY
npx wrangler secret put WEB3FORMS_KEY

# 4) توليد تعريفات الأنواع ثم النشر
npx wrangler types
npx wrangler deploy

# 5) مراقبة السجلات المنقّاة وقرارات SHADOW_MODE مباشرةً
npx wrangler tail
```

> **ملاحظة:** لإنشاء أسرار عشوائية قوية لـ `FORM_HMAC_SECRET` و`HASH_SECRET` و`SIMHASH_SALT`:
> ```bash
> node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
> ```

---

## 5. ربط الواجهة الأمامية بالـ Worker

بعد نشر الـ Worker، افتح `index.html` وضع رابط الـ Worker ومفتاح Turnstile العام داخل `window.AEGIS_CONFIG`:

```js
window.AEGIS_CONFIG = {
  workerUrl: "https://albaik-feedback-aegis6.<اسم-حسابك>.workers.dev",
  turnstileSiteKey: "<YOUR_TURNSTILE_SITE_KEY>",
  turnstileMode: "invisible", // أو "managed" لوضع interaction-only
  powWorkerUrl: "pow-worker.js",
  formSelector: "#form"
};
```

> **تذكير الخصوصية (Turnstile Privacy Addendum):** عند تفعيل وضع `Invisible` في Cloudflare Turnstile، يجب الإشارة إلى **Cloudflare Turnstile Privacy Addendum** داخل صفحة سياسة الخصوصية الخاصة بالموقع.

---

## 6. المعايرة بوضع المراقبة (`SHADOW_MODE`)

يبدأ `worker/wrangler.jsonc` افتراضياً بـ:
```jsonc
"SHADOW_MODE": "true"
```
- في هذا الوضع:
  - تبقى الفخاخ الصريحة (`Honeypot`، توقيع `HMAC` غير صالح، الإرسال بأقل من `3` ثوانٍ، فشل `Turnstile`، والتكرار المطابق `dup`) **عاملةً وحقيقيةً**.
  - قرارات `step_up_pow` و`shadow_drop` اللوجستية وتجاوز `GCRA` لـ IPv4 تُسجّل بصيغة JSON منظمة (`{ shadow: true, decision, prob, reasons, ipFamily }`) عبر `console.log` وتُمرّر الشكوى مع وسم مراقبة خفيف.
- راقب السجلات عبر `npx wrangler tail` لمدة أسبوع تقريباً، وعندما تتأكد من دقة الحدود وعدم وجود إنذارات كاذبة، غيّر القيمة إلى `"SHADOW_MODE": "false"` ثم أعد النشر عبر `npx wrangler deploy`.

---

## 7. ميزانية الخطة المجانية وخيار الترقية المجانية مستقبلاً

- **Cloudflare Workers KV Free:** `100,000` قراءة/يوم + `1,000` كتابة/يوم.
- يكتب محرك **Aegis-6** حد أقصى **8 مفاتيح فقط** لكل شكوى مقبولة (`pow` + `dup` + `lsh:b0..b3` + `anc` + `dev`):
  - `1,000 ÷ 8` = **حتى `125` شكوى مقبولة يومياً مجاناً بالكامل**!
  - كل البوتات المرفوضة قبل المرحلة 8 تستهلك **`0` كتابة KV**.
- عند تجاوز هذا الحجم مستقبلاً، يمكن الترقية المجانية إلى:
  - **Cloudflare D1** (`100,000` صف مكتوب/يوم، `5 GB` تخزين)
  - أو **SQLite-backed Durable Objects** (`100,000` صف مكتوب/يوم، `5 GB` تخزين)
  لتحقيق اتساق ذري عالمي.
