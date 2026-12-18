# تفعيل حماية الـ IP (3 محاولات/ساعة) وحظر البوتات عبر Cloudflare Worker

ملف `worker.js` هو **السيرفر الوسيط المجاني** الذي يطبّق:
- حد أقصى **3 محاولات كل ساعة لكل IP حقيقي**.
- كشف وحظر البوتات (User-Agent + Origin + Honeypot + سرعة التعبئة + Turnstile اختياري).
- إخفاء `WEB3FORMS_KEY` تماماً عن المتصفح.

---

## الخطوات (حوالي 3 دقائق، بدون تنزيل أي برامج)

### 1) إنشاء Worker مجاني
1. افتح حساب مجاني (أو سجّل دخول) على: https://dash.cloudflare.com
2. من القائمة الجانبية ادخل إلى **Workers & Pages** → **Create** → **Create Worker**.
3. سمّه مثلاً: `albaik-feedback-guard` ثم اضغط **Deploy**.
4. اضغط **Edit code**، امسح الكود الموجود، والصق كامل محتوى ملف **`worker.js`**.
5. اضغط **Deploy**.
6. انسخ رابط الـ Worker (سيكون بهذا الشكل):
   `https://albaik-feedback-guard.<اسم-حسابك>.workers.dev`

### 2) إضافة المفتاح السري `WEB3FORMS_KEY`
1. داخل صفحة الـ Worker → **Settings** → **Variables and Secrets** → **Add**.
2. اختر النوع **Secret**.
3. الاسم: `WEB3FORMS_KEY`
4. القيمة: مفتاح Web3Forms الخاص بك (الموجود في `script.js` أو في لوحة تحكم Web3Forms).
5. اضغط **Deploy / Save**.

### 3) ربط قاعدة بيانات KV لعدّ المحاولات بدقة عالمياً (مُوصى به)
1. من القائمة الجانبية: **Storage & Databases** → **KV** → **Create namespace**.
2. سمّها: `RATE_LIMIT_KV`.
3. ارجع للـ Worker → **Settings** → **Bindings** → **Add** → **KV Namespace**.
4. Variable name: `RATE_LIMIT_KV`
5. اختر الـ namespace التي أنشأتها، ثم اضغط **Deploy**.

### 4) ربط الموقع بالـ Worker وإخفاء المفتاح
1. افتح `script.js`.
2. ضع رابط الـ Worker داخل `WORKER_URL`:
   ```js
   var WORKER_URL = "https://albaik-feedback-guard.<اسم-حسابك>.workers.dev";
   ```
3. احذف قيمة `WEB3FORMS_KEY` من `script.js` (اتركها `""`) لأنه صار مخزناً بأمان داخل Cloudflare.
4. ارفع التعديل إلى GitHub.

### 5) (اختياري) تفعيل Cloudflare Turnstile
- من Cloudflare → **Turnstile** → أضف دومين `hamza2003ii.github.io`.
- ضع الـ **Secret Key** داخل متغيرات الـ Worker باسم `TURNSTILE_SECRET`.
- أخبرني بعدها لأضيف لك صندوق Turnstile في `index.html` و`script.js`.

> **نصيحة إضافية:** بعد تفعيل الـ Worker، يُفضّل أن تنشئ مفتاح Web3Forms جديد (أو تغيّره) وتضعه فقط داخل `worker.js` في Cloudflare حتى يكون المفتاح القديم لا يعمل لأي شخص شافه من قبل.
