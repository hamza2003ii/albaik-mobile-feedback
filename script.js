// ===== إعدادات الحماية Aegis-6 (Cloudflare Worker) =====
// يتم ضبط رابط الـ Worker ومفتاح Turnstile العام داخل window.AEGIS_CONFIG في index.html
// تم حذف WEB3FORMS_KEY نهائياً من الواجهة الأمامية ونقله إلى Worker Secrets.
var WORKER_URL = (window.AEGIS_CONFIG && window.AEGIS_CONFIG.workerUrl) || "";
// ===== روابط شريط التواصل (عدّل الأرقام والحسابات هون) =====
var DEFAULT_CONTACT = {
  phone: "",     // مثال: "0790000000"
  whatsapp: "",  // مثال: "962790000000" (بدون +)
  facebook: "https://www.facebook.com/share/1APvfhHvvV/?mibextid=wwXIfr",
  instagram: "https://www.instagram.com/albaikmobile?jplx=N3JyeHJ4aGg4bm5i"
};
var BRANCH_CONTACTS = {
  clinics:  { phone: "0797150407", whatsapp: "962797150407" },
  thaqafa:  { phone: "0788820188", whatsapp: "962788820188" },
  badeaa:   { phone: "0790762276", whatsapp: "962790762276" },
  yousfi:   { phone: "0795999054", whatsapp: "962795999054" },
  naasan:   { phone: "0796016420", whatsapp: "962796016420" }
};
// =========================================================
var SV = "<svg viewBox='0 0 24 24' fill='none' stroke='currentColor' stroke-width='2' stroke-linecap='round' stroke-linejoin='round'>";
var PIN_ICON = SV + "<path d='M21 10c0 7-9 13-9 13s-9-6-9-13a9 9 0 0 1 18 0z'/><circle cx='12' cy='10' r='3'/></svg>";
var BRANCHES = {
  clinics: "فرع دوار العيادات",
  thaqafa: "فرع دوار الثقافة",
  badeaa: "فرع مستشفى بديعة",
  yousfi: "فرع دوار اليوسفي",
  naasan: "فرع النعسان"
};
var DEPTS = {maintenance:{n:"الصيانة",i:SV + "<path d='M14.7 6.3a1 1 0 0 0 0 1.4l1.6 1.6a1 1 0 0 0 1.4 0l3.77-3.77a6 6 0 0 1-7.94 7.94l-6.91 6.91a2.12 2.12 0 0 1-3-3l6.91-6.91a6 6 0 0 1 7.94-7.94l-3.76 3.76z'/></svg>",c:"m"}, sales:{n:"المبيعات",i:SV + "<path d='M6 2 3 6v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2V6l-3-4z'/><path d='M3 6h18'/><path d='M16 10a4 4 0 0 1-8 0'/></svg>",c:"s"}};
// ===== إعدادات الحماية من السبام =====
var COOLDOWN_MS = 10 * 60 * 1000; // 10 دقائق بين كل تقييم وآخر من نفس الجهاز
var MIN_SUBMIT_MS = 2000;         // أقل مدة طبيعية لتعبئة النموذج (ثانيتان)
var LAST_SUBMIT_KEY = "albaik_last_submit";
// =========================================================
var branch = null, dept = null, rating = 0, formOpenedAt = 0, isSubmitting = false;
var labels = ["", "سيئ جداً", "سيئ", "مقبول", "جيد", "ممتاز"];
var $ = function (id) { return document.getElementById(id); };
function setHash(h) { try { history.replaceState(null, "", "#" + h); } catch (e) {} }
function updateBar(b) {
  var c = (BRANCH_CONTACTS && BRANCH_CONTACTS[b]) || {};
  var phone = c.phone || DEFAULT_CONTACT.phone;
  var wa = c.whatsapp || DEFAULT_CONTACT.whatsapp;
  var fb = c.facebook || DEFAULT_CONTACT.facebook;
  var ig = c.instagram || DEFAULT_CONTACT.instagram;
  $("bar-call").href = phone ? "tel:" + phone : "#";
  $("bar-wa").href = wa ? "https://wa.me/" + wa.replace(/[^0-9]/g, "") : "#";
  $("bar-fb").href = fb || "#";
  $("bar-ig").href = ig || "#";
}
function show(id) {
  ["branch", "home", "form", "done"].forEach(function (v) { $(v).classList.toggle("show", v === id); });
  var showBar = id !== "branch";
  $("app-bar").classList.toggle("show", showBar);
  document.body.classList.toggle("has-bar", showBar);
  var lead = $("lead");
  if (id === "branch") {
    lead.textContent = "اختر الفرع اللي بدك تقيّم الخدمة فيه";
    lead.style.display = "";
  } else if (id === "home") {
    lead.textContent = "اختر القسم اللي بدك تقيّم الخدمة فيه";
    lead.style.display = "";
  } else {
    lead.style.display = "none";
  }
  window.scrollTo(0, 0);
}
function openBranch(b) {
  branch = b;
  dept = null;
  var html = PIN_ICON + "<span>" + BRANCHES[b] + "</span>";
  $("branch-badge").innerHTML = html;
  $("form-branch-badge").innerHTML = html;
  updateBar(b);
  show("home");
  setHash(b);
}
function openDept(d) {
  dept = d;
  formOpenedAt = Date.now();
  $("err").textContent = "";
  $("badge").innerHTML = DEPTS[d].i + "<span>قسم " + DEPTS[d].n + "</span>";
  $("badge").className = "badge " + DEPTS[d].c;
  show("form");
  setHash(branch ? branch + "/" + d : d);
}
function goBranches() { branch = null; dept = null; show("branch"); setHash(""); }
function home() { dept = null; if (!branch) { goBranches(); return; } show("home"); setHash(branch); }
Array.prototype.forEach.call(document.querySelectorAll("[data-branch]"), function (b) {
  b.onclick = function () { openBranch(b.getAttribute("data-branch")); };
});
Array.prototype.forEach.call(document.querySelectorAll("[data-go]"), function (b) {
  b.onclick = function () { openDept(b.getAttribute("data-go")); };
});
$("back-branch").onclick = goBranches;
$("back").onclick = home;
$("again").onclick = function () {
  rating = 0; $("hint").textContent = "";
  ["emp", "notes", "cname", "cphone"].forEach(function (i) { $(i).value = ""; });
  if ($("botcheck")) $("botcheck").checked = false;
  var websiteEl = document.querySelector('input[name="website"]');
  if (websiteEl) websiteEl.value = "";
  if (window.AegisClient && window.AegisClient.resetTurnstile) window.AegisClient.resetTurnstile();
  if (window.AegisClient && window.AegisClient.fetchChallenge) window.AegisClient.fetchChallenge(true);
  Array.prototype.forEach.call($("stars").children, function (c) { c.classList.remove("on"); });
  goBranches();
};
for (var i = 1; i <= 5; i++) {
  (function (n) {
    var b = document.createElement("button");
    b.type = "button"; b.textContent = "★"; b.setAttribute("aria-label", n + " من 5");
    b.onclick = function () {
      rating = n;
      Array.prototype.forEach.call($("stars").children, function (c, k) { c.classList.toggle("on", k < n); });
      $("hint").textContent = labels[n];
    };
    $("stars").appendChild(b);
  })(i);
}
function getRemainingCooldown() {
  try {
    var last = parseInt(localStorage.getItem(LAST_SUBMIT_KEY), 10);
    if (!last || isNaN(last)) return 0;
    var diff = COOLDOWN_MS - (Date.now() - last);
    return diff > 0 ? diff : 0;
  } catch (e) {
    return 0;
  }
}
$("send").onclick = function () {
  if (isSubmitting) return;
  var websiteTrap = document.querySelector('input[name="website"]');
  if (websiteTrap && websiteTrap.value.trim()) {
    show("done");
    return;
  }
  var botcheck = $("botcheck");
  if (botcheck && botcheck.checked) {
    show("done");
    return;
  }
  var remaining = getRemainingCooldown();
  if (remaining > 0) {
    var mins = Math.ceil(remaining / 60000);
    $("err").textContent = mins > 1
      ? "تم إرسال تقييم مؤخراً. يرجى الانتظار " + mins + " دقائق قبل إرسال تقييم جديد."
      : "تم إرسال تقييم مؤخراً. يرجى الانتظار دقيقة قبل إرسال تقييم جديد.";
    return;
  }
  if (formOpenedAt && Date.now() - formOpenedAt < MIN_SUBMIT_MS) {
    $("err").textContent = "يرجى التمهل قليلاً ثم المحاولة مرة أخرى.";
    return;
  }
  var btn = $("send");
  var emp = $("emp").value.trim(), notes = $("notes").value.trim();
  if (emp && emp.length < 2) { $("err").textContent = "اكتب اسم الموظف بشكل صحيح"; return; }
  if (!rating) { $("err").textContent = "اختر عدد النجوم"; return; }
  var rawPhone = $("cphone").value.trim();
  if (rawPhone && rawPhone.replace(/[^0-9]/g, "").length < 7) {
    $("err").textContent = "تأكد من كتابة رقم الهاتف بشكل صحيح أو اتركه فارغاً";
    return;
  }
  $("err").textContent = "";
  isSubmitting = true;
  btn.disabled = true;
  btn.textContent = "جاري الإرسال...";

  if (!window.AegisClient || !WORKER_URL) {
    $("err").textContent = "تعذر الإرسال حالياً، يرجى تفعيل رابط سيرفر الحماية.";
    isSubmitting = false;
    btn.disabled = false;
    btn.textContent = "إرسال";
    return;
  }

  window.AegisClient.submitProtected({
    branch: branch,
    dept: dept,
    emp: emp,
    rating: rating,
    notes: notes,
    cname: $("cname").value.trim(),
    cphone: rawPhone
  })
    .then(function (result) {
      var res = result.res;
      var data = result.data || {};
      if (!res.ok || !data.success) {
        var err = new Error(data.message || "HTTP " + res.status);
        err.userMessage = data.message || "";
        throw err;
      }
      return data;
    })
    .then(function () {
      try { localStorage.setItem(LAST_SUBMIT_KEY, String(Date.now())); } catch (e) {}
      show("done");
    })
    .catch(function (err) {
      $("err").textContent = (err && err.userMessage)
        ? err.userMessage
        : "تعذر الإرسال حالياً، تأكد من الاتصال وحاول مرة أخرى.";
    })
    .finally(function () {
      isSubmitting = false;
      btn.disabled = false;
      btn.textContent = "إرسال";
    });
};
var parts = location.hash.replace("#", "").split("/");
if (BRANCHES[parts[0]]) {
  openBranch(parts[0]);
  if (DEPTS[parts[1]]) openDept(parts[1]);
}
