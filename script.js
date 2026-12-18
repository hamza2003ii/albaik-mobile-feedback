// ===== رابط سيرفر الحماية (Cloudflare Worker) =====
// عند وضع الرابط هنا، يتم فحص البوتات وحد الـ IP (3 محاولات/ساعة) على السيرفر
// ويمكنك بعدها إفراغ WEB3FORMS_KEY في السطر التالي لإخفائه تماماً عن المتصفح
var WORKER_URL = "";
// ===== مفتاح Web3Forms =====
var WEB3FORMS_KEY = "29f4f652-59a8-4146-b366-bfe683c5e94a";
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
  if (!emp) { $("err").textContent = "اكتب اسم الموظف"; return; }
  if (emp.length < 2) { $("err").textContent = "اكتب اسم الموظف بشكل صحيح"; return; }
  if (!rating) { $("err").textContent = "اختر عدد النجوم"; return; }
  var rawPhone = $("cphone").value.trim();
  if (rawPhone && rawPhone.replace(/[^0-9]/g, "").length < 7) {
    $("err").textContent = "تأكد من كتابة رقم الهاتف بشكل صحيح أو اتركه فارغاً";
    return;
  }
  $("err").textContent = "";
  var cn = $("cname").value.trim() || "غير مذكور", cp = rawPhone || "غير مذكور";
  var bn = BRANCHES[branch] || "غير محدد";
  var dn = DEPTS[dept].n;
  var subject = "البيك موبايل - تقييم جديد - " + bn + " - قسم " + dn + " - " + emp + " (" + rating + "/5)";

  isSubmitting = true;
  btn.disabled = true;
  btn.textContent = "جاري الإرسال...";

  var elapsedMs = formOpenedAt ? Date.now() - formOpenedAt : MIN_SUBMIT_MS;
  var requestUrl = WORKER_URL || "https://api.web3forms.com/submit";
  var requestBody = WORKER_URL
    ? {
        branch: branch,
        dept: dept,
        emp: emp,
        rating: rating,
        notes: notes,
        cname: $("cname").value.trim(),
        cphone: rawPhone,
        botcheck: "",
        elapsed_ms: elapsedMs
      }
    : {
        access_key: WEB3FORMS_KEY,
        botcheck: "",
        subject: subject,
        from_name: "البيك موبايل - صندوق الشكاوى",
        "الفرع": bn,
        "القسم": dn,
        "الموظف": emp,
        "التقييم": rating + " / 5 (" + labels[rating] + ")",
        "الملاحظات": notes || "لا يوجد",
        "اسم الزبون": cn,
        "رقم الهاتف": cp
      };

  fetch(requestUrl, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "Accept": "application/json"
    },
    body: JSON.stringify(requestBody)
  })
    .then(function (res) {
      return res.json().then(function (data) {
        if (!res.ok || !data.success) {
          var err = new Error((data && data.message) || "HTTP " + res.status);
          err.userMessage = (WORKER_URL && data && data.message) ? data.message : "";
          throw err;
        }
        return data;
      });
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

// ===== تبديل الوضع الليلي والنهاري =====
var MOON_ICON = SV + "<path d='M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z'/></svg>";
var SUN_ICON = SV + "<circle cx='12' cy='12' r='5'/><line x1='12' y1='1' x2='12' y2='3'/><line x1='12' y1='21' x2='12' y2='23'/><line x1='4.22' y1='4.22' x2='5.64' y2='5.64'/><line x1='18.36' y1='18.36' x2='19.78' y2='19.78'/><line x1='1' y1='12' x2='3' y2='12'/><line x1='21' y1='12' x2='23' y2='12'/><line x1='4.22' y1='19.78' x2='5.64' y2='18.36'/><line x1='18.36' y1='5.64' x2='19.78' y2='4.22'/></svg>";
var themeBtn = $("theme-toggle");
function applyTheme(t) {
  document.documentElement.setAttribute("data-theme", t);
  if (themeBtn) {
    themeBtn.innerHTML = t === "dark"
      ? SUN_ICON + "<span>نهاري</span>"
      : MOON_ICON + "<span>ليلي</span>";
  }
}
var savedTheme = null;
try { savedTheme = localStorage.getItem("albaik_theme"); } catch (e) {}
var mq = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)");
applyTheme(savedTheme || (mq && mq.matches ? "dark" : "light"));
if (themeBtn) {
  themeBtn.onclick = function () {
    var next = document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark";
    applyTheme(next);
    try { localStorage.setItem("albaik_theme", next); } catch (e) {}
  };
}
if (mq && mq.addEventListener) {
  mq.addEventListener("change", function (e) {
    var stored = null;
    try { stored = localStorage.getItem("albaik_theme"); } catch (err) {}
    if (!stored) applyTheme(e.matches ? "dark" : "light");
  });
}
