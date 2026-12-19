import assert from "node:assert/strict";
import { test } from "node:test";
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
  normalizeArabic,
  shannonEntropy,
  simhash64,
  splitLshBands4
} from "../src/aegis-core.ts";
import { normalizeIp, sha256Bytes } from "../src/crypto.ts";

test("normalizeArabic: همزات وتشكيل وتطويل وأرقام وإيموجي وتكرار", () => {
  const a = normalizeArabic("أَحْمَدُ إِسْمَاعِيلَ ـــ الخدمةُ مُمْتااااازةٌ ١٢٣!! 😍");
  const b = normalizeArabic("احمد اسماعيل الخدمه ممتاازه 987");
  assert.equal(a, b);
  assert.ok(a.includes("###"));
  assert.ok(!a.includes("😍"));
  assert.ok(!a.includes("ـ"));
});

test("simhash64 + hamming64 + splitLshBands4: تشابه عالٍ بعد تعديل الهمزات والأرقام", () => {
  const salt = "test-salt";
  const t1 = normalizeArabic("السلام عليكم عندي شكوى بخصوص تصليح شاشة هاتف رقم 12345 في فرع الثقافة");
  const t2 = normalizeArabic("السلام عليكم عندى شكوي بخصوص تصليح شاشه هاتف رقم ٩٨٧٦٥ في فرع الثقافه");
  const t3 = normalizeArabic("خدمة المبيعات سريعة جداً والأسعار مناسبة وموظف الاستقبال متعاون");

  const h1 = simhash64(t1, salt);
  const h2 = simhash64(t2, salt);
  const h3 = simhash64(t3, salt);

  assert.equal(hamming64(h1, h2), 0);
  assert.ok(hamming64(h1, h3) > 8);

  const bands1 = splitLshBands4(h1);
  const bands2 = splitLshBands4(h2);
  assert.equal(bands1.length, 4);
  assert.ok(bands1.some((band, idx) => band === bands2[idx]));
});

test("shannonEntropy + bigramUniqueness: تمييز الحشو عن النص الطبيعي", () => {
  const spam = "ااااااااااااااااااااااااااااااااااااااااا";
  const normal = "تأخر استلام الجهاز يومين بعد الموعد المحدد بدون أي تواصل من الفرع";
  assert.ok(shannonEntropy(spam) < 1.0);
  assert.ok(shannonEntropy(normal) > 3.2);
  assert.ok(bigramUniqueness(spam) < 0.2);
  assert.ok(bigramUniqueness(normal) > 0.7);
});

test("hasUrl: كشف الروابط", () => {
  assert.equal(hasUrl("اضغط هنا https://spam.example.com"), true);
  assert.equal(hasUrl("شكوى عادية عن التأخير في الصيانة"), false);
});

test("evaluateGcra: يسمح بالـ burst حتى limit ثم يرفض limit + 1 مع retryAfter", () => {
  let tat = 0;
  const now = 10000;
  const limit = 2;
  const windowSec = 3600;

  const r1 = evaluateGcra(tat, now, limit, windowSec, 1);
  assert.equal(r1.allowed, true);
  tat = r1.nextTat;

  const r2 = evaluateGcra(tat, now, limit, windowSec, 1);
  assert.equal(r2.allowed, true);
  tat = r2.nextTat;

  const r3 = evaluateGcra(tat, now, limit, windowSec, 1);
  assert.equal(r3.allowed, false);
  assert.ok(r3.retryAfter > 0);
});

test("decayRisk + computePowDifficulty: التلاشي الأسّي والصعوبة التكيّفية", () => {
  const half = decayRisk(2.0, 1000, 1000 + 3600, 3600);
  assert.ok(Math.abs(half - 1.0) < 0.01);

  assert.equal(computePowDifficulty(0, 14, 22, 2), 14);
  assert.equal(computePowDifficulty(2.5, 14, 22, 2), 19);
  assert.equal(computePowDifficulty(10, 14, 22, 2), 22);
});

test("hasLeadingZeroBits: فحص الأصفار الثنائية الرائدة", async () => {
  assert.equal(hasLeadingZeroBits(new Uint8Array([0x00, 0x3f]), 10), true);
  assert.equal(hasLeadingZeroBits(new Uint8Array([0x00, 0x40]), 10), false);
  const digest = await sha256Bytes("hello");
  assert.equal(hasLeadingZeroBits(digest, 0), true);
});

test("correlateAnchors + detectCookieChurn: سيناريو حذف الكوكيز وتغيير IP", () => {
  const stored = {
    tat: 1000,
    risk: 0.5,
    lastTs: 900,
    cks: ["ck_old"],
    hw: "hw_1",
    sw: "sw_1",
    net: "net_1"
  };

  // حذف الكوكي فقط (نفس الجهاز ونفس الشبكة) => 0.30 + 0.25 + 0.20 = 0.75
  const sameNet = correlateAnchors(
    { ckHash: null, hwHash: "hw_1", swHash: "sw_1", netHash: "net_1" },
    stored
  );
  assert.equal(sameNet, 0.75);

  // حذف الكوكي + تغيير الشبكة (نفس الجهاز) => 0.30 + 0.25 = 0.55
  const diffNet = correlateAnchors(
    { ckHash: null, hwHash: "hw_1", swHash: "sw_1", netHash: "net_2" },
    stored
  );
  assert.equal(diffNet, 0.55);

  assert.equal(
    detectCookieChurn({ ipFamily: "ipv4", distinctCkCount: 2, cookieMissingWithDevMatch: true }),
    true
  );
  assert.equal(
    detectCookieChurn({ ipFamily: "ipv6", distinctCkCount: 4, cookieMissingWithDevMatch: false }),
    true
  );
});

test("evaluateRisk: قرار بشري طبيعي مقابل بوت واضح", () => {
  const human = evaluateRisk({
    anchorMatch: 0,
    cookieChurned: false,
    simhashNearHit: false,
    lowEntropy: false,
    lowBigramRatio: false,
    fastDwell: false,
    roboticIki: false,
    fullPaste: false,
    webdriverFlag: false,
    hasUrl: false,
    turnstilePassed: true
  });
  assert.equal(human.decision, "allow");
  assert.ok(human.probability < 0.35);

  const bot = evaluateRisk({
    anchorMatch: 0.75,
    cookieChurned: true,
    simhashNearHit: true,
    lowEntropy: true,
    lowBigramRatio: false,
    fastDwell: true,
    roboticIki: true,
    fullPaste: true,
    webdriverFlag: true,
    hasUrl: true,
    turnstilePassed: false
  });
  assert.equal(bot.decision, "shadow_drop");
  assert.ok(bot.probability >= 0.85);
});

test("normalizeIp: تحويل IPv4-mapped IPv6 وقطع IPv6 على /64", () => {
  assert.deepEqual(normalizeIp("::ffff:192.0.2.1"), { prefix: "192.0.2.1", family: "ipv4" });
  assert.deepEqual(normalizeIp("2001:db8:abcd:12::99"), {
    prefix: "2001:0db8:abcd:0012::/64",
    family: "ipv6"
  });
});
