/**
 * إعادة إرسال الشكوى النظيفة إلى وجهتها الأصلية (Web3Forms) عبر Secrets فقط.
 * يتضمن تنظيف وهروب HTML/XSS/Markdown لمنع أي حقن محتوى.
 */

import { BRANCHES, DEPTS, RATING_LABELS } from "./config.ts";

export interface CleanComplaint {
  referenceId: string;
  branchKey: string;
  deptKey: string;
  emp: string;
  rating: number;
  notes: string;
  cname: string;
  cphone: string;
  flagged?: boolean;
  riskProb?: number;
  shadowNote?: string;
}

/**
 * تنظيف النص من أحرف التحكم وهروب HTML/XSS لمنع الحقن في رسائل البريد الإلكتروني.
 */
export function escapeHtml(input: string): string {
  return input
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

/**
 * تنظيف نص الحقول قبل إرسالها إلى Web3Forms مع الحفاظ على القراءة العربية الطبيعية.
 */
export function sanitizeField(input: string, maxLen: number): string {
  const trimmed = input
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, "")
    .trim()
    .slice(0, maxLen);
  return escapeHtml(trimmed);
}

export async function deliverToWeb3Forms(
  complaint: CleanComplaint,
  web3formsKey: string,
  fetchImpl: typeof fetch = fetch
): Promise<{ ok: boolean; status: number }> {
  if (!web3formsKey) {
    return { ok: false, status: 500 };
  }

  const branchName = BRANCHES[complaint.branchKey] || "غير محدد";
  const deptName = DEPTS[complaint.deptKey] || "غير محدد";
  const empClean = sanitizeField(complaint.emp, 60) || "غير مذكور";
  const notesClean = sanitizeField(complaint.notes, 2000) || "لا يوجد";
  const cnameClean = sanitizeField(complaint.cname, 60) || "غير مذكور";
  const cphoneClean = sanitizeField(complaint.cphone, 20) || "غير مذكور";
  const ratingLabel = RATING_LABELS[complaint.rating] || "";

  let flagTag = "";
  if (complaint.flagged && typeof complaint.riskProb === "number") {
    flagTag = ` [مراجعة: ${Math.round(complaint.riskProb * 100)}%]`;
  } else if (complaint.shadowNote) {
    flagTag = ` [مراقبة: ${escapeHtml(complaint.shadowNote)}]`;
  }

  const subject = `البيك موبايل - تقييم جديد [${complaint.referenceId}]${flagTag} - ${branchName} - قسم ${deptName} - ${empClean} (${complaint.rating}/5)`;

  try {
    const res = await fetchImpl("https://api.web3forms.com/submit", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json"
      },
      body: JSON.stringify({
        access_key: web3formsKey,
        subject,
        from_name: "البيك موبايل - صندوق الشكاوى",
        "رقم المرجع": complaint.referenceId,
        "الفرع": branchName,
        "القسم": deptName,
        "الموظف": empClean,
        "التقييم": `${complaint.rating} / 5 (${ratingLabel})`,
        "الملاحظات": notesClean,
        "اسم الزبون": cnameClean,
        "رقم الهاتف": cphoneClean,
        ...(complaint.flagged && typeof complaint.riskProb === "number"
          ? { "تنبيه الحماية": `احتمال سبام ${(complaint.riskProb * 100).toFixed(1)}%` }
          : {})
      })
    });

    const data = (await res.json().catch(() => null)) as { success?: boolean } | null;
    if (!res.ok || !data || !data.success) {
      return { ok: false, status: 502 };
    }
    return { ok: true, status: 200 };
  } catch {
    return { ok: false, status: 502 };
  }
}
