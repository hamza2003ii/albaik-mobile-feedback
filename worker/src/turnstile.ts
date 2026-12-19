/**
 * عميل التحقق الخلفي من Cloudflare Turnstile (siteverify) مع timeout وفحص hostname.
 */

import { AEGIS_CONFIG } from "./config.ts";

export interface TurnstileVerifyResult {
  ok: boolean;
  errorCodes: string[];
  hostname?: string;
  timedOut?: boolean;
}

interface SiteverifyApiResponse {
  success?: boolean;
  hostname?: string;
  "error-codes"?: string[];
}

export async function verifyTurnstile(params: {
  token: string | undefined | null;
  secretKey: string;
  remoteIp: string;
  allowedHostnames: string[];
  allowTestHostname: boolean;
  fetchImpl?: typeof fetch;
}): Promise<TurnstileVerifyResult> {
  const token = typeof params.token === "string" ? params.token.trim() : "";
  if (!token || token.length > 2048) {
    return { ok: false, errorCodes: ["missing-or-invalid-token"] };
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), AEGIS_CONFIG.TURNSTILE_TIMEOUT_MS);
  const doFetch = params.fetchImpl ?? fetch;

  try {
    const formData = new FormData();
    formData.append("secret", params.secretKey);
    formData.append("response", token);
    if (params.remoteIp && params.remoteIp !== "0.0.0.0") {
      formData.append("remoteip", params.remoteIp);
    }

    const res = await doFetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", {
      method: "POST",
      body: formData,
      signal: controller.signal
    });

    if (!res.ok) {
      return { ok: false, errorCodes: [`http-${res.status}`] };
    }

    const data = (await res.json()) as SiteverifyApiResponse;
    if (!data || data.success !== true) {
      return {
        ok: false,
        errorCodes: Array.isArray(data?.["error-codes"]) ? data["error-codes"] : ["verify-failed"]
      };
    }

    const returnedHost = (data.hostname || "").toLowerCase();
    // ملاحظة: مفاتيح الاختبار الرسمية من Cloudflare تعيد دائماً hostname = "example.com"
    const isTestHost = params.allowTestHostname && returnedHost === "example.com";
    const allowedSet = new Set(params.allowedHostnames.map((h) => h.trim().toLowerCase()).filter(Boolean));

    if (!isTestHost && allowedSet.size > 0 && (!returnedHost || !allowedSet.has(returnedHost))) {
      return {
        ok: false,
        hostname: returnedHost,
        errorCodes: ["hostname-mismatch"]
      };
    }

    return { ok: true, hostname: returnedHost, errorCodes: [] };
  } catch (err) {
    const isAbort = err instanceof Error && err.name === "AbortError";
    return {
      ok: false,
      timedOut: isAbort,
      errorCodes: [isAbort ? "timeout" : "network-error"]
    };
  } finally {
    clearTimeout(timer);
  }
}
