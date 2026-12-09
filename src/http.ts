import { USER_AGENT } from "./version.js";

/**
 * Thin fetch wrapper used by every probe.
 *
 * - Redirects are never followed automatically (`redirect: "manual"`):
 *   the tool must see redirect targets itself (consent checks judge a
 *   flow by whether the server redirects with an authorization code).
 * - A per-request timeout (default 10 s) keeps a hanging server from
 *   hanging the whole scan.
 * - Errors are normalized to short, secret-free messages.
 */

export const DEFAULT_TIMEOUT_MS = 10_000;

export interface HttpResponseInfo {
  status: number;
  ok: boolean;
  location: string | null;
  contentType: string | null;
  text: string;
}

export interface HttpRequestOptions {
  method?: string;
  headers?: Record<string, string>;
  body?: string;
  timeoutMs?: number;
}

/** Parse a response body as JSON without throwing. */
export function tryParseJson(text: string): unknown {
  try {
    return JSON.parse(text) as unknown;
  } catch {
    return null;
  }
}

/**
 * Extract an OAuth `error` code from a JSON body, truncated and scrubbed.
 * Never returns free-form server text beyond a short token, so evidence
 * stays one-line and cannot smuggle secrets into reports.
 */
export function oauthErrorCode(text: string): string | null {
  const parsed = tryParseJson(text);
  if (parsed === null || typeof parsed !== "object") return null;
  const err = (parsed as Record<string, unknown>)["error"];
  if (typeof err !== "string") return null;
  const cleaned = err.replace(/[^A-Za-z0-9_.:-]/g, "").slice(0, 80);
  return cleaned.length > 0 ? cleaned : null;
}

export async function fetchText(
  url: string,
  options: HttpRequestOptions = {},
): Promise<HttpResponseInfo> {
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      method: options.method ?? "GET",
      headers: { "user-agent": USER_AGENT, ...(options.headers ?? {}) },
      body: options.body,
      redirect: "manual",
      signal: controller.signal,
    });
    const text = await res.text();
    return {
      status: res.status,
      ok: res.ok,
      location: res.headers.get("location"),
      contentType: res.headers.get("content-type"),
      text,
    };
  } catch (err) {
    throw new Error(describeFetchError(url, err));
  } finally {
    clearTimeout(timer);
  }
}

export async function postForm(
  url: string,
  fields: Record<string, string>,
  options: Omit<HttpRequestOptions, "body" | "method"> = {},
): Promise<HttpResponseInfo> {
  const body = new URLSearchParams(fields).toString();
  return fetchText(url, {
    ...options,
    method: "POST",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      ...(options.headers ?? {}),
    },
    body,
  });
}

export async function postJson(
  url: string,
  payload: unknown,
  options: Omit<HttpRequestOptions, "body" | "method"> = {},
): Promise<HttpResponseInfo> {
  return fetchText(url, {
    ...options,
    method: "POST",
    headers: {
      "content-type": "application/json",
      accept: "application/json",
      ...(options.headers ?? {}),
    },
    body: JSON.stringify(payload),
  });
}

function describeFetchError(url: string, err: unknown): string {
  let host = url;
  try {
    host = new URL(url).host;
  } catch {
    /* keep raw url */
  }
  if (err instanceof Error) {
    if (err.name === "AbortError") return `request to ${host} timed out`;
    const cause = (err as { cause?: unknown }).cause;
    const code =
      cause !== null && typeof cause === "object" && "code" in cause
        ? String((cause as { code: unknown }).code)
        : err.message;
    return `request to ${host} failed (${code})`;
  }
  return `request to ${host} failed`;
}
