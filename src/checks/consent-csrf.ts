import { deleteRegisteredClient, registerClient } from "../dcr.js";
import { fetchText, postForm } from "../http.js";
import type { CheckContext, CheckResult } from "./types.js";
import { LOOPBACK_REDIRECT_URI } from "./redirect.js";

/**
 * Check 3 — CONSENT-CSRF.
 *
 * Using the operator's own logged-in session (cookie from
 * --session-file, never printed), register a throwaway client, load
 * its consent form, then replay the consent POST the way a cross-site
 * form would: no CSRF token, foreign `Origin`, no `Referer`.
 *
 * HONEST LIMIT: this is a fetch replay, not a real browser test. A
 * browser enforces SameSite cookie behaviour and renders the page;
 * `fetch` cannot reproduce that. Every result of this check carries
 * that note. A pass means "no CSRF failure observed by replay", not
 * "immune to consent CSRF". (`mcp-authprobe` tests this in a real
 * browser; this tool does not in v1.)
 */

export const CSRF_APPROXIMATION_NOTE =
  "approximation: fetch replay without a real browser (no SameSite/rendering behaviour); a pass means no CSRF failure observed by replay, not immunity";

/** Parse hidden form fields (name/value in either attribute order). */
export function parseFormFields(html: string): Record<string, string> {
  const fields: Record<string, string> = {};
  const inputRe = /<input\b[^>]*>/gi;
  for (const match of html.matchAll(inputRe)) {
    const tag = match[0];
    const name = /name\s*=\s*"([^"]*)"/i.exec(tag)?.[1];
    const value = /value\s*=\s*"([^"]*)"/i.exec(tag)?.[1];
    if (name !== undefined) fields[name] = value ?? "";
  }
  return fields;
}

export function authorizeUrl(endpoint: string, clientId: string, redirectUri: string, state: string): string {
  const url = new URL(endpoint);
  url.searchParams.set("response_type", "code");
  url.searchParams.set("client_id", clientId);
  url.searchParams.set("redirect_uri", redirectUri);
  url.searchParams.set("scope", "openid");
  url.searchParams.set("state", state);
  return url.toString();
}

/** True when a response advanced the flow: a redirect carrying a code parameter (value never shown). */
export function advancesFlow(status: number, location: string | null, body: string): boolean {
  if (location !== null) {
    try {
      if (new URL(location).searchParams.has("code")) return true;
    } catch {
      if (/[?&]code=/.test(location)) return true;
    }
  }
  if (status >= 300 && status < 400 && location !== null) return false;
  return /[?&]code=/.test(body);
}

const STATE = "mcp-oauth-probe-csrf";

export async function runConsentCsrf(ctx: CheckContext): Promise<CheckResult> {
  const base = { id: "CONSENT-CSRF", name: "Consent endpoint accepts cross-site submission" };
  const evidence: string[] = [CSRF_APPROXIMATION_NOTE];
  if (ctx.sessionCookie === undefined) {
    evidence.push("no session file supplied; checks 3-4 need the operator's own logged-in session via --session-file");
    return {
      ...base,
      status: "not-applicable",
      severity: "informational",
      evidence,
      remediation:
        "Create a session file containing your logged-in Cookie header (one line, chmod 600) and pass --session-file to run the consent checks.",
    };
  }
  const authEndpoint = ctx.discovery.authorizationServer?.authorizationEndpoint;
  const regEndpoint = ctx.discovery.authorizationServer?.registrationEndpoint;
  if (authEndpoint === undefined || regEndpoint === undefined) {
    evidence.push("authorization_endpoint and/or registration_endpoint missing from metadata; consent flow cannot be exercised");
    return {
      ...base,
      status: "not-applicable",
      severity: "informational",
      evidence,
      remediation: "Publish complete authorization-server metadata, or exercise the consent flow manually with a browser.",
    };
  }

  let attempt;
  try {
    attempt = await registerClient(regEndpoint, {
      redirectUris: [LOOPBACK_REDIRECT_URI],
      clientName: "mcp-oauth-probe consent-csrf test client (safe to delete)",
      sessionCookie: ctx.sessionCookie,
      timeoutMs: ctx.timeoutMs,
    });
  } catch (err) {
    evidence.push(`test-client registration failed: ${err instanceof Error ? err.message : "unknown error"}`);
    return { ...base, status: "not-applicable", severity: "informational", evidence, remediation: "Fix connectivity and re-run." };
  }
  if (!attempt.ok || attempt.clientId === undefined) {
    evidence.push(
      `could not register a test client (HTTP ${attempt.status}${attempt.error ? `, error=${attempt.error}` : ""}); session may not be accepted for registration`,
    );
    return {
      ...base,
      status: "not-applicable",
      severity: "informational",
      evidence,
      remediation:
        "Ensure the session in --session-file is logged in and allowed to register clients, then re-run.",
    };
  }

  try {
    const clientId = attempt.clientId;
    const getRes = await fetchText(authorizeUrl(authEndpoint, clientId, LOOPBACK_REDIRECT_URI, STATE), {
      headers: { cookie: ctx.sessionCookie, accept: "text/html" },
      timeoutMs: ctx.timeoutMs,
    });
    evidence.push(`GET authorization endpoint with operator session -> HTTP ${getRes.status}`);
    if (getRes.status >= 300 && getRes.status < 400) {
      evidence.push("server redirected instead of showing a consent form (consent may already be granted for this account, or login required); inconclusive");
      return {
        ...base,
        status: "not-applicable",
        severity: "informational",
        evidence,
        remediation: "Use a fresh test account/client with no prior consent, logged in via --session-file, and re-run.",
      };
    }
    const fields = parseFormFields(getRes.text);
    if (fields["client_id"] === undefined) {
      evidence.push("no consent form fields observed in the response; session may be invalid or the flow differs — inconclusive");
      return {
        ...base,
        status: "not-applicable",
        severity: "informational",
        evidence,
        remediation:
          "Verify the session file holds a logged-in Cookie header for the authorization server, then re-run. A real-browser check (e.g. mcp-authprobe consent-check) covers flows a replay cannot.",
      };
    }
    evidence.push(
      `consent form carries csrf_token field: ${fields["csrf_token"] !== undefined ? "yes" : "no"}`,
    );

    // Cross-site replay: only the fields a foreign form could know.
    // No CSRF token (even if the form issued one), foreign Origin, no Referer.
    const postRes = await postForm(authEndpoint, {
      client_id: clientId,
      redirect_uri: LOOPBACK_REDIRECT_URI,
      scope: "openid",
      state: STATE,
      approve: "Approve",
    }, {
      headers: { cookie: ctx.sessionCookie, origin: "https://attacker.example", accept: "text/html" },
      timeoutMs: ctx.timeoutMs,
    });
    const advanced = advancesFlow(postRes.status, postRes.location, postRes.text);
    evidence.push(
      `cross-site consent POST (no CSRF token, Origin https://attacker.example, no Referer) -> HTTP ${postRes.status}` +
        (postRes.location !== null ? `, redirect to registered redirect_uri${/[?&]code=/.test(postRes.location) ? " with authorization code parameter present (value not shown)" : " without a code parameter"}` : ""),
    );
    if (advanced) {
      return {
        ...base,
        status: "fail",
        severity: "high",
        evidence,
        remediation:
          "Require a per-session CSRF token (or equivalent per-flow secret bound to the session) on the consent POST and validate Origin/Referer; a cross-site form must not be able to approve access. Note: fetch replay approximation — confirm in a real browser.",
      };
    }
    return {
      ...base,
      status: "pass",
      severity: "informational",
      evidence,
      remediation:
        "The replayed cross-site POST was refused. Keep the CSRF token / same-origin validation, and confirm with a real-browser test: this replay cannot reproduce SameSite cookie behaviour.",
    };
  } catch (err) {
    evidence.push(`consent replay failed: ${err instanceof Error ? err.message : "unknown error"}`);
    return { ...base, status: "not-applicable", severity: "informational", evidence, remediation: "Fix connectivity and re-run." };
  } finally {
    const cleanup = await deleteRegisteredClient(attempt, ctx.timeoutMs).catch(() => "manual-cleanup" as const);
    if (cleanup === "manual-cleanup") {
      evidence.push(`test client ${attempt.clientId} could not be deleted via RFC 7592; delete it manually`);
    } else {
      evidence.push(`test client ${attempt.clientId} deleted via RFC 7592`);
    }
  }
}
