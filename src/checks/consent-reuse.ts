import { deleteRegisteredClient, registerClient, type RegistrationAttempt } from "../dcr.js";
import { fetchText, postForm } from "../http.js";
import type { CheckContext, CheckResult } from "./types.js";
import { LOOPBACK_REDIRECT_URI } from "./redirect.js";
import { advancesFlow, authorizeUrl, parseFormFields } from "./consent-csrf.js";

/**
 * Check 4 — CONSENT-REUSE (Salt Labs Case 3). The differentiator.
 *
 * With the operator's own account: approve client A (the
 * "official-style" client) through the real consent form, then start
 * an authorization for a *different* registered client B with the
 * same account and scopes. If the server skips the consent screen
 * for B on the strength of A's approval, consent is keyed by account
 * instead of by (client, account) — and a self-registered attacker
 * client inherits the user's trust in the official integration.
 *
 * FAIL if consent is skipped for B. PASS if B is shown its own
 * consent form. The authorization code value is never shown.
 */

const STATE_A = "mcp-oauth-probe-reuse-a";
const STATE_B = "mcp-oauth-probe-reuse-b";

export async function runConsentReuse(ctx: CheckContext): Promise<CheckResult> {
  const base = { id: "CONSENT-REUSE", name: "Consent reused across clients (Salt Case 3)" };
  const evidence: string[] = [];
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
  const sessionCookie = ctx.sessionCookie;
  const authOrigin = new URL(authEndpoint).origin;

  const attempts: RegistrationAttempt[] = [];
  try {
    const a = await registerClient(regEndpoint, {
      redirectUris: [LOOPBACK_REDIRECT_URI],
      clientName: "mcp-oauth-probe official-style client A (safe to delete)",
      sessionCookie,
      timeoutMs: ctx.timeoutMs,
    }).catch(() => null);
    if (a === null || !a.ok || a.clientId === undefined) {
      evidence.push("could not register client A; session may not be accepted for registration");
      return { ...base, status: "not-applicable", severity: "informational", evidence, remediation: "Ensure the session in --session-file is logged in and allowed to register clients, then re-run." };
    }
    attempts.push(a);

    const b = await registerClient(regEndpoint, {
      redirectUris: [LOOPBACK_REDIRECT_URI],
      clientName: "mcp-oauth-probe second client B (safe to delete)",
      sessionCookie,
      timeoutMs: ctx.timeoutMs,
    }).catch(() => null);
    if (b === null || !b.ok || b.clientId === undefined) {
      evidence.push("could not register client B; session may not be accepted for registration");
      return { ...base, status: "not-applicable", severity: "informational", evidence, remediation: "Ensure the session in --session-file is logged in and allowed to register clients, then re-run." };
    }
    attempts.push(b);
    evidence.push(`registered client A (${a.clientId}) and different client B (${b.clientId}) for the same account/scopes`);

    // 1) Approve A through its real consent form (fields + same-origin Origin).
    const getA = await fetchText(authorizeUrl(authEndpoint, a.clientId, LOOPBACK_REDIRECT_URI, STATE_A), {
      headers: { cookie: sessionCookie, accept: "text/html" },
      timeoutMs: ctx.timeoutMs,
    });
    evidence.push(`GET authorization for client A -> HTTP ${getA.status}`);
    if (getA.status >= 300 && getA.status < 400 && advancesFlow(getA.status, getA.location, getA.text)) {
      // Client A was registered moments ago by this check, so it cannot
      // already hold per-client consent. Skipping its consent screen on
      // first use means an earlier approval of a *different* client (by
      // anyone, including the CONSENT-CSRF replay earlier in this scan)
      // was applied to A — that is exactly Salt Case 3.
      evidence.push(
        "freshly registered client A skipped the consent screen on its first authorization request, before this probe approved A; a brand-new client cannot already have per-client consent, so an earlier approval of a different client was reused for A (or consent is skipped for every client)",
      );
      return {
        ...base,
        status: "fail",
        severity: "high",
        evidence,
        remediation:
          "Store consent per (client, account) pair — approving one client must never satisfy another. Re-prompt for consent whenever client_id changes, even for the same account and scopes.",
      };
    }
    const fieldsA = parseFormFields(getA.text);
    if (fieldsA["client_id"] === undefined) {
      evidence.push("no consent form observed for client A; session may be invalid — inconclusive");
      return { ...base, status: "not-applicable", severity: "informational", evidence, remediation: "Verify the session file holds a logged-in Cookie header for the authorization server, then re-run." };
    }
    const postA = await postForm(authEndpoint, { ...fieldsA, approve: fieldsA["approve"] ?? "Approve" }, {
      headers: { cookie: sessionCookie, origin: authOrigin, accept: "text/html" },
      timeoutMs: ctx.timeoutMs,
    });
    const approvedA = advancesFlow(postA.status, postA.location, postA.text);
    evidence.push(
      `legitimate consent POST for client A (form fields as issued, same-origin Origin) -> HTTP ${postA.status}` +
        (approvedA ? ", flow advanced with authorization code parameter (value not shown)" : ", flow did NOT advance"),
    );
    if (!approvedA) {
      evidence.push("baseline: could not approve client A through the consent form, so cross-client reuse cannot be judged");
      return { ...base, status: "not-applicable", severity: "informational", evidence, remediation: "Inspect the consent flow manually; it may need JavaScript or a different form shape than a fetch replay can drive." };
    }

    // 2) Start an authorization for B. Consent form shown => PASS. Skipped => FAIL.
    const getB = await fetchText(authorizeUrl(authEndpoint, b.clientId, LOOPBACK_REDIRECT_URI, STATE_B), {
      headers: { cookie: sessionCookie, accept: "text/html" },
      timeoutMs: ctx.timeoutMs,
    });
    const skipped = getB.status >= 300 && getB.status < 400 && advancesFlow(getB.status, getB.location, getB.text);
    evidence.push(
      `GET authorization for different client B (same account, same scopes) -> HTTP ${getB.status}` +
        (skipped
          ? ", redirect with authorization code parameter present (value not shown) — consent screen SKIPPED for B"
          : getB.status === 200
            ? ", consent form shown for B"
            : ", no consent form and no code redirect observed"),
    );
    if (skipped) {
      return {
        ...base,
        status: "fail",
        severity: "high",
        evidence,
        remediation:
          "Store consent per (client, account) pair — approving one client must never satisfy another. Re-prompt for consent whenever client_id changes, even for the same account and scopes.",
      };
    }
    if (getB.status === 200 && parseFormFields(getB.text)["client_id"] !== undefined) {
      return {
        ...base,
        status: "pass",
        severity: "informational",
        evidence,
        remediation:
          "Client B was shown its own consent form after A was approved. Keep consent keyed per (client, account) and re-run after changes.",
      };
    }
    evidence.push("inconclusive: client B neither showed a consent form nor advanced with a code");
    return { ...base, status: "not-applicable", severity: "informational", evidence, remediation: "Inspect the consent flow manually with a browser for client B." };
  } catch (err) {
    evidence.push(`consent-reuse probe failed: ${err instanceof Error ? err.message : "unknown error"}`);
    return { ...base, status: "not-applicable", severity: "informational", evidence, remediation: "Fix connectivity and re-run." };
  } finally {
    for (const attempt of attempts) {
      const cleanup = await deleteRegisteredClient(attempt, ctx.timeoutMs).catch(() => "manual-cleanup" as const);
      evidence.push(
        cleanup === "deleted"
          ? `test client ${attempt.clientId} deleted via RFC 7592`
          : `test client ${attempt.clientId} could NOT be deleted via RFC 7592; delete it manually`,
      );
    }
  }
}
