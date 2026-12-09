import { deleteRegisteredClient, registerClient, registrationEvidence } from "../dcr.js";
import type { CheckContext, CheckResult } from "./types.js";
import { LOOPBACK_REDIRECT_URI } from "./redirect.js";

/**
 * Check 1 — DCR-OPEN.
 *
 * Attempts one anonymous Dynamic Client Registration with a loopback
 * redirect URI. Accepted means anonymous registration is open.
 *
 * Severity is informational by design: open DCR alone is not a
 * vulnerability (Salt Labs is explicit about this). The evidence and
 * remediation say so in plain words.
 */
export async function runDcrOpen(ctx: CheckContext): Promise<CheckResult> {
  const base = {
    id: "DCR-OPEN",
    name: "Dynamic client registration open",
  };
  const evidence: string[] = [...ctx.discovery.evidence, ...ctx.discovery.warnings.map((w) => `warning: ${w}`)];
  const endpoint = ctx.discovery.authorizationServer?.registrationEndpoint;
  if (endpoint === undefined) {
    evidence.push("no registration_endpoint advertised; dynamic client registration is not offered");
    return {
      ...base,
      status: "pass",
      severity: "informational",
      evidence,
      remediation:
        "No registration endpoint is advertised, so there is no open DCR surface. If you later enable DCR or Client ID Metadata Documents, re-run this probe.",
    };
  }

  evidence.push(`registration_endpoint: ${endpoint}`);
  // Anonymous attempt on purpose: this check asks whether *anyone* can register.
  let attempt;
  try {
    attempt = await registerClient(endpoint, {
      redirectUris: [LOOPBACK_REDIRECT_URI],
      clientName: "mcp-oauth-probe dcr-open test client (safe to delete)",
      timeoutMs: ctx.timeoutMs,
    });
  } catch (err) {
    evidence.push(`registration request failed: ${err instanceof Error ? err.message : "unknown error"}`);
    return {
      ...base,
      status: "not-applicable",
      severity: "informational",
      evidence,
      remediation: "The registration endpoint could not be reached; fix connectivity and re-run.",
    };
  }

  let cleanup: "deleted" | "manual-cleanup" | undefined;
  try {
    if (attempt.ok) cleanup = await deleteRegisteredClient(attempt, ctx.timeoutMs);
    evidence.push(registrationEvidence("loopback registration", attempt, cleanup));
    if (attempt.ok) {
      return {
        ...base,
        status: "fail",
        severity: "informational",
        evidence,
        remediation:
          "Open DCR alone is not a vulnerability. Restrict registration or require Client ID Metadata Documents; the risk is what a registered client can do — see REDIRECT-SUBSTRING and CONSENT-REUSE.",
      };
    }
    return {
      ...base,
      status: "pass",
      severity: "informational",
      evidence,
      remediation:
        "Anonymous registration with a loopback redirect was refused. Keep registration restricted (or require Client ID Metadata Documents) and re-check after changes.",
    };
  } finally {
    if (attempt.ok && cleanup === undefined) {
      await deleteRegisteredClient(attempt, ctx.timeoutMs).catch(() => undefined);
    }
  }
}
