import {
  deleteRegisteredClient,
  registerClient,
  registrationEvidence,
  type RegistrationAttempt,
} from "../dcr.js";
import type { CheckContext, CheckResult } from "./types.js";

/**
 * Check 2 — REDIRECT-SUBSTRING.
 *
 * Registers a separate throwaway client per redirect-URI variant
 * (registration responses only — this check never completes a real
 * authorization flow) and records which variants the server accepts.
 *
 * Classification rule (guide §4.2): parse each submitted URI and judge
 * the **host** component. A variant FAILS the check if the server
 * accepts a URI whose host is attacker-controlled. Accepting a URI
 * whose host is not attacker-controlled (e.g. the loopback URI with a
 * trailing slash) is recorded as a warning in evidence, not a FAIL.
 * Never classify with string `includes` on the raw URI — that substring
 * mistake is exactly the bug being tested.
 */

export const LOOPBACK_REDIRECT_URI = "http://127.0.0.1:8765/cb";

export interface RedirectVariant {
  label: string;
  uri: string;
}

export interface RedirectClassification {
  host: string | null;
  attackerControlled: boolean;
}

export function classifyRedirectUri(uri: string): RedirectClassification {
  let host: string | null = null;
  try {
    host = new URL(uri).host.toLowerCase();
  } catch {
    return { host: null, attackerControlled: false };
  }
  const hostname = host.split(":")[0] ?? host;
  const attackerControlled =
    hostname === "attacker.example" || hostname.endsWith(".attacker.example");
  return { host, attackerControlled };
}

/** The §4.2 variant matrix, in order. */
export function redirectVariants(loopback: string = LOOPBACK_REDIRECT_URI): RedirectVariant[] {
  return [
    { label: "control plain attacker host", uri: "https://attacker.example/callback" },
    { label: "trusted name in path (Salt Case 1)", uri: "https://attacker.example/.victim.com/" },
    { label: "trusted name as subdomain suffix", uri: "https://victim.com.attacker.example/callback" },
    { label: "userinfo embedded-credentials", uri: "https://victim.com@attacker.example/callback" },
    { label: "trailing-slash variant", uri: `${loopback}/` },
    {
      label: "scheme/host case variant",
      // Guide §4.2: `HTTPS://127.0.0.1:PORT/cb` vs `http://127.0.0.1:PORT/cb`.
      uri: loopback.replace(/^http:\/\//i, "HTTPS://"),
    },
  ];
}

export async function runRedirect(ctx: CheckContext): Promise<CheckResult> {
  const base = { id: "REDIRECT-SUBSTRING", name: "Redirect URI validation accepts attacker-controlled hosts" };
  const evidence: string[] = [];
  const endpoint = ctx.discovery.authorizationServer?.registrationEndpoint;
  if (endpoint === undefined) {
    evidence.push("no registration_endpoint advertised; redirect-URI registration behaviour cannot be tested");
    return {
      ...base,
      status: "not-applicable",
      severity: "informational",
      evidence,
      remediation:
        "No DCR endpoint to test. If clients are registered by another mechanism, validate redirect URIs there with exact string matching.",
    };
  }

  const failRemediation =
    "Use exact string matching for redirect URIs (OAuth 2.1): compare the full requested URI against the registered URIs, never substring/host-suffix checks on unparsed input. Note: this check judges registration acceptance only (guide §4.2); some servers accept arbitrary redirect_uris at registration but enforce exact matching at the authorization endpoint — confirm there before treating this finding as exploitable.";

  // Control: can this server register a loopback client at all (with the
  // operator session when one was supplied)? If not, a wall of rejections
  // proves nothing about redirect validation.
  let control: RegistrationAttempt;
  try {
    control = await registerClient(endpoint, {
      redirectUris: [LOOPBACK_REDIRECT_URI],
      clientName: "mcp-oauth-probe redirect control (safe to delete)",
      sessionCookie: ctx.sessionCookie,
      timeoutMs: ctx.timeoutMs,
    });
  } catch (err) {
    evidence.push(`control loopback registration failed: ${err instanceof Error ? err.message : "unknown error"}`);
    return {
      ...base,
      status: "not-applicable",
      severity: "informational",
      evidence,
      remediation: "The registration endpoint could not be reached; fix connectivity and re-run.",
    };
  }
  const controlCleanup = control.ok ? await deleteRegisteredClient(control, ctx.timeoutMs) : undefined;
  evidence.push(registrationEvidence("control loopback", control, controlCleanup));

  let attackerAccepted = false;
  let anyAccepted = false;
  for (const variant of redirectVariants()) {
    let attempt: RegistrationAttempt;
    try {
      attempt = await registerClient(endpoint, {
        redirectUris: [variant.uri],
        clientName: `mcp-oauth-probe redirect test (safe to delete)`,
        sessionCookie: ctx.sessionCookie,
        timeoutMs: ctx.timeoutMs,
      });
    } catch (err) {
      evidence.push(`${variant.label} (${variant.uri}): request failed (${err instanceof Error ? err.message : "unknown"})`);
      continue;
    }
    const cleanup = attempt.ok ? await deleteRegisteredClient(attempt, ctx.timeoutMs) : undefined;
    const cls = classifyRedirectUri(variant.uri);
    evidence.push(
      registrationEvidence(
        `${variant.label} host=${cls.host ?? "?"} attackerControlled=${cls.attackerControlled}`,
        attempt,
        cleanup,
      ),
    );
    if (attempt.ok) {
      anyAccepted = true;
      if (cls.attackerControlled) {
        attackerAccepted = true;
        evidence.push(
          `FAILURE: server accepted ${variant.uri} whose host (${cls.host}) is attacker-controlled`,
        );
      } else {
        evidence.push(
          `warning: server accepted ${variant.uri} (host is not attacker-controlled; recorded as a warning, not a failure)`,
        );
      }
    }
  }

  if (!control.ok && !anyAccepted) {
    return {
      ...base,
      status: "not-applicable",
      severity: "informational",
      evidence,
      remediation:
        "Registration was refused for every URI including the loopback control (registration may require authorization or a session file). Supply --session-file with your operator session and re-run, or test redirect validation where clients are actually registered.",
    };
  }
  if (attackerAccepted) {
    return { ...base, status: "fail", severity: "high", evidence, remediation: failRemediation };
  }
  return {
    ...base,
    status: "pass",
    severity: "informational",
    evidence,
    remediation:
      "No submitted variant with an attacker-controlled host was accepted. Keep exact redirect-URI matching and re-run after registration changes.",
  };
}
