import { fetchText, postJson, oauthErrorCode, tryParseJson } from "./http.js";

/**
 * Dynamic Client Registration (RFC 7591) and its RFC 7592 cleanup.
 *
 * The tool registers throwaway test clients, then deletes each one via
 * `DELETE registration_client_uri` with the registration access token
 * when the server returns one. If it cannot, the registering check
 * (in a `finally` block) records the `client_id` for manual cleanup.
 * Client secrets and registration access tokens are never put into
 * evidence, reports, or terminal output.
 */

export interface RegistrationAttempt {
  status: number;
  ok: boolean;
  clientId?: string;
  registrationClientUri?: string;
  registrationAccessToken?: string;
  redirectUris: string[];
  error?: string;
}

export interface RegisterOptions {
  redirectUris: string[];
  clientName: string;
  /** Operator session cookie, sent only when a check needs an authenticated registration (lab fixed variant). */
  sessionCookie?: string;
  timeoutMs: number;
}

export async function registerClient(
  registrationEndpoint: string,
  options: RegisterOptions,
): Promise<RegistrationAttempt> {
  const headers: Record<string, string> = {};
  if (options.sessionCookie !== undefined) headers["cookie"] = options.sessionCookie;
  const res = await postJson(
    registrationEndpoint,
    {
      client_name: options.clientName,
      redirect_uris: options.redirectUris,
      grant_types: ["authorization_code"],
      response_types: ["code"],
      token_endpoint_auth_method: "none",
    },
    { headers, timeoutMs: options.timeoutMs },
  );
  const parsed = tryParseJson(res.text);
  const rec =
    parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null;
  if (!res.ok || rec === null) {
    return {
      status: res.status,
      ok: false,
      redirectUris: options.redirectUris,
      error: oauthErrorCode(res.text) ?? `http_${res.status}`,
    };
  }
  const clientId = typeof rec["client_id"] === "string" ? rec["client_id"] : undefined;
  if (clientId === undefined) {
    return {
      status: res.status,
      ok: false,
      redirectUris: options.redirectUris,
      error: "malformed_registration_response",
    };
  }
  return {
    status: res.status,
    ok: true,
    clientId,
    registrationClientUri:
      typeof rec["registration_client_uri"] === "string" ? rec["registration_client_uri"] : undefined,
    registrationAccessToken:
      typeof rec["registration_access_token"] === "string" ? rec["registration_access_token"] : undefined,
    redirectUris: options.redirectUris,
  };
}

export type CleanupOutcome = "deleted" | "manual-cleanup";

/** RFC 7592 DELETE. Degrades gracefully when the server returned no token/URI. */
export async function deleteRegisteredClient(
  attempt: RegistrationAttempt,
  timeoutMs: number,
): Promise<CleanupOutcome> {
  if (attempt.registrationClientUri === undefined || attempt.registrationAccessToken === undefined) {
    return "manual-cleanup";
  }
  try {
    const res = await fetchText(attempt.registrationClientUri, {
      method: "DELETE",
      headers: {
        authorization: `Bearer ${attempt.registrationAccessToken}`,
        accept: "application/json",
      },
      timeoutMs,
    });
    return res.ok || res.status === 404 ? "deleted" : "manual-cleanup";
  } catch {
    return "manual-cleanup";
  }
}

/** One evidence line describing a registration + its cleanup outcome. */
export function registrationEvidence(label: string, attempt: RegistrationAttempt, cleanup?: CleanupOutcome): string {
  if (!attempt.ok) {
    return `${label}: REJECTED (HTTP ${attempt.status}${attempt.error ? `, error=${attempt.error}` : ""}) redirect_uris=${attempt.redirectUris.join(",")}`;
  }
  const suffix =
    cleanup === "deleted"
      ? "deleted via RFC 7592"
      : cleanup === "manual-cleanup"
        ? "NOT deleted (no usable registration_client_uri/access token — delete this client_id manually)"
        : "";
  return `${label}: ACCEPTED (HTTP ${attempt.status}) client_id=${attempt.clientId ?? "?"}${suffix ? ` (${suffix})` : ""} redirect_uris=${attempt.redirectUris.join(",")}`;
}
