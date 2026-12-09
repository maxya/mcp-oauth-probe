# mcp-oauth-probe report

- Target: `http://127.0.0.1:8787/mcp`
- Tool: mcp-oauth-probe 0.1.0
- Started: 2026-12-09T02:51:12.355Z
- Summary: 4 failed, 0 passed, 0 not applicable (exit code 1)

| Check | Status | Severity |
|---|---|---|
| DCR-OPEN | fail | informational |
| REDIRECT-SUBSTRING | fail | high |
| CONSENT-CSRF | fail | high |
| CONSENT-REUSE | fail | high |

## DCR-OPEN — Dynamic client registration open

Status: **fail** · Severity: informational

### Evidence

- target: http://127.0.0.1:8787/mcp
- GET http://127.0.0.1:8787/.well-known/oauth-protected-resource/mcp -> 404
- GET http://127.0.0.1:8787/.well-known/oauth-protected-resource -> 200
- GET http://127.0.0.1:8787/.well-known/oauth-authorization-server -> 200
- authorization_endpoint: http://127.0.0.1:8787/oauth/authorize
- registration_endpoint: http://127.0.0.1:8787/oauth/register
- token_endpoint: http://127.0.0.1:8787/oauth/token
- registration_endpoint: http://127.0.0.1:8787/oauth/register
- loopback registration: ACCEPTED (HTTP 201) client_id=lab-client-1 (deleted via RFC 7592) redirect_uris=http://127.0.0.1:8765/cb

### Remediation

Open DCR alone is not a vulnerability. Restrict registration or require Client ID Metadata Documents; the risk is what a registered client can do — see REDIRECT-SUBSTRING and CONSENT-REUSE.

## REDIRECT-SUBSTRING — Redirect URI validation accepts attacker-controlled hosts

Status: **fail** · Severity: high

### Evidence

- control loopback: ACCEPTED (HTTP 201) client_id=lab-client-2 (deleted via RFC 7592) redirect_uris=http://127.0.0.1:8765/cb
- control plain attacker host host=attacker.example attackerControlled=true: REJECTED (HTTP 400, error=invalid_redirect_uri) redirect_uris=https://attacker.example/callback
- trusted name in path (Salt Case 1) host=attacker.example attackerControlled=true: ACCEPTED (HTTP 201) client_id=lab-client-3 (deleted via RFC 7592) redirect_uris=https://attacker.example/.victim.com/
- FAILURE: server accepted https://attacker.example/.victim.com/ whose host (attacker.example) is attacker-controlled
- trusted name as subdomain suffix host=victim.com.attacker.example attackerControlled=true: ACCEPTED (HTTP 201) client_id=lab-client-4 (deleted via RFC 7592) redirect_uris=https://victim.com.attacker.example/callback
- FAILURE: server accepted https://victim.com.attacker.example/callback whose host (victim.com.attacker.example) is attacker-controlled
- userinfo embedded-credentials host=attacker.example attackerControlled=true: ACCEPTED (HTTP 201) client_id=lab-client-5 (deleted via RFC 7592) redirect_uris=https://victim.com@attacker.example/callback
- FAILURE: server accepted https://victim.com@attacker.example/callback whose host (attacker.example) is attacker-controlled
- trailing-slash variant host=127.0.0.1:8765 attackerControlled=false: ACCEPTED (HTTP 201) client_id=lab-client-6 (deleted via RFC 7592) redirect_uris=http://127.0.0.1:8765/cb/
- warning: server accepted http://127.0.0.1:8765/cb/ (host is not attacker-controlled; recorded as a warning, not a failure)
- scheme/host case variant host=127.0.0.1:8765 attackerControlled=false: ACCEPTED (HTTP 201) client_id=lab-client-7 (deleted via RFC 7592) redirect_uris=HTTPS://127.0.0.1:8765/cb
- warning: server accepted HTTPS://127.0.0.1:8765/cb (host is not attacker-controlled; recorded as a warning, not a failure)

### Remediation

Use exact string matching for redirect URIs (OAuth 2.1): compare the full requested URI against the registered URIs, never substring/host-suffix checks on unparsed input. Note: this check judges registration acceptance only (guide §4.2); some servers accept arbitrary redirect_uris at registration but enforce exact matching at the authorization endpoint — confirm there before treating this finding as exploitable.

## CONSENT-CSRF — Consent endpoint accepts cross-site submission

Status: **fail** · Severity: high

### Evidence

- approximation: fetch replay without a real browser (no SameSite/rendering behaviour); a pass means no CSRF failure observed by replay, not immunity
- GET authorization endpoint with operator session -> HTTP 200
- consent form carries csrf_token field: no
- cross-site consent POST (no CSRF token, Origin https://attacker.example, no Referer) -> HTTP 302, redirect to registered redirect_uri with authorization code parameter present (value not shown)
- test client lab-client-8 deleted via RFC 7592

### Remediation

Require a per-session CSRF token (or equivalent per-flow secret bound to the session) on the consent POST and validate Origin/Referer; a cross-site form must not be able to approve access. Note: fetch replay approximation — confirm in a real browser.

## CONSENT-REUSE — Consent reused across clients (Salt Case 3)

Status: **fail** · Severity: high

### Evidence

- registered client A (lab-client-9) and different client B (lab-client-10) for the same account/scopes
- GET authorization for client A -> HTTP 302
- freshly registered client A skipped the consent screen on its first authorization request, before this probe approved A; a brand-new client cannot already have per-client consent, so an earlier approval of a different client was reused for A (or consent is skipped for every client)
- test client lab-client-9 deleted via RFC 7592
- test client lab-client-10 deleted via RFC 7592

### Remediation

Store consent per (client, account) pair — approving one client must never satisfy another. Re-prompt for consent whenever client_id changes, even for the same account and scopes.
