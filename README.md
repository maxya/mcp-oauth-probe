# mcp-oauth-probe

Run Salt Labs' six OAuth checks against your own MCP server in 60 seconds — DCR, redirect, consent, pass/fail.

A small, zero-runtime-dependency CLI that answers one question: *can a self-registered OAuth client turn one malicious link into account access through this server?* It runs four Salt Labs checks (open dynamic client registration, redirect-URI validation, consent CSRF, and cross-client consent reuse) against a remote MCP server **you own or are explicitly authorized to test**, and prints pass/fail per check.

> **The honest wedge.** [`mcp-authprobe`](https://github.com/Enigmacker/mcp-authprobe) covers most of this — 21 active checks, a real-browser consent-CSRF test, refresh-token replay, and more — and if you want a full authorization audit program, use it. This tool exists for two narrower reasons: the Salt Case 3 check (cross-client consent reuse), which does not appear in `mcp-authprobe`'s published check list as of this writing, and minimalism — the Salt checklist only, one command, no ownership-proof ceremony, no browser, no CI integration. This is the smoke test; `mcp-authprobe` is the security program.

## Install

```sh
# run without installing (after publish)
npx mcp-oauth-probe --help

# or install globally
npm install -g mcp-oauth-probe
```

From source (requires Node ≥ 22):

```sh
git clone https://github.com/maxya/mcp-oauth-probe.git
cd mcp-oauth-probe
npm install
npm run build
node dist/cli.js --help
```

Zero runtime dependencies. TypeScript is a dev-only build dependency; the shipped CLI uses only Node's built-in `fetch`.

## Quick start

```sh
# Scan your own server (default: public URL only; private targets need --allow-private)
npx mcp-oauth-probe scan https://mcp.example.com/mcp --i-own-this

# Same, with a session cookie for the consent checks (file, mode 600, never CLI arg)
npx mcp-oauth-probe scan https://mcp.example.com/mcp --i-own-this --session-file ./session.txt

# Machine-readable output
npx mcp-oauth-probe scan https://mcp.example.com/mcp --i-own-this --json report.json --markdown summary.md

# Lab: a deliberately vulnerable local MCP + OAuth server on 127.0.0.1,
# so every check can be demoed safely in a minute
npx mcp-oauth-probe lab
npx mcp-oauth-probe scan http://127.0.0.1:8787/mcp --allow-private
```

The lab session cookie is `session=lab-operator` (lab only):

```sh
printf 'session=lab-operator\n' > session.txt && chmod 600 session.txt
npx mcp-oauth-probe scan http://127.0.0.1:8787/mcp --i-own-this --allow-private --session-file ./session.txt
```

Run `npx mcp-oauth-probe lab --fixed` for the fixed lab variant (strict redirect matching, CSRF token required, per-client consent, session-required registration). The vulnerable lab fails all four checks (exit 1); the fixed lab passes all four (exit 0). A rendered example is in [`examples/sample-report.md`](examples/sample-report.md).

### Example output

Against the vulnerable lab (`mcp-oauth-probe lab`, scan with the lab session above) — every Salt failure mode present:

```
FAIL DCR-OPEN — Dynamic client registration open (target: http://127.0.0.1:8787/mcp)
FAIL REDIRECT-SUBSTRING — Redirect URI validation accepts attacker-controlled hosts (…)
FAIL CONSENT-CSRF — Consent endpoint accepts cross-site submission (approximation: fetch replay …)
FAIL CONSENT-REUSE — Consent reused across clients (Salt Case 3) (…)
4 failed, 0 passed, 0 N/A — exit 1 (at least one check failed)
```

Against the fixed lab (`mcp-oauth-probe lab --fixed`, same scan) — the boring output you want:

```
PASS DCR-OPEN — Dynamic client registration open (…)
PASS REDIRECT-SUBSTRING — Redirect URI validation accepts attacker-controlled hosts (…)
PASS CONSENT-CSRF — Consent endpoint accepts cross-site submission (…)
PASS CONSENT-REUSE — Consent reused across clients (Salt Case 3) (…)
0 failed, 4 passed, 0 N/A — exit 0 (all checks pass or are not applicable)
```

The parenthetical is the first line of each check's evidence (full evidence, per-variant HTTP statuses, and remediation are in the `--json`/`--markdown` reports — see `examples/sample-report.md`).

### Consent checks against your own server

Checks 3–4 need your own logged-in session on the target. Without `--session-file` they report `not-applicable` and checks 1–2 still run. To supply a session:

1. In your browser, log in to your server's authorization server with a **test account you control**.
2. Open DevTools → Network, reload a page on the authorization server, click a request to it, and copy the `Cookie` request header value (one line, e.g. `session=xyz; other=abc`).
3. Save it exactly as one line and lock it down:

```sh
printf '%s\n' 'session=xyz; other=abc' > session.txt && chmod 600 session.txt
npx mcp-oauth-probe scan https://mcp.example.com/mcp --i-own-this --session-file ./session.txt
```

The file must be mode `0600` (the CLI refuses otherwise), the cookie is sent only to your target's authorization server for checks 3–4, and it never appears in terminal output or reports. Use a dedicated test account — the consent checks approve test clients for that account (and clean them up afterwards).

## Exit codes

| Code | Meaning |
|---|---|
| `0` | All checks pass (or are not applicable). |
| `1` | At least one check failed. |
| `2` | Usage/probe error: target unreachable, no OAuth surface found, authorization basis missing (`--i-own-this` absent), `--session-file` unreadable or wrong mode, invalid flags. |

## The four checks

All checks run in order 1 → 4. A check that cannot run (missing endpoint, missing session file for checks 3–4) reports `not-applicable` with a reason — it never silently passes.

| # | ID | What the probe does | Pass / Fail |
|---|---|---|---|
| 1 | `DCR-OPEN` | Discover the OAuth surface (RFC 9728 + RFC 8414). Attempt anonymous DCR registration with a loopback redirect. | **FAIL** (informational severity) if open registration accepts arbitrary clients. Open DCR alone is not a vulnerability — Salt Labs is explicit about this, and the report says so. |
| 2 | `REDIRECT-SUBSTRING` | Register separate test clients with redirect-URI variants (plain attacker host; trusted name in path; trusted name as subdomain suffix; userinfo/embedded credentials; trailing-slash and case variants) and record which are accepted. Registration responses only — never completes a real flow. | **FAIL** (`high`) if any variant whose **host** is attacker-controlled is accepted. Non-attacker-host acceptances are warnings in evidence. |
| 3 | `CONSENT-CSRF` | With the operator's own session, replay the consent POST the way a cross-site form would: no CSRF token, foreign `Origin`, no `Referer`. | **FAIL** (`high`) if the server advances the authorization without a valid CSRF token / same-origin check. **Approximation:** a fetch replay, not a browser test (see Limitations). |
| 4 | `CONSENT-REUSE` ⭐ | Approve client A ("official-style"), then start an authorization for a **different** client B with the same account and scopes. | **FAIL** (`high`, Salt Case 3) if consent is skipped for B on the strength of A's approval. This is the check no incumbent publishes. |

## Safety and scope rules (non-negotiable)

- **Only test servers you own or are explicitly authorized to test.** The CLI refuses to run without `--i-own-this` (or an equivalent authorization flag) — no silent probing of other people's servers. The refusal happens before any network request. (The one exception is the lab flow: a loopback/private target scanned with `--allow-private`, matching the guide's own lab example.)
- **Public URL only by default.** A target whose host is — or resolves to — a private or loopback address requires `--allow-private`. The `lab` flow is the intended way to scan loopback targets.
- **Session cookie via file only, never a CLI argument.** `--session-file ./session.txt` — the file must have mode `0600` (`chmod 600`); otherwise the CLI refuses. The file contains one raw `Cookie:` header value on a single line (e.g. `session=abc123; other=xyz`). The cookie is never printed in terminal output, JSON, or Markdown reports, and never written to disk by the tool.
- **No exploitation.** The tool never redeems an authorization code for a real account, never stores tokens, never sends a victim link. Consent checks use the operator's own session only. Check 2 never completes a real flow — registration responses only.
- **Clean up after itself.** Test clients are deleted via RFC 7592 `DELETE` on `registration_client_uri` when the server returns a registration access token; otherwise the report prints the `client_id` and tells the operator to delete it. Cleanup runs even when a check fails.
- **Framing.** This is a self-audit tool: run it against your own server, or one you have explicit permission to test. Never use it as an attack tool against servers you don't own.

## Known limitations

- **CONSENT-CSRF is an approximation, not a browser test.** The CLI replays the authorization POST with no CSRF token, a foreign `Origin`, and no `Referer` — but a real browser enforces cookie `SameSite` behaviour and renders the consent page, which a `fetch` replay cannot reproduce. `mcp-authprobe` tests this in a real browser; this tool does not in v1. Every CONSENT-CSRF result says so. A pass here means "no CSRF failure observed by replay", not "immune to consent CSRF".
- **Open DCR alone is not a vulnerability.** Salt Labs is explicit about this. DCR-OPEN is informational severity; the report says so in plain words.
- **The three Salt Labs services are unnamed and their fix status is unconfirmed** (as of Dec 6, 2026). Never claim a specific service is vulnerable or fixed.
- **Unverified claims we never cite as fact:** an AI-news briefing's "48% of over 64,000 MCP servers vulnerable" (second-hand, no primary source); a blog claim that Google's Dec 1 ToS rewrite bans Antigravity OAuth inside third-party tools (ToS text not directly verified).
- **Check IDs do not clash with `mcp-posture`** (`DCR-OPEN`, `REDIRECT-SUBSTRING`, `CONSENT-CSRF`, `CONSENT-REUSE`), so reports can merge later.
- **Metadata documents alone do not fix the three weak links** (Salt Labs' own note on Client ID Metadata Documents): the checks sit behind registration either way, so a server advertising CIMD support still gets the full four checks. CIMD support itself is out of scope for v1.
- **REDIRECT-SUBSTRING judges registration acceptance only** (by design, guide §4.2). Some authorization servers accept arbitrary `redirect_uris` at DCR registration but enforce exact matching at the authorization endpoint (e.g. node-oidc-provider, where MAP-RDR01/02-style authorize-time probing is the right test). On such a server this check can FAIL at registration without the redirect being exploitable — the remediation says to confirm at the authorization endpoint. Conversely, a registration-time PASS does not by itself prove authorize-time exact matching.
- **Out of scope for v1:** real-browser testing; token exchange; PKCE enforcement checks; token-scope comparison; SARIF output; GitHub Action; MCP-server mode; census mode. Testing servers you don't own.

## Competition

| Tool | What it does | What it does NOT do | Verdict vs this tool |
|---|---|---|---|
| **mcp-authprobe** (npm, Nov 2026) | Active authorization testing: 21 checks incl. redirect strictness, PKCE, refresh-token rotation/replay, Origin validation, consent CSRF in a real browser. Ownership proof required. Ships a vulnerable lab. | Cross-client consent reuse is **not in its published check list** (verified against its README check table at build time). Large tool with an ownership-proof ceremony — not a 60-second check. | **The direct incumbent. Overlaps ~80% of this tool.** The wedge here is Case 3 + minimalism, nothing else. If you want one tool, it should probably be this one — it is the more complete auditor. |
| **mcp-authscan / VATA** (PyPI, Nov 2026) | Live-endpoint auth scanner: DCR with loopback redirect, redirect-uri-exact, PKCE S256, client auth, token audience. Deletes test clients via RFC 7592. | **No consent-flow tests** (no CSRF, no consent-reuse). No browser-based consent test. | Overlaps the DCR + redirect half. Does not cover consent at all. |
| **mcp-posture** (PyPI, RC Nov 2026) | Passive posture scanner from metadata: RFC 9728, RFC 8414, PKCE, CIMD, transport hardening, tool surface. SARIF/JSON/Markdown. | **No active flow testing at all** — never registers a client or walks a flow. | Complementary, not competing. Check IDs here don't clash with mcp-posture's, so reports can merge. |
| **AgentBouncer MCP Security Scanner** (commercial, Dec 6, 2026) | Hosted scanner: RFC 9728 manifest, `initialize`, `tools/list`, noop `tools/call` in ~3 seconds. | Does **not** test DCR, redirect validation, or consent. Commercial, hosted, not a local CLI. | Proves commercial demand the same week; leaves flow-testing open. |
| **@guardbee/mcp-oauth-auditor** (npm, Oct 2026) | Static code analyser + read-only live probe (unauthenticated access, DNS rebinding). | No live OAuth-flow testing. Heuristic, one file at a time. | Adjacent lane (code, not flow). |
| **remote-mcp-scanner** (PyPI, Jul 2025) | OAuth well-known discovery + DCR endpoint testing. | No redirect/consent checks. | Superseded in scope by mcp-authscan. |

## Sources

- Salt Labs, **"Registered Is Not Trusted: One-Click Account Takeovers Through MCP OAuth"**, Dec 1, 2026 — <https://salt.security/blog/registered-is-not-trusted-one-click-account-takeovers-through-mcp-oauth>
- Salt Security press release, Dec 1, 2026 — <https://salt.security/press-releases/salt-labs-research-shows-how-ai-integrations-at-three-major-online-services-could-have-allowed-one-click-account-takeovers>
- AgentBouncer census (6,894 live remote MCP servers; 91.8% of OAuth servers keep DCR open), Dec 6, 2026 — <https://agentbouncer.io/en/blog/mcp-registry-security-report-2026-remote-servers-oauth>

Salt Labs' own call to action frames this tool: *"Test your flow as an attacker would. Register a client with an attacker-controlled redirect URI, try variants such as extra paths, subdomains, and embedded credentials, submit the authorization request from another origin, and approve the official client and then try a second client with the same account."* And Yaniv Balmas (Salt Labs VP Research): *"MCP didn't create a new OAuth vulnerability. It changed who gets to take part in the OAuth flow."*

## Verification

- **Lab:** all four checks FAIL against the deliberately vulnerable lab and PASS against the fixed lab (`npm test`, integration suite, in-process CLI subprocesses). RFC 7592 cleanup is asserted by listing the lab's registrations afterwards (zero remain).
- **Real stack:** scanned `mcp-authprobe`'s secure-profile lab (a node-oidc-provider-based authorization server, run via `npx mcp-authprobe lab --profile secure` outside this repo) on Dec 8, 2026. Discovery (RFC 9728 inserted well-known + RFC 8414) succeeded; DCR-OPEN correctly reported open registration (FAIL, informational — that stack leaves DCR open by design); REDIRECT-SUBSTRING reported FAIL at *registration* because that stack accepts arbitrary `https` redirect URIs at DCR while enforcing matching at the authorization endpoint — the documented registration-only limitation above, recorded here as a finding about this check, not about that stack; CONSENT-CSRF/CONSENT-REUSE were not-applicable (no operator session was obtained for that stack's browser login). All test clients were deleted via RFC 7592. A full authorize-time redirect probe and browser-session consent run against a real stack remain future work; the vulnerable/fixed lab pair above is the exit-criteria gate for checks 1–4.

## Development

```sh
npm ci          # locked install (dev dependencies only — TypeScript; zero runtime deps)
npm run build   # tsc → dist/
npm test        # build + unit + integration suites (26 tests, node --test)
node scripts/lab-e2e.mjs   # packed/long-running lab check: vulnerable must fail, fixed must pass
node dist/cli.js scan http://127.0.0.1:8787/mcp --i-own-this --allow-private --session-file ./session.txt
```

CI (GitHub Actions, `.github/workflows/`): **CI** runs the build + test suite on Node 22 and 24; **Lab E2E** packs the npm tarball, installs it into a clean directory, and runs `scripts/lab-e2e.mjs` against the installed bin — the same code path end users hit via `npx`.

Layout: `src/cli.ts` (dispatch only), `src/config.ts` (flag validation + safety gates), `src/discovery.ts` (RFC 9728/8414), `src/dcr.ts` (RFC 7591/7592), `src/http.ts` (manual-redirect fetch wrapper), `src/checks/*` (the four checks), `src/report.ts` (terminal/JSON/Markdown from one schema), `src/lab/*` (vulnerable + fixed lab servers — never imported by the scan path).

Tags: `mcp, model-context-protocol, oauth, oauth2, security, cli, dcr, dynamic-client-registration`

License: MIT.
