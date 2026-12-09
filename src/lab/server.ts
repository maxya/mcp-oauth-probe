import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { createHash } from "node:crypto";

/**
 * Deliberately vulnerable (or fixed) local MCP + OAuth lab server.
 *
 * Binds 127.0.0.1 only. Both variants share every route below; the
 * difference is a small set of policy functions:
 *
 *   policy                                vulnerable (default)        fixed (--fixed)
 *   ------------------------------------  --------------------------  ------------------------------
 *   DCR (POST /oauth/register)            open to anyone              requires the operator session
 *   redirect acceptance at registration   substring: URI must merely  exact: only loopback /cb URIs
 *                                         contain "victim.com" (or be  (whole-string pattern)
 *                                         loopback) somewhere
 *   consent POST                          no CSRF token, no Origin    CSRF token required + bad
 *                                         check                       Origin rejected
 *   consent storage key                   account only                (client_id, account)
 *
 * The vulnerable policies are the bugs Salt Labs described, shrunk to
 * a demo: a substring redirect check that `attacker.example` URIs
 * containing "victim.com" sail through, a consent form any website
 * can submit, and consent keyed by account so approving the
 * "official" client silently approves an attacker's client too.
 *
 * This module is the only place that implements an OAuth server. The
 * scan path never imports it; cli.ts loads it lazily for `lab` only.
 * Test-only: GET /_lab/registrations reports how many test clients
 * are currently registered, so integration tests can assert cleanup.
 */

export interface LabOptions {
  fixed?: boolean;
  port?: number;
  host?: string;
  /** Called for human-readable lab log lines (registrations etc.). */
  logger?: (message: string) => void;
}

export interface LabHandle {
  server: Server;
  port: number;
  host: string;
  origin: string;
  fixed: boolean;
  registrationsCount: () => number;
  close: () => Promise<void>;
}

interface LabClient {
  clientId: string;
  clientName: string;
  redirectUris: string[];
  registrationAccessToken: string;
}

const TRUSTED_SUBSTRING = "victim.com";
const FIXED_REDIRECT_RE = /^http:\/\/127\.0\.0\.1:\d+\/cb$/;

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  const payload = JSON.stringify(body);
  res.writeHead(status, { "content-type": "application/json", "content-length": Buffer.byteLength(payload) });
  res.end(payload);
}

function sendText(res: ServerResponse, status: number, body: string, contentType = "text/html"): void {
  res.writeHead(status, { "content-type": contentType, "content-length": Buffer.byteLength(body) });
  res.end(body);
}

async function readBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    const buf = chunk as Buffer;
    size += buf.length;
    if (size > 1_000_000) throw new Error("request body too large");
    chunks.push(buf);
  }
  return Buffer.concat(chunks).toString("utf8");
}

/** Account = value of the `session` cookie (lab: any session=... value, e.g. session=lab-operator). */
function accountFromCookie(req: IncomingMessage): string | undefined {
  const header = req.headers.cookie;
  if (header === undefined) return undefined;
  const m = /(?:^|;\s*)session=([^;]+)/.exec(header);
  return m?.[1] !== undefined && m[1].length > 0 ? decodeURIComponent(m[1]) : undefined;
}

function csrfTokenFor(account: string): string {
  return `lab-csrf-${createHash("sha256").update(account).digest("hex").slice(0, 16)}`;
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

export async function startLabServer(options: LabOptions = {}): Promise<LabHandle> {
  const fixed = options.fixed ?? false;
  const host = options.host ?? "127.0.0.1";
  const logger = options.logger ?? (() => undefined);
  const clients = new Map<string, LabClient>();
  const consents = new Set<string>();
  let clientCounter = 0;
  let codeCounter = 0;

  const originOf = (req: IncomingMessage): string => `http://${req.headers.host ?? `${host}:8787`}`;
  const consentKey = (clientId: string, account: string): string =>
    fixed ? `${clientId}:${account}` : account; // VULN: keyed by account only (Case 3)

  // Redirect policy at registration time (policy functions, per §4.3).
  function registrationRedirectError(redirectUris: string[]): string | null {
    if (fixed) {
      return redirectUris.every((u) => FIXED_REDIRECT_RE.test(u)) ? null : "invalid_redirect_uri";
    }
    // VULN: substring check — any URI merely *containing* the trusted
    // name (path, subdomain suffix, userinfo) is accepted.
    const ok = redirectUris.some((u) => u.includes(TRUSTED_SUBSTRING) || u.includes("127.0.0.1"));
    return ok ? null : "invalid_redirect_uri";
  }

  function authorizeRedirectOk(client: LabClient, redirectUri: string): boolean {
    if (fixed) return client.redirectUris.includes(redirectUri);
    // VULN: substring match against the trusted name, or a registered URI.
    return client.redirectUris.includes(redirectUri) || redirectUri.includes(TRUSTED_SUBSTRING);
  }

  const server = createServer((req, res) => {
    void handle(req, res).catch((err: unknown) => {
      if (!res.headersSent) sendJson(res, 500, { error: "server_error", error_description: err instanceof Error ? err.message : "unknown" });
    });
  });

  async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const origin = originOf(req);
    const url = new URL(req.url ?? "/", origin);
    const method = req.method ?? "GET";
    const account = accountFromCookie(req);

    if (url.pathname === "/.well-known/oauth-protected-resource" && method === "GET") {
      sendJson(res, 200, {
        resource: `${origin}/mcp`,
        authorization_servers: [origin],
        scopes_supported: ["openid"],
        bearer_methods_supported: ["header"],
      });
      return;
    }

    if (url.pathname === "/.well-known/oauth-authorization-server" && method === "GET") {
      sendJson(res, 200, {
        issuer: origin,
        authorization_endpoint: `${origin}/oauth/authorize`,
        token_endpoint: `${origin}/oauth/token`,
        registration_endpoint: `${origin}/oauth/register`,
        response_types_supported: ["code"],
        grant_types_supported: ["authorization_code"],
        code_challenge_methods_supported: ["S256"],
      });
      return;
    }

    if (url.pathname === "/mcp") {
      // Stub MCP endpoint: minimal initialize-shaped JSON-RPC result.
      sendJson(res, 200, {
        jsonrpc: "2.0",
        id: 1,
        result: {
          protocolVersion: "2024-11-05",
          capabilities: {},
          serverInfo: { name: "mcp-oauth-probe-lab", version: "0.1.0" },
        },
      });
      return;
    }

    if (url.pathname === "/_lab/registrations" && method === "GET") {
      sendJson(res, 200, { count: clients.size, client_ids: [...clients.keys()] });
      return;
    }

    if (url.pathname === "/oauth/register" && method === "POST") {
      if (fixed && account === undefined) {
        sendJson(res, 401, { error: "registration_requires_session" });
        return;
      }
      let payload: Record<string, unknown>;
      try {
        payload = JSON.parse(await readBody(req)) as Record<string, unknown>;
      } catch {
        sendJson(res, 400, { error: "invalid_client_metadata" });
        return;
      }
      const redirectUris = Array.isArray(payload["redirect_uris"])
        ? payload["redirect_uris"].filter((u): u is string => typeof u === "string")
        : [];
      if (redirectUris.length === 0) {
        sendJson(res, 400, { error: "invalid_redirect_uri" });
        return;
      }
      const policyError = registrationRedirectError(redirectUris);
      if (policyError !== null) {
        sendJson(res, 400, { error: policyError });
        return;
      }
      clientCounter++;
      const clientId = `lab-client-${clientCounter}`;
      const client: LabClient = {
        clientId,
        clientName: typeof payload["client_name"] === "string" ? payload["client_name"] : "",
        redirectUris,
        registrationAccessToken: `lab-registration-token-${clientCounter}`,
      };
      clients.set(clientId, client);
      logger(`lab: registered ${clientId} redirect_uris=${redirectUris.join(",")}`);
      sendJson(res, 201, {
        client_id: clientId,
        client_name: client.clientName,
        redirect_uris: redirectUris,
        grant_types: ["authorization_code"],
        response_types: ["code"],
        token_endpoint_auth_method: "none",
        registration_client_uri: `${origin}/oauth/register/${clientId}`,
        registration_access_token: client.registrationAccessToken,
      });
      return;
    }

    const registerMatch = /^\/oauth\/register\/([^/]+)$/.exec(url.pathname);
    if (registerMatch !== null && (method === "GET" || method === "DELETE")) {
      const clientId = decodeURIComponent(registerMatch[1]!);
      const client = clients.get(clientId);
      const auth = /^Bearer (.+)$/.exec(req.headers.authorization ?? "");
      if (client === undefined) {
        sendJson(res, 404, { error: "not_found" });
        return;
      }
      if (auth?.[1] !== client.registrationAccessToken) {
        sendJson(res, 401, { error: "invalid_token" });
        return;
      }
      if (method === "DELETE") {
        clients.delete(clientId);
        logger(`lab: deleted ${clientId} via RFC 7592`);
        res.writeHead(204);
        res.end();
        return;
      }
      sendJson(res, 200, {
        client_id: client.clientId,
        client_name: client.clientName,
        redirect_uris: client.redirectUris,
      });
      return;
    }

    if (url.pathname === "/oauth/authorize" && method === "GET") {
      const clientId = url.searchParams.get("client_id") ?? "";
      const redirectUri = url.searchParams.get("redirect_uri") ?? "";
      const state = url.searchParams.get("state") ?? "";
      const scope = url.searchParams.get("scope") ?? "openid";
      const client = clients.get(clientId);
      if (client === undefined) {
        sendJson(res, 400, { error: "invalid_client" });
        return;
      }
      if (!authorizeRedirectOk(client, redirectUri)) {
        sendJson(res, 400, { error: "invalid_redirect_uri" });
        return;
      }
      if (account === undefined) {
        sendText(res, 401, "<html><body>login required (lab: send Cookie: session=lab-operator)</body></html>");
        return;
      }
      if (consents.has(consentKey(clientId, account))) {
        codeCounter++;
        const target = new URL(redirectUri);
        target.searchParams.set("code", `lab-code-${codeCounter}`);
        if (state) target.searchParams.set("state", state);
        res.writeHead(302, { location: target.toString() });
        res.end();
        return;
      }
      const csrfField = fixed
        ? `<input type="hidden" name="csrf_token" value="${csrfTokenFor(account)}">`
        : "";
      const html = [
        "<html><body>",
        `<form method="POST" action="/oauth/authorize">`,
        `<input type="hidden" name="client_id" value="${escapeHtml(clientId)}">`,
        `<input type="hidden" name="redirect_uri" value="${escapeHtml(redirectUri)}">`,
        `<input type="hidden" name="scope" value="${escapeHtml(scope)}">`,
        `<input type="hidden" name="state" value="${escapeHtml(state)}">`,
        csrfField,
        `<button type="submit" name="approve" value="Approve">Approve</button>`,
        "</form></body></html>",
      ].join("");
      sendText(res, 200, html);
      return;
    }

    if (url.pathname === "/oauth/authorize" && method === "POST") {
      const form = new URLSearchParams(await readBody(req));
      const clientId = form.get("client_id") ?? "";
      const redirectUri = form.get("redirect_uri") ?? "";
      const state = form.get("state") ?? "";
      const client = clients.get(clientId);
      if (client === undefined) {
        sendJson(res, 400, { error: "invalid_client" });
        return;
      }
      if (!authorizeRedirectOk(client, redirectUri)) {
        sendJson(res, 400, { error: "invalid_redirect_uri" });
        return;
      }
      if (account === undefined) {
        sendJson(res, 401, { error: "login_required" });
        return;
      }
      if (fixed) {
        const originHeader = req.headers.origin;
        if (originHeader !== undefined && originHeader !== origin) {
          sendJson(res, 403, { error: "csrf_failed", error_description: "foreign Origin" });
          return;
        }
        if (form.get("csrf_token") !== csrfTokenFor(account)) {
          sendJson(res, 403, { error: "csrf_failed", error_description: "missing or invalid CSRF token" });
          return;
        }
      }
      // VULN: no CSRF token and no Origin check — any site can submit this.
      consents.add(consentKey(clientId, account));
      codeCounter++;
      const target = new URL(redirectUri);
      target.searchParams.set("code", `lab-code-${codeCounter}`);
      if (state) target.searchParams.set("state", state);
      res.writeHead(302, { location: target.toString() });
      res.end();
      return;
    }

    if (url.pathname === "/oauth/token" && method === "POST") {
      // Stub: the lab never issues real tokens.
      sendJson(res, 400, { error: "unsupported_grant_type", error_description: "lab stub: token issuance disabled" });
      return;
    }

    sendJson(res, 404, { error: "not_found" });
  }

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(options.port ?? 8787, host, () => resolve());
  });
  const address = server.address();
  const port = typeof address === "object" && address !== null ? address.port : (options.port ?? 8787);

  return {
    server,
    port,
    host,
    origin: `http://${host}:${port}`,
    fixed,
    registrationsCount: () => clients.size,
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      }),
  };
}
