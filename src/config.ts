import { statSync, readFileSync } from "node:fs";
import { DEFAULT_TIMEOUT_MS } from "./http.js";

/**
 * CLI flag parsing and the safety gates (Implementation Guide §4.4).
 *
 * Everything in this module runs BEFORE any network request:
 * - `--i-own-this` is required (authorization assertion). The one
 *   exception, matching the guide's own lab example
 *   (`scan http://127.0.0.1:8787/mcp --allow-private`), is a loopback /
 *   private target combined with `--allow-private`; public targets
 *   always require `--i-own-this`.
 * - Private / loopback targets require `--allow-private`.
 * - The session cookie is read only from a mode-0600 file
 *   (`--session-file`), never from the command line. The file contains
 *   one raw `Cookie:` header value on a single line, e.g.
 *   `session=abc123; other=xyz`. That is the one supported format.
 * - A hostname that is a literal private/loopback address is refused
 *   here; a hostname that merely *resolves* to one is checked by the
 *   caller (DNS lookup in cli.ts) before discovery.
 */

export class UsageError extends Error {
  readonly exitCode = 2;
  constructor(message: string) {
    super(message);
    this.name = "UsageError";
  }
}

export interface ScanConfig {
  target: string;
  targetUrl: URL;
  iOwnThis: boolean;
  allowPrivate: boolean;
  sessionFile?: string;
  /** Raw Cookie header value. Never printed, never written to a report. */
  sessionCookie?: string;
  jsonPath?: string;
  markdownPath?: string;
  timeoutMs: number;
}

export interface LabConfig {
  port: number;
  fixed: boolean;
}

/** True for loopback / private / link-local literal hosts (v4 or v6). */
export function isPrivateOrLoopbackHost(hostname: string): boolean {
  const host = hostname.trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local")) {
    return true;
  }
  if (host === "::1" || host === "::" || host === "0.0.0.0") return true;
  // IPv6 unique-local (fc00::/7) and link-local (fe80::/10)
  if (/^f[cd][0-9a-f]{2}:/.test(host) || /^fe[89ab][0-9a-f]:/.test(host)) return true;

  const parts = host.split(".");
  if (parts.length === 4 && parts.every((p) => /^\d+$/.test(p))) {
    const [a, b] = parts.map((p) => Number(p));
    if (a === 127 || a === 10 || a === 0) return true; // loopback, RFC1918, "this host"
    if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
    if (a === 192 && b === 168) return true; // 192.168.0.0/16
    if (a === 169 && b === 254) return true; // link-local
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT 100.64.0.0/10
  }
  return false;
}

const COOKIE_PAIR = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+=[^\s;,]+$/;

/**
 * Validate session-file content: exactly one raw Cookie header value
 * on one line (`name=value; name2=value2`). Returns the trimmed value.
 */
export function validateSessionCookieContent(content: string): string {
  const trimmed = content.trim();
  if (trimmed.length === 0) {
    throw new UsageError(
      "session file is empty; it must contain one raw Cookie header value on a single line, e.g. 'session=...'",
    );
  }
  if (/[\r\n]/.test(trimmed)) {
    throw new UsageError(
      "session file must contain a single line (one raw Cookie header value); extra lines were found",
    );
  }
  for (const pair of trimmed.split(";")) {
    const p = pair.trim();
    if (p.length === 0) continue;
    if (!COOKIE_PAIR.test(p)) {
      throw new UsageError(
        "session file must contain the raw Cookie header value (name=value pairs separated by '; '), nothing else",
      );
    }
  }
  return trimmed;
}

/** Read + validate a session file: must exist, be a regular file, mode 0600. */
export function readSessionFile(path: string): string {
  let st;
  try {
    st = statSync(path);
  } catch {
    throw new UsageError(`session file not found or unreadable: ${path}`);
  }
  if (!st.isFile()) {
    throw new UsageError(`session file is not a regular file: ${path}`);
  }
  const mode = st.mode & 0o777;
  if (mode !== 0o600) {
    throw new UsageError(
      `session file ${path} has mode ${mode.toString(8).padStart(3, "0")}; refusing to use it — run: chmod 600 ${path}`,
    );
  }
  let content: string;
  try {
    content = readFileSync(path, "utf8");
  } catch {
    throw new UsageError(`session file not readable: ${path}`);
  }
  return validateSessionCookieContent(content);
}

interface ParsedFlags {
  positionals: string[];
  values: Map<string, string>;
  booleans: Set<string>;
}

function parseFlags(args: string[], valueFlags: string[], boolFlags: string[]): ParsedFlags {
  const positionals: string[] = [];
  const values = new Map<string, string>();
  const booleans = new Set<string>();
  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (!arg.startsWith("--")) {
      positionals.push(arg);
      continue;
    }
    const eq = arg.indexOf("=");
    const name = eq === -1 ? arg.slice(2) : arg.slice(2, eq);
    if (boolFlags.includes(name)) {
      if (eq !== -1) throw new UsageError(`flag --${name} takes no value`);
      booleans.add(name);
    } else if (valueFlags.includes(name)) {
      let value = eq === -1 ? undefined : arg.slice(eq + 1);
      if (value === undefined) {
        const next = args[i + 1];
        if (next === undefined || next.startsWith("--")) {
          throw new UsageError(`flag --${name} requires a value`);
        }
        value = next;
        i++;
      }
      if (value.length === 0) throw new UsageError(`flag --${name} requires a non-empty value`);
      values.set(name, value);
    } else {
      throw new UsageError(`unknown flag --${name} (see --help)`);
    }
  }
  return { positionals, values, booleans };
}

function parseTimeout(raw: string | undefined): number {
  if (raw === undefined) return DEFAULT_TIMEOUT_MS;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < 1 || n > 120_000) {
    throw new UsageError(`--timeout must be an integer between 1 and 120000 (ms), got: ${raw}`);
  }
  return n;
}

export function parseScanArgs(args: string[]): ScanConfig {
  const { positionals, values, booleans } = parseFlags(
    args,
    ["session-file", "json", "markdown", "timeout"],
    ["i-own-this", "allow-private", "help", "version"],
  );
  if (positionals.length !== 1) {
    throw new UsageError(
      `scan requires exactly one target URL (got ${positionals.length}); usage: mcp-oauth-probe scan <url> --i-own-this`,
    );
  }
  const target = positionals[0]!;
  let targetUrl: URL;
  try {
    targetUrl = new URL(target);
  } catch {
    throw new UsageError(`invalid target URL: ${target}`);
  }
  if (targetUrl.protocol !== "http:" && targetUrl.protocol !== "https:") {
    throw new UsageError(`target URL must be http(s): ${target}`);
  }
  if (targetUrl.username || targetUrl.password) {
    throw new UsageError("target URL must not contain credentials; use --session-file for a session cookie");
  }

  const iOwnThis = booleans.has("i-own-this");
  const allowPrivate = booleans.has("allow-private");
  const hostIsPrivate = isPrivateOrLoopbackHost(targetUrl.hostname);

  if (hostIsPrivate && !allowPrivate) {
    throw new UsageError(
      `target host ${targetUrl.hostname} is loopback/private; refusing without --allow-private (the lab flow is the intended way to scan loopback targets)`,
    );
  }
  // Authorization gate. Public targets always need --i-own-this. A
  // loopback/private target scanned with --allow-private is accepted
  // as the lab exception (guide §5.1 example), since reaching it
  // already requires an explicit opt-in past the private-host gate.
  if (!iOwnThis && !(allowPrivate && hostIsPrivate)) {
    throw new UsageError(
      "refusing to probe without --i-own-this: only test servers you own or are explicitly authorized to test",
    );
  }

  const sessionFile = values.get("session-file");
  const sessionCookie = sessionFile !== undefined ? readSessionFile(sessionFile) : undefined;

  return {
    target,
    targetUrl,
    iOwnThis,
    allowPrivate,
    sessionFile,
    sessionCookie,
    jsonPath: values.get("json"),
    markdownPath: values.get("markdown"),
    timeoutMs: parseTimeout(values.get("timeout")),
  };
}

export function parseLabArgs(args: string[]): LabConfig {
  const { positionals, values, booleans } = parseFlags(args, ["port"], ["fixed", "help", "version"]);
  if (positionals.length !== 0) {
    throw new UsageError(`lab takes no positional arguments (got: ${positionals.join(" ")})`);
  }
  let port = 8787;
  const rawPort = values.get("port");
  if (rawPort !== undefined) {
    const n = Number(rawPort);
    if (!Number.isInteger(n) || n < 0 || n > 65_535) {
      throw new UsageError(`--port must be an integer between 0 and 65535, got: ${rawPort}`);
    }
    port = n;
  }
  return { port, fixed: booleans.has("fixed") };
}
