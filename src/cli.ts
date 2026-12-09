#!/usr/bin/env node
import { lookup } from "node:dns/promises";
import { realpathSync } from "node:fs";
import { isIP } from "node:net";
import { fileURLToPath, pathToFileURL } from "node:url";
import {
  UsageError,
  isPrivateOrLoopbackHost,
  parseLabArgs,
  parseScanArgs,
  type ScanConfig,
} from "./config.js";
import { DiscoveryError, discover } from "./discovery.js";
import { runDcrOpen } from "./checks/dcr-open.js";
import { runRedirect } from "./checks/redirect.js";
import { runConsentCsrf } from "./checks/consent-csrf.js";
import { runConsentReuse } from "./checks/consent-reuse.js";
import type { CheckContext, CheckResult } from "./checks/types.js";
import { buildReport, renderTerminal, writeReportFiles } from "./report.js";
import { TOOL_NAME, VERSION } from "./version.js";

/**
 * Argument parsing, command dispatch (`scan` | `lab`), --help/--version,
 * and exit-code mapping. No raw HTTP here: scan work goes through
 * discovery.ts / dcr.ts / checks/* (which use http.ts); the lab server
 * is loaded lazily and only for the `lab` command.
 *
 * Exit codes: 0 all pass/N-A · 1 at least one fail · 2 usage/probe error.
 */

const USAGE = `${TOOL_NAME} ${VERSION} — Salt Labs OAuth checks for MCP servers you own

Usage:
  ${TOOL_NAME} scan <url> --i-own-this [--allow-private] [--session-file <path>]
                    [--json <report.json>] [--markdown <summary.md>] [--timeout <ms>]
  ${TOOL_NAME} lab [--port <n>] [--fixed]

Commands:
  scan <url>        Run the four Salt checks (DCR-OPEN, REDIRECT-SUBSTRING,
                    CONSENT-CSRF, CONSENT-REUSE) against an MCP server.
  lab               Start the deliberately vulnerable local lab server on
                    127.0.0.1 (default port 8787). --fixed runs the fixed variant.

Scan flags:
  --i-own-this      Required. Assert you own the target or are explicitly
                    authorized to test it. (Loopback/private targets scanned
                    with --allow-private are the lab exception.)
  --allow-private   Required for loopback / private-network targets.
  --session-file    Mode-0600 file with one raw Cookie header line, for the
                    consent checks (3-4). Never a command-line argument.
                    Without it, checks 3-4 report not-applicable.
  --json <path>     Write the full JSON report to <path>.
  --markdown <path> Write the Markdown report to <path>.
  --timeout <ms>    Per-request timeout (default 10000).

Exit codes: 0 = all pass/N-A · 1 = at least one check failed · 2 = usage/probe error.
Only test servers you own or are explicitly authorized to test.
`;

function errorResult(id: string, name: string, err: unknown): CheckResult {
  return {
    id,
    name,
    status: "not-applicable",
    severity: "informational",
    evidence: [`check could not run: ${err instanceof Error ? err.message : "unknown error"}`],
    remediation: "Fix the probe error (connectivity, metadata, or session) and re-run.",
  };
}

/** Hostnames that merely resolve to a private address also need --allow-private. */
async function assertHostnameNotPrivate(targetUrl: URL, allowPrivate: boolean): Promise<void> {
  if (allowPrivate) return;
  const hostname = targetUrl.hostname;
  if (isIP(hostname) !== 0) return; // literal IPs were checked in config.ts
  try {
    const addresses = await lookup(hostname, { all: true });
    if (addresses.some((a) => isPrivateOrLoopbackHost(a.address))) {
      throw new UsageError(
        `target host ${hostname} resolves to a private/loopback address; refusing without --allow-private`,
      );
    }
  } catch (err) {
    if (err instanceof UsageError) throw err;
    // DNS failure: let discovery report it cleanly as a probe error (exit 2).
  }
}

async function runScan(config: ScanConfig): Promise<number> {
  await assertHostnameNotPrivate(config.targetUrl, config.allowPrivate);
  const startedAt = new Date().toISOString();
  let discovery;
  try {
    discovery = await discover(config.target, config.timeoutMs);
  } catch (err) {
    if (err instanceof DiscoveryError) {
      process.stderr.write(`error: ${err.message}\n`);
      return 2;
    }
    process.stderr.write(`error: discovery failed for ${config.target}: ${err instanceof Error ? err.message : "unknown error"}\n`);
    return 2;
  }

  const ctx: CheckContext = {
    target: config.target,
    discovery,
    timeoutMs: config.timeoutMs,
    sessionCookie: config.sessionCookie,
  };
  const runners: Array<[string, string, () => Promise<CheckResult>]> = [
    ["DCR-OPEN", "Dynamic client registration open", () => runDcrOpen(ctx)],
    ["REDIRECT-SUBSTRING", "Redirect URI validation accepts attacker-controlled hosts", () => runRedirect(ctx)],
    ["CONSENT-CSRF", "Consent endpoint accepts cross-site submission", () => runConsentCsrf(ctx)],
    ["CONSENT-REUSE", "Consent reused across clients (Salt Case 3)", () => runConsentReuse(ctx)],
  ];
  const checks: CheckResult[] = [];
  for (const [id, name, run] of runners) {
    try {
      checks.push(await run());
    } catch (err) {
      checks.push(errorResult(id, name, err));
    }
  }

  const report = buildReport(config.target, startedAt, checks);
  process.stdout.write(`${renderTerminal(report)}\n`);
  writeReportFiles(
    report,
    { jsonPath: config.jsonPath, markdownPath: config.markdownPath },
    (msg) => process.stderr.write(`${msg}\n`),
  );
  return report.exitCode;
}

async function runLab(args: string[]): Promise<number> {
  const config = parseLabArgs(args);
  // Loaded lazily so the scan path never imports the lab server.
  const { startLabServer } = await import("./lab/server.js");
  const lab = await startLabServer({
    port: config.port,
    fixed: config.fixed,
    logger: (msg) => process.stdout.write(`${msg}\n`),
  });
  const variant = config.fixed ? "fixed" : "vulnerable";
  process.stdout.write(
    [
      `${TOOL_NAME} lab (${variant}) listening on ${lab.origin} — Ctrl-C to stop.`,
      `Try it in a minute:`,
      `  printf 'session=lab-operator\\n' > session.txt && chmod 600 session.txt`,
      `  ${TOOL_NAME} scan ${lab.origin}/mcp --i-own-this --allow-private --session-file ./session.txt`,
      `Lab session cookie: session=lab-operator (lab only). The lab registers/logs every test client ${config.fixed ? "with an authenticated session" : "openly"}.`,
      "",
    ].join("\n"),
  );
  await new Promise<void>((resolve) => {
    const stop = () => resolve();
    process.once("SIGINT", stop);
    process.once("SIGTERM", stop);
  });
  await lab.close();
  return 0;
}

export async function main(argv: string[]): Promise<number> {
  const [command, ...rest] = argv;
  try {
    if (command === undefined) {
      process.stderr.write(USAGE);
      return 2;
    }
    if (command === "--help" || command === "-h" || command === "help") {
      process.stdout.write(USAGE);
      return 0;
    }
    if (command === "--version" || command === "-v" || command === "version") {
      process.stdout.write(`${VERSION}\n`);
      return 0;
    }
    if (command === "scan") {
      if (rest.includes("--help") || rest.includes("-h")) {
        process.stdout.write(USAGE);
        return 0;
      }
      return await runScan(parseScanArgs(rest));
    }
    if (command === "lab") {
      if (rest.includes("--help") || rest.includes("-h")) {
        process.stdout.write(USAGE);
        return 0;
      }
      return await runLab(rest);
    }
    throw new UsageError(`unknown command: ${command} (expected: scan | lab)`);
  } catch (err) {
    if (err instanceof UsageError) {
      process.stderr.write(`error: ${err.message}\n`);
      return err.exitCode;
    }
    process.stderr.write(`error: ${err instanceof Error ? err.message : "unknown error"}\n`);
    return 2;
  }
}

// Resolve symlinks on both sides: when invoked through an installed
// package's bin symlink (node_modules/.bin/mcp-oauth-probe ->
// ../mcp-oauth-probe/dist/cli.js), process.argv[1] is the symlink path
// while import.meta.url is the real file. Comparing unresolved paths
// would silently never run main().
function invokedAsScript(): boolean {
  const entry = process.argv[1];
  if (entry === undefined) return false;
  try {
    return realpathSync(entry) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return import.meta.url === pathToFileURL(entry).href;
  }
}
if (invokedAsScript()) {
  main(process.argv.slice(2)).then(
    (code) => {
      process.exitCode = code;
    },
    (err: unknown) => {
      process.stderr.write(`error: ${err instanceof Error ? err.message : "unknown error"}\n`);
      process.exitCode = 2;
    },
  );
}
