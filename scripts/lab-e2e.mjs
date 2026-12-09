#!/usr/bin/env node
/**
 * Lab end-to-end check used by the Lab E2E GitHub workflow (.github/workflows/lab-e2e.yml).
 *
 * Starts the vulnerable lab and the fixed lab (via the CLI's `lab`
 * command, from either dist/cli.js or an installed packed tarball),
 * scans each, and asserts:
 *   - vulnerable lab: all 4 checks FAIL, exit code 1
 *   - fixed lab:      all 4 checks PASS, exit code 0
 *   - JSON report parses and agrees with the terminal output
 *   - RFC 7592 cleanup: zero test clients remain registered afterwards
 *
 * Usage: node scripts/lab-e2e.mjs [--bin <path-to-mcp-oauth-probe>]
 * Default --bin is dist/cli.js in this repo.
 */
import { spawn } from "node:child_process";
import { chmodSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const args = process.argv.slice(2);
const binFlag = args.indexOf("--bin");
const BIN = binFlag !== -1 ? args[binFlag + 1] : fileURLToPath(new URL("../dist/cli.js", import.meta.url));
if (BIN === undefined) {
  console.error("--bin requires a path");
  process.exit(2);
}

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

function spawnBin(argv, options = {}) {
  const isJs = BIN.endsWith(".js");
  return spawn(isJs ? process.execPath : BIN, isJs ? [BIN, ...argv] : argv, {
    stdio: ["ignore", "pipe", "pipe"],
    ...options,
  });
}

function runBin(argv, timeoutMs = 60_000) {
  return new Promise((resolve, reject) => {
    const child = spawnBin(argv);
    let stdout = "";
    let stderr = "";
    const timer = setTimeout(() => child.kill("SIGKILL"), timeoutMs);
    child.stdout.on("data", (d) => (stdout += d));
    child.stderr.on("data", (d) => (stderr += d));
    child.on("error", reject);
    child.on("close", (code) => {
      clearTimeout(timer);
      resolve({ code, stdout, stderr });
    });
  });
}

function freePort() {
  return new Promise((resolve, reject) => {
    const srv = createServer();
    srv_once_error(srv, reject);
    srv.listen(0, "127.0.0.1", () => {
      const { port } = srv.address();
      srv.close(() => resolve(port));
    });
    function srv_once_error(s, cb) {
      s.once("error", cb);
    }
  });
}

async function waitForLab(port, child, getLogs) {
  const deadline = Date.now() + 15_000;
  while (Date.now() < deadline) {
    if (child.exitCode !== null) {
      throw new Error(`lab exited early (code ${child.exitCode}):\n${getLogs()}`);
    }
    try {
      const res = await fetch(`http://127.0.0.1:${port}/_lab/registrations`);
      if (res.ok) return;
    } catch {
      /* not up yet */
    }
    await new Promise((r) => setTimeout(r, 200));
  }
  throw new Error(`lab on port ${port} did not become ready:\n${getLogs()}`);
}

async function registrationsCount(port) {
  const res = await fetch(`http://127.0.0.1:${port}/_lab/registrations`);
  assert(res.ok, `/_lab/registrations returned ${res.status}`);
  const body = await res.json();
  return body.count;
}

async function stopLab(child) {
  if (child.exitCode !== null) return;
  child.kill("SIGTERM");
  await Promise.race([
    new Promise((r) => child.once("exit", r)),
    new Promise((r) => setTimeout(r, 5_000)).then(() => child.kill("SIGKILL")),
  ]);
}

async function checkVariant({ fixed, expectedExit, expectedStatus, sessionFile, workDir }) {
  const label = fixed ? "fixed" : "vulnerable";
  const port = await freePort();
  const labArgs = ["lab", "--port", String(port), ...(fixed ? ["--fixed"] : [])];
  const lab = spawnBin(labArgs);
  let logs = "";
  lab.stdout.on("data", (d) => (logs += d));
  lab.stderr.on("data", (d) => (logs += d));
  try {
    await waitForLab(port, lab, () => logs);
    const jsonPath = join(workDir, `report-${label}.json`);
    const scan = await runBin([
      "scan", `http://127.0.0.1:${port}/mcp`,
      "--i-own-this", "--allow-private",
      "--session-file", sessionFile,
      "--json", jsonPath,
    ]);
    console.log(`--- ${label} lab scan (exit ${scan.code}) ---\n${scan.stdout.trim()}`);
    assert(scan.code === expectedExit, `${label}: expected exit ${expectedExit}, got ${scan.code} (stderr: ${scan.stderr.trim()})`);

    const report = JSON.parse(readFileSync(jsonPath, "utf8"));
    assert(report.exitCode === expectedExit, `${label}: report exitCode=${report.exitCode}`);
    assert(report.checks.length === 4, `${label}: expected 4 checks, got ${report.checks.length}`);
    for (const check of report.checks) {
      assert(
        check.status === expectedStatus,
        `${label}: ${check.id} expected ${expectedStatus}, got ${check.status}`,
      );
      assert(scan.stdout.includes(`${expectedStatus === "pass" ? "PASS" : "FAIL"} ${check.id}`), `${label}: terminal missing ${check.id}`);
    }
    const remaining = await registrationsCount(port);
    assert(remaining === 0, `${label}: ${remaining} test client(s) left registered after scan (RFC 7592 cleanup failed)`);
    console.log(`ok: ${label} lab — all checks ${expectedStatus}, exit ${expectedExit}, cleanup verified`);
  } catch (err) {
    console.error(`lab logs (${label}):\n${logs}`);
    throw err;
  } finally {
    await stopLab(lab);
  }
}

async function main() {
  const workDir = mkdtempSync(join(tmpdir(), "mcp-oauth-probe-lab-e2e-"));
  const sessionFile = join(workDir, "session.txt");
  writeFileSync(sessionFile, "session=lab-operator\n");
  chmodSync(sessionFile, 0o600);

  console.log(`lab-e2e: using bin ${BIN}`);
  await checkVariant({ fixed: false, expectedExit: 1, expectedStatus: "fail", sessionFile, workDir });
  await checkVariant({ fixed: true, expectedExit: 0, expectedStatus: "pass", sessionFile, workDir });
  console.log("lab-e2e: PASS");
}

main().catch((err) => {
  console.error(`lab-e2e: FAIL — ${err instanceof Error ? err.message : err}`);
  process.exit(1);
});
