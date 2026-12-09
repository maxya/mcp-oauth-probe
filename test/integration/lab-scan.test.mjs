import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { chmodSync, mkdtempSync, readFileSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { startLabServer } from "../../dist/lab/server.js";

const CLI = fileURLToPath(new URL("../../dist/cli.js", import.meta.url));

// Expected version from package.json, not a literal: a bump only touches
// package.json + src/version.ts, and this doubles as their sync gate
// (--version prints VERSION from src/version.ts via dist/).
const EXPECTED_VERSION = JSON.parse(
  readFileSync(fileURLToPath(new URL("../../package.json", import.meta.url)), "utf8"),
).version;

function sessionFile() {
  const dir = mkdtempSync(join(tmpdir(), "mcp-oauth-probe-it-"));
  const path = join(dir, "session.txt");
  writeFileSync(path, "session=lab-operator\n");
  chmodSync(path, 0o600);
  return path;
}

// Async spawn is required: the lab server lives in this process, so a
// synchronous spawn would block its event loop and deadlock discovery.
function runCli(args) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [CLI, ...args], { encoding: "utf8" });
    let stdout = "";
    let stderr = "";
    const timer = setTimeout(() => child.kill("SIGKILL"), 60_000);
    child.stdout.on("data", (d) => (stdout += d));
    child.stderr.on("data", (d) => (stderr += d));
    child.on("error", reject);
    child.on("close", (status) => {
      clearTimeout(timer);
      resolve({ status, stdout, stderr });
    });
  });
}

async function withLab(fixed, fn) {
  const lab = await startLabServer({ fixed, port: 0 });
  try {
    return await fn(lab);
  } finally {
    await lab.close();
  }
}

test("integration: full scan vs vulnerable lab — all 4 checks FAIL, exit 1, RFC 7592 cleanup leaves nothing", async () => {
  await withLab(false, async (lab) => {
    const dir = mkdtempSync(join(tmpdir(), "mcp-oauth-probe-it-"));
    const jsonPath = join(dir, "report.json");
    const mdPath = join(dir, "report.md");
    const run = await runCli([
      "scan", `${lab.origin}/mcp`,
      "--i-own-this", "--allow-private",
      "--session-file", sessionFile(),
      "--json", jsonPath, "--markdown", mdPath,
    ]);
    assert.equal(run.status, 1, `stderr: ${run.stderr}\nstdout: ${run.stdout}`);

    const report = JSON.parse(readFileSync(jsonPath, "utf8"));
    assert.equal(report.exitCode, 1);
    assert.deepEqual(report.summary, { pass: 0, fail: 4, notApplicable: 0 });
    const byId = Object.fromEntries(report.checks.map((c) => [c.id, c]));
    assert.equal(byId["DCR-OPEN"].status, "fail");
    assert.equal(byId["DCR-OPEN"].severity, "informational");
    assert.equal(byId["REDIRECT-SUBSTRING"].status, "fail");
    assert.ok(
      byId["REDIRECT-SUBSTRING"].evidence.some((e) => e.includes("attacker.example/.victim.com")),
      "substring variant must appear in REDIRECT-SUBSTRING evidence",
    );
    assert.ok(
      byId["REDIRECT-SUBSTRING"].evidence.some((e) => e.includes("FAILURE:")),
      "attacker-host acceptance must be explicit in evidence",
    );
    assert.equal(byId["CONSENT-CSRF"].status, "fail");
    assert.equal(byId["CONSENT-REUSE"].status, "fail");

    const md = readFileSync(mdPath, "utf8");
    for (const id of Object.keys(byId)) assert.ok(md.includes(id), `markdown missing ${id}`);

    // No secrets anywhere in terminal output or reports.
    const all = run.stdout + JSON.stringify(report) + md;
    assert.ok(!all.includes("session=lab-operator"), "session cookie leaked");
    assert.ok(!all.includes("lab-code-"), "authorization code value leaked");
    assert.ok(!all.includes("registration-token"), "registration access token leaked");

    // Cleanup: every test client deleted via RFC 7592.
    assert.equal(lab.registrationsCount(), 0, "lab still has registered test clients after scan");
  });
});

test("integration: full scan vs fixed lab — all 4 checks PASS, exit 0", async () => {
  await withLab(true, async (lab) => {
    const run = await runCli([
      "scan", `${lab.origin}/mcp`,
      "--i-own-this", "--allow-private",
      "--session-file", sessionFile(),
    ]);
    assert.equal(run.status, 0, `stderr: ${run.stderr}\nstdout: ${run.stdout}`);
    for (const id of ["DCR-OPEN", "REDIRECT-SUBSTRING", "CONSENT-CSRF", "CONSENT-REUSE"]) {
      assert.ok(run.stdout.includes(`PASS ${id}`), `expected PASS ${id} in:\n${run.stdout}`);
    }
    assert.equal(lab.registrationsCount(), 0, "lab still has registered test clients after scan");
  });
});

test("integration: scan without --session-file runs checks 1-2 and reports 3-4 not-applicable", async () => {
  await withLab(false, async (lab) => {
    const dir = mkdtempSync(join(tmpdir(), "mcp-oauth-probe-it-"));
    const jsonPath = join(dir, "report.json");
    const run = await runCli([
      "scan", `${lab.origin}/mcp`,
      "--i-own-this", "--allow-private",
      "--json", jsonPath,
    ]);
    assert.equal(run.status, 1, "checks 1-2 fail on the vulnerable lab even without a session");
    const report = JSON.parse(readFileSync(jsonPath, "utf8"));
    const byId = Object.fromEntries(report.checks.map((c) => [c.id, c]));
    assert.equal(byId["DCR-OPEN"].status, "fail");
    assert.equal(byId["REDIRECT-SUBSTRING"].status, "fail");
    for (const id of ["CONSENT-CSRF", "CONSENT-REUSE"]) {
      assert.equal(byId[id].status, "not-applicable", id);
      assert.ok(
        byId[id].evidence.some((e) => e.includes("no session file supplied")),
        `${id} evidence must carry the reason`,
      );
    }
    assert.equal(lab.registrationsCount(), 0);
  });
});

test("integration: fixed lab without a session — DCR stays closed, registration-dependent checks are not-applicable, exit 0", async () => {
  await withLab(true, async (lab) => {
    const run = await runCli(["scan", `${lab.origin}/mcp`, "--i-own-this", "--allow-private"]);
    assert.equal(run.status, 0, `stdout: ${run.stdout}\nstderr: ${run.stderr}`);
    assert.ok(run.stdout.includes("PASS DCR-OPEN"));
    assert.ok(run.stdout.includes("N/A CONSENT-REUSE"));
  });
});

test("integration: safety gates refuse before any network request (exit 2)", async () => {
  // No --i-own-this on a public target.
  let run = await runCli(["scan", "https://example.com/mcp"]);
  assert.equal(run.status, 2);
  assert.match(run.stderr, /--i-own-this/);

  // Private target without --allow-private.
  run = await runCli(["scan", "http://127.0.0.1:1/mcp", "--i-own-this"]);
  assert.equal(run.status, 2);
  assert.match(run.stderr, /--allow-private/);

  // Unreachable target with all gates satisfied: probe error, exit 2.
  run = await runCli(["scan", "http://127.0.0.1:1/mcp", "--i-own-this", "--allow-private", "--timeout", "2000"]);
  assert.equal(run.status, 2);
  assert.match(run.stderr, /error:/);
});

test("integration: invoking through a bin symlink runs main() (packed-artifact regression)", async () => {
  // npm installs bins as symlinks (node_modules/.bin/mcp-oauth-probe ->
  // ../mcp-oauth-probe/dist/cli.js). Entry detection must resolve the
  // symlink, or the installed CLI silently exits 0 doing nothing.
  const dir = mkdtempSync(join(tmpdir(), "mcp-oauth-probe-bin-"));
  const link = join(dir, "mcp-oauth-probe");
  chmodSync(CLI, 0o755); // npm makes installed bins executable; a fresh tsc build may not
  symlinkSync(CLI, link);
  const out = await new Promise((resolve, reject) => {
    const child = spawn(link, ["--version"]);
    let stdout = "";
    child.stdout.on("data", (d) => (stdout += d));
    child.on("error", reject);
    child.on("close", (code) => resolve({ code, stdout }));
  });
  assert.equal(out.code, 0);
  assert.equal(out.stdout.trim(), EXPECTED_VERSION);
});

test("integration: session file with wrong mode refuses (exit 2)", async () => {
  await withLab(false, async (lab) => {
    const path = sessionFile();
    chmodSync(path, 0o644);
    const run = await runCli([
      "scan", `${lab.origin}/mcp`,
      "--i-own-this", "--allow-private",
      "--session-file", path,
    ]);
    assert.equal(run.status, 2);
    assert.match(run.stderr, /chmod 600/);
    assert.equal(lab.registrationsCount(), 0, "no registration may happen when the gate refuses");
  });
});
