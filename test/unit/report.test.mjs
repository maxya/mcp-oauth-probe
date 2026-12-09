import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { buildReport, renderMarkdown, renderTerminal } from "../../dist/report.js";

// Expected version comes from package.json (the publish canonical), not a
// literal — so a bump only touches package.json + src/version.ts, and this
// assertion doubles as the sync gate between the two (report.version reads
// VERSION from src/version.ts via dist/).
const EXPECTED_VERSION = JSON.parse(
  readFileSync(fileURLToPath(new URL("../../package.json", import.meta.url)), "utf8"),
).version;

const fixtureChecks = [
  {
    id: "DCR-OPEN",
    name: "Dynamic client registration open",
    status: "fail",
    severity: "informational",
    evidence: ["registration_endpoint: https://mcp.example.com/oauth/register"],
    remediation: "Open DCR alone is not a vulnerability.",
  },
  {
    id: "REDIRECT-SUBSTRING",
    name: "Redirect URI validation accepts attacker-controlled hosts",
    status: "pass",
    severity: "informational",
    evidence: ["control plain attacker host host=attacker.example attackerControlled=true: REJECTED (HTTP 400)"],
    remediation: "Keep exact matching.",
  },
  {
    id: "CONSENT-CSRF",
    name: "Consent endpoint accepts cross-site submission",
    status: "not-applicable",
    severity: "informational",
    evidence: ["no session file supplied"],
    remediation: "Supply --session-file.",
  },
];

test("report rendering: one fixture renders identical data in terminal, JSON, and Markdown", () => {
  const report = buildReport("https://mcp.example.com/mcp", "2026-12-06T12:00:00.000Z", fixtureChecks);
  assert.deepEqual(report.summary, { pass: 1, fail: 1, notApplicable: 1 });
  assert.equal(report.exitCode, 1);
  assert.equal(report.tool, "mcp-oauth-probe");
  assert.equal(report.version, EXPECTED_VERSION);

  const json = JSON.parse(JSON.stringify(report));
  assert.equal(json.checks.length, 3);
  assert.equal(json.checks[0].id, "DCR-OPEN");

  const md = renderMarkdown(report);
  for (const c of fixtureChecks) assert.ok(md.includes(c.id), `markdown missing ${c.id}`);
  assert.ok(md.includes("https://mcp.example.com/mcp"));

  const term = renderTerminal(report);
  for (const c of fixtureChecks) assert.ok(term.includes(c.id), `terminal missing ${c.id}`);
  assert.ok(term.includes("1 failed, 1 passed, 1 N/A"));
});

test("report rendering: exit code 0 when nothing fails", () => {
  const checks = fixtureChecks.map((c) => ({ ...c, status: "pass" }));
  const report = buildReport("https://mcp.example.com/mcp", "2026-12-06T12:00:00.000Z", checks);
  assert.equal(report.exitCode, 0);
});
