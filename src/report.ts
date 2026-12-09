import { writeFileSync } from "node:fs";
import type { CheckResult } from "./checks/types.js";
import { TOOL_NAME, VERSION } from "./version.js";

/**
 * Report assembly: one `CheckResult[]` drives the terminal table, the
 * JSON file, and the Markdown file (§4.5 schema). This module knows
 * nothing about checks or HTTP.
 */

export interface ScanSummary {
  pass: number;
  fail: number;
  notApplicable: number;
}

export interface ScanReport {
  tool: string;
  version: string;
  target: string;
  startedAt: string;
  checks: CheckResult[];
  summary: ScanSummary;
  exitCode: number;
}

export function exitCodeForChecks(checks: CheckResult[]): number {
  return checks.some((c) => c.status === "fail") ? 1 : 0;
}

export function buildReport(target: string, startedAt: string, checks: CheckResult[]): ScanReport {
  const summary: ScanSummary = { pass: 0, fail: 0, notApplicable: 0 };
  for (const c of checks) {
    if (c.status === "pass") summary.pass++;
    else if (c.status === "fail") summary.fail++;
    else summary.notApplicable++;
  }
  return {
    tool: TOOL_NAME,
    version: VERSION,
    target,
    startedAt,
    checks,
    summary,
    exitCode: exitCodeForChecks(checks),
  };
}

function statusLabel(status: CheckResult["status"]): string {
  return status === "pass" ? "PASS" : status === "fail" ? "FAIL" : "N/A";
}

export function renderTerminal(report: ScanReport): string {
  const lines: string[] = [];
  for (const c of report.checks) {
    const firstEvidence = (c.evidence.find((e) => e.trim().length > 0) ?? "").replace(/\s+/g, " ").slice(0, 140);
    lines.push(`${statusLabel(c.status)} ${c.id} — ${c.name}${firstEvidence ? ` (${firstEvidence})` : ""}`);
  }
  const { pass, fail, notApplicable } = report.summary;
  lines.push(
    `${fail} failed, ${pass} passed, ${notApplicable} N/A — exit ${report.exitCode}` +
      (report.exitCode === 1 ? " (at least one check failed)" : " (all checks pass or are not applicable)"),
  );
  return lines.join("\n");
}

function escapeCell(text: string): string {
  return text.replace(/\|/g, "\\|").replace(/\n/g, " ");
}

export function renderMarkdown(report: ScanReport): string {
  const lines: string[] = [];
  lines.push(`# mcp-oauth-probe report`);
  lines.push("");
  lines.push(`- Target: \`${report.target}\``);
  lines.push(`- Tool: ${report.tool} ${report.version}`);
  lines.push(`- Started: ${report.startedAt}`);
  lines.push(
    `- Summary: ${report.summary.fail} failed, ${report.summary.pass} passed, ${report.summary.notApplicable} not applicable (exit code ${report.exitCode})`,
  );
  lines.push("");
  lines.push(`| Check | Status | Severity |`);
  lines.push(`|---|---|---|`);
  for (const c of report.checks) {
    lines.push(`| ${escapeCell(c.id)} | ${c.status} | ${c.severity} |`);
  }
  lines.push("");
  for (const c of report.checks) {
    lines.push(`## ${c.id} — ${c.name}`);
    lines.push("");
    lines.push(`Status: **${c.status}** · Severity: ${c.severity}`);
    lines.push("");
    lines.push(`### Evidence`);
    lines.push("");
    for (const e of c.evidence) lines.push(`- ${e}`);
    lines.push("");
    lines.push(`### Remediation`);
    lines.push("");
    lines.push(c.remediation);
    lines.push("");
  }
  return lines.join("\n");
}

/** Write requested report files. A write failure warns but never changes the exit code. */
export function writeReportFiles(
  report: ScanReport,
  paths: { jsonPath?: string; markdownPath?: string },
  warn: (message: string) => void = () => undefined,
): void {
  if (paths.jsonPath !== undefined) {
    try {
      writeFileSync(paths.jsonPath, `${JSON.stringify(report, null, 2)}\n`, "utf8");
    } catch (err) {
      warn(`warning: could not write JSON report to ${paths.jsonPath}: ${err instanceof Error ? err.message : "unknown error"}`);
    }
  }
  if (paths.markdownPath !== undefined) {
    try {
      writeFileSync(paths.markdownPath, renderMarkdown(report), "utf8");
    } catch (err) {
      warn(`warning: could not write Markdown report to ${paths.markdownPath}: ${err instanceof Error ? err.message : "unknown error"}`);
    }
  }
}
