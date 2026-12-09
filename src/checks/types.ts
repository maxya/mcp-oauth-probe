import type { Discovery } from "../discovery.js";

/** One schema for terminal, JSON, and Markdown output (guide §4.5). */
export type CheckStatus = "pass" | "fail" | "not-applicable";
export type CheckSeverity = "informational" | "low" | "medium" | "high";

export interface CheckResult {
  id: string;
  name: string;
  status: CheckStatus;
  severity: CheckSeverity;
  evidence: string[];
  remediation: string;
}

export interface CheckContext {
  target: string;
  discovery: Discovery;
  timeoutMs: number;
  /** Operator session cookie from --session-file. Never printed. */
  sessionCookie?: string;
}

export function result(partial: CheckResult): CheckResult {
  return partial;
}
