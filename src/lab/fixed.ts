import { startLabServer, type LabHandle, type LabOptions } from "./server.js";

/**
 * Fixed lab variant: the same routes as the vulnerable lab, with the
 * fixed policy set (exact redirect matching, session-required DCR,
 * CSRF token + Origin check on consent, per-(client, account)
 * consent). Implemented as options over the shared server rather
 * than a second codebase (guide §4.3), so a fix is visible as a diff
 * between the two policy sets in server.ts.
 */
export const FIXED_LAB_OPTIONS: LabOptions = { fixed: true };

export function startFixedLabServer(options: LabOptions = {}): Promise<LabHandle> {
  return startLabServer({ ...options, fixed: true });
}
