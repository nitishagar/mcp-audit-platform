import type { AuditResult } from "./audit.js";
import { SEVERITY_RANK, type Severity } from "./schema.js";

/**
 * The exit-code total order (I2), shared by the CLI and the API so saved
 * results recompute the run's exit (I15): input-unassessable → 2 (including
 * a non-empty `inputErrors`); a fail finding at or above `--fail-on` → 1;
 * `--strict` with coverage-unassessable → 2; else 0. Suppressed findings
 * never count toward the threshold (I10), and never change an exit 2.
 */
export function exitCodeFor(result: AuditResult, failOn: Severity, strict: boolean): number {
  const findings = result.checks.flatMap((c) => c.findings);
  if (result.inputErrors && result.inputErrors.length > 0) return 2;
  if (result.checks.some((c) => c.status === "unassessable" && c.scope === "input")) return 2;
  if (
    findings.some(
      (f) =>
        f.status === "fail" && !f.suppressed && SEVERITY_RANK[f.severity] >= SEVERITY_RANK[failOn],
    )
  )
    return 1;
  if (strict && result.checks.some((c) => c.status === "unassessable" && c.scope === "coverage"))
    return 2;
  return 0;
}
