import { type AuditResult, auditConfig, translatePointer } from "./audit.js";
import { CHECKS } from "./checks/index.js";
import type { NormalizedConfig } from "./adapters/types.js";
import { cmp } from "./core/order.js";
import { redactString } from "./redact.js";
import { FRAMEWORK, severityFor } from "./severity-map.js";
import { type CheckResult, type Finding, type McpServer, makeFinding } from "./schema.js";

/** One auditable file in a multi-source run (multi-path or --discover). */
export interface MergeFile {
  /** Canonical source key: drives pointers, sort and finding-ID stability. */
  key: string;
  config: NormalizedConfig;
  pointerBases: string[];
  adapterWarnings: string[];
}

export interface MergedAudit {
  checks: CheckResult[];
  warnings: string[];
}

/** Merge precedence: input-unassessable > fail > coverage-unassessable > pass > not_applicable. */
function statusRank(c: CheckResult): number {
  if (c.status === "unassessable") return c.scope === "input" ? 4 : 2;
  if (c.status === "fail") return 3;
  if (c.status === "pass") return 1;
  return 0;
}

function isShortCircuited(result: AuditResult): boolean {
  return result.checks.every((c) => c.status === "unassessable" && c.scope === "input");
}

/**
 * Cross-file INV-02 over the concatenated servers of every assessable file,
 * with the same prefixed pointers the per-file audits used. Within-file
 * shadowing is subsumed (the run sees every server), so this result replaces
 * the per-file INV-02 checks wholesale — status and findings.
 */
function runCrossFileInv02(servers: McpServer[], pointerBases: string[]): CheckResult {
  const check = CHECKS.find((c) => c.id === "INV-02");
  if (!check) throw new Error("INV-02 missing from the check registry");
  const resolved = severityFor(check.id);
  try {
    const raw = check.run({ servers });
    if (raw.length === 0) return { checkId: check.id, status: "pass", findings: [] };
    const status = raw.some((r) => r.status === "fail") ? "fail" : "unassessable";
    const findings: Finding[] = raw.map((r) =>
      makeFinding(
        check.id,
        r.status,
        resolved.severity,
        redactString(translatePointer(r.pointer, pointerBases)),
        redactString(r.detail),
        [`${FRAMEWORK}: ${resolved.category}`, ...resolved.cveRefs, ...(r.refs ?? [])],
        resolved.unmapped,
        r.status === "unassessable" ? (r.scope ?? "coverage") : undefined,
      ),
    );
    findings.sort((a, b) => cmp(a.pointer, b.pointer));
    return {
      checkId: check.id,
      status,
      ...(status === "unassessable" ? { scope: "coverage" as const } : {}),
      findings,
    };
  } catch (err) {
    const detail = redactString(
      `check ${check.id} errored during execution: ${err instanceof Error ? err.message : String(err)}`,
    );
    return {
      checkId: check.id,
      status: "unassessable" as const,
      scope: "input" as const,
      findings: [
        makeFinding(
          check.id,
          "unassessable",
          resolved.severity,
          "servers",
          detail,
          [`${FRAMEWORK}: ${resolved.category}`],
          resolved.unmapped,
          "input",
        ),
      ],
    };
  }
}

/**
 * Audit each file independently, then merge (I5): one bad file cannot erase
 * the others, and every finding stays attributable to its own file via the
 * `<key>::` pointer prefix. Files are processed in source-key order, so
 * `scan a b` ≡ `scan b a` (I14). Zero files (vacuous merge) yields
 * not_applicable; the CLI never calls it that way.
 */
export function auditMany(files: MergeFile[], toolVersion: string): MergedAudit {
  if (files.length === 0) {
    return {
      checks: CHECKS.map((check) => ({
        checkId: check.id,
        status: "not_applicable",
        findings: [],
      })),
      warnings: [],
    };
  }
  const sorted = [...files].sort((a, b) => cmp(a.key, b.key));
  const perFile = sorted.map((file) => ({
    file,
    result: auditConfig(
      file.config,
      toolVersion,
      file.pointerBases.map((b) => `${file.key}::${b}`),
      file.adapterWarnings,
      { pointerPrefix: file.key },
    ),
  }));

  const concatServers: McpServer[] = [];
  const concatBases: string[] = [];
  for (const { file, result } of perFile) {
    if (isShortCircuited(result)) continue;
    file.config.servers.forEach((s, i) => {
      concatServers.push(s);
      concatBases.push(`${file.key}::${file.pointerBases[i] ?? `servers[${i}]`}`);
    });
  }
  const inv02 = runCrossFileInv02(concatServers, concatBases);

  const checks: CheckResult[] = CHECKS.map((check) => {
    if (check.id === "INV-02") return inv02;
    const parts = perFile.map(
      ({ result }) => result.checks.find((c) => c.checkId === check.id) as CheckResult,
    );
    let winner = parts[0] as CheckResult;
    for (const part of parts.slice(1)) {
      if (statusRank(part) > statusRank(winner)) winner = part;
    }
    const findings = parts.flatMap((p) => p.findings).sort((a, b) => cmp(a.pointer, b.pointer));
    return {
      checkId: check.id,
      status: winner.status,
      ...(winner.status === "unassessable" && winner.scope ? { scope: winner.scope } : {}),
      findings,
    };
  });

  const warnings = perFile.flatMap(({ result }) => result.warnings);
  return { checks, warnings };
}
