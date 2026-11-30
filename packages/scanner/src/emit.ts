import { CHECKS } from "./checks/index.js";
import { ruleMeta } from "./rules.js";
import { README_URL, RULES_DOC_URL } from "./rules-doc.js";
import { emitHtml } from "./emit-html.js";
import type { AuditResult } from "./runner.js";
import { SEVERITY_RANK, type Finding } from "./schema.js";
import { cmp } from "./core/order.js";
import { redactString } from "./redact.js";

export type Format = "json" | "sarif" | "summary" | "html";

function allFailFindings(result: AuditResult) {
  return result.checks.flatMap((c) =>
    c.findings.filter((f) => f.status === "fail" && !f.suppressed),
  );
}

function allSuppressedFindings(result: AuditResult) {
  return result.checks.flatMap((c) =>
    c.findings.filter((f) => f.status === "fail" && f.suppressed),
  );
}

/** Unassessable findings from ALL checks (a fail-status check can still carry
 * unassessable rows; I1 forbids dropping them from the human surface). */
function allUnassessable(result: AuditResult) {
  return result.checks.flatMap((c) =>
    c.findings
      .filter((f) => f.status === "unassessable")
      .map((f) => ({ finding: f, scope: f.scope ?? c.scope })),
  );
}

function allNotApplicable(result: AuditResult) {
  return result.checks.filter((c) => c.status === "not_applicable");
}

/** Canonical JSON: key order fixed by construction, findings pre-sorted. */
export function emitJson(result: AuditResult): string {
  return `${JSON.stringify(result, null, 2)}\n`;
}

const SARIF_LEVEL: Record<string, string> = {
  critical: "error",
  high: "error",
  medium: "warning",
  low: "note",
};

/** GitHub's per-run result limit; SARIF stays within it with a notice (I9). */
export const SARIF_RESULT_CAP = 25_000;

const SARIF_LEVEL_RANK: Record<string, number> = { error: 0, warning: 1, note: 2 };

/**
 * Encode a source key as a valid URI reference: redacted, then
 * percent-encoded per path segment (a leading `~` segment kept as-is).
 */
function encodeArtifactUri(raw: string): string {
  return redactString(raw)
    .split("/")
    .map((seg, i) => (i === 0 && seg === "~" ? seg : encodeURIComponent(seg)))
    .join("/");
}

/** SARIF 2.1.0 with the fields code-scanning consumers require. */
export function emitSarif(result: AuditResult, sourcePath?: string): string {
  // rules.ts is the single source for rule help (C3): short text = the check
  // description, full/help = the rationale + remediation. Each helpUri
  // anchors to its rule's section in docs/rules.md (I8).
  const rules = CHECKS.map((c) => {
    const meta = ruleMeta(c.id);
    return {
      id: c.id,
      name: c.id,
      shortDescription: { text: c.description },
      fullDescription: { text: meta ? `${meta.rationale}` : c.description },
      help: { text: meta ? `Fix: ${meta.remediation}` : c.description },
      helpUri: `${RULES_DOC_URL}#${c.id.toLowerCase()}`,
    };
  });
  // Per-finding artifact (I9): a finding whose pointer carries a `<key>::`
  // prefix points at its own file; otherwise the passed source path; else a
  // fixed reference (JSON pointers are not URIs, so the old fallback is gone).
  const keys = (result.sources ?? []).map((s) => s.file).sort((a, b) => b.length - a.length);
  const artifactFor = (pointer: string): string => {
    for (const key of keys) {
      if (pointer === key || pointer.startsWith(`${key}::`)) return encodeArtifactUri(key);
    }
    if (sourcePath !== undefined) return encodeArtifactUri(sourcePath);
    return "mcp-config.json";
  };
  const locations = (f: { pointer: string }) => [
    {
      physicalLocation: {
        artifactLocation: { uri: artifactFor(f.pointer) },
        // Config files have no line-anchored region; a 1-line region is the
        // honest minimum code-scanning consumers require.
        region: { startLine: 1, startColumn: 1, endLine: 1, endColumn: 1 },
      },
    },
  ];
  const failResults = allFailFindings(result).map((f) => ({
    ruleId: f.checkId,
    level: SARIF_LEVEL[f.severity] ?? "warning",
    message: { text: `[${f.id}] ${f.detail}` },
    locations: locations(f),
    partialFingerprints: { primaryLocationLineHash: f.id },
    properties: { severity: f.severity, pointer: f.pointer, frameworkRefs: f.frameworkRefs },
  }));
  // Unassessable checks are reported, never dropped (I1). Level "note":
  // GitHub documents only error/warning/note and surfaces "none" as open alerts.
  // not_applicable checks emit no result by design.
  const unassResults = allUnassessable(result).map(({ finding: f, scope }) => ({
    ruleId: f.checkId,
    level: "note",
    message: { text: `[${f.id}] UNASSESSABLE: ${f.detail}` },
    locations: locations(f),
    partialFingerprints: { primaryLocationLineHash: f.id },
    properties: {
      severity: f.severity,
      status: "unassessable",
      ...(scope ? { scope } : {}),
      pointer: f.pointer,
      frameworkRefs: f.frameworkRefs,
    },
  }));
  let results = [...failResults, ...unassResults];
  const capNotices: string[] = [];
  if (results.length > SARIF_RESULT_CAP) {
    const total = results.length;
    results = results
      .sort(
        (a, b) =>
          (SARIF_LEVEL_RANK[a.level] ?? 9) - (SARIF_LEVEL_RANK[b.level] ?? 9) ||
          cmp(a.ruleId, b.ruleId) ||
          cmp(
            a.partialFingerprints.primaryLocationLineHash,
            b.partialFingerprints.primaryLocationLineHash,
          ),
      )
      .slice(0, SARIF_RESULT_CAP);
    capNotices.push(
      `SARIF output capped at ${SARIF_RESULT_CAP} of ${total} results; see audit.json for all findings`,
    );
  }
  const hasInputError =
    result.checks.some((c) => c.status === "unassessable" && c.scope === "input") ||
    (result.inputErrors?.length ?? 0) > 0;
  const sarif = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: result.tool,
            version: result.toolVersion,
            informationUri: README_URL,
            rules,
          },
        },
        invocations: [
          {
            executionSuccessful: !hasInputError,
            toolExecutionNotifications: [...result.warnings, ...capNotices].map((w) => ({
              level: "warning",
              message: { text: w },
            })),
          },
        ],
        results,
      },
    ],
  };
  return `${JSON.stringify(sarif, null, 2)}\n`;
}

/** Human-readable Markdown summary. */
export function emitSummary(result: AuditResult): string {
  const fails = allFailFindings(result).sort(
    (a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] || cmp(a.id, b.id),
  );
  const suppressed = allSuppressedFindings(result).sort(
    (a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] || cmp(a.id, b.id),
  );
  const inputUnass = allUnassessable(result).filter((x) => x.scope === "input");
  const coverageUnass = allUnassessable(result).filter((x) => x.scope === "coverage");
  const notApplicable = allNotApplicable(result);
  const passed = result.checks.filter((c) => c.status === "pass").length;
  const suppressedClause =
    result.suppressedCount !== undefined ? `, ${result.suppressedCount} suppressed` : "";
  const lines = [
    `# mcp-audit summary`,
    ``,
    `Tool: ${result.tool} ${result.toolVersion} · Framework: ${result.framework}`,
    ``,
    `Checks: ${passed} passed, ${fails.length} finding(s)${suppressedClause}, ${inputUnass.length} input-unassessable, ${coverageUnass.length} not determinable, ${notApplicable.length} not applicable.`,
    ``,
  ];
  if (result.sources && result.sources.length > 0) {
    lines.push(`## Sources`, ``);
    for (const s of result.sources) lines.push(`- ${s.file} (${s.format}, ${s.servers} server(s))`);
    lines.push(``);
  }
  if (fails.length > 0) {
    lines.push(`## Findings`, ``);
    for (const f of fails) {
      lines.push(`- **[${f.severity}] ${f.checkId}** (${f.id}) at \`${f.pointer}\``);
      lines.push(`  ${f.detail}`);
      lines.push(`  Refs: ${f.frameworkRefs.join(", ")}`);
    }
    lines.push(``);
  }
  if (suppressed.length > 0) {
    lines.push(`## Suppressed`, ``);
    for (const f of suppressed) {
      lines.push(
        `- [${f.severity}] ${f.checkId} (${f.id}) at \`${f.pointer}\` — ${f.suppressed?.reason ?? ""}`,
      );
    }
    lines.push(``);
  }
  if (inputUnass.length > 0) {
    lines.push(`## Unassessable (input errors)`, ``);
    for (const { finding: f } of inputUnass) {
      lines.push(`- **${f.checkId}** (${f.id}) at \`${f.pointer}\`: ${f.detail}`);
    }
    lines.push(``);
  }
  if (coverageUnass.length > 0) {
    lines.push(`## Not determinable from this input`, ``);
    for (const { finding: f } of coverageUnass) {
      lines.push(`- **${f.checkId}** (${f.id}) at \`${f.pointer}\`: ${f.detail}`);
    }
    lines.push(``);
  }
  if (result.warnings.length > 0) {
    lines.push(`## Warnings`, ``);
    for (const w of result.warnings) lines.push(`- ${w}`);
    lines.push(``);
  }
  lines.push(`_Static analysis only — not a penetration test._`, ``);
  return lines.join("\n");
}

export function emit(result: AuditResult, format: Format, sourcePath?: string): string {
  if (format === "sarif") return emitSarif(result, sourcePath);
  if (format === "summary") return emitSummary(result);
  if (format === "html") return emitHtml(result);
  return emitJson(result);
}
