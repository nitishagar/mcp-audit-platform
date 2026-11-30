import { CHECK_IDS } from "./checks/index.js";
import { ruleMeta } from "./rules.js";
import { FRAMEWORK, severityFor } from "./severity-map.js";

/** Public URLs for the generated rule docs (I8: every SARIF link resolves). */
export const RULES_DOC_URL =
  "https://github.com/nitishagar/mcp-audit-platform/blob/main/packages/scanner/docs/rules.md";
export const README_URL =
  "https://github.com/nitishagar/mcp-audit-platform/blob/main/packages/scanner/README.md";

/**
 * Render docs/rules.md from the check registry (single source: CHECK_IDS +
 * rules.ts + severity-map.ts). One `## <ID>` section per check; each SARIF
 * rule's helpUri anchors to its section. Regenerate with
 * `vitest run test/rules-doc.test.ts -u` (local only; CI fails on drift).
 */
export function renderRulesDoc(): string {
  const lines: string[] = [
    `# mcp-audit rule reference`,
    ``,
    `Every check the scanner runs, generated from the check registry.`,
    `Framework: ${FRAMEWORK}. Static analysis only — not a penetration test.`,
    ``,
  ];
  for (const id of CHECK_IDS) {
    const meta = ruleMeta(id);
    const resolved = severityFor(id);
    lines.push(`## ${id}`, ``);
    lines.push(`- Title: ${meta?.title ?? id}`);
    lines.push(`- Category: ${resolved.category}`);
    lines.push(`- Severity: ${resolved.severity}`);
    if (resolved.cveRefs.length > 0) {
      lines.push(`- CVE refs: ${resolved.cveRefs.join(", ")}`);
    }
    lines.push(
      ``,
      `${meta?.rationale ?? "No rationale recorded."}`,
      ``,
      `Remediation: ${meta?.remediation ?? "No remediation recorded."}`,
      ``,
      `Effort: ${meta?.effort ?? "moderate"}`,
      ``,
    );
  }
  return `${lines.join("\n")}`;
}
