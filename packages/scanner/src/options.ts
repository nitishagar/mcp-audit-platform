import { CLIENT_FORMATS } from "./adapters/types.js";

/** Which subcommand a flag may appear with. */
export type CLIMode = "scan" | "report" | "baseline";

export interface OptionSpec {
  flag: string;
  short?: string;
  /** Metavariable shown in help, e.g. "<dir>"; absent for booleans. */
  arg?: string;
  /** Enumerated values; any other value is a usage error. */
  values?: readonly string[];
  modes: readonly CLIMode[];
  help: string;
}

/**
 * Single source of truth for the CLI surface: the parser validates
 * against it, renderHelp prints it, and the docs-sync tests pin both READMEs
 * and the site docs page to it. (Phase 5 adds --suppress, --as-of, --out.)
 */
export const OPTIONS: readonly OptionSpec[] = [
  {
    flag: "--format",
    arg: "<fmt>",
    values: ["json", "sarif", "summary", "html", "all"],
    modes: ["scan", "report"],
    help: 'output format; "all" writes audit.json, audit.sarif, report.html and summary.md into --out-dir (report: "all" is an html alias)',
  },
  {
    flag: "--out-dir",
    arg: "<dir>",
    modes: ["scan"],
    help: "directory for --format all (default ./audit-out)",
  },
  {
    flag: "--fail-on",
    arg: "<sev>",
    values: ["critical", "high", "medium", "low"],
    modes: ["scan"],
    help: "exit 1 when a fail finding meets this severity (default critical)",
  },
  {
    flag: "--max-bytes",
    arg: "<n>",
    modes: ["scan", "report", "baseline"],
    help: "per-file read cap in bytes (default 2097152)",
  },
  {
    flag: "--strict",
    modes: ["scan"],
    help: "exit 2 when a check is not determinable from the input",
  },
  {
    flag: "--client",
    arg: "<client>",
    values: CLIENT_FORMATS,
    modes: ["scan", "baseline"],
    help: "override format auto-detection; applies to every file",
  },
  {
    flag: "--tools",
    arg: "<file>",
    modes: ["scan", "baseline"],
    help: "tools list replacing native tools[] on matched servers",
  },
  {
    flag: "--discover",
    modes: ["scan", "baseline"],
    help: "audit every well-known client config in one run",
  },
  {
    flag: "--suppress",
    arg: "<file>",
    modes: ["scan", "baseline"],
    help: "suppression file: matched fail findings stay reported but leave the gate",
  },
  {
    flag: "--as-of",
    arg: "<date>",
    modes: ["scan", "baseline"],
    help: "reference date YYYY-MM-DD for suppression expiry (default: today, UTC)",
  },
  {
    flag: "--out",
    arg: "<file>",
    modes: ["baseline"],
    help: "baseline output file (must differ from --suppress)",
  },
  {
    flag: "--help",
    short: "-h",
    modes: ["scan", "report"],
    help: "print help",
  },
  {
    flag: "--version",
    modes: ["scan", "report"],
    help: "print the version",
  },
];

/**
 * Non-scanner flags the docs may mention (npm/node invocations in recipes).
 * The docs-sync tests accept these alongside OPTIONS keys.
 */
export const EXTERNAL_FLAG_ALLOWLIST: readonly string[] = [
  "--yes",
  "--frozen-lockfile",
  "--filter",
  "--access",
  "--prefix",
  "--ignore-scripts",
  "--no-audit",
  "--no-fund",
  "--global",
  "--offline",
  "--pack-destination",
  "--input-type",
];

/**
 * Render --help from the option table. Line 1 is pinned: scripts/release.sh
 * checks for "static MCP", and the disclaimer test pins "Static analysis only".
 */
export function renderHelp(version: string): string {
  const optionLines = OPTIONS.map((spec) => {
    const names = `${spec.short ? `${spec.short}, ` : ""}${spec.flag}${spec.arg ? ` ${spec.arg}` : ""}`;
    const values = spec.values ? ` (${spec.values.join("|")})` : "";
    return `  ${names}${values}\n    ${spec.help}`;
  });
  return [
    `mcp-audit ${version} — static MCP / AI agent config audit`,
    ``,
    `Usage:`,
    `  mcp-audit scan <config.json>... [options]   # one audit over every path`,
    `  mcp-audit scan --discover [options]    # audit every well-known client config in one run`,
    `  mcp-audit report <audit.json> [options]   # re-render a saved audit`,
    `  mcp-audit baseline <config.json>... --out <file> [options]   # accept the current findings`,
    `  mcp-audit --version`,
    ``,
    `Options:`,
    ...optionLines,
    ``,
    `Formats: a single format writes to stdout; "all" writes audit.json,`,
    `audit.sarif, report.html and summary.md into --out-dir (default ./audit-out).`,
    ``,
    `Input: auto-detects the client format (mcpServers{…}, VS Code servers{…},`,
    `Claude Code ~/.claude.json, native servers[…]); --client overrides.`,
    `Findings point at the original file locations.`,
    ``,
    `Exit codes: 0 clean (coverage gaps allowed) · 1 findings at/above`,
    `--fail-on (default critical) · 2 input-unassessable (unreadable input,`,
    `malformed server entry, or a check error) or a write error. Checks whose`,
    `subject cannot be determined from this input type are reported as "not`,
    `determinable" with no exit effect; pass --strict to treat those as 2.`,
    ``,
    `Static analysis only — not a penetration test. It never probes live`,
    `systems or runs attacks.`,
  ].join("\n");
}
