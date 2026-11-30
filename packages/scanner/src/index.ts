/**
 * Programmatic API (I11): the CLI's verdicts without the CLI. Importing this
 * module has no side effects — it never reads argv, writes output, or exits —
 * and it never imports the CLI, launcher, or option table. Anything not
 * exported here is internal and may change.
 */
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { DEFAULT_MAX_BYTES, type AuditResult, auditConfig, gateFailureResult } from "./audit.js";
import { FormatError, emptyConfigError, normalizeFile } from "./adapters/index.js";
import { parseToolsFile } from "./adapters/tools.js";
import { CLIENT_FORMATS, type ClientFormat } from "./adapters/types.js";
import { CHECK_IDS } from "./checks/index.js";
import { readJsonFile } from "./core/read-json.js";
import { emitJson, emitSarif, emitSummary } from "./emit.js";
import { emitHtml } from "./emit-html.js";
import { exitCodeFor } from "./exit.js";
import { redactString } from "./redact.js";
import { RULES } from "./rules.js";
import { SEVERITY_RANK, type Severity } from "./schema.js";
import { applySuppressions, isValidDate, parseSuppressions } from "./suppress.js";

export { CHECK_IDS, RULES };
export { emitHtml, emitJson, emitSarif, emitSummary };
export { exitCodeFor };
export { applySuppressions, parseSuppressions };
export type { AuditResult } from "./audit.js";
export type { ClientFormat } from "./adapters/types.js";
export type { CheckResult, CheckStatus, Finding, Severity } from "./schema.js";

/** Options for {@link scanText} and {@link scanFile}. */
export interface ScanOptions {
  /** Override format auto-detection; mismatch fails the gate, never guesses. */
  client?: ClientFormat;
  /**
   * Parsed tools-file JSON (as if read from `--tools`): a single-server
   * `{tools:[...]}` or a name-keyed map. Problems surface as warnings,
   * exactly like the CLI.
   */
  tools?: unknown;
  /** Parsed suppression-file JSON (as if read from `--suppress`). */
  suppressions?: unknown;
  /** Reference date `YYYY-MM-DD` for suppression expiry (default: today, UTC). */
  asOf?: string;
  /** Gate threshold (default `critical`). */
  failOn?: Severity;
  /** Exit 2 when a check is not determinable from the input. */
  strict?: boolean;
}

export interface ScanOutput {
  result: AuditResult;
  exitCode: number;
}

function toolVersion(): string {
  try {
    const pkgPath = resolve(dirname(fileURLToPath(import.meta.url)), "../package.json");
    return (JSON.parse(readFileSync(pkgPath, "utf8")) as { version: string }).version;
  } catch {
    return "0.0.0";
  }
}

function checkedOptions(opts: ScanOptions = {}): {
  client?: ClientFormat;
  failOn: Severity;
  strict: boolean;
  asOf: string;
} {
  if (opts.client !== undefined && !CLIENT_FORMATS.includes(opts.client)) {
    throw new Error(`unsupported client ${opts.client}; supported: ${CLIENT_FORMATS.join(", ")}`);
  }
  const failOn = opts.failOn ?? "critical";
  if (!Object.hasOwn(SEVERITY_RANK, failOn)) {
    throw new Error(`invalid failOn: ${String(opts.failOn)}`);
  }
  if (opts.asOf !== undefined && !isValidDate(opts.asOf)) {
    throw new Error(`invalid asOf: ${opts.asOf} (expected a real YYYY-MM-DD date)`);
  }
  return {
    client: opts.client,
    failOn,
    strict: opts.strict ?? false,
    asOf: opts.asOf ?? new Date().toISOString().slice(0, 10),
  };
}

function attachToolsOption(
  servers: Parameters<typeof auditConfig>[0]["servers"],
  tools: unknown,
): string | null {
  try {
    const f = parseToolsFile(tools);
    if ("single" in f) {
      const named = servers.filter((s) => typeof s.name === "string");
      if (named.length !== 1) {
        return `tools file is single-server but the config has ${named.length} named servers; use a name-keyed tools map`;
      }
      (named[0] as { tools?: unknown }).tools = f.single;
    } else {
      let matched = 0;
      for (const s of servers) {
        const match = (f.byServer as Record<string, unknown>)[String(s.name)];
        if (Array.isArray(match)) {
          s.tools = match;
          matched++;
        }
      }
      if (matched === 0) {
        return "no server in the config matches any name in the tools map";
      }
      if (matched < servers.length) {
        return `tools attached for ${matched} of ${servers.length} servers`;
      }
    }
  } catch (err) {
    return err instanceof Error ? err.message : String(err);
  }
  return null;
}

function applySuppressionsOption(
  result: AuditResult,
  suppressions: unknown,
  asOf: string,
): AuditResult {
  const parsed = parseSuppressions(suppressions);
  if (!parsed.ok) {
    throw new Error(parsed.error);
  }
  result.warnings.push(...parsed.warnings);
  return applySuppressions(result, parsed.set, asOf);
}

function parseText(source: string): { parsed: unknown } | { error: string } {
  try {
    return { parsed: JSON.parse(source) };
  } catch (err) {
    const position = /position (\d+)/.exec(err instanceof Error ? err.message : "")?.[1];
    const where = position !== undefined ? ` at position ${position}` : "";
    return { error: `input is not valid JSON${where}` };
  }
}

/**
 * Audit a config text through the CLI's single-path chain: parse, normalize
 * (with the same empty-file gate text), pointer bases, audit, optional
 * suppressions, and the exit-code total order. Input problems yield a gate
 * result with exit 2; invalid options throw. Never writes or exits.
 */
export function scanText(source: string, opts: ScanOptions = {}): ScanOutput {
  const { client, failOn, strict, asOf } = checkedOptions(opts);
  const version = toolVersion();
  const text = parseText(source);
  if ("error" in text) {
    const result = gateFailureResult(text.error, version);
    return { result, exitCode: exitCodeFor(result, failOn, strict) };
  }
  let normalized: ReturnType<typeof normalizeFile>;
  try {
    normalized = normalizeFile(text.parsed, client);
  } catch (err) {
    if (!(err instanceof FormatError)) throw err;
    const result = gateFailureResult(redactString(err.message), version);
    return { result, exitCode: exitCodeFor(result, failOn, strict) };
  }
  if (normalized.empty) {
    const result = gateFailureResult(
      redactString(emptyConfigError(normalized.format, normalized.hadContainer)),
      version,
    );
    return { result, exitCode: exitCodeFor(result, failOn, strict) };
  }
  const { config, warnings } = normalized;
  if (opts.tools !== undefined) {
    const toolsError = attachToolsOption(config.servers, opts.tools);
    if (toolsError) warnings.push(redactString(`--tools: ${toolsError}`));
  }
  let result = auditConfig(
    config,
    version,
    config.servers.map((s) => s._pointerBase),
    warnings,
  );
  if (opts.suppressions !== undefined) {
    result = applySuppressionsOption(result, opts.suppressions, asOf);
  }
  return { result, exitCode: exitCodeFor(result, failOn, strict) };
}

/**
 * Audit a config file: the guarded reader (symlink/FIFO refusal, default
 * cap, no input echo) plus {@link scanText}'s chain. Gate messages carry
 * the path prefix, exactly like the CLI.
 */
export function scanFile(path: string, opts: ScanOptions = {}): ScanOutput {
  const { client, failOn, strict, asOf } = checkedOptions(opts);
  const version = toolVersion();
  const file = readJsonFile(path, DEFAULT_MAX_BYTES);
  if ("error" in file) {
    const result = gateFailureResult(file.error.message, version);
    return { result, exitCode: exitCodeFor(result, failOn, strict) };
  }
  let normalized: ReturnType<typeof normalizeFile>;
  try {
    normalized = normalizeFile(file.parsed, client);
  } catch (err) {
    if (!(err instanceof FormatError)) throw err;
    const result = gateFailureResult(redactString(`${path}: ${err.message}`), version);
    return { result, exitCode: exitCodeFor(result, failOn, strict) };
  }
  if (normalized.empty) {
    const result = gateFailureResult(
      redactString(`${path}: ${emptyConfigError(normalized.format, normalized.hadContainer)}`),
      version,
    );
    return { result, exitCode: exitCodeFor(result, failOn, strict) };
  }
  const { config, warnings } = normalized;
  if (opts.tools !== undefined) {
    const toolsError = attachToolsOption(config.servers, opts.tools);
    if (toolsError) warnings.push(redactString(`--tools: ${toolsError}`));
  }
  let result = auditConfig(
    config,
    version,
    config.servers.map((s) => s._pointerBase),
    warnings,
  );
  if (opts.suppressions !== undefined) {
    result = applySuppressionsOption(result, opts.suppressions, asOf);
  }
  return { result, exitCode: exitCodeFor(result, failOn, strict) };
}
