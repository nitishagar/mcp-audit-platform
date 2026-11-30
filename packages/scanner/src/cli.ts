#!/usr/bin/env node
/**
 * mcp-audit CLI: deterministic offline static audit of MCP configs.
 * Static analysis only — not a penetration test; never probes live systems.
 */
import {
  lstatSync,
  mkdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { type Format, emit } from "./emit.js";
import { emitHtml } from "./emit-html.js";
import { exitCodeFor } from "./exit.js";
import { redactString } from "./redact.js";
import {
  applySuppressions,
  isValidDate,
  parseSuppressions,
  type SuppressionSet,
} from "./suppress.js";
import {
  DEFAULT_MAX_BYTES,
  type AuditResult,
  auditConfig,
  gateFailureResult,
  loadConfigAny,
  notApplicableAll,
  readJsonFile,
} from "./runner.js";
import { discoverConfigs } from "./adapters/discover.js";
import { parseToolsFile } from "./adapters/tools.js";
import { CLIENT_FORMATS, type ClientFormat } from "./adapters/types.js";
import { FRAMEWORK } from "./severity-map.js";
import { ID_SCHEME, SCHEMA_VERSION, type McpServer, type Severity } from "./schema.js";
import { isMainModule } from "./core/main-module.js";
import { cmp } from "./core/order.js";
import { sourceKey, sourceRoots } from "./core/source-key.js";
import { type MergeFile, auditMany } from "./merge.js";
import { OPTIONS, type OptionSpec, renderHelp } from "./options.js";

/**
 * B1: single source of truth for the tool version — the package manifest.
 * Both module layouts resolve one level up: dist/../package.json and
 * src/../package.json are packages/scanner/package.json (the review caught
 * the earlier ../../ path pointing at a nonexistent packages/package.json).
 */
const VERSION = (() => {
  try {
    const pkgPath = resolve(dirname(fileURLToPath(import.meta.url)), "../package.json");
    return (JSON.parse(readFileSync(pkgPath, "utf8")) as { version: string }).version;
  } catch {
    return "0.0.0";
  }
})();

/** --help is rendered from the option table (I6: docs cannot drift). */
export const HELP = renderHelp(VERSION);

/** Thrown by parseArgs for flag/usage problems; run() maps it to exit 2. */
export class UsageError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "UsageError";
  }
}

/** Internal: --help/--version already printed on stdout; unwind with code. */
class HelpExit {
  constructor(readonly code: number) {}
}

/** Single stderr writer (I1): every CLI error routes through redaction. */
export function fail(msg: string): void {
  console.error(`mcp-audit: ${redactString(msg)}`);
}

/**
 * Map async stdout errors onto the I2 order. A closed reader (EPIPE) keeps
 * the run's computed code with no stack; any other write error is exit 2.
 * Shared by bin.ts and the dist/cli.js back-compat launcher.
 */
export function installStdoutGuard(): void {
  process.stdout.on("error", (e: NodeJS.ErrnoException) => {
    if (e.code === "EPIPE") process.exit(process.exitCode ?? 0);
    fail(`stdout: ${e.message}`);
    process.exit(2);
  });
}

interface Options {
  format: Format | "all";
  outDir: string;
  failOn: Severity;
  maxBytes: number;
  strict: boolean;
  client?: ClientFormat;
  toolsPath?: string;
  discover: boolean;
  reportMode?: boolean;
  baselineMode?: boolean;
  suppressPath?: string;
  asOf?: string;
  outFile?: string;
}

const FLAG_BY_NAME = new Map<string, OptionSpec>(OPTIONS.map((o) => [o.flag, o]));

function specFor(flag: "--format" | "--fail-on" | "--client"): OptionSpec {
  const spec = FLAG_BY_NAME.get(flag);
  if (!spec?.values) throw new Error(`${flag} missing from the option table`);
  return spec;
}

function parseArgs(argv: string[]): { configPaths: string[]; options: Options } {
  const options: Options = {
    format: "summary",
    outDir: "./audit-out",
    failOn: "critical",
    maxBytes: DEFAULT_MAX_BYTES,
    strict: false,
    discover: false,
  };
  const positional: string[] = [];
  const given = new Set<string>();
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i] as string;
    if (arg === "--help" || arg === "-h") {
      console.log(HELP);
      throw new HelpExit(0);
    }
    if (arg === "--version") {
      console.log(`mcp-audit ${VERSION}`);
      throw new HelpExit(0);
    }
    // Every flag is recognised through the option table (I6).
    const spec = FLAG_BY_NAME.get(arg);
    if (spec === undefined) {
      if (arg.startsWith("--")) throw new UsageError(`unknown flag: ${arg}\n${HELP}`);
      positional.push(arg);
      continue;
    }
    given.add(spec.flag);
    if (spec.flag === "--format") options.format = (argv[++i] ?? "") as Options["format"];
    else if (spec.flag === "--out-dir") options.outDir = argv[++i] ?? options.outDir;
    else if (spec.flag === "--fail-on") options.failOn = (argv[++i] ?? "") as Severity;
    else if (spec.flag === "--max-bytes") options.maxBytes = Number(argv[++i] ?? Number.NaN);
    else if (spec.flag === "--strict") options.strict = true;
    else if (spec.flag === "--discover") options.discover = true;
    else if (spec.flag === "--tools") {
      const v = argv[++i];
      if (v === undefined) {
        throw new UsageError("--tools requires a file path");
      }
      options.toolsPath = v;
    } else if (spec.flag === "--client") {
      const v = argv[++i] ?? "";
      const values = spec.values ?? CLIENT_FORMATS;
      if (!values.includes(v as ClientFormat)) {
        throw new UsageError(`unsupported --client ${v}; supported: ${values.join(", ")}`);
      }
      options.client = v as ClientFormat;
    } else if (spec.flag === "--suppress") {
      const v = argv[++i];
      if (v === undefined) {
        throw new UsageError("--suppress requires a file path");
      }
      options.suppressPath = v;
    } else if (spec.flag === "--as-of") {
      const v = argv[++i] ?? "";
      if (!isValidDate(v)) {
        throw new UsageError(`invalid --as-of: ${v} (expected a real YYYY-MM-DD date)`);
      }
      options.asOf = v;
    } else if (spec.flag === "--out") {
      const v = argv[++i];
      if (v === undefined) {
        throw new UsageError("--out requires a file path");
      }
      options.outFile = v;
    }
  }
  const checkModes = (mode: "scan" | "report" | "baseline", subcommand: string): void => {
    for (const flag of given) {
      const spec = FLAG_BY_NAME.get(flag);
      if (spec && !spec.modes.includes(mode)) {
        throw new UsageError(`${flag} cannot be used with ${subcommand}`);
      }
    }
  };
  const checkMaxBytes = (): void => {
    if (!Number.isInteger(options.maxBytes) || options.maxBytes <= 0) {
      throw new UsageError(`invalid --max-bytes: ${argv.join(" ")}\n${HELP}`);
    }
  };
  if (positional[0] === "report") {
    options.reportMode = true;
    if (typeof positional[1] !== "string") {
      throw new UsageError(HELP);
    }
    checkModes("report", "report");
    checkMaxBytes();
    const values = specFor("--format").values as readonly string[];
    if (!values.includes(options.format)) {
      throw new UsageError(`invalid --format: ${options.format}\n${HELP}`);
    }
    return { configPaths: [positional[1]], options };
  }
  if (positional[0] === "baseline") {
    options.baselineMode = true;
    checkModes("baseline", "baseline");
    checkMaxBytes();
    if (options.discover && typeof positional[1] === "string") {
      throw new UsageError(
        "--discover takes no config path; it scans the well-known client configs",
      );
    }
    if (!options.discover && typeof positional[1] !== "string") {
      throw new UsageError(HELP);
    }
    if (options.discover && options.client !== undefined) {
      throw new UsageError("--client is not supported with --discover");
    }
    if (options.outFile === undefined) {
      throw new UsageError("baseline requires --out <file>");
    }
    const configPaths = options.discover ? [] : positional.slice(1);
    return { configPaths, options };
  }
  if (positional[0] !== "scan") {
    throw new UsageError(HELP);
  }
  checkModes("scan", "scan");
  if (options.discover && typeof positional[1] === "string") {
    throw new UsageError("--discover takes no config path; it scans the well-known client configs");
  }
  if (!options.discover && typeof positional[1] !== "string") {
    throw new UsageError(HELP);
  }
  const formatValues = specFor("--format").values as readonly string[];
  if (!formatValues.includes(options.format)) {
    throw new UsageError(`invalid --format: ${options.format}\n${HELP}`);
  }
  // Own-key-equivalent lookup through the table: prototype names (toString,
  // __proto__) are not severities, so they exit 2 here.
  const failOnValues = specFor("--fail-on").values as readonly string[];
  if (!failOnValues.includes(options.failOn)) {
    throw new UsageError(`invalid --fail-on: ${options.failOn}\n${HELP}`);
  }
  checkMaxBytes();
  if (options.discover && options.client !== undefined) {
    throw new UsageError("--client is not supported with --discover");
  }
  // --discover mode has no config path; the audit runs over well-known files.
  const configPaths = options.discover ? [] : positional.slice(1);
  return { configPaths, options };
}

/** Suppression reference date: --as-of, else UTC today (I10/I14). */
function resolveAsOf(options: Options): string {
  return options.asOf ?? new Date().toISOString().slice(0, 10);
}

/** Load + validate a suppression file; errors carry redacted messages. */
function loadSuppressions(
  suppressPath: string,
  maxBytes: number,
): { set: SuppressionSet; warnings: string[] } | { error: string } {
  const file = readJsonFile(suppressPath, maxBytes);
  if ("error" in file) return { error: file.error.message };
  const parsed = parseSuppressions(file.parsed);
  if (!parsed.ok) return { error: parsed.error };
  return { set: parsed.set, warnings: parsed.warnings };
}

function writeAll(outDir: string, result: AuditResult, sourcePath?: string): void {
  const dir = resolve(outDir);
  mkdirSync(dir, { recursive: true });
  const files: [string, Format][] = [
    ["audit.json", "json"],
    ["audit.sarif", "sarif"],
    ["report.html", "html"],
    ["summary.md", "summary"],
  ];
  const written: string[] = [];
  try {
    for (const [name, format] of files) {
      const path = resolve(dir, name);
      writeFileSync(path, emit(result, format, sourcePath), "utf8");
      written.push(path);
    }
  } catch (err) {
    for (const p of written) rmSync(p, { force: true });
    throw err;
  }
}

function baseResult(checks: AuditResult["checks"], warnings: string[]): AuditResult {
  return {
    tool: "mcp-audit",
    toolVersion: VERSION,
    framework: FRAMEWORK,
    idScheme: ID_SCHEME,
    schemaVersion: SCHEMA_VERSION,
    checks,
    warnings,
  };
}

/** A4: audit every well-known client config in one deterministic run. */
function runDiscover(options: Options): number {
  // Suppressions load first: any error exits 2 before any output.
  let supp: { set: SuppressionSet; warnings: string[] } | null = null;
  if (options.suppressPath) {
    const loaded = loadSuppressions(options.suppressPath, options.maxBytes);
    if ("error" in loaded) {
      fail(loaded.error);
      return 2;
    }
    supp = loaded;
  }
  const d = discoverConfigs(options.maxBytes);
  // M-3 decision: zero configs found (no files, no warnings) is "nothing to
  // audit" — not_applicable + exit 0, so --discover cannot fail a CI build on
  // an empty runner. Files PRESENT but unreadable still carry warnings and
  // keep the input-unassessable exit 2 (the A1 residual guard).
  const zeroFound = d.config.servers.length === 0 && d.warnings.length === 0;
  let result: AuditResult;
  if (zeroFound) {
    result = notApplicableAll(VERSION, ["no client configs found on this machine"], d.sources);
  } else if (d.files.length === 0) {
    // No auditable file (every read failed): the residual guard, with the
    // per-file reasons carried as warnings.
    result = auditConfig({ servers: [] }, VERSION, [], d.readWarnings);
    result.sources = d.sources;
  } else {
    const merged = auditMany(d.files, VERSION);
    result = baseResult(merged.checks, [...d.readWarnings, ...merged.warnings]);
    result.sources = d.sources;
  }
  if (options.toolsPath) {
    // The Action appends --tools even with discover:true, so this stays a
    // warning (exit per findings), never exit 2.
    result.warnings.push("--tools is ignored with --discover; pass config paths instead");
  }
  if (supp) {
    result.warnings.push(...supp.warnings);
    result = applySuppressions(result, supp.set, resolveAsOf(options));
  }
  if (options.format === "all") {
    try {
      writeAll(options.outDir, result, "discovered-configs");
    } catch (err) {
      fail(`cannot write ${options.outDir}: ${err instanceof Error ? err.message : err}`);
      return 2;
    }
    console.log(emit(result, "summary"));
  } else {
    process.stdout.write(emit(result, options.format));
  }
  return exitCodeFor(result, options.failOn, options.strict);
}

/** Attach a --tools file across servers; returns the warning text or null. */
function attachTools(servers: McpServer[], toolsPath: string, maxBytes: number): string | null {
  try {
    const file = readJsonFile(toolsPath, maxBytes);
    if ("error" in file) {
      return file.error.message;
    }
    const f = parseToolsFile(file.parsed);
    if ("single" in f) {
      const named = servers.filter((s) => typeof s.name === "string");
      if (named.length !== 1) {
        return `tools file is single-server but the config has ${named.length} named servers; use a name-keyed tools map`;
      }
      (named[0] as { tools?: unknown }).tools = f.single;
    } else {
      let matched = 0;
      for (const s of servers) {
        // Null-prototype map + Array.isArray guard: a "__proto__" key in
        // the tools file must never reach the prototype chain (Low 3).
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

/** Single-path scan: today's code path, byte-identical (I5). */
function runSingle(configPath: string, options: Options): number {
  // Suppressions load first: any error exits 2 before any output.
  let supp: { set: SuppressionSet; warnings: string[] } | null = null;
  if (options.suppressPath) {
    const loadedSupp = loadSuppressions(options.suppressPath, options.maxBytes);
    if ("error" in loadedSupp) {
      fail(loadedSupp.error);
      return 2;
    }
    supp = loadedSupp;
  }
  const loaded = loadConfigAny(configPath, options.maxBytes, options.client);
  let toolsError: string | null = null;
  if ("loaded" in loaded && options.toolsPath) {
    toolsError = attachTools(loaded.loaded.config.servers, options.toolsPath, options.maxBytes);
  }
  let result =
    "error" in loaded
      ? gateFailureResult(loaded.error.message, VERSION)
      : auditConfig(
          loaded.loaded.config,
          VERSION,
          loaded.loaded.pointerBases,
          loaded.loaded.adapterWarnings,
        );
  if (toolsError) {
    // Tool-file problems never abort the config audit; they surface as warnings.
    result.warnings.push(redactString(`--tools: ${toolsError}`));
  }
  if (supp) {
    result.warnings.push(...supp.warnings);
    result = applySuppressions(result, supp.set, resolveAsOf(options));
  }
  if ("error" in loaded) {
    fail(loaded.error.message);
  }

  if (options.format === "all") {
    try {
      // I4: the source path lands in exported artifacts, so it gets the same
      // redaction as every other output string.
      writeAll(options.outDir, result, redactString(configPath));
    } catch (err) {
      fail(`cannot write ${options.outDir}: ${err instanceof Error ? err.message : err}`);
      return 2;
    }
    console.log(emit(result, "summary"));
  } else {
    process.stdout.write(emit(result, options.format, redactString(configPath)));
  }
  return exitCodeFor(result, options.failOn, options.strict);
}

interface MultiLoad {
  files: { key: string; format: string; loaded: MergeFile }[];
  dupWarnings: string[];
  inputErrors: string[];
}

/**
 * Load every named path in argv order (I5): symlinks refused first (order
 * cannot matter), realpath dedup with a warning, load failures recorded.
 * Shared by multi-path scan (partial results survive) and baseline (any
 * failure aborts, since a partial baseline would be fail-open).
 */
function loadMultiPaths(configPaths: string[], options: Options): MultiLoad {
  const roots = sourceRoots();
  const seen = new Set<string>();
  const inputErrors: string[] = [];
  const dupWarnings: string[] = [];
  const files: MultiLoad["files"] = [];
  for (const p of configPaths) {
    const key = sourceKey(p, roots);
    let lst: { isSymbolicLink: () => boolean } | null = null;
    try {
      lst = lstatSync(p);
    } catch {
      lst = null;
    }
    if (lst?.isSymbolicLink()) {
      // Same text and rule as single-path: the typed path is refused, so the
      // message names the symlink itself (its key would resolve to the target).
      inputErrors.push(redactString(`${p} is a symlink; refusing to scan`));
      continue;
    }
    let real: string;
    try {
      real = realpathSync(p);
    } catch {
      real = resolve(p);
    }
    if (seen.has(real)) {
      dupWarnings.push(redactString(`"${key}" given more than once; scanned once`));
      continue;
    }
    seen.add(real);
    const loaded = loadConfigAny(p, options.maxBytes, options.client);
    if ("error" in loaded) {
      inputErrors.push(redactString(loaded.error.message));
      continue;
    }
    files.push({
      key,
      format: loaded.loaded.format,
      loaded: {
        key,
        config: loaded.loaded.config,
        pointerBases: loaded.loaded.pointerBases,
        adapterWarnings: loaded.loaded.adapterWarnings,
      },
    });
  }
  return { files, dupWarnings, inputErrors };
}

/**
 * Multi-path scan (I5): every positional is honoured in one run. Symlinks
 * are refused wherever they appear (before any dedup, so order cannot
 * matter); duplicates are scanned once with a warning; unreadable files
 * become inputErrors (exit 2) without hiding the other files' findings.
 */
function runMulti(configPaths: string[], options: Options): number {
  // Suppressions load first: any error exits 2 before any output.
  let supp: { set: SuppressionSet; warnings: string[] } | null = null;
  if (options.suppressPath) {
    const loadedSupp = loadSuppressions(options.suppressPath, options.maxBytes);
    if ("error" in loadedSupp) {
      fail(loadedSupp.error);
      return 2;
    }
    supp = loadedSupp;
  }
  const { files: loadedFiles, dupWarnings, inputErrors } = loadMultiPaths(configPaths, options);

  let toolsError: string | null = null;
  if (loadedFiles.length > 0 && options.toolsPath) {
    toolsError = attachTools(
      loadedFiles.flatMap((f) => f.loaded.config.servers),
      options.toolsPath,
      options.maxBytes,
    );
  }

  let result: AuditResult;
  if (loadedFiles.length === 0) {
    result = gateFailureResult(inputErrors.join("; "), VERSION);
    result.warnings.push(...dupWarnings);
  } else {
    const merged = auditMany(
      loadedFiles.map((f) => f.loaded),
      VERSION,
    );
    result = baseResult(merged.checks, [...dupWarnings, ...merged.warnings]);
    result.sources = [...loadedFiles]
      .sort((a, b) => cmp(a.key, b.key))
      .map((f) => ({ file: f.key, format: f.format, servers: f.loaded.config.servers.length }));
  }
  if (inputErrors.length > 0) {
    result.inputErrors = [...inputErrors];
  }
  if (toolsError) {
    result.warnings.push(redactString(`--tools: ${toolsError}`));
  }
  if (supp) {
    result.warnings.push(...supp.warnings);
    result = applySuppressions(result, supp.set, resolveAsOf(options));
  }
  if (inputErrors.length > 0) {
    for (const e of inputErrors) fail(e);
  }

  if (options.format === "all") {
    try {
      writeAll(options.outDir, result);
    } catch (err) {
      fail(`cannot write ${options.outDir}: ${err instanceof Error ? err.message : err}`);
      return 2;
    }
    console.log(emit(result, "summary"));
  } else {
    process.stdout.write(emit(result, options.format));
  }
  return exitCodeFor(result, options.failOn, options.strict);
}

/**
 * Baseline generation (I10): accept the current findings into a suppression
 * file. Not a gate — exit 0 on a successful write, 2 on input or write
 * errors, never 1. Carries applied entries unchanged, adds one new entry
 * per unsuppressed fail finding, drops expired and unmatched entries with
 * warnings, and never overwrites its own --suppress input.
 */
function runBaseline(configPaths: string[], options: Options): number {
  const outFile = options.outFile as string;
  if (options.suppressPath) {
    try {
      if (realpathSync(outFile) === realpathSync(options.suppressPath)) {
        fail(
          "baseline --out must differ from --suppress; review the diff and replace the file yourself",
        );
        return 2;
      }
    } catch {
      // A missing path falls through to the load errors below.
    }
  }
  const asOf = resolveAsOf(options);
  let supp: { set: SuppressionSet; warnings: string[] } | null = null;
  if (options.suppressPath) {
    const loadedSupp = loadSuppressions(options.suppressPath, options.maxBytes);
    if ("error" in loadedSupp) {
      fail(loadedSupp.error);
      return 2;
    }
    supp = loadedSupp;
  }

  // Audit strictly: any unreadable input aborts, since a partial baseline
  // would silently accept findings it never saw.
  const stderrWarnings: string[] = [];
  let result: AuditResult;
  if (options.discover) {
    const d = discoverConfigs(options.maxBytes);
    if (d.readWarnings.length > 0) {
      for (const w of d.readWarnings) fail(w);
      return 2;
    }
    if (d.files.length === 0) {
      result = notApplicableAll(VERSION, [], d.sources);
    } else {
      const merged = auditMany(d.files, VERSION);
      result = baseResult(merged.checks, [...merged.warnings]);
      result.sources = d.sources;
    }
    if (options.toolsPath) {
      stderrWarnings.push("--tools is ignored with --discover; pass config paths instead");
    }
  } else if (configPaths.length === 1) {
    const loaded = loadConfigAny(configPaths[0] as string, options.maxBytes, options.client);
    if ("error" in loaded) {
      fail(loaded.error.message);
      return 2;
    }
    if (options.toolsPath) {
      const toolsError = attachTools(
        loaded.loaded.config.servers,
        options.toolsPath,
        options.maxBytes,
      );
      if (toolsError) stderrWarnings.push(redactString(`--tools: ${toolsError}`));
    }
    result = auditConfig(
      loaded.loaded.config,
      VERSION,
      loaded.loaded.pointerBases,
      loaded.loaded.adapterWarnings,
    );
  } else {
    const { files, dupWarnings, inputErrors } = loadMultiPaths(configPaths, options);
    if (inputErrors.length > 0) {
      for (const e of inputErrors) fail(e);
      return 2;
    }
    if (options.toolsPath) {
      const toolsError = attachTools(
        files.flatMap((f) => f.loaded.config.servers),
        options.toolsPath,
        options.maxBytes,
      );
      if (toolsError) stderrWarnings.push(redactString(`--tools: ${toolsError}`));
    }
    const merged = auditMany(
      files.map((f) => f.loaded),
      VERSION,
    );
    result = baseResult(merged.checks, [...dupWarnings, ...merged.warnings]);
    result.sources = [...files]
      .sort((a, b) => cmp(a.key, b.key))
      .map((f) => ({ file: f.key, format: f.format, servers: f.loaded.config.servers.length }));
  }

  if (supp) {
    result.warnings.push(...supp.warnings);
    result = applySuppressions(result, supp.set, asOf);
  }
  // Every warning — scan, parse, expiry, unmatched — goes to stderr; stdout
  // carries only the one-line summary.
  for (const w of [...stderrWarnings, ...result.warnings]) fail(w);

  const failFindings = result.checks.flatMap((c) => c.findings.filter((f) => f.status === "fail"));
  const suppressedBy = new Set(
    failFindings.filter((f) => f.suppressed).map((f) => (f.suppressed as { by: string }).by),
  );
  const carried = supp ? supp.set.entries.filter((e) => suppressedBy.has(e.selector)) : [];
  const fresh = failFindings.filter((f) => !f.suppressed);
  const entries: { selector: string; json: Record<string, string> }[] = [
    ...carried.map((e) => ({
      selector: e.selector,
      json: {
        ...(e.id !== undefined
          ? { id: e.id }
          : { checkId: e.checkId as string, pointer: e.pointer as string }),
        reason: e.reason,
        ...(e.expires !== undefined ? { expires: e.expires } : {}),
      },
    })),
    ...fresh.map((f) => ({ selector: f.id, json: { id: f.id, reason: `baseline ${asOf}` } })),
  ];
  entries.sort((a, b) => cmp(a.selector, b.selector));
  const doc = `${JSON.stringify({ version: 1, suppressions: entries.map((e) => e.json) }, null, 2)}\n`;

  // Atomic write: temp file in the same directory, then rename; the target
  // is never truncated first, and the temp file is unlinked in finally.
  const tmp = `${outFile}.tmp-${process.pid}-${Math.floor(Math.random() * 1e9)}`;
  try {
    writeFileSync(tmp, doc, "utf8");
    renameSync(tmp, outFile);
  } catch (err) {
    fail(`cannot write ${outFile}: ${err instanceof Error ? err.message : err}`);
    return 2;
  } finally {
    rmSync(tmp, { force: true });
  }
  console.log(
    `baseline: ${entries.length} entries (${carried.length} carried, ${fresh.length} new) → ${redactString(outFile)}`,
  );
  return 0;
}

/** A6: re-render a saved audit.json (the Snapshot fulfilment path). */
function runReport(auditPath: string, options: Options): number {
  const formatValues = specFor("--format").values as readonly string[];
  if (!formatValues.includes(options.format)) {
    fail(`invalid --format: ${options.format}\n${HELP}`);
    return 2;
  }
  const file = readJsonFile(auditPath, options.maxBytes);
  if ("error" in file) {
    fail(file.error.message);
    return 2;
  }
  const parsed = file.parsed as Partial<AuditResult>;
  // Full shape validation: a hostile audit.json must exit 2 cleanly, never
  // crash the renderer or smuggle markup into a buyer deliverable (M2).
  const SEVERITIES = new Set(["critical", "high", "medium", "low"]);
  const SCOPES = new Set(["input", "coverage"]);
  const valid = (() => {
    if (parsed === null || typeof parsed !== "object") return false;
    if (typeof parsed.tool !== "string" || typeof parsed.toolVersion !== "string") return false;
    if (typeof parsed.framework !== "string" || typeof parsed.idScheme !== "string") return false;
    if (!Array.isArray(parsed.checks) || !Array.isArray(parsed.warnings)) return false;
    if (parsed.warnings.some((w) => typeof w !== "string")) return false;
    if (
      parsed.schemaVersion !== undefined &&
      parsed.schemaVersion !== "2.0" &&
      parsed.schemaVersion !== "2.1"
    )
      return false;
    if (
      parsed.inputErrors !== undefined &&
      (!Array.isArray(parsed.inputErrors) || parsed.inputErrors.some((e) => typeof e !== "string"))
    )
      return false;
    if (
      parsed.suppressedCount !== undefined &&
      (!Number.isInteger(parsed.suppressedCount) || (parsed.suppressedCount as number) < 0)
    )
      return false;
    if (
      parsed.sources !== undefined &&
      (!Array.isArray(parsed.sources) ||
        parsed.sources.some(
          (s) =>
            s === null ||
            typeof s !== "object" ||
            typeof (s as { file?: unknown }).file !== "string" ||
            typeof (s as { format?: unknown }).format !== "string" ||
            typeof (s as { servers?: unknown }).servers !== "number" ||
            !Number.isFinite((s as { servers?: unknown }).servers as number),
        ))
    )
      return false;
    for (const c of parsed.checks) {
      if (c === null || typeof c !== "object") return false;
      const cr = c as unknown as Record<string, unknown>;
      if (typeof cr["checkId"] !== "string" || !Array.isArray(cr["findings"])) return false;
      if (!["pass", "fail", "unassessable", "not_applicable"].includes(String(cr["status"])))
        return false;
      if (cr["scope"] !== undefined && !SCOPES.has(String(cr["scope"]))) return false;
      for (const f of cr["findings"] as unknown[]) {
        if (f === null || typeof f !== "object") return false;
        const fr = f as Record<string, unknown>;
        if (typeof fr["id"] !== "string" || typeof fr["checkId"] !== "string") return false;
        if (!["fail", "unassessable"].includes(String(fr["status"]))) return false;
        if (!SEVERITIES.has(String(fr["severity"]))) return false;
        if (typeof fr["pointer"] !== "string" || typeof fr["detail"] !== "string") return false;
        if (!Array.isArray(fr["frameworkRefs"])) return false;
        if ((fr["frameworkRefs"] as unknown[]).some((x) => typeof x !== "string")) return false;
        if (fr["scope"] !== undefined && !SCOPES.has(String(fr["scope"]))) return false;
        if (fr["suppressed"] !== undefined) {
          const sup = fr["suppressed"];
          if (
            sup === null ||
            typeof sup !== "object" ||
            Array.isArray(sup) ||
            Object.keys(sup as Record<string, unknown>).some((k) => k !== "reason" && k !== "by") ||
            typeof (sup as Record<string, unknown>)["reason"] !== "string" ||
            typeof (sup as Record<string, unknown>)["by"] !== "string"
          )
            return false;
        }
      }
    }
    return true;
  })();
  if (!valid) {
    fail(`${auditPath} is not an audit.json produced by mcp-audit scan`);
    return 2;
  }
  // Allow-list rebuild: unknown top-level keys are dropped (a hostile file
  // cannot smuggle keys into re-rendered output), and every carried string
  // is re-redacted — the file's provenance is unknown (I4 trust boundary).
  const result: AuditResult = {
    tool: redactString(parsed.tool as string),
    toolVersion: redactString(parsed.toolVersion as string),
    framework: redactString(parsed.framework as string),
    idScheme: redactString(parsed.idScheme as string),
    schemaVersion: redactString(
      typeof parsed.schemaVersion === "string" ? parsed.schemaVersion : "2.0",
    ),
    checks: (parsed.checks as AuditResult["checks"]).map((c) => ({
      checkId: redactString(c.checkId),
      status: c.status,
      ...(c.scope ? { scope: c.scope } : {}),
      findings: c.findings.map((f) => ({
        id: redactString(f.id),
        checkId: redactString(f.checkId),
        status: f.status,
        severity: f.severity,
        pointer: redactString(f.pointer),
        detail: redactString(f.detail),
        frameworkRefs: f.frameworkRefs.map((r) => redactString(r)),
        ...(f.unmapped === true ? { unmapped: true as const } : {}),
        ...(f.scope ? { scope: f.scope } : {}),
        ...(f.suppressed
          ? {
              suppressed: {
                reason: redactString(f.suppressed.reason),
                by: redactString(f.suppressed.by),
              },
            }
          : {}),
      })),
    })),
    warnings: (parsed.warnings as string[]).map((w) => redactString(w)),
    ...(parsed.sources
      ? {
          sources: parsed.sources.map((s) => ({
            file: redactString(s.file),
            format: redactString(s.format),
            servers: s.servers,
          })),
        }
      : {}),
    ...(parsed.inputErrors ? { inputErrors: parsed.inputErrors.map((e) => redactString(e)) } : {}),
    ...(parsed.suppressedCount !== undefined ? { suppressedCount: parsed.suppressedCount } : {}),
  };
  const html = options.format === "all" ? emitHtml(result) : emit(result, options.format);
  process.stdout.write(html);
  return 0;
}

function mainInner(argv: string[]): number {
  const { configPaths, options } = parseArgs(argv);
  if (options.reportMode) {
    return runReport(configPaths[0] as string, options);
  }
  if (options.baselineMode) {
    return runBaseline(configPaths, options);
  }
  if (options.discover) {
    return runDiscover(options);
  }
  // N = 1 takes today's path unchanged (I5 byte rule); N ≥ 2 merges.
  if (configPaths.length === 1) {
    return runSingle(configPaths[0] as string, options);
  }
  return runMulti(configPaths, options);
}

/**
 * Totally-ordered entry point (I2): usage problems exit 2 with usage on
 * stderr; anything else unexpected exits 2 with one redacted line and no
 * raw stack. MCP_AUDIT_DEBUG=1 additionally prints the redacted stack.
 */
export function run(argv: string[]): number {
  try {
    return mainInner(argv);
  } catch (err) {
    if (err instanceof HelpExit) return err.code;
    if (err instanceof UsageError) {
      fail(err.message);
      return 2;
    }
    const raw = err instanceof Error ? err.message : String(err);
    fail(raw.split("\n")[0] ?? "unexpected error");
    if (process.env["MCP_AUDIT_DEBUG"] === "1" && err instanceof Error && err.stack) {
      console.error(redactString(err.stack));
    }
    return 2;
  }
}

/** Historical name for run(); kept for tests and direct cli.js callers. */
export const main = run;

// Back-compat launcher: direct `node dist/cli.js …` keeps working through a
// realpath guard (the installed bin is dist/bin.js, which runs unconditionally).
if (isMainModule(import.meta.url)) {
  installStdoutGuard();
  process.exitCode = run(process.argv.slice(2));
}
