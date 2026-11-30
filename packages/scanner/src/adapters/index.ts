import { redactString } from "../redact.js";
import type { ClientFormat, NormalizedConfig, NormalizedServer } from "./types.js";
import { CLIENT_FORMATS } from "./types.js";

/**
 * Transport normalization (plan §4-A1): `type` if present (streamable-http →
 * http), else a URL key → http, else a launch command → stdio. R5 verified:
 * Cursor/Windsurf omit `type` on remote entries; Claude Code requires it
 * there — we classify by what the file shows, never guess beyond it.
 */
function transportOf(entry: Record<string, unknown>): "stdio" | "http" | "sse" | "unknown" {
  const type = entry["type"];
  if (typeof type === "string" && type.length > 0) {
    if (type === "stdio") return "stdio";
    if (type === "http" || type === "streamable-http") return "http";
    if (type === "sse") return "sse";
    if (type === "ws") return "http"; // WebSocket carries http-style url/headers
    return "unknown";
  }
  if (typeof entry["url"] === "string" || typeof entry["serverUrl"] === "string") return "http";
  if (typeof entry["command"] === "string") return "stdio";
  return "unknown";
}

interface RawEntry {
  pointerBase: string;
  name: string;
  entry: Record<string, unknown>;
}

/**
 * I4: a present-but-unrecognised transport type is flagged, never silently
 * passed. The whole warning string is redacted (the pointer base carries the
 * server name, and for Claude Code the project path). Verdicts are unchanged:
 * the entry is still audited by its command/url shape.
 */
function warnUnknownTransport(raw: RawEntry, warnings: string[]): void {
  const type = raw.entry["type"];
  if (typeof type === "string" && type.length > 0 && transportOf(raw.entry) === "unknown") {
    warnings.push(
      redactString(
        `${raw.pointerBase}: transport type "${type}" is not recognised; audited by its command/url shape only`,
      ),
    );
  }
}

/**
 * Normalize one mcpServers/servers-style entry (the shape family shared by
 * Claude Desktop, Claude Code, Cursor, and Windsurf per R5). Keys it reads:
 * type/command/args/env/url/serverUrl/headers/tools. Everything else in the
 * entry is carried through untouched so checks can see it, but adapters
 * never echo unknown keys into findings.
 */
function normalizeEntry(raw: RawEntry, warnings: string[]): NormalizedServer | null {
  const { entry } = raw;
  if (entry === null || typeof entry !== "object") return null;
  warnUnknownTransport(raw, warnings);
  const transport = transportOf(entry);
  if (transport === "unknown") return null;
  const out: Record<string, unknown> = { ...entry, transport };
  const url = entry["serverUrl"] ?? entry["url"];
  if (typeof url === "string") out["url"] = url;
  return { ...(out as unknown as NormalizedServer), _pointerBase: raw.pointerBase, name: raw.name };
}

/** mcpServers-family: `{"mcpServers": {"<name>": {…}}}` (claude/cursor/windsurf). */
function normalizeMcpServersObject(
  group: Record<string, unknown>,
  base: string,
): { servers: NormalizedServer[]; warnings: string[] } {
  const out: NormalizedServer[] = [];
  const warnings: string[] = [];
  for (const [name, entry] of Object.entries(group)) {
    const raw: RawEntry = {
      pointerBase: `${base}.${name}`,
      name,
      entry: entry as Record<string, unknown>,
    };
    const s = normalizeEntry(raw, warnings);
    // Unclassifiable entries are carried through raw so the runner's
    // malformed pre-pass makes the audit input-unassessable — never a
    // silent partial drop (A0 red-team lesson applied to adapters).
    out.push(
      s ??
        ({
          ...((entry ?? {}) as object),
          _pointerBase: `${base}.${name}`,
          name,
        } as NormalizedServer),
    );
  }
  return { servers: out, warnings };
}

/** VS Code editor format: `{"servers": {"<name>": {…}}, "inputs"?}` (R5 §4). */
function normalizeVscode(
  parsed: Record<string, unknown>,
): { config: NormalizedConfig; warnings: string[] } | null {
  const group = parsed["servers"];
  if (group === null || typeof group !== "object" || Array.isArray(group)) return null;
  const servers: NormalizedServer[] = [];
  const warnings: string[] = [];
  for (const [name, entry] of Object.entries(group as Record<string, unknown>)) {
    const raw: RawEntry = {
      pointerBase: `servers.${name}`,
      name,
      entry: entry as Record<string, unknown>,
    };
    const s = normalizeEntry(raw, warnings);
    servers.push(
      s ??
        ({
          ...((entry ?? {}) as object),
          _pointerBase: `servers.${name}`,
          name,
        } as NormalizedServer),
    );
  }
  if (servers.length === 0) return null;
  return { config: { servers }, warnings };
}

/** Claude Code `~/.claude.json`: top-level + per-project mcpServers (R5 §2). */
function normalizeClaudeCode(
  parsed: Record<string, unknown>,
): { config: NormalizedConfig; warnings: string[] } | null {
  const servers: NormalizedServer[] = [];
  const warnings: string[] = [];
  const top = parsed["mcpServers"];
  if (top !== null && typeof top === "object" && !Array.isArray(top)) {
    const r = normalizeMcpServersObject(top as Record<string, unknown>, "mcpServers");
    servers.push(...r.servers);
    warnings.push(...r.warnings);
  }
  const projects = parsed["projects"];
  if (projects !== null && typeof projects === "object" && !Array.isArray(projects)) {
    for (const [path, body] of Object.entries(projects as Record<string, unknown>)) {
      const bodyObj =
        body !== null && typeof body === "object" ? (body as Record<string, unknown>) : null;
      const mcpServers = bodyObj?.["mcpServers"];
      if (bodyObj === null) {
        // Never a silent drop: the skip is surfaced as a warning (path only).
        warnings.push(
          redactString(`projects[${JSON.stringify(path)}].mcpServers is not an object; skipped`),
        );
        continue;
      }
      // Absent key = ordinary project without MCP servers: a legitimate skip
      // with no warning (a real ~/.claude.json has many such entries).
      if (mcpServers === undefined) continue;
      const malformed =
        mcpServers === null || typeof mcpServers !== "object" || Array.isArray(mcpServers);
      if (malformed) {
        warnings.push(
          redactString(`projects[${JSON.stringify(path)}].mcpServers is not an object; skipped`),
        );
        continue;
      }
      // Pointer base quotes the project path — it is a file path, not a secret.
      const r = normalizeMcpServersObject(
        mcpServers as Record<string, unknown>,
        `projects[${JSON.stringify(path)}].mcpServers`,
      );
      servers.push(...r.servers);
      warnings.push(...r.warnings);
    }
  }
  if (servers.length === 0 && warnings.length === 0) return null;
  return { config: { servers }, warnings };
}

/** Native scanner format: `{"servers": [{name, …}]}` (fixtures/back-compat). */
function normalizeNative(
  parsed: Record<string, unknown>,
): { config: NormalizedConfig; warnings: string[] } | null {
  const arr = parsed["servers"];
  if (!Array.isArray(arr) || arr.length === 0) return null;
  const servers: NormalizedServer[] = [];
  const warnings: string[] = [];
  arr.forEach((entry, i) => {
    const name =
      typeof (entry as { name?: unknown })?.name === "string"
        ? (entry as { name: string }).name
        : `server[${i}]`;
    const carried = { ...entry, _pointerBase: `servers[${i}]`, name } as NormalizedServer;
    if (entry === null || typeof entry !== "object") {
      servers.push(carried);
      return;
    }
    const e = entry as Record<string, unknown>;
    warnUnknownTransport({ pointerBase: `servers[${i}]`, name, entry: e }, warnings);
    const transport = transportOf(e);
    if (transport === "unknown") {
      servers.push(carried);
      return;
    }
    servers.push({
      ...(e as unknown as NormalizedServer),
      transport,
      _pointerBase: `servers[${i}]`,
      name,
    });
  });
  if (servers.length === 0) return null;
  return { config: { servers }, warnings };
}

export class FormatError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "FormatError";
  }
}

/**
 * Auto-detect the format from top-level keys, or honor an explicit
 * `--client` choice (mismatch → FormatError → exit 2; never guess).
 */
export function detectFormat(parsed: unknown): ClientFormat {
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new FormatError("not a JSON object");
  }
  const keys = Object.keys(parsed as Record<string, unknown>);
  const p = parsed as Record<string, unknown>;
  // ~/.claude.json mixes top-level mcpServers AND projects[].mcpServers — the
  // claude-code normalizer handles both; detecting it first avoids a silent
  // partial audit of project-scoped servers (A1 red-team Medium 1).
  const projects = p["projects"];
  if (projects !== null && typeof projects === "object" && !Array.isArray(projects)) {
    return "claude-code";
  }
  if (keys.includes("mcpServers")) return "mcp-servers";
  if (keys.includes("servers")) {
    return Array.isArray(p["servers"]) ? "native" : "vscode";
  }
  throw new FormatError(
    "unsupported shape: expected one of mcpServers{…} (Claude Desktop/Code, Cursor, Windsurf), " +
      "servers{…} (VS Code), servers[…] (native), or a Claude Code ~/.claude.json (projects{…})",
  );
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

/**
 * Whether the file holds server entries under ANY container shape. Used to
 * tell a --client mismatch (entries exist, but for another format → throw
 * as today) from a genuinely empty file (no entries anywhere → empty).
 */
function fileHasAnyServers(p: Record<string, unknown>): boolean {
  const mcp = p["mcpServers"];
  if (isPlainObject(mcp) && Object.keys(mcp).length > 0) return true;
  const srv = p["servers"];
  if (isPlainObject(srv) && Object.keys(srv).length > 0) return true;
  if (Array.isArray(srv) && srv.length > 0) return true;
  const proj = p["projects"];
  if (isPlainObject(proj)) {
    for (const body of Object.values(proj)) {
      const m =
        body !== null && typeof body === "object"
          ? (body as Record<string, unknown>)["mcpServers"]
          : undefined;
      if (isPlainObject(m) && Object.keys(m).length > 0) return true;
    }
  }
  return false;
}

/**
 * The exact gate text today's code throws for a zero-server file, so
 * explicit-path callers stay byte-identical (golden bytes). Only the
 * mcpServers family with no container at all used the "requires" text;
 * every other empty shape used the "no MCP server entries" text.
 */
export function emptyConfigError(format: ClientFormat, hadContainer: boolean): string {
  if (
    !hadContainer &&
    (format === "mcp-servers" ||
      format === "claude-desktop" ||
      format === "cursor" ||
      format === "windsurf")
  ) {
    return `--client ${format} requires a top-level "mcpServers" object`;
  }
  return `no MCP server entries found for format ${format} (mcpServers/servers empty or missing)`;
}

export interface NormalizedFile {
  config: NormalizedConfig;
  format: ClientFormat;
  warnings: string[];
  /**
   * True when the file is valid but holds zero MCP servers: every server
   * container is absent or `{}`/`[]` and there are no warnings. Callers that
   * need today's gate text throw `emptyConfigError(format, hadContainer)`;
   * `--discover` treats it as zero-found instead.
   */
  empty: boolean;
  /** Only meaningful when `empty`: whether the container key was present. */
  hadContainer: boolean;
}

/**
 * Normalize a parsed config file into the audit shape. `client` narrows or
 * overrides detection when the caller knows the file's origin.
 */
export function normalizeFile(parsed: unknown, client?: ClientFormat): NormalizedFile {
  if (client !== undefined && !CLIENT_FORMATS.includes(client)) {
    throw new FormatError(
      `unsupported --client ${client}; supported: ${CLIENT_FORMATS.join(", ")}`,
    );
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new FormatError("config must be a JSON object");
  }
  const p = parsed as Record<string, unknown>;
  const format = client ?? detectFormat(p);
  const none = (hadContainer: boolean): NormalizedFile => ({
    config: { servers: [] },
    format,
    warnings: [],
    empty: true,
    hadContainer,
  });
  switch (format) {
    case "mcp-servers":
    case "claude-desktop":
    case "cursor":
    case "windsurf": {
      const group = p["mcpServers"];
      // Absent or {} is a valid zero-server file; a wrong-typed container
      // (array, string, null) is malformed and still throws as today. An
      // absent container with entries under another shape is a --client
      // mismatch, which also still throws as today (never a guess).
      if (group === undefined) {
        if (fileHasAnyServers(p)) {
          throw new FormatError(`--client ${format} requires a top-level "mcpServers" object`);
        }
        return none(false);
      }
      if (isPlainObject(group) && Object.keys(group).length === 0) return none(true);
      if (!isPlainObject(group)) {
        throw new FormatError(`--client ${format} requires a top-level "mcpServers" object`);
      }
      const r = normalizeMcpServersObject(group, "mcpServers");
      return {
        config: { servers: r.servers },
        format,
        warnings: r.warnings,
        empty: false,
        hadContainer: true,
      };
    }
    case "claude-code": {
      const cc = normalizeClaudeCode(p);
      if (cc) {
        return {
          config: cc.config,
          format,
          warnings: cc.warnings,
          empty: false,
          hadContainer: true,
        };
      }
      // No servers and no warnings: empty, unless the top-level container is
      // present but wrong-typed (malformed, throws as today), or entries
      // exist only under another shape (a --client mismatch, also throws).
      // A wrong-typed project container would already have produced a warning
      // above.
      if (
        ("mcpServers" in p && p["mcpServers"] !== undefined && !isPlainObject(p["mcpServers"])) ||
        fileHasAnyServers(p)
      ) {
        throw new FormatError(
          `no MCP server entries found for format ${format} (mcpServers/servers empty or missing)`,
        );
      }
      return none("mcpServers" in p || "projects" in p);
    }
    case "vscode": {
      const group = p["servers"];
      if (group === undefined) {
        if (fileHasAnyServers(p)) {
          throw new FormatError(
            `no MCP server entries found for format ${format} (mcpServers/servers empty or missing)`,
          );
        }
        return none(false);
      }
      if (isPlainObject(group) && Object.keys(group).length === 0) return none(true);
      const v = normalizeVscode(p);
      if (v) {
        return {
          config: v.config,
          format,
          warnings: v.warnings,
          empty: false,
          hadContainer: true,
        };
      }
      throw new FormatError(
        `no MCP server entries found for format ${format} (mcpServers/servers empty or missing)`,
      );
    }
    case "native": {
      const arr = p["servers"];
      if (arr === undefined) {
        if (fileHasAnyServers(p)) {
          throw new FormatError(
            `no MCP server entries found for format ${format} (mcpServers/servers empty or missing)`,
          );
        }
        return none(false);
      }
      if (Array.isArray(arr) && arr.length === 0) return none(true);
      const n = normalizeNative(p);
      if (n) {
        return { config: n.config, format, warnings: n.warnings, empty: false, hadContainer: true };
      }
      throw new FormatError(
        `no MCP server entries found for format ${format} (mcpServers/servers empty or missing)`,
      );
    }
  }
}
