import { existsSync, realpathSync } from "node:fs";
import { homedir } from "node:os";
import { isAbsolute, join, resolve } from "node:path";

/** Test/ops seam: override the home and project roots for discovery. */
export interface DiscoverRoots {
  home: string;
  root: string;
}

export function discoveryRoots(): DiscoverRoots {
  const dir = process.env["MCP_AUDIT_DISCOVER_DIR"];
  if (dir !== undefined && dir.length > 0) {
    return { home: dir, root: dir };
  }
  return { home: homedir(), root: process.cwd() };
}
import type { ClientFormat, NormalizedConfig, NormalizedServer } from "./types.js";
import { normalizeFile } from "./index.js";
import { redactString } from "../redact.js";
import { cmp } from "../core/order.js";
import { readJsonFile } from "../core/read-json.js";
import { sourceKey, sourceRootsFrom } from "../core/source-key.js";
import type { MergeFile } from "../merge.js";

/**
 * A4 discovery (plan §4-A4): read-only scan of the well-known client config
 * paths. Missing files are skipped silently; unreadable ones surface as
 * warnings (path only, never content). Paths verified against vendor docs
 * in research R5 — notably Claude Desktop has NO documented Linux path.
 */
export interface DiscoveredFile {
  path: string;
  format: ClientFormat;
  /** How the file was addressed (for the sources list). */
  label: string;
}

export function wellKnownPaths(roots: DiscoverRoots = discoveryRoots()): DiscoveredFile[] {
  const paths: DiscoveredFile[] = [];
  const home = (rel: string): string => join(roots.home, rel);
  const root = (rel: string): string => {
    const p = join(roots.root, rel);
    return isAbsolute(rel) ? resolve(rel) : p;
  };
  const add = (path: string, format: ClientFormat, label: string): void => {
    paths.push({ path, format, label });
  };
  // Claude Code: user/local scopes live in ~/.claude.json (R5 §2).
  add(home(".claude.json"), "claude-code", "claude-code (user/local scopes)");
  // Project-level .mcp.json (project root).
  add(root(".mcp.json"), "mcp-servers", "claude-code (project .mcp.json)");
  // Cursor: global + project (R5 §3).
  add(home(join(".cursor", "mcp.json")), "cursor", "cursor (global)");
  add(root(join(".cursor", "mcp.json")), "cursor", "cursor (project)");
  // VS Code: workspace file (R5 §4 — no documented user-level path).
  add(root(join(".vscode", "mcp.json")), "vscode", "vscode (workspace)");
  // Windsurf (R5 §5).
  add(home(join(".codeium", "windsurf", "mcp_config.json")), "windsurf", "windsurf");
  // Claude Desktop: macOS and Windows only — no Linux build exists (R5 §1).
  if (process.platform === "darwin") {
    add(
      home(join("Library", "Application Support", "Claude", "claude_desktop_config.json")),
      "claude-desktop",
      "claude-desktop",
    );
  }
  if (process.platform === "win32" && process.env.APPDATA) {
    add(
      join(process.env.APPDATA, "Claude", "claude_desktop_config.json"),
      "claude-desktop",
      "claude-desktop",
    );
  }
  // Deterministic regardless of filesystem enumeration order (plan A4).
  return paths.sort((a, b) => cmp(a.path, b.path));
}

export interface DiscoverResult {
  config: NormalizedConfig;
  sources: { file: string; format: ClientFormat; servers: number }[];
  warnings: string[];
  /** Per-file audits for the merge (I5); empty files contribute sources only. */
  files: MergeFile[];
  /** File-level read warnings (unreadable, symlink, malformed). */
  readWarnings: string[];
}

/** Read one file's config through the guarded reader (I3, same as explicit paths). */
function readOne(
  file: DiscoveredFile,
  maxBytes: number,
  key: string,
):
  | {
      servers: NormalizedServer[];
      source: { file: string; format: ClientFormat; servers: number };
      warnings: string[];
      empty: boolean;
    }
  | { warning: string }
  | null {
  if (!existsSync(file.path)) return null; // missing = silent skip (plan A4)
  // The guarded reader lstats (no symlink following), refuses symlinks and
  // FIFOs, and enforces the cap — its errors become warnings (I3).
  const loaded = readJsonFile(file.path, maxBytes);
  if ("error" in loaded) {
    return { warning: redactString(loaded.error.message) };
  }
  try {
    const { config, warnings, empty } = normalizeFile(loaded.parsed, file.format);
    // sources[].file is the canonical source key (I10): stable across
    // machines and path spellings, and always redacted (I1).
    const source = { file: key, format: file.format, servers: config.servers.length };
    if (empty) {
      // A valid zero-server file is zero-found: a sources entry with no
      // warning, so "nothing to audit" stays exit 0 (I3).
      return { servers: [], source: { ...source, servers: 0 }, warnings: [], empty: true };
    }
    for (const s of config.servers) {
      (s as { _sourceFile?: string })._sourceFile = file.path;
    }
    return { servers: config.servers, source, warnings, empty: false };
  } catch {
    return { warning: redactString(`${file.path} has no assessable MCP entries; skipped`) };
  }
}

/**
 * Merge every well-known config into one normalized config. Each carried
 * server keeps `_sourceFile` so INV-02 (shadow/drift across clients) and the
 * sources[] list can reason per file.
 */
export function discoverConfigs(
  maxBytes: number,
  roots: DiscoverRoots = discoveryRoots(),
): DiscoverResult {
  const keyRoots = sourceRootsFrom(roots.root, roots.home);
  const servers: NormalizedServer[] = [];
  const sources: { file: string; format: ClientFormat; servers: number }[] = [];
  const warnings: string[] = [];
  const files: MergeFile[] = [];
  const readWarnings: string[] = [];
  // One physical file is audited once, however many roles reach it (cwd =
  // home resolves two roles to the same file). First match in well-known
  // order wins.
  const seen = new Set<string>();
  for (const file of wellKnownPaths(roots)) {
    let seenKey: string;
    try {
      seenKey = realpathSync(file.path);
    } catch {
      seenKey = resolve(file.path);
    }
    if (seen.has(seenKey)) continue;
    seen.add(seenKey);
    const key = sourceKey(file.path, keyRoots);
    const r = readOne(file, maxBytes, key);
    if (r === null) continue;
    if ("warning" in r) {
      warnings.push(r.warning);
      readWarnings.push(r.warning);
      continue;
    }
    servers.push(...r.servers);
    sources.push(r.source);
    // Adapter warnings travel with the file that produced them (I3).
    for (const w of r.warnings) warnings.push(`${redactString(file.path)}: ${w}`);
    if (!r.empty) {
      files.push({
        key,
        config: { servers: r.servers },
        pointerBases: r.servers.map((s) => s._pointerBase),
        adapterWarnings: r.warnings.map((w) => `${key}: ${w}`),
      });
    }
  }
  // Canonical order: by source file, then pointer base (determinism, plan A4).
  servers.sort(
    (a, b) =>
      cmp(
        (a as { _sourceFile?: string })._sourceFile ?? "",
        (b as { _sourceFile?: string })._sourceFile ?? "",
      ) || cmp(a._pointerBase, b._pointerBase),
  );
  // Sources follow the canonical key order, independent of machine paths (I14).
  sources.sort((a, b) => cmp(a.file, b.file));
  return { config: { servers }, sources, warnings, files, readWarnings };
}
