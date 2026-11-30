import { realpathSync } from "node:fs";
import { homedir } from "node:os";
import { isAbsolute, relative, resolve, sep } from "node:path";
import { redactString } from "../redact.js";

/** Realpathed roots the source key is computed against (I10 stability). */
export interface SourceRoots {
  cwd: string;
  home: string;
}

function realpathOr(raw: string): string {
  try {
    return realpathSync(raw);
  } catch {
    return raw;
  }
}

/** Realpathed key roots from explicit cwd/home strings (discover passes its own). */
export function sourceRootsFrom(cwd: string, home: string): SourceRoots {
  return { cwd: realpathOr(cwd), home: realpathOr(home) };
}

export function sourceRoots(): SourceRoots {
  return sourceRootsFrom(process.cwd(), process.env["MCP_AUDIT_DISCOVER_DIR"] ?? homedir());
}

function under(root: string, target: string): string | null {
  const rel = relative(root, target);
  if (rel === "" || rel.startsWith("..") || isAbsolute(rel)) return null;
  return rel.split(sep).join("/");
}

/**
 * Canonical, machine-stable key for a source file (I10, I14): the realpath,
 * relativized against the realpathed cwd, else `~/`-relativized against the
 * realpathed home, else the absolute realpath — always redacted. It drives
 * `sources[].file`, pointer prefixes, sort and dedup in multi-source modes,
 * so finding IDs survive checkout moves, home moves and path spellings.
 */
export function sourceKey(path: string, roots: SourceRoots): string {
  let r: string;
  try {
    r = realpathSync(path);
  } catch {
    r = resolve(path);
  }
  const inCwd = under(roots.cwd, r);
  if (inCwd !== null) return redactString(inCwd);
  const inHome = under(roots.home, r);
  if (inHome !== null) return redactString(`~/${inHome}`);
  return redactString(r);
}
