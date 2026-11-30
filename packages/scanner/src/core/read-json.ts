import { lstatSync, readFileSync } from "node:fs";
import type { LoadError } from "../audit.js";

/** Read+parse a JSON file with the F1b/F1 guards (symlinks, FIFOs, cap, no echo). */
export function readJsonFile(
  path: string,
  maxBytes: number,
): { parsed: unknown } | { error: LoadError } {
  let stat: { size: number; isSymbolicLink: () => boolean; isFile: () => boolean };
  try {
    stat = lstatSync(path);
  } catch {
    return { error: { kind: "parse", message: `cannot read ${path}` } };
  }
  // Refuse symlinks (F1b: arbitrary-file-prefix disclosure) and non-regular
  // files (FIFOs hang the read; devices lie about size).
  if (stat.isSymbolicLink()) {
    return { error: { kind: "parse", message: `${path} is a symlink; refusing to scan` } };
  }
  if (!stat.isFile()) {
    return { error: { kind: "parse", message: `${path} is not a regular file; refusing to scan` } };
  }
  const size = stat.size;
  if (size > maxBytes) {
    return {
      error: {
        kind: "oversize",
        message: `${path} is ${size} bytes (cap ${maxBytes}); raise --max-bytes to scan it`,
      },
    };
  }
  let raw: string;
  try {
    raw = readFileSync(path, "utf8");
  } catch {
    return { error: { kind: "parse", message: `cannot read ${path}` } };
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    // Never echo raw input: key-context secrets survive pattern scrubbing (F1).
    // Only the parser's error position (a number, never input) is reported.
    const position = /position (\d+)/.exec(err instanceof Error ? err.message : "")?.[1];
    const where = position !== undefined ? ` at position ${position}` : "";
    return { error: { kind: "parse", message: `${path} is not valid JSON${where}` } };
  }
  return { parsed };
}
