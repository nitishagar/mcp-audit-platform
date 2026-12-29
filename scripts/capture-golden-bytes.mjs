#!/usr/bin/env node
// Capture golden stdout bytes + exit codes, so single-path output can be
// checked byte for byte.
// Repo-only helper: NOT shipped in the package `files`.
//
// Usage (from the repo root):
//   node scripts/capture-golden-bytes.mjs [--only <format>]
//
// Runs with cwd = packages/scanner so embedded paths are relative, and writes
// fixtures/golden-bytes/<stem>.<format>.out + .code for every input x format.
import { spawnSync } from "node:child_process";
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const scannerDir = join(here, "..", "packages", "scanner");
const outDir = join(scannerDir, "fixtures", "golden-bytes");

const TOP = [
  "below-threshold.json",
  "canary.json",
  "clean.json",
  "corrupt.json",
  "empty.json",
  "mixed.json",
  "no-tools.json",
  "vulnerable.json",
].map((n) => join("fixtures", n));
const REAL = [
  "claude-code.secrets.json",
  "claude-desktop.clean.json",
  "claude-desktop.root.json",
  "cursor.unpinned.json",
  "vscode.docker.json",
  "windsurf.clean.json",
].map((n) => join("fixtures", "real", "filesystem-2.3.0", n));
const INPUTS = [...TOP, ...REAL, join("fixtures", "golden-bytes", "inputs", "mixed-case.json")];

const FORMATS = ["json", "sarif", "summary"];

const onlyIdx = process.argv.indexOf("--only");
const only = onlyIdx >= 0 ? process.argv[onlyIdx + 1] : null;
if (only !== null && !FORMATS.includes(only)) {
  console.error(`unknown --only format: ${only}`);
  process.exit(2);
}
const formats = only === null ? FORMATS : [only];

mkdirSync(outDir, { recursive: true });

const stemOf = (rel) =>
  rel
    .split("/")
    .pop()
    .replace(/\.json$/, "");

for (const rel of INPUTS) {
  for (const f of formats) {
    const r = spawnSync("node", ["dist/cli.js", "scan", rel, "--format", f], {
      cwd: scannerDir,
      encoding: "buffer",
      maxBuffer: 256 * 1024 * 1024,
    });
    if (r.error) throw r.error;
    const stem = stemOf(rel);
    writeFileSync(join(outDir, `${stem}.${f}.out`), r.stdout);
    writeFileSync(join(outDir, `${stem}.${f}.code`), `${r.status ?? "null"}\n`);
    console.log(`${stem}.${f}: exit=${r.status} bytes=${r.stdout.length}`);
  }
}
console.log("capture complete");
