#!/usr/bin/env node
// Prints the CHANGELOG section for one version, used as the GitHub Release
// notes. Exits 1 when the section is missing or empty, so a version never
// ships without notes.
// Usage: node scripts/release-notes.mjs <version> [CHANGELOG.md]
import { readFileSync } from "node:fs";

const [version, file = "CHANGELOG.md"] = process.argv.slice(2);
if (!version) {
  console.error("usage: release-notes.mjs <version> [changelog]");
  process.exit(2);
}

const lines = readFileSync(file, "utf8").split("\n");
const start = lines.findIndex((l) => l.startsWith(`## [${version}]`));
if (start === -1) {
  console.error(`release-notes: ${file} has no "## [${version}]" section`);
  process.exit(1);
}
const next = lines.findIndex((l, i) => i > start && l.startsWith("## ["));
const body = lines
  .slice(start + 1, next === -1 ? lines.length : next)
  // Link definitions such as "[0.1.0]: https://…" belong to the whole file.
  .filter((l) => !/^\[[^\]]+\]:\s/.test(l))
  .join("\n")
  .trim();
if (!body) {
  console.error(`release-notes: the "## [${version}]" section in ${file} is empty`);
  process.exit(1);
}
process.stdout.write(`${body}\n`);
