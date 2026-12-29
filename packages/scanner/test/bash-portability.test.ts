import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

// CI runs bash 5, but contributors on a stock Mac run these scripts with
// bash 3.2. These constructs need bash 4 and fail there at run time, which
// `bash -n` cannot catch.
const BASH4_ONLY: [string, RegExp][] = [
  ["mapfile/readarray", /\b(mapfile|readarray)\b/],
  ["associative array", /\bdeclare -A\b/],
  ["case conversion", /\$\{[A-Za-z_][A-Za-z0-9_]*(,,|\^\^)/],
  ["[[ -v ]]", /\[\[ -v /],
  ["&>> redirect", /&>>/],
  ["unguarded globstar", /shopt -s globstar(?! 2>\/dev\/null \|\| true)/],
];

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), "../../..");
const scripts = execFileSync("git", ["ls-files", "*.sh"], { cwd: repoRoot, encoding: "utf8" })
  .split("\n")
  .filter(Boolean);

describe("shell scripts run on bash 3.2", () => {
  it("finds the scripts", () => {
    expect(scripts).toContain("scripts/copy-guard.sh");
    expect(scripts).toContain("scripts/action-scan.sh");
  });

  for (const file of scripts) {
    it(file, () => {
      const lines = readFileSync(join(repoRoot, file), "utf8").split("\n");
      const hits = lines.flatMap((line, i) =>
        BASH4_ONLY.filter(([, re]) => re.test(line)).map(([what]) => `${i + 1}: ${what}`),
      );
      expect(hits).toEqual([]);
    });
  }
});
