import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { main } from "../src/cli.js";

const here = dirname(fileURLToPath(import.meta.url));
const pkgDir = resolve(here, "..");
const goldDir = join(pkgDir, "fixtures", "golden-bytes");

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
const FORMATS = ["json", "sarif", "summary"] as const;

const stemOf = (rel: string): string =>
  rel
    .split("/")
    .pop()
    ?.replace(/\.json$/, "") ?? rel;

describe("golden bytes: single-path output is byte-identical (I5)", () => {
  const savedCwd = process.cwd();
  beforeAll(() => {
    process.chdir(pkgDir);
  });
  afterAll(() => {
    process.chdir(savedCwd);
    vi.restoreAllMocks();
  });

  for (const rel of INPUTS) {
    for (const f of FORMATS) {
      it(`${stemOf(rel)} --format ${f} matches golden bytes + exit code`, () => {
        const chunks: string[] = [];
        vi.spyOn(process.stdout, "write").mockImplementation(((c: unknown) => {
          chunks.push(String(c));
          return true;
        }) as never);
        vi.spyOn(console, "error").mockImplementation(() => {});
        vi.spyOn(console, "log").mockImplementation(() => {});
        let code: number;
        try {
          code = main(["scan", rel, "--format", f]);
        } finally {
          vi.restoreAllMocks();
        }
        const stem = stemOf(rel);
        expect(chunks.join("")).toBe(readFileSync(join(goldDir, `${stem}.${f}.out`), "utf8"));
        expect(`${code}\n`).toBe(readFileSync(join(goldDir, `${stem}.${f}.code`), "utf8"));
      });
    }
  }
});
