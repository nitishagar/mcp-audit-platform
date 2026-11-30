import { existsSync, readFileSync } from "node:fs";
import { basename, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it, vi } from "vitest";
import { main } from "../src/cli.js";
import { emitSarif, scanFile } from "../src/index.js";

const here = dirname(fileURLToPath(import.meta.url));
const pkgDir = resolve(here, "..");
const srcDir = join(pkgDir, "src");
const fixture = (name: string): string => resolve(pkgDir, "fixtures", name);

const INPUTS = [
  "below-threshold.json",
  "canary.json",
  "clean.json",
  "corrupt.json",
  "empty.json",
  "mixed.json",
  "no-tools.json",
  "vulnerable.json",
  ...[
    "claude-code.secrets.json",
    "claude-desktop.clean.json",
    "claude-desktop.root.json",
    "cursor.unpinned.json",
    "vscode.docker.json",
    "windsurf.clean.json",
  ].map((n) => join("real", "filesystem-2.3.0", n)),
  join("golden-bytes", "inputs", "mixed-case.json"),
];

describe("programmatic API (I11)", () => {
  it("scanFile matches the CLI checks and exit code for every fixture", () => {
    for (const name of INPUTS) {
      const f = fixture(name);
      const chunks: string[] = [];
      vi.spyOn(console, "log").mockImplementation(() => {});
      vi.spyOn(console, "error").mockImplementation(() => {});
      vi.spyOn(process.stdout, "write").mockImplementation(((c: unknown) => {
        chunks.push(String(c));
        return true;
      }) as never);
      let code: number;
      try {
        code = main(["scan", f, "--format", "json"]);
      } finally {
        vi.restoreAllMocks();
      }
      const cliChecks = JSON.parse(chunks.join("")).checks;
      const { result, exitCode } = scanFile(f);
      expect(result.checks, name).toEqual(cliChecks);
      expect(exitCode, name).toBe(code);
    }
  });

  it("emitSarif redacts a secret-shaped source path", () => {
    const { result } = scanFile(fixture("clean.json"));
    const sarif = emitSarif(result, "/x/ghp_abcdefghijklmnopqrstuvwxyz0123456789/mcp.json");
    expect(sarif).not.toContain("ghp_abcdef");
  });

  it("the index.ts import graph contains no cli, bin or options", () => {
    const seen = new Set<string>();
    const queue = [join(srcDir, "index.ts")];
    while (queue.length > 0) {
      const f = queue.pop() as string;
      if (seen.has(f)) continue;
      seen.add(f);
      const src = readFileSync(f, "utf8");
      for (const m of src.matchAll(/from\s+["'](\.[^"']+)["']/g)) {
        const dep = m[1] as string;
        if (!dep.endsWith(".js")) continue;
        const depPath = resolve(dirname(f), `${dep.slice(0, -3)}.ts`);
        if (existsSync(depPath)) queue.push(depPath);
      }
    }
    const names = [...seen].map((f) => basename(f, ".ts"));
    expect(names.length).toBeGreaterThan(5);
    for (const banned of ["cli", "bin", "options"]) {
      expect(names, banned).not.toContain(banned);
    }
  });
});
