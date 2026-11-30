import { execFileSync } from "node:child_process";
import { readdirSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { beforeAll, describe, expect, it } from "vitest";
import { emitJson, emitSarif } from "../src/emit.js";
import { auditConfig } from "../src/runner.js";
import { assertFreshBuild } from "./helpers/fresh-build.js";

const here = dirname(fileURLToPath(import.meta.url));
const pkgDir = resolve(here, "..");
const vulnerable = JSON.parse(readFileSync(resolve(here, "../fixtures/vulnerable.json"), "utf8"));

describe("determinism (I2)", () => {
  it("double-run JSON output is byte-identical", () => {
    const a = emitJson(auditConfig(structuredClone(vulnerable), "test"));
    const b = emitJson(auditConfig(structuredClone(vulnerable), "test"));
    expect(a).toBe(b);
  });

  it("double-run SARIF output is byte-identical", () => {
    const a = emitSarif(auditConfig(structuredClone(vulnerable), "test"));
    const b = emitSarif(auditConfig(structuredClone(vulnerable), "test"));
    expect(a).toBe(b);
  });

  it("finding ids are stable across runs", () => {
    const ids = (v: unknown) =>
      auditConfig(v as never, "test")
        .checks.flatMap((c) => c.findings)
        .map((f) => f.id);
    expect(ids(structuredClone(vulnerable))).toEqual(ids(structuredClone(vulnerable)));
  });
});

describe("locale-independent ordering (I14)", () => {
  beforeAll(() => {
    assertFreshBuild(pkgDir);
  });

  it("locale: mixed-case scan is byte-identical across LC_ALL", () => {
    const args = [
      join(pkgDir, "dist", "cli.js"),
      "scan",
      join("fixtures", "golden-bytes", "inputs", "mixed-case.json"),
      "--format",
      "json",
    ];
    const run = (locale: string): Buffer =>
      execFileSync("node", args, {
        cwd: pkgDir,
        encoding: "buffer",
        env: { ...process.env, LC_ALL: locale, LANG: locale },
        maxBuffer: 64 * 1024 * 1024,
      }) as Buffer;
    const a = run("da_DK.UTF-8");
    const b = run("C");
    const c = run("en_US.UTF-8");
    expect(Buffer.compare(a, b)).toBe(0);
    expect(Buffer.compare(a, c)).toBe(0);
  });

  it("locale: no localeCompare remains under src", () => {
    const hits: string[] = [];
    const walk = (dir: string): void => {
      for (const e of readdirSync(dir, { withFileTypes: true })) {
        const p = join(dir, e.name);
        if (e.isDirectory()) walk(p);
        else if (e.isFile() && p.endsWith(".ts")) {
          if (readFileSync(p, "utf8").includes("localeCompare")) hits.push(p);
        }
      }
    };
    walk(join(pkgDir, "src"));
    expect(hits).toEqual([]);
  });
});
