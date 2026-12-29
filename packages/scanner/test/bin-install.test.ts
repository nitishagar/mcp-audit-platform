import { spawnSync } from "node:child_process";
import { mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { assertFreshBuild } from "./helpers/fresh-build.js";

const here = dirname(fileURLToPath(import.meta.url));
const pkgDir = resolve(here, "..");
const pkg = JSON.parse(readFileSync(join(pkgDir, "package.json"), "utf8")) as { version: string };

/** Recursive mtime map of dist/, to prove the test never rebuilds (I17). */
function distMtimes(): Map<string, number> {
  const out = new Map<string, number>();
  const walk = (dir: string): void => {
    for (const e of readdirSync(dir, { withFileTypes: true })) {
      const p = join(dir, e.name);
      if (e.isDirectory()) walk(p);
      else if (e.isFile()) out.set(p, statSync(p).mtimeMs);
    }
  };
  walk(join(pkgDir, "dist"));
  return out;
}

let packDir = "";
let projDir = "";
let tgz = "";
let beforeMtimes = new Map<string, number>();

describe("installed bin (I12) + stdout completeness (I2)", () => {
  beforeAll(() => {
    assertFreshBuild(pkgDir);
    beforeMtimes = distMtimes();
    // Pack to a per-test temp dir; never touch dist (I17).
    packDir = mkdtempSync(join(tmpdir(), "bin-pack-"));
    const pack = spawnSync("npm", ["pack", "--pack-destination", packDir, "--ignore-scripts"], {
      cwd: pkgDir,
      encoding: "utf8",
    });
    if (pack.status !== 0) throw new Error(`npm pack failed: ${pack.stderr}`);
    const tgzName = pack.stdout.trim().split("\n").pop()?.trim() ?? "";
    tgz = join(packDir, tgzName);
    projDir = mkdtempSync(join(tmpdir(), "bin-proj-"));
    writeFileSync(join(projDir, "package.json"), JSON.stringify({ type: "module" }));
    const install = spawnSync("npm", ["install", "--offline", "--no-audit", "--no-fund", tgz], {
      cwd: projDir,
      encoding: "utf8",
    });
    if (install.status !== 0) throw new Error(`npm install failed: ${install.stderr}`);
  }, 60_000);

  afterAll(() => {
    for (const d of [packDir, projDir]) {
      if (d) rmSync(d, { recursive: true, force: true });
    }
  });

  it("installed bin runs through the npm symlink", () => {
    const r = spawnSync(join(projDir, "node_modules", ".bin", "mcp-audit"), ["--version"], {
      encoding: "utf8",
    });
    expect(r.status).toBe(0);
    expect(r.stdout).toBe(`mcp-audit ${pkg.version}\n`);
  }, 60_000);

  it("installed bin scans with the right exit and help text", () => {
    const bin = join(projDir, "node_modules", ".bin", "mcp-audit");
    const scan = spawnSync(
      bin,
      ["scan", join(pkgDir, "fixtures", "vulnerable.json"), "--format", "summary"],
      { encoding: "utf8" },
    );
    expect(scan.status).toBe(1);
    expect(scan.stdout).toContain("# mcp-audit summary");
    const help = spawnSync("npx", ["--offline", "mcp-audit", "--help"], {
      cwd: projDir,
      encoding: "utf8",
    });
    expect(help.status).toBe(0);
    expect(help.stdout).toContain("Static analysis only");
    expect(help.stdout).toContain("static MCP");
  }, 60_000);

  it("direct node dist/cli.js keeps working (back-compat launcher)", () => {
    const r = spawnSync(
      "node",
      [join(projDir, "node_modules", "mcp-audit-scanner", "dist", "cli.js"), "--version"],
      { encoding: "utf8" },
    );
    expect(r.status).toBe(0);
    expect(r.stdout).toBe(`mcp-audit ${pkg.version}\n`);
  }, 60_000);

  it("package import exposes the API without side effects", () => {
    const r = spawnSync(
      "node",
      [
        "--input-type=module",
        "-e",
        'import * as m from "mcp-audit-scanner"; console.log(Object.keys(m).sort().join(","))',
      ],
      { cwd: projDir, encoding: "utf8" },
    );
    expect(r.status).toBe(0);
    expect(r.stdout).toBe(
      "CHECK_IDS,RULES,applySuppressions,emitHtml,emitJson,emitSarif,emitSummary,exitCodeFor,parseSuppressions,scanFile,scanText\n",
    );
    expect(r.stderr).toBe("");
  }, 60_000);

  it("a TypeScript consumer resolves the package types", () => {
    const consumer = mkdtempSync(join(projDir, "consumer-"));
    writeFileSync(
      join(consumer, "c.ts"),
      'import { scanFile, type AuditResult } from "mcp-audit-scanner";\n' +
        'const out = scanFile("mcp.json");\n' +
        "const result: AuditResult = out.result;\n" +
        "console.log(result.tool, out.exitCode);\n",
    );
    writeFileSync(
      join(consumer, "tsconfig.json"),
      JSON.stringify({
        compilerOptions: {
          module: "NodeNext",
          moduleResolution: "NodeNext",
          strict: true,
          noEmit: true,
        },
        files: ["c.ts"],
      }),
    );
    const tsc = resolve(pkgDir, "..", "..", "node_modules", ".bin", "tsc");
    const r = spawnSync(tsc, ["--noEmit", "-p", join(consumer, "tsconfig.json")], {
      encoding: "utf8",
    });
    expect(`${r.stdout}${r.stderr}`, `tsc exit ${r.status}`).toBe("");
    expect(r.status).toBe(0);
  }, 60_000);

  it("the scanner keeps zero runtime dependencies", () => {
    const manifest = JSON.parse(readFileSync(join(pkgDir, "package.json"), "utf8")) as {
      dependencies?: unknown;
    };
    expect(manifest.dependencies).toEqual({});
  });

  it("stdout: a ~3 MB result piped through cat arrives complete", () => {
    const big = join(mkdtempSync(join(tmpdir(), "bin-big-")), "big.json");
    const servers = Array.from({ length: 3000 }, (_, i) => ({
      name: `srv-${i}`,
      command: "npx",
      args: ["-y", `pkg-${i}`],
    }));
    writeFileSync(big, JSON.stringify({ servers }));
    const bin = join(pkgDir, "dist", "bin.js");
    const toFile = join(tmpdir(), `bin-direct-${process.pid}.json`);
    try {
      const direct = spawnSync("node", [bin, "scan", big, "--format", "json"], {
        encoding: "buffer",
        maxBuffer: 256 * 1024 * 1024,
      });
      expect(direct.status).toBe(0);
      writeFileSync(toFile, direct.stdout);
      const directBytes = (direct.stdout as Buffer).length;
      expect(directBytes).toBeGreaterThan(200_000);
      const piped = spawnSync(
        "bash",
        ["-c", `node ${JSON.stringify(bin)} scan ${JSON.stringify(big)} --format json | cat`],
        { encoding: "buffer", maxBuffer: 256 * 1024 * 1024 },
      );
      expect(piped.status).toBe(0);
      expect((piped.stdout as Buffer).length).toBe(directBytes);
      expect(Buffer.compare(piped.stdout as Buffer, direct.stdout as Buffer)).toBe(0);
    } finally {
      rmSync(toFile, { force: true });
      rmSync(dirname(big), { recursive: true, force: true });
    }
  }, 60_000);

  it("stdout: a closed reader keeps the computed code with empty stderr", () => {
    const big = join(mkdtempSync(join(tmpdir(), "bin-epipe-")), "big.json");
    const servers = Array.from({ length: 3000 }, (_, i) => ({
      name: `srv-${i}`,
      command: "npx",
      args: ["-y", `pkg-${i}`],
    }));
    writeFileSync(big, JSON.stringify({ servers }));
    const bin = join(pkgDir, "dist", "bin.js");
    const errFile = join(tmpdir(), `bin-epipe-${process.pid}.log`);
    try {
      // pipefail surfaces node's own exit code rather than head's.
      const r = spawnSync(
        "bash",
        [
          "-c",
          `set -o pipefail; node ${JSON.stringify(bin)} scan ${JSON.stringify(big)} --format json 2>${JSON.stringify(errFile)} | head -c 10`,
        ],
        { encoding: "utf8" },
      );
      expect(r.status).toBe(0);
      expect(readFileSync(errFile, "utf8")).toBe("");
    } finally {
      rmSync(errFile, { force: true });
      rmSync(dirname(big), { recursive: true, force: true });
    }
  }, 60_000);

  it("the tarball ships the repo's MIT license text", () => {
    const out = mkdtempSync(join(tmpdir(), "bin-license-"));
    try {
      const r = spawnSync("tar", ["-xzf", tgz, "-C", out, "package/LICENSE"], { encoding: "utf8" });
      expect(r.status, r.stderr).toBe(0);
      const rootLicense = readFileSync(resolve(pkgDir, "..", "..", "LICENSE"));
      expect(readFileSync(join(out, "package", "LICENSE")).equals(rootLicense)).toBe(true);
    } finally {
      rmSync(out, { recursive: true, force: true });
    }
  });

  it("dist/ mtimes are unchanged by the test (no rebuild)", () => {
    const after = distMtimes();
    expect([...after.entries()]).toEqual([...beforeMtimes.entries()]);
  });
});
