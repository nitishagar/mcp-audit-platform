import { mkdirSync, mkdtempSync, readFileSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it, vi } from "vitest";
import { main } from "../src/cli.js";
import { sourceKey, sourceRootsFrom } from "../src/core/source-key.js";

const here = dirname(fileURLToPath(import.meta.url));
const pkgDir = resolve(here, "..");
const fixture = (name: string): string => resolve(pkgDir, "fixtures", name);

afterEach(() => {
  vi.restoreAllMocks();
  delete process.env["MCP_AUDIT_DISCOVER_DIR"];
});

interface ScanJson {
  checks: { checkId: string; status: string; findings: { id: string; pointer: string }[] }[];
  warnings: string[];
  sources?: { file: string; format: string; servers: number }[];
  inputErrors?: string[];
}

function runJson(args: string[]): { code: number; parsed: ScanJson; stderr: string } {
  const chunks: string[] = [];
  const errs: string[] = [];
  vi.spyOn(console, "log").mockImplementation(() => {});
  vi.spyOn(console, "error").mockImplementation((...a: unknown[]) => errs.push(String(a[0])));
  vi.spyOn(process.stdout, "write").mockImplementation(((c: unknown) => {
    chunks.push(String(c));
    return true;
  }) as never);
  const code = main(args);
  vi.restoreAllMocks();
  return { code, parsed: JSON.parse(chunks.join("")) as ScanJson, stderr: errs.join("\n") };
}

function writeJson(dir: string, name: string, body: unknown): string {
  const f = join(dir, name);
  mkdirSync(join(f, ".."), { recursive: true });
  writeFileSync(f, JSON.stringify(body));
  return f;
}

const GOOD = { mcpServers: { fs: { command: "npx", args: ["-y", "pkg@1.0.0"] } } };
const GHOST = { mcpServers: { ghost: { description: "x" } } };

function findingIds(parsed: ScanJson): string[] {
  return parsed.checks.flatMap((c) => c.findings.map((f) => f.id)).sort();
}

describe("multi-path scans (I5)", () => {
  it("N=1 output equals the golden bytes", () => {
    const chunks: string[] = [];
    vi.spyOn(process.stdout, "write").mockImplementation(((c: unknown) => {
      chunks.push(String(c));
      return true;
    }) as never);
    vi.spyOn(console, "error").mockImplementation(() => {});
    const code = main(["scan", fixture("vulnerable.json"), "--format", "json"]);
    vi.restoreAllMocks();
    expect(code).toBe(1);
    expect(chunks.join("")).toBe(
      readFileSync(join(pkgDir, "fixtures", "golden-bytes", "vulnerable.json.out"), "utf8"),
    );
  });

  it("scan a b and scan b a give equal checks", () => {
    const dir = mkdtempSync(join(tmpdir(), "multi-"));
    const a = writeJson(dir, "a.json", GOOD);
    const b = writeJson(dir, "b.json", {
      mcpServers: { fs: { command: "npx", args: ["-y", "pkg@2.0.0"] } },
    });
    const r1 = runJson(["scan", a, b, "--format", "json"]);
    const r2 = runJson(["scan", b, a, "--format", "json"]);
    expect(r1.parsed.checks).toEqual(r2.parsed.checks);
    expect(r1.parsed.sources).toHaveLength(2);
    expect(r2.parsed.sources).toHaveLength(2);
  });

  it("a symlink in either position exits 2 with equal checks and the target's findings", () => {
    const dir = mkdtempSync(join(tmpdir(), "multi-sym-"));
    const a = writeJson(dir, "a.json", {
      mcpServers: { fs: { command: "npx", args: ["-y", "pkg"] } },
    });
    const l = join(dir, "l.json");
    symlinkSync(a, l);
    const saved = process.cwd();
    process.chdir(dir);
    try {
      const r1 = runJson(["scan", "l.json", "a.json", "--format", "json"]);
      const r2 = runJson(["scan", "a.json", "l.json", "--format", "json"]);
      for (const r of [r1, r2]) {
        expect(r.code).toBe(2);
        expect(r.parsed.inputErrors?.join("\n")).toContain("l.json");
        expect(r.parsed.inputErrors?.join("\n")).toContain("is a symlink; refusing to scan");
        // a.json's findings survive: unpinned npx → INV-01 fail.
        const inv01 = r.parsed.checks.find((c) => c.checkId === "INV-01");
        expect(inv01?.status).toBe("fail");
        expect(inv01?.findings[0]?.pointer.startsWith("a.json::")).toBe(true);
      }
      expect(r1.parsed.checks).toEqual(r2.parsed.checks);
      expect(r1.parsed.inputErrors).toEqual(r2.parsed.inputErrors);
    } finally {
      process.chdir(saved);
    }
  });

  it("./a.json with a.json gives one source and a warning", () => {
    const dir = mkdtempSync(join(tmpdir(), "multi-dup-"));
    writeJson(dir, "a.json", GOOD);
    const saved = process.cwd();
    process.chdir(dir);
    try {
      const r = runJson(["scan", "./a.json", "a.json", "--format", "json"]);
      expect(r.parsed.sources).toHaveLength(1);
      expect(r.parsed.sources?.[0]?.file).toBe("a.json");
      expect(r.parsed.warnings.join("\n")).toContain("given more than once; scanned once");
    } finally {
      process.chdir(saved);
    }
  });

  it("an unreadable named file exits 2 without hiding the other files' findings", () => {
    const dir = mkdtempSync(join(tmpdir(), "multi-missing-"));
    const good = writeJson(dir, "good.json", {
      mcpServers: { fs: { command: "npx", args: ["-y", "pkg"] } },
    });
    const missing = join(dir, "missing.json");
    const r = runJson(["scan", good, missing, "--format", "json"]);
    expect(r.code).toBe(2);
    expect(r.parsed.inputErrors?.join("\n")).toContain("missing.json");
    const inv01 = r.parsed.checks.find((c) => c.checkId === "INV-01");
    expect(inv01?.status).toBe("fail");
    expect(r.stderr).toContain("missing.json");
  });

  it("a malformed-entry file exits 2 with attributed pointers and the good findings", () => {
    const dir = mkdtempSync(join(tmpdir(), "multi-ghost-"));
    const good = writeJson(dir, "good.json", {
      mcpServers: { fs: { command: "npx", args: ["-y", "pkg"] } },
    });
    const ghost = writeJson(dir, "ghost.json", GHOST);
    const saved = process.cwd();
    process.chdir(dir);
    try {
      const r = runJson(["scan", "good.json", "ghost.json", "--format", "json"]);
      expect(r.code).toBe(2);
      // good.json's fail findings are all present.
      const inv01 = r.parsed.checks.find((c) => c.checkId === "INV-01");
      expect(inv01?.findings.some((f) => f.pointer.startsWith("good.json::"))).toBe(true);
      // ghost.json's unassessable findings name the file, not servers[N].
      const pointers = r.parsed.checks.flatMap((c) => c.findings.map((f) => f.pointer));
      expect(pointers.some((p) => p.startsWith("ghost.json::"))).toBe(true);
      expect(pointers.some((p) => /^servers\[\d+\]/.test(p))).toBe(false);
      expect(ghost.endsWith("ghost.json")).toBe(true);
    } finally {
      process.chdir(saved);
    }
  });

  it("ghost + good under --discover isolates the same way", () => {
    const base = mkdtempSync(join(tmpdir(), "multi-discover-"));
    writeJson(base, ".mcp.json", {
      mcpServers: { fs: { command: "npx", args: ["-y", "pkg"] } },
    });
    mkdirSync(join(base, ".cursor"), { recursive: true });
    writeJson(base, ".cursor/mcp.json", GHOST);
    process.env["MCP_AUDIT_DISCOVER_DIR"] = base;
    const chunks: string[] = [];
    vi.spyOn(console, "log").mockImplementation(() => {});
    vi.spyOn(console, "error").mockImplementation(() => {});
    vi.spyOn(process.stdout, "write").mockImplementation(((c: unknown) => {
      chunks.push(String(c));
      return true;
    }) as never);
    const code = main(["scan", "--discover", "--format", "json"]);
    vi.restoreAllMocks();
    expect(code).toBe(2);
    const parsed = JSON.parse(chunks.join("")) as ScanJson;
    const inv01 = parsed.checks.find((c) => c.checkId === "INV-01");
    expect(inv01?.findings.length).toBeGreaterThan(0);
    const key = sourceKey(join(base, ".cursor", "mcp.json"), sourceRootsFrom(base, base));
    const pointers = parsed.checks.flatMap((c) => c.findings.map((f) => f.pointer));
    expect(pointers.some((p) => p.startsWith(`${key}::`))).toBe(true);
  });

  it("a secret-shaped directory is redacted in sources, pointers, inputErrors and warnings", () => {
    const token = "ghp_abcdefghijklmnopqrstuvwxyz0123456789";
    const dir = join(mkdtempSync(join(tmpdir(), "multi-")), `proj-${token}`);
    mkdirSync(dir, { recursive: true });
    const good = writeJson(dir, "good.json", GOOD);
    const missing = join(dir, "missing.json");
    const chunks: string[] = [];
    const errs: string[] = [];
    vi.spyOn(console, "log").mockImplementation((...a: unknown[]) => chunks.push(String(a[0])));
    vi.spyOn(console, "error").mockImplementation((...a: unknown[]) => errs.push(String(a[0])));
    vi.spyOn(process.stdout, "write").mockImplementation(((c: unknown) => {
      chunks.push(String(c));
      return true;
    }) as never);
    const code = main(["scan", good, good, missing, "--format", "json"]);
    vi.restoreAllMocks();
    expect(code).toBe(2);
    expect([...chunks, ...errs].join("\n")).not.toContain("ghp_abcdef");
  });

  it("two files sharing a name with different pins fail INV-02", () => {
    const dir = mkdtempSync(join(tmpdir(), "multi-inv02-"));
    const a = writeJson(dir, "a.json", GOOD);
    const b = writeJson(dir, "b.json", {
      mcpServers: { fs: { command: "npx", args: ["-y", "pkg@2.0.0"] } },
    });
    const r = runJson(["scan", a, b, "--format", "json"]);
    const inv02 = r.parsed.checks.find((c) => c.checkId === "INV-02");
    expect(inv02?.status).toBe("fail");
    expect(inv02?.findings).toHaveLength(1);
  });
});

describe("stable finding IDs across machines and spellings (I10/I14)", () => {
  const A = { mcpServers: { fs: { command: "npx", args: ["-y", "pkg@1.0.0"] } } };
  const B = { mcpServers: { fs: { command: "npx", args: ["-y", "pkg@2.0.0"] } } };

  it("stable ids: same files in two temp roots with cwd = each root", () => {
    const ids: string[][] = [];
    const saved = process.cwd();
    for (const tag of ["r1", "r2"]) {
      const root = mkdtempSync(join(tmpdir(), `stable-${tag}-`));
      writeJson(root, "a.json", A);
      writeJson(root, "b.json", B);
      process.chdir(root);
      try {
        const r = runJson(["scan", "a.json", "b.json", "--format", "json"]);
        ids.push(findingIds(r.parsed));
      } finally {
        process.chdir(saved);
      }
    }
    expect(ids[0]?.length).toBeGreaterThan(0);
    expect(ids[1]).toEqual(ids[0]);
  });

  it("stable ids: ./a.json b.json vs a.json ./b.json", () => {
    const dir = mkdtempSync(join(tmpdir(), "stable-spell-"));
    writeJson(dir, "a.json", A);
    writeJson(dir, "b.json", B);
    const saved = process.cwd();
    process.chdir(dir);
    try {
      const r1 = runJson(["scan", "./a.json", "b.json", "--format", "json"]);
      const r2 = runJson(["scan", "a.json", "./b.json", "--format", "json"]);
      expect(findingIds(r1.parsed)).toEqual(findingIds(r2.parsed));
    } finally {
      process.chdir(saved);
    }
  });

  it("stable ids: --discover over two seeded HOMEs at different paths", () => {
    const ids: string[][] = [];
    for (const tag of ["h1", "h2"]) {
      const base = mkdtempSync(join(tmpdir(), `stable-${tag}-`));
      writeJson(base, ".mcp.json", A);
      mkdirSync(join(base, ".cursor"), { recursive: true });
      writeJson(base, ".cursor/mcp.json", B);
      process.env["MCP_AUDIT_DISCOVER_DIR"] = base;
      const chunks: string[] = [];
      vi.spyOn(console, "log").mockImplementation(() => {});
      vi.spyOn(console, "error").mockImplementation(() => {});
      vi.spyOn(process.stdout, "write").mockImplementation(((c: unknown) => {
        chunks.push(String(c));
        return true;
      }) as never);
      main(["scan", "--discover", "--format", "json"]);
      vi.restoreAllMocks();
      delete process.env["MCP_AUDIT_DISCOVER_DIR"];
      ids.push(findingIds(JSON.parse(chunks.join("")) as ScanJson));
    }
    expect(ids[0]?.length).toBeGreaterThan(0);
    expect(ids[1]).toEqual(ids[0]);
  });

  it("stable ids: INV-02 cross-machine case (cwd inside vs outside home)", () => {
    const ids: string[][] = [];
    const savedHome = process.env["HOME"];
    const savedCwd = process.cwd();
    const runs: { home: string; cwd: string }[] = [];
    {
      // Run 1: project inside home.
      const x = mkdtempSync(join(tmpdir(), "stable-x-"));
      const home = join(x, "home");
      const repo = join(home, "repo");
      mkdirSync(join(home, ".cursor"), { recursive: true });
      mkdirSync(repo, { recursive: true });
      writeJson(home, ".cursor/mcp.json", A);
      writeJson(repo, ".mcp.json", B);
      runs.push({ home, cwd: repo });
    }
    {
      // Run 2: project outside home and lexically earlier.
      const y = mkdtempSync(join(tmpdir(), "stable-y-"));
      const home = join(y, "zhome");
      const proj = join(y, "aproj");
      mkdirSync(join(home, ".cursor"), { recursive: true });
      mkdirSync(proj, { recursive: true });
      writeJson(home, ".cursor/mcp.json", A);
      writeJson(proj, ".mcp.json", B);
      runs.push({ home, cwd: proj });
    }
    try {
      for (const { home, cwd } of runs) {
        delete process.env["MCP_AUDIT_DISCOVER_DIR"];
        process.env["HOME"] = home;
        process.chdir(cwd);
        const chunks: string[] = [];
        vi.spyOn(console, "log").mockImplementation(() => {});
        vi.spyOn(console, "error").mockImplementation(() => {});
        vi.spyOn(process.stdout, "write").mockImplementation(((c: unknown) => {
          chunks.push(String(c));
          return true;
        }) as never);
        main(["scan", "--discover", "--format", "json"]);
        vi.restoreAllMocks();
        ids.push(findingIds(JSON.parse(chunks.join("")) as ScanJson));
      }
    } finally {
      if (savedHome === undefined) delete process.env["HOME"];
      else process.env["HOME"] = savedHome;
      process.chdir(savedCwd);
    }
    expect(ids[0]?.length).toBeGreaterThan(0);
    // The ID set (including INV-02) is stable even though the raw path
    // order flips between the runs.
    expect(ids[1]).toEqual(ids[0]);
  });
});
