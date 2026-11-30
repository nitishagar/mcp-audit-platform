import { mkdirSync, mkdtempSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { discoverConfigs } from "../src/adapters/discover.js";
import { main } from "../src/cli.js";
import { auditConfig } from "../src/runner.js";

const HOME = mkdtempSync(join(tmpdir(), "discover-home-"));
const afterAll: (() => void)[] = [];

afterEach(() => {
  vi.restoreAllMocks();
  for (const fn of afterAll.splice(0)) fn();
});

function silence() {
  vi.spyOn(console, "log").mockImplementation(() => {});
  vi.spyOn(console, "error").mockImplementation(() => {});
  vi.spyOn(process.stdout, "write").mockImplementation(() => true);
}

/** Seed fake client configs into a fake HOME (plan A4 test shape). */
function seed(files: Record<string, unknown>): string {
  for (const [rel, body] of Object.entries(files)) {
    const path = join(HOME, rel);
    mkdirSync(join(path, ".."), { recursive: true });
    writeFileSync(path, JSON.stringify(body));
  }
  return HOME;
}

describe("--discover merges well-known configs deterministically (A4)", () => {
  it("merges multiple sources with per-file servers, sorted by path", () => {
    const base = seed({
      ".claude.json": {
        projects: { "/w/a": { mcpServers: { fs: { command: "npx", args: ["-y", "pkg@1.0.0"] } } } },
      },
    });
    const rootDir = mkdtempSync(join(tmpdir(), "discover-root-"));
    mkdirSync(join(rootDir, ".cursor"), { recursive: true });
    writeFileSync(
      join(rootDir, ".cursor/mcp.json"),
      JSON.stringify({
        mcpServers: {
          git: { url: "https://git.example.com/mcp", headers: { Authorization: "r" } },
        },
      }),
    );
    const d = discoverConfigs(2 * 1024 * 1024, { home: base, root: rootDir });
    expect(d.sources.map((s) => s.format).sort()).toEqual(["claude-code", "cursor"]);
    expect(d.config.servers).toHaveLength(2);
    expect(d.warnings).toEqual([]);
    // Deterministic: same input -> byte-identical server order (path sort).
    const d2 = discoverConfigs(2 * 1024 * 1024, { home: base, root: rootDir });
    expect(d.config.servers.map((s) => s.name)).toEqual(d2.config.servers.map((s) => s.name));
  });

  it("missing files are silent; unreadable ones warn with the path only", () => {
    const base = seed({
      ".cursor/mcp.json": { mcpServers: { fs: { command: "c" } } },
    });
    // A non-JSON file at a well-known path (windsurf path left absent = silent).
    writeFileSync(join(base, ".claude.json"), "not json {");
    const d = discoverConfigs(2 * 1024 * 1024, { home: base, root: base });
    expect(d.warnings).toHaveLength(1);
    expect(d.warnings[0]).toContain(".claude.json");
    expect(d.warnings[0]).not.toContain("not json"); // content never echoed (I4)
  });

  it("INV-02: same server name with differing definitions fails (shadowing)", () => {
    const base = seed({
      ".cursor/mcp.json": {
        mcpServers: { fs: { command: "npx", args: ["-y", "pkg@1.0.0"] } },
      },
    });
    // claude-desktop.json is not a well-known path; attach via a project file:
    writeFileSync(
      join(base, ".mcp.json"),
      JSON.stringify({ mcpServers: { fs: { command: "npx", args: ["-y", "pkg@2.0.0"] } } }),
    );
    const d = discoverConfigs(2 * 1024 * 1024, { home: base, root: base });
    const result = ((): Map<string, string> => {
      const r = auditConfig(
        d.config,
        "test",
        d.config.servers.map((s) => s._pointerBase),
      );
      return new Map(r.checks.map((c) => [c.checkId, c.status]));
    })();
    expect(result.get("INV-02")).toBe("fail");
  });

  it("INV-02: identical definitions across files pass", () => {
    const base = seed({
      ".cursor/mcp.json": { mcpServers: { fs: { command: "npx", args: ["-y", "pkg@1.0.0"] } } },
      ".mcp.json": { mcpServers: { fs: { command: "npx", args: ["-y", "pkg@1.0.0"] } } },
    });
    const d = discoverConfigs(2 * 1024 * 1024, { home: base, root: base });
    const r = auditConfig(
      d.config,
      "test",
      d.config.servers.map((s) => s._pointerBase),
    );
    const inv02 = r.checks.find((c) => c.checkId === "INV-02");
    expect(inv02?.status).toBe("pass");
  });
});

describe("--discover CLI (A4)", () => {
  it("runs and emits sources in the JSON output", () => {
    const base = seed({
      ".cursor/mcp.json": { mcpServers: { fs: { command: "npx", args: ["-y", "pkg@1.0.0"] } } },
    });
    silence();
    process.env["MCP_AUDIT_DISCOVER_DIR"] = base;
    afterAll.push(() => delete process.env["MCP_AUDIT_DISCOVER_DIR"]);
    const chunks: string[] = [];
    vi.spyOn(process.stdout, "write").mockImplementation(((chunk: unknown) => {
      chunks.push(String(chunk));
      return true;
    }) as never);
    const code = main(["scan", "--discover", "--format", "json"]);
    expect(code).toBe(0);
    const parsed = JSON.parse(chunks.join("")) as { sources?: { format: string }[] };
    expect(parsed.sources?.some((s) => s.format === "cursor")).toBe(true);
  });

  it("--discover rejects a config path", () => {
    silence();
    expect(main(["scan", "--discover", "some.json"])).toBe(2);
  });
});

describe("discover warnings survive every mode (I3)", () => {
  function runDiscoverJson(base: string): {
    code: number;
    parsed: { warnings: string[]; sources: unknown[]; checks: never };
  } {
    process.env["MCP_AUDIT_DISCOVER_DIR"] = base;
    afterAll.push(() => delete process.env["MCP_AUDIT_DISCOVER_DIR"]);
    const chunks: string[] = [];
    silence();
    vi.spyOn(process.stdout, "write").mockImplementation(((c: unknown) => {
      chunks.push(String(c));
      return true;
    }) as never);
    const code = main(["scan", "--discover", "--format", "json"]);
    return { code, parsed: JSON.parse(chunks.join("")) };
  }

  it("all-unreadable discover keeps the per-file reason", () => {
    const base = mkdtempSync(join(tmpdir(), "discover-unreadable-"));
    writeFileSync(join(base, ".claude.json"), "not json {");
    const { code, parsed } = runDiscoverJson(base);
    expect(code).toBe(2);
    expect(parsed.warnings.join("\n")).toContain(".claude.json");
    expect(parsed.warnings.join("\n")).toContain("not valid JSON");
  });

  it("a symlinked well-known file is refused with no servers and no sources entry", () => {
    const base = mkdtempSync(join(tmpdir(), "discover-symlink-"));
    const target = join(base, "real.json");
    writeFileSync(target, JSON.stringify({ mcpServers: { fs: { command: "c" } } }));
    mkdirSync(join(base, ".cursor"), { recursive: true });
    symlinkSync(target, join(base, ".cursor", "mcp.json"));
    const d = discoverConfigs(2 * 1024 * 1024, { home: base, root: base });
    expect(d.warnings.join("\n")).toContain("is a symlink; refusing to scan");
    expect(d.config.servers).toHaveLength(0);
    expect(d.sources).toEqual([]);
  });

  it("a claude-code file with a junk project keeps its adapter warning", () => {
    const base = mkdtempSync(join(tmpdir(), "discover-junk-"));
    writeFileSync(
      join(base, ".claude.json"),
      JSON.stringify({ projects: { "/x": { mcpServers: "junk" } } }),
    );
    const d = discoverConfigs(2 * 1024 * 1024, { home: base, root: base });
    expect(d.warnings.join(" ")).toContain("skipped");
    expect(d.warnings.join(" ")).toContain(".claude.json");
  });

  it("cwd = HOME audits one physical file once (no override)", () => {
    const home = mkdtempSync(join(tmpdir(), "discover-cwdhome-"));
    mkdirSync(join(home, ".cursor"), { recursive: true });
    writeFileSync(
      join(home, ".cursor", "mcp.json"),
      JSON.stringify({ mcpServers: { fs: { command: "npx", args: ["-y", "pkg"] } } }),
    );
    const savedHome = process.env["HOME"];
    const savedCwd = process.cwd();
    delete process.env["MCP_AUDIT_DISCOVER_DIR"];
    process.env["HOME"] = home;
    process.chdir(home);
    try {
      const chunks: string[] = [];
      silence();
      vi.spyOn(process.stdout, "write").mockImplementation(((c: unknown) => {
        chunks.push(String(c));
        return true;
      }) as never);
      main(["scan", "--discover", "--format", "json"]);
      const parsed = JSON.parse(chunks.join("")) as {
        sources: unknown[];
        checks: { checkId: string; findings: unknown[] }[];
      };
      expect(parsed.sources).toHaveLength(1);
      const inv01 = parsed.checks.find((c) => c.checkId === "INV-01");
      expect(inv01?.findings).toHaveLength(1);
    } finally {
      if (savedHome === undefined) delete process.env["HOME"];
      else process.env["HOME"] = savedHome;
      process.chdir(savedCwd);
    }
  });
});

describe("zero-server files of every format (I3)", () => {
  const SHAPES: { name: string; rel: string; body: unknown }[] = [
    { name: "claude-code numStartups", rel: ".claude.json", body: { numStartups: 3 } },
    {
      name: "claude-code empty projects",
      rel: ".claude.json",
      body: { projects: { "/x": { allowedTools: [] } } },
    },
    { name: "cursor empty", rel: ".cursor/mcp.json", body: { mcpServers: {} } },
    { name: "vscode scaffold", rel: ".vscode/mcp.json", body: { servers: {}, inputs: [] } },
    {
      name: "windsurf empty",
      rel: ".codeium/windsurf/mcp_config.json",
      body: { mcpServers: {} },
    },
  ];

  for (const { name, rel, body } of SHAPES) {
    it(`zero-server: ${name} alone is not_applicable + exit 0`, () => {
      const base = mkdtempSync(join(tmpdir(), "discover-zero-"));
      mkdirSync(join(base, rel, ".."), { recursive: true });
      writeFileSync(join(base, rel), JSON.stringify(body));
      process.env["MCP_AUDIT_DISCOVER_DIR"] = base;
      afterAll.push(() => delete process.env["MCP_AUDIT_DISCOVER_DIR"]);
      const chunks: string[] = [];
      silence();
      vi.spyOn(process.stdout, "write").mockImplementation(((c: unknown) => {
        chunks.push(String(c));
        return true;
      }) as never);
      const code = main(["scan", "--discover", "--format", "json"]);
      expect(code).toBe(0);
      const parsed = JSON.parse(chunks.join("")) as {
        checks: { status: string }[];
        warnings: string[];
        sources: { servers: number }[];
      };
      expect(parsed.checks.every((c) => c.status === "not_applicable")).toBe(true);
      expect(parsed.checks.length).toBeGreaterThan(0);
      expect(parsed.sources).toHaveLength(1);
      expect(parsed.sources[0]?.servers).toBe(0);
      // The zero-found contract: nothing to audit, with the notice (M-3).
      expect(parsed.warnings).toEqual(["no client configs found on this machine"]);
    });
  }

  it("zero-server: a wrong-type container warns and exits 2", () => {
    const base = mkdtempSync(join(tmpdir(), "discover-wrongtype-"));
    mkdirSync(join(base, ".cursor"), { recursive: true });
    writeFileSync(join(base, ".cursor", "mcp.json"), JSON.stringify({ mcpServers: [] }));
    process.env["MCP_AUDIT_DISCOVER_DIR"] = base;
    afterAll.push(() => delete process.env["MCP_AUDIT_DISCOVER_DIR"]);
    const chunks: string[] = [];
    silence();
    vi.spyOn(process.stdout, "write").mockImplementation(((c: unknown) => {
      chunks.push(String(c));
      return true;
    }) as never);
    const code = main(["scan", "--discover", "--format", "json"]);
    expect(code).toBe(2);
    const parsed = JSON.parse(chunks.join("")) as { warnings: string[] };
    expect(parsed.warnings.length).toBeGreaterThan(0);
  });

  it("zero-server: explicit paths keep today's exact gate text", () => {
    const UNSUPPORTED =
      "unsupported shape: expected one of mcpServers{…} (Claude Desktop/Code, Cursor, Windsurf), servers{…} (VS Code), servers[…] (native), or a Claude Code ~/.claude.json (projects{…})";
    const NONE = (format: string): string =>
      `no MCP server entries found for format ${format} (mcpServers/servers empty or missing)`;
    const cases: { body: unknown; suffix: string }[] = [
      { body: { numStartups: 3 }, suffix: UNSUPPORTED },
      { body: { projects: { "/x": { allowedTools: [] } } }, suffix: NONE("claude-code") },
      { body: { mcpServers: {} }, suffix: NONE("mcp-servers") },
      { body: { servers: {}, inputs: [] }, suffix: NONE("vscode") },
      {
        body: { mcpServers: [] },
        suffix: `--client mcp-servers requires a top-level "mcpServers" object`,
      },
    ];
    for (const { body, suffix } of cases) {
      const dir = mkdtempSync(join(tmpdir(), "discover-explicit-"));
      const f = join(dir, "z.json");
      writeFileSync(f, JSON.stringify(body));
      const errs: string[] = [];
      silence();
      vi.spyOn(console, "error").mockImplementation((...a: unknown[]) => errs.push(String(a[0])));
      const code = main(["scan", f, "--format", "json"]);
      expect(code, JSON.stringify(body)).toBe(2);
      expect(errs.join("\n"), JSON.stringify(body)).toBe(`mcp-audit: ${f}: ${suffix}`);
      vi.restoreAllMocks();
    }
  });
});

describe("--discover zero-found semantics (M-3 decision)", () => {
  it("an empty machine (no files, no warnings) is not_applicable + exit 0", () => {
    silence();
    const emptyHome = mkdtempSync(join(tmpdir(), "discover-empty-"));
    process.env["MCP_AUDIT_DISCOVER_DIR"] = emptyHome;
    afterAll.push(() => delete process.env["MCP_AUDIT_DISCOVER_DIR"]);
    const chunks: string[] = [];
    vi.spyOn(process.stdout, "write").mockImplementation(((c: unknown) => {
      chunks.push(String(c));
      return true;
    }) as never);
    const code = main(["scan", "--discover", "--format", "json"]);
    expect(code).toBe(0);
    const parsed = JSON.parse(chunks.join("")) as {
      checks: { status: string }[];
      warnings: string[];
      sources: unknown[];
    };
    expect(parsed.checks.every((c) => c.status === "not_applicable")).toBe(true);
    expect(parsed.checks.length).toBeGreaterThan(0);
    expect(parsed.warnings.join(" ")).toContain("no client configs found");
    expect(parsed.sources).toEqual([]);
  });

  it("files present but unreadable still exit 2 (the A1 residual guard)", () => {
    silence();
    const base = mkdtempSync(join(tmpdir(), "discover-broken-"));
    writeFileSync(join(base, ".claude.json"), "not json {");
    process.env["MCP_AUDIT_DISCOVER_DIR"] = base;
    afterAll.push(() => delete process.env["MCP_AUDIT_DISCOVER_DIR"]);
    const code = main(["scan", "--discover", "--format", "json"]);
    expect(code).toBe(2);
  });
});
