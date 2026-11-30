import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it, vi } from "vitest";
import { main } from "../src/cli.js";
import * as runner from "../src/runner.js";

const here = dirname(fileURLToPath(import.meta.url));
const fixture = (name: string) => resolve(here, "../fixtures", name);

afterEach(() => {
  vi.restoreAllMocks();
});

function silence() {
  vi.spyOn(console, "log").mockImplementation(() => {});
  vi.spyOn(console, "error").mockImplementation(() => {});
  vi.spyOn(process.stdout, "write").mockImplementation(() => true);
}

describe("CLI exit codes", () => {
  it("clean.json → 0 with zero findings", () => {
    silence();
    const code = main(["scan", fixture("clean.json"), "--format", "json"]);
    expect(code).toBe(0);
  });

  it("below-threshold with --fail-on high → 0", () => {
    silence();
    const code = main([
      "scan",
      fixture("below-threshold.json"),
      "--format",
      "json",
      "--fail-on",
      "high",
    ]);
    expect(code).toBe(0);
  });

  it("vulnerable with --fail-on critical → 1", () => {
    silence();
    const code = main([
      "scan",
      fixture("vulnerable.json"),
      "--format",
      "json",
      "--fail-on",
      "critical",
    ]);
    expect(code).toBe(1);
  });

  it("vulnerable with no --fail-on → 1 (default critical)", () => {
    silence();
    const code = main(["scan", fixture("vulnerable.json"), "--format", "json"]);
    expect(code).toBe(1);
  });

  it("corrupt and empty → 2", () => {
    silence();
    expect(main(["scan", fixture("corrupt.json"), "--format", "json"])).toBe(2);
    expect(main(["scan", fixture("empty.json"), "--format", "json"])).toBe(2);
  });

  it("mixed (critical + unassessable) → 2 by precedence", () => {
    silence();
    const code = main(["scan", fixture("mixed.json"), "--format", "json", "--fail-on", "critical"]);
    expect(code).toBe(2);
  });

  it("no-tools fixture → 0 (coverage gaps do not fail; A0)", () => {
    silence();
    expect(main(["scan", fixture("no-tools.json"), "--format", "json"])).toBe(0);
  });

  it("no-tools fixture with --strict → 2 (coverage treated as failure)", () => {
    silence();
    expect(main(["scan", fixture("no-tools.json"), "--format", "json", "--strict"])).toBe(2);
  });

  it("clean fixture with --strict → 2 (legacy params cannot be schema-assessed: ARG-03 coverage)", () => {
    silence();
    expect(main(["scan", fixture("clean.json"), "--format", "json", "--strict"])).toBe(2);
  });

  it("oversize input → 2 at CLI level", () => {
    silence();
    const code = main(["scan", fixture("clean.json"), "--format", "json", "--max-bytes", "10"]);
    expect(code).toBe(2);
  });

  it("unwritable --out-dir → 2", () => {
    silence();
    const blocker = join(mkdtempSync(join(tmpdir(), "w-")), "file");
    writeFileSync(blocker, "x");
    const code = main(["scan", fixture("clean.json"), "--format", "all", "--out-dir", blocker]);
    expect(code).toBe(2);
  });

  it("mid-write failure → 2 with partial files removed", () => {
    silence();
    const outDir = mkdtempSync(join(tmpdir(), "w-"));
    // audit.sarif as a directory makes the second write fail after audit.json lands.
    mkdirSync(join(outDir, "audit.sarif"));
    const code = main(["scan", fixture("clean.json"), "--format", "all", "--out-dir", outDir]);
    expect(code).toBe(2);
    expect(existsSync(join(outDir, "audit.json"))).toBe(false);
  });

  it("--format all writes audit.json, audit.sarif, summary.md", () => {
    silence();
    const outDir = mkdtempSync(join(tmpdir(), "audit-"));
    const code = main([
      "scan",
      fixture("vulnerable.json"),
      "--format",
      "all",
      "--out-dir",
      outDir,
      "--fail-on",
      "critical",
    ]);
    expect(code).toBe(1);
    for (const name of ["audit.json", "audit.sarif", "summary.md"]) {
      const path = join(outDir, name);
      expect(existsSync(path), `missing ${name}`).toBe(true);
      expect(readFileSync(path, "utf8").length).toBeGreaterThan(0);
    }
    // JSON artifact parses and carries framework + findings.
    const parsed = JSON.parse(readFileSync(join(outDir, "audit.json"), "utf8"));
    expect(parsed.framework).toContain("OWASP MCP Top 10");
    expect(parsed.checks.length).toBeGreaterThan(0);
  });

  it("--fail-on rejects prototype keys and bad values (own-key lookup)", () => {
    silence();
    for (const v of ["toString", "constructor", "__proto__", "hasOwnProperty", "", "CRITICAL"]) {
      expect(main(["scan", fixture("vulnerable.json"), "--fail-on", v]), v).toBe(2);
    }
  });

  it("mode flags: report x --format bogus → 2", () => {
    silence();
    expect(main(["report", fixture("vulnerable.json"), "--format", "bogus"])).toBe(2);
  });

  it("scan audits every positional", () => {
    const chunks: string[] = [];
    vi.spyOn(console, "log").mockImplementation(() => {});
    vi.spyOn(console, "error").mockImplementation(() => {});
    vi.spyOn(process.stdout, "write").mockImplementation(((c: unknown) => {
      chunks.push(String(c));
      return true;
    }) as never);
    const code = main([
      "scan",
      fixture("clean.json"),
      fixture("vulnerable.json"),
      "--format",
      "json",
    ]);
    expect(code).toBe(1);
    const parsed = JSON.parse(chunks.join("")) as { sources?: { file: string }[] };
    expect(parsed.sources?.map((s) => s.file).join("\n")).toContain("clean.json");
    expect(parsed.sources?.map((s) => s.file).join("\n")).toContain("vulnerable.json");
  });

  it("mode flags: report rejects --tools", () => {
    silence();
    expect(main(["report", fixture("clean.json"), "--tools", "t"])).toBe(2);
  });

  it("mode flags: scan --discover rejects --client", () => {
    silence();
    expect(main(["scan", "--discover", "--client", "cursor"])).toBe(2);
  });

  it("mode flags: scan --discover with --tools warns and exits per findings", () => {
    const dir = mkdtempSync(join(tmpdir(), "mode-tools-"));
    mkdirSync(join(dir, ".cursor"), { recursive: true });
    writeFileSync(
      join(dir, ".cursor", "mcp.json"),
      JSON.stringify({ mcpServers: { fs: { command: "npx", args: ["-y", "pkg@1.0.0"] } } }),
    );
    process.env["MCP_AUDIT_DISCOVER_DIR"] = dir;
    const chunks: string[] = [];
    vi.spyOn(console, "log").mockImplementation(() => {});
    vi.spyOn(console, "error").mockImplementation(() => {});
    vi.spyOn(process.stdout, "write").mockImplementation(((c: unknown) => {
      chunks.push(String(c));
      return true;
    }) as never);
    try {
      const code = main(["scan", "--discover", "--tools", "t", "--format", "json"]);
      expect(code).toBe(0);
      const parsed = JSON.parse(chunks.join("")) as { warnings: string[] };
      expect(parsed.warnings.join("\n")).toContain("--tools is ignored with --discover");
    } finally {
      delete process.env["MCP_AUDIT_DISCOVER_DIR"];
    }
  });

  it("mode flags: an unknown flag exits 2", () => {
    silence();
    expect(main(["scan", fixture("clean.json"), "--bogus"])).toBe(2);
  });

  it("mode flags: -h exits 0", () => {
    silence();
    expect(main(["-h"])).toBe(0);
  });

  it("uncaught loader throw exits 2 with one redacted line, no stack", () => {
    const errs: string[] = [];
    vi.spyOn(console, "log").mockImplementation(() => {});
    vi.spyOn(console, "error").mockImplementation((...a: unknown[]) => errs.push(String(a[0])));
    vi.spyOn(process.stdout, "write").mockImplementation(() => true);
    vi.spyOn(runner, "loadConfigAny").mockImplementation(() => {
      throw new Error("boom ghp_abcdefghijklmnopqrstuvwxyz0123456789");
    });
    expect(main(["scan", fixture("clean.json")])).toBe(2);
    expect(errs).toHaveLength(1);
    expect(errs[0]?.startsWith("mcp-audit: ")).toBe(true);
    expect(errs[0]).toContain("[REDACTED:pattern]");
    expect(errs[0]).not.toContain("    at ");
  });
});
