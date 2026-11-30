import { execFileSync } from "node:child_process";
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it, vi } from "vitest";
import { main } from "../src/cli.js";
import { exitCodeFor } from "../src/exit.js";
import type { AuditResult } from "../src/runner.js";
import { assertFreshBuild } from "./helpers/fresh-build.js";
import { validateAuditDoc } from "./helpers/audit-validate.js";
import { validateSarifDoc } from "./helpers/sarif-validate.js";

const here = dirname(fileURLToPath(import.meta.url));
const pkgDir = resolve(here, "..");
const fixture = (name: string): string => resolve(pkgDir, "fixtures", name);

afterEach(() => {
  vi.restoreAllMocks();
  delete process.env["MCP_AUDIT_DISCOVER_DIR"];
});

function run(args: string[]): { code: number; stdout: string; stderr: string } {
  const out: string[] = [];
  const err: string[] = [];
  vi.spyOn(console, "log").mockImplementation((...a: unknown[]) => out.push(String(a[0])));
  vi.spyOn(console, "error").mockImplementation((...a: unknown[]) => err.push(String(a[0])));
  vi.spyOn(process.stdout, "write").mockImplementation(((c: unknown) => {
    out.push(String(c));
    return true;
  }) as never);
  const code = main(args);
  vi.restoreAllMocks();
  return { code, stdout: out.join(""), stderr: err.join("\n") };
}

function writeSuppressions(dir: string, name: string, body: unknown): string {
  const f = join(dir, name);
  writeFileSync(f, typeof body === "string" ? body : JSON.stringify(body));
  return f;
}

function criticalIds(): string[] {
  const r = run(["scan", fixture("vulnerable.json"), "--format", "json"]);
  expect(r.code).toBe(1);
  const audit = JSON.parse(r.stdout) as AuditResult;
  return audit.checks
    .flatMap((c) => c.findings)
    .filter((f) => f.status === "fail" && f.severity === "critical")
    .map((f) => f.id);
}

describe("suppressions gate only the threshold (I10)", () => {
  it("suppressed finding is excluded from the gate only", () => {
    const dir = mkdtempSync(join(tmpdir(), "supp-f1-"));
    const ids = criticalIds();
    expect(ids.length).toBeGreaterThan(0);
    const s = writeSuppressions(dir, "s.json", {
      version: 1,
      suppressions: ids.map((id) => ({ id, reason: "r" })),
    });
    const r = run(["scan", fixture("vulnerable.json"), "--suppress", s, "--format", "json"]);
    // Every critical is suppressed: nothing remains at the default threshold.
    expect(r.code).toBe(0);
    const audit = JSON.parse(r.stdout) as AuditResult;
    expect(audit.schemaVersion).toBe("2.1");
    const suppressed = audit.checks.flatMap((c) => c.findings).filter((f) => f.suppressed);
    expect(suppressed.map((f) => f.id).sort()).toEqual([...ids].sort());
    for (const f of suppressed) {
      expect(f.suppressed?.reason).toBe("r");
    }
  });
});

describe("suppression parsing (I10)", () => {
  const GOOD_ID = "aaaaaaaaaaaa";
  const cases: { name: string; body: unknown; message: string }[] = [
    {
      name: "missing reason",
      body: { version: 1, suppressions: [{ id: GOOD_ID }] },
      message: "entry 1",
    },
    {
      name: "no selector",
      body: { version: 1, suppressions: [{ reason: "r" }] },
      message: "entry 1",
    },
    {
      name: "bad date",
      body: { version: 1, suppressions: [{ id: GOOD_ID, reason: "r", expires: "2027-02-30" }] },
      message: "entry 1",
    },
    {
      name: "unknown key",
      body: { version: 1, suppressions: [{ id: GOOD_ID, reason: "r", bogus: 1 }] },
      message: "entry 1",
    },
    {
      name: "version 2",
      body: { version: 2, suppressions: [] },
      message: "version must be 1",
    },
  ];

  for (const { name, body, message } of cases) {
    it(`parse: ${name} exits 2 with empty stdout and names the entry`, () => {
      const dir = mkdtempSync(join(tmpdir(), "supp-parse-"));
      const s = writeSuppressions(dir, "s.json", body);
      const r = run(["scan", fixture("vulnerable.json"), "--suppress", s, "--format", "json"]);
      expect(r.code).toBe(2);
      expect(r.stdout).toBe("");
      expect(r.stderr).toContain(message);
    });
  }

  it("parse: __proto__ key is rejected without polluting Object.prototype", () => {
    const dir = mkdtempSync(join(tmpdir(), "supp-proto-"));
    const s = writeSuppressions(
      dir,
      "s.json",
      `{"version":1,"suppressions":[{"id":"${GOOD_ID}","reason":"r","__proto__":{"polluted":true}}]}`,
    );
    const r = run(["scan", fixture("vulnerable.json"), "--suppress", s, "--format", "json"]);
    expect(r.code).toBe(2);
    expect(r.stdout).toBe("");
    expect(r.stderr).toContain("entry 1");
    expect(({} as Record<string, unknown>)["polluted"]).toBeUndefined();
  });

  it("parse: oversize and symlinked suppression files exit 2", () => {
    const dir = mkdtempSync(join(tmpdir(), "supp-size-"));
    const s = writeSuppressions(dir, "s.json", { version: 1, suppressions: [] });
    const over = run([
      "scan",
      fixture("vulnerable.json"),
      "--suppress",
      s,
      "--max-bytes",
      "10",
      "--format",
      "json",
    ]);
    expect(over.code).toBe(2);
    expect(over.stdout).toBe("");
    const link = join(dir, "link.json");
    symlinkSync(s, link);
    const sym = run(["scan", fixture("vulnerable.json"), "--suppress", link, "--format", "json"]);
    expect(sym.code).toBe(2);
    expect(sym.stdout).toBe("");
    expect(sym.stderr).toContain("refusing to scan");
  });

  it("parse: a duplicate warns and the first entry wins", () => {
    const dir = mkdtempSync(join(tmpdir(), "supp-dup-"));
    const ids = criticalIds();
    const s = writeSuppressions(dir, "s.json", {
      version: 1,
      suppressions: [
        { id: ids[0], reason: "first" },
        { id: ids[0], reason: "second" },
      ],
    });
    const r = run(["scan", fixture("vulnerable.json"), "--suppress", s, "--format", "json"]);
    const audit = JSON.parse(r.stdout) as AuditResult;
    expect(audit.warnings.join("\n")).toContain("duplicates");
    const marked = audit.checks.flatMap((c) => c.findings).find((f) => f.id === ids[0])?.suppressed;
    expect(marked?.reason).toBe("first");
  });
});

describe("suppression gate semantics (I10/I2)", () => {
  function suppressCriticals(dir: string): string {
    return writeSuppressions(dir, "crit.json", {
      version: 1,
      suppressions: criticalIds().map((id) => ({ id, reason: "r" })),
    });
  }

  it("gate: threshold counts only unsuppressed findings", () => {
    const dir = mkdtempSync(join(tmpdir(), "supp-gate-"));
    const s = suppressCriticals(dir);
    const crit = run([
      "scan",
      fixture("vulnerable.json"),
      "--suppress",
      s,
      "--fail-on",
      "critical",
      "--format",
      "json",
    ]);
    expect(crit.code).toBe(0);
    expect(exitCodeFor(JSON.parse(crit.stdout) as AuditResult, "critical", false)).toBe(0);
    const med = run([
      "scan",
      fixture("vulnerable.json"),
      "--suppress",
      s,
      "--fail-on",
      "medium",
      "--format",
      "json",
    ]);
    // Unsuppressed mediums remain.
    expect(med.code).toBe(1);
    expect(exitCodeFor(JSON.parse(med.stdout) as AuditResult, "medium", false)).toBe(1);
  });

  it("gate: suppressions never hide input-unassessable results", () => {
    const dir = mkdtempSync(join(tmpdir(), "supp-gate2-"));
    const s = writeSuppressions(dir, "s.json", {
      version: 1,
      suppressions: [{ checkId: "INV-01", pointer: "config", reason: "r" }],
    });
    const r = run(["scan", fixture("corrupt.json"), "--suppress", s, "--format", "json"]);
    expect(r.code).toBe(2);
    const audit = JSON.parse(r.stdout) as AuditResult;
    expect(audit.warnings.join("\n")).toContain("targets an unassessable result");
    expect(exitCodeFor(audit, "critical", false)).toBe(2);
  });

  it("gate: --strict with coverage rows still exits 2", () => {
    const dir = mkdtempSync(join(tmpdir(), "supp-gate3-"));
    const r0 = run(["scan", fixture("no-tools.json"), "--format", "json"]);
    const audit0 = JSON.parse(r0.stdout) as AuditResult;
    const failIds = audit0.checks
      .flatMap((c) => c.findings)
      .filter((f) => f.status === "fail")
      .map((f) => f.id);
    const s = writeSuppressions(dir, "s.json", {
      version: 1,
      suppressions: failIds.map((id) => ({ id, reason: "r" })),
    });
    const r = run([
      "scan",
      fixture("no-tools.json"),
      "--suppress",
      s,
      "--strict",
      "--format",
      "json",
    ]);
    expect(r.code).toBe(2);
    expect(exitCodeFor(JSON.parse(r.stdout) as AuditResult, "critical", true)).toBe(2);
  });
});

describe("suppression expiry (I10/I14)", () => {
  function suppressOne(dir: string, expires: string): { supp: string; id: string } {
    const r = run(["scan", fixture("vulnerable.json"), "--format", "json"]);
    const audit = JSON.parse(r.stdout) as AuditResult;
    const id = audit.checks.flatMap((c) => c.findings).find((f) => f.status === "fail")?.id;
    if (!id) throw new Error("no fail findings");
    const supp = writeSuppressions(dir, "s.json", {
      version: 1,
      suppressions: [{ id, reason: "r", expires }],
    });
    return { supp, id };
  }

  it("expiry: expires on the reference date still applies", () => {
    const dir = mkdtempSync(join(tmpdir(), "supp-exp-"));
    const { supp, id } = suppressOne(dir, "2027-03-31");
    const r = run([
      "scan",
      fixture("vulnerable.json"),
      "--suppress",
      supp,
      "--as-of",
      "2027-03-31",
      "--format",
      "json",
    ]);
    const audit = JSON.parse(r.stdout) as AuditResult;
    expect(
      audit.checks.flatMap((c) => c.findings).find((f) => f.id === id)?.suppressed,
    ).toBeDefined();
    expect(audit.warnings.join("\n")).not.toContain("expired on");
  });

  it("expiry: past the reference date the finding counts with a warning", () => {
    const dir = mkdtempSync(join(tmpdir(), "supp-exp2-"));
    const { supp, id } = suppressOne(dir, "2027-03-31");
    const r = run([
      "scan",
      fixture("vulnerable.json"),
      "--suppress",
      supp,
      "--as-of",
      "2027-04-01",
      "--format",
      "json",
    ]);
    const audit = JSON.parse(r.stdout) as AuditResult;
    expect(
      audit.checks.flatMap((c) => c.findings).find((f) => f.id === id)?.suppressed,
    ).toBeUndefined();
    expect(audit.warnings.join("\n")).toContain("expired on 2027-03-31");
  });

  it("expiry: identical bytes across time zones with --as-of", () => {
    assertFreshBuild(pkgDir);
    const dir = mkdtempSync(join(tmpdir(), "supp-tz-"));
    const { supp } = suppressOne(dir, "2027-03-31");
    const args = [
      join(pkgDir, "dist", "cli.js"),
      "scan",
      fixture("vulnerable.json"),
      "--suppress",
      supp,
      "--as-of",
      "2027-04-01",
      "--format",
      "json",
    ];
    // Exit 1 (remaining findings) still carries valid JSON on stdout.
    const runTZ = (tz: string): Buffer => {
      try {
        return execFileSync("node", args, {
          encoding: "buffer",
          env: { ...process.env, TZ: tz },
          maxBuffer: 64 * 1024 * 1024,
        }) as Buffer;
      } catch (err) {
        const e = err as { status?: number; stdout?: Buffer };
        expect(e.status).toBe(1);
        return e.stdout as Buffer;
      }
    };
    expect(Buffer.compare(runTZ("Pacific/Kiritimati"), runTZ("Etc/GMT+12"))).toBe(0);
  });

  it("expiry: an invalid --as-of exits 2", () => {
    const dir = mkdtempSync(join(tmpdir(), "supp-exp3-"));
    const s = writeSuppressions(dir, "s.json", { version: 1, suppressions: [] });
    expect(
      run(["scan", fixture("vulnerable.json"), "--suppress", s, "--as-of", "2027-02-30"]).code,
    ).toBe(2);
    expect(run(["scan", fixture("vulnerable.json"), "--as-of", "tomorrow"]).code).toBe(2);
  });
});

describe("suppressed findings in every emitter (I10)", () => {
  function suppressFirstFail(dir: string, reason = "r"): { supp: string; id: string } {
    const r = run(["scan", fixture("vulnerable.json"), "--format", "json"]);
    const audit = JSON.parse(r.stdout) as AuditResult;
    const id = audit.checks.flatMap((c) => c.findings).find((f) => f.status === "fail")?.id;
    if (!id) throw new Error("no fail findings");
    const supp = writeSuppressions(dir, "s.json", {
      version: 1,
      suppressions: [
        { id, reason },
        { id: "000000000000", reason: "unused" },
      ],
    });
    return { supp, id };
  }

  it("emitters: SARIF omits suppressed ids and carries the unused-entry notice", () => {
    const dir = mkdtempSync(join(tmpdir(), "supp-emit-"));
    const { supp, id } = suppressFirstFail(dir);
    const r = run(["scan", fixture("vulnerable.json"), "--suppress", supp, "--format", "sarif"]);
    const sarif = JSON.parse(r.stdout) as {
      runs: {
        invocations: { toolExecutionNotifications: { message: { text: string } }[] }[];
        results: { message: { text: string } }[];
      }[];
    };
    const texts = (sarif.runs[0]?.results ?? []).map((x) => x.message.text).join("\n");
    expect(texts).not.toContain(`[${id}]`);
    const notes = (sarif.runs[0]?.invocations[0]?.toolExecutionNotifications ?? [])
      .map((n) => n.message.text)
      .join("\n");
    expect(notes).toContain("matched no finding");
    expect(validateSarifDoc(sarif)).toBe(true);
  });

  it("emitters: summary and HTML show the suppressed section and count", () => {
    const dir = mkdtempSync(join(tmpdir(), "supp-emit2-"));
    const { supp, id } = suppressFirstFail(dir);
    const summary = run([
      "scan",
      fixture("vulnerable.json"),
      "--suppress",
      supp,
      "--format",
      "summary",
    ]);
    expect(summary.stdout).toContain("## Suppressed");
    expect(summary.stdout).toContain("1 suppressed");
    expect(summary.stdout).toContain(id);
    const html = run(["scan", fixture("vulnerable.json"), "--suppress", supp, "--format", "html"]);
    expect(html.stdout).toContain("Suppressed findings");
    expect(html.stdout).toContain(id);
  });

  it("emitters: suppressed JSON validates as schema 2.1", () => {
    const dir = mkdtempSync(join(tmpdir(), "supp-emit3-"));
    const { supp } = suppressFirstFail(dir);
    const r = run(["scan", fixture("vulnerable.json"), "--suppress", supp, "--format", "json"]);
    const audit = JSON.parse(r.stdout) as AuditResult;
    expect(audit.schemaVersion).toBe("2.1");
    expect(validateAuditDoc(audit)).toBe(true);
  });

  it("emitters: a token-shaped reason is redacted in every format", () => {
    const dir = mkdtempSync(join(tmpdir(), "supp-emit4-"));
    const token = "ghp_abcdefghijklmnopqrstuvwxyz0123456789";
    const { supp } = suppressFirstFail(dir, `accepted ${token} pending rotation`);
    for (const f of ["json", "sarif", "summary", "html"]) {
      const r = run(["scan", fixture("vulnerable.json"), "--suppress", supp, "--format", f]);
      expect(r.stdout, f).not.toContain("ghp_abcdef");
      expect(r.stdout, f).toContain("[REDACTED:pattern]");
    }
  });

  it("emitters: empty suppressions give 2.1 with count 0; no --suppress stays 2.0 bytes", () => {
    const dir = mkdtempSync(join(tmpdir(), "supp-emit5-"));
    const s = writeSuppressions(dir, "s.json", { version: 1, suppressions: [] });
    const r = run(["scan", fixture("vulnerable.json"), "--suppress", s, "--format", "json"]);
    const audit = JSON.parse(r.stdout) as AuditResult;
    expect(audit.schemaVersion).toBe("2.1");
    expect(audit.suppressedCount).toBe(0);
    const plain = run(["scan", fixture("vulnerable.json"), "--format", "json"]);
    expect((JSON.parse(plain.stdout) as AuditResult).schemaVersion).toBe("2.0");
    expect(plain.stdout).toBe(
      readFileSync(join(pkgDir, "fixtures", "golden-bytes", "vulnerable.json.out"), "utf8"),
    );
  });
});

describe("baseline generation (I10)", () => {
  it("baseline: writes one entry per fail finding with a one-line summary", () => {
    const dir = mkdtempSync(join(tmpdir(), "supp-base-"));
    const out = join(dir, "base.json");
    const r = run(["baseline", fixture("vulnerable.json"), "--out", out]);
    expect(r.code).toBe(0);
    const doc = JSON.parse(readFileSync(out, "utf8")) as {
      version: number;
      suppressions: { id: string; reason: string }[];
    };
    expect(doc.version).toBe(1);
    const scan = run(["scan", fixture("vulnerable.json"), "--format", "json"]);
    const fails = (JSON.parse(scan.stdout) as AuditResult).checks
      .flatMap((c) => c.findings)
      .filter((f) => f.status === "fail");
    expect(doc.suppressions).toHaveLength(fails.length);
    // console.log's trailing newline is outside the captured arg.
    expect(r.stdout).toBe(
      `baseline: ${fails.length} entries (0 carried, ${fails.length} new) → ${out}`,
    );
  });

  it("baseline: regenerating over its own output is byte-identical", () => {
    const dir = mkdtempSync(join(tmpdir(), "supp-base2-"));
    const b = join(dir, "b.json");
    const b2 = join(dir, "b2.json");
    expect(run(["baseline", fixture("vulnerable.json"), "--out", b]).code).toBe(0);
    const r = run(["baseline", fixture("vulnerable.json"), "--suppress", b, "--out", b2]);
    expect(r.code).toBe(0);
    expect(readFileSync(b2, "utf8")).toBe(readFileSync(b, "utf8"));
  });

  it("baseline: --out equal to --suppress exits 2", () => {
    const dir = mkdtempSync(join(tmpdir(), "supp-base3-"));
    const b = join(dir, "b.json");
    expect(run(["baseline", fixture("vulnerable.json"), "--out", b]).code).toBe(0);
    const r = run(["baseline", fixture("vulnerable.json"), "--suppress", b, "--out", b]);
    expect(r.code).toBe(2);
    expect(r.stderr).toContain("must differ");
  });

  it("baseline: an expired entry is replaced by one new entry with a warning", () => {
    const dir = mkdtempSync(join(tmpdir(), "supp-base4-"));
    const scan = run(["scan", fixture("vulnerable.json"), "--format", "json"]);
    const id = (JSON.parse(scan.stdout) as AuditResult).checks
      .flatMap((c) => c.findings)
      .find((f) => f.status === "fail")?.id;
    if (!id) throw new Error("no fail findings");
    const s = writeSuppressions(dir, "s.json", {
      version: 1,
      suppressions: [{ id, reason: "old", expires: "2027-03-31" }],
    });
    const out = join(dir, "out.json");
    const r = run([
      "baseline",
      fixture("vulnerable.json"),
      "--suppress",
      s,
      "--as-of",
      "2027-04-01",
      "--out",
      out,
    ]);
    expect(r.code).toBe(0);
    expect(r.stderr).toContain("expired on 2027-03-31");
    const doc = JSON.parse(readFileSync(out, "utf8")) as {
      suppressions: { id: string; reason: string; expires?: string }[];
    };
    const forX = doc.suppressions.filter((e) => e.id === id);
    expect(forX).toHaveLength(1);
    expect(forX[0]?.expires).toBeUndefined();
    expect(forX[0]?.reason).toBe("baseline 2027-04-01");
    // And the regenerated file suppresses X again.
    const rescan = run(["scan", fixture("vulnerable.json"), "--suppress", out, "--format", "json"]);
    const audit = JSON.parse(rescan.stdout) as AuditResult;
    expect(
      audit.checks.flatMap((c) => c.findings).find((f) => f.id === id)?.suppressed,
    ).toBeDefined();
  });

  it("baseline: a secret-shaped --out path is redacted in the summary line", () => {
    const token = "ghp_abcdefghijklmnopqrstuvwxyz0123456789";
    const dir = join(mkdtempSync(join(tmpdir(), "supp-base6-")), `proj-${token}`);
    mkdirSync(dir, { recursive: true });
    const out = join(dir, "base.json");
    const r = run(["baseline", fixture("vulnerable.json"), "--out", out]);
    expect(r.code).toBe(0);
    expect(r.stdout).not.toContain("ghp_abcdef");
    expect(r.stdout).toContain("[REDACTED:pattern]");
    expect(r.stdout).toMatch(/^baseline: \d+ entries \(\d+ carried, \d+ new\) → /);
  });

  it("baseline: a read-only directory exits 2 with no tmp files left", () => {
    const dir = mkdtempSync(join(tmpdir(), "supp-base5-"));
    const ro = join(dir, "ro");
    mkdirSync(ro);
    const existing = join(ro, "existing.json");
    writeFileSync(existing, "keep");
    chmodSync(ro, 0o555);
    try {
      const r = run(["baseline", fixture("vulnerable.json"), "--out", join(ro, "b.json")]);
      expect(r.code).toBe(2);
      expect(readFileSync(existing, "utf8")).toBe("keep");
      expect(readdirSync(ro).filter((f) => f.includes(".tmp-"))).toEqual([]);
    } finally {
      chmodSync(ro, 0o755);
    }
  });
});

describe("suppression stability across machines (I10)", () => {
  const A = { mcpServers: { fs: { command: "npx", args: ["-y", "pkg@1.0.0"] } } };
  const B = { mcpServers: { fs: { command: "npx", args: ["-y", "pkg@2.0.0"] } } };

  function writePair(root: string): void {
    writeFileSync(join(root, "a.json"), JSON.stringify(A));
    writeFileSync(join(root, "b.json"), JSON.stringify(B));
  }

  it("stability: a multi-path baseline suppresses the same files elsewhere, respelled", () => {
    const rootA = mkdtempSync(join(tmpdir(), "supp-stab-a-"));
    const rootB = mkdtempSync(join(tmpdir(), "supp-stab-b-"));
    writePair(rootA);
    writePair(rootB);
    const saved = process.cwd();
    process.chdir(rootA);
    const base = join(rootA, "base.json");
    try {
      expect(run(["baseline", "a.json", "b.json", "--out", base]).code).toBe(0);
    } finally {
      process.chdir(saved);
    }
    process.chdir(rootB);
    try {
      const r = run([
        "scan",
        join(rootB, "b.json"),
        "./a.json",
        "--suppress",
        base,
        "--format",
        "json",
      ]);
      const audit = JSON.parse(r.stdout) as AuditResult;
      expect(audit.warnings.join("\n")).not.toContain("matched no finding");
      const fails = audit.checks.flatMap((c) => c.findings).filter((f) => f.status === "fail");
      expect(fails.length).toBeGreaterThan(0);
      expect(fails.every((f) => f.suppressed)).toBe(true);
      expect(r.code).toBe(0);
    } finally {
      process.chdir(saved);
    }
  });

  it("stability: a discover baseline suppresses the cross-machine INV-02 pair", () => {
    const savedHome = process.env["HOME"];
    const savedCwd = process.cwd();
    const x = mkdtempSync(join(tmpdir(), "supp-stab-x-"));
    const homeX = join(x, "home");
    const repoX = join(homeX, "repo");
    mkdirSync(join(homeX, ".cursor"), { recursive: true });
    mkdirSync(repoX, { recursive: true });
    writeFileSync(join(homeX, ".cursor", "mcp.json"), JSON.stringify(A));
    writeFileSync(join(repoX, ".mcp.json"), JSON.stringify(B));
    const y = mkdtempSync(join(tmpdir(), "supp-stab-y-"));
    const homeY = join(y, "zhome");
    const projY = join(y, "aproj");
    mkdirSync(join(homeY, ".cursor"), { recursive: true });
    mkdirSync(projY, { recursive: true });
    writeFileSync(join(homeY, ".cursor", "mcp.json"), JSON.stringify(A));
    writeFileSync(join(projY, ".mcp.json"), JSON.stringify(B));
    const base = join(x, "base.json");
    try {
      delete process.env["MCP_AUDIT_DISCOVER_DIR"];
      process.env["HOME"] = homeX;
      process.chdir(repoX);
      expect(run(["baseline", "--discover", "--out", base]).code).toBe(0);
      process.env["HOME"] = homeY;
      process.chdir(projY);
      const r = run(["scan", "--discover", "--suppress", base, "--format", "json"]);
      const audit = JSON.parse(r.stdout) as AuditResult;
      expect(audit.warnings.join("\n")).not.toContain("matched no finding");
      const fails = audit.checks.flatMap((c) => c.findings).filter((f) => f.status === "fail");
      expect(fails.length).toBeGreaterThan(0);
      expect(fails.every((f) => f.suppressed)).toBe(true);
      expect(r.code).toBe(0);
    } finally {
      if (savedHome === undefined) delete process.env["HOME"];
      else process.env["HOME"] = savedHome;
      process.chdir(savedCwd);
    }
  });
});
