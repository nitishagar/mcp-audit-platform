import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { CHECK_IDS } from "../src/checks/index.js";
import { main } from "../src/cli.js";
import { emitSarif } from "../src/emit.js";
import { type AuditResult, auditConfig, loadConfig } from "../src/runner.js";
import { assertFreshBuild } from "./helpers/fresh-build.js";

const here = dirname(fileURLToPath(import.meta.url));
const pkgDir = resolve(here, "..");
const fixture = (name: string): string => resolve(pkgDir, "fixtures", name);

afterEach(() => {
  vi.restoreAllMocks();
  delete process.env["MCP_AUDIT_DISCOVER_DIR"];
});

// Ajv ships CJS-only dists; load the default (draft-07 compatible) class
// through require, following test/schema.test.ts.
interface AjvInstance {
  addFormat(name: string, format: { validate: (x: string) => boolean }): unknown;
  compile(schema: unknown): ((data: unknown) => boolean) & { errors?: unknown };
}
type AjvCtor = new (opts: Record<string, unknown>) => AjvInstance;
const nodeRequire = createRequire(import.meta.url);
// biome-ignore lint/suspicious/noExplicitAny: CJS interop for ajv
const Ajv = nodeRequire("ajv") as unknown as AjvCtor;

const SARIF_SHA256 = "c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e";
// RFC 3986 §2 characters allowed in a URI reference, plus %XX escapes.
const URI_REFERENCE_RE = /^(?:[A-Za-z0-9\-._~!$&'()*+,;=:@/?#]|%[0-9A-Fa-f]{2})*$/;

function compileSarifValidator(): (data: unknown) => boolean {
  const raw = readFileSync(join(here, "vendor/sarif-schema-2.1.0.json"));
  expect(createHash("sha256").update(raw).digest("hex")).toBe(SARIF_SHA256);
  const schema = JSON.parse(raw.toString("utf8")) as Record<string, unknown>;
  delete schema["$schema"];
  schema["$id"] = schema["id"];
  delete schema["id"];
  const ajv = new Ajv({ allErrors: true, strict: false });
  ajv.addFormat("uri", {
    validate: (x: string) => {
      try {
        new URL(x);
        return true;
      } catch {
        return false;
      }
    },
  });
  ajv.addFormat("uri-reference", { validate: (x: string) => URI_REFERENCE_RE.test(x) });
  ajv.addFormat("date-time", { validate: (x: string) => !Number.isNaN(Date.parse(x)) });
  const validate = ajv.compile(schema);
  return (data: unknown) => {
    const ok = validate(data);
    if (!ok) {
      const errors = (validate.errors ?? []) as { instancePath: string; message?: string }[];
      throw new Error(
        `SARIF violates the OASIS schema: ${errors.map((e) => `${e.instancePath} ${e.message}`).join("; ")}`,
      );
    }
    return true;
  };
}

const validateSarif = compileSarifValidator();

function scanSarif(args: string[]): { code: number; sarif: SarifDoc } {
  const chunks: string[] = [];
  vi.spyOn(console, "log").mockImplementation(() => {});
  vi.spyOn(console, "error").mockImplementation(() => {});
  vi.spyOn(process.stdout, "write").mockImplementation(((c: unknown) => {
    chunks.push(String(c));
    return true;
  }) as never);
  const code = main(args);
  vi.restoreAllMocks();
  return { code, sarif: JSON.parse(chunks.join("")) as SarifDoc };
}

interface SarifResult {
  ruleId: string;
  level: string;
  message: { text: string };
  locations: { physicalLocation: { artifactLocation: { uri: string } } }[];
  partialFingerprints: { primaryLocationLineHash: string };
  properties: { pointer: string };
}
interface SarifDoc {
  version: string;
  runs: {
    tool: {
      driver: {
        rules: { id: string; helpUri: string }[];
        informationUri: string;
      };
    };
    invocations: {
      executionSuccessful: boolean;
      toolExecutionNotifications: { level: string; message: { text: string } }[];
    }[];
    results: SarifResult[];
  }[];
}

const FIXTURES = [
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

/** GitHub's heading-slug rule (probed via api.github.com/markdown). */
function githubSlug(heading: string): string {
  return heading
    .toLowerCase()
    .replace(/[^a-z0-9 _-]/g, "")
    .replace(/ /g, "-");
}

describe("SARIF links resolve (I8)", () => {
  it("helpUri anchors exist", () => {
    const rulesDoc = readFileSync(resolve(pkgDir, "docs/rules.md"), "utf8");
    const slugs = new Set(
      rulesDoc
        .split("\n")
        .filter((l) => l.startsWith("## "))
        .map((l) => githubSlug(l.slice(3).trim())),
    );
    const { sarif } = scanSarif(["scan", fixture("vulnerable.json"), "--format", "sarif"]);
    const driver = sarif.runs[0]?.tool.driver;
    expect(driver?.rules).toHaveLength(17);
    for (const rule of driver?.rules ?? []) {
      expect(
        rule.helpUri.startsWith(
          "https://github.com/nitishagar/mcp-audit-platform/blob/main/packages/scanner/",
        ),
      ).toBe(true);
      const fragment = new URL(rule.helpUri).hash.slice(1);
      expect(slugs.has(fragment), `${rule.id} -> #${fragment}`).toBe(true);
      expect(fragment).toBe(rule.id.toLowerCase());
    }
  });

  it("links: informationUri and helpUris are absolute URIs under the docs path", () => {
    const { sarif } = scanSarif(["scan", fixture("vulnerable.json"), "--format", "sarif"]);
    const driver = sarif.runs[0]?.tool.driver;
    expect(() => new URL(driver?.informationUri ?? "")).not.toThrow();
    expect(driver?.informationUri).toContain("/blob/main/packages/scanner/README.md");
    for (const rule of driver?.rules ?? []) {
      expect(() => new URL(rule.helpUri)).not.toThrow();
      expect(rule.helpUri).toContain("/blob/main/packages/scanner/docs/rules.md#");
    }
    expect(CHECK_IDS).toHaveLength(17);
  });
});

describe("SARIF validates against the OASIS schema with formats (I9)", () => {
  it("every fixture scan validates", () => {
    for (const name of FIXTURES) {
      const { sarif } = scanSarif(["scan", fixture(name), "--format", "sarif"]);
      expect(validateSarif(sarif), name).toBe(true);
    }
  });

  it("gate failure, discover, multi-path, warnings, library and report runs validate", () => {
    // Gate failure.
    const gate = scanSarif(["scan", fixture("corrupt.json"), "--format", "sarif"]);
    expect(gate.code).toBe(2);
    expect(validateSarif(gate.sarif)).toBe(true);

    // Discover, seeded with a space in a Claude Code project path.
    const base = mkdtempSync(join(tmpdir(), "sarif-discover-"));
    writeFileSync(
      join(base, ".claude.json"),
      JSON.stringify({
        projects: {
          "/Users/a/web app": { mcpServers: { fs: { command: "npx", args: ["-y", "pkg@1.0.0"] } } },
        },
      }),
    );
    process.env["MCP_AUDIT_DISCOVER_DIR"] = base;
    const disc = scanSarif(["scan", "--discover", "--format", "sarif"]);
    expect(validateSarif(disc.sarif)).toBe(true);

    // Multi-path.
    const multi = scanSarif([
      "scan",
      fixture("clean.json"),
      fixture("vulnerable.json"),
      "--format",
      "sarif",
    ]);
    expect(validateSarif(multi.sarif)).toBe(true);

    // A run with warnings (unknown transport type).
    const dir = mkdtempSync(join(tmpdir(), "sarif-warn-"));
    const unk = join(dir, "u.json");
    writeFileSync(
      unk,
      JSON.stringify({ mcpServers: { x: { type: "sse-v9", url: "https://e.com/mcp" } } }),
    );
    const warned = scanSarif(["scan", unk, "--format", "sarif"]);
    expect(validateSarif(warned.sarif)).toBe(true);

    // Library call with no source path.
    const loaded = loadConfig(fixture("vulnerable.json"), 2 * 1024 * 1024);
    if (!("config" in loaded)) throw new Error("vulnerable fixture failed to load");
    expect(validateSarif(JSON.parse(emitSarif(auditConfig(loaded.config, "0.1.0"))))).toBe(true);

    // report --format sarif.
    const jsonOut: string[] = [];
    vi.spyOn(console, "error").mockImplementation(() => {});
    vi.spyOn(process.stdout, "write").mockImplementation(((c: unknown) => {
      jsonOut.push(String(c));
      return true;
    }) as never);
    main(["scan", fixture("vulnerable.json"), "--format", "json"]);
    vi.restoreAllMocks();
    const auditPath = join(mkdtempSync(join(tmpdir(), "sarif-report-")), "audit.json");
    writeFileSync(auditPath, jsonOut.join(""));
    const repOut: string[] = [];
    vi.spyOn(console, "error").mockImplementation(() => {});
    vi.spyOn(process.stdout, "write").mockImplementation(((c: unknown) => {
      repOut.push(String(c));
      return true;
    }) as never);
    const repCode = main(["report", auditPath, "--format", "sarif"]);
    vi.restoreAllMocks();
    expect(repCode).toBe(0);
    expect(validateSarif(JSON.parse(repOut.join("")))).toBe(true);
  });

  it("negative controls fail validation", () => {
    const { sarif } = scanSarif(["scan", fixture("vulnerable.json"), "--format", "sarif"]);
    const mutate = (fn: (d: SarifDoc) => void): SarifDoc => {
      const copy = structuredClone(sarif);
      fn(copy);
      return copy;
    };
    const fails = (d: SarifDoc): boolean => {
      try {
        validateSarif(d);
        return false;
      } catch {
        return true;
      }
    };
    expect(
      fails(
        mutate((d) => {
          (d.runs[0]?.results[0] as unknown as Record<string, unknown>)["level"] = "fatal";
        }),
      ),
      "level fatal",
    ).toBe(true);
    expect(
      fails(
        mutate((d) => {
          delete (d as unknown as Record<string, unknown>)["version"];
        }),
      ),
      "missing version",
    ).toBe(true);
    expect(
      fails(
        mutate((d) => {
          const rules = d.runs[0]?.tool.driver.rules;
          if (rules?.[0]) rules[0].helpUri = "not a uri";
        }),
      ),
      "helpUri not a uri",
    ).toBe(true);
    expect(
      fails(
        mutate((d) => {
          const loc = d.runs[0]?.results[0]?.locations[0]?.physicalLocation.artifactLocation;
          if (loc) loc.uri = "a b.json";
        }),
      ),
      "artifact uri with space",
    ).toBe(true);
  });

  it("each multi-path and discover finding points at its own file", () => {
    const encodeKey = (key: string): string =>
      key
        .split("/")
        .map((seg, i) => (i === 0 && seg === "~" ? seg : encodeURIComponent(seg)))
        .join("/");
    const checkRun = (sarif: SarifDoc): void => {
      for (const r of sarif.runs[0]?.results ?? []) {
        const key = r.properties.pointer.split("::")[0] as string;
        expect(r.locations[0]?.physicalLocation.artifactLocation.uri, r.properties.pointer).toBe(
          encodeKey(key),
        );
      }
    };
    const multi = scanSarif([
      "scan",
      fixture("clean.json"),
      fixture("vulnerable.json"),
      "--format",
      "sarif",
    ]);
    expect(multi.sarif.runs[0]?.results.length).toBeGreaterThan(0);
    checkRun(multi.sarif);

    const base = mkdtempSync(join(tmpdir(), "sarif-artifact-"));
    writeFileSync(
      join(base, ".mcp.json"),
      JSON.stringify({ mcpServers: { fs: { command: "npx", args: ["-y", "pkg@1.0.0"] } } }),
    );
    mkdirSync(join(base, ".cursor"), { recursive: true });
    writeFileSync(
      join(base, ".cursor", "mcp.json"),
      JSON.stringify({ mcpServers: { fs: { command: "npx", args: ["-y", "pkg@2.0.0"] } } }),
    );
    process.env["MCP_AUDIT_DISCOVER_DIR"] = base;
    const disc = scanSarif(["scan", "--discover", "--format", "sarif"]);
    expect(disc.sarif.runs[0]?.results.length).toBeGreaterThan(0);
    checkRun(disc.sarif);
  });

  it("a path containing a space is percent-encoded", () => {
    const dir = join(mkdtempSync(join(tmpdir(), "sarif-space-")), "my dir");
    mkdirSync(dir, { recursive: true });
    const a = join(dir, "a.json");
    const b = fixture("clean.json");
    writeFileSync(a, readFileSync(b));
    const { sarif } = scanSarif(["scan", a, b, "--format", "sarif"]);
    const uris = (sarif.runs[0]?.results ?? []).map(
      (r) => r.locations[0]?.physicalLocation.artifactLocation.uri ?? "",
    );
    expect(uris.length).toBeGreaterThan(0);
    expect(uris.some((u) => u.includes("%20"))).toBe(true);
    expect(uris.some((u) => u.includes(" "))).toBe(false);
    expect(validateSarif(sarif)).toBe(true);
  });

  describe("cap: the 80,000-server config and the 25,000-result limit", () => {
    // 26k one-finding servers (INV-01 each) plus 54k finding-free servers
    // (native version pin + audit log): just over the cap, with small
    // per-server check costs. Built once outside the timed tests.
    let big = "";
    let sarifExit: number | null = null;

    beforeAll(() => {
      assertFreshBuild(pkgDir);
      const dir = mkdtempSync(join(tmpdir(), "sarif-cap-"));
      big = join(dir, "big.json");
      const servers = [
        ...Array.from({ length: 26_000 }, () => ({ command: "c", auditLog: true })),
        ...Array.from({ length: 54_000 }, () => ({
          command: "c",
          auditLog: true,
          version: "1.0.0",
        })),
      ];
      writeFileSync(big, JSON.stringify({ servers }));
    }, 30_000);

    // NOTE: 30 s ceilings (the plan's 10 s assumed an unloaded worker; the
    // standalone runs take ~7 s and full-suite CPU contention needs
    // headroom). The cap sort itself stays well under 1 s.
    it("cap: --format sarif yields exactly 25,000 results with a notice and validates", () => {
      const spawned = spawnSync(
        "node",
        [
          join(pkgDir, "dist", "bin.js"),
          "scan",
          big,
          "--format",
          "sarif",
          "--max-bytes",
          "16777216",
        ],
        { encoding: "buffer", maxBuffer: 256 * 1024 * 1024 },
      );
      expect(spawned.error).toBeUndefined();
      sarifExit = spawned.status;
      const sarif = JSON.parse((spawned.stdout as Buffer).toString("utf8")) as SarifDoc;
      const results = sarif.runs[0]?.results ?? [];
      expect(results).toHaveLength(25_000);
      const notices = sarif.runs[0]?.invocations[0]?.toolExecutionNotifications ?? [];
      expect(notices.map((n) => n.message.text).join("\n")).toContain("capped at 25000 of");
      expect(validateSarif(sarif)).toBe(true);
    }, 30_000);

    it("cap: audit.json still holds all findings and the exit equals the uncapped run's", () => {
      const spawned = spawnSync(
        "node",
        [
          join(pkgDir, "dist", "bin.js"),
          "scan",
          big,
          "--format",
          "json",
          "--max-bytes",
          "16777216",
        ],
        { encoding: "buffer", maxBuffer: 256 * 1024 * 1024 },
      );
      expect(spawned.error).toBeUndefined();
      const jsonExit = spawned.status;
      const audit = JSON.parse((spawned.stdout as Buffer).toString("utf8")) as AuditResult;
      const total = audit.checks.flatMap((c) => c.findings).length;
      expect(total).toBeGreaterThan(25_000);
      // Capping is SARIF-only, after the gate: both runs exit the same.
      expect(sarifExit).not.toBeNull();
      expect(jsonExit).toBe(sarifExit);
    }, 30_000);
  });
});
