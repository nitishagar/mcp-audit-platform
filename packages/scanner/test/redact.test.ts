import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it, vi } from "vitest";
import { main } from "../src/cli.js";
import { emitJson, emitSarif, emitSummary } from "../src/emit.js";
import { isDenylistedKey, redactString, redactValue } from "../src/redact.js";
import { auditConfig, gateFailureResult, loadConfig } from "../src/runner.js";
import { BENIGN_STRINGS, TOKEN_STRINGS } from "./fixtures-data/redact-boundary.js";

const here = dirname(fileURLToPath(import.meta.url));
const fixture = (name: string) => resolve(here, "../fixtures", name);

/** Every secret value planted in canary.json / corrupt.json. */
const CANARIES = [
  "CANARY-API-KEY-9f8e7d6c",
  "https://hooks.slack.com/services/CANARY/WEBHOOK/VALUE",
  "CANARYPEM-BODY-1234",
  "ghp_canarytoken12345678",
  "AKIAIOSFODNN7CANARY01",
];
const CORRUPT_SECRET = "https://hooks.slack.com/services/T000/B000/CORRUPTSEED";

describe("redaction (I4)", () => {
  it("zero canary values in JSON, SARIF, and summary outputs", () => {
    const raw = JSON.parse(readFileSync(fixture("canary.json"), "utf8"));
    const result = auditConfig(raw, "test");
    const outputs = [emitJson(result), emitSarif(result), emitSummary(result)];
    for (const canary of CANARIES) {
      for (const out of outputs) {
        expect(out, `leaked ${canary}`).not.toContain(canary);
      }
    }
    // …but the locations are still reported.
    const json = outputs[0] as string;
    expect(json).toContain("api_key");
    expect(json).toContain("[REDACTED:");
  });

  it("zero corrupt-fixture secret in the parse-error (stderr) message", () => {
    const loaded = loadConfig(fixture("corrupt.json"), 2 * 1024 * 1024);
    expect("error" in loaded).toBe(true);
    if ("error" in loaded) {
      expect(loaded.error.message).not.toContain(CORRUPT_SECRET);
      expect(loaded.error.message).toContain("is not valid JSON");
    }
  });

  it("unshaped key-context secrets never appear in parse errors (F1)", () => {
    // Pattern scrubbing cannot see key context, so parse errors carry no input.
    const dir = mkdtempSync(join(tmpdir(), "f1-"));
    const path = join(dir, "leak.json");
    writeFileSync(path, '{"servers": [{"name": "pay", "api_key": "TOPSECRET-PW-9z8y7x", }');
    const loaded = loadConfig(path, 2 * 1024 * 1024);
    expect("error" in loaded).toBe(true);
    if ("error" in loaded) {
      expect(loaded.error.message).not.toContain("TOPSECRET-PW-9z8y7x");
      const gated = gateFailureResult(loaded.error.message, "test");
      expect(emitJson(gated)).not.toContain("TOPSECRET-PW-9z8y7x");
      expect(emitSarif(gated)).not.toContain("TOPSECRET-PW-9z8y7x");
      expect(emitSummary(gated)).not.toContain("TOPSECRET-PW-9z8y7x");
    }
  });

  it("redactValue replaces denylisted keys wholesale and scrubs shapes", () => {
    expect(redactValue("api_key", "live-value-1")).toBe("[REDACTED:api_key]");
    expect(redactValue("auth_token", "live-value-2")).toBe("[REDACTED:auth_token]");
    expect(redactString("key sk-ant-secretvalue99 here")).toBe("key [REDACTED:pattern] here");
    expect(redactValue("notes", "nothing secret")).toBe("nothing secret");
  });

  it("innocent keys containing denylist substrings are not secrets (F1)", () => {
    // `author` contains `auth` — substring matching would false-positive here.
    expect(isDenylistedKey("author")).toBe(false);
    expect(isDenylistedKey("authentication")).toBe(false);
    expect(isDenylistedKey("authorized_by")).toBe(false);
    const config = {
      servers: [
        {
          name: "t",
          transport: "stdio",
          command: "c",
          version: "1",
          auditLog: true,
          author: "Alice Cooper",
          tools: [],
        },
      ],
    };
    const result = auditConfig(config, "test");
    const sec01 = result.checks.find((c) => c.checkId === "SEC-01");
    expect(sec01?.status).toBe("pass");
  });

  it("secret-shaped substrings in key names are redacted in pointers (F3)", () => {
    const leakyKey = "token AKIAIOSFODNN7CANARY01";
    const config = {
      servers: [
        {
          name: "s",
          transport: "stdio",
          version: "1",
          auditLog: true,
          tools: [],
          [leakyKey]: "liveval123",
        },
      ],
    };
    const result = auditConfig(config, "test");
    const json = emitJson(result);
    expect(json).not.toContain("AKIAIOSFODNN7CANARY01");
    const sec01 = result.checks.find((c) => c.checkId === "SEC-01");
    expect(sec01?.status).toBe("fail");
  });

  it("segment-aware matching still catches compound credential keys", () => {
    for (const key of [
      "api_key",
      "apiKey",
      "auth_token",
      "webhook_url",
      "clientSecret",
      "bearer",
      "private_key",
      "privateKey",
      "access_key",
      "accessKey",
    ]) {
      expect(isDenylistedKey(key), key).toBe(true);
    }
  });
});

// The egress token: the fixture directory carries this full secret-shaped
// value, and the `ghp_abcdef` prefix is asserted absent from every stream.
const EGRESS_TOKEN = "ghp_abcdefghijklmnopqrstuvwxyz0123456789";
const EGRESS_SUB = "ghp_abcdef";

describe("egress: no secret-shaped path on any stream (I1)", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    delete process.env["MCP_AUDIT_DISCOVER_DIR"];
  });

  function capture() {
    const out: string[] = [];
    vi.spyOn(console, "log").mockImplementation((...a: unknown[]) => out.push(String(a[0])));
    vi.spyOn(console, "error").mockImplementation((...a: unknown[]) => out.push(String(a[0])));
    vi.spyOn(process.stdout, "write").mockImplementation(((c: unknown) => {
      out.push(String(c));
      return true;
    }) as never);
    return out;
  }

  function secretHome(): string {
    const base = mkdtempSync(join(tmpdir(), "egress-"));
    const dir = join(base, `proj-${EGRESS_TOKEN}`);
    mkdirSync(dir, { recursive: true });
    return dir;
  }

  it("egress: scan of a missing path in a secret-shaped directory", () => {
    const dir = secretHome();
    const out = capture();
    const code = main(["scan", join(dir, "missing.json"), "--format", "json"]);
    expect(code).toBe(2);
    expect(out.join("\n")).not.toContain(EGRESS_SUB);
  });

  it("egress: scan of a valid file in a secret-shaped directory, all formats", () => {
    const dir = secretHome();
    const valid = join(dir, "clean.json");
    writeFileSync(valid, readFileSync(fixture("clean.json")));
    for (const f of ["json", "sarif", "summary", "html"]) {
      const out = capture();
      const code = main(["scan", valid, "--format", f]);
      expect(code).toBe(0);
      expect(out.join("\n"), f).not.toContain(EGRESS_SUB);
      vi.restoreAllMocks();
    }
  });

  it("egress: discover over secret-shaped paths with --format all", () => {
    const dir = secretHome();
    const srv = { mcpServers: { fs: { command: "npx", args: ["-y", "pkg@1.0.0"] } } };
    writeFileSync(join(dir, ".mcp.json"), JSON.stringify(srv));
    writeFileSync(join(dir, ".claude.json"), JSON.stringify({ mcpServers: srv.mcpServers }));
    mkdirSync(join(dir, ".cursor"), { recursive: true });
    writeFileSync(join(dir, ".cursor", "mcp.json"), JSON.stringify(srv));
    mkdirSync(join(dir, ".vscode"), { recursive: true });
    writeFileSync(join(dir, ".vscode", "mcp.json"), JSON.stringify({ servers: {} }));
    process.env["MCP_AUDIT_DISCOVER_DIR"] = dir;
    const outDir = join(mkdtempSync(join(tmpdir(), "egress-out-")), "audit-out");
    const out = capture();
    const code = main(["scan", "--discover", "--format", "all", "--out-dir", outDir]);
    expect([0, 1, 2]).toContain(code);
    const files = ["audit.json", "audit.sarif", "report.html", "summary.md"].map((n) =>
      readFileSync(join(outDir, n), "utf8"),
    );
    expect([...out, ...files].join("\n")).not.toContain(EGRESS_SUB);
  });

  it("egress: report of a hostile audit.json, all formats", () => {
    const dir = secretHome();
    const hostile = {
      tool: "mcp-audit",
      toolVersion: "0.1.0",
      framework: "OWASP MCP Top 10 v2025-beta",
      idScheme: "v1",
      schemaVersion: "2.0",
      checks: [
        {
          checkId: "SEC-01",
          status: "fail",
          findings: [
            {
              id: "aaaaaaaaaaaa",
              checkId: "SEC-01",
              status: "fail",
              severity: "high",
              pointer: "servers[0]",
              detail: "note",
              frameworkRefs: ["x"],
            },
          ],
        },
      ],
      warnings: ["w"],
      sources: [{ file: join(dir, "x.json"), format: "cursor", servers: 1 }],
      smuggled: EGRESS_TOKEN,
      nested: { deep: EGRESS_TOKEN },
    };
    const auditPath = join(dir, "audit.json");
    writeFileSync(auditPath, JSON.stringify(hostile));
    for (const f of ["json", "sarif", "summary", "html"]) {
      const out = capture();
      const code = main(["report", auditPath, "--format", f]);
      expect(code).toBe(0);
      const text = out.join("\n");
      expect(text, f).not.toContain(EGRESS_SUB);
      expect(text, `${f} drops unknown keys`).not.toContain("smuggled");
      vi.restoreAllMocks();
    }
  });
});

describe("token boundary (I1): benign text survives, tokens redact", () => {
  it("boundary: the 7 benign strings are byte-identical through redactString", () => {
    expect(BENIGN_STRINGS).toHaveLength(7);
    for (const b of BENIGN_STRINGS) {
      expect(redactString(b), b).toBe(b);
    }
  });

  it("boundary: the 10 token forms are redacted", () => {
    expect(TOKEN_STRINGS).toHaveLength(10);
    for (const t of TOKEN_STRINGS) {
      const redacted = redactString(t);
      expect(redacted, t).toContain("[REDACTED:pattern]");
      expect(redacted, t).not.toBe(t);
    }
  });
});
