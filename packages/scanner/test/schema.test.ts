import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it, vi } from "vitest";
import { main } from "../src/cli.js";
import { emitJson } from "../src/emit.js";
import { auditConfig, gateFailureResult, loadConfig } from "../src/runner.js";
import { isValidAuditDoc, validateAuditDoc } from "./helpers/audit-validate.js";

const here = dirname(fileURLToPath(import.meta.url));
const fixture = (name: string) => resolve(here, "../fixtures", name);

/** Every status-bearing fixture: gate failures + full audits. */
const AUDIT_FIXTURES = [
  "clean.json",
  "vulnerable.json",
  "canary.json",
  "below-threshold.json",
  "mixed.json",
  "no-tools.json",
];

function validate(name: string, json: string) {
  try {
    validateAuditDoc(JSON.parse(json));
  } catch (err) {
    throw new Error(`${name} ${(err as Error).message}`);
  }
  expect(true).toBe(true);
}

describe("audit.schema.json (A0)", () => {
  it("every fixture's JSON output validates", () => {
    for (const name of AUDIT_FIXTURES) {
      const loaded = loadConfig(fixture(name), 2 * 1024 * 1024);
      if ("error" in loaded) throw new Error(`${name} failed to load`);
      validate(name, emitJson(auditConfig(loaded.config, "0.0.0")));
    }
  });

  it("gate-failure output validates (scope: input on every check)", () => {
    validate("gate-failure", emitJson(gateFailureResult("bad input", "0.0.0")));
    const result = gateFailureResult("bad input", "0.0.0");
    expect(result.schemaVersion).toBeDefined();
    expect(result.checks.every((c) => c.scope === "input")).toBe(true);
  });

  it("a hand-crafted result with a bare unassessable check (no scope) is rejected", () => {
    const broken = gateFailureResult("x", "0.0.0");
    // biome-ignore lint/suspicious/noExplicitAny: schema-violation probe
    const mutated = structuredClone(broken) as unknown as Record<string, unknown>;
    const checks = mutated.checks as { scope?: unknown }[];
    const first = checks[0];
    if (!first) throw new Error("gate result has no checks");
    delete first.scope;
    expect(isValidAuditDoc(mutated)).toBe(false);
  });

  it("a multi-path result carrying sources and inputErrors validates", () => {
    const chunks: string[] = [];
    const logSpy = vi.spyOn(console, "log").mockImplementation(() => {});
    const errSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    const writeSpy = vi.spyOn(process.stdout, "write").mockImplementation(((c: unknown) => {
      chunks.push(String(c));
      return true;
    }) as never);
    try {
      const code = main(["scan", fixture("clean.json"), "missing.json", "--format", "json"]);
      expect(code).toBe(2);
    } finally {
      logSpy.mockRestore();
      errSpy.mockRestore();
      writeSpy.mockRestore();
    }
    const json = chunks.join("");
    expect(JSON.parse(json).inputErrors.length).toBeGreaterThan(0);
    validate("multi-path", json);
  });
});
