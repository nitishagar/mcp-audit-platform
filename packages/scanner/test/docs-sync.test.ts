import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { HELP } from "../src/cli.js";
import { EXTERNAL_FLAG_ALLOWLIST, OPTIONS } from "../src/options.js";

const here = dirname(fileURLToPath(import.meta.url));
const scannerReadme = readFileSync(resolve(here, "../README.md"), "utf8");
const rootReadme = readFileSync(resolve(here, "../../../README.md"), "utf8");

const FLAG_TOKEN = /--[a-z][a-z-]+/g;
const KNOWN = new Set([...OPTIONS.map((o) => o.flag), ...EXTERNAL_FLAG_ALLOWLIST]);

describe("docs track the parser (I6)", () => {
  it("0 unknown flags in either README", () => {
    for (const [name, content] of [
      ["scanner README", scannerReadme],
      ["root README", rootReadme],
    ] as const) {
      const tokens = content.match(FLAG_TOKEN) ?? [];
      const unknown = [...new Set(tokens)].filter((t) => !KNOWN.has(t));
      expect(unknown, `${name}: ${unknown.join(", ")}`).toEqual([]);
    }
  });

  it("0 OPTIONS flags missing from the scanner README", () => {
    const missing = OPTIONS.map((o) => o.flag)
      .filter((f) => f !== "--help" && f !== "--version")
      .filter((f) => !scannerReadme.includes(f));
    expect(missing).toEqual([]);
  });

  it("HELP contains every flag, every value, and the pinned strings", () => {
    for (const spec of OPTIONS) {
      expect(HELP, spec.flag).toContain(spec.flag);
      for (const v of spec.values ?? []) {
        expect(HELP, `${spec.flag} ${v}`).toContain(v);
      }
    }
    for (const s of ["html", "mcp-servers", "--strict", "--max-bytes", "--discover"]) {
      expect(HELP, s).toContain(s);
    }
    // Pinned consumers: release.yml greps "static MCP"; the disclaimer test
    // pins "Static analysis only".
    expect(HELP).toContain("static MCP");
    expect(HELP).toContain("Static analysis only");
  });
});
