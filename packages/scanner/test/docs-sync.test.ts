import { readdirSync, readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { HELP } from "../src/cli.js";
import { EXTERNAL_FLAG_ALLOWLIST, OPTIONS } from "../src/options.js";

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, "../../..");
const read = (rel: string): string => readFileSync(resolve(repoRoot, rel), "utf8");
const scannerReadme = read("packages/scanner/README.md");
const rootReadme = read("README.md");

const FLAG_TOKEN = /--[a-z][a-z-]+/g;
const KNOWN = new Set([...OPTIONS.map((o) => o.flag), ...EXTERNAL_FLAG_ALLOWLIST]);

describe("docs track the parser", () => {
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
    // Pinned consumers: scripts/release.sh looks for "static MCP"; the
    // disclaimer test pins "Static analysis only".
    expect(HELP).toContain("static MCP");
    expect(HELP).toContain("Static analysis only");
  });
});

describe("public docs and repo config agree with what runs", () => {
  // Internal planning references (plan sections, invariant and step tags)
  // mean nothing to readers. Check IDs such as INV-02 do not match, and the
  // pattern is spelled so that this file does not match itself.
  const JARGON =
    /PLAN-PRODUCT-COMPLET[E]|plan \u00a7|R5 \u00a7|\u00a79\.|\([IABCDMPTSQ][0-9]+[a-z]?\)|\([IA][0-9]+[a-z]?[,/ ]|\b[MDBC]-[0-9]+\b|\bT[1-3]\b|\bA[0-6][a-z]?\b|\bI[0-9]{1,2}\b/;

  it("public docs carry no internal planning references", () => {
    const docs: Record<string, string> = {
      "README.md": rootReadme,
      "packages/scanner/README.md": scannerReadme,
      "SECURITY.md": read("SECURITY.md"),
      "CONTRIBUTING.md": read("CONTRIBUTING.md"),
    };
    for (const [doc, text] of Object.entries(docs)) {
      const hits = text.split("\n").filter((line) => JARGON.test(line));
      expect(hits, doc).toEqual([]);
    }
  });

  it("SECURITY.md points reporters at private vulnerability reporting", () => {
    expect(read("SECURITY.md")).toContain("Report a vulnerability");
  });

  it("every required branch-protection check is a job that runs on every pull request", () => {
    const contexts = JSON.parse(
      /"contexts": (\[[^\]]*\])/.exec(read("docs/BRANCH_PROTECTION.md"))?.[1] ?? "[]",
    ) as string[];
    expect(contexts.length).toBeGreaterThan(0);
    const prJobs = new Set<string>();
    for (const file of readdirSync(resolve(repoRoot, ".github", "workflows"))) {
      const wf = read(`.github/workflows/${file}`);
      const on = /^on:\n((?: .*\n|\n)*)/m.exec(wf)?.[1] ?? "";
      const pr = /^ {2}pull_request:.*\n((?: {4}.*\n)*)/m.exec(on);
      // A paths or branches filter would leave a required check pending on other PRs.
      if (!pr || /^ {4}(paths|paths-ignore|branches|branches-ignore):/m.test(pr[1] ?? "")) continue;
      const jobs = /^jobs:\n([\s\S]*)/m.exec(wf)?.[1] ?? "";
      for (const m of jobs.matchAll(/^ {2}([A-Za-z0-9_-]+):$/gm)) prJobs.add(m[1] ?? "");
    }
    for (const c of contexts) expect([...prJobs], c).toContain(c);
  });
});
