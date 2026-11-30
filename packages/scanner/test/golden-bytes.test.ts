import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { main } from "../src/cli.js";
import { README_URL, RULES_DOC_URL } from "../src/rules-doc.js";

const here = dirname(fileURLToPath(import.meta.url));
const pkgDir = resolve(here, "..");
const goldDir = join(pkgDir, "fixtures", "golden-bytes");

const TOP = [
  "below-threshold.json",
  "canary.json",
  "clean.json",
  "corrupt.json",
  "empty.json",
  "mixed.json",
  "no-tools.json",
  "vulnerable.json",
].map((n) => join("fixtures", n));
const REAL = [
  "claude-code.secrets.json",
  "claude-desktop.clean.json",
  "claude-desktop.root.json",
  "cursor.unpinned.json",
  "vscode.docker.json",
  "windsurf.clean.json",
].map((n) => join("fixtures", "real", "filesystem-2.3.0", n));
const INPUTS = [...TOP, ...REAL, join("fixtures", "golden-bytes", "inputs", "mixed-case.json")];
const FORMATS = ["json", "sarif", "summary"] as const;

const stemOf = (rel: string): string =>
  rel
    .split("/")
    .pop()
    ?.replace(/\.json$/, "") ?? rel;

describe("golden bytes: single-path output is byte-identical (I5)", () => {
  const savedCwd = process.cwd();
  beforeAll(() => {
    process.chdir(pkgDir);
  });
  afterAll(() => {
    process.chdir(savedCwd);
    vi.restoreAllMocks();
  });

  for (const rel of INPUTS) {
    for (const f of FORMATS) {
      it(`${stemOf(rel)} --format ${f} matches golden bytes + exit code`, () => {
        const chunks: string[] = [];
        vi.spyOn(process.stdout, "write").mockImplementation(((c: unknown) => {
          chunks.push(String(c));
          return true;
        }) as never);
        vi.spyOn(console, "error").mockImplementation(() => {});
        vi.spyOn(console, "log").mockImplementation(() => {});
        let code: number;
        try {
          code = main(["scan", rel, "--format", f]);
        } finally {
          vi.restoreAllMocks();
        }
        const stem = stemOf(rel);
        expect(chunks.join("")).toBe(readFileSync(join(goldDir, `${stem}.${f}.out`), "utf8"));
        expect(`${code}\n`).toBe(readFileSync(join(goldDir, `${stem}.${f}.code`), "utf8"));
      });
    }
  }

  // Phase 4: the SARIF refresh changed only the four listed paths versus the
  // pre-change (.v0) captures — helpUri, informationUri, invocations, and
  // percent-encoded artifact URIs (identical here: no reserved characters).
  for (const rel of INPUTS) {
    it(`${stemOf(rel)} sarif differs from v0 only on the listed paths`, () => {
      const stem = stemOf(rel);
      const oldDoc = JSON.parse(
        readFileSync(join(goldDir, `${stem}.sarif.out.v0`), "utf8"),
      ) as SarifGolden;
      const newDoc = JSON.parse(
        readFileSync(join(goldDir, `${stem}.sarif.out`), "utf8"),
      ) as SarifGolden;
      const oldDriver = oldDoc.runs[0]?.tool.driver;
      const newDriver = newDoc.runs[0]?.tool.driver;
      expect(oldDriver?.rules.map((r) => r.helpUri)).toEqual(
        oldDriver?.rules.map(
          () => "https://github.com/nitishagar/mcp-audit-platform#check-coverage-i8",
        ),
      );
      for (const rule of newDriver?.rules ?? []) {
        expect(rule.helpUri).toBe(`${RULES_DOC_URL}#${rule.id.toLowerCase()}`);
      }
      expect(oldDriver?.informationUri).toBeUndefined();
      expect(newDriver?.informationUri).toBe(README_URL);
      expect(oldDoc.runs[0]?.invocations).toBeUndefined();
      expect(newDoc.runs[0]?.invocations).toHaveLength(1);
      const oldUris = (oldDoc.runs[0]?.results ?? []).map(
        (r) => r.locations[0]?.physicalLocation.artifactLocation.uri,
      );
      const newUris = (newDoc.runs[0]?.results ?? []).map(
        (r) => r.locations[0]?.physicalLocation.artifactLocation.uri,
      );
      expect(newUris).toEqual(oldUris);

      // Everything else is byte-equal: normalize the four paths and compare.
      const strip = (d: SarifGolden): unknown => {
        const copy = structuredClone(d);
        const driver = copy.runs[0]?.tool.driver;
        if (driver) {
          for (const r of driver.rules) r.helpUri = "";
          delete (driver as Partial<typeof driver>).informationUri;
        }
        const run = copy.runs[0];
        if (run) delete (run as Partial<typeof run>).invocations;
        for (const r of run?.results ?? []) {
          const loc = r.locations[0]?.physicalLocation.artifactLocation;
          if (loc) loc.uri = "";
        }
        return copy;
      };
      expect(strip(newDoc)).toEqual(strip(oldDoc));
    });
  }
});

interface SarifGolden {
  runs: {
    tool: { driver: { rules: { id: string; helpUri: string }[]; informationUri?: string } };
    invocations?: unknown[];
    results: {
      locations: { physicalLocation: { artifactLocation: { uri: string } } }[];
    }[];
  }[];
}
