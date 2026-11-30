import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { CHECK_IDS } from "../src/checks/index.js";
import { RULES } from "../src/rules.js";
import { SEVERITY_MAP } from "../src/severity-map.js";

const here = dirname(fileURLToPath(import.meta.url));
const scannerRoot = resolve(here, "..");
const repoRoot = resolve(here, "../../..");

const CHECK_ID = /^[A-Z]{3,4}-[0-9]{2}$/;

describe("check list single source (I7)", () => {
  it("README table, dropdown, rules.md, SEVERITY_MAP and RULES each equal CHECK_IDS", () => {
    expect(CHECK_IDS).toHaveLength(17);

    const readme = readFileSync(resolve(scannerRoot, "README.md"), "utf8");
    const readmeRows = readme
      .split("\n")
      .filter((l) => l.startsWith("| "))
      .map((l) => l.split("|")[1]?.trim().split(" ")[0] ?? "")
      .filter((id) => CHECK_ID.test(id));
    // The README table is in registry order.
    expect(readmeRows).toEqual(CHECK_IDS);
    expect([...readmeRows].sort()).toEqual([...CHECK_IDS].sort());

    const template = readFileSync(
      resolve(repoRoot, ".github/ISSUE_TEMPLATE/false-positive.yml"),
      "utf8",
    );
    const optionsLine = template.split("\n").find((l) => l.includes("options:")) ?? "";
    const dropdown = optionsLine
      .replace(/^.*\[/, "")
      .replace(/\].*$/, "")
      .split(",")
      .map((s) => s.trim())
      .filter((id) => CHECK_ID.test(id));
    expect([...dropdown].sort()).toEqual([...CHECK_IDS].sort());

    const rulesDoc = readFileSync(resolve(scannerRoot, "docs/rules.md"), "utf8");
    const headings = rulesDoc
      .split("\n")
      .filter((l) => l.startsWith("## "))
      .map((l) => l.slice(3).trim())
      .filter((id) => CHECK_ID.test(id));
    expect([...headings].sort()).toEqual([...CHECK_IDS].sort());

    expect(Object.keys(SEVERITY_MAP).sort()).toEqual([...CHECK_IDS].sort());
    expect(Object.keys(RULES).sort()).toEqual([...CHECK_IDS].sort());
  });

  it('"not covered" names no mapped category', () => {
    const readme = readFileSync(resolve(scannerRoot, "README.md"), "utf8");
    const section = readme.slice(readme.indexOf("not covered"));
    const categories = new Set(Object.values(SEVERITY_MAP).map((e) => e.category.split(" ")[0]));
    for (const cat of categories) {
      expect(section, cat).not.toContain(cat);
    }
  });
});
