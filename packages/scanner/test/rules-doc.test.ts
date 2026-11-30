import { describe, expect, it } from "vitest";
import { renderRulesDoc } from "../src/rules-doc.js";

describe("generated rule docs (I8)", () => {
  it("renderRulesDoc matches docs/rules.md", async () => {
    await expect(renderRulesDoc()).toMatchFileSnapshot("../docs/rules.md");
  });
});
