import { describe, expect, it, vi } from "vitest";

// NOTE: this file must never statically import ../src/index.js — the test
// below proves a first import has no side effects, which requires a fresh
// module execution in this worker.

describe("package import (I11)", () => {
  it("importing the API writes nothing and exposes the documented surface", async () => {
    const log = vi.spyOn(console, "log").mockImplementation(() => {});
    const err = vi.spyOn(console, "error").mockImplementation(() => {});
    const out = vi.spyOn(process.stdout, "write").mockImplementation((() => true) as never);
    const errOut = vi.spyOn(process.stderr, "write").mockImplementation((() => true) as never);
    const exit = vi.spyOn(process, "exit").mockImplementation((() => undefined) as never);
    let mod: Record<string, unknown>;
    try {
      mod = (await import("../src/index.js")) as unknown as Record<string, unknown>;
    } finally {
      vi.restoreAllMocks();
    }
    expect(log).not.toHaveBeenCalled();
    expect(err).not.toHaveBeenCalled();
    expect(out).not.toHaveBeenCalled();
    expect(errOut).not.toHaveBeenCalled();
    expect(exit).not.toHaveBeenCalled();
    expect(Object.keys(mod).sort()).toEqual([
      "CHECK_IDS",
      "RULES",
      "applySuppressions",
      "emitHtml",
      "emitJson",
      "emitSarif",
      "emitSummary",
      "exitCodeFor",
      "parseSuppressions",
      "scanFile",
      "scanText",
    ]);
  });
});
