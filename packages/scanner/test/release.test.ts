import { spawnSync } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { packScanner } from "./helpers/pack.js";
import { writeStub } from "./helpers/stub.js";

// The release scripts, run outside GitHub: release.sh in a scratch copy of the
// repo layout with stub npm/npx/gh/git that log every call, and the e2e
// oracle against a freshly packed tarball.

const here = dirname(fileURLToPath(import.meta.url));
const pkgDir = resolve(here, "..");
const repoRoot = resolve(pkgDir, "..", "..");
const scripts = join(repoRoot, "scripts");
const workflow = readFileSync(join(repoRoot, ".github", "workflows", "release.yml"), "utf8");

let scratch = "";
let stubBin = "";

beforeAll(() => {
  scratch = mkdtempSync(join(tmpdir(), "release-test-"));
  stubBin = join(scratch, "stubs");
  mkdirSync(stubBin);
  writeReleaseStubs(stubBin);
});

afterAll(() => {
  if (scratch) rmSync(scratch, { recursive: true, force: true });
});

function notes(version: string, changelog: string) {
  const file = join(mkdtempSync(join(scratch, "notes-")), "CHANGELOG.md");
  writeFileSync(file, changelog);
  return spawnSync("node", [join(scripts, "release-notes.mjs"), version, file], {
    encoding: "utf8",
  });
}

const CHANGELOG = `# Changelog

## [Unreleased]
- next thing

## [0.2.0-rc.1] - 2027-01-02
- candidate

## [0.1.0] - 2027-01-01
### Added
- first release

[0.1.0]: https://example.invalid/v0.1.0
`;

describe("release-notes.mjs", () => {
  it("prints only the version's section", () => {
    const r = notes("0.1.0", CHANGELOG);
    expect(r.status).toBe(0);
    expect(r.stdout).toBe("### Added\n- first release\n");
  });

  it("matches a pre-release exactly", () => {
    expect(notes("0.2.0-rc.1", CHANGELOG).stdout).toBe("- candidate\n");
    expect(notes("0.2.0", CHANGELOG).status).toBe(1);
  });

  it("fails when the section is missing or empty", () => {
    const missing = notes("9.9.9", CHANGELOG);
    expect(missing.status).toBe(1);
    expect(missing.stderr).toContain('no "## [9.9.9]" section');
    expect(notes("1.0.0", "## [1.0.0]\n\n## [0.9.0]\n- x\n").status).toBe(1);
  });
});

/** Stub npm/npx/gh/git for release.sh: they log calls and act on STUB_* env vars. */
function writeReleaseStubs(dir: string): void {
  writeStub(
    dir,
    "npm",
    `if [ "$1" = view ]; then [ "$STUB_PUBLISHED" = 1 ] && echo "$STUB_VERSION"; [ "$STUB_PUBLISHED" = 1 ]; exit; fi
echo "npm $*" >> "$STUB_LOG"`,
  );
  writeStub(
    dir,
    "npx",
    `n=$(( $(cat "$STUB_COUNTER") + 1 )); echo "$n" > "$STUB_COUNTER"
[ "$n" -gt "$STUB_NPX_FAILURES" ] || exit 1
case "\${@: -1}" in --version) echo "mcp-audit $STUB_VERSION" ;; --help) echo "static MCP config audit" ;; esac`,
  );
  writeStub(
    dir,
    "gh",
    `if [ "$2" = view ]; then [ "$STUB_RELEASE_EXISTS" = 1 ]; exit; fi
echo "gh $*" >> "$STUB_LOG"
prev=""; for a in "$@"; do [ "$prev" = --notes-file ] && echo "notes: $(cat "$a")" >> "$STUB_LOG"; prev="$a"; done`,
  );
  writeStub(
    dir,
    "git",
    `case "$1" in
  fetch) ;;
  merge-base) [ "$STUB_ON_MAIN" != 0 ] ;;
  tag) if [ "$2" = -l ]; then printf '%s\\n' $STUB_TAGS; else echo "git $*" >> "$STUB_LOG"; fi ;;
  *) echo "git $*" >> "$STUB_LOG" ;;
esac`,
  );
}

interface Scenario {
  tag: string;
  version: string;
  changelog?: string;
  published?: boolean;
  releaseExists?: boolean;
  npxFailures?: number;
  tags?: string[];
  onMain?: boolean;
  packedVersion?: string;
}

/** Runs release.sh in a scratch layout; returns the exit code and the stub call log. */
function release(s: Scenario) {
  const root = mkdtempSync(join(scratch, "layout-"));
  mkdirSync(join(root, "scripts"));
  mkdirSync(join(root, "packages", "scanner"), { recursive: true });
  for (const f of ["release.sh", "release-notes.mjs"]) {
    copyFileSync(join(scripts, f), join(root, "scripts", f));
  }
  writeFileSync(
    join(root, "packages", "scanner", "package.json"),
    JSON.stringify({ version: s.version }),
  );
  writeFileSync(join(root, "packages", "scanner", "audit.schema.json"), "{}");
  writeFileSync(
    join(root, "CHANGELOG.md"),
    s.changelog ?? `## [${s.version}] - 2027-01-01\n- notes for ${s.version}\n`,
  );

  // The tarball the build job would hand over: only its package.json matters here.
  const packDir = join(root, "pack");
  mkdirSync(join(packDir, "package"), { recursive: true });
  writeFileSync(
    join(packDir, "package", "package.json"),
    JSON.stringify({ version: s.packedVersion ?? s.version }),
  );
  const tarball = join(root, "scanner.tgz");
  const tar = spawnSync("tar", ["-czf", tarball, "-C", packDir, "package"], { encoding: "utf8" });
  if (tar.status !== 0) throw new Error(`tar failed: ${tar.stderr}`);

  const log = join(root, "calls.log");
  const counter = join(root, "npx-count");
  writeFileSync(log, "");
  writeFileSync(counter, "0");

  const r = spawnSync("bash", [join(root, "scripts", "release.sh"), s.tag, tarball], {
    encoding: "utf8",
    timeout: 60_000,
    env: {
      ...process.env,
      PATH: `${stubBin}:${process.env["PATH"] ?? ""}`,
      GITHUB_SHA: "abc123",
      RELEASE_RETRY_DELAY: "0",
      STUB_LOG: log,
      STUB_COUNTER: counter,
      STUB_VERSION: s.version,
      STUB_PUBLISHED: s.published ? "1" : "0",
      STUB_RELEASE_EXISTS: s.releaseExists ? "1" : "0",
      STUB_NPX_FAILURES: String(s.npxFailures ?? 0),
      STUB_TAGS: (s.tags ?? [s.tag]).join(" "),
      STUB_ON_MAIN: s.onMain === false ? "0" : "1",
    },
  });
  return {
    tarball,
    status: r.status,
    output: `${r.stdout}${r.stderr}`,
    calls: readFileSync(log, "utf8").trim().split("\n").filter(Boolean),
    npxCalls: Number(readFileSync(counter, "utf8")),
  };
}

describe("release.sh", () => {
  it("publishes, creates the release with CHANGELOG notes and moves the major tag", () => {
    const r = release({ tag: "v0.1.0", version: "0.1.0" });
    expect(r.status, r.output).toBe(0);
    expect(r.calls).toEqual([
      `npm publish ${r.tarball} --access public --registry https://registry.npmjs.org/`,
      expect.stringMatching(
        /^gh release create v0\.1\.0 packages\/scanner\/audit\.schema\.json --title v0\.1\.0 --notes-file \S+$/,
      ),
      "notes: - notes for 0.1.0",
      "git tag -f v0 abc123",
      "git push -f origin refs/tags/v0",
    ]);
  });

  it("re-run after a partial failure publishes nothing twice", () => {
    const r = release({ tag: "v0.1.0", version: "0.1.0", published: true, releaseExists: true });
    expect(r.status, r.output).toBe(0);
    expect(r.calls.filter((c) => c.startsWith("npm publish"))).toEqual([]);
    expect(r.calls.filter((c) => c.startsWith("gh release create"))).toEqual([]);
    expect(r.calls).toContain("git push -f origin refs/tags/v0");
  });

  it("re-run after the publish succeeded but the release did not: creates only the release", () => {
    const r = release({ tag: "v0.1.0", version: "0.1.0", published: true });
    expect(r.status, r.output).toBe(0);
    expect(r.calls.filter((c) => c.startsWith("npm publish"))).toEqual([]);
    expect(r.calls.filter((c) => c.startsWith("gh release create"))).toHaveLength(1);
  });

  it("waits for the registry: two failed smoke tries, then success", () => {
    const r = release({ tag: "v0.1.0", version: "0.1.0", npxFailures: 2 });
    expect(r.status, r.output).toBe(0);
    expect(r.npxCalls).toBe(4);
  });

  it("stops before the GitHub Release when the package never answers", () => {
    const r = release({ tag: "v0.1.0", version: "0.1.0", npxFailures: 99 });
    expect(r.status).toBe(1);
    expect(r.output).toContain("did not answer on npm after 6 tries");
    expect(r.npxCalls).toBe(6);
    expect(r.calls.filter((c) => c.startsWith("gh "))).toEqual([]);
  });

  it("refuses a tag that does not match the manifest, before publishing", () => {
    const r = release({ tag: "v9.9.9", version: "0.1.0" });
    expect(r.status).toBe(1);
    expect(r.output).toContain("tag v9.9.9 does not match");
    expect(r.calls).toEqual([]);
  });

  it("refuses a tarball whose version is not the tag's, before publishing", () => {
    const r = release({ tag: "v0.1.0", version: "0.1.0", packedVersion: "0.0.9" });
    expect(r.status).toBe(1);
    expect(r.output).toContain("the tarball holds version 0.0.9, not 0.1.0");
    expect(r.calls).toEqual([]);
  });

  it("refuses a tag whose commit is not on main, before publishing", () => {
    const r = release({ tag: "v0.1.0", version: "0.1.0", onMain: false });
    expect(r.status).toBe(1);
    expect(r.output).toContain("v0.1.0 points at a commit that is not on main");
    expect(r.calls).toEqual([]);
  });

  it("publishes nothing when the CHANGELOG has no section for the version", () => {
    const r = release({ tag: "v0.1.0", version: "0.1.0", changelog: "## [Unreleased]\n- x\n" });
    expect(r.status).toBe(1);
    expect(r.calls).toEqual([]);
  });

  it("publishes a pre-release under next, marks it, and leaves the major tag", () => {
    const r = release({ tag: "v0.2.0-rc.1", version: "0.2.0-rc.1" });
    expect(r.status, r.output).toBe(0);
    expect(r.calls[0]).toBe(
      `npm publish ${r.tarball} --access public --registry https://registry.npmjs.org/ --tag next`,
    );
    expect(r.calls[1]).toMatch(/ --prerelease$/);
    expect(r.calls.filter((c) => c.startsWith("git "))).toEqual([]);
  });

  it("an older stable release leaves the major tag on the newer one", () => {
    const r = release({ tag: "v0.1.0", version: "0.1.0", tags: ["v0.0.9", "v0.1.0", "v0.1.1"] });
    expect(r.status, r.output).toBe(0);
    expect(r.output).toContain("v0 stays: v0.1.1 is newer than v0.1.0");
    expect(r.calls.filter((c) => c.startsWith("git "))).toEqual([]);
  });

  it("compares versions numerically, so 0.10.0 is newer than 0.9.0", () => {
    const r = release({
      tag: "v0.10.0",
      version: "0.10.0",
      tags: ["v0.9.0", "v0.10.0", "v0.10.0-rc.1"],
    });
    expect(r.status, r.output).toBe(0);
    expect(r.calls).toContain("git tag -f v0 abc123");
  });
});

describe("release-e2e.sh", () => {
  // Temp dirs and the npm cache stay inside scratch, which afterAll removes.
  const e2eEnv = () => ({
    ...process.env,
    TMPDIR: scratch,
    npm_config_cache: join(scratch, "npm-cache"),
    npm_config_update_notifier: "false",
  });

  it("passes against the packed tarball: both configs read, INV-02 fires", () => {
    const tgz = packScanner(pkgDir, scratch);
    const r = spawnSync(
      "bash",
      [join(scripts, "release-e2e.sh"), "npx", "--yes", `mcp-audit-scanner@file:${tgz}`],
      { encoding: "utf8", timeout: 60_000, env: e2eEnv() },
    );
    expect(r.status, `${r.stdout}${r.stderr}`).toBe(0);
    expect(r.stdout).toContain("release e2e OK: 2 sources, INV-02 fail, 4 files");
  }, 60_000);

  it("fails for the right reason when INV-02 does not fire", () => {
    const fake = writeStub(
      mkdtempSync(join(scratch, "fake-")),
      "scanner",
      `out=""; prev=""; for a in "$@"; do [ "$prev" = --out-dir ] && out="$a"; prev="$a"; done
mkdir -p "$out"
echo '{"sources":[{},{}],"checks":[{"checkId":"INV-02","status":"pass"}]}' > "$out/audit.json"
for f in audit.sarif summary.md; do echo x > "$out/$f"; done
echo "Executive summary" > "$out/report.html"`,
    );
    const r = spawnSync("bash", [join(scripts, "release-e2e.sh"), fake], {
      encoding: "utf8",
      timeout: 60_000,
      env: e2eEnv(),
    });
    expect(r.status).toBe(1);
    expect(r.stderr).toContain("INV-02 did not fire on the drifting pins");
  });
});

describe("release.yml", () => {
  it("starts only on version tags, one run per tag at a time", () => {
    expect(workflow).toContain('tags: ["v[0-9]+.[0-9]+.[0-9]+*"]');
    expect(workflow).toMatch(
      /concurrency:\n {2}group: release-\$\{\{ github\.ref \}\}\n {2}cancel-in-progress: false/,
    );
  });

  it("publishes from the npm environment with an npm that supports trusted publishing", () => {
    expect(workflow).toMatch(/^ {4}environment: npm$/m);
    // Trusted publishing exchanges this OIDC token for npm credentials.
    expect(workflow).toMatch(/^ {4}permissions:\n {6}contents: write\n {6}id-token: write$/m);
    const [major = 0, minor = 0, patch = 0] = (/npm@(\d+)\.(\d+)\.(\d+)/.exec(workflow) ?? [])
      .slice(1)
      .map(Number);
    expect(major * 1e6 + minor * 1e3 + patch).toBeGreaterThanOrEqual(11_005_001);
    expect(workflow).toContain(
      'bash scripts/release.sh "$GITHUB_REF_NAME" "$RUNNER_TEMP"/package/mcp-audit-scanner-*.tgz',
    );
  });

  it("runs dependency code only in the job without publish credentials", () => {
    const jobs = workflow.split(/^ {2}(?=[a-z0-9-]+:$)/m).slice(1);
    const build = jobs.find((j) => j.startsWith("build:")) ?? "";
    const publish = jobs.find((j) => j.includes("id-token: write")) ?? "";
    expect(build).toContain("pnpm install --frozen-lockfile");
    expect(build).toContain("persist-credentials: false");
    expect(build).not.toContain("id-token");
    expect(publish.startsWith("release:")).toBe(true);
    expect(publish).not.toMatch(/pnpm (install|verify)|npm ci\b/);
    expect(publish).toContain("download-artifact@");
  });

  it("publishes to the public npm registry, whatever a local .npmrc says", () => {
    const manifest = JSON.parse(readFileSync(join(pkgDir, "package.json"), "utf8")) as {
      publishConfig?: { registry?: string; access?: string };
    };
    expect(manifest.publishConfig).toEqual({
      access: "public",
      registry: "https://registry.npmjs.org/",
    });
    const releaseScript = readFileSync(join(scripts, "release.sh"), "utf8");
    expect(releaseScript).toContain("registry=https://registry.npmjs.org/");
    for (const call of ["npm view", "npm publish", "npx --yes"]) {
      const lines = releaseScript.split("\n").filter((l) => l.includes(call));
      expect(lines.length, call).toBeGreaterThan(0);
      for (const line of lines) expect(line, call).toContain("$registry");
    }
  });

  it("checks the published package and keeps its audit files", () => {
    expect(workflow).toContain("bash scripts/release-e2e.sh npx --yes");
    expect(workflow).toMatch(/upload-artifact@\S+ # v\d+\n {8}if: always\(\)/);
  });
});
