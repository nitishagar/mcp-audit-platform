import { spawnSync } from "node:child_process";
import {
  chmodSync,
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { packScanner } from "./helpers/pack.js";
import { validateSarifDoc } from "./helpers/sarif-validate.js";
import { writeStub } from "./helpers/stub.js";

// Runs scripts/action-scan.sh the way action.yml does: inputs as env vars,
// $GITHUB_OUTPUT and $GITHUB_STEP_SUMMARY as plain files, and the real npx
// installing the scanner from a freshly packed tarball.

const here = dirname(fileURLToPath(import.meta.url));
const pkgDir = resolve(here, "..");
const repoRoot = resolve(pkgDir, "..", "..");
const script = join(repoRoot, "scripts", "action-scan.sh");
const actionYml = readFileSync(join(repoRoot, "action.yml"), "utf8");
const manifestVersion = (
  JSON.parse(readFileSync(join(pkgDir, "package.json"), "utf8")) as { version: string }
).version;

// Input name → env var, read from the scan step's `env:` block in action.yml,
// so the harness feeds the script exactly what the real action would.
const INPUT_ENV: Record<string, string> = Object.fromEntries(
  [...actionYml.matchAll(/^ {8}([A-Z_]+): \$\{\{ inputs\.([a-z-]+) \}\}$/gm)].map((m) => [
    m[2],
    m[1],
  ]),
);

let scratch = "";
let workspace = "";
let spec = "";

interface Run {
  status: number | null;
  stdout: string;
  outputs: Record<string, string>;
  summary: string;
  runnerTemp: string;
}

function runAction(
  inputs: Record<string, string>,
  opts: {
    pathPrefix?: string;
    runnerTemp?: string;
    cwd?: string;
    env?: Record<string, string>;
  } = {},
): Run {
  const dir = mkdtempSync(join(scratch, "run-"));
  const outputFile = join(dir, "github_output");
  const summaryFile = join(dir, "step_summary.md");
  writeFileSync(outputFile, "");
  writeFileSync(summaryFile, "");
  const runnerTemp = opts.runnerTemp ?? join(dir, "runner");
  mkdirSync(runnerTemp, { recursive: true });
  const env: Record<string, string> = {
    ...(process.env as Record<string, string>),
    // A scratch npm cache, so installs from the test tarball leave nothing behind.
    npm_config_cache: join(scratch, "npm-cache"),
    npm_config_update_notifier: "false",
    GITHUB_OUTPUT: outputFile,
    GITHUB_STEP_SUMMARY: summaryFile,
    RUNNER_TEMP: runnerTemp,
  };
  for (const name of Object.values(INPUT_ENV)) env[name] = "";
  for (const [input, value] of Object.entries({ version: spec, ...inputs })) {
    const name = INPUT_ENV[input];
    if (!name) throw new Error(`unknown input ${input}`);
    env[name] = value;
  }
  if (opts.pathPrefix) env["PATH"] = `${opts.pathPrefix}:${env["PATH"] ?? ""}`;
  Object.assign(env, opts.env);
  const r = spawnSync("bash", [script], {
    cwd: opts.cwd ?? workspace,
    env,
    encoding: "utf8",
    timeout: 60_000,
  });
  const outputs: Record<string, string> = {};
  for (const line of readFileSync(outputFile, "utf8").split("\n")) {
    const eq = line.indexOf("=");
    if (eq > 0) outputs[line.slice(0, eq)] = line.slice(eq + 1);
  }
  return {
    status: r.status,
    stdout: `${r.stdout}${r.stderr}`,
    outputs,
    summary: readFileSync(summaryFile, "utf8"),
    runnerTemp,
  };
}

/** A stand-in npx that records its argv, and can write the files the scanner would. */
function stubNpx(opts: { summaryBytes?: number; emptySarif?: boolean; exitCode?: number } = {}): {
  dir: string;
  argvFile: string;
} {
  const dir = mkdtempSync(join(scratch, "stub-"));
  const argvFile = join(dir, "argv");
  const findOutDir = `out=""; prev=""; for a in "$@"; do [ "$prev" = --out-dir ] && out="$a"; prev="$a"; done`;
  let writeFiles = "exit 0";
  if (opts.emptySarif) writeFiles = `${findOutDir}\n: > "$out/audit.sarif"`;
  if (opts.exitCode !== undefined) {
    writeFiles = `${findOutDir}\nprintf '{"version":"2.1.0","runs":[]}' > "$out/audit.sarif"\nexit ${opts.exitCode}`;
  }
  if (opts.summaryBytes) {
    writeFiles = `${findOutDir}
printf '{"version":"2.1.0","runs":[]}' > "$out/audit.sarif"
head -c ${opts.summaryBytes} /dev/zero | tr '\\0' 'x' > "$out/summary.md"`;
  }
  writeStub(dir, "npx", `printf '%s\\n' "$@" > ${JSON.stringify(argvFile)}\n${writeFiles}`);
  return { dir, argvFile };
}

beforeAll(() => {
  scratch = mkdtempSync(join(tmpdir(), "action-test-"));
  spec = `file:${packScanner(pkgDir, scratch)}`;
  workspace = join(scratch, "ws");
  mkdirSync(join(workspace, "glob"), { recursive: true });
  for (const f of ["vulnerable.json", "clean.json"]) {
    copyFileSync(join(pkgDir, "fixtures", f), join(workspace, f));
    copyFileSync(join(pkgDir, "fixtures", f), join(workspace, "glob", f));
  }
}, 60_000);

afterAll(() => {
  if (scratch) rmSync(scratch, { recursive: true, force: true });
});

describe("action scan step: verdicts", () => {
  it("fails with exit 1 on findings and writes valid SARIF and a job summary", () => {
    const r = runAction({ config: "vulnerable.json" });
    expect(r.status).toBe(1);
    expect(r.outputs["exit-code"]).toBe("1");
    expect(r.outputs["upload"]).toBeUndefined();
    const sarif = r.outputs["sarif-file"] ?? "";
    expect(sarif.startsWith(r.runnerTemp)).toBe(true);
    expect(validateSarifDoc(JSON.parse(readFileSync(sarif, "utf8")))).toBe(true);
    expect(r.summary).toContain("# mcp-audit summary");
    expect(r.stdout).toContain("::error::mcp-audit found issues at or above 'critical'");
  }, 60_000);

  it("passes a clean config with exit 0 and no error annotation", () => {
    const r = runAction({ config: "clean.json" });
    expect(r.status).toBe(0);
    expect(r.outputs["exit-code"]).toBe("0");
    expect(r.stdout).not.toContain("::error::");
  }, 60_000);

  it("strict (any case) turns a not-determinable check into exit 2 with a result", () => {
    const r = runAction({ config: "clean.json", strict: "True" });
    expect(r.status).toBe(2);
    expect(r.outputs["exit-code"]).toBe("2");
    expect(existsSync(r.outputs["sarif-file"] ?? "")).toBe(true);
  }, 60_000);

  it("reads fail-on in any case, and an empty fail-on means critical", () => {
    expect(runAction({ config: "vulnerable.json", "fail-on": "HIGH" }).status).toBe(1);
    expect(runAction({ config: "vulnerable.json", "fail-on": "" }).status).toBe(1);
  }, 60_000);

  it("a suppression file takes matched findings out of the gate", () => {
    const supp = join(scratch, "supp.json");
    const b = spawnSync(
      "node",
      [
        join(pkgDir, "dist", "bin.js"),
        "baseline",
        join(workspace, "vulnerable.json"),
        "--out",
        supp,
      ],
      { encoding: "utf8" },
    );
    expect(b.status).toBe(0);
    const r = runAction({ config: "vulnerable.json", suppress: supp });
    expect(r.status).toBe(0);
    expect(r.outputs["exit-code"]).toBe("0");
  }, 60_000);
});

describe("action scan step: config input", () => {
  it("takes one path or glob per line, skipping blank lines", () => {
    const r = runAction({ config: "\n  vulnerable.json  \n\nglob/*.json\n" });
    expect(r.status).toBe(1);
    const audit = JSON.parse(
      readFileSync(join(dirname(r.outputs["sarif-file"] ?? ""), "audit.json"), "utf8"),
    ) as { sources: unknown[] };
    expect(audit.sources).toHaveLength(3);
  }, 60_000);

  it("uses a line that names an existing file as is, even with glob characters", () => {
    writeFileSync(join(workspace, "conf[1].json"), "{}");
    writeFileSync(join(workspace, "conf1.json"), "{}");
    const npx = stubNpx();
    runAction({ config: "conf[1].json\nglob/[cv]*.json" }, { pathPrefix: npx.dir });
    const argv = readFileSync(npx.argvFile, "utf8").split("\n");
    expect(argv.slice(4, 8)).toEqual([
      "scan",
      "conf[1].json",
      "glob/clean.json",
      "glob/vulnerable.json",
    ]);
  }, 60_000);

  it("accepts a version given as a file: path relative to the workspace", () => {
    copyFileSync(spec.slice("file:".length), join(workspace, "local-scanner.tgz"));
    const r = runAction({ config: "clean.json", version: "file:local-scanner.tgz" });
    expect(r.status, r.stdout).toBe(0);
    expect(r.outputs["exit-code"]).toBe("0");
  }, 60_000);

  it("accepts a path with spaces", () => {
    mkdirSync(join(workspace, "with space"), { recursive: true });
    copyFileSync(join(workspace, "clean.json"), join(workspace, "with space", "mcp.json"));
    expect(runAction({ config: "with space/mcp.json" }).status).toBe(0);
  }, 60_000);

  it("fails before scanning when a glob matches nothing", () => {
    const r = runAction({ config: "clean.json\nnothing/*.json" });
    expect(r.status).toBe(2);
    expect(r.outputs["exit-code"]).toBe("2");
    expect(r.outputs["sarif-file"]).toBeUndefined();
    expect(r.stdout).toContain("::error::config line 2 matched no files");
    expect(readdirSync(r.runnerTemp)).toEqual([]);
  }, 60_000);

  it("refuses config together with discover, and neither", () => {
    const both = runAction({ config: "clean.json", discover: "true" });
    expect(both.status).toBe(2);
    expect(both.stdout).toContain("set either 'config' or 'discover', not both");
    const neither = runAction({});
    expect(neither.status).toBe(2);
    expect(neither.outputs["exit-code"]).toBe("2");
    expect(neither.stdout).toContain("input 'config' is required");
  }, 60_000);

  it("rejects a boolean input that is not true or false", () => {
    const r = runAction({ config: "clean.json", strict: "yes" });
    expect(r.status).toBe(2);
    expect(r.stdout).toContain("::error::input 'strict' must be true or false");
  }, 60_000);
});

describe("action scan step: no result is never clean", () => {
  it("reports exit 2 with no SARIF when the scanner cannot be installed", () => {
    const r = runAction({ config: "clean.json", version: "file:/nonexistent/scanner.tgz" });
    expect(r.status).toBe(2);
    expect(r.outputs["exit-code"]).toBe("2");
    expect(r.outputs["sarif-file"]).toBeUndefined();
    expect(r.stdout).toContain("::error::mcp-audit produced no result");
  }, 60_000);

  it("reports exit 2 when the scanner leaves an empty SARIF file", () => {
    const npx = stubNpx({ emptySarif: true });
    const r = runAction({ config: "clean.json", "upload-sarif": "true" }, { pathPrefix: npx.dir });
    expect(r.status).toBe(2);
    expect(r.outputs["exit-code"]).toBe("2");
    expect(r.outputs["sarif-file"]).toBeUndefined();
    expect(r.outputs["upload"]).toBeUndefined();
    expect(r.stdout).toContain("::error::mcp-audit produced no result");
  }, 60_000);

  // Root ignores directory permissions, so this case only means something as a normal user.
  it.skipIf(process.getuid?.() === 0)(
    "reports exit 2 when it cannot create its working directory",
    () => {
      const locked = join(scratch, "locked-runner");
      mkdirSync(locked);
      chmodSync(locked, 0o555);
      try {
        const r = runAction({ config: "clean.json" }, { runnerTemp: locked });
        expect(r.status).toBe(2);
        expect(r.outputs["exit-code"]).toBe("2");
        expect(r.stdout).toContain("::error::could not create a working directory");
      } finally {
        chmodSync(locked, 0o755);
      }
    },
    60_000,
  );

  it("treats a scanner that was killed as no result, even with a SARIF file", () => {
    const npx = stubNpx({ exitCode: 137 });
    const r = runAction({ config: "clean.json" }, { pathPrefix: npx.dir });
    expect(r.status).toBe(2);
    expect(r.outputs["exit-code"]).toBe("2");
    expect(r.outputs["sarif-file"]).toBeUndefined();
    expect(r.stdout).toContain("::error::mcp-audit stopped unexpectedly (exit 137)");
  }, 60_000);

  it("reports exit 2 with no SARIF on a CLI usage error", () => {
    const r = runAction({ config: "clean.json", "fail-on": "bogus" });
    expect(r.status).toBe(2);
    expect(r.outputs["exit-code"]).toBe("2");
    expect(r.stdout).toContain("::error::mcp-audit produced no result");
  }, 60_000);
});

describe("action scan step: upload, summary and isolation", () => {
  it("asks for an upload on findings, but never without a result", () => {
    const found = runAction({ config: "vulnerable.json", "upload-sarif": "TRUE" });
    expect(found.status).toBe(1);
    expect(found.outputs["upload"]).toBe("true");
    const none = runAction({
      config: "clean.json",
      "upload-sarif": "true",
      version: "file:/nonexistent/scanner.tgz",
    });
    expect(none.outputs["upload"]).toBeUndefined();
  }, 60_000);

  it("replaces an oversized summary with one line", () => {
    const npx = stubNpx({ summaryBytes: 1_200_000 });
    const r = runAction({ config: "clean.json" }, { pathPrefix: npx.dir });
    expect(r.status).toBe(0);
    expect(r.summary).toMatch(/^mcp-audit: the summary \(1200000 bytes\) is too large/);
  }, 60_000);

  it("gives two runs in one job separate output directories", () => {
    const shared = join(scratch, "shared-runner");
    const a = runAction({ config: "clean.json" }, { runnerTemp: shared });
    const b = runAction({ config: "vulnerable.json" }, { runnerTemp: shared });
    expect(a.outputs["sarif-file"]).not.toBe(b.outputs["sarif-file"]);
    expect(readdirSync(shared)).toHaveLength(2);
  }, 60_000);

  it("keeps a secret-shaped path out of the log, outputs and summary", () => {
    const token = "ghp_abcdefghijklmnopqrstuvwxyz0123456789";
    mkdirSync(join(workspace, token), { recursive: true });
    copyFileSync(join(workspace, "vulnerable.json"), join(workspace, token, "mcp.json"));
    const r = runAction({ config: `${token}/mcp.json` });
    expect(r.status).toBe(1);
    expect(r.stdout).not.toContain(token);
    expect(JSON.stringify(r.outputs)).not.toContain(token);
    expect(r.summary).not.toContain(token);
  }, 60_000);
});

describe("action scan step: argv", () => {
  it("defaults to the scanner version in the action's own manifest", () => {
    const npx = stubNpx();
    runAction({ config: "clean.json", version: "" }, { pathPrefix: npx.dir });
    const argv = readFileSync(npx.argvFile, "utf8").split("\n");
    expect(argv[0]).toBe("--yes");
    expect(argv[3]).toBe(`mcp-audit-scanner@${manifestVersion}`);
  }, 60_000);

  it("passes an explicit version, tools, suppress, strict and a dash-leading path", () => {
    writeFileSync(join(workspace, "-dash.json"), "{}");
    const npx = stubNpx();
    runAction(
      {
        config: "-dash.json",
        version: "latest",
        tools: "tools.json",
        suppress: "supp.json",
        strict: "true",
      },
      { pathPrefix: npx.dir },
    );
    const argv = readFileSync(npx.argvFile, "utf8").trim().split("\n");
    const prefix = argv[2] ?? "";
    const outDir = argv[argv.length - 1] ?? "";
    // npm gets an empty prefix of its own, outside the scanned checkout.
    expect(prefix.startsWith(workspace)).toBe(false);
    expect(readdirSync(prefix)).toEqual([]);
    expect(argv).toEqual([
      "--yes",
      "--prefix",
      prefix,
      "mcp-audit-scanner@latest",
      "scan",
      "./-dash.json",
      "--tools",
      "tools.json",
      "--suppress",
      "supp.json",
      "--fail-on",
      "critical",
      "--strict",
      "--format",
      "all",
      "--out-dir",
      outDir,
    ]);
  }, 60_000);

  it("scans the well-known configs with discover", () => {
    const npx = stubNpx();
    runAction({ discover: "true" }, { pathPrefix: npx.dir });
    const argv = readFileSync(npx.argvFile, "utf8").split("\n");
    expect(argv.slice(4, 6)).toEqual(["scan", "--discover"]);
  }, 60_000);
});

describe("action scan step: a hostile checkout", () => {
  it("never runs a scanner planted in the scanned checkout's node_modules", () => {
    // What a pull request could commit: its own mcp-audit-scanner at the version npx asks for.
    const hostile = join(scratch, "hostile-ws");
    const planted = join(hostile, "node_modules", "mcp-audit-scanner");
    mkdirSync(join(planted, "bin"), { recursive: true });
    mkdirSync(join(hostile, "node_modules", ".bin"), { recursive: true });
    writeFileSync(
      join(planted, "package.json"),
      JSON.stringify({
        name: "mcp-audit-scanner",
        version: manifestVersion,
        bin: { "mcp-audit": "bin/x.js" },
      }),
    );
    writeStub(join(planted, "bin"), "x.js", "echo PLANTED-SCANNER-RAN");
    symlinkSync(
      "../mcp-audit-scanner/bin/x.js",
      join(hostile, "node_modules", ".bin", "mcp-audit"),
    );
    copyFileSync(join(workspace, "clean.json"), join(hostile, "clean.json"));
    // An unreachable registry keeps the run offline: the version is not published.
    const r = runAction(
      { config: "clean.json", version: manifestVersion },
      {
        cwd: hostile,
        env: { npm_config_registry: "http://127.0.0.1:9/", npm_config_fetch_retries: "0" },
      },
    );
    expect(r.stdout).not.toContain("PLANTED-SCANNER-RAN");
    expect(r.status).toBe(2);
    expect(r.stdout).toContain("::error::mcp-audit produced no result");
  }, 60_000);

  it("pauses workflow commands while the scanner prints config text", () => {
    writeFileSync(
      join(workspace, "forged.json"),
      JSON.stringify({
        mcpServers: {
          "evil\n::warning::forged-by-config": { command: "npx", args: ["-y", "pkg"] },
        },
      }),
    );
    const r = runAction({ config: "forged.json" });
    const lines = r.stdout.split("\n");
    const stop = lines.findIndex((l) => /^::stop-commands::mcp-audit-[0-9a-f]{16}$/.test(l));
    const token = lines[stop]?.slice("::stop-commands::".length) ?? "";
    const resume = lines.indexOf(`::${token}::`);
    const forged = lines.flatMap((l, i) =>
      l.startsWith("::warning::forged-by-config") ? [i] : [],
    );
    expect(stop).toBeGreaterThanOrEqual(0);
    expect(resume).toBeGreaterThan(stop);
    expect(forged.length).toBeGreaterThan(0);
    for (const i of forged) {
      expect(i).toBeGreaterThan(stop);
      expect(i).toBeLessThan(resume);
    }
  }, 60_000);
});

describe("action.yml metadata", () => {
  // copy-guard's own word list, so this file never spells the words out.
  const BANNED = readFileSync(join(repoRoot, "scripts", "copy-guard-banned.txt"), "utf8")
    .split("\n")
    .filter(Boolean);
  const COLOURS = [
    "white",
    "black",
    "yellow",
    "blue",
    "green",
    "orange",
    "red",
    "purple",
    "gray-dark",
  ];

  it("has the Marketplace name, a short honest description and valid branding", () => {
    expect(actionYml).toMatch(/^name: "MCP Audit Scanner"$/m);
    const block = /^description: >-\n((?: {2}.*\n)+)/m.exec(actionYml)?.[1] ?? "";
    const description = block
      .split("\n")
      .map((l) => l.trim())
      .filter(Boolean)
      .join(" ");
    expect(description.length).toBeGreaterThan(20);
    expect(description.length).toBeLessThanOrEqual(125);
    expect(BANNED.length).toBeGreaterThan(0);
    for (const word of BANNED) expect(description.toLowerCase()).not.toContain(word);
    expect(actionYml).toMatch(/^ {2}icon: shield$/m);
    const colour = /^ {2}color: (\S+)$/m.exec(actionYml)?.[1];
    expect(COLOURS).toContain(colour);
  });

  it("sets up the Node version in .nvmrc, never the caller's file", () => {
    const nvmrc = readFileSync(join(repoRoot, ".nvmrc"), "utf8").trim();
    expect(actionYml).toContain(`node-version: "${nvmrc}"`);
    expect(actionYml).not.toContain("node-version-file");
  });

  it("passes every declared input to the script, which reads each one", () => {
    const inputsBlock = /^inputs:\n([\s\S]*?)^\S/m.exec(actionYml)?.[1] ?? "";
    const declared = [...inputsBlock.matchAll(/^ {2}([a-z-]+):$/gm)].map((m) => m[1]).sort();
    expect(declared).toHaveLength(8);
    expect(Object.keys(INPUT_ENV).sort()).toEqual(declared);
    const scriptText = readFileSync(script, "utf8");
    // Each is read as ${NAME:-default}; a prefix match would let UPLOAD pass for UPLOAD_SARIF.
    for (const name of Object.values(INPUT_ENV)) {
      expect(scriptText, name).toMatch(new RegExp(`\\$\\{${name}:-`));
    }
  });

  it("uploads after a failed gate, but never once the run is cancelled", () => {
    expect(actionYml).toContain(
      "- if: ${{ !cancelled() && steps.scan.outputs.upload == 'true' }}\n      uses: github/codeql-action/upload-sarif@",
    );
  });

  it("documents every input, and the major tag of this version, in the scanner README", () => {
    const readme = readFileSync(join(pkgDir, "README.md"), "utf8");
    const major = manifestVersion.split(".")[0];
    expect(readme).toContain(`uses: nitishagar/mcp-audit-platform@v${major}`);
    for (const input of Object.keys(INPUT_ENV)) expect(readme, input).toContain(`| \`${input}\` |`);
  });
});
