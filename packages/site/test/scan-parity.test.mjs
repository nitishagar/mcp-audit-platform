import { execFileSync } from "node:child_process";
import {
  existsSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { beforeAll, describe, expect, it } from "vitest";
import { scan } from "../dist/scan.js";

const here = dirname(fileURLToPath(import.meta.url));
const siteRoot = resolve(here, "..");
const scannerRoot = resolve(siteRoot, "../scanner");
const scannerFixtures = resolve(scannerRoot, "fixtures");
const realDir = resolve(scannerFixtures, "real/filesystem-2.3.0");
const bundle = readFileSync(resolve(siteRoot, "dist/scan.js"), "utf8");

function fileMtimes(root, out) {
  for (const e of readdirSync(root, { withFileTypes: true })) {
    const p = join(root, e.name);
    if (e.isDirectory()) fileMtimes(p, out);
    else if (e.isFile()) out.push(statSync(p).mtimeMs);
  }
  return out;
}

// Fresh-build guard (I17, local mjs copy): dist-reading suites fail on a
// stale build — naming the rebuild command — and never rebuild in place.
function assertFreshBuild() {
  const srcNewest = Math.max(...fileMtimes(resolve(scannerRoot, "src"), []));
  const distFiles = fileMtimes(resolve(scannerRoot, "dist"), []);
  const distOldest = distFiles.length > 0 ? Math.min(...distFiles) : null;
  if (distOldest === null || srcNewest > distOldest) {
    throw new Error("stale build: run pnpm --filter mcp-audit-scanner build");
  }
  const inputs = [
    statSync(resolve(siteRoot, "scripts/build.mjs")).mtimeMs,
    ...fileMtimes(resolve(siteRoot, "src"), []),
    ...fileMtimes(resolve(scannerRoot, "src"), []),
  ];
  const scanJs = resolve(siteRoot, "dist/scan.js");
  const scanMtime = existsSync(scanJs) ? statSync(scanJs).mtimeMs : null;
  if (scanMtime === null || Math.max(...inputs) > scanMtime) {
    throw new Error("stale build: run pnpm --filter @mcp-audit/site build");
  }
}

const GENERATED = [
  ["unknown-type", { mcpServers: { x: { type: "sse-v9", url: "https://e.com/mcp" } } }],
  ["malformed-entry", { mcpServers: { ghost: { description: "x" } } }],
  ["claude-code-junk", { projects: { "/x": { mcpServers: "junk" } } }],
  [
    "vscode-inputs",
    {
      servers: { local: { type: "stdio", command: "uvx", args: ["pkg@1.0.0"] } },
      inputs: [{ type: "promptString", id: "k", description: "key", password: true }],
    },
  ],
  [
    "native-tools",
    {
      servers: [
        {
          name: "s",
          command: "npx",
          args: ["-y", "pkg@1.0.0"],
          auditLog: true,
          tools: [
            {
              name: "t",
              description: "Does x safely.",
              inputSchema: { type: "object", additionalProperties: false },
            },
          ],
        },
      ],
    },
  ],
  [
    "unicode-names",
    { mcpServers: { "déploiement-🚀": { command: "npx", args: ["-y", "pkg@1.0.0"] } } },
  ],
  [
    "proto-name",
    JSON.parse('{"mcpServers":{"__proto__":{"command":"npx","args":["-y","pkg@1.0.0"]}}}'),
  ],
  [
    "sec02-secret",
    { mcpServers: { api: { url: "https://mcp.example.com/sse?token=ghp_abcdefghijklmnop1234" } } },
  ],
];

function corpus() {
  const entries = [];
  for (const name of readdirSync(scannerFixtures)) {
    const p = join(scannerFixtures, name);
    if (name.endsWith(".json") && statSync(p).isFile()) entries.push(["top/" + name, p]);
  }
  for (const name of readdirSync(realDir)) {
    if (/^(claude|cursor|vscode|windsurf).*\.json$/.test(name)) {
      entries.push(["real/" + name, join(realDir, name)]);
    }
  }
  entries.push(["mixed-case", resolve(scannerFixtures, "golden-bytes/inputs/mixed-case.json")]);
  const genDir = mkdtempSync(join(tmpdir(), "parity-gen-"));
  for (const [name, body] of GENERATED) {
    const p = join(genDir, `${name}.json`);
    writeFileSync(p, JSON.stringify(body));
    entries.push(["generated/" + name, p]);
  }
  // A file at exactly 2 MiB − 1 byte.
  const padTarget = 2 * 1024 * 1024 - 1;
  const base = { servers: [{ name: "s", command: "npx", args: ["-y", "pkg@1.0.0"], pad: "" }] };
  const headroom = Buffer.byteLength(JSON.stringify(base), "utf8");
  base.servers[0].pad = "x".repeat(padTarget - headroom);
  const bigPath = join(genDir, "two-mib-minus-one.json");
  writeFileSync(bigPath, JSON.stringify(base));
  if (statSync(bigPath).size !== padTarget) throw new Error("padding math wrong");
  entries.push(["generated/two-mib-minus-one", bigPath]);
  return entries;
}

function cliScanJson(file) {
  const cli = resolve(scannerRoot, "dist/cli.js");
  try {
    const stdout = execFileSync("node", [cli, "scan", file, "--format", "json"], {
      encoding: "utf8",
      maxBuffer: 256 * 1024 * 1024,
    });
    return { code: 0, json: stdout };
  } catch (err) {
    // Exits 1 and 2 still carry valid JSON on stdout (build.mjs pattern).
    return { code: err.status ?? 2, json: typeof err.stdout === "string" ? err.stdout : "" };
  }
}

const allInputUnassessable = (checks) =>
  checks.length > 0 && checks.every((c) => c.status === "unassessable" && c.scope === "input");

// Differential oracle (I13): the browser bundle and the CLI must agree on
// every corpus entry — checks and warnings byte-equal as JSON, or a gate on
// both sides. Any divergence fails, naming the input and the field.
describe("browser/CLI parity oracle (I13)", () => {
  beforeAll(() => {
    assertFreshBuild();
  });

  it("every corpus entry agrees between the browser bundle and the CLI", () => {
    const entries = corpus();
    expect(entries.length).toBeGreaterThanOrEqual(15 + 9);
    for (const [name, file] of entries) {
      const text = readFileSync(file, "utf8");
      const { code, json } = cliScanJson(file);
      const cli = JSON.parse(json);
      const { result, gateError } = scan(text);
      if (code === 2 && allInputUnassessable(cli.checks)) {
        const browserGated =
          gateError !== null || (result !== null && allInputUnassessable(result.checks));
        expect(browserGated, `${name}: CLI gated but the browser returned assessable checks`).toBe(
          true,
        );
        continue;
      }
      expect(gateError, `${name}: gate`).toBeNull();
      expect(result, `${name}: gate`).not.toBeNull();
      expect(JSON.stringify(result.checks), `${name}: checks`).toBe(JSON.stringify(cli.checks));
      expect(JSON.stringify(result.warnings), `${name}: warnings`).toBe(
        JSON.stringify(cli.warnings),
      );
    }
  }, 60_000);

  it("finding ids are 12-hex (sha1-prefix) through the bundle", () => {
    const text = readFileSync(join(realDir, "cursor.unpinned.json"), "utf8");
    const { result } = scan(text);
    const f = result.checks.find((c) => c.checkId === "INV-01")?.findings?.[0];
    expect(f?.id).toMatch(/^[0-9a-f]{12}$/);
  });

  it("the bundle makes no network calls (CSP I10)", () => {
    for (const banned of ["fetch(", "XMLHttpRequest", "sendBeacon", "node:fs", "node:crypto"]) {
      expect(bundle.includes(banned), banned).toBe(false);
    }
  });
});
