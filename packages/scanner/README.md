# mcp-audit-scanner

Deterministic offline static audit of MCP server / AI agent configs.
Emits JSON, SARIF 2.1.0, and a Markdown summary. Zero runtime dependencies.

Static analysis only — not a penetration test. It never probes live systems
or runs attacks.

## Usage

```sh
pnpm build
node dist/cli.js scan <config.json> --format all --out-dir ./audit-out --fail-on critical
echo "exit=$?"
```

Exit codes:

| Code | Meaning |
|---|---|
| `0` | clean (coverage gaps allowed; `--strict` turns them into `2`) |
| `1` | a `fail` finding at or above `--fail-on` (default `critical`) |
| `2` | input-unassessable (unreadable or malformed input, a check error), a usage error, or a write error; takes precedence over `1` |

Single formats (`json`, `sarif`, `summary`, `html`) write to stdout; `all`
writes `audit.json`, `audit.sarif`, `report.html`, `summary.md` into
`--out-dir`. The HTML report is the print-ready pack (board summary,
prioritized fix checklist, methodology appendix) — see `report`.

### Scanning several files

`mcp-audit scan a.json b.json` audits every path in one run. Every file's
servers contribute findings, and each finding points at its own file
(`<path>::<pointer>`). Cross-file shadowing (`INV-02`) is evaluated across
the files. Argument order never matters: `scan a b` and `scan b a` agree.

- A symlink is refused wherever it appears; a duplicate spelling of the
  same file is scanned once with a warning.
- In SARIF output each finding points at its own file; a finding not tied
  to one file uses the fixed reference `mcp-config.json`.
- An unreadable or malformed named file exits `2` without hiding the other
  files' findings; its reason is recorded in `inputErrors` and on stderr.
- `--client` applies to every file; `--tools` matches across every file.

### Discovering client configs

`mcp-audit scan --discover` audits every well-known client config in one
run: `~/.claude.json`, project `.mcp.json`, global and project
`.cursor/mcp.json`, workspace `.vscode/mcp.json`,
`~/.codeium/windsurf/mcp_config.json`, and the Claude Desktop config on
macOS/Windows. `MCP_AUDIT_DISCOVER_DIR` overrides both the home and the
project root (tests, CI dry-runs).

- No files found is "nothing to audit": `not_applicable` plus exit `0`.
  Files present but unreadable warn (path only, never content) and exit `2`.
- Valid files with zero MCP servers are "nothing to audit", not errors.
- One physical file is audited once, however many roles reach it.
- `--tools` with `--discover` warns and is ignored; `--client` with
  `--discover` exits `2` (formats are detected per file).

### Strict mode and size caps

`--strict` exits `2` when a check is not determinable from the input
(coverage gaps are otherwise reported with no exit effect).
`--max-bytes` sets the per-file read cap (default 2097152); files over the
cap, symlinks, and non-regular files are refused without reading them.

## Supported inputs

The scanner auto-detects the input format; `--client <format>` overrides
(mismatch is a clean exit 2, never a guess). Findings point at the
original file locations.

| Format | Shape |
|---|---|
| Claude Desktop / Code / Cursor / Windsurf | `{"mcpServers": {"<name>": {command,args,env \| url,headers \| serverUrl,…}}}` |
| Claude Code `~/.claude.json` | top-level `mcpServers` + `projects["<path>"].mcpServers` |
| VS Code | `{"servers": {"<name>": {type,command,args,env \| url,headers}}, "inputs"?}` |
| Native | `{"servers": [{name, transport, command/url, version, auditLog, tools}]}` |

`${VAR}` / `${VAR:-default}` / `${env:VAR}` / `${input:id}` are references,
not secrets — but a `${VAR:-default}` with a literal secret default is
scanned. Tool schemas come from a native `tools[]` or the `--tools`
tools/list file, which REPLACES any native `tools[]` on the matched
server(s); without schemas, tool checks report "not determinable".

## Install

The npm registry package is `mcp-audit-scanner` (the `mcp-audit` name is an
unrelated package). The CLI command it installs is `mcp-audit`:

```sh
npm install -g mcp-audit-scanner && mcp-audit scan mcp.json
```

Until the first publish lands, run from source:

```sh
git clone https://github.com/nitishagar/mcp-audit-platform
cd mcp-audit-platform && pnpm install && pnpm build
node packages/scanner/dist/cli.js scan /path/to/your/mcp.json
```

## Library use

```js
import { scanFile } from "mcp-audit-scanner";

const { result, exitCode } = scanFile("mcp.json");
// result: the audit (same checks, pointers and finding IDs as the CLI)
// exitCode: the CLI exit code for the default threshold
```

`scanText(text, opts)` audits a config string; `scanFile(path, opts)`
reads through the same guarded reader as the CLI. Options: `client`,
`tools` (parsed tools-file JSON), `suppressions` (parsed suppression-file
JSON), `asOf`, `failOn`, `strict`. The package also exports the emitters
(`emitJson`, `emitSarif`, `emitSummary`, `emitHtml`), `CHECK_IDS`, `RULES`,
`parseSuppressions`, `applySuppressions`, `exitCodeFor`, and the result
types. Importing the package has no side effects and never touches the CLI.

## Use in CI (GitHub Action)

Once the npm package is published, wire the scanner into CI:

```yaml
jobs:
  audit:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write   # only needed for upload-sarif
    steps:
      - uses: actions/checkout@v7
      - uses: nitishagar/mcp-audit-platform@v0
        with:
          config: |
            mcp.json
            .cursor/*.json
          fail-on: high
          upload-sarif: "true"
```

`@v0` follows the latest 0.x release; pin a full tag such as `@v0.1.0` for
fully repeatable runs.

| Input | Default | What it does |
|---|---|---|
| `config` | | Config files to scan, one path or glob per line. A line that names an existing file is used as is; otherwise `*`, `?` and `[...]` are globs (`**` needs bash 4, as on GitHub-hosted runners). Every line must match at least one file. |
| `discover` | `false` | Scan the well-known client configs on the runner instead of `config`. Setting both is an error. |
| `tools` | | A tools/list snapshot for the tool-schema checks. |
| `suppress` | | A suppression file (see below). Matched findings stay in the report but no longer fail the step. |
| `fail-on` | `critical` | Fail the step for findings at or above `critical`, `high`, `medium` or `low` (any case). |
| `strict` | `false` | Exit 2 when a check cannot be determined from the input. |
| `version` | | Scanner version on npm. Empty runs the version that the action release ships with. |
| `upload-sarif` | `false` | Upload the SARIF to code scanning, also when the step fails. |

`true`/`false` inputs accept any case; any other value fails the step.

| Output | Value |
|---|---|
| `exit-code` | `0` clean, `1` findings at or above `fail-on`, `2` not assessable or no result |
| `sarif-file` | Path of the SARIF file; empty when the scanner produced no result |

The step fails whenever `exit-code` is not `0`. For a report-only run, set
`continue-on-error: true` on the step and read `exit-code`. The scanner's
Markdown summary is added to the job summary. "No result" means the scanner
never produced output (for example, its version is not on npm, or an input
value is invalid), and it never counts as clean.

The action sets up Node 22 and leaves it on `PATH` for later steps. It
installs the scanner with npm settings of its own, so a `.npmrc` or
`node_modules` in your repository is never used (a pull request can't swap
in another scanner). To install from a registry mirror, set
`npm_config_registry` in the job's `env`. One run
takes up to about 2,000 config paths. To upload under your own code-scanning
category, set `upload-sarif: "false"` and pass `sarif-file` to
`github/codeql-action/upload-sarif` yourself.

SARIF uploads to GitHub code scanning are free for public repos; private
repos need GitHub Advanced Security. Before the first publish, run the
scanner from source instead (clone + `pnpm build`, then
`node packages/scanner/dist/cli.js …`).

## Report subcommand

Re-render a saved audit.json, for example when a reviewer works from the saved result:

```sh
mcp-audit report audit.json --format html > report.html
```

`report` accepts `--format json|sarif|summary|html|all` (`all` is an `html`
alias here) and `--max-bytes`; other scan flags are rejected. It exits `0`
on a valid audit file and `2` on anything else — a hostile or malformed
file never crashes the renderer or smuggles keys into the output.

## Suppressions and baseline

A suppression file accepts known findings without hiding them. Pass it with
`--suppress <file>` (scan and baseline modes):

```json
{ "version": 1,
  "suppressions": [
    { "id": "51dacadb7ef5", "reason": "pinned via lockfile", "expires": "2027-03-31" },
    { "checkId": "AUTH-03", "pointer": "mcpServers.api.url", "reason": "Origin checked by gateway" } ] }
```

Each entry selects findings by `id` (12 hex chars) or by `checkId` plus the
exact `pointer` (including any `<path>::` prefix in multi-file runs), states
a non-empty `reason` (at most 500 chars), and may set an `expires`
`YYYY-MM-DD` date. A suppressed finding stays in `audit.json`, the summary
(`## Suppressed` plus a count), and the HTML report with its reason; it
leaves the `--fail-on` gate and is omitted from SARIF results (GitHub code
scanning ignores SARIF `suppressions`, so emitting them would still alert).

- Suppressions never hide input-unassessable results: exit `2` stays `2`,
  and `--strict` still fails on coverage gaps.
- Unused or expired entries warn by number; expiry compares against
  `--as-of YYYY-MM-DD` (default: today, UTC), so it never depends on the
  local time zone. An expired entry stops applying and its finding counts.
- A malformed suppression file exits `2` before any output.

`mcp-audit baseline <paths…> --out <file>` (or `--discover`) writes a
suppression file accepting the current findings: entries still in use are
carried unchanged, new findings get `{id, reason: "baseline <date>"}`
entries, and expired or unmatched entries are dropped with warnings.
Baseline is not a gate (exit `0` on write, `2` on error, never `1`), and
`--out` must differ from `--suppress`: review the diff and replace the
file yourself. Later runs then fail only on new findings.

## Troubleshooting

- An unexpected failure exits `2` with one redacted line and no stack.
  `MCP_AUDIT_DEBUG=1` additionally prints the redacted stack for maintainers.
- `cannot read …`: the path is missing or unreadable; with several paths,
  the other files are still audited (see `inputErrors`).
- `… is a symlink; refusing to scan`: pass the file itself, not a link.
- `… is N bytes (cap M); raise --max-bytes to scan it`: raise `--max-bytes`.

## Publish (maintainers)

```sh
pnpm --filter mcp-audit-scanner build   # dist/ must exist: files=["dist"]
cd packages/scanner && npm publish
```

`files: ["dist"]` overrides the gitignored `dist/`, so the published tarball
carries the bin. Do not skip the build step before publishing.

## Input shape

```json
{
  "servers": [
    {
      "name": "billing",
      "transport": "stdio",
      "command": "billing-mcp",
      "version": "1.4.0",
      "auditLog": true,
      "tools": [{ "name": "read_invoice", "description": "...", "params": {} }]
    }
  ]
}
```

Remote servers add `url`, `auth: { "type": "oauth" }`, `originValidation: true`.

## Check coverage

| Check | Consensus category | Severity |
|---|---|---|
| INV-01 pinned version (derived from the launch command) | MCP04 Software Supply Chain Attacks & Dependency Tampering | medium |
| INV-02 one definition per server name (shadowing) | MCP09 Shadow MCP Servers | medium |
| SUP-01 bundled-advisory match (offline OSV snapshot) | MCP04 Software Supply Chain Attacks & Dependency Tampering | medium |
| AUTH-01 remote server carries client-side credentials | MCP07 Insufficient Authentication & Authorization | high |
| AUTH-02 localhost-only bind | MCP07 Insufficient Authentication & Authorization | high |
| AUTH-03 Origin validation (server-side; coverage gap on client configs) | MCP07 Insufficient Authentication & Authorization | high |
| AUTH-04 remote http:// uses TLS | MCP07 Insufficient Authentication & Authorization | high |
| PRIV-01 destructive tools gated + reviewed | MCP02 Privilege Escalation via Scope Creep | high |
| PRIV-02 ≤20 tools | MCP02 Privilege Escalation via Scope Creep | medium |
| PRIV-03 no filesystem-root grants | MCP02 Privilege Escalation via Scope Creep | high |
| PRIV-04 no container-privilege escapes | MCP02 Privilege Escalation via Scope Creep | critical |
| ARG-01 ≤8 params | MCP05 Command Injection & Execution | medium |
| ARG-02 no poisoning signals (incl. nested schema descriptions) | MCP03 Tool Poisoning | critical |
| ARG-03 tool schemas constrain inputs (aggregated) | MCP05 Command Injection & Execution | low |
| SEC-01 no live secrets in config | MCP01 Token Mismanagement & Secret Exposure | high |
| SEC-02 no secret-shaped values | MCP01 Token Mismanagement & Secret Exposure | critical |
| LOG-01 audit log present (server-side; coverage gap on client configs) | MCP08 Lack of Audit and Telemetry | medium |

Severity mapping: `src/severity-map.ts`, pinned to OWASP MCP Top 10 v2025-beta.

Official categories not covered by static config analysis in v1: MCP06 Intent
Flow Subversion, MCP10 Context Injection & Over-Sharing — these concern
runtime context/intent behavior.
