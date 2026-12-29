#!/usr/bin/env bash
# End-to-end check of a scanner build: two configs pin the same server at
# different versions, so --discover must read both files and INV-02 (shadowed
# server) must fire. The release runs it against the published package; the
# tests run it against a packed tarball.
# Usage: release-e2e.sh <scanner command...>
#   e.g. release-e2e.sh npx --yes mcp-audit-scanner@0.2.0
# Set RELEASE_E2E_OUT to keep the audit files (the release uploads them).
set -euo pipefail
if [ "$#" -eq 0 ]; then
  echo "usage: release-e2e.sh <scanner command...>" >&2
  exit 2
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
out="${RELEASE_E2E_OUT:-$tmp/e2e-out}"
mkdir -p "$out"
out=$(cd "$out" && pwd)

# One directory stands in for both home and project, so both files are read.
home="$tmp/home"
mkdir -p "$home/.cursor"
cat >"$home/.cursor/mcp.json" <<'JSON'
{"mcpServers": {"filesystem": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem@2.3.0", "/tmp/sandbox"]}}}
JSON
cat >"$home/.mcp.json" <<'JSON'
{"mcpServers": {"filesystem": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem@2.1.0", "/tmp/sandbox"]}}}
JSON

# Run from the seeded directory so npx never picks up a local workspace.
code=0
(cd "$home" && MCP_AUDIT_DISCOVER_DIR="$home" "$@" scan --discover --format all --out-dir "$out" >/dev/null) || code=$?
# INV-02 is medium, below the default critical gate, so the run passes.
if [ "$code" -ne 0 ]; then
  echo "release e2e: expected exit 0, got $code" >&2
  exit 1
fi

# shellcheck disable=SC2016 # ${...} below is JavaScript, not shell
node -e '
const fs = require("node:fs");
const dir = process.argv[1];
const fail = (msg) => { console.error(`release e2e: ${msg}`); process.exit(1); };
for (const f of ["audit.json", "audit.sarif", "report.html", "summary.md"]) {
  if (!fs.existsSync(`${dir}/${f}`)) fail(`missing ${f}`);
}
const audit = JSON.parse(fs.readFileSync(`${dir}/audit.json`, "utf8"));
const sources = audit.sources ?? [];
if (sources.length !== 2) fail(`expected 2 sources, got ${sources.length}`);
const inv02 = (audit.checks ?? []).find((c) => c.checkId === "INV-02");
if (inv02?.status !== "fail") fail("INV-02 did not fire on the drifting pins");
if (!fs.readFileSync(`${dir}/report.html`, "utf8").includes("Executive summary")) {
  fail("report.html has no executive summary");
}
console.log("release e2e OK: 2 sources, INV-02 fail, 4 files");
' "$out"
