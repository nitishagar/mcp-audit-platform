#!/usr/bin/env bash
# The scan step of action.yml. Inputs arrive as environment variables, results
# go to $GITHUB_OUTPUT and the job summary, and the step exits with the verdict:
# 0 clean, 1 findings at or above fail-on, 2 not assessable or no result.
# Written for bash 3.2 too, so the tests also pass on a stock Mac.
set -euo pipefail

: "${GITHUB_OUTPUT:?GITHUB_OUTPUT is not set}"
action_dir=$(cd "$(dirname "$0")/.." && pwd)
# GitHub caps one step's summary at 1 MiB; leave room for other steps.
summary_limit=1000000

output() { printf '%s=%s\n' "$1" "$2" >>"$GITHUB_OUTPUT"; }

# Stop with exit 2, so nobody mistakes the run for a clean one.
fail() {
  echo "::error::$1"
  output exit-code 2
  exit 2
}

lower() { printf '%s' "$1" | tr '[:upper:]' '[:lower:]'; }

check_bool() {
  case "$2" in
    true | false) ;;
    *) fail "input '$1' must be true or false" ;;
  esac
}

discover=$(lower "${DISCOVER:-false}")
strict=$(lower "${STRICT:-false}")
upload=$(lower "${UPLOAD_SARIF:-false}")
check_bool discover "$discover"
check_bool strict "$strict"
check_bool upload-sarif "$upload"
fail_on=$(lower "${FAIL_ON:-critical}")

# With no version given, run the scanner this action release ships with.
version="${VERSION:-}"
if [ -z "$version" ]; then
  version=$(node -p 'require(process.argv[1]).version' "$action_dir/packages/scanner/package.json") ||
    fail "could not read the scanner version from the action"
fi
# npx runs with its own prefix (below), so resolve a relative file: spec here.
case "$version" in
  file:/*) ;;
  file:*) version="file:$PWD/${version#file:}" ;;
esac

args=(scan)

add_path() {
  # A path that starts with "-" would be read as a flag.
  case "$1" in
    -*) args+=("./$1") ;;
    *) args+=("$1") ;;
  esac
}

if [ "$discover" = true ]; then
  [ -z "${CONFIG:-}" ] || fail "set either 'config' or 'discover', not both"
  args+=(--discover)
else
  shopt -s nullglob
  shopt -s globstar 2>/dev/null || true # bash 4+; on 3.2 "**" acts like "*"
  line_no=0
  while IFS= read -r line || [ -n "$line" ]; do
    line_no=$((line_no + 1))
    line="${line#"${line%%[![:space:]]*}"}"
    line="${line%"${line##*[![:space:]]}"}"
    [ -n "$line" ] || continue
    # A line naming an existing file is that file, even if it holds "[" or "*".
    if [ -e "$line" ]; then
      add_path "$line"
      continue
    fi
    case "$line" in
      *[*?[]*)
        old_ifs=$IFS
        IFS=$'\n'
        # shellcheck disable=SC2206 # the pattern is meant to expand here
        matches=($line)
        IFS=$old_ifs
        [ "${#matches[@]}" -gt 0 ] || fail "config line $line_no matched no files"
        for m in "${matches[@]}"; do add_path "$m"; done
        ;;
      *) add_path "$line" ;;
    esac
  done <<<"${CONFIG:-}"
  # args holds "scan" plus the paths so far.
  [ "${#args[@]}" -gt 1 ] || fail "input 'config' is required (or set discover: true)"
fi

[ -z "${TOOLS:-}" ] || args+=(--tools "$TOOLS")
[ -z "${SUPPRESS:-}" ] || args+=(--suppress "$SUPPRESS")
args+=(--fail-on "$fail_on")
[ "$strict" = false ] || args+=(--strict)

# A fresh directory per run, so two runs in one job never share files.
run_dir=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/mcp-audit.XXXXXX") ||
  fail "could not create a working directory (is RUNNER_TEMP writable?)"
out_dir="$run_dir/results"
# npm reads .npmrc and node_modules from its prefix, and by default that is the
# caller's checkout, so a scanned pull request could swap in its own scanner.
# An empty prefix keeps npm out of the checkout; the scan still runs here.
npm_prefix="$run_dir/npm"
mkdir -p "$out_dir" "$npm_prefix"
args+=(--format all --out-dir "$out_dir")

# The scanner echoes config text (server names, paths). Pause workflow
# commands while it runs, so a crafted config can't forge annotations.
stop_token="mcp-audit-$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')"
echo "::stop-commands::$stop_token"
code=0
npx --yes --prefix "$npm_prefix" "mcp-audit-scanner@$version" "${args[@]}" || code=$?
echo "::$stop_token::"

sarif="$out_dir/audit.sarif"
[ -s "$sarif" ] ||
  fail "mcp-audit produced no result (exit $code). See the log above. If this action ref's scanner version is not on npm yet, set the 'version' input."
# The CLI only exits 0, 1 or 2; anything else means it was killed or crashed.
case "$code" in
  0 | 1 | 2) ;;
  *) fail "mcp-audit stopped unexpectedly (exit $code). See the log above." ;;
esac

output sarif-file "$sarif"
output exit-code "$code"
[ "$upload" = false ] || output upload true

summary="$out_dir/summary.md"
if [ -n "${GITHUB_STEP_SUMMARY:-}" ] && [ -s "$summary" ]; then
  size=$(wc -c <"$summary" | tr -d ' ')
  if [ "$size" -lt "$summary_limit" ]; then
    cat "$summary" >>"$GITHUB_STEP_SUMMARY"
  else
    echo "mcp-audit: the summary ($size bytes) is too large for the job summary; see the SARIF or the log." >>"$GITHUB_STEP_SUMMARY"
  fi
fi

case "$code" in
  0) ;;
  1) echo "::error::mcp-audit found issues at or above '$fail_on'" ;;
  *) echo "::error::mcp-audit could not fully assess the input (exit $code)" ;;
esac
exit "$code"
