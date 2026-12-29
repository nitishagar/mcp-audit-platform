#!/usr/bin/env bash
# Checks copy-guard both ways in a throwaway clone, never the real tree:
# green on a clean clone, red after a banned phrase lands in a Markdown file
# or in a YAML file (action metadata and workflows are guarded too).
set -euo pipefail
cd "$(dirname "$0")/.."

TMP=$(mktemp -d)
cleanup() { rm -rf "$TMP"; }
trap cleanup EXIT

git clone -q . "$TMP/clone" 2>/dev/null
# Test the guard as it is now, against the committed files.
cp scripts/copy-guard.sh scripts/copy-guard-allowlist.txt "$TMP/clone/scripts/"
if ! (cd "$TMP/clone" && bash scripts/copy-guard.sh >/dev/null); then
  echo "copy-guard self-test: FAIL (clean clone is red)" >&2
  exit 1
fi
for target in README.md action.yml; do
  echo "# guarantee secure outcomes" >>"$TMP/clone/$target"
  if (cd "$TMP/clone" && bash scripts/copy-guard.sh >/dev/null 2>&1); then
    echo "copy-guard self-test: FAIL (phrase injected into $target stayed green)" >&2
    exit 1
  fi
  (cd "$TMP/clone" && git checkout -q -- "$target")
done
echo "copy-guard self-test: OK"
