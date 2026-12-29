#!/usr/bin/env bash
# Fails when a banned assurance word (scripts/copy-guard-banned.txt) appears
# outside an allowlisted phrase (scripts/copy-guard-allowlist.txt), such as the
# "not a penetration test" disclaimer. Matching is whole-word and ignores case.
# Checks tracked files only, so stage new files before running it. Skips itself,
# its two word lists, fixtures, vendored files and build output.
# Runs on bash 3.2 (stock macOS).
set -euo pipefail
cd "$(dirname "$0")/.."

ALLOW="scripts/copy-guard-allowlist.txt"
BANNED_FILE="scripts/copy-guard-banned.txt"

banned=()
any_banned=()
while IFS= read -r word || [ -n "$word" ]; do
  [ -n "$word" ] || continue
  banned+=("$word")
  any_banned+=(-e "$word")
done <"$BANNED_FILE"

# The file with allowlisted phrases removed. Byte-wise (LC_ALL=C) is safe since
# the phrases are ASCII, and much faster on bash 3.2 for non-ASCII files.
strip_allowed() {
  (
    export LC_ALL=C
    content=$(<"$1")
    while IFS= read -r phrase || [ -n "$phrase" ]; do
      if [ -n "$phrase" ]; then content=${content//"$phrase"/}; fi
    done <"$ALLOW"
    printf '%s' "$content"
  )
}

scanned=0
fail=0
while IFS= read -r f; do
  scanned=$((scanned + 1))
  # Most files hold no banned word at all; skip them before the slow part.
  grep -i -w -q "${any_banned[@]}" "$f" || continue
  content=$(strip_allowed "$f")
  for word in "${banned[@]}"; do
    if printf '%s' "$content" | grep -i -w -q -e "$word"; then
      echo "copy-guard: banned phrase '$word' in $f" >&2
      fail=1
    fi
  done
done < <(git ls-files '*.ts' '*.js' '*.mjs' '*.html' '*.css' '*.json' '*.md' '*.yml' '*.yaml' |
  grep -v -e '^scripts/copy-guard\.sh$' -e '^scripts/copy-guard-allowlist\.txt$' \
    -e '^scripts/copy-guard-banned\.txt$' -e '/fixtures/' -e '/vendor/' -e '/dist/' || true)

if [ "$fail" -ne 0 ]; then
  echo "copy-guard: FAIL" >&2
  exit 1
fi
echo "copy-guard: OK ($scanned files scanned)"
