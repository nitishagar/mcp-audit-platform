#!/usr/bin/env bash
# Fails when a banned assurance word (we never claim a pentest or certification)
# appears outside an allowlisted phrase such as the "not a penetration test"
# disclaimer. Checks tracked files only, so stage new files before running it.
# Skips itself, the allowlist, fixtures, vendored files and build output.
# Matching is whole-word and case-insensitive. Runs on bash 3.2 (stock macOS).
set -euo pipefail
cd "$(dirname "$0")/.."

ALLOW="scripts/copy-guard-allowlist.txt"
BANNED=('penetration test' 'pentest' 'exploit' 'guarantee secure' 'certified')

FILES=()
while IFS= read -r f; do
  FILES+=("$f")
done < <(git ls-files '*.ts' '*.js' '*.mjs' '*.html' '*.css' '*.json' '*.md' '*.yml' '*.yaml' |
  grep -v -e '^scripts/copy-guard\.sh$' -e '^scripts/copy-guard-allowlist\.txt$' \
    -e '/fixtures/' -e '/vendor/' -e '/dist/' || true)

fail=0
for f in "${FILES[@]:-}"; do
  [ -n "${f:-}" ] || continue
  # Strip allowlisted phrases first (phrase granularity), then scan.
  content=$(cat "$f")
  while IFS= read -r phrase || [ -n "$phrase" ]; do
    [ -n "$phrase" ] || continue
    content=${content//"$phrase"/}
  done < "$ALLOW"
  for word in "${BANNED[@]}"; do
    if printf '%s' "$content" | grep -i -w -q -e "$word"; then
      echo "copy-guard: banned phrase '$word' in $f" >&2
      fail=1
    fi
  done
done

if [ "$fail" -ne 0 ]; then
  echo "copy-guard: FAIL" >&2
  exit 1
fi
echo "copy-guard: OK (${#FILES[@]} files scanned)"
