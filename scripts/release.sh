#!/usr/bin/env bash
# Release steps for one version tag, run by .github/workflows/release.yml.
# Each step checks whether its effect already exists, so re-running after a
# partial failure finishes the release without publishing a version twice.
# Usage: release.sh <tag> <tarball>   (for example v0.2.0 or v0.2.0-rc.1, and
# the mcp-audit-scanner-*.tgz that the build job packed)
set -euo pipefail
cd "$(dirname "$0")/.."

tag="${1:?usage: release.sh <tag> <tarball>}"
tarball="${2:?usage: release.sh <tag> <tarball>}"
pkg=mcp-audit-scanner
version="${tag#v}"
# Always the public npm registry, whatever a machine's .npmrc points at.
registry=https://registry.npmjs.org/
manifest=$(node -p 'require("./packages/scanner/package.json").version')
if [ "$tag" != "v$manifest" ]; then
  echo "::error::tag $tag does not match packages/scanner/package.json version $manifest"
  exit 1
fi
packed=$(tar -xzOf "$tarball" package/package.json | node -e '
  let s = ""; process.stdin.on("data", (d) => (s += d)).on("end", () => console.log(JSON.parse(s).version));
')
if [ "$packed" != "$version" ]; then
  echo "::error::the tarball holds version $packed, not $version"
  exit 1
fi
# Only commits on main get released, so a tag on a stray branch can't publish
# or move the major tag every @v<major> caller runs.
git fetch --quiet origin main
if ! git merge-base --is-ancestor "${GITHUB_SHA:?GITHUB_SHA is not set}" FETCH_HEAD; then
  echo "::error::$tag points at a commit that is not on main"
  exit 1
fi
case "$version" in
  *-*) prerelease=true ;;
  *) prerelease=false ;;
esac

# Notes come first: a version with no CHANGELOG section never publishes.
notes=$(mktemp)
trap 'rm -f "$notes"' EXIT
node scripts/release-notes.mjs "$version" CHANGELOG.md >"$notes"

if npm view "$pkg@$version" version --registry "$registry" >/dev/null 2>&1; then
  echo "npm: $pkg@$version is already published, skipping"
else
  publish=(npm publish "$tarball" --access public --registry "$registry")
  # npm refuses to publish a pre-release under the default "latest" tag.
  [ "$prerelease" = false ] || publish+=(--tag next)
  "${publish[@]}"
fi

# A new version can take a moment to appear on the registry.
smoke() {
  local out
  out=$(npx --yes --registry "$registry" "$pkg@$version" --version 2>/dev/null) || return 1
  [ "$out" = "mcp-audit $version" ] || return 1
  out=$(npx --yes --registry "$registry" "$pkg@$version" --help 2>/dev/null) || return 1
  case "$out" in *"static MCP"*) ;; *) return 1 ;; esac
}
tries=6
attempt=1
until smoke; do
  if [ "$attempt" -ge "$tries" ]; then
    echo "::error::$pkg@$version did not answer on npm after $tries tries"
    exit 1
  fi
  attempt=$((attempt + 1))
  sleep "${RELEASE_RETRY_DELAY:-20}"
done

if gh release view "$tag" >/dev/null 2>&1; then
  echo "GitHub release $tag exists, skipping"
else
  create=(gh release create "$tag" packages/scanner/audit.schema.json --title "$tag" --notes-file "$notes")
  [ "$prerelease" = false ] || create+=(--prerelease)
  "${create[@]}"
fi

# The docs point callers at the major tag (v0, v1, ...). Only the newest
# stable release moves it, so releases finishing out of order can't drag it back.
major="v${version%%.*}"
if [ "$prerelease" = true ]; then
  echo "pre-release: $major stays where it is"
  exit 0
fi
git fetch --force --tags --quiet origin
highest=$(git tag -l "$major.*" | sed -n 's/^v\([0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\)$/\1/p' |
  sort -t. -k1,1n -k2,2n -k3,3n | tail -n 1)
if [ "$highest" != "$version" ]; then
  echo "$major stays: v$highest is newer than $tag"
  exit 0
fi
git tag -f "$major" "$GITHUB_SHA"
git push -f origin "refs/tags/$major"
