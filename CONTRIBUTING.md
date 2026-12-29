# Contributing

Thanks for helping. Bug reports, false-positive reports and pull requests are
all welcome. Please follow the [Code of Conduct](CODE_OF_CONDUCT.md), and
report security problems privately as [SECURITY.md](SECURITY.md) describes.

## Set up

You need Node 22 or later and pnpm, which Corepack provides:

```sh
corepack enable          # puts pnpm on PATH (scripts/verify.sh calls it)
pnpm install
pnpm verify              # typecheck, lint, format, build, tests, copy guard
```

`pnpm verify` prints `VERIFY OK` when everything passes. It runs on Linux and
on macOS, including the stock `/bin/bash`.

To run one test file, or one test by name:

```sh
pnpm --filter mcp-audit-scanner exec vitest run test/discover.test.ts
pnpm --filter mcp-audit-scanner exec vitest run test/discover.test.ts -t "zero-found"
pnpm --filter @mcp-audit/site exec vitest run test/copy.test.mjs
```

Tests that read `dist/` stop with "stale build" until you run `pnpm build`.

## Making a change

- Keep the scanner offline, static and free of runtime dependencies.
- Add a test with every behaviour change; a bug fix comes with a test that
  failed before it.
- Keep the docs in step: `--help`, both READMEs and `docs/rules.md` are
  checked against the code by the test suite.
- Never put real secrets or real config contents in tests or fixtures.
- The copy guard (`scripts/copy-guard.sh`) rejects assurance claims we
  don't make; the words are in `scripts/copy-guard-banned.txt` and the
  allowed phrases in `scripts/copy-guard-allowlist.txt`. It reads tracked
  files only, so `git add` new files before running it.
- Add a line under `## [Unreleased]` in `CHANGELOG.md`.

## Releasing (maintainer)

1. Set the new version in `packages/scanner/package.json`, then refresh the
   golden outputs that embed it: `node scripts/capture-golden-bytes.mjs`.
   Review the diff; only the version should change.
2. Rename `## [Unreleased]` in `CHANGELOG.md` to `## [X.Y.Z] - YYYY-MM-DD`
   and start a fresh `## [Unreleased]` above it. The release reads its notes
   from that section and refuses to publish without it.
3. Merge to `main`, then tag that commit and push the tag:
   `git tag vX.Y.Z && git push origin vX.Y.Z`. A tag on a commit that is not
   on `main` is refused.
   Pre-releases (`vX.Y.Z-rc.1`) publish under the npm `next` tag.

The `Release` workflow then builds, tests and packs the scanner in a job
with no publish credentials, and hands the tarball to a second job that
installs nothing and runs `scripts/release.sh`. That script publishes the
tarball to the public npm registry (`https://registry.npmjs.org/`, pinned
in `publishConfig` and on every npm call, whatever an `.npmrc` says), waits
for the registry, creates the GitHub Release, and moves the major tag (`v0`,
`v1`, ...) that the docs tell Action users to pin. Every step is safe to
re-run: if a run fails part-way, re-run it and it finishes what is missing.
Afterwards `scripts/release-e2e.sh` checks the published package end to end.

### First publish

npm trusted publishing (no token in the repo) is set up per package on
npmjs.com. Configure it with workflow `release.yml` and environment `npm`,
and allow direct `npm publish`. If npm does not let you add a trusted
publisher before the package exists, publish the first version once by hand
from `packages/scanner` (`npm publish`, with 2FA; `npm publish --dry-run`
first should say "Publishing to https://registry.npmjs.org/"), then add the
trusted publisher so later tags publish from CI.

### GitHub Marketplace

Listing the Action is a manual step: open `action.yml` on GitHub, choose
**Draft a release**, tick **Publish this Action to the GitHub Marketplace**,
pick a category, and select the release tag. The listing name comes from
`name:` in `action.yml`.
