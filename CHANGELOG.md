# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versioning is
SemVer. Release tags live on GitHub Releases (see `.github/workflows/release.yml`).

## [Unreleased]

## [0.1.0] - 2026-12-29

### Added
- Real client-config adapters (Claude Desktop/Code, Cursor, VS Code, Windsurf) with
  original-file pointers; `--client` override; `--discover` multi-config mode.
- Checks re-derived from real fields: INV-01 launch pinning, AUTH-01 credential
  signals, AUTH-03 server-side coverage split, AUTH-04 TLS, PRIV-01 vendor
  annotations, PRIV-03 filesystem breadth, PRIV-04 container escapes.
- `--tools` tools/list import; ARG-03 aggregated schema-strictness check; ARG-02
  nested-description scanning.
- Bundled OSV advisory snapshot (`SUP-01`) with build-time refresh script.
- `INV-02` shadow/drift check for `--discover`.
- Print-ready HTML report (`--format html`, `mcp-audit report`) with executive
  summary, prioritized fix checklist, and methodology appendix.
- Composite GitHub Action (`action.yml`) with SARIF upload recipe.
- CI: `pnpm verify` gate, CodeQL, Dependabot, action selftest with SARIF upload
  on main; advisory-staleness warning.
- Action `suppress` input; the scanner summary in the job summary; a CI job
  that runs `action.yml` itself (`uses: ./`).
- Community files: CONTRIBUTING, Code of Conduct, PR template, issue
  forms for features and an issue-chooser security link.

### Changed
- Status semantics v2.0: `unassessable` split into input/coverage scope;
  `not_applicable` status; `--strict` flag; no vacuous passes (tool checks
  without schemas are coverage-unassessable, never pass).
- Scanner package prepared for npm publish as `mcp-audit-scanner`.
- SARIF: region, partialFingerprints, file-path artifactLocation, note level.
- `scan` accepts several config paths in one run; `--discover` pointers and
  `sources[].file` use stable source keys instead of absolute paths, so
  finding IDs survive checkout moves and path spellings.
- `--help` is generated from a single option table; every flag is validated
  per subcommand (`report --tools`, `--client` with `--discover`, and
  unknown flags exit 2).
- Secret-shape matching (redaction and SEC-02) no longer flags mid-word
  substrings such as the `sk-` in `task-runner-tool`; tokens after
  separators or percent-escapes still match.
- Action listed as "MCP Audit Scanner"; `version` defaults to the scanner
  version of the action's own release; `config` takes one path or glob per
  line; Node 22 comes from the action, not the caller's `.nvmrc`.
- Releases publish from `scripts/release.sh`: notes come from the CHANGELOG,
  re-runs finish a partial release without republishing, pre-releases go to
  the `next` npm tag, and the major tag (`v0`, `v1`) follows the newest
  stable release.
- `pnpm verify` runs on stock macOS bash; the copy guard also checks YAML.
- CodeQL also runs on pull requests; Dependabot groups its updates.

### Fixed
- The installed `mcp-audit` bin (symlink, npx, global) now runs instead of
  exiting 0 with no output.
- Piped stdout is delivered complete (previously truncated at 128 KiB);
  a closed reader keeps the run's exit code with no stack trace.
- `--fail-on` accepts only the four severities (prototype keys exited 0).
- Secret-shaped paths no longer leak through `--discover` output, SARIF
  artifact URIs, stderr, or `report` re-renders.
- The Action now fails the job on findings (`fail-on`, `strict`) instead of
  always exiting 0, uploads SARIF when `upload-sarif` is set, and reports
  "no result" (for example an unpublished version) as exit 2, never clean.
- The release end-to-end check reads both seeded configs, so INV-02 can
  fire; it read the same file twice before.

### Security
- The npm package ships the MIT LICENSE file.
- The Action installs the scanner with an empty npm prefix, so a scanned
  checkout's `.npmrc` or `node_modules` can't swap in another scanner, and
  pauses workflow commands while the scanner prints config text.
- Releases are refused for tags whose commit is not on `main`.
- MIT LICENSE added; redaction hardened across adapters, HTML report, and
  the report re-render trust boundary.
