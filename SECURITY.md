# Security Policy

## Reporting a vulnerability

Please report privately: open the **Security** tab of this repository and
choose **Report a vulnerability**. That opens a private advisory that only
the maintainer can see. Don't open a public issue for a vulnerability.

Include the affected part (scanner, site, GitHub Action or workflows), the
input file or steps that trigger the problem, and what you expected to
happen instead. Remove secrets from any config you share. The scanner
withholds secret values in its own output, but its reports still name your
servers and files, so read one before you attach it.

You can expect a first reply within a week.

## Supported versions

The project is pre-1.0. Fixes land on `main` and ship in the next release;
only the latest release gets security fixes.

| Version | Supported |
|---|---|
| latest release | yes |
| older releases | no |

## Scope

- `packages/scanner`: config parsing, client adapters, checks and report
  output. The scanner reads untrusted config files, and no secret value may
  reach any of its outputs.
- `packages/site`: the static site and its in-browser scanner.
- `action.yml` and the GitHub Actions workflows.

## What we do NOT claim

The scanner is static analysis only: it never probes, attacks, or tests
live systems. Reports about a *target* system belong to that system's owner,
not this project.
