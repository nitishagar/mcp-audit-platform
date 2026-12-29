# Branch protection

The CI gate only protects `main` if the branch requires it. Apply this once
as an admin (or in the UI: Settings → Branches → Add rule):

```sh
gh api -X PUT repos/nitishagar/mcp-audit-platform/branches/main/protection \
  --input - <<'JSON'
{
  "required_status_checks": {"strict": true, "contexts": ["verify", "selftest", "action", "analyze"]},
  "enforce_admins": false,
  "required_pull_request_reviews": {"required_approving_review_count": 0},
  "restrictions": null,
  "allow_force_pushes": false,
  "allow_deletions": false
}
JSON
```

Each context is a job id that runs on every pull request:

| Context | Workflow |
|---|---|
| `verify` | `.github/workflows/ci.yml` |
| `selftest` | `.github/workflows/action-selftest.yml` (CLI against the built scanner) |
| `action` | `.github/workflows/action-selftest.yml` (`action.yml` run with `uses: ./`) |
| `analyze` | `.github/workflows/codeql.yml` |

A required check that never runs on pull requests blocks every merge, so a
new required context must come with a `pull_request` trigger. The test
suite checks this table against the workflows.
