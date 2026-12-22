# GitHub configuration and rollout

The repository is `alaub81/portwatcher`, public, with default branch `main`.
This document records observed GitHub settings and deployed workflow evidence.
Local code cannot establish an installed app's access or prove a successful
workflow publication. Branch protection, required reviews/checks, PR requirements
and force-push/delete restrictions remain deferred by the shared standard.

## Inspection record

Inspected on 2026-12-21/22 using repository metadata and the authenticated GitHub UI.
The repository metadata grants the connected owner administration access, but
the GitHub connector does not expose administrative setting writes.

| Item | Observed state / action |
| --- | --- |
| Visibility/default branch | Public / `main` |
| GitHub native auto-merge | Disabled; Renovate uses its own checked PR merge path instead |
| Private vulnerability reporting | Enabled and saved during this migration |
| Dependency graph | Enabled; saved state verified after page reload |
| Dependabot alerts/security updates | Both enabled; persisted state verified after a complete page reload |
| Secret scanning and push protection | Already enabled; retained |
| Existing Code Scanning | New CI/release SARIF uploads succeeded; a legacy Trivy configuration error was observed separately and still needs review |
| Renovate App selection | Existing installation verified with this repository explicitly selected; no access expansion |
| Actions permissions | Read-only contents/packages default; workflow PR creation/approval disabled; external actions allowed; existing first-time-contributor workflow approval retained |
| Funding | Sponsorships enabled; visible sponsor entry and Buy Me a Coffee `alaub81` destination verified after rollout |

Dependency graph, private reporting, Dependabot alerts and Dependabot security
updates are enabled in [Advanced Security](https://github.com/alaub81/portwatcher/settings/security_analysis).
The final Dependabot activation was verified after the page finished reloading:
both switches remained on. Grouped security updates remain disabled; the deployed
Dependabot configuration owns the intended security-PR policy.

## Default-branch activation

The migration files are deployed on `main`. The [push CI](https://github.com/alaub81/portwatcher/actions/runs/50997745521)
passed with both architectures, scan artifacts and SARIF uploads. The
[Dependency Dashboard](https://github.com/alaub81/portwatcher/issues/16), bot update
PRs and visible funding entry confirm activation. Native GitHub auto-merge is not
needed for the configured Renovate-owned merge path.

Production release and refresh checks are recorded in the [v1.0.3 verification](release-verification-v1.0.3.md).
Separate ordinary/docs PR-path checks, the standalone Security run, old bot PR
review and the legacy Code Scanning configuration remain audit follow-up work.

## Registry and workflow permissions

Public GHCR reads, authenticated GHCR publication with job-scoped `GITHUB_TOKEN`,
GitHub Release creation and package refresh were verified in production for
`v1.0.3`. Both platform digests and all four aliases matched checked publication
receipts. See the [verification record](release-verification-v1.0.3.md) for run
links and initial/refreshed digests. No personal token or expanded repository
Actions permissions were needed.

Prefer read-only default Actions repository permissions; individual release and
SARIF jobs request only their necessary writes. Do not enable workflow PR approval
or add a personal token merely to make the new workflows pass.
