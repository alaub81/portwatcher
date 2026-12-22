# GitHub configuration and rollout

The repository is `alaub81/portwatcher`, public, with default branch `main`.
This document separates settings observed on GitHub from files prepared locally.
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
| Existing Code Scanning | Trivy configured; GitHub reports an existing configuration error pending migrated CI rollout |
| Renovate App selection | Existing installation verified with this repository explicitly selected; no access expansion |
| Actions permissions | Read-only contents/packages default; workflow PR creation/approval disabled; external actions allowed; existing first-time-contributor workflow approval retained |
| Funding | Sponsorships enabled and verified after reload; `.github/FUNDING.yml` targets Buy Me a Coffee `alaub81`; button destination pending default-branch file rollout |

Dependency graph, private reporting, Dependabot alerts and Dependabot security
updates are enabled in [Advanced Security](https://github.com/alaub81/portwatcher/settings/security_analysis).
The final Dependabot activation was verified after the page finished reloading:
both switches remained on. Grouped security updates remain disabled; the local
Dependabot configuration owns the intended security-PR policy after rollout.

## Default-branch activation

The new repository files must reach `main` before GitHub can use their final
configuration: `renovate.json`, security-only `dependabot.yml`, `FUNDING.yml`,
private-reporting links and the migrated workflows. Until then, old workflows,
existing regular Dependabot PRs and absent funding UI are not evidence that the
local changes have been deployed. Do not copy only one native-tool manifest change
without its parser, extraction tests and installer updates.

After rollout, verify the Renovate Dependency Dashboard, first dependency PR,
`CI required` on a real ordinary/docs PR, architecture jobs, full scan artifacts,
private vulnerability-report entry, sponsor destination and the initial release
on an exact-commit-approved new tag. Native GitHub auto-merge need not be enabled
for the documented Renovate-owned merge path.

## Registry and workflow permissions

Public GHCR reads for Portwatcher/GeoIP updater and local Docker builds/scans were
exercised during this migration. Writing GHCR or creating a GitHub release was
not exercised against production. The release workflow logs in with job-scoped
`GITHUB_TOKEN` package permission; its successful first real publication must be
verified on GitHub. The local release integration test uses a disposable loopback
registry only.

Prefer read-only default Actions repository permissions; individual release and
SARIF jobs request only their necessary writes. Do not enable workflow PR approval
or add a personal token merely to make the new workflows pass.
