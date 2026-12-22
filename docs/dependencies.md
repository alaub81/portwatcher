# Dependency updates

Renovate owns regular version/digest PRs. Dependabot owns alert-driven security
PRs for supported ecosystems; Renovate vulnerability-alert PRs are disabled so
the two bots do not compete. Docker OS-package findings still need the Trivy
assessment and release refresh path; do not assume Dependabot can generate a
security PR for every image CVE.

## Schedule and merge policy

`renovate.json` uses Europe/Berlin, Mondays from 00:00 until 06:00, a three-day
minimum release age and at most three open PRs. Stable dependencies do not move
to prereleases. Major updates remain manual and ungrouped. Other merges are also
manual except the explicit minor/patch allowlist for `ruff` and `PyYAML` in
`tests/requirements-lint.txt`.

Automerge is performed by Renovate through a normal PR merge, with
`platformAutomerge=false` and `ignoreTests=false`. It waits for successful checks
and rebases allowlisted PRs when behind the base branch so the tested state is
current. Native GitHub auto-merge and branch protection are not prerequisites for
this path. No rule skips failed CI or enables test-free merges. GitHub Actions,
application/runtime packages, container images and native binaries are not on
the automerge allowlist.

Security PRs are not held until Monday or given Renovate's three-day delay.
Dependabot's `open-pull-requests-limit: 0` disables its regular version PRs, not
its supported security PRs. Alerts/security updates must also be enabled in
GitHub settings. Existing bot PRs from before the transition require review;
configuration does not retroactively close or deduplicate them.

## What is extracted

- GitHub Actions (including existing commit-SHA pins) and runner labels.
- Production/development Compose references and the Python Dockerfile.
- Runtime GeoIP requirements and the separate Python check requirements.
- `.python-version`, grouped with the Python image when both need a runtime update.
- Every native platform asset in `lint-tools.json`, including Trivy and Gitleaks.
- The isolated registry fixture in `tests/release_smoke.py` and the Renovate
  validator image version in `.renovate-version`.

The repository's own `ghcr.io/alaub81/portwatcher` Compose reference is excluded:
it follows this repository's release process, not a bot-generated self-update.
Only the integration-registry image is configured for digest pinning. Python
uses its readable Docker version tag without a digest. The GeoIP updater stays
on the readable `latest` tag in both Compose files; an operator may select a
readable version tag instead. Renovate must not pin either Python or GeoIP updater
to a digest. Digest/major/runtime changes remain reviewable PRs. Ubuntu runner updates
are constrained to the current 24.04 profile until the pinned Actionlint and CI
compatibility are reviewed. Supercronic is not used by Portwatcher, so it needs
no artificial dependency rule here.

## Native tools and checksums

Each tool declares its GitHub repository, arguments and per-platform release tag,
SHA-256 and filename template. The recursive custom manager uses Renovate's
`github-release-attachments` datasource to update the tag and matching asset
checksum together. Download URLs are derived from that single data source.

All assets for one tool must use the same release tag. The installer and linter
reject partial platform updates, malformed filenames and invalid checksums before
installing. The existing pinned versions are preserved by the schema migration;
this is not an implicit native-tool upgrade. If a release changes asset names or
platform support, update the templates and review it manually.

Do not change only a tool's expected version or reuse an old asset checksum for a
new release. A runtime Python minor update must also account for Ruff's target
version and user/developer documentation before merging.

## Validation

```bash
tests/linter-check.sh
tests/test-check.sh
tests/renovate-check.sh
```

The first two entry points include JSON/YAML checks, policy regressions and native
asset extraction checks. The final script uses the official Renovate image pinned
in `.renovate-version`, runs its strict validator and verifies real dependency
extraction, including all 18 native asset records. It creates a temporary Git
snapshot containing both tracked and new non-ignored files so an uncommitted
configuration cannot be accidentally omitted. It does not modify the original
Git index/history, pass GitHub credentials or give the container network access.
Docker may download the official tool image before the offline run if uncached.

CI runs that same validator when Renovate/tool declarations or their validation
helpers change, and on an unavailable diff. Normal documentation-only changes
still avoid application image builds. A successful extraction is not proof of
hosted-app access or a successful future dependency lookup/update; verify the
Dependency Dashboard and first real bot PR after rollout.

## External setup

The Renovate App must already have this repository selected, or be granted access
by its owner. GitHub's installed-app list is authoritative; the Codex connector's
repository access does not prove Renovate access. Use [GitHub configuration](github-settings.md)
for the observed settings and remaining activation checks.

References: [Renovate automerge](https://docs.renovatebot.com/key-concepts/automerge/),
[attachment datasource](https://docs.renovatebot.com/modules/datasource/github-release-attachments/),
and [Dependabot version-PR limits](https://docs.github.com/en/code-security/dependabot/working-with-dependabot/dependabot-options-reference#open-pull-requests-limit).
