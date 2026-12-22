# CI planning and security scans

## CI decisions

`.github/workflows/ci.yml` runs for branch pushes and pull requests. The planner
`tools/ci_plan.py` compares the event's base and exact checked-out commit. Missing,
zero, unavailable or invalid revisions select the complete check path. Rename
tracking is disabled for this diff so deleted build inputs cannot disappear into
a documentation-only rename. Native runners cover Linux amd64 and arm64.

| Changes | Static/docs | Offline tests | Build, smoke and scan |
| --- | --- | --- | --- |
| Root README, security policy, license, docs, issue/PR templates, funding | Yes | No | No |
| Known lint/tool manifests and bot configuration | Yes | Yes | No |
| Image inputs, Compose/env, runtime tests, shared code, workflows or planner | Yes | Yes | Both architectures |
| Unknown files or unavailable diff | Yes | Yes | Both architectures |

Every file under the image context, including Markdown and `.dockerignore`, is a
build input. Changes to `.gitignore` also force the full path. The current single
image needs no Dockerfile COPY inference. An empty diff has no runtime matrix.

Static checks and tests use the same local scripts described in
[Development and checks](development.md). CI installs exact native versions from
`lint-tools.json` using `python3 -m tools.toolchain`; downloads are checksum-verified.
Matching installed binaries may be reused. Runtime images are built once per
platform, smoke-tested with `--image`, then scanned from Docker's local store.
They are not rebuilt for scanning. The GeoIP sidecar reference comes from Compose
and is separately scanned on both platforms. A smoke-test failure does not hide
available scan evidence. Matrix failures do not cancel the other architecture.

`CI required` runs with `always()` and rejects failed/cancelled checks, failed
planning, malformed outputs, incomplete architecture matrices and unexpected job
skips. Documentation changes still receive this status and a secret scan. Older
CI runs on the same branch/PR may be cancelled; a cancelled run is never a release
approval. Workflows set explicit timeouts, disable persisted checkout credentials
and give write permission only to jobs that upload Code Scanning results.

## Vulnerability policy

The [HIGH assessment from 2026-12-22](security-high-assessment-2026-12-22.md)
records the published-image findings, available fixes, runtime exposure and
temporary retention reasons. It is an assessment snapshot, not an approved
exception list.

`tools/scan-images.sh` is the shared entry point. Install the pinned scanner first:

```bash
.lint-venv/bin/python -m tools.toolchain trivy
```

A local image and a published image can be checked as follows. Reports go into
the ignored `reports/` directory, not into the image build context:

```bash
tools/scan-images.sh reports/trivy portwatcher=portwatcher:test --platform linux/amd64
tools/scan-images.sh reports/trivy geoipupdate=ghcr.io/maxmind/geoipupdate:latest --platform linux/arm64 --source remote
```

A single full vulnerability scan per image/platform generates the original JSON.
SARIF and log/gate output are derived with `trivy convert`. Raw JSON and SARIF
include every severity, unfixed findings and gate-exempted findings. Every HIGH
finding is printed with exit code zero, regardless of layer or fix availability.
Only fixable CRITICAL findings block: status `fixed`, or absent status with a
nonempty `FixedVersion`. A separate gate copy contains those findings, minus
approved exceptions, and is converted with severity CRITICAL and exit code one.
The original JSON is never filtered or rewritten. Scanned image metadata must
match the requested Linux architecture. Technical scan/database,
malformed-report or conversion failures fail the job.

This split follows the standard and Trivy's documented
[conversion](https://trivy.dev/docs/latest/references/configuration/cli/trivy_convert/)
and [filtering](https://trivy.dev/docs/latest/configuration/filtering/) interfaces.
The gate's prefiltered JSON supplies the equivalent of `ignore-unfixed`; convert
has no `--ignore-unfixed` switch. Empty or stale reports never count as a pass.

`.trivy-exceptions.json` starts empty. No vulnerability exception was introduced
by this migration. An approved exception requires exact `image`, `id`, `package`
and installed `version`, a `reason`, `approved_by`, and an ISO `expires` date.
An optional `path` matches Trivy's exact `PkgPath`. Expired, wildcard and incomplete
entries fail validation. Exceptions affect only the gate, never HIGH output or
full evidence; adding one requires explicit maintainer review.

Report filenames and SARIF categories distinguish context, image and platform.
CI and Security upload available JSON/gate JSON/SARIF even after gate failure,
with seven days of Actions artifact retention. These uploads are mandatory when
reports exist. SARIF is additionally sent to GitHub Code Scanning for trusted
public default-branch pushes and public Security runs. Fork/PR runs use artifacts
and do not need Code Scanning writes. Optional Code Scanning upload errors remain
visible but do not discard evidence or override a failed scan/gate; artifacts
remain the fallback when the feature or permission is unavailable.

## Recurring scans and secrets

`.github/workflows/security.yml` scans the configured published Portwatcher and
GeoIP sidecar images every Wednesday at 03:00 UTC, on both architectures with a
current Trivy database. It scans the complete committed secret history on the
first day of each month at 04:00 UTC. Manual dispatch runs both checks. Scheduled
runs execute the default-branch workflow; private GHCR pulls are not configured.

CI scans changed commits with Gitleaks, falling back to full history when the
base cannot be verified. Output is redacted, inline `gitleaks:allow` comments are
not honored, and findings/technical failures fail the check. Secret-bearing raw
reports are deliberately not uploaded. The shared local entry points are:

```bash
.lint-venv/bin/python -m tools.toolchain gitleaks
tools/secret-check.sh --full
```

Without `--full`, `BASE_SHA` and `HEAD_SHA` select a committed range. Local
uncommitted files are not part of this history check. Full history requires a
non-shallow checkout; CI and the monthly job fetch it completely. Run ordinary
linters before committing and keep local env files ignored.

## Migration boundary and GitHub verification

CI and Security use this policy, and the [release workflow](releases.md) now uses
the same gate with exact-commit CI approval, checked digest publication/reuse,
protected aliases, package refresh and release notes. Security scans alone do
not publish images or update running installations.

After these changes reach GitHub, verify native runner availability, real PR and
documentation-only paths, `CI required`, seven-day report artifacts, Code Scanning
availability and scheduled/manual Security runs. Local tests cannot prove these
GitHub-side settings. Branch protection and mandatory GitHub checks remain
explicitly deferred by the shared standard; this step does not configure them.
