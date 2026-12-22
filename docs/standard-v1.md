# Repository Standard v1 profile

Portwatcher uses the single-image, Python application and Compose profiles.
The production image is `ghcr.io/alaub81/portwatcher`; supported release platforms
are `linux/amd64` and `linux/arm64`. Both have local runtime smoke validation and scanning; CI repeats these checks
on the corresponding architecture runners. The GeoIP updater is a separately
consumed service image, not an image built by this repository.

## Build and dependencies

All production image inputs live in `resources/portwatcher/`, which is also the
Docker build context. Python 3.14 is the runtime and CI test version.
`resources/portwatcher/requirements.txt` declares the existing supported GeoIP
runtime dependency range. This is a version constraint, not a reproducible lock;
transitive packages are resolved during the build. No dependency upgrade is
intended by extracting the requirement from the Dockerfile.

Development and lint dependencies stay outside the production context.
`tests/requirements-lint.txt` pins Python tooling and `lint-tools.json` pins
external linters. See [Development and checks](development.md) for setup and
`tests/linter-check.sh`, `tests/test-check.sh` and `tests/smoke-check.sh`.

## Configuration and operation

`compose.yml` runs published images. `compose.dev.yml` is a complete standalone
configuration for a local build, not an override. Runtime settings are equivalent
apart from image/build selection. Both use the same `geoip-db` volume and service
names. Do not run them concurrently on the same host port.

- `.env` owns `PW_PORT` and `PW_TZ`. The consistent default port is 5555 and the
  default timezone is Europe/Berlin. Compose explicitly supplies both application
  values to keep the listener and published port aligned, including shell overrides.
- `portwatcher.env` configures the listener, notifications and enrichment.
- `geoipupdate.env` owns MaxMind credentials and download settings. The sidecar
  writes the shared database volume; the application only reads it.
- All three local env files remain ignored. Restrict their permissions to the
  operator (`chmod 600`). Notification credentials and MaxMind access must be
  configured before using the example stack.
- The application runs as UID/GID 10001, with a read-only root filesystem,
  `/tmp` tmpfs, no capabilities and no privilege escalation. The healthcheck
  connects to the configured bind address (loopback for wildcard addresses).

## Migration from the previous filenames

The previous `docker-compose.yml` and `docker-compose.dev.yml` are now
`compose.yml` and `compose.dev.yml`. Update scripts, service units and explicit
`-f` arguments. Plain `docker compose` selects `compose.yml` automatically.
Keep the same checkout directory and Compose project name (`-p` or
`COMPOSE_PROJECT_NAME`, if used) to retain the existing named volume. Do not use
`down -v` during this migration.

Keep existing env files and credentials instead of copying examples over them.
Existing explicit ports, including 1444 or 1417, continue to work. Only new
examples and the application's previously inconsistent unset-port fallback now
use 5555. Direct image users relying on the old implicit application port 1417
must explicitly set `PW_PORT=1417` or migrate their port mapping to 5555.
Remove obsolete `RUN_GEOIPUPDATE` and `GEOIPUPDATE_*` settings from
`portwatcher.env`; keep actual download configuration in `geoipupdate.env`.

## Implementation and rollout status

Steps 1 through 5 are implemented locally. Static checks, offline behavior tests,
Compose parity and per-platform container smoke tests are available. CI uses
these entry points, change planning, `CI required` and the CRITICAL-only Trivy
gate with complete reports; separate Security jobs provide recurring image and
secret-history scans. See [CI and security](security-scans.md).
Release automation adds exact-commit CI approval, checked digest publication/reuse,
latest-stable package refresh and release notes; see [Releases](releases.md).
A disposable local registry exercised publication and digest reuse for both
release architectures; it did not publish production images or a GitHub release.

[Dependency updates](dependencies.md) describes Renovate ownership, security-only
Dependabot PRs, native asset checksums and the narrowly scoped development-tool
merge allowlist. The English README, configuration and operator/developer guides,
security policy, contribution templates and funding declaration are prepared.
The documentation retains TCP/TLS listener operation, SMTP/ntfy notifications,
payload controls, ignore/cooldown behavior, local GeoIP and online fallback,
healthchecks, deployment, upgrades and troubleshooting.

The migration is not yet a deployed v1-conformant state: files must reach `main`,
and the hosted CI/dependency/release paths need their first real verification.
Renovate repository access, existing Actions permissions, secret/push protection,
private reporting, dependency graph, Dependabot alerts/security updates and
sponsorship display were checked in the
GitHub UI. See the [GitHub configuration record](github-settings.md) for precise
observations and activation tasks. Current scan findings and the existing remote
Trivy configuration error must be reassessed after workflow rollout.

Branch protection, mandatory GitHub checks, PR requirements and force-push/delete
restrictions remain deferred by the shared standard. Workflow-level checks and
release approval are implemented independently of that deferral.
