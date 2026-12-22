# Development and checks

Run commands from the checkout root unless stated otherwise. The scripts locate
the checkout themselves, so they also work when invoked from another directory.
They do not load local env files or use real notification/MaxMind credentials.

## Toolchain

Python 3.14 is declared in `.python-version` and matches the production image.
Create an isolated development environment; its packages are never copied into
the image:

```bash
python3.14 -m venv .lint-venv
.lint-venv/bin/python -m pip install -r tests/requirements-lint.txt
```

Install the exact external tool versions declared in `lint-tools.json`:

```bash
.lint-venv/bin/python -m tools.toolchain shellcheck hadolint actionlint
```

The installer verifies SHA-256 checksums of release assets and can reuse matching
installed tools. On macOS, provide the pinned Hadolint on PATH first because
upstream supplies no macOS release binary (a matching Homebrew binary works).
Executables go into `.lint-tools/bin/`; wrapper scripts prefer that directory and
`.lint-venv/bin/`. The linter fails on missing or mismatched tools. Python package
pins live in `tests/requirements-lint.txt`; external executable pins, release tags, asset filename templates and checksums
live in `lint-tools.json`; URLs are derived by the installer.

These are established project tool versions, not a promise to track the newest
upstream release. Update a pin together with its validation. Hadolint's DL3008
and DL3013 exceptions allow OS package refresh and the existing GeoIP dependency
range; they do not suppress other Dockerfile checks. Fully locked dependencies
are a separate reproducibility decision.

## Static and offline checks

```bash
tests/linter-check.sh
tests/test-check.sh
```

The read-only linter covers tracked and non-ignored untracked files, excluding
staged deletions. It checks UTF-8/LF/final newlines, merge markers, trailing
whitespace, JSON/YAML including duplicate keys, env examples, local Markdown
links/anchors, fenced YAML/JSON and shell syntax, ShellCheck, Hadolint, Actionlint,
Ruff static checks and Ruff formatting. External Markdown URLs are not fetched.
Git, POSIX sh and bash must be available in addition to the pinned tools.

The unittest suite uses fresh application modules, temporary data, fake DNS,
GeoIP, SMTP and HTTP responses. Outbound socket connects, SMTP and HTTP calls
are denied unless a test explicitly supplies a fake. It covers configuration,
secret files, ignore ranges, cooldown/concurrency, GeoIP fallback, rDNS failure
and timeout, notifications, handler error isolation, payload limits and protocol
classification. No Docker daemon, accounts or real databases are needed.
The Python lint packages are also required for validation-helper tests; missing
packages fail rather than skip tests.

To format Python deliberately (the check script never modifies files):

```bash
.lint-venv/bin/ruff check --fix .
.lint-venv/bin/ruff format .
```

## Container smoke tests and Compose parity

Start Docker Engine or Docker Desktop and install the Docker Compose plugin.
The default invocation validates both release architectures:

```bash
tests/smoke-check.sh
```

Builds may download the base image and runtime packages. Runtime tests have no
network access, no published host ports, no persistent volumes and no real
credentials. Temporary containers and test image tags are removed even on
failure. The ordinary Docker build cache is retained. An interrupted or forcibly
killed runner can leave containers whose names start with `portwatcher-smoke-`.

Each platform is built once, then tested with the default bind/port, a custom
IPv4 bind/port and IPv6 loopback. Tests require successful startup, Docker health
status, a TCP request/banner exchange, working packaged GeoIP dependency,
UID/GID 10001, zero effective capabilities, no privilege escalation, an
unwritable application directory and writable temporary storage. The Docker
engine must support IPv6 loopback in its network-isolated containers.

The packaged dependency check uses pip's offline, no-install dry run against the
image's own `/app/requirements.txt`, plus `pip check`; it does not hardcode a GeoIP2
major version. The real database probe uses the installed library through the
application's reader functions with the [MaxMind test fixtures](../tests/fixtures/maxmind/README.md).
It covers IPv4/IPv6 City and ASN fields, missing records/fields, reader caching,
mtime-based database reload and missing/corrupt-database isolation. It runs once
per image under the same network and filesystem restrictions as the listener
checks. Probe code and fixture data are supplied only to temporary test containers;
the databases are decoded into their writable temporary storage.
Native Linux runners are preferred; Docker Desktop/QEMU execution is acceptable
for smoke validation but does not measure native target performance.

The Compose check resolves copied templates using dummy examples in a temporary
directory. It verifies base/build/automation overlay combinations selected through `.env`,
equivalent runtime settings, tuning overrides, existing custom ports and a
shell port override. It never starts the Compose stack or reads operator env files.

Select a platform, or reuse an already built/loaded image without rebuilding:

```bash
tests/smoke-check.sh --platform linux/arm64
tests/smoke-check.sh --platform linux/amd64 --image portwatcher:test
```

A supplied image must match the one explicit platform. It is not deleted by the
script. Missing Docker, Compose, architecture/emulation support or readiness
fail the check. The startup budget is 60 seconds per container, Docker commands
have bounded timeouts, and each image build has a 15-minute timeout.

## CI and security

The CI workflow installs the pinned tools, runs these local entry points and
uses a tested change planner to select runtime jobs. Its `CI required` status
rejects failures and unexpected skips. See [CI planning and security
scans](security-scans.md) for Trivy reports, recurring checks, secret scans and
local scan commands. [Releases](releases.md) documents exact-commit approval,
digest publication, refresh and release notes. The separate
`tests/release-check.sh` exercises the real two-platform publication/reuse path
against an isolated local registry; it requires Docker host networking and Trivy.
