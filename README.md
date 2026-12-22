# Portwatcher

Portwatcher is a lightweight Python/asyncio TCP watcher for Docker. It records
inbound connections and sends email or ntfy alerts with source IP, destination
port and optional GeoIP, reverse DNS and initial-payload details.

## Features

- Configurable IPv4/IPv6 TCP listener and optional response banner.
- Independently enabled SMTP email and ntfy push notifications, with subjects such
  as `DE Heidelberg 78.43.247.28` when location data is available.
- Offline MaxMind GeoLite2 City/ASN enrichment; a sidecar refreshes the shared databases.
- Optional online GeoIP fallback, reverse DNS with timeout, and approximate coordinates.
- Shared per-IP cooldown with suppressed-event counts, plus loopback/private/CIDR ignore rules.
- Bounded payload snippets in text, hex or base64; best-effort HTTP, TLS ClientHello,
  SSH, VNC, RDP and Redis-like detection. Optional JA3 parsing is available.
- Timezone-aware timestamps, optional UTC, and non-root/read-only application operation.
- Linux amd64 and arm64 images on GHCR.

## Requirements and compatibility

Use Docker Engine or Docker Desktop with Docker Compose v2 or later. These are
Linux images, including on Docker Desktop; 32-bit ARM, native macOS services and
Windows containers are not supported targets. The example stack needs MaxMind
GeoLite2 account/license credentials and outbound access for database updates.
Configure at least one notification destination. Development checks use Python 3.14.

Portwatcher observes connections; it is not a firewall or an authenticated service
endpoint. Expose only the intended TCP port. Payloads, IP addresses and location
metadata can appear in notifications. See [Security](SECURITY.md) and the
[configuration reference](docs/configuration.md) before enabling optional data flows.

## Quick start

For a new installation, clone the repository and create local configuration from
the examples. The copied files hold your settings and credentials; do not commit them.

```bash
git clone https://github.com/alaub81/portwatcher.git
cd portwatcher
cp .env.example .env
cp portwatcher.env.example portwatcher.env
cp geoipupdate.env.example geoipupdate.env
chmod 600 .env portwatcher.env geoipupdate.env
```

Edit `.env` to select the port/timezone (defaults: `5555`, `Europe/Berlin`),
healthcheck/log settings and optional Compose overlays. In
`geoipupdate.env`, replace the MaxMind account and license-key placeholders; keep
both `GeoLite2-City` and `GeoLite2-ASN` editions so the example healthcheck can pass.
The sidecar stores them in the named `geoip-db` volume, mounted at `/usr/share/GeoIP`.

For an SMTP-only start, configure these entries in `portwatcher.env`, replacing all
placeholders with your service's values. STARTTLS on port 587 is enabled; this
client does not use implicit SMTPS on port 465. Disable an unused channel explicitly.

```dotenv
PW_ENABLE_EMAIL=1
PW_ENABLE_PUSH=0
PW_SMTP_SERVER=smtp.example.invalid
PW_SMTP_PORT=587
PW_SMTP_STARTTLS=1
PW_SMTP_USER=REPLACE_WITH_SMTP_USERNAME
PW_SMTP_PASS=REPLACE_WITH_SMTP_PASSWORD
PW_MAIL_FROM=watcher@example.invalid
PW_MAIL_TO=operator@example.invalid
```

An ntfy-only alternative is described under [Advanced use](#advanced-use). Once
configuration is complete, start the published images:

```bash
docker compose pull
docker compose up -d
docker compose ps
docker compose logs --tail 50 portwatcher
```

Expect both services to become healthy after the initial database download and a
`portwatcher listening on` log with the configured port. Missing/invalid MaxMind
credentials prevent the stack from passing its initial database readiness check.
A container-local connection confirms the listener without sending an alert,
because loopback is ignored by default:

```bash
docker compose exec -T portwatcher python3 -c 'import os,socket; s=socket.create_connection(("127.0.0.1",int(os.environ["PW_PORT"])),timeout=2); s.close(); print("TCP listener reachable")'
```

For a real notification check, connect from another controlled machine whose
source is not ignored, using the published host/port. For example, with netcat:

```bash
printf 'GET /portwatcher-check HTTP/1.1\r\nHost: example.invalid\r\n\r\n' | nc -w 2 YOUR_SERVER 5555
```

Expect an alert in your configured channel with the peer IP, `Local destination
port` and HTTP details. A repeated test from the same IP may be suppressed by the
cooldown. For an existing installation, use [Updates and data](#updates-and-data)
and keep your current env files/project name instead of copying examples over them.

## Build and run locally

From the checkout root, reuse the three configured env files above. Set
`COMPOSE_FILE=compose.yml:compose.dev.yml` in `.env` to build locally with the
base stack settings, then run `docker compose up -d --build`. Alternatively,
select both files explicitly:

```bash
docker compose -f compose.yml -f compose.dev.yml up -d --build
docker compose -f compose.yml -f compose.dev.yml ps
docker compose -f compose.yml -f compose.dev.yml logs --tail 50 portwatcher
```

Expect the same healthy services and listening log as the published-image path.
Stop the active stack before switching between published and local images, keeping
the same project name to reuse `geoip-db`. For an image-only build:

```bash
docker build -t portwatcher:dev resources/portwatcher
```

The Dockerfile uses `python:3.14-slim`, installs GeoIP support with pip from
`resources/portwatcher/requirements.txt`, and builds only from
`resources/portwatcher/`. Repository tooling and operator configuration stay outside
that image context. Historical root-level builds have an explicitly tested release fallback.

## Compose overlays and resource use

The base stack probes both services every five minutes, with probes every five
seconds during startup (30 seconds for GeoIP, 60 seconds for Portwatcher).
This reduces steady-state probe frequency from 120 to 12 per hour for Portwatcher
and from 60 to 12 for GeoIP. Three failed probes can take roughly 15 minutes to
mark a running container unhealthy. Startup grace periods do not cap database
download time. Use Docker Engine and Compose versions that support
`healthcheck.start_interval`.

Both services rotate Docker `json-file` logs at 10 MB with three files each.
Rotation bounds retained logs; it does not eliminate disk writes. Portwatcher
keeps its read-only root filesystem, RAM-backed `/tmp`, unprivileged user and
restricted capabilities; its GeoIP volume is now mounted read-only too.
The updater retains write access and checks for database updates every 24 hours
as configured in `geoipupdate.env`.

Select optional overlays using one `COMPOSE_FILE` assignment in `.env`:

| Setup | `COMPOSE_FILE` value (Linux/macOS) |
| --- | --- |
| Published images | `compose.yml` |
| Local build | `compose.yml:compose.dev.yml` |
| External automation labels | `compose.yml:compose.local.yml` |
| Local build with labels | `compose.yml:compose.dev.yml:compose.local.yml` |

On Windows, use semicolons as the separator. Explicit `-f` options override this
selection. After editing `.env`, use `docker compose config --quiet` to validate
and `docker compose up -d` to apply changes (add `--build` for local builds).
Keep the same project name to reuse the existing database volume.

For host-specific settings, copy
[`compose.local.yml.example`](compose.local.yml.example) to `compose.local.yml`:

```bash
cp compose.local.yml.example compose.local.yml
```

Keep an existing local file instead of overwriting it. Add your overrides there
and append `:compose.local.yml` as the last entry in `.env`, for example:

```dotenv
COMPOSE_FILE=compose.yml:compose.local.yml
```

`compose.local.yml` is ignored by Git and must be backed up separately. It is
loaded only when selected in `COMPOSE_FILE` or with `-f`. Validate changes with
`docker compose config --quiet` before applying them with `docker compose up -d`.

The local example adds Watchtower and Autoheal labels to both services.
It requires your existing external controllers; it does not start them.
Remove individual labels or set them to `"false"` in your local file to exclude
a service from the corresponding controller.
A Docker healthcheck alone does not restart unhealthy containers.
See [Compose configuration](docs/configuration.md#compose-settings) for tuning.

## Advanced use

### ntfy and channel selection

To use ntfy instead of email, change these entries in `portwatcher.env`:

```dotenv
PW_ENABLE_EMAIL=0
PW_ENABLE_PUSH=1
PW_NTFY_SERVER=https://ntfy.sh
PW_NTFY_TOPIC=REPLACE_WITH_YOUR_TOPIC
PW_NTFY_PRIORITY=5
PW_NTFY_TAGS=rotating_light,shield
```

Choose a topic/server whose access policy fits your data. HTTPS encrypts delivery,
but an unusual topic name is not access control; this client has no configured
ntfy username/token header. For authenticated delivery use the SMTP path or an
appropriately restricted ntfy deployment. Recreate Portwatcher after changes and
repeat the remote connection check; expect a push. Both channels may be enabled.

### Ignore rules, cooldown and health probes

Loopback probes are muted by default with `PW_NOTIFY_IGNORE_LOOPBACK=1` and
`PW_LOG_IGNORE_SUPPRESSED=1`. Optional private-network and custom-range rules:

```dotenv
PW_NOTIFY_IGNORE_PRIVATES=1
PW_NOTIFY_IGNORE_CIDRS=172.24.0.0/16,2001:db8::/32
PW_RL_COOLDOWN_S=1800
PW_RL_FORGET_S=86400
```

Only enable private-network suppression if you intend to mute LAN clients too.
For a notification check, use a source outside the ignored ranges. Subsequent
allowed alerts include suppressed-event counts; process restarts reset this memory.

### Payload, protocol and location details

Defaults capture at most 2048 initial bytes for up to 800 ms and include a snippet
limited to 600 characters plus a truncation suffix. `PW_PAYLOAD_MODE` accepts
`auto`, `text`, `hex` or `base64`; control-character filtering is enabled. To keep
protocol detection while omitting raw snippets, set `PW_PAYLOAD_IN_NOTIF=0`.
To skip the probe and its classification entirely, set `PW_CAPTURE_PAYLOAD=0`.
Confirm the expected fields are absent/present in the next allowed notification.

HTTP details include request/host/user-agent; TLS metadata can include SNI/ALPN
when parsed. `PW_TLS_JA3=1` enables optional JA3 parsing; it does not add a JA3
line to the current notification body. Detection is best effort, not a complete
session or TLS endpoint. Portwatcher does not decrypt traffic, and snippet limits
do not redact headers or credentials.

GeoIP uses offline databases by default. Reverse DNS is enabled with a one-second
timeout. Optional settings include `PW_INCLUDE_CITY=1`, `PW_INCLUDE_COORDS=1`,
`PW_LATLON_PRECISION=2` and `PW_TS_INCLUDE_UTC=1`. `PW_IPAPI_ENABLE=1` enables an
online fallback for missing fields, subject to caching and a request budget.
Its default endpoint is HTTP; review the [data-flow details](docs/configuration.md#geoip-and-reverse-dns)
before opting in. Check an allowed public-source notification for the chosen fields.

## Configuration and operation

The complete [configuration reference](docs/configuration.md) covers defaults,
SMTP secrets, ntfy, GeoIP/rDNS, cache, rate limit, timestamps and payload options.
All three local env files are ignored; examples remain tracked. Put `PW_PORT` and
`PW_TZ` in `.env`, application settings in `portwatcher.env`, and MaxMind download
settings in `geoipupdate.env`. Use comments on separate lines.

`PW_SMTP_PASS_FILE` can read a mounted Docker secret; configure the corresponding
mount as well as the variable. Use it for passwords containing `#`, which ordinary
env parsing treats as a comment delimiter. The application runs as UID/GID 10001
with a read-only root filesystem, `/tmp` tmpfs, no capabilities and no privilege
escalation. Healthchecks connect to the configured listener.

Use `docker compose stop` to stop without deleting containers/data, and
`docker compose up -d` to start again. `docker compose down` removes the stack's
containers/network while preserving named volumes unless `-v` is supplied.

## Updates and data

Back up restricted env files, record the Compose project name and deployed image
digest, and review [migration notes](docs/release-notes.md). Keep your existing
`geoip-db` volume and credentials; do not use `down -v` during an update.

```bash
docker compose pull
docker compose up -d
docker compose ps
docker compose logs --tail 50 portwatcher
```

Expect healthy services and the listener confirmation. Publication does not update
running containers automatically. See [updates, backup and rollback](docs/releases.md#updating-an-installation)
for the full procedure and [the repository profile](docs/standard-v1.md) for renamed
Compose files and port compatibility.

## Development and checks

Set up Python 3.14 and the pinned tools in [Development and checks](docs/development.md),
then run the same entry points used by CI:

```bash
tests/linter-check.sh
tests/test-check.sh
tests/smoke-check.sh
```

Behavior tests run offline with fakes. Smoke tests require Docker and cover both
Linux architectures. [CI and security scans](docs/security-scans.md) explains the
change planner, `CI required`, complete Trivy evidence, weekly published-image
checks and monthly secret-history checks. HIGH findings are reported; fixable
CRITICAL findings block the shared gate.

[Releases](docs/releases.md) require exact-commit default-branch CI, test and scan
both variants, publish the checked digests, protect aliases and generate notes.
Tuesday refreshs rebuild only the numerically latest stable release. Workflow
permissions are declared per job. [Dependency updates](docs/dependencies.md) explains
Renovate, Dependabot and the limited automerge allowlist.

## Help and security

### Troubleshooting

- **Stack waiting for GeoIP:** check `docker compose logs geoipupdate`, credentials,
  both City/ASN editions and the shared volume. Initial downloads need network access.
- **Empty location fields:** check database paths and a public source; unknown or
  private addresses may have no GeoIP/rDNS data.
- **Missing notifications:** check channel flags/destinations, ignore rules and
  cooldown. Loopback health checks deliberately produce no notification.
- **`ModuleNotFoundError: geoip2`:** rebuild with the runtime requirements file.
- **Timezone or UTC suffix:** configure `PW_TZ`/`PW_TS_INCLUDE_UTC` and recreate the service.
- **Buildx cache driver errors:** use the `docker-container` Buildx driver as in CI.

Open a [bug report](https://github.com/alaub81/portwatcher/issues/new?template=bug_report.md)
with the image tag/digest, architecture, Docker/Compose versions, reproduction and
anonymized logs. Remove credentials, IP addresses and captured client data first.
Report vulnerabilities through the private route in [SECURITY.md](SECURITY.md).

## Guides

See the [documentation index](docs/README.md) for configuration, operations,
development, dependency updates, release policy and GitHub rollout status.

## Support this project

If Portwatcher is useful to you, you can optionally
[buy me a coffee](https://www.buymeacoffee.com/alaub81). Contributions are voluntary.

## License and credits

Portwatcher is available under the [MIT License](LICENSE), copyright Andreas Laub.
It uses Python/asyncio and the GeoIP2 library. GeoLite2 data/download services are
provided by MaxMind under their applicable terms; ntfy is a separate notification
service. This project is independent of MaxMind and ntfy.
