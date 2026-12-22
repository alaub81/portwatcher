# Configuration reference

Copy the three env examples only for a new installation. Keep existing env files
on updates and restrict their permissions to the operator (`chmod 600`). Compose
reads `.env` for interpolation and supplies `PW_PORT`/`PW_TZ` explicitly so the
published port and application agree, including shell overrides.
`portwatcher.env` configures the app; `geoipupdate.env` configures downloads.

## Compose settings

`.env` supplies Compose interpolation; it is no longer passed wholesale to the
application container. Keep application settings in `portwatcher.env`;
`PW_PORT` and `PW_TZ` are passed explicitly by Compose.

| Variable | Compose default | Meaning |
| --- | --- | --- |
| `COMPOSE_FILE` | Example: `compose.yml` | Base file and optional overlays, separated by `:` on Linux/macOS or `;` on Windows. Explicit `-f` flags take precedence. |
| `PW_HEALTH_INTERVAL` | `5m` | Steady-state healthcheck interval for both services. |
| `PW_HEALTH_START_INTERVAL` | `5s` | Probe interval during startup grace periods. Requires Engine/Compose support for `start_interval`. |
| `PW_HEALTH_START_PERIOD` | `60s` | Portwatcher startup grace period. |
| `PW_GEOIP_HEALTH_START_PERIOD` | `30s` | GeoIP startup grace period. |
| `PW_LOG_MAX_SIZE` | `10m` | Per-file Docker json-file rotation size for both services. |
| `PW_LOG_MAX_FILE` | `3` | Maximum retained log files per service; positive integer as a string. |

Use `compose.yml:compose.dev.yml` for a local build. The base stack has no
automation labels. Do not select `compose.dev.yml` alone.

For host-specific overrides, copy `compose.local.yml.example` to
`compose.local.yml` without overwriting an existing local file. Append
`:compose.local.yml` last in `COMPOSE_FILE`, after the build overlay if used. For example:
`COMPOSE_FILE=compose.yml:compose.local.yml`.
The local file is ignored by Git; back it up separately. It is not loaded
automatically. The example adds `autoheal: "true"` and
`com.centurylinklabs.watchtower.enable: "true"` to both services for existing
external controllers; it starts no controllers. Edit or remove individual labels
in your local file to change participation. Use `docker compose config --quiet`
to validate the merged stack.

Healthcheck timeouts remain five seconds with three retries. Longer intervals
reduce probe overhead but delay unhealthy detection. Log rotation bounds retained
logs while continuing to write incoming log messages to disk.

## Parsing and credentials

Use one `KEY=value` assignment per line with comments on separate lines.
The application trims whitespace and strips text after `#` in ordinary env
values, including the direct SMTP password. Use `PW_SMTP_PASS_FILE` for passwords
containing `#` or secrets mounted from files; its contents are stripped only at
the ends. An unreadable secret file produces a warning and falls back to
`PW_SMTP_PASS`. A secret-file variable requires the file to be mounted into the
container; setting the variable alone does not create that mount.

Boolean false values are `0`, `false`, `no`, `off` (case-insensitive). Empty/missing
values use defaults. Invalid numeric values warn and fall back to defaults;
use sensible positive limits and ports from 1 through 65535. Application env is
read at startup except notification detail fields, which are read per event.
Restart/recreate the service to apply changes.

## Listener and time

| Variable | Application default | Meaning |
| --- | --- | --- |
| `PW_HOST` | `0.0.0.0` | IPv4 bind address; `::` selects an IPv6 listener. Validate mapped networking for your deployment. |
| `PW_PORT` | `5555` | Listener and Compose published TCP port; set in `.env`. |
| `PW_MAX_CONCURRENCY` | `200` | Maximum concurrent connection handlers. |
| `PW_BANNER` | Empty | Optional text sent after the probe read; no escape interpretation. |
| `PW_LOG_LEVEL` | `INFO` | Python logging level. |
| `PW_TZ` | `Europe/Berlin` | Local timestamps; invalid zones warn and fall back to UTC. |
| `PW_TS_INCLUDE_UTC` | `0` | Include an additional UTC timestamp in notifications. |

## Notifications

| Variable | Default | Meaning |
| --- | --- | --- |
| `PW_ENABLE_EMAIL`, `PW_ENABLE_PUSH` | `1`, `1` | Enable each channel. Configure real destinations or disable the unused channel. |
| `PW_SMTP_SERVER`, `PW_SMTP_USER`, `PW_SMTP_PASS` | Empty | SMTP host and optional login credentials. |
| `PW_SMTP_PORT`, `PW_SMTP_STARTTLS` | `587`, `1` | SMTP port and explicit STARTTLS; configure your SMTP service accordingly. |
| `PW_SMTP_PASS_FILE` | Unset | Read the SMTP password from a mounted secret file. |
| `PW_MAIL_FROM`, `PW_MAIL_TO` | Empty | Sender and recipient; SMTP host and both addresses are required for delivery. |
| `PW_NTFY_SERVER` | `https://ntfy.sh` | ntfy base URL. |
| `PW_NTFY_TOPIC` | Empty | Topic path; empty disables delivery even if push is enabled. |
| `PW_NTFY_PRIORITY`, `PW_NTFY_TAGS` | `5`, `rotating_light,shield` | ntfy metadata. |

SMTP here uses explicit STARTTLS, not implicit SMTPS on port 465. ntfy delivery
has no configured username/token headers in this implementation. A topic on a
public server must not be treated as confidential solely because its name is
unusual. Use a destination whose access policy fits your data. Channel failures
are logged independently; one failing channel does not prevent the other.
A failed delivery still consumes the shared per-IP cooldown.

## Ignore rules and rate limit

| Variable | Default | Meaning |
| --- | --- | --- |
| `PW_NOTIFY_IGNORE_LOOPBACK` | `1` | Suppress IPv4/IPv6 loopback notifications, including health probes. |
| `PW_NOTIFY_IGNORE_PRIVATES` | `0` | Suppress Python `ipaddress` private/link-local classifications. |
| `PW_NOTIFY_IGNORE_CIDRS` | Empty | Comma/space-separated ranges, including IPv6; invalid ranges are ignored. |
| `PW_LOG_IGNORE_SUPPRESSED` | `1` | Omit ignored sources from connection logs too. |
| `PW_RL_COOLDOWN_S` | `1800` | Shared per-IP notification cooldown. |
| `PW_RL_FORGET_S` | `86400` | Forget inactive IP state during periodic cleanup. |

Counters live in process memory and reset on restart. A later allowed event
reports how many connections were suppressed during the preceding cooldown.

## GeoIP and reverse DNS

| Variable | Default | Meaning |
| --- | --- | --- |
| `PW_GEOIP_CITY_DB`, `PW_GEOIP_ASN_DB` | Empty in app; examples use `/usr/share/GeoIP/GeoLite2-City.mmdb` and `/usr/share/GeoIP/GeoLite2-ASN.mmdb` | Offline database paths; readers reload when file modification times change. |
| `PW_IPAPI_ENABLE` | `0` | Optional online fallback; fills missing offline fields. |
| `PW_IPAPI_ENDPOINT` | `http://ip-api.com/json/` | Online fallback URL prefix. The default is unencrypted HTTP and discloses queried public IPs to that provider. |
| `PW_IPAPI_BUDGET_PER_MIN` | `40` | Online request budget per minute, in addition to result caching. |
| `PW_CACHE_SIZE` | `20000` | Online GeoIP cache capacity. |
| `PW_GEO_ALLOW_PRIVATE` | `0` | Test-only override allowing enrichment of non-public addresses. |
| `PW_RDNS_ENABLE`, `PW_RDNS_TIMEOUT` | `1`, `1.0` seconds | Reverse DNS lookup and timeout; failures produce an empty result. |

The default enrichment path uses offline databases. Reverse DNS may query the
configured system resolver. Enabling the online fallback changes which data
leaves the host; review that before enabling it. Public IP classification uses
Python's `ipaddress.is_global`.

The sidecar owns `GEOIPUPDATE_ACCOUNT_ID`, `GEOIPUPDATE_LICENSE_KEY`,
`GEOIPUPDATE_EDITION_IDS`, `GEOIPUPDATE_DB_DIR` and `GEOIPUPDATE_FREQUENCY`.
Use the supplied example for City/ASN editions, `/usr/share/GeoIP` and a 24-hour
refresh. The application does not run `geoipupdate` internally.

## Payload and protocol detection

| Variable | Default | Meaning |
| --- | --- | --- |
| `PW_CAPTURE_PAYLOAD` | `1` | Read a bounded initial client payload. |
| `PW_PROBE_MAX_BYTES`, `PW_PROBE_TIMEOUT_MS` | `2048`, `800` | Maximum bytes and read timeout. |
| `PW_PAYLOAD_IN_NOTIF` | `1` | Include the captured snippet in notifications. |
| `PW_PAYLOAD_MAX_CHARS` | `600` | Snippet limit before an explanatory truncation suffix. |
| `PW_PAYLOAD_MODE` | `auto` | `auto`, `text`, `hex` or `base64`; auto selects text or hex. |
| `PW_PAYLOAD_STRIP_CONTROL` | `1` | Replace control characters in displayed text while retaining line breaks/tabs. |
| `PW_TLS_JA3` | `0` | Optional JA3 metadata from a captured TLS ClientHello. |
| `PW_INCLUDE_CITY`, `PW_INCLUDE_COORDS`, `PW_LATLON_PRECISION` | `1`, `0`, `2` | Notification detail selection and approximate coordinate precision. |

Protocol detection is a best-effort interpretation of the first probe, not a
complete protocol session or a TLS endpoint. Portwatcher does not decrypt traffic.
Snippet truncation/control-character handling is not credential/header redaction.
Disable capture or notification snippets when they do not fit your data policy.

## Data, update and troubleshooting guides

See [Releases and updates](releases.md#updating-an-installation) for persistent
volumes, backups and rollback, [the README](../README.md#troubleshooting) for first
diagnostics and [Security](../SECURITY.md) for private vulnerability reporting.
