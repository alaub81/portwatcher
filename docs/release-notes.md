When upgrading from a checkout using the previous repository layout:

- Compose uses `compose.yml` plus the optional `compose.dev.yml` build overlay.
  Replace `-f compose.dev.yml` with `-f compose.yml -f compose.dev.yml`, or set
  `COMPOSE_FILE=compose.yml:compose.dev.yml` in `.env`. The optional
  `compose.automation.yml` adds external Watchtower/Autoheal labels.
  Update explicit `-f` arguments, scripts and service units. Keep the existing
  checkout directory/Compose project name to preserve `geoip-db`.
- Keep existing env files and credentials; do not overwrite them with examples.
  New examples and the unset application-port fallback use 5555. Existing explicit
  ports remain supported. Direct image users relying on the former implicit 1417
  listener must set `PW_PORT=1417` or adjust their mapping to 5555.
- MaxMind downloads belong to the GeoIP updater sidecar. Remove obsolete
  `RUN_GEOIPUPDATE`/`GEOIPUPDATE_*` download settings from `portwatcher.env` and keep
  the actual download credentials in `geoipupdate.env`.
- Runtime and developer checks target Python 3.14. Both Linux amd64 and arm64 remain
  supported. No application data/schema migration is introduced by this repository
  standard migration; retain configuration and the database volume during updates.
- Manual release automation now accepts `release_tag` and `refresh` instead of
  `rebuild_tags`/`num_tags`. Releases and refreshs require successful default-branch
  CI for the exact selected commit. Historical tags without that evidence are blocked.

Compose now defaults to five-minute healthchecks with fast startup probes and
rotates logs for both services. The application mounts GeoIP databases read-only.
Merge the new optional tuning variables from `.env.example` into existing `.env`
files as needed. Move any application settings other than `PW_PORT`/`PW_TZ` from
`.env` to `portwatcher.env`; `.env` is now used only for Compose interpolation.
