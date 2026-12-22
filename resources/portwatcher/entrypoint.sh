#!/bin/sh
set -eu

# The sidecar supplies MaxMind databases through /usr/share/GeoIP.
echo "[entrypoint] starting portwatcher on ${PW_HOST:-0.0.0.0}:${PW_PORT:-5555} (user: $(id -u))"
exec python3 /app/portwatcher.py
