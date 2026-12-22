#!/bin/sh
# Scan without downloading tools implicitly; preserve full reports on gate failure.
set -eu
ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
export PATH="$ROOT/.lint-venv/bin:$ROOT/.lint-tools/bin:/opt/homebrew/bin:$PATH"
export PYTHONDONTWRITEBYTECODE=1
cd "$ROOT"
exec python3 -m tools.scan_images "$@"
