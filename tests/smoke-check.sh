#!/bin/sh
# Build once, or test a caller-supplied image without rebuilding it.
set -eu
ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
export PATH="$ROOT/.lint-venv/bin:$ROOT/.lint-tools/bin:/opt/homebrew/bin:$PATH"
export PYTHONDONTWRITEBYTECODE=1
cd "$ROOT"
exec python3 tests/container_smoke.py "$@"
