#!/bin/sh
# Validate configuration and real extraction without tokens or repository writes.
set -eu
ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
export PATH="$ROOT/.lint-venv/bin:$ROOT/.lint-tools/bin:/opt/homebrew/bin:$PATH"
export PYTHONDONTWRITEBYTECODE=1
cd "$ROOT"
exec python3 -m tests.renovate_check "$@"
