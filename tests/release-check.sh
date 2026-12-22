#!/bin/sh
# Validate publication only against a temporary loopback registry, never GHCR.
set -eu
ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
export PATH="$ROOT/.lint-venv/bin:$ROOT/.lint-tools/bin:/opt/homebrew/bin:$PATH"
export PYTHONDONTWRITEBYTECODE=1
cd "$ROOT"
exec python3 -m tests.release_smoke "$@"
