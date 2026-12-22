#!/bin/sh
# Run read-only static checks from any working directory.
set -eu
ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
export PATH="$ROOT/.lint-venv/bin:$ROOT/.lint-tools/bin:/opt/homebrew/bin:$PATH"
export PYTHONDONTWRITEBYTECODE=1
cd "$ROOT"
exec python3 -m tests.lint "$@"
