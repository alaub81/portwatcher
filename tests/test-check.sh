#!/bin/sh
# Run the offline suite; Docker and network access are not required.
set -eu
ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
export PATH="$ROOT/.lint-venv/bin:$ROOT/.lint-tools/bin:/opt/homebrew/bin:$PATH"
export PYTHONDONTWRITEBYTECODE=1
cd "$ROOT"
python3 -c 'import sys; from pathlib import Path; expected = Path(".python-version").read_text().strip(); sys.exit(0 if ".".join(map(str, sys.version_info[:2])) == expected else f"Python {expected} is required; see docs/development.md")'
exec python3 -m unittest discover -s tests -p 'test_*.py' -v "$@"
