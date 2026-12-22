#!/bin/sh
set -eu

python3 - <<'PY'
import os
import socket
import sys


def env_value(name, default):
    value = os.environ.get(name, "").split("#", 1)[0].strip()
    return value or default


host = env_value("PW_HOST", "0.0.0.0")
host = {"0.0.0.0": "127.0.0.1", "::": "::1"}.get(host, host)
try:
    port = int(env_value("PW_PORT", "5555"))
except ValueError:
    port = 5555

try:
    with socket.create_connection((host, port), timeout=2):
        pass
except OSError:
    sys.exit(1)
PY
