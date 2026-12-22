"""Scan changed commits with full-history fallback and redacted console output."""

import argparse
import os
import re
import subprocess

from tools.toolchain import require


def log_range(base, head, directory=None):
    if not base or not re.fullmatch(r"[0-9a-f]{40,64}", base) or set(base) == {"0"}:
        return None
    if not re.fullmatch(r"[0-9a-f]{40,64}|HEAD", head):
        raise ValueError("Invalid secret-scan head")
    for revision in (base, head):
        if subprocess.run(
            ["git", "cat-file", "-e", revision + "^{commit}"],
            cwd=directory,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        ).returncode:
            return None
    return base + ".." + head


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--full", action="store_true")
    args = parser.parse_args()
    require("gitleaks")
    selected = (
        None
        if args.full
        else log_range(os.environ.get("BASE_SHA"), os.environ.get("HEAD_SHA") or "HEAD")
    )
    command = ["gitleaks", "git", "--redact", "--no-banner", "--ignore-gitleaks-allow"]
    if selected:
        command.append("--log-opts=" + selected)
    return subprocess.run([*command, "."], check=False, timeout=600).returncode


if __name__ == "__main__":
    raise SystemExit(main())
