"""Reject failed, cancelled or unexpectedly skipped CI jobs."""

import json
import os
import sys


def accepted(needs):
    if any(needs.get(job, {}).get("result") != "success" for job in ("plan", "checks", "secrets")):
        return False
    output = needs["plan"].get("outputs", {})
    if output.get("tests") not in ("true", "false") or output.get("images") not in (
        "true",
        "false",
    ):
        return False
    if output.get("dependencies") not in ("true", "false"):
        return False
    try:
        matrix = json.loads(output["matrix"])["include"]
    except ValueError, KeyError, TypeError:
        return False
    required = output["images"] == "true"
    if matrix != (
        [
            {"arch": "amd64", "runner": "ubuntu-24.04"},
            {"arch": "arm64", "runner": "ubuntu-24.04-arm"},
        ]
        if required
        else []
    ):
        return False
    return needs.get("images", {}).get("result") == ("success" if required else "skipped")


if __name__ == "__main__":
    sys.exit(0 if accepted(json.loads(os.environ["CI_NEEDS"])) else "Required CI jobs did not pass")
