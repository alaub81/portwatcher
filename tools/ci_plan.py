"""Plan checks from a verified Git diff, falling back to all checks on uncertainty."""

import json
import os
import re
import subprocess
from pathlib import Path

PLATFORMS = [
    {"arch": "amd64", "runner": "ubuntu-24.04"},
    {"arch": "arm64", "runner": "ubuntu-24.04-arm"},
]
LINT_ONLY = {
    "ruff.toml",
    ".hadolint.yaml",
    ".editorconfig",
    "lint-tools.json",
    "tests/requirements-lint.txt",
    "renovate.json",
    ".github/dependabot.yml",
}

DEPENDENCY_CHECKS = {
    "renovate.json",
    "lint-tools.json",
    ".renovate-version",
    "tools/toolchain.py",
    "tests/renovate-check.sh",
    "tests/renovate_check.py",
    "tests/test_dependencies.py",
}


def documentation(name):
    return name in {
        "README.md",
        "SECURITY.md",
        "LICENSE",
        ".github/FUNDING.yml",
        ".github/PULL_REQUEST_TEMPLATE.md",
    } or name.startswith(("docs/", ".github/ISSUE_TEMPLATE/"))


def plan(files):
    images = files is None
    tests = files is None
    for name in files or []:
        # Every build-context input matters, including Markdown and .dockerignore.
        if documentation(name):
            continue
        tests = True
        if name not in LINT_ONLY:
            images = True
    return {
        "tests": tests,
        "images": images,
        "dependencies": files is None or any(name in DEPENDENCY_CHECKS for name in files),
        "matrix": {"include": PLATFORMS if images else []},
    }


def changed_files(base, head, directory=None):
    if not base or not re.fullmatch(r"[0-9a-f]{40,64}", base) or set(base) == {"0"}:
        return None
    if not head or not re.fullmatch(r"[0-9a-f]{40,64}", head):
        return None
    result = subprocess.run(
        ["git", "diff", "--no-renames", "--name-only", "-z", base, head, "--"],
        cwd=directory,
        capture_output=True,
        check=False,
        timeout=30,
    )
    if result.returncode:
        return None
    return [name.decode() for name in result.stdout.split(b"\0") if name]


def main():
    result = plan(changed_files(os.environ.get("BASE_SHA"), os.environ.get("HEAD_SHA")))
    print(json.dumps(result, indent=2))
    if os.environ.get("GITHUB_OUTPUT"):
        with Path(os.environ["GITHUB_OUTPUT"]).open("a") as output:
            for key, value in result.items():
                output.write(f"{key}={json.dumps(value, separators=(',', ':'))}\n")


if __name__ == "__main__":
    main()
