"""Validate the real working-tree configuration and native-asset extraction offline."""

import argparse
import json
import os
import re
import shutil
import subprocess
import tempfile
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def validate_extraction(package_files):
    dependencies = [
        dep
        for files in package_files.values()
        for package in files
        for dep in package.get("deps", [])
    ]
    tools = json.loads((ROOT / "lint-tools.json").read_text())
    expected = Counter(
        (tool["repository"], asset["version"], asset["sha256"])
        for tool in tools.values()
        for asset in tool["assets"].values()
    )
    actual = Counter(
        (dep.get("depName"), dep.get("currentValue"), dep.get("currentDigest"))
        for dep in dependencies
        if dep.get("datasource") == "github-release-attachments"
    )
    if actual != expected:
        raise ValueError("Renovate did not extract every native tool version/checksum exactly once")
    names = {dep.get("depName") for dep in dependencies}
    required = {
        "geoip2",
        "ruff",
        "PyYAML",
        "python",
        "registry",
        "renovate/renovate",
        "ghcr.io/maxmind/geoipupdate",
        "actions/checkout",
    }
    if not required <= names:
        raise ValueError(f"Missing real dependency extraction: {sorted(required - names)}")
    print(
        f"PASS Renovate config and extraction: {sum(actual.values())} native assets, {len(dependencies)} total dependency occurrences"
    )


def snapshot(destination):
    paths = subprocess.check_output(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"], cwd=ROOT
    ).split(b"\0")
    for raw in paths:
        if not raw:
            continue
        relative = Path(os.fsdecode(raw))
        source = ROOT / relative
        if source.is_file():
            target = destination / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, target)
    subprocess.run(["git", "init", "-qb", "main"], cwd=destination, check=True)
    subprocess.run(["git", "add", "."], cwd=destination, check=True)
    subprocess.run(
        [
            "git",
            "-c",
            "user.name=Validation",
            "-c",
            "user.email=validation@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "core.hooksPath=/dev/null",
            "commit",
            "-qm",
            "Working-tree validation snapshot",
        ],
        cwd=destination,
        check=True,
    )


def main():
    argparse.ArgumentParser(description=__doc__).parse_args()
    if not shutil.which("docker"):
        raise SystemExit("Docker is required; see docs/dependencies.md")
    version = (ROOT / ".renovate-version").read_text().strip()
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        raise ValueError("Invalid Renovate validator version")
    with tempfile.TemporaryDirectory(prefix="portwatcher-renovate-") as temporary:
        directory = Path(temporary)
        snapshot(directory)
        # The non-root Renovate user must traverse the Linux bind-mount root.
        # The snapshot contains only repository files and is mounted read-only.
        directory.chmod(0o755)
        docker = [
            "docker",
            "run",
            "--rm",
            "--network",
            "none",
            "--volume",
            f"{directory}:/workspace:ro",
            "--workdir",
            "/workspace",
        ]
        image = "renovate/renovate:" + version
        subprocess.run(
            [
                *docker,
                "--entrypoint",
                "renovate-config-validator",
                image,
                "--strict",
                "renovate.json",
            ],
            check=True,
            timeout=300,
        )
        env = {
            "LOG_FORMAT": "json",
            "LOG_LEVEL": "debug",
            "RENOVATE_PLATFORM": "local",
            "RENOVATE_DRY_RUN": "extract",
            "RENOVATE_REQUIRE_CONFIG": "required",
            "RENOVATE_ONBOARDING": "false",
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": "safe.directory",
            "GIT_CONFIG_VALUE_0": "/workspace",
        }
        arguments = list(docker)
        for key, value in env.items():
            arguments += ["--env", key + "=" + value]
        result = subprocess.run(
            [*arguments, "--entrypoint", "renovate", image],
            check=True,
            capture_output=True,
            text=True,
            timeout=300,
        )
        records = []
        for line in result.stdout.splitlines():
            try:
                document = json.loads(line)
            except ValueError:
                continue
            if "packageFiles" in document:
                records.append(document["packageFiles"])
        if len(records) != 1:
            raise ValueError("Missing or ambiguous machine-readable Renovate extraction")
        validate_extraction(records[0])


if __name__ == "__main__":
    main()
