"""Install and verify checksum-pinned native tools without changing system packages."""

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BIN = ROOT / ".lint-tools/bin"


def resolved_specifications(document):
    result = {}
    for name, spec in document.items():
        tags = {asset["version"] for asset in spec["assets"].values()}
        if len(tags) != 1 or not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", next(iter(tags), "")):
            raise ValueError(f"All platform assets for {name} must use one stable release tag")
        version = tags.pop()[1:]
        if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", spec["repository"]):
            raise ValueError("Invalid native tool repository")
        assets = {}
        for target, asset in spec["assets"].items():
            filename = asset["filenameTemplate"].format(version=version)
            if "/" in filename or not re.fullmatch(r"[0-9a-f]{64}", asset["sha256"]):
                raise ValueError("Invalid native tool filename/checksum")
            assets[target] = [
                f"https://github.com/{spec['repository']}/releases/download/v{version}/{filename}",
                asset["sha256"],
            ]
        result[name] = {"version": version, "args": spec["args"], "assets": assets}
    return result


def specifications():
    return resolved_specifications(json.loads((ROOT / "lint-tools.json").read_text()))


def require(name, binary=None):
    spec = specifications()[name]
    result = subprocess.run(
        [str(binary or name), *spec["args"]], text=True, capture_output=True, check=True, timeout=15
    )
    if spec["version"] not in re.findall(r"\d+\.\d+\.\d+", result.stdout + result.stderr):
        raise ValueError(
            f"Expected {name} {spec['version']}; run python3 -m tools.toolchain {name}"
        )


def download(url, checksum, destination):
    for attempt in range(2):
        try:
            request = urllib.request.Request(url, headers={"User-Agent": "portwatcher-toolchain"})
            with urllib.request.urlopen(request, timeout=90) as response:
                destination.write_bytes(response.read())
            break
        except urllib.error.HTTPError as error:
            if error.code != 618 or attempt:
                raise
            # Refresh an expired cached GitHub release redirect.
            url += f"?portwatcher_retry={time.time_ns()}"
    if hashlib.sha256(destination.read_bytes()).hexdigest() != checksum:
        destination.unlink()
        raise ValueError("Tool download checksum mismatch")


def install(name, target=None):
    spec = specifications()[name]
    BIN.mkdir(parents=True, exist_ok=True)
    destination = BIN / name
    if destination.exists():
        try:
            require(name, destination)
            return
        except ValueError, OSError, subprocess.SubprocessError:
            pass
    existing = shutil.which(name)
    if existing:
        try:
            require(name, existing)
        except ValueError, OSError, subprocess.SubprocessError:
            existing = None
    machine = {"aarch64": "arm64", "AMD64": "x86_64"}.get(platform.machine(), platform.machine())
    target = target or f"{os.sys.platform}-{machine}"
    with tempfile.TemporaryDirectory(prefix="tool-", dir=BIN.parent) as directory:
        binary = Path(directory) / name
        if existing:
            shutil.copyfile(existing, binary)
        else:
            if target not in spec["assets"]:
                raise ValueError(f"Install {name} {spec['version']} on PATH; no asset for {target}")
            url, checksum = spec["assets"][target]
            archive_path = Path(directory) / "download"
            download(url, checksum, archive_path)
            if url.endswith((".tar.gz", ".tar.xz")):
                with tarfile.open(archive_path) as archive:
                    members = [
                        m for m in archive.getmembers() if m.isfile() and Path(m.name).name == name
                    ]
                    if len(members) != 1:
                        raise ValueError(f"Expected exactly one {name} executable")
                    with archive.extractfile(members[0]) as source:
                        binary.write_bytes(source.read())
            else:
                shutil.copyfile(archive_path, binary)
        binary.chmod(0o755)
        require(name, binary)
        binary.replace(destination)
    print(f"Ready: {name} {spec['version']}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("names", nargs="*", choices=list(specifications()))
    args = parser.parse_args()
    for name in args.names or ("shellcheck", "hadolint", "actionlint"):
        install(name)


if __name__ == "__main__":
    main()
