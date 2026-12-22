"""Exercise build, smoke, scan, digest publication and reuse against a local registry."""

import json
import os
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from unittest.mock import patch

from tools.release_common import ARCHES, command
from tools.release_image import prepare, publish, scan
from tools.release_plan import registry_source
from tools.toolchain import ROOT, require


def main():
    require("trivy")
    command("docker", "version")
    name = "portwatcher-release-test-" + uuid.uuid4().hex[:12]
    tags = {arch: name + ":" + arch for arch in ARCHES}
    with tempfile.TemporaryDirectory(prefix="portwatcher-release-") as temporary:
        directory = Path(temporary)
        reports = directory / "reports"
        output = directory / "outputs"
        created = False
        repository = ""
        try:
            with socket.socket() as listener:
                listener.bind(("127.0.0.1", 0))
                port = listener.getsockname()[1]
            address = f"127.0.0.1:{port}"
            created = True
            command(
                "docker",
                "run",
                "--detach",
                "--name",
                name,
                "--network",
                "host",
                "--env",
                f"REGISTRY_HTTP_ADDR=127.0.0.1:{port}",
                "registry:3.1.5@sha256:4462e9291b968e7103f505f94c7613450e6939a5e74809470b3984353f116e8e",
            )
            repository = address + "/" + name
            for attempt in range(30):
                try:
                    with urllib.request.urlopen("http://" + address + "/v2/", timeout=2):
                        break
                except OSError, urllib.error.URLError:
                    if attempt == 29:
                        raise
                    time.sleep(0.5)
            sha = command("git", "rev-parse", "HEAD")
            entry = {
                "ref": "v9.99.0",
                "sha": sha,
                "repository": repository,
                "mode": "build",
                "source": "",
                "refresh": True,
                "ci": {"local_test": True},
                "aliases": ["9.99.0", "9.99", "9", "latest"],
            }
            # This integration test never uses GitHub or GHCR credentials and never creates Git tags.
            with (
                patch.dict(
                    os.environ,
                    GITHUB_RUN_ID=name,
                    GITHUB_RUN_ATTEMPT="1",
                    GITHUB_OUTPUT=str(output),
                    GITHUB_REPOSITORY="local/portwatcher",
                ),
                patch("tools.release_image.local_tag", side_effect=lambda arch: tags[arch]),
            ):
                for arch in ARCHES:
                    subprocess.run(
                        [
                            "docker",
                            "build",
                            "--platform",
                            "linux/" + arch,
                            "--provenance=false",
                            "--sbom=false",
                            "--tag",
                            tags[arch],
                            str(ROOT / "resources/portwatcher"),
                        ],
                        check=True,
                        timeout=900,
                    )
                scan(entry, reports)
                publish(entry, reports, ["v9.99.0"], verify_tag=lambda tag: sha)
                original = json.loads((reports / "published.json").read_text())["digest"]
                source = registry_source(repository, "v9.99.0", sha)
                if source != repository + "@" + original:
                    raise RuntimeError("Published index cannot be verified for reuse")
                reuse = dict(entry, mode="reuse", source=source, refresh=False)
                prepare(reuse, ROOT)
                # Reuse is tested with fresh smoke tests, scans and receipts, and no new build.
                reused_reports = directory / "reused"
                scan(reuse, reused_reports)
                publish(reuse, reused_reports, ["v9.99.0"], verify_tag=lambda tag: sha)
                repeated = json.loads((reused_reports / "published.json").read_text())["digest"]
                if repeated != original:
                    raise RuntimeError("Retry changed the verified multi-platform index")
                print(
                    "PASS both platforms: build -> smoke -> scan/SBOM -> digest publication -> verified reuse"
                )
                print(
                    "PASS repeated publication preserves index digest; all writes stayed in the temporary local registry"
                )
        finally:
            if created:
                subprocess.run(
                    ["docker", "rm", "--force", "--volumes", name],
                    check=False,
                    capture_output=True,
                    timeout=30,
                )
            # Only tags in this test's unique namespace are removed.
            images = list(tags.values())
            if repository:
                images += [
                    repository + ":checked-" + name + "-1" + suffix
                    for suffix in ("", "-amd64", "-arm64")
                ]
            for image in images:
                subprocess.run(
                    ["docker", "image", "rm", image], check=False, capture_output=True, timeout=30
                )


if __name__ == "__main__":
    main()
