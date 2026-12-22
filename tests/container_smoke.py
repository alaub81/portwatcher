#!/usr/bin/env python3
"""Validate Compose and smoke-test each selected image platform in isolation."""

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PLATFORMS = ("linux/amd64", "linux/arm64")


def docker(*args, capture=True, timeout=120, stdin=None):
    try:
        return subprocess.run(
            ["docker", *args],
            cwd=ROOT,
            check=True,
            text=True,
            input=stdin,
            capture_output=capture,
            timeout=timeout,
        ).stdout
    except subprocess.CalledProcessError as error:
        detail = error.stderr or error.stdout or str(error)
        raise RuntimeError(f"Docker {args[0]} failed: {detail.strip()}") from error


def compose_parity():
    """Resolve templates with dummy credentials, never the operator's env files."""
    with tempfile.TemporaryDirectory(prefix="portwatcher-compose-") as temporary:
        directory = Path(temporary)
        for name in ("compose.yml", "compose.dev.yml"):
            shutil.copyfile(ROOT / name, directory / name)
        for name in (".env", "portwatcher.env", "geoipupdate.env", "compose.local.yml"):
            shutil.copyfile(ROOT / (name + ".example"), directory / name)
        environment = {
            key: value
            for key, value in os.environ.items()
            if not key.startswith(("PW_", "COMPOSE_", "GEOIPUPDATE_"))
        }

        def resolve(files, settings, overrides=None):
            (directory / ".env").write_text(
                "COMPOSE_FILE=" + os.pathsep.join(files) + "\n" + settings
            )
            result = subprocess.run(
                [
                    "docker",
                    "compose",
                    "--project-directory",
                    temporary,
                    "config",
                    "--format",
                    "json",
                ],
                check=True,
                capture_output=True,
                text=True,
                cwd=directory,
                env=environment | (overrides or {}),
                timeout=30,
            )
            return json.loads(result.stdout)

        for port, override in ((5555, None), (1444, None), (1417, None), (5555, "15555")):
            for local in (False, True):
                resolved = []
                for development in (False, True):
                    files = ["compose.yml"]
                    if development:
                        files.append("compose.dev.yml")
                    if local:
                        files.append("compose.local.yml")
                    configuration = resolve(
                        files,
                        f"PW_PORT={port}\nPW_TZ=Europe/Berlin\n",
                        {"PW_PORT": override} if override else None,
                    )
                    app = configuration["services"]["portwatcher"]
                    expected_port = int(override or port)
                    assert int(app["environment"]["PW_PORT"]) == expected_port
                    assert app["ports"][0]["target"] == expected_port
                    assert int(app["ports"][0]["published"]) == expected_port
                    assert "COMPOSE_FILE" not in app["environment"]
                    assert app["volumes"][0]["read_only"] is True
                    for service in configuration["services"].values():
                        assert service["healthcheck"]["interval"] == "5m0s"
                        assert service["healthcheck"]["start_interval"] == "5s"
                        assert service["logging"]["options"] == {"max-size": "10m", "max-file": "3"}
                        labels = service.get("labels", {})
                        assert labels.get("autoheal") == ("true" if local else None)
                        assert labels.get("com.centurylinklabs.watchtower.enable") == (
                            "true" if local else None
                        )
                    assert app["healthcheck"]["start_period"] == "1m0s"
                    app.pop("image")
                    app.pop("build", None)
                    app.pop("pull_policy", None)
                    resolved.append(configuration)
                if resolved[0] != resolved[1]:
                    raise RuntimeError("Published and development Compose runtime settings differ")
        local_file = directory / "compose.local.yml"
        local_file.write_text(local_file.read_text().replace('"true"', '"false"'))
        configuration = resolve(
            ["compose.yml", "compose.local.yml"],
            "PW_HEALTH_INTERVAL=10m\nPW_HEALTH_START_INTERVAL=2s\n"
            "PW_HEALTH_START_PERIOD=90s\nPW_GEOIP_HEALTH_START_PERIOD=45s\n"
            "PW_LOG_MAX_SIZE=2m\nPW_LOG_MAX_FILE=2\n",
        )
        for service in configuration["services"].values():
            assert service["healthcheck"]["interval"] == "10m0s"
            assert service["healthcheck"]["start_interval"] == "2s"
            assert service["logging"]["options"] == {"max-size": "2m", "max-file": "2"}
            assert set(service["labels"].values()) == {"false"}
        services = configuration["services"]
        assert services["portwatcher"]["healthcheck"]["start_period"] == "1m30s"
        assert services["geoipupdate"]["healthcheck"]["start_period"] == "45s"
        local_file.write_text("services:\n  portwatcher:\n    healthcheck:\n      interval: 17m\n")
        configuration = resolve(
            ["compose.yml", "compose.dev.yml", "compose.local.yml"],
            "PW_HEALTH_INTERVAL=10m\n",
        )
        assert configuration["services"]["portwatcher"]["healthcheck"]["interval"] == "17m0s"
        assert configuration["services"]["geoipupdate"]["healthcheck"]["interval"] == "10m0s"
    print(
        "PASS Compose overlays, runtime parity, tuning, custom ports and shell override", flush=True
    )


CLIENT = """
import socket, sys
with socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=3) as client:
    client.sendall(b"GET /smoke HTTP/1.1\\r\\nHost: example.invalid\\r\\n\\r\\n")
    banner = client.recv(128)
    assert banner == b"portwatcher-smoke", banner
"""
RIGHTS = """
import errno, os
from pathlib import Path
assert os.getuid() == 10001 and os.getgid() == 10001, (os.getuid(), os.getgid())
status = Path("/proc/self/status").read_text()
assert "CapEff:\\t0000000000000000" in status, status
assert "NoNewPrivs:\\t1" in status, status
try:
    Path("/app/smoke-write").write_text("must fail")
except OSError as error:
    # Check actual write denial; QEMU may omit ST_RDONLY from statvfs flags.
    assert error.errno == errno.EROFS, f"Expected a read-only filesystem: {error}"
else:
    raise AssertionError("Application directory is writable")
scratch = Path("/tmp/smoke-write")
scratch.write_text("temporary")
assert scratch.read_text() == "temporary"
scratch.unlink()
"""


def smoke(image, platform):
    details = json.loads(docker("image", "inspect", image))[0]
    actual = details["Os"] + "/" + details["Architecture"]
    if actual != platform:
        raise RuntimeError(f"Expected {platform}, found {actual} in {image}")
    for host, port in (("0.0.0.0", 5555), ("127.0.0.1", 15555), ("::1", 15555)):
        name = "portwatcher-smoke-" + uuid.uuid4().hex[:12]
        try:
            arguments = [
                "run",
                "--detach",
                "--name",
                name,
                "--platform",
                platform,
                "--network",
                "none",
                "--read-only",
                "--tmpfs",
                "/tmp:rw,noexec,nosuid,size=16m",
                "--cap-drop",
                "ALL",
                "--security-opt",
                "no-new-privileges:true",
                "--pids-limit",
                "64",
                "--memory",
                "128m",
                "--cpus",
                "1",
                "--health-interval",
                "1s",
                "--health-timeout",
                "3s",
                "--health-retries",
                "5",
            ]
            for setting in (
                "PW_BANNER=portwatcher-smoke",
                "PW_ENABLE_EMAIL=0",
                "PW_ENABLE_PUSH=0",
                "PW_RDNS_ENABLE=0",
                "PW_IPAPI_ENABLE=0",
                "PW_GEOIP_CITY_DB=/nonexistent/city.mmdb",
                "PW_GEOIP_ASN_DB=/nonexistent/asn.mmdb",
            ):
                arguments.extend(["--env", setting])
            if (host, port) != ("0.0.0.0", 5555):
                arguments.extend(["--env", f"PW_HOST={host}", "--env", f"PW_PORT={port}"])
            docker(*arguments, image)
            deadline = time.monotonic() + 60
            while True:
                state = json.loads(docker("inspect", name))[0]["State"]
                if not state["Running"]:
                    raise RuntimeError(f"Container exited: {state}")
                health = state.get("Health", {}).get("Status")
                if health == "healthy":
                    break
                if health == "unhealthy" or time.monotonic() >= deadline:
                    raise RuntimeError(f"Container failed readiness: {state}")
                time.sleep(0.5)
            target = "127.0.0.1" if host == "0.0.0.0" else host
            docker("exec", name, "python3", "-c", CLIENT, target, str(port))
            docker("exec", name, "python3", "-c", RIGHTS)
            if (host, port) == ("0.0.0.0", 5555):
                # Let pip validate the image's declared constraints without installing
                # packages or accessing an index; do not freeze a dependency's major here.
                docker(
                    "exec",
                    name,
                    "python3",
                    "-m",
                    "pip",
                    "install",
                    "--dry-run",
                    "--no-index",
                    "--no-deps",
                    "--no-cache-dir",
                    "--disable-pip-version-check",
                    "-r",
                    "/app/requirements.txt",
                )
                docker("exec", name, "python3", "-m", "pip", "check")
                result = docker(
                    "exec",
                    "-i",
                    name,
                    "python3",
                    "-c",
                    (ROOT / "tests/geoip_database_check.py").read_text(),
                    "/app/portwatcher.py",
                    "-",
                    stdin=(ROOT / "tests/fixtures/maxmind/databases.json").read_text(),
                )
                print(result.strip(), flush=True)
                print(
                    f"PASS {platform}: declared dependencies and real City/ASN lookups", flush=True
                )
            docker("exec", name, "/bin/sh", "/app/healthcheck.sh")
            failed_health = subprocess.run(
                [
                    "docker",
                    "exec",
                    "--env",
                    "PW_PORT=15556",
                    name,
                    "/bin/sh",
                    "/app/healthcheck.sh",
                ],
                capture_output=True,
                text=True,
                timeout=15,
            )
            if failed_health.returncode != 1:
                raise RuntimeError("Healthcheck must fail when no listener is present")
            logs = subprocess.run(
                ["docker", "logs", name], capture_output=True, text=True, check=True, timeout=15
            )
            if "portwatcher listening on" not in logs.stdout + logs.stderr:
                raise RuntimeError("Missing startup confirmation")
            print(f"PASS {platform}: host={host}, port={port}, readiness/banner/rights", flush=True)
        except Exception:
            subprocess.run(["docker", "logs", name], check=False, timeout=15)
            raise
        finally:
            subprocess.run(
                ["docker", "rm", "--force", name], check=False, capture_output=True, timeout=30
            )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--platform",
        action="append",
        choices=PLATFORMS,
        help="Repeat to select platforms; defaults to both release platforms.",
    )
    parser.add_argument(
        "--image", help="Test an existing local image; requires one explicit --platform."
    )
    args = parser.parse_args()
    platforms = args.platform or list(PLATFORMS)
    if args.image and (not args.platform or len(platforms) != 1):
        parser.error("--image requires exactly one explicit --platform")
    if not shutil.which("docker"):
        parser.error("Docker CLI is required; see docs/development.md")
    built = []
    try:
        docker("version")
        compose_parity()
        for platform in dict.fromkeys(platforms):
            image = args.image
            if not image:
                image = "portwatcher-smoke:" + uuid.uuid4().hex[:12]
                built.append(image)
                docker(
                    "build",
                    "--platform",
                    platform,
                    "--tag",
                    image,
                    "resources/portwatcher",
                    capture=False,
                    timeout=900,
                )
            smoke(image, platform)
    except (subprocess.SubprocessError, OSError, ValueError, RuntimeError) as error:
        print(f"Smoke test failed: {error}", file=sys.stderr)
        if isinstance(error, subprocess.CalledProcessError):
            print(error.stderr or "", file=sys.stderr)
        return 1
    finally:
        for image in built:
            subprocess.run(
                ["docker", "image", "rm", image], check=False, capture_output=True, timeout=30
            )
    return 0


if __name__ == "__main__":
    sys.exit(main())
