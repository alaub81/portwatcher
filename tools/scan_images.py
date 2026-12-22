"""Scan each image once and derive complete SARIF, HIGH output and a CRITICAL gate."""

import argparse
import copy
import json
import re
import subprocess
import sys
from datetime import date, datetime, timezone
from pathlib import Path

from tools.toolchain import ROOT, require

ALL = "UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL"


def load_exceptions(path, today=None):
    today = today or datetime.now(timezone.utc).date()
    document = json.loads(path.read_text())
    if set(document) != {"exceptions"} or not isinstance(document["exceptions"], list):
        raise ValueError("Invalid exception document")
    required = {"image", "id", "package", "version", "reason", "approved_by", "expires"}
    for entry in document["exceptions"]:
        if not required <= entry.keys() or entry.keys() - required - {"path"}:
            raise ValueError(
                "Exceptions need exact image, finding, package/version, approval and expiry"
            )
        if any(not isinstance(value, str) or not value.strip() for value in entry.values()):
            raise ValueError("Exception values must be nonempty strings")
        if any("*" in entry[key] for key in ("image", "id", "package", "version")):
            raise ValueError("Wildcard exceptions are not allowed")
        if date.fromisoformat(entry["expires"]) <= today:
            raise ValueError(f"Expired exception: {entry['id']}")
    return document["exceptions"]


def gate_report(raw, image, exceptions):
    if (
        not isinstance(raw, dict)
        or raw.get("SchemaVersion") != 2
        or not isinstance(raw.get("ArtifactName"), str)
        or not raw["ArtifactName"]
        or raw.get("ArtifactType") != "container_image"
    ):
        raise ValueError("Invalid Trivy JSON report")
    if not isinstance(raw.get("Results", []), list):
        raise ValueError("Invalid Trivy Results")
    gate = copy.deepcopy(raw)
    for result in gate.get("Results", []):
        if not isinstance(result, dict) or not isinstance(
            result.get("Vulnerabilities") or [], list
        ):
            raise ValueError("Invalid Trivy result or vulnerability list")
        retained = []
        for finding in result.get("Vulnerabilities", []) or []:
            if not isinstance(finding, dict):
                raise ValueError("Invalid Trivy vulnerability")
            fixed = finding.get("Status") == "fixed" or (
                finding.get("Status") is None and bool(finding.get("FixedVersion"))
            )
            exempt = any(
                entry["image"] == image
                and entry["id"] == finding.get("VulnerabilityID")
                and entry["package"] == finding.get("PkgName")
                and entry["version"] == finding.get("InstalledVersion")
                and ("path" not in entry or entry["path"] == finding.get("PkgPath"))
                for entry in exceptions
            )
            if finding.get("Severity") == "CRITICAL" and fixed and not exempt:
                retained.append(finding)
        if "Vulnerabilities" in result:
            result["Vulnerabilities"] = retained
    return gate


def scan_image(
    directory, name, image, platform, source, exceptions, run=subprocess.run, category="local"
):
    directory.mkdir(parents=True, exist_ok=True)
    category = category + "-" + name + "-" + platform.replace("/", "-")
    raw_path = directory / (category + ".json")
    sarif_path = directory / (category + ".sarif")
    gate_path = directory / (category + ".gate.json")
    # Never mistake reports left by an earlier invocation for current evidence.
    for path in (raw_path, sarif_path, gate_path):
        path.unlink(missing_ok=True)
    common = ["--config", "/dev/null", "--ignorefile", "/dev/null"]
    scan = [
        "trivy",
        "image",
        *common,
        "--image-src",
        source,
        "--platform",
        platform,
        "--scanners",
        "vuln",
        "--ignore-unfixed=false",
        "--severity",
        ALL,
        "--exit-code",
        "0",
        "--timeout",
        "10m",
        "--format",
        "json",
        "--output",
        str(raw_path),
        image,
    ]
    run(scan, check=True, timeout=660)
    raw = json.loads(raw_path.read_text())
    gate = gate_report(raw, name, exceptions)
    metadata = raw.get("Metadata")
    config = metadata.get("ImageConfig") if isinstance(metadata, dict) else None
    if (
        not isinstance(config, dict)
        or config.get("os") != "linux"
        or config.get("architecture") != platform.split("/")[1]
    ):
        raise ValueError("Scanned image platform does not match the requested platform")
    errors = []
    convert = ["trivy", "convert", *common, "--scanners", "vuln"]
    try:
        run(
            [
                *convert,
                "--format",
                "sarif",
                "--severity",
                ALL,
                "--exit-code",
                "0",
                "--output",
                str(sarif_path),
                str(raw_path),
            ],
            check=True,
            timeout=60,
        )
        sarif = json.loads(sarif_path.read_text())
        if not isinstance(sarif.get("runs"), list) or not sarif["runs"]:
            raise ValueError("Invalid SARIF report")
        for entry in sarif["runs"]:
            entry["automationDetails"] = {"id": category + "/"}
        sarif_path.write_text(json.dumps(sarif, indent=2) + "\n")
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        sarif_path.unlink(missing_ok=True)
        errors.append(str(error))
    gate_path.write_text(json.dumps(gate, indent=2) + "\n")
    # HIGH output always reads the complete original report, including unfixed findings.
    for severity, code, path in (("HIGH", "0", raw_path), ("CRITICAL", "1", gate_path)):
        try:
            run(
                [
                    *convert,
                    "--format",
                    "table",
                    "--severity",
                    severity,
                    "--exit-code",
                    code,
                    str(path),
                ],
                check=True,
                timeout=60,
            )
        except (OSError, subprocess.SubprocessError) as error:
            errors.append(str(error))
    if errors:
        raise RuntimeError("; ".join(errors))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("images", nargs="+", help="NAME=IMAGE references")
    parser.add_argument("--platform", required=True, choices=("linux/amd64", "linux/arm64"))
    parser.add_argument("--source", choices=("docker", "remote"), default="docker")
    parser.add_argument(
        "--category", default="local", choices=("local", "ci", "published", "release")
    )
    args = parser.parse_args()
    require("trivy")
    exceptions = load_exceptions(ROOT / ".trivy-exceptions.json")
    failed = False
    names = set()
    for specification in args.images:
        name, separator, image = specification.partition("=")
        if not separator or not image or not re.fullmatch(r"[a-z0-9-]+", name) or name in names:
            parser.error("Expected unique NAME=IMAGE specifications")
        names.add(name)
        try:
            scan_image(
                args.directory,
                name,
                image,
                args.platform,
                args.source,
                exceptions,
                category=args.category,
            )
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
            print(f"Scan failed for {name} ({args.platform}): {error}", file=sys.stderr)
            failed = True
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
