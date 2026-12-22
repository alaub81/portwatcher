"""Test immutable local images and publish their verified platform manifests."""

import argparse
import json
import os
import subprocess
from pathlib import Path

from tests.container_smoke import smoke
from tools.release_common import ARCHES, DIGEST, SHA, GitHub, aliases, command, version
from tools.release_plan import build_paths, manifest
from tools.scan_images import load_exceptions, scan_image
from tools.toolchain import ROOT, require


def local_tag(arch):
    return "portwatcher-release:" + arch


def validate_entry(entry):
    version(entry["ref"])
    if not SHA.fullmatch(entry["sha"]) or entry["mode"] not in ("build", "reuse"):
        raise ValueError("Invalid release plan")
    if entry["mode"] == "reuse" and not DIGEST.fullmatch(entry["source"].rsplit("@", 1)[-1]):
        raise ValueError("Image reuse requires an immutable digest")


def identity(tag, arch, execute=command):
    image = json.loads(execute("docker", "image", "inspect", tag))[0]
    if image.get("Descriptor"):
        image = json.loads(
            execute("docker", "image", "inspect", "--platform", f"linux/{arch}", tag)
        )[0]
    if (
        image.get("Os") != "linux"
        or image.get("Architecture") != arch
        or not DIGEST.fullmatch(image.get("Id", ""))
    ):
        raise ValueError("Wrong or unverifiable local image platform/identity")
    descriptor = image.get("Descriptor")
    if descriptor:
        if descriptor.get("mediaType") not in {
            "application/vnd.oci.image.manifest.v1+json",
            "application/vnd.docker.distribution.manifest.v2+json",
        } or not DIGEST.fullmatch(descriptor.get("digest", "")):
            raise ValueError("Expected a single-platform local manifest")
    return {"id": image["Id"], "manifest": descriptor["digest"] if descriptor else None}


def prepare(entry, source, execute=command):
    validate_entry(entry)
    context, dockerfile = build_paths(source)
    with Path(os.environ["GITHUB_OUTPUT"]).open("a") as output:
        output.write(f"context={context}\ndockerfile={dockerfile}\n")
    if entry["mode"] == "reuse":
        raw = json.loads(
            execute("docker", "buildx", "imagetools", "inspect", entry["source"], "--raw")
        )
        for arch in ARCHES:
            descriptors = [
                item
                for item in raw.get("manifests", [])
                if item.get("platform") == {"architecture": arch, "os": "linux"}
            ]
            # Some valid descriptors include an optional CPU variant.
            if not descriptors:
                descriptors = [
                    item
                    for item in raw.get("manifests", [])
                    if item.get("platform", {}).get("architecture") == arch
                    and item.get("platform", {}).get("os") == "linux"
                ]
            if len(descriptors) != 1 or not DIGEST.fullmatch(descriptors[0].get("digest", "")):
                raise ValueError("Incomplete immutable source index")
            reference = entry["repository"] + "@" + descriptors[0]["digest"]
            execute("docker", "pull", "--platform", "linux/" + arch, reference)
            execute("docker", "tag", reference, local_tag(arch))
            observed = identity(local_tag(arch), arch, execute)
            if observed["manifest"] and observed["manifest"] != descriptors[0]["digest"]:
                raise ValueError("Pulled image differs from the selected immutable source")


def scan(entry, reports, execute=command, probe=smoke, scanner=scan_image):
    validate_entry(entry)
    reports = Path(reports).resolve()
    reports.mkdir(parents=True, exist_ok=True)
    receipt_path = reports / "checked-images.json"
    receipt_path.unlink(missing_ok=True)
    require("trivy")
    exceptions = load_exceptions(ROOT / ".trivy-exceptions.json")
    checked = {}
    failures = []
    for arch in ARCHES:
        try:
            before = identity(local_tag(arch), arch, execute)
            try:
                probe(before["id"], "linux/" + arch)
            except Exception as error:
                failures.append(f"{arch} smoke: {error}")
            # Scan even after a smoke failure so useful evidence is retained.
            scanner(
                reports,
                "portwatcher",
                before["id"],
                "linux/" + arch,
                "docker",
                exceptions,
                category="release",
            )
            raw_path = reports / f"release-portwatcher-linux-{arch}.json"
            execute(
                "trivy",
                "convert",
                "--config",
                "/dev/null",
                "--ignorefile",
                "/dev/null",
                "--format",
                "cyclonedx",
                "--output",
                str(reports / f"portwatcher-{arch}.cdx.json"),
                str(raw_path),
            )
            sbom = json.loads((reports / f"portwatcher-{arch}.cdx.json").read_text())
            if sbom.get("bomFormat") != "CycloneDX" or not isinstance(sbom.get("specVersion"), str):
                raise ValueError("Invalid CycloneDX inventory")
            if identity(local_tag(arch), arch, execute) != before:
                raise ValueError("Image changed during validation")
            checked[arch] = before
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
            failures.append(f"{arch}: {error}")
    if failures or set(checked) != set(ARCHES):
        raise ValueError("Release validation failed: " + "; ".join(failures))
    receipt_path.write_text(json.dumps({"entry": entry, "images": checked}, indent=2) + "\n")


def verify_index(raw, expected):
    manifests = raw.get("manifests", [])
    found = {
        item.get("platform", {}).get("architecture"): item.get("digest")
        for item in manifests
        if item.get("platform", {}).get("os") == "linux"
    }
    if (
        len(manifests) != 2
        or found != expected
        or any(not DIGEST.fullmatch(value) for value in found.values())
    ):
        raise ValueError("Index does not contain exactly both checked platform digests")


def publish(entry, reports, tags, execute=command, verify_tag=None):
    validate_entry(entry)
    reports = Path(reports)
    published_path = reports / "published.json"
    published_path.unlink(missing_ok=True)
    receipt = json.loads((reports / "checked-images.json").read_text())
    if receipt.get("entry") != entry or set(receipt.get("images", {})) != set(ARCHES):
        raise ValueError("No complete scan receipt matching this release plan")
    if verify_tag and verify_tag(entry["ref"]) != entry["sha"]:
        raise ValueError("Remote release tag moved after planning")
    for arch in ARCHES:
        if identity(local_tag(arch), arch, execute) != receipt["images"][arch]:
            raise ValueError("Image no longer matches the successful scan receipt")
    repository = entry["repository"]
    run = os.environ.get("GITHUB_RUN_ID", "local") + "-" + os.environ.get("GITHUB_RUN_ATTEMPT", "1")
    staging = f"{repository}:checked-{run}"
    digests = {}
    for arch in ARCHES:
        temporary = staging + "-" + arch
        execute("docker", "tag", receipt["images"][arch]["id"], temporary)
        execute("docker", "push", temporary)
        descriptor = manifest(temporary, execute)
        digest = descriptor["digest"]
        raw = json.loads(
            execute("docker", "buildx", "imagetools", "inspect", repository + "@" + digest, "--raw")
        )
        checked = receipt["images"][arch]
        if checked["manifest"]:
            if digest != checked["manifest"]:
                raise ValueError("Registry rewrote a checked platform manifest")
        elif raw.get("config", {}).get("digest") != checked["id"]:
            raise ValueError("Registry config differs from the checked local image")
        if "manifests" in raw or not DIGEST.fullmatch(raw.get("config", {}).get("digest", "")):
            raise ValueError("Expected a single-platform registry manifest")
        digests[arch] = digest
    annotations = {
        "org.opencontainers.image.source": "https://github.com/"
        + os.environ.get("GITHUB_REPOSITORY", "alaub81/portwatcher"),
        "org.opencontainers.image.revision": entry["sha"],
        "org.opencontainers.image.version": entry["ref"],
        "io.portwatcher.release.commit": entry["sha"],
        "io.portwatcher.release.tag": entry["ref"],
    }
    args = ["docker", "buildx", "imagetools", "create", "--tag", staging]
    for key, value in annotations.items():
        args += ["--annotation", "index:" + key + "=" + value]
    execute(*args, *[repository + "@" + digests[arch] for arch in ARCHES])
    candidate = manifest(staging, execute)
    immutable = repository + "@" + candidate["digest"]
    raw = json.loads(execute("docker", "buildx", "imagetools", "inspect", immutable, "--raw"))
    verify_index(raw, digests)
    if any(raw.get("annotations", {}).get(key) != value for key, value in annotations.items()):
        raise ValueError("Candidate release identity annotations are missing")
    # Recompute eligibility immediately before moving any public release aliases.
    selected = aliases(entry["ref"], tags() if callable(tags) else tags)
    if verify_tag and verify_tag(entry["ref"]) != entry["sha"]:
        raise ValueError("Remote tag moved during publication")
    args = ["docker", "buildx", "imagetools", "create"]
    for alias in selected:
        args += ["--tag", repository + ":" + alias]
    execute(*args, immutable)
    for alias in selected:
        if manifest(repository + ":" + alias, execute)["digest"] != candidate["digest"]:
            raise ValueError("Published alias does not match the verified index digest")
    published_path.write_text(
        json.dumps(
            {
                "entry": entry,
                "digest": candidate["digest"],
                "platforms": digests,
                "aliases": selected,
                "annotations": annotations,
            },
            indent=2,
        )
        + "\n"
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("prepare", "scan", "publish"))
    parser.add_argument("--source", default="source")
    parser.add_argument("--reports", default="reports", type=Path)
    args = parser.parse_args()
    entry = json.loads(os.environ["RELEASE_ENTRY"])
    if args.operation == "prepare":
        prepare(entry, args.source)
    elif args.operation == "scan":
        scan(entry, args.reports)
    else:
        from tools.release_plan import approved, select_tag

        api = GitHub(os.environ["GITHUB_REPOSITORY"])
        if entry.get("event") == "schedule" and select_tag(api.tags(), "schedule") != entry["ref"]:
            raise ValueError("A scheduled refresh cannot publish an older stable release")
        approval = approved(api, entry["sha"], timeout=0)
        args.reports.mkdir(parents=True, exist_ok=True)
        (args.reports / "ci-publication-approval.json").write_text(
            json.dumps({"ref": entry["ref"], "sha": entry["sha"], "ci": approval}, indent=2) + "\n"
        )
        publish(entry, args.reports, api.tags, verify_tag=api.tag_commit)


if __name__ == "__main__":
    main()
