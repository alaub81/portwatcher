"""Approve exact default-branch CI before selecting a release build or digest reuse."""

import json
import os
import re
import subprocess
import time
import urllib.parse
from pathlib import Path

from tools.ci_plan import changed_files, plan
from tools.release_common import (
    DIGEST,
    GitHub,
    aliases,
    command,
    previous_tag,
    stable_tags,
    version,
)


def latest_ci(runs, sha, branch, repository_id, workflow_id):
    if not isinstance(runs, list) or any(not isinstance(run, dict) for run in runs):
        raise ValueError("Unverifiable CI run list")
    eligible = []
    for run in runs:
        if (
            run.get("head_sha") == sha
            and run.get("event") == "push"
            and run.get("head_branch") == branch
            and run.get("head_repository", {}).get("id") == repository_id
            and run.get("workflow_id") == workflow_id
        ):
            if any(type(run.get(key)) is not int for key in ("id", "run_number", "run_attempt")):
                raise ValueError("Unverifiable CI run identity")
            eligible.append(run)
    return (
        max(eligible, key=lambda run: (run["run_number"], run["run_attempt"], run["id"]))
        if eligible
        else None
    )


def wait_for_ci(
    fetch,
    sha,
    branch,
    repository_id,
    workflow_id,
    timeout=2700,
    interval=30,
    sleep=time.sleep,
    clock=time.monotonic,
):
    if timeout < 0 or interval <= 0:
        raise ValueError("Invalid CI wait budget")
    deadline = clock() + timeout
    while True:
        latest = latest_ci(fetch(), sha, branch, repository_id, workflow_id)
        if latest:
            status = latest.get("status")
            if status == "completed":
                if latest.get("conclusion") != "success":
                    raise ValueError(f"Exact-commit CI did not succeed: {sha}")
                return {key: latest[key] for key in ("id", "run_number", "run_attempt", "head_sha")}
            if status not in {"queued", "in_progress", "waiting", "pending", "requested"}:
                raise ValueError("Unverifiable CI state")
        remaining = deadline - clock()
        if remaining <= 0:
            raise ValueError(f"Timed out waiting for exact-commit CI: {sha}")
        print(f"Waiting for default-branch push CI of {sha}", flush=True)
        sleep(min(interval, remaining))


def approved(api, sha, timeout=2700):
    repository = api.get("")
    workflow = api.get("/actions/workflows/ci.yml")
    if (
        type(repository.get("id")) is not int
        or not isinstance(repository.get("default_branch"), str)
        or type(workflow.get("id")) is not int
        or workflow.get("state") != "active"
        or workflow.get("path") != ".github/workflows/ci.yml"
    ):
        raise ValueError("Unverifiable required CI workflow or repository")
    approval = wait_for_ci(
        lambda: api.pages(
            "/actions/workflows/ci.yml/runs?"
            + urllib.parse.urlencode({"head_sha": sha, "event": "push"}),
            "workflow_runs",
        ),
        sha,
        repository["default_branch"],
        repository["id"],
        workflow["id"],
        timeout=timeout,
    )

    jobs = api.pages(
        f"/actions/runs/{approval['id']}/attempts/{approval['run_attempt']}/jobs", "jobs"
    )
    aggregate = [job for job in jobs if job.get("name") == "CI required"]
    if (
        len(aggregate) != 1
        or aggregate[0].get("status") != "completed"
        or aggregate[0].get("conclusion") != "success"
        or type(aggregate[0].get("id")) is not int
    ):
        raise ValueError("The latest CI attempt has no successful CI required aggregate")
    return {**approval, "required_job_id": aggregate[0]["id"]}


def select_tag(tags, event, requested=None):
    ordered = stable_tags(tags)
    if event == "schedule" or not requested:
        return ordered[0] if ordered else None
    version(requested)
    if requested not in ordered:
        raise ValueError("Requested stable tag does not exist")
    return requested


def build_paths(source):
    root = Path(source).resolve()
    for dockerfile in (root / "resources/portwatcher/Dockerfile", root / "Dockerfile"):
        if dockerfile.is_file():
            return str(dockerfile.parent), str(dockerfile)
    raise ValueError("No supported Dockerfile in the selected source commit")


def manifest(reference, execute=command, missing=False):
    try:
        document = json.loads(
            execute(
                "docker",
                "buildx",
                "imagetools",
                "inspect",
                reference,
                "--format",
                "{{json .Manifest}}",
            )
        )
    except subprocess.CalledProcessError as error:
        # Only a registry's explicit missing-manifest response allows a rebuild fallback.
        message = (error.stderr or "").lower()
        if missing and (
            "manifest unknown" in message
            or "name unknown" in message
            or re.search(re.escape(reference.lower()) + r": not found(?:\s|$)", message)
        ):
            return None
        raise ValueError(
            "Registry read failed; not treating an API/auth/network error as absence"
        ) from error
    if not DIGEST.fullmatch(document.get("digest", "")):
        raise ValueError("Invalid registry index digest")
    return document


def registry_source(repository, tag, sha, execute=command):
    # Capture stderr for precise missing-vs-unavailable classification.
    def inspect(*args):
        return execute(*args, **({"stderr": subprocess.PIPE} if execute is command else {}))

    document = manifest(f"{repository}:{tag[1:]}", inspect, missing=True)
    if document is None:
        return None
    immutable = repository + "@" + document["digest"]
    raw = json.loads(execute("docker", "buildx", "imagetools", "inspect", immutable, "--raw"))
    annotations = raw.get("annotations", {})
    if (
        annotations.get("io.portwatcher.release.commit") != sha
        or annotations.get("io.portwatcher.release.tag") != tag
    ):
        # Legacy/unverified images are rebuilt, never silently promoted as verified reuse.
        return None
    descriptors = raw.get("manifests", [])
    if len(descriptors) != 2 or {
        (item.get("platform", {}).get("os"), item.get("platform", {}).get("architecture"))
        for item in descriptors
    } != {("linux", "amd64"), ("linux", "arm64")}:
        raise ValueError("Incomplete source index")
    if any(not DIGEST.fullmatch(item.get("digest", "")) for item in descriptors):
        raise ValueError("Invalid source platform digest")
    return immutable


def choose_mode(
    tag, sha, previous, files, repository, previous_sha=None, refresh=False, inspect=registry_source
):
    if not refresh:
        # A retry after successful image publication must not rebuild just because notes failed.
        source = inspect(repository, tag, sha)
        if source:
            return "reuse", source
        if previous and not plan(files)["images"]:
            source = inspect(repository, previous, previous_sha)
            if source:
                return "reuse", source
    return "build", ""


def main():
    api = GitHub(os.environ["GITHUB_REPOSITORY"])
    event = os.environ["RELEASE_EVENT"]
    tag = select_tag(api.tags(), event, os.environ.get("RELEASE_TAG"))
    output = Path(os.environ["GITHUB_OUTPUT"])
    if not tag:
        with output.open("a") as stream:
            stream.write("has_release=false\n")
        print("No stable tag: no image build or publication")
        return
    sha = command("git", "rev-parse", f"refs/tags/{tag}^{{commit}}")
    if api.tag_commit(tag) != sha:
        raise ValueError("Remote tag changed since checkout")
    approval = approved(api, sha)
    if event == "schedule" and select_tag(api.tags(), "schedule") != tag:
        raise ValueError(
            "A newer stable tag appeared while waiting for CI; no older refresh is built"
        )
    reachable = command("git", "tag", "--merged", sha).splitlines()
    previous = previous_tag(tag, reachable)
    previous_sha = command("git", "rev-parse", f"{previous}^{{commit}}") if previous else None
    files = changed_files(previous_sha, sha) if previous_sha else None
    image_repository = (
        "ghcr.io/" + os.environ["GITHUB_REPOSITORY"].split("/")[0].lower() + "/portwatcher"
    )
    refresh = (
        event == "schedule"
        or os.environ.get("REFRESH") == "true"
        or not os.environ.get("RELEASE_TAG")
    )
    mode, source = choose_mode(tag, sha, previous, files, image_repository, previous_sha, refresh)
    entry = {
        "ref": tag,
        "event": event,
        "sha": sha,
        "repository": image_repository,
        "mode": mode,
        "source": source,
        "refresh": refresh,
        "ci": approval,
        "aliases": aliases(tag, api.tags()),
    }
    with output.open("a") as stream:
        stream.write("has_release=true\nentry=" + json.dumps(entry, separators=(",", ":")) + "\n")
    print(json.dumps(entry, indent=2))


if __name__ == "__main__":
    main()
