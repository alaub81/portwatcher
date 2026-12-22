"""Prepare English notes from reachable commits and verified image publications."""

import argparse
import html
import json
import os
import re
from pathlib import Path

from tools.release_common import (
    ARCHES,
    DIGEST,
    SHA,
    GitHub,
    aliases,
    command,
    previous_tag,
    version,
)
from tools.release_plan import approved, manifest

ROOT = Path(__file__).resolve().parents[1]


def markdown_text(value):
    value = html.escape(" ".join(value.split()), quote=False)
    return re.sub(r"([\\`*_{}\[\]()#!|])", r"\\\1", value).replace("@", "&#64;")


def publication_images(tag, sha, entry, receipts):
    if entry["ref"] != tag or entry["sha"] != sha or not SHA.fullmatch(sha):
        raise ValueError("Notes do not match the selected release commit")
    paths = list(Path(receipts).rglob("checked-images.json"))
    if len(paths) != 1:
        raise ValueError("Expected exactly one complete Portwatcher publication")
    checked = json.loads(paths[0].read_text())
    published = json.loads((paths[0].parent / "published.json").read_text())
    if (
        checked["entry"] != entry
        or published["entry"] != entry
        or set(checked["images"]) != set(ARCHES)
    ):
        raise ValueError("Publication receipts do not match the approved plan")
    if (
        not DIGEST.fullmatch(published.get("digest", ""))
        or set(published.get("platforms", {})) != set(ARCHES)
        or any(not DIGEST.fullmatch(value) for value in published["platforms"].values())
        or tag[1:] not in published.get("aliases", [])
    ):
        raise ValueError("Invalid or incomplete publication receipt")
    for arch in ARCHES:
        identity = checked["images"][arch]
        if not DIGEST.fullmatch(identity.get("id", "")):
            raise ValueError("Invalid checked image identity")
        if identity.get("manifest") and identity["manifest"] != published["platforms"][arch]:
            raise ValueError("Published platform does not match the checked manifest")
    expected = {"io.portwatcher.release.commit": sha, "io.portwatcher.release.tag": tag}
    if any(published.get("annotations", {}).get(key) != value for key, value in expected.items()):
        raise ValueError("Missing release identity in publication receipt")
    return {"portwatcher": (entry["repository"], published["digest"])}, published


def render(tag, previous, commits, repository, images, migration="", guides=()):
    version(tag)
    if previous and version(previous) >= version(tag):
        raise ValueError("Predecessor must be an older stable tag")
    GitHub(repository)  # Validate the repository before rendering links.
    base = "https://github.com/" + repository
    lines = [f"# Portwatcher {tag}", "", "## Changes", ""]
    for sha, subject in commits:
        if not SHA.fullmatch(sha) or not subject.strip():
            raise ValueError("Invalid commit metadata")
        lines.append(f"- {markdown_text(subject)} ([{sha[:7]}]({base}/commit/{sha}))")
    if not commits:
        lines.append("- No new non-merge commits since the preceding stable release.")
    lines += [
        "",
        "## Published images",
        "",
        "Platforms: `linux/amd64`, `linux/arm64`.",
        "",
        "| Image | Version | Published manifest digest |",
        "| --- | --- | --- |",
    ]
    for name, (reference, digest) in images.items():
        if not re.fullmatch(r"[a-z0-9-]+", name) or not DIGEST.fullmatch(digest):
            raise ValueError("Invalid image publication metadata")
        if not re.fullmatch(r"ghcr\.io/[a-z0-9_.-]+/[a-z0-9_.-]+", reference):
            raise ValueError("Invalid published repository")
        lines.append(f"| {name} | `{reference}:{tag[1:]}` | `{reference}@{digest}` |")
    lines += [
        "",
        "## Install and update",
        "",
        f"Use the [versioned README]({base}/blob/{tag}/README.md) for installation and configuration.",
        "Preserve existing env files, credentials, the Compose project name and the `geoip-db` volume.",
        "Back up configuration before updating; do not remove volumes with `down -v`.",
    ]
    for label, path in guides:
        if not re.fullmatch(r"[A-Za-z0-9_./#-]+", path):
            raise ValueError("Invalid versioned guide path")
        lines.append(f"- [{label}]({base}/blob/{tag}/{path})")
    if migration:
        lines += ["", "## Migration and compatibility", "", migration.strip()]
    lines += [
        "",
        f"[Full changelog]({base}/compare/{previous}...{tag})"
        if previous
        else f"[Release source]({base}/tree/{tag})",
        "",
    ]
    return "\n".join(lines)


def publish_notes(tag, repository, notes, latest, api=None, execute=command):
    version(tag)
    api = api or GitHub(repository)
    existing = api.get("/releases/tags/" + tag, missing=True)
    if existing is not None:
        if existing.get("tag_name") != tag:
            raise ValueError("Unverifiable existing GitHub release")
        print(f"Preserving existing release or draft: {tag}")
        return
    execute(
        "gh",
        "release",
        "create",
        tag,
        "--repo",
        repository,
        "--verify-tag",
        "--title",
        "Portwatcher " + tag,
        "--notes-file",
        str(notes),
        "--latest=" + str(latest).lower(),
    )


def content_at(tag, path, execute=command):
    # Distinguish an absent file from an unreadable source tree without ignoring Git errors.
    files = execute("git", "ls-tree", "--name-only", tag, "--", path).splitlines()
    return execute("git", "show", f"{tag}:{path}") if path in files else None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag", required=True)
    parser.add_argument(
        "--repository", default=os.environ.get("GITHUB_REPOSITORY", "alaub81/portwatcher")
    )
    parser.add_argument("--receipts", type=Path)
    parser.add_argument("--preview-digest", help="Render a local preview only; cannot publish")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--publish", action="store_true")
    args = parser.parse_args()
    version(args.tag)
    api = GitHub(args.repository)
    sha = command("git", "rev-parse", f"refs/tags/{args.tag}^{{commit}}")
    if args.preview_digest:
        if args.publish or args.receipts or not DIGEST.fullmatch(args.preview_digest):
            parser.error(
                "--preview-digest requires a valid digest and cannot publish or accept receipts"
            )
        images = {
            "portwatcher": (
                f"ghcr.io/{args.repository.split('/')[0].lower()}/portwatcher",
                args.preview_digest,
            )
        }
    else:
        if not args.receipts:
            parser.error("--receipts or --preview-digest is required")
        entry = json.loads(os.environ["RELEASE_ENTRY"])
        images, published = publication_images(args.tag, sha, entry, args.receipts)
        expected_repository = f"ghcr.io/{args.repository.split('/')[0].lower()}/portwatcher"
        if entry["repository"] != expected_repository:
            raise ValueError("Publication repository does not match the GitHub project")
        if args.publish:
            approved(api, sha, timeout=0)
            if api.tag_commit(args.tag) != sha:
                raise ValueError("Remote release tag moved")
            observed = manifest(expected_repository + ":" + args.tag[1:])
            if observed["digest"] != published["digest"]:
                raise ValueError("Published version no longer matches the publication receipt")
    previous = previous_tag(args.tag, command("git", "tag", "--merged", sha).splitlines())
    history = command(
        "git", "log", "--no-merges", "--format=%H%x09%s", f"{previous}..{sha}" if previous else sha
    )
    commits = [tuple(line.split("\t", 1)) for line in history.splitlines()]
    if content_at(args.tag, "README.md") is None:
        raise ValueError("The release tag has no README")
    guides = [("Quick start and local build", "README.md")]
    if content_at(args.tag, "docs/releases.md") is not None:
        guides.append(("Updates, backup and release compatibility", "docs/releases.md"))
    migration = content_at(args.tag, "docs/release-notes.md") or ""
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        (
            "> Local preview: the supplied digest has not been verified.\n\n"
            if args.preview_digest
            else ""
        )
        + render(args.tag, previous, commits, args.repository, images, migration, guides)
    )
    if args.publish:
        latest = "latest" in aliases(args.tag, api.tags())
        publish_notes(args.tag, args.repository, args.output, latest, api)


if __name__ == "__main__":
    main()
