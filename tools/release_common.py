"""Validation and GitHub reads shared by release planning and publication."""

import json
import os
import re
import subprocess
import urllib.error
import urllib.parse
import urllib.request

STABLE = re.compile(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
SHA = re.compile(r"[0-9a-f]{40}")
ARCHES = ("amd64", "arm64")


def version(tag):
    match = STABLE.fullmatch(tag)
    if not match:
        raise ValueError(f"Not a stable vMAJOR.MINOR.PATCH tag: {tag}")
    return tuple(map(int, match.groups()))


def stable_tags(tags):
    return sorted({tag for tag in tags if STABLE.fullmatch(tag)}, key=version, reverse=True)


def aliases(tag, tags):
    current = version(tag)
    ordered = stable_tags(tags)
    if tag not in ordered:
        raise ValueError("Release tag is absent from the current tag list")
    result = [tag[1:]]
    for length in (2, 1):
        if tag == next(item for item in ordered if version(item)[:length] == current[:length]):
            result.append(".".join(map(str, current[:length])))
    if tag == ordered[0]:
        result.append("latest")
    return result


def previous_tag(tag, reachable):
    return next((item for item in stable_tags(reachable) if version(item) < version(tag)), None)


def command(*args, cwd=None, **kwargs):
    return subprocess.check_output(args, cwd=cwd, text=True, timeout=180, **kwargs).strip()


class GitHub:
    def __init__(self, repository, token=None):
        if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository):
            raise ValueError("Invalid GitHub repository")
        self.repository = repository
        self.base = f"https://api.github.com/repos/{repository}"
        self.token = token if token is not None else os.environ.get("GH_TOKEN")

    def get(self, path, missing=False):
        if (path and not path.startswith("/")) or ".." in path:
            raise ValueError("Invalid API path")
        headers = {"Accept": "application/vnd.github+json", "User-Agent": "portwatcher-release"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        request = urllib.request.Request(self.base + path, headers=headers)
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                return json.load(response)
        except urllib.error.HTTPError as error:
            if missing and error.code == 404:
                return None
            raise ValueError(f"GitHub API read failed (HTTP {error.code})") from None

    def pages(self, path, key=None):
        items = []
        for page in range(1, 101):
            separator = "&" if "?" in path else "?"
            document = self.get(f"{path}{separator}per_page=100&page={page}")
            batch = document.get(key) if key and isinstance(document, dict) else document
            if not isinstance(batch, list):
                raise ValueError("Unverifiable paginated GitHub response")
            items.extend(batch)
            if len(batch) < 100:
                return items
        raise ValueError("GitHub pagination limit exceeded; refusing incomplete data")

    def tags(self):
        return [entry["name"] for entry in self.pages("/tags")]

    def tag_commit(self, tag):
        version(tag)
        document = self.get("/git/ref/tags/" + urllib.parse.quote(tag, safe=""))
        obj = document["object"]
        for _ in range(8):
            if obj.get("type") == "commit" and SHA.fullmatch(obj.get("sha", "")):
                return obj["sha"]
            if obj.get("type") != "tag" or not SHA.fullmatch(obj.get("sha", "")):
                break
            obj = self.get("/git/tags/" + obj["sha"])["object"]
        raise ValueError("Cannot verify the remote release tag's commit")
