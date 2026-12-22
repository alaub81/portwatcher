"""Recheck CI immediately before release work; a new pending rerun blocks work."""

import json
import os

from tools.release_common import GitHub
from tools.release_plan import approved, select_tag


def main():
    entry = json.loads(os.environ["RELEASE_ENTRY"])
    api = GitHub(os.environ["GITHUB_REPOSITORY"])
    if api.tag_commit(entry["ref"]) != entry["sha"]:
        raise ValueError("Remote release tag no longer matches the plan")
    if entry.get("event") == "schedule" and select_tag(api.tags(), "schedule") != entry["ref"]:
        raise ValueError("Scheduled refresh no longer selects the newest stable release")
    approved(api, entry["sha"], timeout=0)


if __name__ == "__main__":
    main()
