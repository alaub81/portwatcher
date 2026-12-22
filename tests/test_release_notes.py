"""Release notes include direct commits, escape titles and preserve existing notes."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

from tools.create_release_notes import publication_images, publish_notes, render
from tools.release_common import previous_tag


class ReleaseNotesTests(unittest.TestCase):
    def setUp(self):
        self.sha = "a" * 40
        self.digest = "sha256:" + "b" * 64
        self.images = {"portwatcher": ("ghcr.io/owner/portwatcher", self.digest)}

    def test_numeric_predecessor_uses_only_supplied_reachable_stable_tags(self):
        self.assertEqual(
            previous_tag("v1.10.0", ["v1.9.9", "v1.8.0", "v2.0.0", "v1.10.0-rc.1"]), "v1.9.9"
        )
        self.assertIsNone(previous_tag("v1.0.0", ["v2.0.0"]))

    def test_direct_commits_are_linked_and_active_content_is_escaped(self):
        notes = render(
            "v1.1.0",
            "v1.0.0",
            [(self.sha, "<script> [link](https://bad.invalid) @all `code`")],
            "owner/repository",
            self.images,
        )
        self.assertIn("/commit/" + self.sha, notes)
        self.assertIn("/compare/v1.0.0...v1.1.0", notes)
        self.assertNotIn("<script>", notes)
        self.assertNotIn("@all", notes)
        self.assertNotIn("[link](", notes)
        self.assertIn(self.digest, notes)

    def test_initial_empty_and_multiple_image_notes_have_complete_links(self):
        images = dict(self.images, helper=("ghcr.io/owner/helper", self.digest))
        notes = render(
            "v1.0.0", None, [], "owner/repository", images, migration="Keep credentials."
        )
        self.assertIn("/tree/v1.0.0", notes)
        self.assertIn("No new non-merge commits", notes)
        self.assertIn("| helper |", notes)
        self.assertIn("Keep credentials.", notes)
        self.assertIn("geoip-db", notes)

    def test_invalid_tags_digests_commits_or_image_paths_fail(self):
        for tag in ("invalid", "v1.0.0-rc.1", "v01.0.0"):
            with self.subTest(tag=tag), self.assertRaises(ValueError):
                render(tag, None, [], "owner/repository", self.images)
        for image in (("ghcr.io/owner/portwatcher", "invalid"), ("evil|markdown", self.digest)):
            with self.assertRaises(ValueError):
                render("v1.0.0", None, [], "owner/repository", {"portwatcher": image})

    def test_existing_releases_and_drafts_are_preserved(self):
        for draft in (True, False):
            api = Mock()
            api.get.return_value = {"tag_name": "v1.0.0", "draft": draft, "body": "Hand edited"}
            execute = Mock()
            publish_notes("v1.0.0", "owner/repository", Path("notes.md"), True, api, execute)
            execute.assert_not_called()

    def test_api_errors_propagate_and_creation_verifies_existing_remote_tag(self):
        api = Mock()
        api.get.side_effect = OSError("offline")
        execute = Mock()
        with self.assertRaises(OSError):
            publish_notes("v1.0.0", "owner/repository", Path("notes.md"), True, api, execute)
        execute.assert_not_called()
        api.get.side_effect = None
        api.get.return_value = None
        publish_notes("v1.0.0", "owner/repository", Path("notes.md"), False, api, execute)
        args = execute.call_args.args
        self.assertIn("--verify-tag", args)
        self.assertIn("--notes-file", args)
        self.assertIn("--latest=false", args)

    def test_receipts_require_both_platforms_and_matching_plan(self):
        entry = {"ref": "v1.0.0", "sha": self.sha, "repository": "ghcr.io/owner/portwatcher"}
        checked = {
            "entry": entry,
            "images": {
                arch: {"id": self.digest, "manifest": self.digest} for arch in ("amd64", "arm64")
            },
        }
        published = {
            "entry": entry,
            "digest": self.digest,
            "platforms": {arch: self.digest for arch in ("amd64", "arm64")},
            "aliases": ["1.0.0"],
            "annotations": {
                "io.portwatcher.release.commit": self.sha,
                "io.portwatcher.release.tag": "v1.0.0",
            },
        }
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "checked-images.json").write_text(json.dumps(checked))
            (root / "published.json").write_text(json.dumps(published))
            images, _ = publication_images("v1.0.0", self.sha, entry, root)
            self.assertEqual(images, self.images)
            published["platforms"].pop("arm64")
            (root / "published.json").write_text(json.dumps(published))
            with self.assertRaises(ValueError):
                publication_images("v1.0.0", self.sha, entry, root)
