"""Publication must use precisely the images validated on both platforms."""

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from tools.release_image import identity, publish, scan, verify_index


class RegistryFixture:
    def __init__(self):
        self.calls = []
        self.ids = {"amd64": "sha256:" + "a" * 64, "arm64": "sha256:" + "b" * 64}
        self.platforms = {"amd64": "sha256:" + "c" * 64, "arm64": "sha256:" + "d" * 64}
        self.index = "sha256:" + "e" * 64
        self.annotations = {}
        self.bad_push = False
        self.bad_alias = False
        self.omit_arch = False

    def execute(self, *args, **kwargs):
        self.calls.append(args)
        if args[:3] == ("docker", "image", "inspect"):
            arch = args[-1].split(":")[-1]
            return json.dumps([{"Id": self.ids[arch], "Os": "linux", "Architecture": arch}])
        if args[:4] == ("docker", "buildx", "imagetools", "create"):
            if "--annotation" in args:
                self.annotations = dict(
                    args[i + 1][len("index:") :].split("=", 1)
                    for i, value in enumerate(args)
                    if value == "--annotation"
                )
            return ""
        if args[:4] == ("docker", "buildx", "imagetools", "inspect"):
            reference = args[4]
            if args[-1] == "--raw":
                digest = reference.rsplit("@", 1)[-1]
                for arch in self.platforms:
                    if digest == self.platforms[arch]:
                        return json.dumps(
                            {
                                "config": {
                                    "digest": "sha256:" + "f" * 64
                                    if self.bad_push
                                    else self.ids[arch]
                                }
                            }
                        )
                platforms = list(self.platforms)[:1] if self.omit_arch else self.platforms
                return json.dumps(
                    {
                        "annotations": self.annotations,
                        "manifests": [
                            {
                                "digest": self.platforms[arch],
                                "platform": {"os": "linux", "architecture": arch},
                            }
                            for arch in platforms
                        ],
                    }
                )
            digest = next(
                (value for arch, value in self.platforms.items() if reference.endswith("-" + arch)),
                self.index,
            )
            if self.bad_alias and ":checked-" not in reference:
                digest = "sha256:" + "f" * 64
            return json.dumps({"digest": digest})
        return ""


class ReleaseImageTests(unittest.TestCase):
    def setUp(self):
        self.registry = RegistryFixture()
        self.entry = {
            "ref": "v1.0.0",
            "sha": "a" * 40,
            "repository": "ghcr.io/owner/portwatcher",
            "mode": "build",
            "source": "",
            "aliases": ["1.0.0", "1.0", "1", "latest"],
        }
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.reports = Path(self.temporary.name)
        self.checked = {
            arch: {"id": value, "manifest": None} for arch, value in self.registry.ids.items()
        }
        self.receipt()

    def receipt(self):
        (self.reports / "checked-images.json").write_text(
            json.dumps({"entry": self.entry, "images": self.checked})
        )

    def publish(self, tags=None):
        with patch.dict(
            os.environ,
            GITHUB_RUN_ID="123",
            GITHUB_RUN_ATTEMPT="2",
            GITHUB_REPOSITORY="owner/portwatcher",
        ):
            publish(
                self.entry,
                self.reports,
                tags or ["v1.0.0"],
                execute=self.registry.execute,
                verify_tag=lambda tag: self.entry["sha"],
            )

    def test_publishes_config_identical_images_without_any_build_and_verifies_aliases(self):
        self.publish()
        document = json.loads((self.reports / "published.json").read_text())
        self.assertEqual(document["platforms"], self.registry.platforms)
        self.assertEqual(document["digest"], self.registry.index)
        self.assertIn("latest", document["aliases"])
        self.assertFalse(any("build" in call for call in self.registry.calls))
        self.assertEqual(sum(call[:2] == ("docker", "push") for call in self.registry.calls), 2)

    def test_old_release_uses_fresh_tag_eligibility_instead_of_planned_latest(self):
        self.publish(["v1.0.0", "v1.0.1", "v2.0.0"])
        document = json.loads((self.reports / "published.json").read_text())
        self.assertEqual(document["aliases"], ["1.0.0"])

    def test_incomplete_receipt_or_retagged_image_prevents_every_push(self):
        for change in ("missing", "changed"):
            self.checked = {
                arch: {"id": value, "manifest": None} for arch, value in self.registry.ids.items()
            }
            if change == "missing":
                self.checked.pop("arm64")
            else:
                self.checked["arm64"]["id"] = "sha256:" + "f" * 64
            self.receipt()
            with self.assertRaises(ValueError):
                self.publish()
            self.assertFalse(any(call[:2] == ("docker", "push") for call in self.registry.calls))

    def test_registry_rewrite_or_incomplete_index_never_updates_stable_aliases(self):
        for attribute in ("bad_push", "omit_arch"):
            self.registry = RegistryFixture()
            setattr(self.registry, attribute, True)
            with self.subTest(attribute=attribute), self.assertRaises(ValueError):
                self.publish()
            aliases = [
                call
                for call in self.registry.calls
                if call[:4] == ("docker", "buildx", "imagetools", "create")
                and any(arg.endswith(":1.0.0") for arg in call)
            ]
            self.assertEqual(aliases, [])
            self.assertFalse((self.reports / "published.json").exists())

    def test_wrong_public_alias_is_a_failure_without_success_receipt(self):
        self.registry.bad_alias = True
        with self.assertRaisesRegex(ValueError, "alias"):
            self.publish()
        self.assertFalse((self.reports / "published.json").exists())

    def test_moved_remote_tag_blocks_before_push(self):
        with self.assertRaisesRegex(ValueError, "tag moved"):
            publish(
                self.entry,
                self.reports,
                ["v1.0.0"],
                self.registry.execute,
                verify_tag=lambda tag: "b" * 40,
            )
        self.assertFalse(self.registry.calls)

    def test_scan_attempts_both_architectures_and_never_issues_receipt_after_smoke_failure(self):
        probe = Mock(side_effect=[RuntimeError("not ready"), None])
        scanner = Mock()
        with patch("tools.release_image.require"):
            with self.assertRaisesRegex(ValueError, "not ready"):
                scan(self.entry, self.reports, self.registry.execute, probe, scanner)
        self.assertEqual(probe.call_count, 2)
        self.assertEqual(scanner.call_count, 2)
        self.assertFalse((self.reports / "checked-images.json").exists())

    def test_successful_scan_requires_valid_sboms_and_both_architecture_receipts(self):
        def execute(*args, **kwargs):
            if args[0] == "trivy":
                path = Path(args[args.index("--output") + 1])
                path.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6"}))
                return ""
            return self.registry.execute(*args, **kwargs)

        with patch("tools.release_image.require"):
            scan(self.entry, self.reports, execute, Mock(), Mock())
        checked = json.loads((self.reports / "checked-images.json").read_text())
        self.assertEqual(checked["entry"], self.entry)
        self.assertEqual(set(checked["images"]), {"amd64", "arm64"})

    def test_wrong_architecture_or_unexpected_manifest_is_rejected(self):
        with self.assertRaises(ValueError):
            identity("portwatcher-release:amd64", "arm64", self.registry.execute)
        with self.assertRaises(ValueError):
            verify_index({"manifests": []}, self.registry.platforms)
