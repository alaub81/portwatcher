"""Dependency ownership and coherent native-tool updates are enforced locally."""

import copy
import json
import re
import unittest
from pathlib import Path

import yaml

from tools.ci_plan import plan
from tools.toolchain import resolved_specifications

ROOT = Path(__file__).resolve().parents[1]


class DependencyPolicyTests(unittest.TestCase):
    def setUp(self):
        self.config = json.loads((ROOT / "renovate.json").read_text())
        self.manifest = json.loads((ROOT / "lint-tools.json").read_text())

    def test_native_regex_captures_every_actual_asset_and_checksum(self):
        manager = next(
            item
            for item in self.config["customManagers"]
            if item.get("datasourceTemplate") == "github-release-attachments"
        )
        patterns = [
            re.sub(r"\(\?<([A-Za-z]\w*)>", r"(?P<\1>", pattern)
            for pattern in manager["matchStrings"]
        ]
        found = []
        for outer in re.finditer(patterns[0], (ROOT / "lint-tools.json").read_text()):
            for inner in re.finditer(patterns[1], outer[0]):
                found.append((outer["depName"], inner["currentValue"], inner["currentDigest"]))
        expected = [
            (spec["repository"], asset["version"], asset["sha256"])
            for spec in self.manifest.values()
            for asset in spec["assets"].values()
        ]
        self.assertCountEqual(found, expected)
        self.assertEqual(len(expected), 18)

    def test_partial_tool_update_or_bad_checksum_fails_before_install(self):
        resolved = resolved_specifications(self.manifest)
        tag = self.manifest["shellcheck"]["assets"]["linux-x86_64"]["version"]
        current = tag.removeprefix("v")
        self.assertEqual(resolved["shellcheck"]["version"], current)
        self.assertIn(
            f"/{tag}/shellcheck-{tag}.linux.x86_64.tar.gz",
            resolved["shellcheck"]["assets"]["linux-x86_64"][0],
        )
        broken = copy.deepcopy(self.manifest)
        broken["shellcheck"]["assets"]["linux-x86_64"]["version"] = (
            f"v{int(current.split('.')[0]) + 1}.0.0"
        )
        with self.assertRaisesRegex(ValueError, "one stable release"):
            resolved_specifications(broken)
        broken = copy.deepcopy(self.manifest)
        broken["hadolint"]["assets"]["linux-arm64"]["sha256"] = "invalid"
        with self.assertRaisesRegex(ValueError, "checksum"):
            resolved_specifications(broken)

    def test_only_explicit_development_allowlist_can_automerge(self):
        self.assertFalse(self.config["automerge"])
        self.assertFalse(self.config["platformAutomerge"])
        self.assertFalse(self.config["ignoreTests"])
        allowed = [rule for rule in self.config["packageRules"] if rule.get("automerge") is True]
        self.assertEqual(len(allowed), 1)
        rule = allowed[0]
        self.assertEqual(set(rule["matchPackageNames"]), {"ruff", "PyYAML"})
        self.assertEqual(rule["matchFileNames"], ["tests/requirements-lint.txt"])
        self.assertEqual(set(rule["matchUpdateTypes"]), {"minor", "patch"})
        self.assertEqual(rule["rebaseWhen"], "behind-base-branch")
        self.assertFalse(rule["platformAutomerge"])
        self.assertEqual(self.config["minimumReleaseAge"], "3 days")
        self.assertEqual(self.config["prConcurrentLimit"], 3)

    def test_dependabot_has_no_competing_version_prs(self):
        dependabot = yaml.safe_load((ROOT / ".github/dependabot.yml").read_text())
        self.assertTrue(dependabot["updates"])
        self.assertTrue(
            all(entry["open-pull-requests-limit"] == 0 for entry in dependabot["updates"])
        )
        self.assertFalse(self.config["vulnerabilityAlerts"]["enabled"])

    def test_dependency_changes_plan_the_real_validator(self):
        for name in ("renovate.json", "lint-tools.json", ".renovate-version", "tools/toolchain.py"):
            self.assertTrue(plan([name])["dependencies"], name)
        self.assertFalse(plan(["docs/configuration.md"])["dependencies"])
