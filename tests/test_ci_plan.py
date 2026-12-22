"""Behavioral coverage for conservative planning and the final CI decision."""

import copy
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from tools.ci_plan import PLATFORMS, changed_files, plan
from tools.ci_result import accepted
from tools.secret_check import log_range


class PlanTests(unittest.TestCase):
    def test_docs_and_empty_changes_have_no_runtime_matrix(self):
        for files in (
            [],
            ["README.md", "docs/guide.md"],
            ["LICENSE", ".github/ISSUE_TEMPLATE/bug.md"],
        ):
            with self.subTest(files=files):
                self.assertEqual(
                    plan(files),
                    {
                        "tests": False,
                        "images": False,
                        "dependencies": False,
                        "matrix": {"include": []},
                    },
                )

    def test_lint_only_still_runs_offline_regressions(self):
        result = plan(["lint-tools.json", "ruff.toml"])
        self.assertTrue(result["tests"])
        self.assertFalse(result["images"])

    def test_runtime_automation_filters_and_unknown_files_force_full_checks(self):
        for path in (
            "resources/portwatcher/portwatcher.py",
            "resources/portwatcher/README.md",
            "resources/portwatcher/.dockerignore",
            ".gitignore",
            "compose.yml",
            "tests/test_portwatcher.py",
            "tools/ci_plan.py",
            "shared/helper.py",
            ".github/workflows/ci.yml",
            "unexpected.txt",
        ):
            with self.subTest(path=path):
                self.assertEqual(plan([path])["matrix"]["include"], PLATFORMS)
                self.assertTrue(plan([path])["tests"])
        self.assertEqual(plan(None)["matrix"]["include"], PLATFORMS)

    def test_missing_and_historical_diff_falls_back_to_full(self):
        for base in (None, "0" * 40, "invalid", "f" * 40):
            self.assertIsNone(changed_files(base, "e" * 40))

    def test_real_diff_includes_deleted_build_inputs_on_rename(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)

            def git(*args):
                return subprocess.run(
                    ["git", *args], cwd=root, check=True, capture_output=True, text=True
                ).stdout.strip()

            git("init", "-q")
            (root / "resources").mkdir()
            (root / "resources/input").write_text("content\n")
            git("add", ".")
            git(
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.invalid",
                "commit",
                "-qm",
                "Initial",
            )
            base = git("rev-parse", "HEAD")
            (root / "docs").mkdir()
            (root / "resources/input").rename(root / "docs/moved.md")
            git("add", "-A")
            git(
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.invalid",
                "commit",
                "-qm",
                "Move",
            )
            head = git("rev-parse", "HEAD")
            files = changed_files(base, head, directory)
            self.assertIn("resources/input", files)
            self.assertTrue(plan(files)["images"])
            self.assertEqual(log_range(base, head, directory), base + ".." + head)
            self.assertIsNone(log_range("f" * 40, head, directory))
            self.assertIsNone(changed_files("f" * 40, head, directory))


class ResultTests(unittest.TestCase):
    def result(self, images):
        p = plan(None if images else ["README.md"])
        return {
            "plan": {
                "result": "success",
                "outputs": {key: json.dumps(value) for key, value in p.items()},
            },
            "checks": {"result": "success"},
            "secrets": {"result": "success"},
            "images": {"result": "success" if images else "skipped"},
        }

    def test_successful_full_and_docs_paths(self):
        self.assertTrue(accepted(self.result(True)))
        self.assertTrue(accepted(self.result(False)))

    def test_failures_cancellations_and_unexpected_skips_never_pass(self):
        for job in ("plan", "checks", "secrets", "images"):
            for outcome in ("failure", "cancelled", "skipped", "timed_out"):
                value = self.result(True)
                value[job]["result"] = outcome
                self.assertFalse(accepted(value), (job, outcome))
        docs = self.result(False)
        docs["images"]["result"] = "failure"
        self.assertFalse(accepted(docs))

    def test_missing_outputs_and_incomplete_matrix_do_not_pass(self):
        for change in (
            {},
            {"images": "false"},
            {"images": "true", "tests": "true", "matrix": "{}"},
        ):
            value = self.result(True)
            value["plan"]["outputs"] = change
            self.assertFalse(accepted(value))
        value = self.result(True)
        value["plan"]["outputs"]["matrix"] = json.dumps({"include": PLATFORMS[:1]})
        self.assertFalse(accepted(value))
        value = copy.deepcopy(self.result(False))
        value.pop("secrets")
        self.assertFalse(accepted(value))
