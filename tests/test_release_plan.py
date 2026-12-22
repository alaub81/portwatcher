"""Release approval, stable tag selection and conservative reuse decisions."""

import io
import json
import subprocess
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import Mock, patch

from tools.release_common import GitHub, aliases, previous_tag
from tools.release_plan import (
    approved,
    build_paths,
    choose_mode,
    latest_ci,
    registry_source,
    select_tag,
    wait_for_ci,
)


class ReleasePlanTests(unittest.TestCase):
    def setUp(self):
        self.sha = "a" * 40
        self.run = {
            "id": 12,
            "head_sha": self.sha,
            "event": "push",
            "head_branch": "main",
            "head_repository": {"id": 1},
            "workflow_id": 2,
            "run_number": 4,
            "run_attempt": 1,
            "status": "completed",
            "conclusion": "success",
        }

    def wait(self, responses, budget=100):
        clock = [0]
        sleeps = []

        def sleep(seconds):
            clock[0] += seconds
            sleeps.append(seconds)

        result = wait_for_ci(
            Mock(side_effect=responses),
            self.sha,
            "main",
            1,
            2,
            timeout=budget,
            clock=lambda: clock[0],
            sleep=sleep,
        )
        return result, sleeps

    def test_waits_for_missing_queued_running_and_new_attempt(self):
        queued = dict(self.run, status="queued", conclusion=None)
        running = dict(self.run, run_attempt=2, status="in_progress", conclusion=None)
        success = dict(running, status="completed", conclusion="success")
        result, sleeps = self.wait([[], [queued], [self.run, running], [success]])
        self.assertEqual(sleeps, [30, 30, 30])
        self.assertEqual(result["run_attempt"], 2)

    def test_terminal_failure_and_api_errors_block_immediately(self):
        for conclusion in ("failure", "cancelled", "skipped", "timed_out", "neutral", None):
            with (
                self.subTest(conclusion=conclusion),
                self.assertRaisesRegex(ValueError, "did not succeed"),
            ):
                self.wait([[dict(self.run, conclusion=conclusion)]])
        with self.assertRaises(OSError):
            self.wait([OSError("API unavailable")])
        with self.assertRaisesRegex(ValueError, "state"):
            self.wait([[dict(self.run, status="unknown")]])

    def test_untrusted_or_missing_ci_never_approves(self):
        for changes in (
            {"head_sha": "b" * 40},
            {"head_branch": "feature"},
            {"event": "pull_request"},
            {"head_repository": {"id": 99}},
            {"workflow_id": 999},
        ):
            runs = [dict(self.run, **changes)]
            with self.subTest(changes=changes), self.assertRaisesRegex(ValueError, "Timed out"):
                self.wait([runs] * 4, budget=60)
        with self.assertRaises(ValueError):
            latest_ci([dict(self.run, run_number="4")], self.sha, "main", 1, 2)

    def test_newest_failure_overrides_old_success_and_wait_budget_is_bounded(self):
        with self.assertRaisesRegex(ValueError, "did not succeed"):
            self.wait([[self.run, dict(self.run, run_attempt=2, conclusion="failure")]])
        _, sleeps = self.wait([[dict(self.run, status="waiting")], [self.run]], budget=7)
        self.assertEqual(sleeps, [7])
        self.assertEqual(self.wait([[self.run]], budget=0)[1], [])

    def approval_api(self, jobs):
        api = Mock()
        api.get.side_effect = [
            {"id": 1, "default_branch": "main"},
            {"id": 2, "path": ".github/workflows/ci.yml", "state": "active"},
        ]
        api.pages.side_effect = [[self.run], jobs]
        return api

    def test_approval_requires_the_successful_aggregate_from_that_exact_attempt(self):
        api = self.approval_api(
            [{"id": 50, "name": "CI required", "status": "completed", "conclusion": "success"}]
        )
        result = approved(api, self.sha, timeout=0)
        self.assertEqual(result["required_job_id"], 50)
        self.assertIn("/attempts/1/jobs", api.pages.call_args.args[0])

    def test_legacy_or_failed_aggregate_cannot_approve_a_release(self):
        for jobs in (
            [],
            [{"id": 50, "name": "CI required", "status": "completed", "conclusion": "failure"}],
            [{"id": 50, "name": "old syntax test", "status": "completed", "conclusion": "success"}],
        ):
            with self.subTest(jobs=jobs), self.assertRaisesRegex(ValueError, "aggregate"):
                approved(self.approval_api(jobs), self.sha, timeout=0)

    def test_stable_selection_and_aliases_do_not_regress(self):
        tags = ["v1.9.9", "v1.10.0", "v1.10.1", "v2.0.0-rc.1", "v01.0.0", "v2.0.0"]
        self.assertEqual(select_tag(tags, "schedule", "v1.9.9"), "v2.0.0")
        self.assertEqual(select_tag(["v3.0.0-rc.1", "nonsense"], "schedule"), None)
        self.assertEqual(aliases("v1.9.9", tags), ["1.9.9", "1.9"])
        self.assertEqual(aliases("v1.10.0", tags), ["1.10.0"])
        self.assertEqual(aliases("v1.10.1", tags), ["1.10.1", "1.10", "1"])
        self.assertIn("latest", aliases("v2.0.0", tags))
        with self.assertRaises(ValueError):
            select_tag(tags, "workflow_dispatch", "v2.0.0-rc.1")
        self.assertEqual(previous_tag("v1.10.1", ["v1.9.9", "v3.0.0", "v1.10.0"]), "v1.10.0")

    def test_retry_and_docs_reuse_but_refresh_runtime_and_missing_source_build(self):
        digest = "ghcr.io/owner/portwatcher@sha256:" + "b" * 64
        inspect = Mock(side_effect=[None, digest])
        args = ("v1.1.0", self.sha, "v1.0.0", ["README.md"], "ghcr.io/owner/portwatcher")
        self.assertEqual(
            choose_mode(*args, previous_sha="c" * 40, inspect=inspect), ("reuse", digest)
        )
        self.assertEqual(inspect.call_count, 2)
        # A published target is reused even when the original version contained code changes.
        self.assertEqual(choose_mode(*args, inspect=lambda *a: digest), ("reuse", digest))
        for refresh, files in (
            (True, ["README.md"]),
            (False, ["resources/portwatcher/app.py"]),
            (False, None),
        ):
            result = choose_mode(
                "v1.1.0",
                self.sha,
                "v1.0.0",
                files,
                "ghcr.io/owner/portwatcher",
                refresh=refresh,
                inspect=lambda *a: None,
            )
            self.assertEqual(result, ("build", ""))

    def test_registry_auth_or_network_error_is_not_absence(self):
        reference = "ghcr.io/owner/portwatcher:1.0.0"
        for message in ("unauthorized", "network unavailable", "DNS host not found"):
            with self.subTest(message=message), self.assertRaises(ValueError):
                registry_source(
                    "ghcr.io/owner/portwatcher",
                    "v1.0.0",
                    self.sha,
                    execute=Mock(side_effect=subprocess.CalledProcessError(1, [], stderr=message)),
                )
        for message in ("manifest unknown", reference + ": not found"):
            self.assertIsNone(
                registry_source(
                    "ghcr.io/owner/portwatcher",
                    "v1.0.0",
                    self.sha,
                    execute=Mock(side_effect=subprocess.CalledProcessError(1, [], stderr=message)),
                )
            )

    def test_verified_registry_source_needs_both_architectures_and_commit_proof(self):
        digest = "sha256:" + "b" * 64
        raw = {
            "annotations": {
                "io.portwatcher.release.commit": self.sha,
                "io.portwatcher.release.tag": "v1.0.0",
            },
            "manifests": [
                {"digest": "sha256:" + ch * 64, "platform": {"os": "linux", "architecture": arch}}
                for arch, ch in (("amd64", "c"), ("arm64", "d"))
            ],
        }
        execute = Mock(side_effect=[json.dumps({"digest": digest}), json.dumps(raw)])
        self.assertTrue(
            registry_source("ghcr.io/owner/portwatcher", "v1.0.0", self.sha, execute).endswith(
                digest
            )
        )
        raw["annotations"] = {}
        execute = Mock(side_effect=[json.dumps({"digest": digest}), json.dumps(raw)])
        self.assertIsNone(registry_source("ghcr.io/owner/portwatcher", "v1.0.0", self.sha, execute))

    def test_legacy_and_resources_layouts_use_the_selected_source(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            with self.assertRaises(ValueError):
                build_paths(root)
            (root / "Dockerfile").touch()
            self.assertEqual(build_paths(root)[0], str(root))
            modern = root / "resources/portwatcher/Dockerfile"
            modern.parent.mkdir(parents=True)
            modern.touch()
            self.assertEqual(build_paths(root), (str(modern.parent), str(modern)))


class GitHubReadTests(unittest.TestCase):
    def test_only_404_can_mean_absent(self):
        api = GitHub("owner/repository", "test-token")
        for status in (401, 403, 429, 500):
            error = urllib.error.HTTPError("https://example.invalid", status, "failure", {}, None)
            with patch("urllib.request.urlopen", side_effect=error), self.assertRaises(ValueError):
                api.get("/releases/tags/v1.0.0", missing=True)
        error = urllib.error.HTTPError("https://example.invalid", 404, "missing", {}, None)
        with patch("urllib.request.urlopen", side_effect=error):
            self.assertIsNone(api.get("/releases/tags/v1.0.0", missing=True))

    def test_annotated_tags_and_pagination_are_followed_without_creating_tags(self):
        api = GitHub("owner/repository")
        with patch.object(
            api,
            "get",
            side_effect=[
                {"object": {"type": "tag", "sha": "b" * 40}},
                {"object": {"type": "commit", "sha": "a" * 40}},
            ],
        ):
            self.assertEqual(api.tag_commit("v1.0.0"), "a" * 40)
        with patch.object(
            api, "get", side_effect=[[{"name": "v1.0.0"}] * 100, [{"name": "v2.0.0"}]]
        ):
            self.assertEqual(len(api.tags()), 101)
        with (
            patch.object(api, "get", return_value={"unexpected": []}),
            self.assertRaises(ValueError),
        ):
            api.tags()

    def test_invalid_json_does_not_count_as_empty_success(self):
        with (
            patch("urllib.request.urlopen", return_value=io.BytesIO(b"invalid")),
            self.assertRaises(ValueError),
        ):
            GitHub("owner/repository").get("")
