"""The scan policy keeps full evidence while gating only fixable CRITICAL findings."""

import copy
import json
import subprocess
import tempfile
import unittest
from datetime import date
from pathlib import Path

from tools.scan_images import gate_report, load_exceptions, scan_image


def vulnerability(severity="CRITICAL", status="fixed", fixed="2", **extra):
    return {
        "VulnerabilityID": "CVE-2099-1234",
        "PkgName": "test-package",
        "InstalledVersion": "1",
        "FixedVersion": fixed,
        "Severity": severity,
        "Status": status,
        **extra,
    }


def report(*findings):
    return {
        "SchemaVersion": 2,
        "ArtifactName": "test-image",
        "ArtifactType": "container_image",
        "Metadata": {"ImageConfig": {"os": "linux", "architecture": "amd64"}},
        "Results": [{"Target": "os-packages", "Vulnerabilities": list(findings)}],
    }


class ScanPolicyTests(unittest.TestCase):
    def test_only_fixable_critical_is_in_gate(self):
        findings = [
            vulnerability("HIGH"),
            vulnerability("HIGH", "affected", ""),
            vulnerability(),
            vulnerability(status="affected", fixed=""),
            vulnerability(status=None),
            vulnerability(status="will_not_fix", fixed="2"),
        ]
        raw = report(*findings)
        before = copy.deepcopy(raw)
        gate = gate_report(raw, "portwatcher", [])
        self.assertEqual(gate["Results"][0]["Vulnerabilities"], [findings[2], findings[4]])
        self.assertEqual(raw, before)

    def test_scoped_exception_never_changes_full_evidence(self):
        finding = vulnerability(PkgPath="app/package")
        entry = {
            "image": "portwatcher",
            "id": finding["VulnerabilityID"],
            "package": "test-package",
            "version": "1",
            "path": "app/package",
            "reason": "Test only",
            "approved_by": "Test owner",
            "expires": "2099-01-01",
        }
        raw = report(finding)
        self.assertEqual(
            gate_report(raw, "portwatcher", [entry])["Results"][0]["Vulnerabilities"], []
        )
        for key in ("image", "id", "package", "version", "path"):
            changed = dict(entry, **{key: "different"})
            self.assertEqual(
                len(gate_report(raw, "portwatcher", [changed])["Results"][0]["Vulnerabilities"]), 1
            )
        self.assertEqual(len(raw["Results"][0]["Vulnerabilities"]), 1)

    def test_invalid_or_expired_exceptions_fail(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "exceptions.json"
            for document in ({"exceptions": [{}]}, {"exceptions": "invalid"}, {"other": []}):
                path.write_text(json.dumps(document))
                with self.assertRaises((ValueError, TypeError)):
                    load_exceptions(path)
            entry = {
                "image": "portwatcher",
                "id": "CVE-2099-1234",
                "package": "test",
                "version": "1",
                "reason": "Test",
                "approved_by": "Owner",
                "expires": "2026-01-01",
            }
            path.write_text(json.dumps({"exceptions": [entry]}))
            with self.assertRaisesRegex(ValueError, "Expired"):
                load_exceptions(path, today=date(2026, 1, 1))
            entry["expires"] = "2099-01-01"
            path.write_text(json.dumps({"exceptions": [entry]}))
            self.assertEqual(len(load_exceptions(path)), 1)
            entry["package"] = "*"
            path.write_text(json.dumps({"exceptions": [entry]}))
            with self.assertRaisesRegex(ValueError, "Wildcard"):
                load_exceptions(path)

    def run_pipeline(self, raw, fail=None):
        calls = []

        def run(command, **kwargs):
            calls.append(command)
            if command[1] == "image":
                if fail == "scan":
                    raise subprocess.CalledProcessError(2, command)
                Path(command[command.index("--output") + 1]).write_text(json.dumps(raw))
            elif "sarif" in command:
                if fail == "sarif":
                    raise subprocess.CalledProcessError(2, command)
                source = json.loads(Path(command[-1]).read_text())
                Path(command[command.index("--output") + 1]).write_text(
                    json.dumps({"runs": [{"results": source["Results"]}]})
                )
            else:
                if fail == "table":
                    raise subprocess.CalledProcessError(2, command)
                if command[command.index("--severity") + 1] == "CRITICAL":
                    gate = json.loads(Path(command[-1]).read_text())
                    if gate["Results"][0]["Vulnerabilities"]:
                        raise subprocess.CalledProcessError(1, command)
            return subprocess.CompletedProcess(command, 0)

        with tempfile.TemporaryDirectory() as directory:
            error = None
            try:
                scan_image(
                    Path(directory),
                    "portwatcher",
                    "test:local",
                    "linux/amd64",
                    "docker",
                    [],
                    run=run,
                )
            except (RuntimeError, ValueError, subprocess.SubprocessError) as caught:
                error = caught
            evidence = {
                path.suffix + ("gate" if ".gate." in path.name else ""): path.read_text()
                for path in Path(directory).iterdir()
            }
        return calls, evidence, error

    def test_high_is_reported_without_blocking_and_critical_blocks_with_reports(self):
        for finding, blocks in (
            (vulnerability("HIGH"), False),
            (vulnerability(), True),
            (vulnerability(status="affected", fixed=""), False),
        ):
            calls, evidence, error = self.run_pipeline(report(finding))
            self.assertEqual(error is not None, blocks)
            self.assertEqual(sum(call[1] == "image" for call in calls), 1)
            high = next(call for call in calls if "HIGH" in call)
            self.assertEqual(high[high.index("--exit-code") + 1], "0")
            self.assertIn(finding, json.loads(evidence[".json"])["Results"][0]["Vulnerabilities"])
            self.assertIn(".sarif", evidence)
            self.assertEqual(len(calls), 4)

    def test_incomplete_or_wrong_platform_report_never_passes(self):
        _, _, error = self.run_pipeline({"SchemaVersion": 2})
        self.assertIsNotNone(error)
        raw = report(vulnerability("HIGH"))
        raw["Metadata"]["ImageConfig"]["architecture"] = "arm64"
        calls, evidence, error = self.run_pipeline(raw)
        self.assertIsNotNone(error)
        self.assertEqual(len(calls), 1)
        self.assertIn(".json", evidence)
        self.assertNotIn(".sarif", evidence)

    def test_scan_and_conversion_errors_are_not_success(self):
        for failure in ("scan", "sarif", "table"):
            calls, evidence, error = self.run_pipeline(report(vulnerability("HIGH")), fail=failure)
            self.assertIsNotNone(error)
            if failure == "sarif":
                self.assertIn(".json", evidence)
                self.assertNotIn(".sarif", evidence)
                self.assertEqual(len(calls), 4)
        _, _, error = self.run_pipeline({"invalid": "report"})
        self.assertIsNotNone(error)
