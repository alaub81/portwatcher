"""Installation fails closed on altered downloads, wrong versions and invalid assets."""

import io
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tools import toolchain


class ToolchainTests(unittest.TestCase):
    def test_checksum_mismatch_discards_download(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "tool"
            with patch.object(
                toolchain.urllib.request, "urlopen", return_value=io.BytesIO(b"wrong")
            ):
                with self.assertRaisesRegex(ValueError, "checksum"):
                    toolchain.download("https://example.invalid/tool", "0" * 64, path)
            self.assertFalse(path.exists())

    def test_version_check_rejects_mismatch_and_cli_failure(self):
        expected = toolchain.specifications()["shellcheck"]["version"]
        for version in ("unrelated", expected + "1", "999.999.999"):
            result = subprocess.CompletedProcess([], 0, stdout=version, stderr="")
            with patch.object(toolchain.subprocess, "run", return_value=result):
                with self.assertRaisesRegex(ValueError, "Expected"):
                    toolchain.require("shellcheck")
        with patch.object(toolchain.subprocess, "run", side_effect=FileNotFoundError):
            with self.assertRaises(FileNotFoundError):
                toolchain.require("shellcheck")

    def test_unsupported_platform_is_explicit_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            with (
                patch.object(toolchain, "BIN", Path(directory) / "bin"),
                patch.object(toolchain.shutil, "which", return_value=None),
                self.assertRaisesRegex(ValueError, "no asset"),
            ):
                toolchain.install("hadolint", target="unsupported-cpu")
