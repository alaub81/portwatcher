"""Negative checks for the validation helpers themselves."""

import json
import tempfile
import unittest
from pathlib import Path

from lint import check_env, check_markdown, check_text, load_yaml, unique_pairs


class ValidationTests(unittest.TestCase):
    def test_yaml_rejects_duplicate_nested_keys(self):
        with self.assertRaisesRegex(ValueError, "duplicate key"):
            load_yaml("services:\n  app:\n    image: first\n    image: second\n")
        self.assertEqual(load_yaml("value: 1\n"), [{"value": 1}])

    def test_json_rejects_duplicates(self):
        with self.assertRaisesRegex(ValueError, "duplicate key"):
            json.loads('{"value": 1, "value": 2}', object_pairs_hook=unique_pairs)

    def test_env_rejects_duplicates_and_inline_comments(self):
        for text in ("PORT=1\nPORT=2\n", "PORT=1 # comment\n", "invalid line"):
            with self.subTest(text=text), self.assertRaises(ValueError):
                check_env(text)
        check_env("# Comment\nPORT=5555\n")

    def test_links_fences_and_examples_are_checked(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "README.md"
            path.write_text("# Example\n")
            check_markdown(path, "[Here](#example)\n```yaml\nvalue: 1\n```\n")
            for text in (
                "[Missing](missing.md)\n",
                "[Missing](#missing)\n",
                "```yaml\nvalue: 1\nvalue: 2\n```\n",
                "```sh\nif\n```\n",
                "```text\nunclosed\n",
            ):
                with self.subTest(text=text), self.assertRaises(Exception):
                    check_markdown(path, text)

    def test_text_rejects_conflicts_and_invalid_line_endings(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "example.txt"
            for text in ("missing newline", "CRLF\r\n", "<<<<<<< conflict\n", "trailing \n"):
                path.write_bytes(text.encode())
                with self.subTest(text=text), self.assertRaises(ValueError):
                    check_text(path)
            path.write_text("valid\n")
            self.assertEqual(check_text(path), "valid\n")
