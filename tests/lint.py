#!/usr/bin/env python3
"""Check every tracked or non-ignored working-tree file without fixing files."""

import importlib.metadata
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from urllib.parse import unquote, urlsplit

from tools.toolchain import specifications

ROOT = Path(__file__).resolve().parents[1]


def unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate key: {key}")
        result[key] = value
    return result


def load_yaml(text):
    import yaml

    class UniqueLoader(yaml.SafeLoader):
        pass

    def mapping(loader, node):
        loader.flatten_mapping(node)
        return unique_pairs(
            (loader.construct_object(key), loader.construct_object(value))
            for key, value in node.value
        )

    UniqueLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, mapping)
    return list(yaml.load_all(text, Loader=UniqueLoader))


def project_files():
    result = subprocess.run(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
        cwd=ROOT,
        check=True,
        capture_output=True,
    )
    return sorted(
        {
            ROOT / name.decode()
            for name in result.stdout.split(b"\0")
            if name and (ROOT / name.decode()).is_file()
        }
    )


def check_versions():
    expected = (ROOT / ".python-version").read_text().strip()
    if ".".join(map(str, sys.version_info[:2])) != expected:
        raise ValueError(f"Python {expected} is required; see docs/development.md")
    for line in (ROOT / "tests/requirements-lint.txt").read_text().splitlines():
        if not line or line.startswith("#"):
            continue
        package, version = line.split("==")
        if importlib.metadata.version(package) != version:
            raise ValueError(
                f"Install {line}: python -m pip install -r tests/requirements-lint.txt"
            )
    tools = specifications()
    for tool in ("shellcheck", "hadolint", "actionlint"):
        spec = tools[tool]
        if not shutil.which(tool):
            raise ValueError(f"Missing {tool}; see docs/development.md")
        version = subprocess.run(
            [tool, *spec["args"]], capture_output=True, text=True, check=True, timeout=15
        )
        if spec["version"] not in re.findall(r"\d+\.\d+\.\d+", version.stdout + version.stderr):
            raise ValueError(f"{tool} {spec['version']} is required; see lint-tools.json")


def check_text(path):
    text = path.read_bytes().decode("utf-8")
    if "\r" in text or (text and not text.endswith("\n")):
        raise ValueError("use UTF-8, LF line endings and a final newline")
    for number, line in enumerate(text.splitlines(), 1):
        if re.match(r"^(<{7}|={7}|>{7})(?: |$)", line):
            raise ValueError(f"line {number}: unresolved merge marker")
        if line != line.rstrip() and not (path.suffix == ".md" and line.endswith("  ")):
            raise ValueError(f"line {number}: trailing whitespace")
    return text


def headings(path):
    result = set()
    fence = False
    for line in path.read_text().splitlines():
        if line.startswith(("```", "~~~")):
            fence = not fence
        match = re.match(r"^#{1,6}\s+(.+)", line) if not fence else None
        if match:
            slug = re.sub(r"[^\w -]", "", match[1].lower()).replace(" ", "-")
            original, number = slug, 0
            while slug in result:
                number += 1
                slug = f"{original}-{number}"
            result.add(slug)
    return result


def check_markdown(path, text):
    fence = None
    contents = []
    for line in text.splitlines():
        marker = re.match(r"^\s*(`{3,}|~{3,})(.*)$", line)
        if marker:
            if fence is None:
                fence = (marker[1], marker[2].strip())
                contents = []
            elif marker[1].startswith(fence[0]) and not marker[2].strip():
                example = "\n".join(contents)
                if fence[1] in ("yaml", "yml"):
                    load_yaml(example)
                elif fence[1] == "json":
                    json.loads(example, object_pairs_hook=unique_pairs)
                elif fence[1] in ("sh", "bash", "shell"):
                    shell = "bash" if fence[1] == "bash" else "sh"
                    subprocess.run(
                        [shell, "-n"], input=example, text=True, check=True, capture_output=True
                    )
                fence = None
            continue
        if fence:
            contents.append(line)
            continue
        for destination in re.findall(r"\]\(<?([^\s<>)]+)>?\)", line):
            link = urlsplit(destination)
            if link.scheme or link.netloc:
                continue
            target = path.parent / unquote(link.path) if link.path else path
            if not target.exists():
                raise ValueError(f"missing local link: {destination}")
            if link.fragment and target.suffix == ".md":
                if unquote(link.fragment) not in headings(target):
                    raise ValueError(f"missing heading: {destination}")
    if fence:
        raise ValueError("unclosed Markdown code fence")


def check_env(text):
    keys = set()
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        match = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)=(.*)", line)
        if not match or match[1] in keys:
            raise ValueError("env examples must contain unique KEY=value assignments")
        keys.add(match[1])
        if re.search(r"\s+#", match[2]):
            raise ValueError("put comments on their own lines in env examples")


def main():
    if len(sys.argv) != 1:
        print("Usage: tests/linter-check.sh (read-only; no arguments)", file=sys.stderr)
        return 2
    try:
        check_versions()
        files = project_files()
    except (
        ValueError,
        importlib.metadata.PackageNotFoundError,
        OSError,
        subprocess.SubprocessError,
    ) as error:
        print(error, file=sys.stderr)
        return 1
    failures = []
    for path in files:
        try:
            text = check_text(path)
            if path.suffix in (".yml", ".yaml"):
                load_yaml(text)
            elif path.suffix == ".json":
                json.loads(text, object_pairs_hook=unique_pairs)
            elif path.suffix == ".md":
                check_markdown(path, text)
            elif path.name.endswith(".env.example"):
                check_env(text)
        except Exception as error:
            failures.append(f"{path.relative_to(ROOT)}: {error}")
    commands = [
        ["ruff", "check", "--no-cache", "."],
        ["ruff", "format", "--check", "--no-cache", "."],
        ["shellcheck", *[str(p) for p in files if p.suffix == ".sh"]],
        ["hadolint", "--config", ".hadolint.yaml", "resources/portwatcher/Dockerfile"],
        [
            "actionlint",
            "-pyflakes=",
            *[str(p) for p in files if p.parent == ROOT / ".github/workflows"],
        ],
    ]
    for command in commands:
        print(f"Checking {command[0]}...", flush=True)
        try:
            subprocess.run(command, cwd=ROOT, check=True, timeout=120)
        except (subprocess.SubprocessError, OSError) as error:
            failures.append(str(error))
    for failure in failures:
        print(failure, file=sys.stderr)
    print(f"Checked {len(files)} repository files; {len(failures)} failed checks.")
    return bool(failures)


if __name__ == "__main__":
    sys.exit(main())
