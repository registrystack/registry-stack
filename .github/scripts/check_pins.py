#!/usr/bin/env python3
"""Check that one external pin has one value wherever it is written.

A tagged container image has one digest, a GitHub Action has one commit, a
tool version or checksum that several workflows set has one value, and a Python
tool that a command installs has one version. A bump that misses a copy fails.
"""

from __future__ import annotations

import re
import subprocess
import sys
from collections import defaultdict
from pathlib import Path
from typing import NamedTuple

ROOT = Path(__file__).resolve().parents[2]
# A long digest may follow on the next line of a Python or Rust string.
IMAGE_RE = re.compile(
    r"(?<![\w./:-])([a-z0-9][a-z0-9._/:-]*:[A-Za-z0-9_][\w.-]*)@sha256:(?:\"\s*\")?([0-9a-f]{64})(?![0-9a-f])"
)
# Each release publishes these images, so each release has its own digest.
OWN_IMAGES = "ghcr.io/registrystack/"
USES_RE = re.compile(r"^[ \t]*(?:-[ \t]+)?uses:[ \t]*[\"']?([\w.-]+/[\w.-]+)((?:/[\w./-]+)?)@([^\s\"'#]+)", re.MULTILINE)
COMMIT_RE = re.compile(r"[0-9a-f]{40}")
WORKFLOW_VALUE_RE = re.compile(
    r"^[ \t]*([A-Z][A-Z0-9_]*_(?:VERSION|SHA256)):[ \t]*[\"']?([^\s\"'#]+)[\"']?[ \t]*(?:#.*)?$", re.MULTILINE
)
PYTHON_TOOL_RE = re.compile(r"--(?:with|from)[ \t]+[\"']?([A-Za-z][\w.-]*)(?:\[[\w,-]+\])?==([\w.]+)")


class Pin(NamedTuple):
    kind: str
    name: str
    value: str


def is_record(path: str) -> bool:
    """Whether a file records a release, so that its pins do not follow a bump.

    Release preparation renews the records in `release/security`.
    """
    records = ("release/manifests/", "release/notes/", "release/security/")
    return "/fixtures/" in path or path.endswith("CHANGELOG.md") or path.startswith(records)


def pins(path: str, text: str) -> list[tuple[Pin, int]]:
    """Each pin the file writes, with its line."""
    if is_record(path):
        return []
    found: list[tuple[Pin, int]] = []

    def add(kind: str, name: str, value: str, at: int) -> None:
        found.append((Pin(kind, name, value), text.count("\n", 0, at) + 1))

    for match in IMAGE_RE.finditer(text):
        # A test may use a made-up digest such as sixty-four times "a".
        if not match[1].startswith(OWN_IMAGES) and len(set(match[2])) > 2:
            add("image", match[1], match[2], match.start())
    for match in PYTHON_TOOL_RE.finditer(text):
        add("Python tool", match[1].lower().replace("_", "-"), match[2], match.start())
    if path.startswith(".github/") and path.endswith((".yml", ".yaml")):
        for match in USES_RE.finditer(text):
            add("action", match[1], match[3], match.start())
        for match in WORKFLOW_VALUE_RE.finditer(text):
            if "${{" not in match[2]:
                add("workflow value", match[1], match[2], match.start())
    return found


def problems(files: dict[str, str]) -> list[str]:
    places: dict[tuple[str, str], dict[str, list[str]]] = defaultdict(lambda: defaultdict(list))
    found: list[str] = []
    for path, text in files.items():
        for pin, line in pins(path, text):
            places[pin.kind, pin.name][pin.value].append(f"{path}:{line}")
            if pin.kind == "action" and COMMIT_RE.fullmatch(pin.value) is None:
                found.append(
                    f"{path}:{line}: pin {pin.name}@{pin.value} to a full commit, with the version in a comment"
                )
    for (kind, name), values in sorted(places.items()):
        if len(values) > 1:
            listed = "".join(f"\n    {value}\n" + "\n".join(f"      {place}" for place in at) for value, at in sorted(values.items()))
            found.append(f"{kind} {name} has {len(values)} values. Write the intended one everywhere:{listed}")
    return found


def tracked_files(root: Path) -> dict[str, str]:
    names = subprocess.run(
        ["git", "grep", "-lIzE", r"@sha256:|==[0-9]|uses:|_(VERSION|SHA256):"],
        cwd=root, capture_output=True, text=True, check=True,
    ).stdout
    return {name: (root / name).read_text(encoding="utf-8") for name in names.split("\0") if name}


def main() -> int:
    files = tracked_files(ROOT)
    found = problems(files)
    if found:
        print("\n".join(found), file=sys.stderr)
        return 1
    count = sum(len(pins(path, text)) for path, text in files.items())
    if not count:
        print("found no pins; run this inside a checkout", file=sys.stderr)
        return 2
    print(f"All {count} written pins agree.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
