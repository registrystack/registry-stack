#!/usr/bin/env python3
"""Check that one external pin has one value wherever it is written.

A tagged container image has one digest, a GitHub Action has one commit, a
tool version or checksum that several workflows set has one value, and a Python
tool that a command installs has one version. A bump that misses a copy fails.
A language package built from this workspace has the workspace version.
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

# Each language package under these directories is found by its manifest.
PACKAGE_RE = re.compile(r"(?:crates|clients)/(?:.*/)?(pyproject\.toml|package\.json|package-lock\.json|index\.js)")
PACKAGE_VERSION_RE = {
    "pyproject.toml": re.compile(r'^version = "([^"]+)"', re.MULTILINE),
    "package.json": re.compile(r'^  "version": "([^"]+)"', re.MULTILINE),
    # The version of the lock, then that of the package at its root.
    "package-lock.json": re.compile(
        r'^  "version": "([^"]+)"|^    "": \{\n(?:      .*\n)*?      "version": "([^"]+)"', re.MULTILINE
    ),
    # The loader that napi writes for a Node.js binding.
    "index.js": re.compile(
        r"(?:bindingPackageVersion|__napiStripBuildMetadata\(bindingPackageVersion\)) !== '([^']+)'"
        r"|binding package version mismatch, expected (\S+) but"
    ),
}
WORKSPACE_VERSION_RE = re.compile(r'^\[workspace\.package\]\n(?:[^\[].*\n)*?version = "([^"]+)"', re.MULTILINE)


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


def package_problems(files: dict[str, str]) -> list[str]:
    """Each language package whose version is not the workspace version."""
    workspace = WORKSPACE_VERSION_RE.search(files.get("Cargo.toml", ""))
    if workspace is None:
        return ["Cargo.toml: found no version under [workspace.package]"]
    found = []
    for path, text in sorted(files.items()):
        package = PACKAGE_RE.fullmatch(path)
        if package is None or is_record(path):
            continue
        written = [
            (match[1] or match[2], text.count("\n", 0, match.end()) + 1)
            for match in PACKAGE_VERSION_RE[package[1]].finditer(text)
        ]
        if not written and package[1] != "index.js":
            found.append(f"{path}: found no version")
        stale = [(version, line) for version, line in written if version != workspace[1]]
        if stale:
            version, line = stale[0]
            found.append(f"{path}:{line}: write the workspace version {workspace[1]} in place of {version}")
    return found


def package_files(root: Path) -> dict[str, str]:
    names = subprocess.run(
        ["git", "ls-files", "-z", "crates", "clients"], cwd=root, capture_output=True, text=True, check=True
    ).stdout
    paths = ["Cargo.toml", *(name for name in names.split("\0") if PACKAGE_RE.fullmatch(name))]
    return {path: (root / path).read_text(encoding="utf-8") for path in paths}


def tracked_files(root: Path) -> dict[str, str]:
    names = subprocess.run(
        ["git", "grep", "-lIzE", r"@sha256:|==[0-9]|uses:|_(VERSION|SHA256):"],
        cwd=root, capture_output=True, text=True, check=True,
    ).stdout
    return {name: (root / name).read_text(encoding="utf-8") for name in names.split("\0") if name}


def main() -> int:
    files = tracked_files(ROOT)
    packages = package_files(ROOT)
    found = problems(files) + package_problems(packages)
    if found:
        print("\n".join(found), file=sys.stderr)
        return 1
    count = sum(len(pins(path, text)) for path, text in files.items())
    if not count:
        print("found no pins; run this inside a checkout", file=sys.stderr)
        return 2
    print(f"All {count} written pins agree, and {len(packages) - 1} package files have the workspace version.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
