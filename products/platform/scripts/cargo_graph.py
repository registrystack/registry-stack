# SPDX-License-Identifier: Apache-2.0
"""Shared Cargo metadata reader and dependency closure for product gates."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path


def package_graph(
    metadata: dict,
) -> tuple[dict[str, str], dict[str, set[str]], dict[str, set[str]]]:
    names = {package["id"]: package["name"] for package in metadata["packages"]}
    resolve = metadata.get("resolve")
    if not resolve:
        raise ValueError("cargo metadata did not include a resolved dependency graph")
    every: dict[str, set[str]] = {}
    linked: dict[str, set[str]] = {}
    for node in resolve["nodes"]:
        every[node["id"]] = set()
        linked[node["id"]] = set()
        for dependency in node.get("deps", node.get("dependencies", [])):
            package = dependency["pkg"] if isinstance(dependency, dict) else dependency
            kinds = (
                {kind.get("kind") for kind in dependency.get("dep_kinds", [{}])}
                if isinstance(dependency, dict)
                else {None}
            )
            every[node["id"]].add(package)
            if kinds - {"dev"}:
                linked[node["id"]].add(package)
    return names, every, linked


def closure(
    start: str,
    roots: dict[str, set[str]],
    linked: dict[str, set[str]],
    leaves: frozenset[str] = frozenset(),
) -> set[str]:
    """Follow selected root edges, then only linked production edges."""

    seen: set[str] = set()
    pending = list(roots.get(start, set()))
    while pending:
        package = pending.pop()
        if package in seen:
            continue
        seen.add(package)
        if package not in leaves:
            pending.extend(linked.get(package, set()) - seen)
    return seen


def load_metadata(repository_root: Path, fixture: Path | None) -> dict:
    if fixture:
        return json.loads(fixture.read_text(encoding="utf-8"))
    completed = subprocess.run(
        [
            "cargo",
            "metadata",
            "--locked",
            "--all-features",
            "--format-version",
            "1",
        ],
        cwd=repository_root,
        check=True,
        capture_output=True,
        text=True,
    )
    return json.loads(completed.stdout)
