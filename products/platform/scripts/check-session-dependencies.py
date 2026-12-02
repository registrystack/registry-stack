#!/usr/bin/env python3
"""Check the Registry Session linked dependency boundary."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from collections import defaultdict
from pathlib import Path


SESSION = "registry-session"
# The catalogue reads the Session CLI command tree without starting the service.
CLI_DOCS = "registry-cli-docs"


def reachable(start: str, edges: dict[str, set[str]]) -> set[str]:
    seen = {start}
    pending = [start]
    while pending:
        for package in edges.get(pending.pop(), ()):
            if package not in seen:
                seen.add(package)
                pending.append(package)
    return seen - {start}


def violations(metadata: dict) -> list[str]:
    names = {package["id"]: package["name"] for package in metadata["packages"]}
    members = set(metadata["workspace_members"])
    resolve = metadata.get("resolve")
    if not resolve or not resolve["nodes"]:
        raise ValueError("cargo metadata did not include a resolved dependency graph")

    session_ids = [member for member in members if names[member] == SESSION]
    if len(session_ids) != 1:
        return [f"workspace must contain exactly one {SESSION} package"]
    session_id = session_ids[0]

    forward: dict[str, set[str]] = defaultdict(set)
    reverse: dict[str, set[str]] = defaultdict(set)
    for node in resolve["nodes"]:
        for dependency in node["deps"]:
            if any(kind["kind"] in (None, "build") for kind in dependency["dep_kinds"]):
                source, target = node["id"], dependency["pkg"]
                forward[source].add(target)
                reverse[target].add(source)

    failures = []
    forbidden_dependencies = sorted(
        names[member]
        for member in reachable(session_id, forward) & members
        if not names[member].startswith("registry-platform-")
    )
    if forbidden_dependencies:
        failures.append(
            f"{SESSION} reaches workspace packages outside registry-platform-*: "
            + ", ".join(forbidden_dependencies)
        )

    forbidden_dependents = sorted(
        names[member]
        for member in reachable(session_id, reverse) & members
        if names[member] != CLI_DOCS
    )
    failures.extend(
        f"{name} reaches {SESSION}; only {CLI_DOCS} may link it"
        for name in forbidden_dependents
    )
    return failures


def load_metadata(repository_root: Path, fixture: Path | None) -> dict:
    if fixture is not None:
        return json.loads(fixture.read_text(encoding="utf-8"))
    completed = subprocess.run(
        ["cargo", "metadata", "--locked", "--all-features", "--format-version", "1"],
        cwd=repository_root,
        check=True,
        capture_output=True,
        text=True,
    )
    return json.loads(completed.stdout)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--metadata", type=Path, help="read a Cargo metadata fixture")
    args = parser.parse_args()
    repository_root = Path(__file__).resolve().parents[3]
    try:
        failures = violations(load_metadata(repository_root, args.metadata))
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        print(f"Session dependency check could not inspect Cargo metadata: {error}", file=sys.stderr)
        return 2
    if failures:
        for failure in failures:
            print(f"dependency-direction violation: {failure}", file=sys.stderr)
        return 1
    print("Registry Session linked dependencies preserve the platform boundary.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
