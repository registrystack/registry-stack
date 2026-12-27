#!/usr/bin/env python3
"""Check the Registry Session linked dependency boundary."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from collections import defaultdict
from itertools import pairwise
from pathlib import Path


SESSION = "registry-session"
# The catalogue reads the Session CLI command tree without starting the service.
CLI_DOCS = "registry-cli-docs"


def shortest_paths(
    starts: dict[str, str], edges: dict[str, set[str]]
) -> dict[str, list[str]]:
    """Breadth-first paths from each start, keyed by the package each reaches."""
    paths = {package: [origin, package] for package, origin in starts.items()}
    pending = sorted(starts)
    while pending:
        following = []
        for package in pending:
            for target in sorted(edges.get(package, ())):
                if target not in paths:
                    paths[target] = [*paths[package], target]
                    following.append(target)
        pending = following
    return paths


def render(path: list[str], dev_edges: set[tuple[str, str]]) -> str:
    rendered = path[0]
    for source, target in pairwise(path):
        arrow = " -dev-> " if (source, target) in dev_edges else " -> "
        rendered += arrow + target
    return rendered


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

    # Every workspace member, and every registry crate Cargo resolves from an
    # excluded path, git or a registry, is held to the boundary.
    checked = {
        package for package, name in names.items()
        if package in members or name.startswith("registry-")
    }

    # A package's own dev-dependencies count, so a test cannot link what the
    # package may not. The dev-dependencies of a crate it reaches are not
    # followed: Cargo never builds them into the package being checked.
    every: dict[str, set[str]] = defaultdict(set)
    linked: dict[str, set[str]] = defaultdict(set)
    linked_reverse: dict[str, set[str]] = defaultdict(set)
    dev_edges: set[tuple[str, str]] = set()
    for node in resolve["nodes"]:
        for dependency in node["deps"]:
            source, target = node["id"], dependency["pkg"]
            kinds = {kind["kind"] for kind in dependency["dep_kinds"]}
            every[source].add(target)
            if kinds - {"dev"}:
                linked[source].add(target)
                linked_reverse[target].add(source)
            else:
                dev_edges.add((source, target))

    dev_names = {(names[source], names[target]) for source, target in dev_edges}

    def show(path: list[str]) -> str:
        return render([names[package] for package in path], dev_names)

    failures = []
    forward = shortest_paths(
        {target: session_id for target in every[session_id]}, linked
    )
    if not any(names[package].startswith("registry-platform-") for package in forward):
        failures.append(
            f"{SESSION} reaches no registry-platform-* package; the resolved graph is incomplete"
        )
    for package in sorted(forward, key=lambda package: names[package]):
        name = names[package]
        if package in checked and not name.startswith("registry-platform-"):
            failures.append(
                f"{SESSION} reaches {name}, outside registry-platform-*: {show(forward[package])}"
            )

    # Paths run backwards from Session here; reversed, each reads from the
    # dependent to Session.
    linking = shortest_paths(
        {source: session_id for source in linked_reverse[session_id]}, linked_reverse
    )
    linking[session_id] = [session_id]
    for package in sorted(checked - {session_id}, key=lambda package: names[package]):
        if names[package] == CLI_DOCS:
            continue
        if package in linking:
            path = list(reversed(linking[package]))
        else:
            through = [target for target in every[package] if target in linking]
            if not through:
                continue
            nearest = min(through, key=lambda target: (len(linking[target]), names[target]))
            path = [package, *reversed(linking[nearest])]
        failures.append(
            f"{names[package]} reaches {SESSION}, and only {CLI_DOCS} may: {show(path)}"
        )
    return failures


def load_metadata(repository_root: Path, fixture: Path | None) -> dict:
    if fixture is not None:
        return json.loads(fixture.read_text(encoding="utf-8"))
    completed = subprocess.run(
        ["cargo", "metadata", "--locked", "--all-features", "--format-version", "1"],
        cwd=repository_root,
        check=False,
        capture_output=True,
        text=True,
    )
    if completed.returncode != 0:
        raise ValueError(
            f"cargo metadata failed (exit {completed.returncode}):\n{completed.stderr.rstrip()}"
        )
    return json.loads(completed.stdout)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--metadata", type=Path, help="read a Cargo metadata fixture")
    args = parser.parse_args()
    repository_root = Path(__file__).resolve().parents[3]
    try:
        failures = violations(load_metadata(repository_root, args.metadata))
    except (OSError, ValueError, KeyError) as error:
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
