#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Verify the standalone Flow checker and the runtime's client-only boundary."""

from __future__ import annotations

import runpy
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
_graph = runpy.run_path(str(ROOT / "products/platform/scripts/cargo_graph.py"))
closure = _graph["closure"]

CORE = "registry-flow-core"
RUNTIME = "registry-flow"
# The condition language reads no project and knows no product.
LANGUAGE = "registry-flow-feel"
OFFLINE = {CORE, LANGUAGE, "registry-flowctl"}
CLI_SUPPORT = {"registry-cli-reference", "registry-cli-report"}
CLIENTS = {
    "registry-breg-client", "registry-casework-client", "registry-documents-client",
    "registry-document-generation-client", "registry-notifications-client", "registry-evidence-client",
}
# Runtime-free support below a maintained client must not become a direct API.
SUPPORT = {
    "registry-casework-core": "registry-casework-client",
    "registry-review-client": "registry-casework-client",
    "registry-documents-core": "registry-documents-client",
    "registry-notifications-core": "registry-notifications-client",
    "registry-evidence-verifier": "registry-evidence-client",
}
# Also inspect external packages. A library hidden behind a feature or an
# intermediate package is still linked into an offline build.
ONLINE = {
    "axum", "deadpool-postgres", "diesel", "hyper", "hyper-util", "isahc",
    "postgres", "postgres-native-tls", "reqwest", "sqlx", "tokio-postgres",
    "ureq", "registry-platform-postgres", "registry-platform-httputil",
    "registry-platform-httpsec",
}


def is_flow(name: str) -> bool:
    return name in OFFLINE or name == RUNTIME or name.startswith(RUNTIME + "-")


def violations(metadata: dict) -> list[str]:
    names, every, linked = _graph["package_graph"](metadata)
    members = set(metadata["workspace_members"])
    if (
        not members
        or not members <= every.keys()
        or not every.keys() <= names.keys()
        or any(not edges <= every.keys() for edges in every.values())
    ):
        raise ValueError("incomplete resolved dependency graph")
    clients = {key: name for key, name in names.items() if name in CLIENTS}
    support_paths = {
        support: frozenset(key for key, name in clients.items() if name == client)
        for support, client in SUPPORT.items()
    }
    failures = []
    for key in sorted(members, key=names.get):
        name = names[key]
        if not is_flow(name):
            # Keep products and shared libraries independent of Flow.
            roots = every
            if name == "registry-cli-docs":
                # The catalogue reads the offline clap tree. Exclude only
                # that direct edge. Other paths through the catalogue and
                # the offline command's own closure are still checked.
                roots = {key: {dep for dep in every[key]
                               if dep not in members or names[dep] != "registry-flowctl"}}
            for target in closure(key, roots, linked):
                if is_flow(names[target]):
                    failures.append(f"{name} reaches {names[target]}")
            continue
        reached = closure(key, every, linked)
        production = closure(key, linked, linked)
        for target in reached:
            dep = names[target]
            if dep == "registry-platform-testing" and target in production:
                failures.append(f"{name} uses {dep} outside tests")
            if name in OFFLINE and (dep in ONLINE or dep.startswith(("duroxide", "sqlx-"))):
                failures.append(f"{name} reaches online dependency {dep}")
                continue
            if target not in members and not dep.startswith("registry-"):
                continue
            if dep.startswith("registry-platform-") or dep in CLI_SUPPORT or dep == LANGUAGE:
                continue
            if dep == CORE and name != LANGUAGE:
                continue
            if name not in OFFLINE:
                if dep == "registry-evidence-client" and name != "registry-flow-host":
                    failures.append(f"{name} reaches unsupported dependency {dep}")
                    continue
                if dep in CLIENTS or dep in {"registry-record", "registry-review-protocol"}:
                    continue
                if dep in SUPPORT and target not in closure(key, every, linked, support_paths[dep]):
                    continue
                # The gateway test checks a real Documents project. The installed
                # adapter must still go through the maintained client.
                if (
                    name == "registry-flow-delivery" and dep == "registry-documents-core"
                    and target in every[key] - linked[key]
                    and target not in closure(key, linked, linked, support_paths[dep])
                ):
                    continue
                if is_flow(dep) and dep not in OFFLINE:
                    continue
            failures.append(f"{name} reaches unsupported dependency {dep}")
    return sorted(set(failures))


def main() -> int:
    try:
        # Cargo resolves the runtime's engine separately. Check the actual
        # locked graph of each workspace, including optional and build edges.
        failures = []
        for workspace, expected in [(ROOT, CORE), (ROOT / "crates/registry-flow", RUNTIME)]:
            graph = _graph["load_metadata"](workspace, None)
            names = {p["id"]: p["name"] for p in graph["packages"]}
            required = OFFLINE | {"registry-flow-delivery"} if expected == CORE else {RUNTIME, "registry-flow-host"}
            actual = {names[key] for key in graph["workspace_members"]}
            failures.extend(f"missing workspace member {p}" for p in sorted(required - actual))
            failures.extend(violations(graph))
    except (OSError, KeyError, ValueError, subprocess.CalledProcessError) as error:
        print(f"Could not inspect the Flow dependency graph: {error}", file=sys.stderr)
        return 2
    if failures:
        print("\n".join(failures), file=sys.stderr)
        return 1
    print("Registry Flow dependency checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
