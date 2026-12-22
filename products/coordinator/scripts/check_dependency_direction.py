#!/usr/bin/env python3
"""Check Coordinator dependency direction from Cargo's resolved graph.

The combined runtime and CLI crate may reach product clients, named support
contracts and product cores, `registry-record`, shared platform primitives,
and the named CLI and identity-facts helpers. Every path to a client-only
contract goes through its named product client. The runtime may reach a
client-only core through transitive dependencies. Coordinator client crates
may reach the Rust client and shared platform primitives. Outside crates may
reach Coordinator crates only through the named exceptions below.

Edges are read with every feature enabled and on every target. A package's own
dev-dependencies count, so a test cannot link what the package may not. The
dev-dependencies of a crate it reaches are not followed: Cargo never builds
them into the package being checked.
"""

from __future__ import annotations

import argparse
import json
import runpy
import subprocess
import sys
from pathlib import Path

# products/platform/scripts/check_dev_runner_reach.py owns the host permits.
_dev_runner_gate = runpy.run_path(str(
    Path(__file__).resolve().parents[2] / "platform/scripts/check_dev_runner_reach.py"
))
_DEV_RUNNER = _dev_runner_gate["DEV_RUNNER"]
_DEV_RUNNER_HOSTS = _dev_runner_gate["ALLOWLIST"][_DEV_RUNNER]

COORDINATOR_PREFIX = "registry-coordinator"

COORDINATOR_RUNTIME = "registry-coordinator"

# The Rust client and its Node.js and Python bindings.
COORDINATOR_CLIENTS = (
    "registry-coordinator-client",
    "registry-coordinator-client-node",
    "registry-coordinator-client-py",
)

# Workspace crates the runtime may reach that no naming rule admits, each
# with the product client that carries it.
CLIENT_SUPPORT = {
    "registry-review-protocol": "the review handoff contract registry-casework-client carries",
}

# Runtime-free contracts the runtime reaches only through their product client.
# Keep this exact: a `*-protocol` suffix does not by itself make a package safe.
CLIENT_ONLY_SUPPORT = {
    "registry-payment-protocol": "registry-payment-client",
    "registry-evidence-verifier": "registry-evidence-client",
}

# The combined Coordinator crate also publishes coordinatorctl. These helpers
# supply product-neutral request and report handling and identity facts
# authoring. Their forward dependencies are subject to the same boundary.
CLI_SUPPORT = frozenset(
    {
        "registry-cli-api",
        "registry-cli-report",
        "registry-thunderid-tooling",
    }
)

# Product cores the runtime reaches only through their product client. The
# core is in the runtime's forward closure through that client, so only the
# runtime's own edges can show a direct dependency.
CLIENT_ONLY_CORES = {
    "registry-casework-core": "registry-casework-client",
}

# The unified Rust facade carries the public Coordinator client and is never
# a dependency of the runtime.
UNIFIED_CLIENT = "registry-stack-client"

# Every crate outside the Coordinator that may depend on a Coordinator crate,
# with the Coordinator crates it may reach.
ALLOWED_DEPENDENTS = {
    # Development-only comparison executable. No product depends on this package.
    "registry-compact-bench": frozenset({COORDINATOR_RUNTIME}),
    # Production entry point selects one existing server at process startup.
    "registry-service-runtime": frozenset({COORDINATOR_RUNTIME}),
    # Builds the published CLI reference from the `coordinator` command tree.
    "registry-cli-docs": frozenset({COORDINATOR_RUNTIME}),
    "registry-stack-client": frozenset({"registry-coordinator-client"}),
}

def package_graph(
    metadata: dict,
) -> tuple[dict[str, str], dict[str, set[str]], dict[str, set[str]]]:
    """Package names, every edge, and the edges that exclude dev-dependencies."""
    names = {package["id"]: package["name"] for package in metadata["packages"]}
    resolve = metadata.get("resolve")
    if not resolve:
        raise ValueError("cargo metadata did not include a resolved dependency graph")
    every: dict[str, set[str]] = {}
    linked: dict[str, set[str]] = {}
    for node in resolve["nodes"]:
        every[node["id"]] = set()
        linked[node["id"]] = set()
        for dependency in node["deps"]:
            every[node["id"]].add(dependency["pkg"])
            # Cargo writes a null kind for a normal dependency. A fixture that
            # omits the kinds describes normal dependencies.
            kinds = {kind.get("kind") for kind in dependency.get("dep_kinds", [{}])}
            if kinds - {"dev"}:
                linked[node["id"]].add(dependency["pkg"])
    return names, every, linked


def closure(
    start: str,
    every: dict[str, set[str]],
    linked: dict[str, set[str]],
    excluded: set[str] | None = None,
) -> set[str]:
    """Every package the start builds with, its own dev-dependencies included."""
    excluded = excluded or set()
    seen: set[str] = set()
    pending = list(every.get(start, set()) - excluded)
    while pending:
        package = pending.pop()
        if package in seen:
            continue
        seen.add(package)
        pending.extend(linked.get(package, set()) - seen - excluded)
    return seen


def runtime_may_reach(name: str) -> bool:
    if not name.startswith("registry-"):
        return True
    if name.startswith("registry-platform-") or name == "registry-record":
        return True
    if name in CLIENT_SUPPORT:
        return True
    if name in CLIENT_ONLY_SUPPORT:
        return True
    if name in CLI_SUPPORT or (name == _DEV_RUNNER and COORDINATOR_RUNTIME in _DEV_RUNNER_HOSTS):
        return True
    if name.endswith("-core"):
        return True
    return name.endswith("-client") and name != UNIFIED_CLIENT


def client_may_reach(name: str) -> bool:
    if not name.startswith("registry-"):
        return True
    return name == "registry-coordinator-client" or name.startswith("registry-platform-")


def violations(metadata: dict) -> list[str]:
    names, every, linked = package_graph(metadata)
    package_ids = {name: package_id for package_id, name in names.items()}
    failures: list[str] = []
    for package_id, name in sorted(names.items(), key=lambda item: item[1]):
        reached_ids = closure(package_id, every, linked)
        reached = {names[item] for item in reached_ids}
        if name == COORDINATOR_RUNTIME:
            refused = sorted(item for item in reached if not runtime_may_reach(item))
            if refused:
                failures.append(
                    f"{name} reaches package(s) outside product clients, named client "
                    f"support, product cores, registry-record and registry-platform-*: "
                    f"{', '.join(refused)}"
                )
            direct = sorted(names[item] for item in every.get(package_id, set()))
            for support in (item for item in direct if item in CLIENT_ONLY_SUPPORT):
                failures.append(
                    f"{name} depends on {support} directly; "
                    f"reach it through {CLIENT_ONLY_SUPPORT[support]}"
                )
            for support, client in CLIENT_ONLY_SUPPORT.items():
                support_id = package_ids.get(support)
                client_id = package_ids.get(client)
                if support_id not in reached_ids or support in direct:
                    continue
                excluded = {client_id} if client_id else set()
                if support_id in closure(package_id, every, linked, excluded):
                    failures.append(
                        f"{name} reaches {support} by a path outside {client}; "
                        f"reach it only through {client}"
                    )
            for core in (item for item in direct if item in CLIENT_ONLY_CORES):
                failures.append(
                    f"{name} depends on {core} directly; "
                    f"reach it through {CLIENT_ONLY_CORES[core]}"
                )
        elif name in COORDINATOR_CLIENTS:
            refused = sorted(item for item in reached if not client_may_reach(item))
            if refused:
                failures.append(
                    f"{name} reaches package(s) other than the Coordinator client and "
                    f"registry-platform-*: {', '.join(refused)}"
                )
        elif name.startswith(COORDINATOR_PREFIX):
            failures.append(
                f"{name} is a Coordinator crate this gate does not know; name its rule here"
            )
        else:
            coordinator = {item for item in reached if item.startswith(COORDINATOR_PREFIX)}
            permitted = ALLOWED_DEPENDENTS.get(name, frozenset())
            refused = sorted(coordinator - permitted)
            if refused:
                failures.append(
                    f"{name} depends on Coordinator package(s) it is not listed for: "
                    f"{', '.join(refused)}"
                )
    return failures


def load_metadata(repository_root: Path, fixture: Path | None) -> dict:
    if fixture:
        return json.loads(fixture.read_text(encoding="utf-8"))
    # All-features resolution, so an optional dependency no supported build
    # enables by default still cannot escape the forward-closure check.
    completed = subprocess.run(
        ["cargo", "metadata", "--locked", "--all-features", "--format-version", "1"],
        cwd=repository_root,
        check=True,
        capture_output=True,
        text=True,
    )
    return json.loads(completed.stdout)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--metadata", type=Path, help="read a Cargo metadata fixture")
    args = parser.parse_args()
    repository_root = Path(__file__).resolve().parents[3]
    try:
        failures = violations(load_metadata(repository_root, args.metadata))
    except (
        OSError,
        ValueError,
        KeyError,
        json.JSONDecodeError,
        subprocess.CalledProcessError,
    ) as error:
        print(
            f"dependency-direction check could not inspect Cargo metadata: {error}",
            file=sys.stderr,
        )
        return 2
    if failures:
        for failure in failures:
            print(f"dependency-direction violation: {failure}", file=sys.stderr)
        return 1
    print("Coordinator dependency direction reaches products only through their clients.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
