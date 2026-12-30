#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check Adapter dependency direction from Cargo's resolved graph.

The Adapter's core and shared engine stay source-neutral.
The one product-surface exception for
ingestion is the direct BReg connector crate:
`registry-adapter-connectors` reaches exactly `registry-breg-client`
behind the job host's exact off-by-default `direct-breg` feature, is linked
by no facade or engine crate, and never reaches a product runtime, adopter tooling,
supporting service, binding, or database crate.

The payment host exception permits `registry-adapter`
to link its payment protocol, standalone synthetic provider connector, and
the public BReg client for exact restricted Actions. Authoring inherits that
closure only through its host edge. No product runtime enters it, and no
payment or product-client dependency enters the shared engine. The provider
connector itself reaches only the runtime-free payment protocol and platform
transport primitives.

`registry-adapter-engine` is the listener-free engine used by ingestion,
the facade, Evidence and BReg external projections. Its resolved closure may reach only
`registry-adapter-core`, `registry-adapter-transform`, shared platform crates,
and non-workspace support. The offline `registry-transform` CLI and the engine
each link the transformation library. Neither the library nor the CLI reaches
a host or database, and the library has no CLI or engine dependencies.
The source check separately refuses facade-only dependencies, including
Axum and PostgreSQL clients. Evidence and BReg may reach only Adapter core
and engine, with their transitive transformation support.

Adapterctl may directly use the shared CLI report and ThunderID identity
tooling. The rstack dev runner also carries ThunderID tooling for adopter
CLIs without granting runtime authority. The platform config crate may use
the shared report type. Adapter checks those dependency closures and permits
no other direct Adapter edge to either helper.

The language server is an offline editor tool that links the BReg compiler.
Its closure is resolved alone. LANGUAGE_SERVER_PACKAGES names every workspace
package it may link. It links no listener and no database client. The compiler
takes the reviewed contract types from the two Evidence crates in
LANGUAGE_SERVER_CONTRACTS, which carry an HTTP client, DNS and cryptography.
Only those two may bring them.

Edges are read with every feature enabled and on every target, so an
optional dependency no default build enables still cannot escape the
closure check. A package's own dev-dependencies count, so a test cannot
link what the package may not. The dev-dependencies of a crate it
reaches are not followed: Cargo never builds them into the package being
checked.
"""

from __future__ import annotations

import argparse
import json
import runpy
import re
import subprocess
import sys
from pathlib import Path

# products/platform/scripts/check_dev_runner_reach.py owns the host permits.
_dev_runner_gate = runpy.run_path(str(
    Path(__file__).resolve().parents[2] / "platform/scripts/check_dev_runner_reach.py"
))
_DEV_RUNNER = _dev_runner_gate["DEV_RUNNER"]
_DEV_RUNNER_HOSTS = _dev_runner_gate["ALLOWLIST"][_DEV_RUNNER]

ADAPTER_PREFIX = "registry-adapter"
TRANSFORM_LIBRARY = "registry-adapter-transform"
TRANSFORM_CLI = "registry-transform"

# Hosts and engine crates checked here. The facade host has the explicit
# payment exception; authoring may inherit it through that host edge only.
ADAPTER_ENGINE = (
    TRANSFORM_LIBRARY,
    TRANSFORM_CLI,
    "registry-adapter-engine",
    "registry-adapter",
    "registry-adapter-core",
    "registry-adapter-job",
    "registry-adapterctl",
)

# The extracted engine crate's source boundary.
ENGINE_MODULE_DIRECTORY = Path("crates/registry-adapter-engine/src")
ENGINE_CRATE = "registry-adapter-engine"
JOB_HOST = "registry-adapter-job"
CLI_REPORT = "registry-cli-report"
PLATFORM_CONFIG = "registry-platform-config"
IDENTITY_TOOLING = "registry-thunderid-tooling"
LANGUAGE_SERVER = "registry-language-server"
BREG = "registry-breg"

# The packages with the reviewed Evidence contract types the compiler reads.
LANGUAGE_SERVER_CONTRACTS = frozenset({
    "registry-evidence-client",
    "registry-evidence-verifier",
})

# Every workspace package the language server may link.
LANGUAGE_SERVER_PACKAGES = LANGUAGE_SERVER_CONTRACTS | {
    LANGUAGE_SERVER,
    BREG,
    "registry-evidence-authoring",
    "registry-manifest-core",
    "registry-platform-authcommon",
    "registry-platform-calendar",
    "registry-platform-canonical-json",
    "registry-platform-config",
    "registry-platform-crypto",
    "registry-platform-hooks",
    "registry-platform-httpsec",
    "registry-platform-httputil",
    "registry-platform-loopback",
    "registry-platform-posture",
    "registry-platform-predicate",
    "registry-platform-script",
    "registry-platform-sdjwt",
    "registry-platform-text",
    "registry-platform-x509",
    "registry-platform-yaml",
    "registry-review-protocol",
}

# HTTP, DNS, TLS and cryptography. The language server uses none of them.
TRANSPORT_AND_CRYPTO = frozenset({
    "registry-platform-authcommon", "registry-platform-crypto",
    "registry-platform-httpsec", "registry-platform-httputil",
    "registry-platform-sdjwt", "registry-platform-x509",
    "aws-lc-fips-sys", "aws-lc-rs", "aws-lc-sys", "ed25519-dalek", "hickory-resolver",
    "hyper", "native-tls", "openssl", "p256", "reqwest", "ring", "rustls", "rustls-webpki",
})

# The built-in GovStack Consultation wire protocol belongs to the facade host
# under `registry-adapter::govstack::consultation`. The generic engine may keep
# declarative project metadata and source/schema/transform mechanisms, but not
# this fixed protocol module, its wire DTOs, its public URLs, or its mount.
GOVSTACK_PROTOCOL_MODULES = frozenset({"govstack", "consultation"})
GOVSTACK_WIRE_IDENTIFIERS = (
    "ConsultationCapability",
    "CallerCapabilities",
    "CapabilityCollection",
    "CapabilityOperation",
    "CAPABILITIES_PATH",
)
GOVSTACK_WIRE_TEXT = (
    "/govstack/registries",
)

CORE_SURFACE = frozenset({"registry-adapter-core", TRANSFORM_LIBRARY})
ENGINE_SURFACE = CORE_SURFACE | {ENGINE_CRATE}
ADAPTER_REACH = {
    TRANSFORM_LIBRARY: frozenset(),
    TRANSFORM_CLI: CORE_SURFACE,
    "registry-adapter-core": frozenset({TRANSFORM_LIBRARY}),
    ENGINE_CRATE: CORE_SURFACE,
    "registry-adapter": ENGINE_SURFACE,
    JOB_HOST: ENGINE_SURFACE,
    "registry-adapterctl": ENGINE_SURFACE | {"registry-adapter"},
}

# The facade modules of registry-adapter, staying beside the listener
# when the engine module becomes a crate.
FACADE_MODULES = (
    "audit",
    "cli",
    "custody",
    "facade",
    "facade_generated_properties",
    "idempotent",
    "notifier",
    "payments",
    "serve",
    "replay_serve",
)

# Dependencies only the facade half of registry-adapter may link. The
# engine half reaches the platform's shared crates freely.
FACADE_DEPENDENCIES = (
    "axum",
    "deadpool_postgres",
    "tokio_postgres",
    "tokio_postgres_rustls",
    "jsonwebtoken",
    "registry_platform_oidc",
)

# Database and data-source dependencies used by the workspace, in addition
# to the PostgreSQL clients already covered by FACADE_DEPENDENCIES.
DATABASE_DEPENDENCIES = frozenset({
    "registry-platform-postgres", "registry-platform-sqlite", "pg_query",
    "postgres", "postgres-protocol", "postgres-types", "rusqlite", "libsqlite3-sys",
    "sqlx", "sqlx-core",
})

# Listeners and database clients the language server never links. `pg_query`
# only parses SQL text, which the BReg compiler checks.
LANGUAGE_SERVER_RUNTIME = (DATABASE_DEPENDENCIES - {"pg_query"}) | {
    "axum", "deadpool-postgres", "tokio-postgres", "tokio-postgres-rustls",
}

# The one product-surface exception: `registry-adapter-connectors` reaches
# exactly one maintained product client, `registry-breg-client`, behind its
# off-by-default Cargo feature, is reached only through the job host's exact
# feature path, and never reaches a product runtime, adopter tooling,
# supporting service, binding or database crate.
CONNECTOR = "registry-adapter-connectors"
PAYMENT_HOST = "registry-adapter"
PAYMENT_PROTOCOL = "registry-payment-protocol"
PAYMENT_PROVIDERS = frozenset({"registry-payment-simulator-connector", "registry-payment-mifos-connector"})

# The maintained product client the connector may reach.
CONNECTOR_CLIENTS = frozenset(
    {
        "registry-breg-client",
    }
)

# Features that stay off by default on the job host and the connector, so a
# plain build never links the BReg client.
DEFAULT_OFF_FEATURES = frozenset(
    {
        "breg",
        "direct-breg",
        "native-test-support",
    }
)

# The unified Rust facade is never a dependency of the connector.
UNIFIED_CLIENT = "registry-stack-client"

# Crates every Adapter crate may reach: shared platform primitives and
# neutral support crates without product semantics.
SHARED_SUPPORT = frozenset(
    {
        "registry-record",
        "registry-platform-testing",
    }
)

# Workspace crates the connector's product clients carry into its
# closure, each with the client that carries it.
CLIENT_SUPPORT = {
    "registry-record": "registry-breg-client carries the neutral Record v1 DTOs",
    "registry-review-protocol": "the review handoff contract registry-breg-client carries",
}

# Crates outside the Adapter that may depend on Adapter crates, with the
# Adapter crates they may reach.
ALLOWED_DEPENDENTS = {
    # The shared-process host serves the record facade beside the products that
    # embed the engine. It never reaches the job host, connectors or tooling.
    # `registry-adapter` also links the optional payment module. The host never
    # passes a payments file, so that module does not start there.
    "registry-compact": ENGINE_SURFACE | {"registry-adapter"},
    # The single-product entry point reaches these through BReg and Evidence.
    "registry-service-runtime": ENGINE_SURFACE,
    # Builds the published CLI reference from every binary's command
    # tree, including adapterctl and the offline transformation CLI.
    "registry-cli-docs": ENGINE_SURFACE | {
        TRANSFORM_CLI,
        "registry-adapter",
        # Transitive through the job host only, under its exact
        # off-by-default direct-breg feature.
        "registry-adapter-connectors",
        "registry-adapter-job",
        "registry-adapterctl",
    },
    # BReg owns external-projection grants, storage and disclosure. Its
    # acquisition host embeds only the listener-free Adapter boundary.
    "registry-breg": ENGINE_SURFACE,
    # The BReg authoring tool reaches the same code through registry-breg.
    "registry-bregctl": ENGINE_SURFACE,
    # Evidence embeds the listener-free engine and core contract, never the
    # facade host, job host, connector, or Adapter tooling.
    "registry-evidence": ENGINE_SURFACE,
    # Evidence's public runtime surface carries its listener-free Adapter
    # engine implementation to these maintained consumers. None may reach
    # the facade, job host, connector, or Adapter tooling.
    "registry-casework": ENGINE_SURFACE,
    # Casework's PostgreSQL proof can link BReg, and caseworkctl can reach
    # that feature-enabled runtime. This adds no new Adapter host edge.
    "registry-caseworkctl": ENGINE_SURFACE,
    "registry-discovery-client": ENGINE_SURFACE,
    "registry-evidence-client": ENGINE_SURFACE,
    "registry-evidencectl": ENGINE_SURFACE,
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
    # Keep checking the report crate's dependencies when reached through config.
    for package, name in names.items():
        if name != PLATFORM_CONFIG:
            continue
        for graph in (every, linked):
            for dependency in tuple(graph.get(package, ())):
                if names[dependency] == CLI_REPORT:
                    graph[package].remove(dependency)
                    graph[package].update(linked.get(dependency, ()))
    return names, every, linked


def closure(start: str, every: dict[str, set[str]], linked: dict[str, set[str]]) -> set[str]:
    """Every package the start builds with, its own dev-dependencies included."""
    seen: set[str] = set()
    pending = list(every.get(start, set()))
    while pending:
        package = pending.pop()
        if package in seen:
            continue
        seen.add(package)
        pending.extend(linked.get(package, set()) - seen)
    return seen


def linked_closure(start: str, linked: dict[str, set[str]]) -> set[str]:
    """Normal/build dependencies below an already-reached package."""
    seen: set[str] = set()
    pending = list(linked.get(start, set()))
    while pending:
        package = pending.pop()
        if package in seen:
            continue
        seen.add(package)
        pending.extend(linked.get(package, set()) - seen)
    return seen


def engine_may_reach(owner: str, name: str) -> bool:
    if (
        owner in (ENGINE_CRATE, TRANSFORM_LIBRARY, TRANSFORM_CLI)
        and name.replace("-", "_") in FACADE_DEPENDENCIES
    ):
        return False
    if owner in (TRANSFORM_LIBRARY, TRANSFORM_CLI) and name in DATABASE_DEPENDENCIES:
        return False
    if owner == TRANSFORM_LIBRARY and name == "clap":
        return False
    if not name.startswith("registry-"):
        return True
    if name.startswith(ADAPTER_PREFIX):
        return name in ADAPTER_REACH[owner]
    return name.startswith("registry-platform-") or name in SHARED_SUPPORT


def connector_may_reach(name: str) -> bool:
    if not name.startswith("registry-"):
        return True
    if name.startswith("registry-platform-") or name in CORE_SURFACE:
        return True
    return name in CONNECTOR_CLIENTS or name in CLIENT_SUPPORT


def payment_host_may_reach(name: str) -> bool:
    """The host keeps attempts and calls only the public BReg client surface."""
    return (
        engine_may_reach(PAYMENT_HOST, name)
        or name == PAYMENT_PROTOCOL or name in PAYMENT_PROVIDERS
        or name in CONNECTOR_CLIENTS
        or name in CLIENT_SUPPORT
    )


def authoring_may_reach(dependency: str, name: str) -> bool:
    """Check each adapterctl subtree under its direct dependency's policy."""
    if dependency == PAYMENT_HOST:
        return payment_host_may_reach(name)
    if dependency in PAYMENT_PROVIDERS:
        return (
            not name.startswith("registry-")
            or name == dependency
            or name == PAYMENT_PROTOCOL
            or name.startswith("registry-platform-")
        )
    return (
        engine_may_reach("registry-adapterctl", name)
        or name == CLI_REPORT
        or (name == IDENTITY_TOOLING and dependency == IDENTITY_TOOLING)
        or (
            "registry-adapterctl" in _DEV_RUNNER_HOSTS
            and (name == _DEV_RUNNER or (name == IDENTITY_TOOLING and dependency == _DEV_RUNNER))
        )
    )


def authoring_refused(start, names, every, linked) -> set[str]:
    """Authoring may inherit the host closure and replay a payment provider, not link product clients itself."""
    refused = set()
    for dependency in every.get(start, set()):
        for reached in {dependency, *linked_closure(dependency, linked)}:
            # The host is the declared authoring edge itself.
            name = names[reached]
            if name != PAYMENT_HOST and not authoring_may_reach(names[dependency], name):
                refused.add(name)
    return refused


def job_refused(
    start: str,
    names: dict[str, str],
    every: dict[str, set[str]],
    linked: dict[str, set[str]],
) -> set[str]:
    """Check each direct job edge under the policy that owns its subtree."""
    refused: set[str] = set()
    for dependency in every.get(start, set()):
        dependency_name = names[dependency]
        permits = (
            lambda name: name == CONNECTOR or connector_may_reach(name)
        ) if dependency_name == CONNECTOR else (
            lambda name: engine_may_reach(JOB_HOST, name)
        )
        for reached in {dependency, *linked_closure(dependency, linked)}:
            if not permits(names[reached]):
                refused.add(names[reached])
    return refused


def job_feature_violations(metadata: dict) -> list[str]:
    """Hold the connector edge to the reviewed off-by-default features."""
    package = next(
        (item for item in metadata["packages"] if item["name"] == JOB_HOST),
        None,
    )
    if package is None:
        return [f"{JOB_HOST} is missing from Cargo metadata"]
    connector = next(
        (
            item
            for item in package.get("dependencies", [])
            if item.get("name") == CONNECTOR
        ),
        None,
    )
    failures: list[str] = []
    if connector is None or not connector.get("optional", False):
        failures.append(
            f"{JOB_HOST} must keep {CONNECTOR} as an optional normal dependency"
        )
    elif connector.get("uses_default_features", True):
        failures.append(
            f"{JOB_HOST} must take {CONNECTOR} with default-features = false"
        )
    features = package.get("features", {})
    enabled_by_default = sorted(set(features.get("default", [])) & DEFAULT_OFF_FEATURES)
    if enabled_by_default:
        failures.append(
            f"{JOB_HOST} enables default-off feature(s) by default: "
            + ", ".join(enabled_by_default)
        )
    direct = set(features.get("direct-breg", []))
    expected_direct = {
        f"dep:{CONNECTOR}",
        "dep:registry-platform-httputil",
        f"{CONNECTOR}/breg",
    }
    if direct != expected_direct:
        failures.append(
            f"{JOB_HOST} feature direct-breg must contain exactly: "
            + ", ".join(sorted(expected_direct))
        )
    native = set(features.get("native-test-support", []))
    expected_native = {
        "direct-breg",
        f"{CONNECTOR}/native-test-support",
    }
    if native != expected_native:
        failures.append(
            f"{JOB_HOST} feature native-test-support must contain exactly: "
            + ", ".join(sorted(expected_native))
        )

    connector_package = next(
        (item for item in metadata["packages"] if item["name"] == CONNECTOR),
        None,
    )
    if connector_package is None:
        failures.append(f"{CONNECTOR} is missing from Cargo metadata")
        return failures
    connector_default = sorted(
        set(connector_package.get("features", {}).get("default", []))
        & DEFAULT_OFF_FEATURES
    )
    if connector_default:
        failures.append(
            f"{CONNECTOR} enables default-off feature(s) by default: "
            + ", ".join(connector_default)
        )
    return failures


def compiler_inheritance(metadata, start, names, every, linked) -> frozenset[str]:
    """Discount only the server's featureless BReg edge in the unified graph."""
    server = next(package for package in metadata["packages"] if package["id"] == start)
    declared = [dep for dep in server.get("dependencies", []) if dep["name"] == BREG]
    direct = every.get(start, set())
    compiler = {dep for dep in linked.get(start, set()) if names[dep] == BREG}
    if len(compiler) != 1 or len(declared) != 1:
        return frozenset()
    dep = declared[0]
    if (
        dep.get("kind") is not None
        or dep.get("optional")
        or dep.get("rename")
        or dep.get("target")
        or dep.get("uses_default_features", True)
        or dep.get("features")
        or any(
            feature.startswith((f"{BREG}/", f"{BREG}?/"))
            for members in server.get("features", {}).values()
            for feature in members
        )
    ):
        return frozenset()
    # A second path to even the very same package must still be refused.
    other = closure(start, {start: direct - compiler}, linked)
    return ENGINE_SURFACE - {names[item] for item in other}


def language_server_tree(repository_root: Path, *options: str) -> list[tuple[str, str]]:
    """Features and names in the server alone, without unrelated workspace features."""
    tree = subprocess.run(
        ["cargo", "tree", "--locked", "-p", LANGUAGE_SERVER, "--all-features",
         "--target", "all", "--edges", "normal,build,dev", "--prefix", "none",
         "--format", "{f}\t{p}", *options],
        cwd=repository_root,
        check=True,
        capture_output=True,
        text=True,
    )
    packages = []
    for line in tree.stdout.splitlines():
        features, package = line.split("\t", 1)
        packages.append((features, package.split()[0]))
    return packages


def language_server_violations(repository_root: Path) -> list[str]:
    failures = []
    for features, name in language_server_tree(repository_root):
        if name == BREG and features:
            failures.append(f"{LANGUAGE_SERVER} enables {BREG} features: {features}")
        if name.startswith(ADAPTER_PREFIX) or name == TRANSFORM_CLI:
            failures.append(f"{LANGUAGE_SERVER} builds {name} in isolation")
        elif name.startswith("registry-") and name not in LANGUAGE_SERVER_PACKAGES:
            failures.append(f"{LANGUAGE_SERVER} links {name}, which it is not listed for")
        elif name in LANGUAGE_SERVER_RUNTIME:
            failures.append(f"{LANGUAGE_SERVER} links the runtime dependency {name}")
    prune = [option for name in sorted(LANGUAGE_SERVER_CONTRACTS) for option in ("--prune", name)]
    for _, name in language_server_tree(repository_root, *prune):
        if name in TRANSPORT_AND_CRYPTO:
            failures.append(
                f"{LANGUAGE_SERVER} reaches {name} outside {' and '.join(sorted(LANGUAGE_SERVER_CONTRACTS))}"
            )
    return sorted(set(failures))


def violations(metadata: dict) -> list[str]:
    names, every, linked = package_graph(metadata)
    failures: list[str] = []
    for package_id, name in sorted(names.items(), key=lambda item: item[1]):
        reached = {names[item] for item in closure(package_id, every, linked)}
        if name in (ENGINE_CRATE, TRANSFORM_CLI):
            if TRANSFORM_LIBRARY not in {names[item] for item in linked[package_id]}:
                failures.append(f"{name} must link {TRANSFORM_LIBRARY} directly")
        if name in ADAPTER_ENGINE:
            if name == JOB_HOST:
                refused = sorted(job_refused(package_id, names, every, linked))
            elif name == PAYMENT_HOST:
                refused = sorted(item for item in reached if not payment_host_may_reach(item))
            elif name == "registry-adapterctl":
                refused = sorted(authoring_refused(package_id, names, every, linked))
            else:
                refused = sorted(
                    item for item in reached if not engine_may_reach(name, item)
                )
            if refused:
                failures.append(
                    f"{name} reaches package(s) outside registry-platform-* and "
                    f"neutral support: {', '.join(refused)}"
                )
        elif name == PAYMENT_PROTOCOL or name in PAYMENT_PROVIDERS:
            refused = sorted(
                item for item in reached
                if item.startswith("registry-")
                and not (
                    name in PAYMENT_PROVIDERS
                    and (item == PAYMENT_PROTOCOL or item.startswith("registry-platform-"))
                )
            )
            if refused:
                failures.append(f"{name} reaches package(s) outside its payment boundary: {', '.join(refused)}")
        elif name == CONNECTOR:
            refused = sorted(item for item in reached if not connector_may_reach(item))
            if refused:
                failures.append(
                    f"{name} reaches package(s) outside the product clients, "
                    f"registry-adapter-transform, registry-adapter-core, and registry-platform-*: "
                    f"{', '.join(refused)}"
                )
            unified = sorted(item for item in reached if item == UNIFIED_CLIENT)
            if unified:
                failures.append(
                    f"{name} reaches the unified facade {UNIFIED_CLIENT}; "
                    "a connector carries one product client surface, not the facade"
                )
        elif name.startswith(ADAPTER_PREFIX):
            failures.append(
                f"{name} is an Adapter crate this gate does not know; name its rule here"
            )
        else:
            adapter = {
                item for item in reached if item.startswith(ADAPTER_PREFIX) or item == TRANSFORM_CLI
            }
            permitted = ALLOWED_DEPENDENTS.get(name, frozenset())
            if name == LANGUAGE_SERVER:
                permitted = compiler_inheritance(metadata, package_id, names, every, linked)
            refused_set = adapter - permitted
            direct = {names[item] for item in every.get(package_id, set())}
            # Outside products may inherit these packages only through the
            # existing host, core and engine edges.
            refused_set.update(direct & {CONNECTOR, TRANSFORM_LIBRARY})
            refused = sorted(refused_set)
            if refused:
                failures.append(
                    f"{name} depends on Adapter package(s) it is not listed for: "
                    f"{', '.join(refused)}"
                )
    return failures


def module_violations(repository_root: Path) -> list[str]:
    """Import-level boundary inside registry-adapter-engine.

    Reads the files under the engine module and refuses a name of a
    facade module or a facade-only dependency. Comments are stripped
    first, so documentation may say `facade` while code may not.
    """
    engine_root = repository_root / ENGINE_MODULE_DIRECTORY
    if not engine_root.is_dir():
        return [
            "crates/registry-adapter-engine/src is missing; the engine "
            "crate boundary is not assembled"
        ]
    failures: list[str] = []
    for path in sorted(engine_root.rglob("*.rs")):
        text = strip_comments(path.read_text(encoding="utf-8"))
        relative = path.relative_to(repository_root)
        depth = module_depth(path.relative_to(engine_root))
        for module in sorted(crate_root_modules(text, depth) & set(FACADE_MODULES)):
            failures.append(f"{relative} names the facade module {module}")
        for dependency in FACADE_DEPENDENCIES:
            if re.search(rf"\b{dependency}::", text) or re.search(
                rf"\b(?:use|extern\s+crate)\s+(?:::)?{dependency}\b", text
            ):
                failures.append(
                    f"{relative} names the facade-only dependency {dependency}"
                )
    return failures


def govstack_protocol_violations(repository_root: Path) -> list[str]:
    """Refuse fixed GovStack wire behavior in the listener-free engine.

    The check is deliberately narrower than a search for "consultation". The
    project DTO and generic loading, schema and transformation code may retain
    that domain-neutral metadata name. What may not return is a protocol module,
    a fixed wire DTO/constant, a GovStack problem URL, or the host mount.
    """
    engine_root = repository_root / ENGINE_MODULE_DIRECTORY
    if not engine_root.is_dir():
        return []
    failures: list[str] = []
    for path in sorted(engine_root.rglob("*.rs")):
        source_relative = path.relative_to(engine_root)
        relative = path.relative_to(repository_root)
        if source_relative.stem == "consultation" or "govstack" in source_relative.parts:
            failures.append(f"{relative} is a fixed GovStack protocol module path")

        text = strip_comments(path.read_text(encoding="utf-8"))
        depth = module_depth(source_relative)
        for module in sorted(
            crate_root_modules(text, depth) & GOVSTACK_PROTOCOL_MODULES
        ):
            failures.append(f"{relative} names the fixed GovStack protocol module {module}")

        markers = [
            identifier
            for identifier in GOVSTACK_WIRE_IDENTIFIERS
            if re.search(rf"\b{re.escape(identifier)}\b", text)
        ]
        markers.extend(marker for marker in GOVSTACK_WIRE_TEXT if marker in text)
        if markers:
            failures.append(
                f"{relative} contains fixed GovStack wire marker(s): "
                + ", ".join(markers)
            )
    return failures


def module_depth(relative: Path) -> int:
    """How many `super::` steps from a file under the engine reach the crate root."""
    parts = list(relative.with_suffix("").parts)
    if parts and parts[-1] == "mod":
        parts.pop()
    return 1 + len(parts)


# A path rooted at the crate (`crate::`) or at a run of `super::` steps,
# followed by one identifier or a brace group.
CRATE_PATH = re.compile(r"(?<![\w:])((?:crate|super)(?:::super)*)::(\{|[A-Za-z_]\w*)")


def crate_root_modules(text: str, depth: int) -> set[str]:
    """Names of the crate-root modules the text imports or refers to.

    `crate::x` always names a crate-root module; a run of `super::` steps
    does when it climbs exactly `depth` levels. A brace group names every
    top-level item it lists.
    """
    names: set[str] = set()
    for match in CRATE_PATH.finditer(text):
        prefix, head = match.groups()
        if prefix != "crate" and (prefix.count("super") != depth):
            continue
        if head != "{":
            names.add(head)
            continue
        names.update(brace_heads(text, match.end() - 1))
    return names


def brace_heads(text: str, open_index: int) -> list[str]:
    """The leading identifier of each top-level item in the brace group."""
    heads: list[str] = []
    level = 0
    item = ""
    for char in text[open_index:]:
        if char == "{":
            level += 1
            if level == 1:
                continue
        elif char == "}":
            level -= 1
            if level == 0:
                break
        if level == 1 and char == ",":
            heads.append(item)
            item = ""
        else:
            item += char
    heads.append(item)
    found = []
    for entry in heads:
        head = re.match(r"\s*([A-Za-z_]\w*)", entry)
        if head:
            found.append(head.group(1))
    return found


def strip_comments(text: str) -> str:
    """Remove line and block comments, keeping strings' contents short."""
    without_blocks = re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)
    return "\n".join(
        line.split("//", 1)[0] if "//" in line else line
        for line in without_blocks.split("\n")
    )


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
        metadata = load_metadata(repository_root, args.metadata)
        failures = violations(metadata)
        if args.metadata is None:
            failures.extend(language_server_violations(repository_root))
        failures.extend(job_feature_violations(metadata))
        failures.extend(module_violations(repository_root))
        failures.extend(govstack_protocol_violations(repository_root))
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
    print("Adapter dependency direction holds: the engine is source-neutral;")
    print("the offline CLI and engine share a host-free transformation library;")
    print("the engine crate names no facade module or facade-only dependency;")
    print("fixed GovStack wire behavior stays in the facade host;")
    print("the job's off-by-default direct-BReg path reaches the connector,")
    print("which reaches registry-breg-client alone. The payment host reaches")
    print("its protocol, standalone provider and public BReg client.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
