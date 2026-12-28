#!/usr/bin/env python3
"""Classify CI changes and build disk-bounded Rust test shards."""

from __future__ import annotations

import argparse
import ast
import fnmatch
import json
import re
import tomllib
from collections import defaultdict, deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable


SHARDS = {
    "discovery": (
        "registry-discovery",
        "registry-discovery-client",
        "registry-discovery-client-node",
        "registry-discovery-client-py",
        "registry-discovery-profile",
        "registry-discoveryctl",
    ),
    "platform": (
        "registry-platform-activation",
        "registry-platform-audit",
        "registry-platform-authcommon",
        "registry-platform-buildinfo",
        "registry-platform-calendar",
        "registry-platform-canonical-json",
        "registry-platform-config",
        "registry-platform-crypto",
        "registry-platform-dispatch",
        "registry-platform-hooks",
        "registry-platform-httpsec",
        "registry-platform-httputil",
        "registry-platform-loopback",
        "registry-platform-metrics",
        "registry-platform-objectstore",
        "registry-platform-oidc",
        "registry-platform-postgres",
        "registry-platform-posture",
        "registry-platform-predicate",
        "registry-platform-provision",
        "registry-platform-ratelimit",
        "registry-platform-resilience",
        "registry-platform-script",
        "registry-platform-sdjwt",
        "registry-platform-sqlite",
        "registry-platform-testing",
        "registry-platform-text",
        "registry-platform-x509",
        "registry-platform-yaml",
        "registry-session",
    ),
    "mcp": (
        "registry-mcp",
        "registry-mcp-edge",
    ),
    "manifest": (
        "registry-manifest-cli",
        "registry-manifest-core",
    ),
    "flow": (
        "registry-flow-core",
        "registry-flow-delivery",
        "registry-flowctl",
    ),
    "breg": (
        "registry-breg",
        "registry-breg-client",
        "registry-breg-client-node",
        "registry-breg-client-py",
        "registry-breg-mcp",
        "registry-breg-review",
        "registry-bregctl",
        "registry-linkml",
    ),
    "casework": (
        "registry-review-protocol",
        "registry-review-client",
        "registry-casework-core",
        "registry-casework-breg",
        "registry-casework",
        "registry-caseworkctl",
        "registry-casework-client",
        "registry-casework-client-node",
        "registry-casework-client-py",
    ),
    "scheduling": (
        "registry-scheduling-core",
        "registry-scheduling",
        "registry-schedulingctl",
        "registry-scheduling-client",
        "registry-scheduling-client-node",
        "registry-scheduling-client-py",
    ),
    "messaging": (
        "registry-messaging-core",
        "registry-messaging",
        "registry-messagingctl",
        "registry-messaging-client",
        "registry-messaging-client-node",
        "registry-messaging-client-py",
    ),
    "documents": (
        "registry-documents-core",
        "registry-documents",
        "registry-documentsctl",
        "registry-documents-client",
        "registry-documents-client-node",
    ),
    "adapter": (
        "registry-adapter-transform",
        "registry-transform",
        "registry-adapter-core",
        "registry-adapter-engine",
        "registry-adapter",
        "registry-adapter-connectors",
        "registry-adapter-job",
        "registry-adapterctl",
        "registry-payment-protocol",
        "registry-payment-client",
        "registry-payment-simulator-connector",
        "registry-payment-mifos-connector",
    ),
    "stack-client": ("registry-record", "registry-stack-client"),
    "evidence": (
        "registry-evidence",
        "registry-evidence-authoring",
        "registry-evidence-client",
        "registry-evidence-client-node",
        "registry-evidence-client-py",
        "registry-evidence-oid4vci",
        "registry-evidence-oid4vp",
        "registry-evidence-presentation",
        "registry-evidence-verifier",
        "registry-evidencectl",
    ),
    "developer-tools": (
        "registry-cli-api",
        "registry-compact",
        "registry-service-runtime",
        "registry-thunderid-tooling",
        "registry-rstack",
        "registry-rstack-dev",
        "registry-rstack-service",
        "registry-cli-docs",
        "registry-cli-reference",
        "registry-cli-report",
        "registry-language-server",
    ),
    "coordinator": (
        "registry-coordinator",
        "registry-coordinator-client",
        "registry-coordinator-client-node",
        "registry-coordinator-client-py",
    ),
    "render": ("registry-render", "registry-render-client", "registry-render-client-node", "registry-render-client-py"),
}

@dataclass(frozen=True)
class RustTestPart:
    """The Rust tests of some packages in one shard, run by one Cargo command.

    `only` and `skip` name Cargo targets as `lib` or `test:<name>`. A command
    that names targets also names features, because Cargo refuses a target whose
    required features are off.
    """

    packages: tuple[str, ...]
    features: tuple[str, ...] = ()
    only: tuple[str, ...] = ()
    skip: tuple[str, ...] = ()


# Features that a shard's packages need for their tests, by shard. A run turns
# on the ones of the packages it selects. registry-breg takes minutes to build
# for each feature set, so one build runs its schema tests with all the others.
RUST_TEST_FEATURES: dict[str, tuple[str, ...]] = {
    "breg": ("registry-breg/runtime", "registry-breg/tooling", "registry-breg/schema"),
}
# A shard that takes too long for one job runs as several parts. Together they
# run every target of the shard once.
RUST_TEST_SPLITS: dict[str, dict[str, RustTestPart]] = {
    "coordinator": {
        "coordinator": RustTestPart(("registry-coordinator",), skip=("test:procedure_draft",)),
        "coordinator-drafts": RustTestPart(
            ("registry-coordinator",), only=("test:procedure_draft",)
        ),
        "coordinator-clients": RustTestPart(
            tuple(package for package in SHARDS["coordinator"] if package != "registry-coordinator")
        ),
    },
}
RUST_TEST_PARTS: dict[str, RustTestPart] = {
    name: part
    for shard, packages in SHARDS.items()
    for name, part in RUST_TEST_SPLITS.get(
        shard, {shard: RustTestPart(packages, features=RUST_TEST_FEATURES.get(shard, ()))}
    ).items()
}
# The rust-tests jobs, longest first. Each job pays for its own checkout,
# caches and shared crates, so short shards share one, up to about ten minutes.
RUST_TEST_JOBS: tuple[tuple[str, ...], ...] = (
    ("breg",),
    ("evidence", "platform", "discovery", "mcp", "stack-client"),
    ("adapter", "render", "scheduling", "messaging", "documents", "manifest"),
    ("developer-tools",),
    # Flow also builds the separately locked worker and the delivery owners.
    ("flow",),
    ("coordinator",),
    ("casework",),
    ("coordinator-drafts", "coordinator-clients"),
)

EVIDENCE_PACKAGES = frozenset(SHARDS["evidence"])
EVIDENCE_CLIENT_PACKAGES = frozenset(
    package for package in EVIDENCE_PACKAGES if package.startswith("registry-evidence-client")
)
DISCOVERY_PACKAGES = frozenset(SHARDS["discovery"])
PLATFORM_PACKAGES = frozenset(SHARDS["platform"])
MANIFEST_PACKAGES = frozenset(SHARDS["manifest"])
BREG_PACKAGES = frozenset(SHARDS["breg"])
CASEWORK_PACKAGES = frozenset(SHARDS["casework"])
SCHEDULING_PACKAGES = frozenset(SHARDS["scheduling"])
MESSAGING_PACKAGES = frozenset(SHARDS["messaging"])
DOCUMENTS_PACKAGES = frozenset(SHARDS["documents"])
ADAPTER_PACKAGES = frozenset(SHARDS["adapter"])
# The Document Store PostgreSQL journey drives the real registry-render binary.
DOCUMENTS_POSTGRES_PACKAGES = DOCUMENTS_PACKAGES | {"registry-render"}
# The credential status ledger and the OID4VCI store run their PostgreSQL
# suites in one job. A change to any package they depend on reaches them
# through the affected closure.
EVIDENCE_POSTGRES_PACKAGES = frozenset({"registry-evidence", "registry-evidence-oid4vci"})
STACK_CLIENT_PACKAGES = frozenset(SHARDS["stack-client"])
# The BReg harnesses and the Adapter GovStack journey start their services with
# `rstack dev`, so a change to it runs them.
RSTACK_DEV_HARNESS_PACKAGES = frozenset({"registry-rstack", "registry-rstack-dev"})


def literal_assignments(path: Path) -> dict[str, Any]:
    """Read a module's top-level literal assignments.

    Values are constants, names already read, dicts, lists, tuples, sets and
    frozenset() of those. Other assignments are left out; a caller that needs
    one gets a KeyError.
    """

    values: dict[str, Any] = {}

    def literal(node: ast.expr | None) -> Any:
        if isinstance(node, ast.Constant):
            return node.value
        if isinstance(node, ast.Name) and node.id in values:
            return values[node.id]
        if isinstance(node, ast.Dict):
            return {literal(key): literal(value) for key, value in zip(node.keys, node.values, strict=True)}
        if isinstance(node, ast.Set):
            return {literal(item) for item in node.elts}
        if isinstance(node, ast.List):
            return [literal(item) for item in node.elts]
        if isinstance(node, ast.Tuple):
            return tuple(literal(item) for item in node.elts)
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "frozenset"
            and len(node.args) == 1
            and not node.keywords
        ):
            return frozenset(literal(node.args[0]))
        raise ValueError("not a literal")

    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    for statement in tree.body:
        if (
            isinstance(statement, ast.Assign)
            and len(statement.targets) == 1
            and isinstance(statement.targets[0], ast.Name)
        ):
            try:
                values[statement.targets[0].id] = literal(statement.value)
            except (ValueError, TypeError):
                continue
    return values


# The service previews start these products: BReg in every example, Casework
# and the Coordinator in permit-review, and Scheduling in public-functions.
SERVICE_PREVIEW_PRODUCT_PACKAGES = frozenset({
    "registry-breg",
    "registry-bregctl",
    "registry-casework",
    "registry-caseworkctl",
    "registry-coordinator",
    "registry-documents",
    "registry-documentsctl",
    "registry-scheduling",
    "registry-schedulingctl",
    "registry-session",
})
# One job builds these CI-profile binaries for every job that runs them,
# instead of each job building its own. Each consumer job is selected by one
# of CI_BINARY_CONSUMERS, and the builder runs whenever any of them does, and
# in the full sweep, which proves the build on its own.
CI_BINARY_PACKAGES = (
    "registry-rstack",
    "registry-session",
    "registry-breg",
    "registry-bregctl",
    "registry-casework",
    "registry-caseworkctl",
    "registry-coordinator",
    "registry-messaging",
    "registry-messagingctl",
    "registry-documents",
    "registry-documentsctl",
    "registry-scheduling",
    "registry-schedulingctl",
)
CI_BINARIES = (
    "rstack", "registry-session", "breg", "bregctl", "casework", "caseworkctl",
    "coordinator", "coordinatorctl", "messaging", "messagingctl",
    "documents", "documentsctl", "scheduling", "schedulingctl",
)
CI_BINARY_CONSUMERS: tuple[str, ...] = ("reference_host_smoke", "chart_cluster", "deployment", "service_previews")
# The journey-binaries job follows the same rule for the jobs that run its build.
JOURNEY_BINARY_CONSUMERS: tuple[str, ...] = ("acceptance_journeys", "casework_tutorial")
# The jobs that check their pages with the tutorial runner. Its own tests run
# once for all of them, in the tutorial-runner job.
TUTORIAL_RUNNER_CONSUMERS: tuple[str, ...] = (
    "discovery_contracts", "evidence_tutorial", "breg_tutorial", "casework_tutorial",
    "messaging_tutorial", "documents_tutorial", "render_tutorial", "scheduling_tutorial",
)
# The shared dependency gate owns the list of development runner hosts; it
# is read as data, and test_ci_changes.py holds it equal to the gate's own.
_dev_runner_gate = literal_assignments(
    Path(__file__).resolve().parents[2] / "products/platform/scripts/check_dev_runner_reach.py"
)
RSTACK_DEV_HOST_PACKAGES = (
    frozenset(_dev_runner_gate["ALLOWLIST"][_dev_runner_gate["DEV_RUNNER"]])
    - _dev_runner_gate["COMMAND_TREE_READERS"]
)

# The acceptance journeys start every runtime and `*ctl` tool in their product
# column (products/platform/journeys/products.yaml; test_ci_changes.py checks
# this set against it), `rstack dev`, and the ThunderID tooling the product
# tools link for their development issuer. The starters the journeys copy
# live in product directories and product crates, whose paths already seed
# these packages.
JOURNEY_PACKAGES = frozenset(
    {
        "registry-adapter",
        "registry-adapter-job",
        "registry-adapterctl",
        "registry-breg",
        "registry-breg-mcp",
        "registry-breg-review",
        "registry-bregctl",
        "registry-casework",
        "registry-caseworkctl",
        "registry-coordinator",
        "registry-discovery",
        "registry-discoveryctl",
        "registry-documents",
        "registry-documentsctl",
        "registry-evidence",
        "registry-evidence-oid4vci",
        "registry-evidence-oid4vp",
        "registry-evidencectl",
        "registry-mcp",
        "registry-messaging",
        "registry-messagingctl",
        "registry-render",
        "registry-scheduling",
        "registry-schedulingctl",
        "registry-thunderid-tooling",
    }
) | RSTACK_DEV_HARNESS_PACKAGES
# `test-rstack-dev.py` and the fixtures it starts, which the BReg and Casework
# tutorials and the acceptance journeys run.
RSTACK_DEV_SCRIPTS = (
    "products/platform/scripts/test-rstack-dev.py",
    "products/platform/scripts/test-rstack-dev-sign-ins.mjs",
    "products/platform/scripts/test-application-ui.mjs",
)
# The journey scripts, their tables, the realm and the per-product inputs.
JOURNEY_INPUTS = (
    "products/platform/journeys/**",
    # The rstack dev leg also runs this script's hook delivery check.
    *RSTACK_DEV_SCRIPTS,
)

# What the session gateway job installs for the test that drives a browser.
SESSION_GATEWAY_BROWSER_INPUTS = (
    "clients/typescript/package.json",
    "clients/typescript/package-lock.json",
    ".github/scripts/install-chromium.sh",
)

# The managed Scheduling task-authority journey: the ThunderID own-provider
# journey with an rstack dev Scheduling runtime bound to one live Casework task
# authority. Scheduling, the shared task-grant code that Scheduling links (the
# reverse-dependency closure reaches it), the rstack dev runner, Casework as
# the grant issuer and the ThunderID fixture select it, and so do the harness
# files the run reads. It runs in the ThunderID leg of the acceptance journeys.
SCHEDULING_MANAGED_JOURNEY_PACKAGES = frozenset(
    {
        "registry-casework",
        "registry-caseworkctl",
        "registry-rstack",
        "registry-rstack-dev",
        "registry-thunderid-tooling",
    }
)
SCHEDULING_MANAGED_JOURNEY_INPUTS = (
    "products/platform/journeys/own-provider.sh",
    "products/platform/journeys/lib.sh",
    "products/platform/journeys/projects/composed_fixtures.py",
    "products/platform/journeys/expected-failures-thunderid.yaml",
    "products/scheduling/scripts/run_managed_task_authority_journey.py",
    "crates/registry-thunderid-tooling/thunderid-version.json",
)

# The token fixture corpus, read by the corpus test in
# registry-platform-testing and by the token characterisation test of every
# runtime that verifies a token. The corpus is not a crate, so its path names
# those crates directly instead of relying on the reverse-dependency closure.
TOKEN_FIXTURE_CORPUS = "products/platform/conformance/tokens/"
TOKEN_FIXTURE_PACKAGES = frozenset(
    {
        "registry-platform-testing",
        "registry-adapter",
        "registry-breg",
        "registry-breg-review",
        "registry-casework",
        "registry-coordinator",
        "registry-documents",
        "registry-evidence",
        "registry-evidence-oid4vci",
        "registry-evidence-oid4vp",
        "registry-mcp-edge",
        "registry-messaging",
        "registry-render",
        "registry-scheduling",
    }
)

# The runtime configuration conformance gate reads the sources of the runtimes
# it holds rows for, their generated runtime schemas, and the canonical shared
# configuration blocks schema. A product that joins the gate joins this set.
CONFIG_CONFORMANCE_PACKAGES = frozenset(
    {
        "registry-platform-config",
        "registry-coordinator",
        "registry-adapter",
        "registry-adapter-engine",
        "registry-adapterctl",
        "registry-breg",
        "registry-breg-mcp",
        "registry-breg-review",
        "registry-session",
        "registry-casework",
        "registry-discovery",
        "registry-evidence",
        "registry-evidence-oid4vci",
        # The root dependency graph cannot see this edge into flow-host.
        "registry-flow-delivery",
        "registry-render",
        "registry-scheduling",
        "registry-messaging",
        "registry-documents",
    }
)
# The configuration conformance corpus runs the registered `check` command of
# each format it reaches from the built binaries of these packages, which the
# job builds; a change to one, or to anything it links, runs the corpus.
CONFIG_CHECK_PACKAGES = frozenset(
    {
        "registry-coordinator",
        "registry-adapterctl",
        "registry-breg-mcp",
        "registry-breg-review",
        "registry-session",
        "registry-bregctl",
        "registry-caseworkctl",
        "registry-discoveryctl",
        "registry-documentsctl",
        "registry-evidence",
        "registry-evidence-oid4vci",
        "registry-evidence-oid4vp",
        "registry-evidencectl",
        "registry-flowctl",
        "registry-manifest-cli",
        "registry-mcp",
        "registry-messagingctl",
        "registry-render",
        "registry-rstack",
        "registry-schedulingctl",
    }
)
CONFIG_CONFORMANCE_INPUTS = (
    "products/platform/generated/*",
    "products/platform/scripts/*config-conformance*",
    "products/platform/scripts/*config_conformance*",
    "products/platform/conformance/*",
    # Examples the corpus runner copies and edits.
    "products/platform/examples/connections/*",
    "products/platform/examples/service-previews/business-registration/*",
    "products/breg/generated/runtime/*",
    "products/breg/generated/mcp-runtime/*",
    "products/breg/generated/review-runtime/*",
    "products/casework/generated/runtime/*",
    "products/scheduling/generated/runtime/*",
    "products/messaging/generated/runtime/*",
    "products/documents/generated/runtime/*",
    "products/evidence/generated/oid4vci-runtime/*",
)

# The configuration conventions lint runs in the same job. Beyond the files
# below it reads every file and reader crate config-formats.yaml names (see
# config_format_inputs), and it refuses a schema under these globs that
# nobody registered, so a new one has to reach it.
CONFIG_CONVENTIONS_INPUTS = (
    "products/platform/config-formats.yaml",
    "products/platform/config-conventions-exceptions.yaml",
    "products/platform/CONFIG-CONVENTIONS.md",
    "products/platform/scripts/*config-conventions*",
    "products/platform/scripts/*config_conventions*",
    "products/platform/API-CONVENTIONS.md",
    "products/platform/api-conventions-allowlist.yaml",
    "products/platform/scripts/*api-conventions*",
    "products/platform/scripts/*api_conventions*",
    "products/*/generated/*.openapi.json",
    "products/*/generated/openapi.json",
    "products/*/generated/*.schema.json",
    "products/*/contracts/*.schema.json",
    "products/*/contracts/*.schema.yaml",
    "products/*/schemas/*.schema.json",
    "products/*/profile/schema/*.schema.json",
    "crates/*/schemas/*.schema.json",
)

# These are Registry Record commitments implemented by Base Registry Engine.
REGISTRY_RECORD_CROSS_PRODUCT_INPUTS = (
    "products/registry-record/schema/**",
    "products/registry-record/context/**",
    "products/registry-record/profile/**",
    "products/registry-record/fixtures/cross-product/**",
)

# Provider publication is part of the Discovery product contract even though
# Evidence owns its generation and serving code. Keep this explicit:
# a publisher-only change must run the cross-product profile and journey gates
# without relying on an incidental reverse dev-dependency.
DISCOVERY_PROVIDER_IMPLEMENTATION_INPUTS = (
    "crates/registry-evidence/src/bundle.rs",
    "crates/registry-evidence/src/cli.rs",
    "crates/registry-evidence/src/config.rs",
    "crates/registry-evidence/src/contracts.rs",
    "crates/registry-evidence/src/discovery.rs",
    "crates/registry-evidence/src/main.rs",
    "crates/registry-evidence/src/runtime_tests.rs",
    "crates/registry-evidence/src/server.rs",
    "crates/registry-evidencectl/src/authoring.rs",
    "crates/registry-evidencectl/src/build.rs",
    "crates/registry-evidencectl/src/fixtures.rs",
    "crates/registry-evidencectl/tests/production_build.rs",
)
SERVICE_PREVIEW_INPUTS = (
    ".github/scripts/install-chromium.sh",
    ".github/scripts/prepare-preview-sandbox.sh",
    "clients/typescript/generate-project.ts",
    "clients/typescript/generate-service.ts",
    "clients/typescript/package*.json",
    "clients/typescript/registry-generate.js",
    "clients/typescript/preview/**",
    "products/platform/examples/service-previews/**",
    "products/platform/fixtures/service-preview-loopback/**",
    "products/platform/scripts/prepare-service-preview-locks.mjs",
    "products/platform/scripts/service-preview*.mjs",
    "products/platform/scripts/test-service-previews.mjs",
    "products/platform/scripts/sync-preview-static-types.mjs",
    "deploy/examples/business-registration/edge.yaml",
    "deploy/examples/business-registration/session.yaml",
    # The end-to-end export check serves the exported bundle with this host.
    "deploy/examples/business-registration/host.mjs",
    "deploy/examples/business-registration/migrations.mjs",
    "deploy/examples/business-registration/store.mjs",
    "deploy/examples/business-registration/egress-fetch.mjs",
    "deploy/examples/business-registration/static-types.json",
    "deploy/examples/business-registration/package.json",
    "deploy/examples/business-registration/package-lock.json",
)

# registry-rstack-dev pins the digest of this shared bundle fixture, and the
# reference host's own test pins the same value.
SHARED_PREVIEW_BUNDLE = "deploy/examples/business-registration/tests/bundle/"

# registry-rstack parses the release manifest these scripts build from the
# release payload inventory, so a change to them runs its tests.
RSTACK_RELEASE_MANIFEST_INPUTS = frozenset({
    "release/scripts/release_candidate.py",
    "release/scripts/release_roster.py",
    "release/scripts/rstack_components.py",
    "release/scripts/rstack_release_manifest.py",
})

# Release tooling reads these product notes. Keep the broad fallback for
# unknown product paths and keep the docs and platform selectors independent.
PRODUCT_CHANGELOGS = frozenset(
    f"products/{name}/CHANGELOG.md"
    for name in (
        "adapter", "breg", "casework", "coordinator", "discovery", "documents",
        "evidence", "flow", "manifest", "messaging", "platform", "render", "scheduling",
    )
)
UNIFIED_CLIENT_DIRS = ("crates/registry-stack-client-node/", "crates/registry-stack-client-py/")

# The release tooling suite pins these rosters, which live outside release/:
# the web client preview helpers the package ships and the rstack
# distribution-only binaries.
RELEASE_TOOL_ROSTER_INPUTS = (
    "clients/typescript/preview/",
    "clients/typescript/package.json",
    "crates/registry-rstack/",
)
# The requests the upgrade rehearsal sends to BReg, and the projects they go
# to. The release tooling suite checks one against the other.
UPGRADE_REQUEST_INPUTS = frozenset({
    "products/breg/contracts/rebuild-requests.yaml",
    "products/breg/acceptance/release-rebuild/registry.yaml",
    "products/breg/acceptance/release-rebuild-mandates/registry.yaml",
    "products/coordinator/examples/reviewed-notice-service/breg/registry.yaml",
    "products/platform/examples/service-previews/business-registration/project/registry.yaml",
})

# The compact launcher suite runs in the TypeScript client job, which has the
# built client and the reference host dependencies its Functions host needs.
# Its fixtures copy these example projects.
COMPACT_LAUNCHER_INPUTS = (
    "prototypes/compact/**",
    "crates/registry-compact/**",
    "scripts/cargo_runtime_library_path.py",
    "deploy/examples/business-registration/reviewed-notice/**",
    "products/breg/examples/minimal/**",
    "products/casework/examples/standalone-decision/**",
    "products/coordinator/examples/record-lookup/**",
    "products/coordinator/examples/reviewed-notice/**",
    "products/coordinator/examples/reviewed-notice-service/**",
    "products/coordinator/scripts/real_service_fixtures.py",
    "products/coordinator/scripts/test-real-services.py",
    "products/evidence/examples/standalone/**",
    "products/messaging/examples/starter/**",
)
# The TypeScript clients generate from these OpenAPI documents, verify the
# shared Standard Webhooks vectors, and check the documents against what the
# clients assume.
TYPESCRIPT_CLIENT_INPUTS = COMPACT_LAUNCHER_INPUTS + (
    # The live plan test stages this project.
    "products/render/bundles/receipt/*",
    "crates/registry-stack-client-node/package.json",
    "crates/registry-discovery/openapi.json",
    "products/evidence/generated/registry-evidence-oid4vp.openapi.json",
    "products/render/generated/registry-render.openapi.json",
    "clients/typescript/**",
    # The job runs the reference host store, migrations and store parity case
    # against its PostgreSQL service. The parity case imports the helpers below it.
    "deploy/examples/business-registration/tests/store-postgres.test.mjs",
    "deploy/examples/business-registration/tests/migrations.test.mjs",
    "deploy/examples/business-registration/tests/function-parity.test.mjs",
    "deploy/examples/business-registration/tests/raw-http.mjs",
    "deploy/examples/business-registration/tests/service-bundle.mjs",
    "deploy/examples/business-registration/tests/statistics-bundle.mjs",
    "deploy/examples/business-registration/tests/stream-answers.mjs",
    "products/platform/scripts/check-client-assumptions.py",
    "products/platform/scripts/test_check_client_assumptions.py",
    "products/casework/generated/registry-casework.openapi.json",
    "products/coordinator/generated/openapi/coordinator.openapi.json",
    "products/documents/generated/registry-documents.openapi.json",
    "products/evidence/generated/registry-evidence.openapi.json",
    "products/evidence/generated/registry-evidence-oid4vci.openapi.json",
    "products/messaging/generated/registry-messaging.openapi.json",
    "products/scheduling/generated/registry-scheduling.openapi.json",
    "products/breg/generated/minimal/generated/openapi.json",
    "products/breg/generated/facility/generated/openapi.json",
    "products/breg/examples/minimal/registry.yaml",
    "products/casework/examples/standalone-decision/casework.yaml",
    "products/documents/examples/development-starter/documents.yaml",
    "products/messaging/examples/starter/messaging.yaml",
    "products/adapter/examples/dhis2-tracker/generated/openapi.json",
    "crates/registry-mcp-edge/tests/golden/refusals.json",
    "crates/registry-platform-crypto/tests/fixtures/standard-webhooks.json",
)
DISCOVERY_PROVIDER_INPUTS = DISCOVERY_PROVIDER_IMPLEMENTATION_INPUTS + (
    "products/evidence/contracts/bundle.schema.yaml",
    "products/evidence/fixtures/acceptance/*/catalog.jsonld",
    "products/evidence/fixtures/acceptance/*/evidence.yaml",
    "products/evidence/generated/registry-evidence.openapi.json",
)

# The full reader journey is a Discovery product gate, not only a docs lint.
# Every input the Discovery tutorial gate replays: the page runner and the page
# whose frontmatter it replays. The fixtures and helpers the page reads live
# under products/discovery/, whose paths already seed the Discovery packages.
DISCOVERY_TUTORIAL_INPUTS = (
    "docs/site/package-lock.json",
    "docs/site/package.json",
    "docs/site/scripts/run-tutorial.mjs",
    "docs/site/scripts/tutorial-runner/**",
    "docs/site/src/content/docs/tutorials/publish-and-consume-discovery-index.mdx",
    "docs/site/src/content/docs/configure/discovery.mdx",
)

# Every input the Evidence tutorial gate replays or is built from: the page
# runner, the pages whose frontmatter it replays, the source mock the toolset
# starts, and the build inputs of what the pages run. The replayed pages here
# must stay in step with their tutorial_test frontmatter, which
# test_ci_changes.py enforces: a tutorial CI does not watch is one that rots
# silently.
EVIDENCE_TUTORIAL_INPUTS = (
    "Cargo.lock",
    "Cargo.toml",
    "docs/site/package-lock.json",
    "docs/site/package.json",
    "docs/site/scripts/run-tutorial.mjs",
    "docs/site/scripts/tutorial-runner/**",
    "docs/site/scripts/fixtures/fhir-tutorial-mock.py",
    "docs/site/scripts/generate-evidence-examples.mjs",
    "docs/site/src/content/docs/configure/enable-sd-jwt-vc.mdx",
    "docs/site/src/content/docs/configure/evidence-oid4vci.mdx",
    "docs/site/src/content/docs/tutorials/build-and-deploy-evidence-project.mdx",
    "docs/site/src/content/docs/tutorials/connect-a-sqlite-extract.mdx",
    "docs/site/src/content/docs/tutorials/connect-an-institution-source.mdx",
    "docs/site/src/content/docs/tutorials/control-who-can-request-evidence.mdx",
    "docs/site/src/content/docs/tutorials/first-evidence-assertion.mdx",
    "docs/site/src/content/docs/tutorials/request-evidence-from-an-application.mdx",
    "products/evidence/examples/fhir/**",
    "products/evidence/examples/public-check/**",
    "products/evidence/examples/standalone/**",
    "products/evidence/examples/wallet-presentation/**",
    "products/evidence/fixtures/interoperability/inji-oid4vci/profile.json",
    "products/evidence/fixtures/interoperability/inji-oid4vci/receipt.json",
    "products/evidence/fixtures/interoperability/oid4vp-device-run/**",
    "products/evidence/scripts/compat/inji-oid4vci-upstream.sh",
    "products/evidence/scripts/compat/inji-oid4vci.sh",
    # The application tutorial imports the maintained client package, and
    # the job assembles that package from this commit with these scripts
    # and this pinned build tool. A change to any of them changes what the
    # replay imports.
    "release/requirements/maturin-1.9.6.txt",
    "release/scripts/assemble-registry-client-packages.py",
    "release/scripts/assemble-registry-client-wheel.py",
    "release/scripts/build-linux-python-client",
    "release/scripts/zig-glibc-compiler",
    "release/scripts/smoke-registry-client-package.py",
)

# Every input the Base Registry Engine tutorial gate replays or is built from:
# the page runner, the pages whose frontmatter it replays (including the
# opt-in configuration and operations guides), and the build inputs of the
# binaries it runs. Native Proposal attachments are exercised by the
# PostgreSQL lane. The replayed pages here must stay in step with their
# tutorial_test frontmatter, which test_ci_changes.py enforces.
BREG_TUTORIAL_INPUTS = (
    "Cargo.lock",
    "Cargo.toml",
    "docs/site/package-lock.json",
    "docs/site/package.json",
    "docs/site/scripts/run-tutorial.mjs",
    "docs/site/scripts/tutorial-runner/**",
    "docs/site/src/content/docs/configure/breg-access.mdx",
    "docs/site/src/content/docs/configure/breg-actions.mdx",
    "docs/site/src/content/docs/configure/breg-journeys.mdx",
    "docs/site/src/content/docs/configure/breg.mdx",
    "docs/site/src/content/docs/operate/breg-webhooks.mdx",
    *RSTACK_DEV_SCRIPTS,
    "products/breg/examples/future-activation/**",
    "products/breg/fixtures/generic-operator-workflows/**",
    "docs/site/src/content/docs/tutorials/change-a-registry-with-an-action.mdx",
    "docs/site/src/content/docs/tutorials/derive-a-registry-from-publicschema.mdx",
    "docs/site/src/content/docs/tutorials/first-breg.mdx",
    "docs/site/src/content/docs/tutorials/query-breg-client.mdx",
    # The client tutorial imports the maintained client packages, and the
    # runner assembles them from this commit with these scripts and this
    # pinned build tool. A change to any of them changes what the replay
    # imports.
    "release/requirements/maturin-1.9.6.txt",
    "release/scripts/assemble-registry-client-packages.py",
    "release/scripts/assemble-registry-client-wheel.py",
    "release/scripts/build-linux-python-client",
    "release/scripts/zig-glibc-compiler",
)

# Every input the Registry Casework tutorial gate replays or is built from: the
# page runner, the pages whose frontmatter it replays, and the build inputs of
# the binaries it runs. The gate starts the all-in-one local runtime the page
# tells a reader to run, and that runtime starts stock ThunderID from the
# project's own client declarations, so the page and the runner are inputs to
# the replay exactly as the toolset is.
# The project template the page initializes is written by registry-caseworkctl,
# so package routing already carries it.
CASEWORK_TUTORIAL_INPUTS = (
    "Cargo.lock",
    "Cargo.toml",
    "docs/site/package-lock.json",
    "docs/site/package.json",
    "docs/site/scripts/run-tutorial.mjs",
    "docs/site/scripts/tutorial-runner/**",
    "docs/site/src/content/docs/configure/casework.mdx",
    "docs/site/src/content/docs/operate/change-a-casework-package.mdx",
    "docs/site/src/content/docs/tutorials/first-casework.mdx",
    "products/breg/acceptance/reviewed-evidence-journey/**",
    "products/platform/examples/licensing/**",
    *RSTACK_DEV_SCRIPTS,
    "products/evidence/examples/standalone/**",
    "products/messaging/examples/starter/**",
)

# Every input the Registry Messaging tutorial gate replays or is built from.
# The gate starts the local session the page tells a reader to run; that
# session and the starter project the page initializes are both written by
# registry-messagingctl, so package routing already carries them.
MESSAGING_TUTORIAL_INPUTS = (
    "Cargo.lock",
    "Cargo.toml",
    "docs/site/package-lock.json",
    "docs/site/package.json",
    "docs/site/scripts/check-messaging-tutorial.sh",
    "docs/site/scripts/check-messaging-tutorial.test.mjs",
    "docs/site/scripts/tutorial-runner/excerpt.mjs",
    "docs/site/src/content/docs/tutorials/first-messaging.mdx",
    "docs/site/src/content/docs/configure/messaging.mdx",
    "docs/site/src/content/docs/operate/messaging.mdx",
)

# Every input the Registry Render tutorial gate replays or is built from. The
# page runs against the registry-render binary built from the workspace and
# starts no container; package routing carries the crate itself.
RENDER_TUTORIAL_INPUTS = (
    "Cargo.lock",
    "Cargo.toml",
    "docs/site/package-lock.json",
    "docs/site/package.json",
    "docs/site/scripts/run-tutorial.mjs",
    "docs/site/scripts/tutorial-runner/**",
    "docs/site/src/content/docs/tutorials/first-render-document.mdx",
)

# Every input the Document Store tutorial gate replays or is built from. The
# page runs against the registry-documentsctl binary built from the workspace,
# with no database, container or network; package routing carries the crates.
DOCUMENTS_TUTORIAL_INPUTS = (
    "Cargo.lock",
    "Cargo.toml",
    "docs/site/package-lock.json",
    "docs/site/package.json",
    "docs/site/scripts/run-tutorial.mjs",
    "docs/site/scripts/tutorial-runner/**",
    "docs/site/src/content/docs/tutorials/first-documents.mdx",
)

# Every input the Registry Scheduling tutorial gate replays or is built from.
# The pages run offline against schedulingctl built from the workspace and
# start no service or container; package routing carries the crates.
SCHEDULING_TUTORIAL_INPUTS = (
    "Cargo.lock",
    "Cargo.toml",
    "docs/site/package-lock.json",
    "docs/site/package.json",
    "docs/site/scripts/run-tutorial.mjs",
    "docs/site/scripts/tutorial-runner/**",
    "docs/site/src/content/docs/configure/scheduling.mdx",
    "docs/site/src/content/docs/tutorials/first-scheduling.mdx",
)

# This guide explains the authoring form across three intentionally separate
# enforcement layers: the shared form model, the evidencectl compiler, and the
# frozen bundle validator. Keep the routing list at module ownership rather
# than duplicating its fields and rules in another semantic manifest. The
# sample gives the focused CI test one existing path for each route.
EVIDENCE_AUTHORING_GUIDE_IMPLEMENTATION_INPUTS = (
    (
        "crates/registry-evidence-authoring/src/**",
        "crates/registry-evidence-authoring/src/project.rs",
    ),
    (
        "crates/registry-evidencectl/src/**",
        "crates/registry-evidencectl/src/normalized.rs",
    ),
    (
        "crates/registry-evidence/src/bundle.rs",
        "crates/registry-evidence/src/bundle.rs",
    ),
    (
        "crates/registry-evidence/src/config.rs",
        "crates/registry-evidence/src/config.rs",
    ),
    (
        "crates/registry-platform-crypto/src/lib.rs",
        "crates/registry-platform-crypto/src/lib.rs",
    ),
)
EVIDENCE_AUTHORING_GUIDE_IMPLEMENTATION_PATTERNS = tuple(
    pattern for pattern, _ in EVIDENCE_AUTHORING_GUIDE_IMPLEMENTATION_INPUTS
)

# The docs job renders the generated CLI pages from the committed command
# catalog and the workspace version in the root Cargo.toml, and compiles no
# Clap tree. A Clap change reaches the pages only through that catalog: the
# registry-cli-docs snapshot test, which package routing selects through the
# crate's dependencies, fails until the catalog is regenerated.
CLI_REFERENCE_INPUTS = (
    ("Cargo.toml", "Cargo.toml"),
    (
        "crates/registry-cli-docs/catalog.json",
        "crates/registry-cli-docs/catalog.json",
    ),
)
CLI_REFERENCE_PATTERNS = tuple(pattern for pattern, _ in CLI_REFERENCE_INPUTS)

# Each binding stays in its owning product shard. Every binding also selects
# the shared native-client job, whose npm, generated-type, and Python unittest
# suites are the only cover its full language API receives.
EVIDENCE_BINDING_PACKAGES = frozenset(
    {"registry-evidence-client-node", "registry-evidence-client-py"}
)
DISCOVERY_BINDING_PACKAGES = frozenset(
    {"registry-discovery-client-node", "registry-discovery-client-py"}
)
BREG_BINDING_PACKAGES = frozenset(
    {"registry-breg-client-node", "registry-breg-client-py"}
)
CASEWORK_BINDING_PACKAGES = frozenset(
    {"registry-casework-client-node", "registry-casework-client-py"}
)
MESSAGING_BINDING_PACKAGES = frozenset(
    {"registry-messaging-client-node", "registry-messaging-client-py"}
)
SCHEDULING_BINDING_PACKAGES = frozenset(
    {"registry-scheduling-client-node", "registry-scheduling-client-py"}
)
COORDINATOR_BINDING_PACKAGES = frozenset(
    {"registry-coordinator-client-node", "registry-coordinator-client-py"}
)
NATIVE_BINDING_PACKAGES = (
    DISCOVERY_BINDING_PACKAGES
    | EVIDENCE_BINDING_PACKAGES
    | BREG_BINDING_PACKAGES
    | CASEWORK_BINDING_PACKAGES
    | MESSAGING_BINDING_PACKAGES
    | SCHEDULING_BINDING_PACKAGES
    | COORDINATOR_BINDING_PACKAGES
    | frozenset({"registry-documents-client-node"})
    | frozenset({"registry-render-client-node", "registry-render-client-py"})
)

# The breg-contracts matrix lanes, each sized for about ten minutes. Review runs
# validation and client checks, adopter journeys and provisioning in parallel.
# The merge queue, the nightly sweep and a `ci:full` pull request add the
# PostgreSQL journeys as `postgres:i/N` shard lanes. test-postgres.sh spreads
# its targets for any N from their measured time. The workflow pins its own
# single-copy steps to a shard by name.
BREG_POSTGRES_SHARDS = 7
# The packages whose provisioning journey runs against the provisioning
# lane's TLS-only PostgreSQL service, and the inputs that select that lane.
PROVISION_JOURNEY_PACKAGES = (
    "registry-adapterctl",
    "registry-bregctl",
    "registry-caseworkctl",
    "registry-coordinator",
    "registry-documentsctl",
    "registry-evidencectl",
    "registry-messagingctl",
    "registry-schedulingctl",
)
PROVISION_JOURNEY_INPUTS = (
    *(
        f"crates/{package}/src/provision.rs"
        for package in PROVISION_JOURNEY_PACKAGES
        if package != "registry-evidencectl"
    ),
    # Each journey's test file. The database-free `provision_cli.rs` stays out.
    *(
        f"crates/{package}/tests/provision_postgres.rs"
        for package in PROVISION_JOURNEY_PACKAGES
        if package not in ("registry-caseworkctl", "registry-evidencectl")
    ),
    # Evidence provisions its held stores and serves nothing.
    "crates/registry-evidencectl/src/store_provision.rs",
    "crates/registry-evidencectl/tests/store_provision.rs",
    "crates/registry-adapterctl/src/job_provision.rs",
    "crates/registry-adapterctl/tests/job_provision_postgres.rs",
    "crates/registry-adapter-job/src/main.rs",
    "crates/registry-adapter-job/src/store.rs",
    "crates/registry-adapter-job/src/store/migrations/**",
    "crates/registry-adapter-job/tests/support/fixture_receiver.rs",
    "crates/registry-adapter-job/tests/support/job_fixture.rs",
    "crates/registry-adapter-engine/src/job_sources.rs",
    "crates/registry-caseworkctl/tests/provision.rs",
    "crates/registry-casework/migrations/**",
    "crates/registry-documents/migrations/**",
    "crates/registry-messaging/migrations/**",
    "crates/registry-scheduling/migrations/**",
    # What `apply` grants and what the start check reads, per product.
    # The Adapter migrates and grants when it serves, not in a separate apply.
    "crates/registry-adapter/src/serve.rs",
    "crates/registry-casework/src/activation.rs",
    "crates/registry-documents/src/activation.rs",
    "crates/registry-messaging/src/activation.rs",
    "crates/registry-scheduling/src/store/activation.rs",
    # The Coordinator keeps its DDL in code, and dispatches its tool from cli.rs.
    "crates/registry-coordinator/src/deployment.rs",
    "crates/registry-coordinator/src/store.rs",
    "crates/registry-coordinator/src/cli.rs",
    # The tool dispatch of every other product.
    *(
        f"crates/{package}/src/lib.rs"
        for package in PROVISION_JOURNEY_PACKAGES
        if package != "registry-coordinator"
    ),
    # The rstack dev tests that need the same TLS service.
    "crates/registry-rstack-dev/src/database.rs",
    "crates/registry-rstack-dev/src/migrations.rs",
)

BREG_REVIEW_LANES = (
    "contracts",
    "contracts-journeys",
    "provisioning",
)
# Runs the tests of registry-breg for a change that selects these lanes and not
# the package, such as one of Casework. Otherwise its Rust job runs them.
BREG_ENGINE_LANE = "engine"
BREG_CONTRACTS_LANES = (
    *BREG_REVIEW_LANES,
    *(f"postgres:{index}/{BREG_POSTGRES_SHARDS}" for index in range(1, BREG_POSTGRES_SHARDS + 1)),
)

# A package is exempt from the tutorial trigger only while no tutorial runs it.
# The Python binding is what `request-evidence-from-an-application` imports, so
# a change to it has to replay that tutorial and is not listed here. Move a
# package out of this set as soon as a registered tutorial exercises it, or its
# regressions reach readers before they reach CI. The registered OID4VCI
# interoperability tutorial builds the adapter and executes its sanitized
# wallet-flow test, so the adapter is deliberately not exempt.
EVIDENCE_TUTORIAL_EXEMPT_PACKAGES = frozenset({"registry-evidence-client-node"})

# The tutorials start their runs and fetch bearer tokens with the rstack
# binary, and some use the maintained stock issuer lifecycle.
EVIDENCE_TUTORIAL_PACKAGES = (
    EVIDENCE_PACKAGES - EVIDENCE_TUTORIAL_EXEMPT_PACKAGES
) | frozenset({"registry-thunderid-tooling", "registry-rstack"})

# The application tutorial imports the assembled `registry-stack-client`
# wheel, which the gate builds from every product's Python binding, so a
# change to any of them changes what the replay imports, whichever product it
# belongs to. The assembled package sources have a separate path selector.
ASSEMBLED_PYTHON_CLIENT_PACKAGES = frozenset(
    package for package in NATIVE_BINDING_PACKAGES if package.endswith("-client-py")
)

# The gate builds and runs the registry, the tool that applies its package,
# `rstack dev` and issuer tooling, because the `rstack dev` run the tutorial
# starts issues the operator token the reader's first authenticated call
# carries. The client
# tutorial installs the unified Node.js and Python packages, which the runner
# assembles from every product's native binding, so a change to any binding
# changes what the replay imports, whichever product it belongs to.
BREG_TUTORIAL_PACKAGES = frozenset(
    {"registry-breg", "registry-bregctl", "registry-thunderid-tooling"}
) | RSTACK_DEV_HARNESS_PACKAGES | NATIVE_BINDING_PACKAGES

# The gate builds and runs exactly these: the Casework runtime, the tool that
# starts and seeds the local session, and issuer tooling, because every call the
# reader makes carries a token that session issued. The clients in the Casework
# shard are not on the replayed path.
# The job also runs Evidence alone and Messaging alone under `rstack dev`.
CASEWORK_TUTORIAL_PACKAGES = frozenset(
    {
        "registry-casework",
        "registry-caseworkctl",
        "registry-breg",
        "registry-bregctl",
        "registry-rstack",
        "registry-thunderid-tooling",
        "registry-evidence",
        "registry-evidencectl",
        "registry-messaging",
        "registry-messagingctl",
    }
)

# The gate builds and runs exactly messagingctl, which links the Messaging
# runtime in process for its local session and issues every token the reader's
# calls carry. The client crates in the Messaging shard are not on the
# replayed path.
MESSAGING_TUTORIAL_PACKAGES = frozenset({"registry-messaging", "registry-messagingctl"})

# The Document Store tutorial replays against the one registry-documentsctl
# binary.
DOCUMENTS_TUTORIAL_PACKAGES = frozenset({"registry-documentsctl"})

# The Render tutorial replays against the one registry-render binary.
RENDER_TUTORIAL_PACKAGES = frozenset({"registry-render"})

# The Scheduling tutorial builds and runs schedulingctl and scheduling; the
# runner also needs the runtime binary on its path.
SCHEDULING_TUTORIAL_PACKAGES = frozenset({"registry-scheduling", "registry-schedulingctl"})

# The offline proof of the native BReg to Evidence composition drives bregctl,
# evidencectl and the Evidence runtime over the reviewed teaching inputs. It
# starts no container, so it is selected on its own rather than through the
# Docker-backed tutorial replay. Reverse-dependency routing carries the shared
# authoring and runtime crates those three binaries link.
BREG_EVIDENCE_COMPOSITION_PACKAGES = frozenset(
    {
        "registry-breg",
        "registry-bregctl",
        "registry-evidence",
        "registry-evidencectl",
    }
)

# The reviewed registry, starter project and test driver the proof reads.
BREG_EVIDENCE_COMPOSITION_INPUTS = ("products/breg/evidence/**",)

ROOT_RUST_INPUTS = {
    "Cargo.lock",
    "Cargo.toml",
    "clippy.toml",
    "deny.toml",
    "rust-toolchain",
    "rust-toolchain.toml",
    "rustfmt.toml",
    "scripts/cargo-runtime-library-path.sh",
    "scripts/cargo_runtime_library_path.py",
}

# The policy job runs only when Rust work is selected. Its own scripts and the
# standalone fuzz workspace, whose lockfile it resolves, are read by no crate,
# so they select it with this leaf: it has no dependents and starts no service.
RUST_POLICY_CARRIER_PACKAGES = frozenset({"registry-language-server"})
RUST_POLICY_INPUTS = (
    "products/platform/scripts/check-mcp-dependencies.py",
    "products/platform/scripts/test_check_mcp_dependencies.py",
    "products/platform/scripts/check_dev_runner_reach.py",
    "products/platform/scripts/test_dev_runner_reach.py",
    "products/platform/fuzz/Cargo.lock",
    "products/platform/fuzz/Cargo.toml",
)
# The Adapter dependency gate reads the host permits this gate declares.
ADAPTER_CONTRACT_INPUTS = ("products/platform/scripts/check_dev_runner_reach.py",)
# The fuzz job and its workspace. The other platform jobs read only the
# platform crates and the product files those crates read.
PLATFORM_FUZZ_INPUTS = (
    "products/platform/fuzz/*",
    "products/platform/scripts/run-fuzz-smoke.sh",
    "products/platform/scripts/test_run_fuzz_smoke.py",
)
PREVIEWS = "products/platform/examples/service-previews/"

# The product directories below hold files of many owners, so each file names
# the crates that read it instead of seeding every platform crate, or, outside
# products/platform/, the complete matrix. A path takes the union of every
# entry that matches it. An empty set means that no crate reads the path: the
# job selectors below, or the always-run repository checks, carry it.
#
# A path that matches no entry keeps the broad selection, so list exact names
# or a directory whose readers are known, never products/platform/ as a whole.
# ProductFileReadersTest in test_ci_changes.py scans the crate sources and the
# workflow's scripts, and fails when one of them reads a path that this table
# or a job selector does not send to it.
ROUTED_PRODUCT_DIRECTORIES = (
    "products/platform/",
    "products/render/",
    "products/identity/",
)
PRODUCT_FILE_READERS: tuple[tuple[tuple[str, ...], frozenset[str]], ...] = (
    # Conventions, registers, guides and journeys: scripts and the docs site.
    (
        (
            "products/platform/AGENTS.md",
            "products/platform/README.md",
            "products/platform/API-CONVENTIONS.md",
            "products/platform/CONFIG-CONVENTIONS.md",
            "products/platform/api-conventions-allowlist.yaml",
            "products/platform/config-conventions-exceptions.yaml",
            "products/platform/journeys/*",
            "products/platform/conformance/yaml/*",
            "products/platform/conformance/projects/dev-role-claims/*",
            "products/platform/fixtures/service-preview-loopback/*",
            "products/platform/examples/check-acceptances.yaml",
            "products/platform/examples/connections/*",
            "products/platform/examples/delivery-receiver-go/*",
            "products/platform/examples/python-composition/*",
            "products/platform/fuzz/*",
            # Proofs a person runs against an identity provider.
            "products/identity/scripts/*",
        ),
        frozenset(),
    ),
    (
        (
            "products/platform/scripts/check-api-conventions.py",
            "products/platform/scripts/test_check_api_conventions.py",
            "products/platform/scripts/check-client-assumptions.py",
            "products/platform/scripts/test_check_client_assumptions.py",
            "products/platform/scripts/check-config-conformance.py",
            "products/platform/scripts/test_check_config_conformance.py",
            "products/platform/scripts/check-config-conventions.py",
            "products/platform/scripts/test_check_config_conventions.py",
            "products/platform/scripts/run-config-conformance.py",
            "products/platform/scripts/run-config-conformance.sh",
            "products/platform/scripts/test_run_config_conformance.py",
            "products/platform/scripts/check-dev-schemas.sh",
            "products/platform/scripts/check-no-cross-origin.sh",
            "products/platform/scripts/test_check_no_cross_origin.py",
            "products/platform/scripts/check-rstack-dependencies.py",
            "products/platform/scripts/test_check_rstack_dependencies.py",
            "products/platform/scripts/check-session-dependencies.py",
            "products/platform/scripts/test_check_session_dependencies.py",
            "products/platform/scripts/check-yaml-reader-boundary.py",
            "products/platform/scripts/check-yaml-reader-boundary.sh",
            "products/platform/scripts/test_check_yaml_reader_boundary.py",
            "products/platform/scripts/run-fuzz-smoke.sh",
            "products/platform/scripts/test_run_fuzz_smoke.py",
            "products/platform/scripts/test_readme_start_path.py",
            "products/platform/scripts/test_service_inventory.py",
            "products/platform/scripts/test_standard_webhooks_vectors.py",
            "products/platform/scripts/prepare-service-preview-locks.mjs",
            "products/platform/scripts/service-preview*.mjs",
            "products/platform/scripts/sync-preview-static-types.mjs",
            "products/platform/scripts/test-service-previews.mjs",
            *RSTACK_DEV_SCRIPTS,
        ),
        frozenset(),
    ),
    (RUST_POLICY_INPUTS, RUST_POLICY_CARRIER_PACKAGES),
    (("products/platform/config-formats.yaml",), frozenset({"registry-bregctl"})),
    # Generated schemas, each held to its generator by the crate that owns it.
    (
        (
            "products/platform/generated/session-runtime/*",
            "products/platform/examples/session/*",
        ),
        frozenset({"registry-session"}),
    ),
    (("products/platform/generated/mcp-runtime/*",), frozenset({"registry-mcp"})),
    (
        ("products/platform/generated/connections/*",),
        frozenset({"registry-platform-config", "registry-rstack"}),
    ),
    (
        ("products/platform/generated/dev/*",),
        frozenset({"registry-rstack", "registry-rstack-dev"}),
    ),
    (
        (
            "products/platform/generated/function-caller.v1alpha1.schema.json",
            "products/platform/schemas/*",
            "products/platform/examples/task-connection.yaml",
            "products/platform/examples/thunderid/*",
            "products/identity/thunderid/branding/*",
        ),
        frozenset({"registry-thunderid-tooling"}),
    ),
    (
        ("products/platform/schemas/check-acceptances.schema.json",),
        frozenset({"registry-platform-yaml"}),
    ),
    (
        ("products/platform/schemas/identity-facts.schema.json",),
        frozenset({"registry-bregctl"}),
    ),
    (
        ("products/platform/schemas/rstack-dev-error.v1.schema.json",),
        frozenset({"registry-rstack"}),
    ),
    # Each runtime schema embeds these blocks, and its crate compares them.
    (
        ("products/platform/generated/runtime-config-blocks.schema.json",),
        frozenset(
            {
                "registry-breg-mcp",
                "registry-breg-review",
                "registry-discoveryctl",
                "registry-mcp",
                "registry-render",
                "registry-session",
                "registry-thunderid-tooling",
            }
        ),
    ),
    # Example projects. The BReg member coverage test compiles every project
    # under products/, so each registry seeds registry-breg.
    (
        (
            "products/platform/examples/identity/*",
        ),
        frozenset(
            {
                "registry-adapter",
                "registry-rstack",
                "registry-rstack-dev",
                "registry-thunderid-tooling",
            }
        ),
    ),
    (
        ("products/platform/examples/licensing/*",),
        frozenset(
            {
                "registry-breg",
                "registry-caseworkctl",
                "registry-platform-config",
                "registry-rstack-dev",
            }
        ),
    ),
    (
        ("products/platform/examples/mcp-runtime/*",),
        frozenset({"registry-mcp", "registry-rstack"}),
    ),
    (
        (
            "products/platform/conformance/projects/breg/*",
            "products/platform/conformance/projects/breg-project/*",
        ),
        frozenset({"registry-breg"}),
    ),
    (
        ("products/platform/conformance/projects/breg-project-dev/*",),
        frozenset(
            {
                "registry-breg",
                "registry-bregctl",
                "registry-rstack",
                "registry-rstack-dev",
            }
        ),
    ),
    (
        (f"{TOKEN_FIXTURE_CORPUS}*",),
        TOKEN_FIXTURE_PACKAGES | {"registry-rstack-dev"},
    ),
    (
        ("products/platform/fixtures/client-response-tolerance/*",),
        EVIDENCE_CLIENT_PACKAGES,
    ),
    # The installed previews. Their pages, functions and packaging are read by
    # the preview jobs. Rust sources there match no entry.
    (
        tuple(
            f"{PREVIEWS}*{suffix}"
            for suffix in (
                ".css", ".html", ".json", ".md", ".mjs", ".rhai", ".ts", ".yaml",
                "/LICENSE-XStack",
            )
        ),
        frozenset(),
    ),
    (
        tuple(
            f"{PREVIEWS}*/project/{name}"
            for name in ("registry.yaml", "modules/*", "plans/*", "examples/*", "dev/*")
        ),
        frozenset({"registry-breg"}),
    ),
    ((f"{PREVIEWS}business-registration/project/*",), frozenset({"registry-breg"})),
    (
        tuple(
            f"{PREVIEWS}{name}/{file}.yaml"
            for name in ("business-registration", "medical-renewal")
            for file in ("dev", "service")
        ),
        frozenset({"registry-rstack-dev"}),
    ),
    ((f"{PREVIEWS}delegate-invitation/project/*",), frozenset({"registry-bregctl"})),
    (
        (f"{PREVIEWS}permit-review/*",),
        frozenset({"registry-compact", "registry-rstack"}),
    ),
    (
        ("products/platform/journeys/projects/hook-receiver.py",),
        frozenset({"registry-rstack"}),
    ),
    (
        (f"{PREVIEWS}permit-review/casework/*",),
        frozenset({"registry-caseworkctl"}),
    ),
    (("products/render/*",), frozenset({"registry-render"})),
)

# A Cargo.lock-only change is routed through the workspace members that reach
# a changed locked package, except when that package can change native code.
# Cargo.lock does not record `links`, so every `-sys` package counts by name,
# every locked package that depends on a C build helper counts by that edge,
# and this list names the rest: each locked package declaring `links` without
# a `-sys` suffix, and the helpers themselves. Refresh it from
# `cargo metadata --format-version 1 --locked | jq -r '.packages[] | select(.links) | .name'`
# when the lock gains a native package: an unlisted one is routed like pure
# Rust.
LOCK_NATIVE_BUILD_HELPERS = frozenset(
    {
        "bindgen",
        "cc",
        "cmake",
        "napi-build",
        "pkg-config",
        "pyo3-build-config",
        "vcpkg",
    }
)
# The YAML reader boundary probes these crates' entry points, so a locked
# release of one runs it.
LOCK_YAML_READERS = frozenset({"serde_norway", "serde_yaml_ng"})
LOCK_NATIVE_PACKAGES = LOCK_NATIVE_BUILD_HELPERS | frozenset(
    {
        "aws-lc-rs",
        "dunce",
        "fs_extra",
        "prettyplease",
        "pyo3",
        "pyo3-ffi",
        "rayon-core",
        "ring",
        "tree-sitter",
        "tree-sitter-language",
        "wasm-bindgen-shared",
    }
)

# Everything the archive-specific commands of `check:archives` and
# `check:archive-lock` read after the current-site build the docs job proves:
# the site build configuration, the archive scripts and their import closure,
# the locked archive inventory, and the page-markdown source check-llms reads.
DOCS_ARCHIVE_INPUTS = frozenset(
    {
        "docs/site/astro.config.mjs",
        "docs/site/package-lock.json",
        "docs/site/package.json",
        "docs/site/scripts/apply-archive-seo.mjs",
        "docs/site/scripts/archive-bundle.mjs",
        "docs/site/scripts/archive-lock.mjs",
        "docs/site/scripts/assemble-archives.mjs",
        "docs/site/scripts/build-archive.mjs",
        "docs/site/scripts/build-archives.mjs",
        "docs/site/scripts/check-built-analytics.mjs",
        "docs/site/scripts/check-built-links.mjs",
        "docs/site/scripts/check-evidence-links.mjs",
        "docs/site/scripts/check-llms-contract.mjs",
        "docs/site/scripts/check-llms.mjs",
        "docs/site/scripts/check-seo.mjs",
        "docs/site/scripts/configuration-reference.mjs",
        "docs/site/scripts/docset-release-products.mjs",
        "docs/site/scripts/docsets.mjs",
        "docs/site/scripts/generate-breg-configuration.mjs",
        "docs/site/scripts/generate-casework-configuration.mjs",
        "docs/site/scripts/generate-configuration-formats.mjs",
        "docs/site/scripts/generate-coordinator-configuration.mjs",
        "docs/site/scripts/generate-documents-configuration.mjs",
        "docs/site/scripts/generate-evidence-configuration.mjs",
        "docs/site/scripts/generate-messaging-configuration.mjs",
        "docs/site/scripts/generate-render-configuration.mjs",
        "docs/site/scripts/generate-scheduling-configuration.mjs",
        "docs/site/scripts/retry.mjs",
        "docs/site/src/data/archive-lock.yaml",
        "docs/site/src/data/docsets.yaml",
        "docs/site/src/data/repo-docs.yaml",
        "docs/site/src/lib/analytics.mjs",
        "docs/site/src/lib/archived-evidence-paths.mjs",
        "docs/site/src/lib/docset-path.mjs",
        "docs/site/src/lib/docset-retention.mjs",
        "docs/site/src/lib/generated-api-bases.mjs",
        "docs/site/src/lib/page-markdown.ts",
        "docs/site/src/lib/tracking-protocol.mjs",
    }
)

# Every workflow whose security properties are inspected by the release gate
# inventory selects the additional local gates that own those properties. All
# root workflows select release_tool below, including workflows not yet in this
# table, so a new privileged workflow cannot silently bypass the policy gate.
SECURITY_WORKFLOW_GATES: dict[str, frozenset[str]] = {
    ".github/workflows/codeql.yml": frozenset({"release_tool"}),
    ".github/workflows/mirror-buildkit.yml": frozenset({"release_tool"}),
    ".github/workflows/docs-pages.yml": frozenset(
        {"docs", "release_source_proof", "release_tool"}
    ),
    ".github/workflows/evidence-dev.yml": frozenset(
        {"release_source_proof", "release_tool"}
    ),
    ".github/workflows/nightly-release.yml": frozenset(
        {"release_source_proof", "release_tool"}
    ),
    ".github/workflows/nightly-security.yml": frozenset(
        {"evidence_assurance", "platform_assurance", "release_tool"}
    ),
    ".github/workflows/nightly-rust-coverage.yml": frozenset(
        {"platform_assurance", "release_tool"}
    ),
    ".github/workflows/release.yml": frozenset(
        {"docs", "release_source_proof", "release_tool"}
    ),
    ".github/workflows/release-candidate.yml": frozenset(
        {"release_source_proof", "release_tool"}
    ),
    ".github/workflows/release-native-benchmark.yml": frozenset(
        {"release_source_proof", "release_tool"}
    ),
    ".github/workflows/release-canary.yml": frozenset(
        {"release_source_proof", "release_tool"}
    ),
    ".github/workflows/release-repeatability.yml": frozenset(
        {"release_source_proof", "release_tool"}
    ),
    ".github/workflows/release-candidate-cleanup.yml": frozenset(
        {"release_source_proof", "release_tool"}
    ),
    ".github/workflows/release-rehearsal.yml": frozenset(
        {"release_source_proof", "release_tool"}
    ),
    ".github/workflows/release-upgrade-rehearsal.yml": frozenset(
        {"release_source_proof", "release_tool"}
    ),
    ".github/workflows/scorecard.yml": frozenset({"release_tool"}),
}
REPO_ROOT = Path(__file__).resolve().parents[2]
IDENTIFIER_CATALOG_CONTRACT = (
    REPO_ROOT / "products/identifiers/contracts/catalog-source.json"
)


def identifier_catalog_inputs(
    contract_path: Path = IDENTIFIER_CATALOG_CONTRACT,
) -> tuple[str, ...]:
    """Derive every source path that can change the public identifier catalog."""

    contract = json.loads(contract_path.read_text(encoding="utf-8"))
    problem_sources = contract.get("problemSources")
    schema_groups = contract.get("schemaSources")
    records = contract.get("records")
    if (
        not isinstance(problem_sources, list)
        or not isinstance(schema_groups, list)
        or not isinstance(records, list)
    ):
        raise ValueError(
            f"identifier catalog has an invalid source contract: {contract_path}"
        )

    inputs = [
        "products/identifiers/**",
        "products/registry-record/**",
    ]
    for index, source in enumerate(problem_sources):
        if not isinstance(source, dict):
            raise ValueError(f"identifier problemSources[{index}] is invalid")
        for field in ("sourcePath", "exporterPath"):
            path = source.get(field)
            if not isinstance(path, str) or not path:
                raise ValueError(
                    f"identifier problemSources[{index}] has no {field}"
                )
            inputs.append(path)
    for index, group in enumerate(schema_groups):
        pattern = group.get("glob") if isinstance(group, dict) else None
        if not isinstance(pattern, str) or not pattern:
            raise ValueError(f"identifier schemaSources[{index}] has no glob")
        inputs.append(pattern)
        source = group.get("sourcePath")
        if source is not None:
            if not isinstance(source, str) or not source:
                raise ValueError(
                    f"identifier schemaSources[{index}] has an invalid sourcePath"
                )
            inputs.append(source)
    for index, record in enumerate(records):
        source = record.get("sourcePath") if isinstance(record, dict) else None
        if not isinstance(source, str) or not source:
            raise ValueError(f"identifier records[{index}] has no sourcePath")
        inputs.append(source)

    if any(source.startswith(("/", "../")) for source in inputs):
        raise ValueError("identifier catalog inputs must be repository-relative")
    return tuple(dict.fromkeys(inputs))


IDENTIFIER_CATALOG_INPUTS = identifier_catalog_inputs()


def flow_worker_inputs() -> frozenset[str]:
    """Local dependencies of the two crates outside the root Cargo graph."""
    inputs = set()
    for crate in ("registry-flow", "registry-flow-host"):
        manifest = REPO_ROOT / "crates" / crate / "Cargo.toml"
        package = tomllib.loads(manifest.read_text(encoding="utf-8"))
        for kind in ("dependencies", "build-dependencies", "dev-dependencies"):
            for name, spec in package.get(kind, {}).items():
                if isinstance(spec, dict) and "path" in spec:
                    inputs.add(spec.get("package", name))
    return frozenset(inputs)


FLOW_WORKER_INPUTS = flow_worker_inputs()


class Workspace:
    def __init__(self, metadata: dict[str, Any]) -> None:
        workspace_ids = set(metadata["workspace_members"])
        packages = {
            package["name"]: package
            for package in metadata["packages"]
            if package["id"] in workspace_ids
        }
        shard_packages = [package for members in SHARDS.values() for package in members]
        duplicates = sorted(
            package
            for package in set(shard_packages)
            if shard_packages.count(package) > 1
        )
        if duplicates:
            raise ValueError(f"packages assigned to multiple Rust shards: {duplicates}")

        missing = sorted(set(packages) - set(shard_packages))
        stale = sorted(set(shard_packages) - set(packages))
        if missing or stale:
            raise ValueError(
                "Rust shard inventory does not match the Cargo workspace: "
                f"missing={missing}, stale={stale}"
            )

        self.packages = packages
        self.package_names = frozenset(packages)
        self.roots: dict[str, str] = {}
        workspace_root = Path(metadata["workspace_root"]).resolve()
        for name, package in packages.items():
            manifest_path = Path(package["manifest_path"]).resolve()
            self.roots[name] = manifest_path.parent.relative_to(
                workspace_root
            ).as_posix()

        reverse_dependencies: dict[str, set[str]] = defaultdict(set)
        dev_reverse_dependencies: dict[str, set[str]] = defaultdict(set)
        for package_name, package in packages.items():
            for dependency in package["dependencies"]:
                dependency_name = dependency["name"]
                dependency_path = dependency.get("path")
                if (
                    dependency_name in packages
                    and dependency_path is not None
                    and Path(dependency_path).resolve()
                    == Path(packages[dependency_name]["manifest_path"]).resolve().parent
                ):
                    if dependency.get("kind") == "dev":
                        dev_reverse_dependencies[dependency_name].add(package_name)
                    else:
                        reverse_dependencies[dependency_name].add(package_name)
        self.reverse_dependencies = reverse_dependencies
        self.dev_reverse_dependencies = dev_reverse_dependencies

    def package_for_path(self, path: str) -> str | None:
        matches = [
            (root, package)
            for package, root in self.roots.items()
            if path == f"{root}/Cargo.toml" or path.startswith(f"{root}/")
        ]
        if not matches:
            return None
        return max(matches, key=lambda item: len(item[0]))[1]

    def affected_packages(self, seeds: Iterable[str]) -> set[str]:
        affected = set(seeds)
        propagating = set(seeds)
        queue = deque(propagating)
        while queue:
            dependency = queue.popleft()
            for dependent in self.reverse_dependencies.get(dependency, ()):
                if dependent not in propagating:
                    affected.add(dependent)
                    propagating.add(dependent)
                    queue.append(dependent)
            # A dev-dependency must schedule the immediate consumer's tests,
            # but it is not linked into that consumer's library. Do not let
            # this test-only edge fan out through the consumer's dependents.
            affected.update(self.dev_reverse_dependencies.get(dependency, ()))
        return affected


def identifier_catalog_packages(workspace: Workspace) -> frozenset[str]:
    """Workspace packages owning a file the identifier catalog is built from."""

    return frozenset(
        package
        for path in IDENTIFIER_CATALOG_INPUTS
        if not any(character in path for character in "*?[")
        and (package := workspace.package_for_path(path)) is not None
    )


@dataclass(frozen=True)
class LockChange:
    """How a Cargo.lock difference routes CI.

    ``members`` names the workspace members whose locked dependency closure
    changed, or is None when the change must select the complete matrix.
    ``native`` is true when the change can alter compiled or linked native
    code, or when that cannot be ruled out. ``packages`` names the locked
    packages whose entries changed when ``members`` routes the change.
    """

    members: frozenset[str] | None
    native: bool
    reason: str
    packages: frozenset[str] = frozenset()


LockKey = tuple[str, str, str]


class LockGraph:
    """The package graph Cargo.lock records, keyed by name, version and source.

    Lock edges carry no dependency kind, so normal, build and dev edges are all
    followed. Parsing needs no registry download.
    """

    def __init__(self, text: str) -> None:
        document = tomllib.loads(text)
        packages = document.get("package")
        if not isinstance(packages, list) or not packages:
            raise ValueError("it has no package list")
        self.header = {key: value for key, value in document.items() if key != "package"}
        self.entries: dict[LockKey, tuple[Any, tuple[str, ...]]] = {}
        for package in packages:
            name, version = package.get("name"), package.get("version")
            source = package.get("source", "")
            dependencies = package.get("dependencies", [])
            if not all(isinstance(value, str) for value in (name, version, source)):
                raise ValueError(f"it has an invalid package entry: {package!r}")
            if not isinstance(dependencies, list) or not all(
                isinstance(dependency, str) for dependency in dependencies
            ):
                raise ValueError(f"{name!r} {version!r} has invalid dependencies")
            key = (name, version, source)
            if key in self.entries:
                raise ValueError(f"it repeats {name!r} {version!r}")
            self.entries[key] = (package.get("checksum"), tuple(dependencies))

        by_name: dict[str, list[LockKey]] = defaultdict(list)
        for key in self.entries:
            by_name[key[0]].append(key)
        self.dependents: dict[LockKey, set[LockKey]] = defaultdict(set)
        for key, (_, dependencies) in self.entries.items():
            for dependency in dependencies:
                parts = dependency.split(" ")
                candidates = [
                    candidate
                    for candidate in by_name.get(parts[0], ())
                    if len(parts) < 2 or candidate[1] == parts[1]
                ]
                if len(parts) == 3:
                    candidates = [
                        candidate
                        for candidate in candidates
                        if f"({candidate[2]})" == parts[2]
                    ]
                if len(parts) > 3 or len(candidates) != 1:
                    raise ValueError(f"{key[0]!r} {key[1]!r} names unresolved {dependency!r}")
                self.dependents[candidates[0]].add(key)

    def members_reaching(
        self, changed: Iterable[LockKey], members: frozenset[str]
    ) -> set[str]:
        """Workspace members whose locked closure contains a changed package.

        The walk stops at a member: Workspace.affected_packages owns the
        member-to-member closure, including its dev-dependency rule.
        """

        reached: set[str] = set()
        seen = set(changed)
        queue = deque(seen)
        while queue:
            key = queue.popleft()
            if not key[2] and key[0] in members:
                reached.add(key[0])
                continue
            for dependent in self.dependents.get(key, ()):
                if dependent not in seen:
                    seen.add(dependent)
                    queue.append(dependent)
        return reached


def lock_change(
    base_text: str | None, head_text: str | None, workspace: Workspace
) -> LockChange:
    """Route a Cargo.lock difference, failing closed to the complete matrix."""

    if base_text is None or head_text is None:
        return LockChange(None, True, "Cargo.lock is absent or unreadable at one comparison endpoint")
    try:
        base, head = LockGraph(base_text), LockGraph(head_text)
    except (tomllib.TOMLDecodeError, ValueError) as error:
        return LockChange(None, True, f"Cargo.lock cannot be compared: {error}")
    if base.header != head.header:
        return LockChange(None, True, "Cargo.lock format or patch section changed")

    changed = {
        key
        for key in base.entries.keys() | head.entries.keys()
        if base.entries.get(key) != head.entries.get(key)
    }
    if not changed:
        return LockChange(None, True, "Cargo.lock changed without a package difference")

    native = sorted(
        {
            key[0]
            for key in changed
            if key[0].endswith("-sys")
            or key[0] in LOCK_NATIVE_PACKAGES
            or any(
                dependency.split(" ")[0] in LOCK_NATIVE_BUILD_HELPERS
                for graph in (base, head)
                for dependency in graph.entries.get(key, (None, ()))[1]
            )
        }
    )
    if native:
        return LockChange(None, True, f"native locked package changed: {', '.join(map(repr, native))}")
    git = sorted({key[0] for key in changed if key[2].startswith("git+")})
    if git:
        return LockChange(None, True, f"git-sourced locked package changed: {', '.join(map(repr, git))}")

    members = workspace.package_names
    reached = base.members_reaching(changed & base.entries.keys(), members)
    reached |= head.members_reaching(changed & head.entries.keys(), members)
    if not reached:
        return LockChange(None, False, "Cargo.lock change reaches no workspace member")
    affected = workspace.affected_packages(reached)
    # Widely used proc-macros (serde_derive, thiserror-impl, tokio-macros) and
    # their syntax toolchain reach most of the workspace, and so does any other
    # widely shared crate. Past half the workspace, the remaining gates cost
    # little more than the affected ones, so the complete matrix runs instead.
    if 2 * len(affected) >= len(members):
        return LockChange(
            None,
            False,
            f"Cargo.lock change reaches {len(affected)} of {len(members)} workspace members",
        )
    return LockChange(
        frozenset(reached),
        False,
        f"{len(changed)} locked package entries changed; "
        f"{len(affected)} workspace members affected",
        frozenset(key[0] for key in changed),
    )


@dataclass(frozen=True)
class ManifestChange:
    """How a root Cargo.toml difference routes CI.

    ``members`` names the workspace members whose own dependency declarations
    or membership the difference reaches, or is None when it must select the
    complete matrix. An empty set means that no member builds differently.
    """

    members: frozenset[str] | None
    reason: str


MANIFEST_DEPENDENCY_KEYS = frozenset(
    {"version", "path", "features", "default-features", "package"}
)


def manifest_change(
    base_text: str | None, head_text: str | None, workspace: Workspace
) -> ManifestChange:
    """Route a root Cargo.toml difference, failing closed to the complete matrix.

    Only `[workspace.dependencies]` entries and `[workspace] members` are
    routed. A profile, lint, patch, resolver, package default or any other
    difference can reach every member. ``workspace`` describes the head.
    """

    if base_text is None or head_text is None:
        return ManifestChange(None, "Cargo.toml is absent or unreadable at one comparison endpoint")
    documents = []
    for text in (base_text, head_text):
        try:
            document = tomllib.loads(text)
        except tomllib.TOMLDecodeError as error:
            return ManifestChange(None, f"Cargo.toml cannot be compared: {error}")
        table = document.get("workspace")
        if not isinstance(table, dict):
            return ManifestChange(None, "Cargo.toml has no workspace table")
        dependencies = table.pop("dependencies", None)
        members = table.pop("members", None)
        if (
            not isinstance(dependencies, dict)
            or not isinstance(members, list)
            or not all(isinstance(member, str) for member in members)
        ):
            return ManifestChange(None, "Cargo.toml has no dependency table or member list")
        documents.append((document, dependencies, members))
    (base, base_dependencies, base_members), (head, head_dependencies, head_members) = documents
    if base != head:
        return ManifestChange(
            None, "Cargo.toml changed outside the workspace dependencies and members"
        )

    names = set()
    changed = sorted(
        key
        for key in base_dependencies.keys() | head_dependencies.keys()
        if base_dependencies.get(key) != head_dependencies.get(key)
    )
    for key in changed:
        for dependencies in (base_dependencies, head_dependencies):
            if key not in dependencies:
                continue
            entry = dependencies[key]
            entry = {"version": entry} if isinstance(entry, str) else entry
            if not isinstance(entry, dict) or not entry.keys() <= MANIFEST_DEPENDENCY_KEYS:
                return ManifestChange(None, f"workspace dependency {key!r} is not a plain entry")
            name = entry.get("package", key)
            if "path" in entry and workspace.roots.get(name) != entry["path"]:
                return ManifestChange(None, f"workspace dependency {key!r} is not a member")
            if name.endswith("-sys") or name in LOCK_NATIVE_PACKAGES:
                return ManifestChange(None, f"native workspace dependency {key!r} changed")
            names.add(name)

    roots = {root: package for package, root in workspace.roots.items()}
    added = set(head_members) - set(base_members)
    if not added <= roots.keys():
        return ManifestChange(None, "Cargo.toml adds a member that is not a package directory")
    # A removed member or entry has no reader left at the head: whatever used
    # it changed its own manifest, which routes by path.
    reached = {roots[member] for member in added} | {
        package
        for package, metadata in workspace.packages.items()
        if any(dependency["name"] in names for dependency in metadata["dependencies"])
    }
    affected = workspace.affected_packages(reached)
    # The same threshold as lock_change.
    if 2 * len(affected) >= len(workspace.package_names):
        return ManifestChange(
            None,
            f"Cargo.toml change reaches {len(affected)} of "
            f"{len(workspace.package_names)} workspace members",
        )
    return ManifestChange(
        frozenset(reached),
        f"{len(changed)} workspace dependencies and "
        f"{len(set(base_members) ^ set(head_members))} members changed; "
        f"{len(affected)} workspace members affected",
    )


def matches(path: str, *patterns: str) -> bool:
    return any(fnmatch.fnmatchcase(path, pattern) for pattern in patterns)


def product_file_readers(path: str) -> frozenset[str] | None:
    """Return the crates that read a routed product file.

    None means that PRODUCT_FILE_READERS does not know the path.
    """

    if not path.startswith(ROUTED_PRODUCT_DIRECTORIES):
        return None
    entries = [
        packages for patterns, packages in PRODUCT_FILE_READERS if matches(path, *patterns)
    ]
    return frozenset().union(*entries) if entries else None


REPO_ROOT = Path(__file__).resolve().parents[2]
REPO_DOCS_MANIFEST = "docs/site/src/data/repo-docs.yaml"
REPO_DOCS_SOURCE = re.compile(r"^\s*(?:-\s+)?src:\s*(\S+)\s*$", re.MULTILINE)


def repo_docs_sources(root: Path = REPO_ROOT) -> frozenset[str]:
    """Return the owning source of every page the site generates from repo-docs.yaml.

    The classifier runs without PyYAML, so this reads each docs entry's
    ``src:`` key by line; test_ci_changes.py holds the result equal to a full
    YAML parse of the manifest.
    """

    text = (root / REPO_DOCS_MANIFEST).read_text(encoding="utf-8")
    return frozenset(
        match.group(1).strip("'\"") for match in REPO_DOCS_SOURCE.finditer(text)
    )


# A static or const typed as the platform's ExplicitProductionSetting, not a
# product's own type of the same name.
EXPLICIT_SETTING_DECLARATION = re.compile(
    r"\b(?:static|const)\s+\w+\s*:\s*(?:\w+::)*ExplicitProductionSetting\s*="
)


def has_development_setting(path: str) -> bool:
    # Match the posture generator's Rust source scope and text prefilter,
    # which reads development and explicit production settings.
    source = Path(path)
    parts = source.parts
    if (
        len(parts) < 4
        or parts[0] != "crates"
        or parts[2] != "src"
        or source.suffix != ".rs"
        or "tests" in parts[3:-1]
        or source.name.endswith("_tests.rs")
    ):
        return False
    source = REPO_ROOT / source
    if source.is_symlink() or not source.is_file():
        return False
    text = source.read_text(encoding="utf-8")
    return "DevelopmentSetting" in text or bool(EXPLICIT_SETTING_DECLARATION.search(text))


CONFIG_FORMATS = "products/platform/config-formats.yaml"
CONFIG_FORMAT_PATH = re.compile(
    r"^\s*(?:-\s+)?(?:path|file|example|driftCheck|differentialTest):\s*(\S+)\s*$",
    re.MULTILINE,
)
CONFIG_FORMAT_CRATE = re.compile(r"^\s*(?:-\s+)?crate:\s*(\S+)\s*$", re.MULTILINE)


def config_format_inputs(
    root: Path = REPO_ROOT,
) -> tuple[frozenset[str], frozenset[str]]:
    """Return the repository files and reader crates config-formats.yaml names.

    The classifier runs without PyYAML, so this reads the path-valued and
    ``crate:`` keys by line; test_ci_changes.py holds the result equal to a
    full YAML parse of the registry.
    """

    text = (root / CONFIG_FORMATS).read_text(encoding="utf-8")
    paths = {
        match.group(1).strip("'\"") for match in CONFIG_FORMAT_PATH.finditer(text)
    }
    crates = {
        match.group(1).strip("'\"") for match in CONFIG_FORMAT_CRATE.finditer(text)
    }
    return frozenset(paths - {"none"}), frozenset(crates)


def platform_crate_input(path: str) -> bool:
    """Return whether a `registry-platform-*` crate reads a platform product file.

    The platform jobs build, cover and fuzz those crates. A path nobody mapped
    counts as one of their inputs.
    """

    if not path.startswith("products/platform/") or path in PRODUCT_CHANGELOGS:
        return False
    readers = product_file_readers(path)
    return readers is None or any(
        package.startswith("registry-platform-") for package in readers
    )


def is_root_workflow(path: str) -> bool:
    """Return whether path is an executable GitHub workflow at the root."""

    parts = path.split("/")
    return (
        len(parts) == 3
        and parts[:2] == [".github", "workflows"]
        and parts[2].endswith((".yml", ".yaml"))
    )


def rust_test_matrix(packages: Iterable[str]) -> list[dict[str, Any]]:
    """Build the rust-tests jobs that run the selected packages, and only those."""
    selected = frozenset(packages)
    matrix = []
    for parts in RUST_TEST_JOBS:
        runs = []
        for name in parts:
            part = RUST_TEST_PARTS[name]
            part_packages = sorted(selected.intersection(part.packages))
            if part_packages:
                runs.append(
                    {
                        "name": name,
                        "packages": part_packages,
                        # Cargo refuses a feature of a package it is not given.
                        "features": [
                            feature
                            for feature in part.features
                            if feature.split("/", 1)[0] in part_packages
                        ],
                        "only": list(part.only),
                        "skip": list(part.skip),
                    }
                )
        if runs:
            matrix.append(
                {
                    "name": ", ".join(run["name"] for run in runs),
                    # Steps for one shard or package select on these two.
                    "shards": [run["name"] for run in runs],
                    "packages": sorted({name for run in runs for name in run["packages"]}),
                    "runs": runs,
                    "all_features": False,
                }
            )
    return matrix


def classify(
    workspace: Workspace,
    changed_paths: Iterable[str],
    *,
    run_all: bool = False,
    full_sweep: bool = False,
    pull_request: bool = False,
    ci_full: bool = False,
    main_push: bool = False,
    lock_change: LockChange | None = None,
    manifest_change: ManifestChange | None = None,
) -> dict[str, Any]:
    """Select CI gates for changed paths.

    ``pull_request`` defers broad assurance and the heavy integration tier to
    the merge queue and the nightly sweep; ``ci_full`` opts a pull request back
    into the heavy tier. ``main_push`` marks a push to main, where platform
    line coverage runs.
    ``lock_change`` routes a Cargo.lock difference through the packages it
    reaches; without one, Cargo.lock selects the complete matrix.
    ``manifest_change`` does the same for the root Cargo.toml.
    """

    changed = tuple(
        path.strip().removeprefix("./") for path in changed_paths if path.strip()
    )
    lock_members = (
        lock_change.members
        if lock_change is not None and "Cargo.lock" in changed
        else None
    )
    manifest_members = (
        manifest_change.members
        if manifest_change is not None and "Cargo.toml" in changed
        else None
    )
    # A routed lock or manifest change selects work through its affected
    # packages, so the literal path only reaches the gates that read the bytes.
    routed = {
        name
        for name, members in (("Cargo.lock", lock_members), ("Cargo.toml", manifest_members))
        if members is not None
    }
    paths = tuple(path for path in changed if path not in routed)
    security_workflow_gates = frozenset(
        gate
        for path in paths
        for gate in SECURITY_WORKFLOW_GATES.get(path, ())
    )
    registry_record_cross_product = any(
        matches(path, *REGISTRY_RECORD_CROSS_PRODUCT_INPUTS) for path in paths
    )
    force_all = run_all or full_sweep or any(
        path
        in {
            ".github/workflows/ci.yml",
            ".github/scripts/ci_changes.py",
            ".github/scripts/ci_event_routing.py",
            ".github/scripts/ci_evidence.py",
            ".github/scripts/ci_workflow.py",
            ".github/scripts/run_cargo_packages.py",
            ".github/scripts/relax-postgres-durability.sh",
            ".github/scripts/install-apt-packages.sh",
            ".github/scripts/select-ubuntu-archive.sh",
        }
        or (is_root_workflow(path) and path not in SECURITY_WORKFLOW_GATES)
        or path.startswith((".cargo/", ".github/actions/"))
        or path in ROOT_RUST_INPUTS
        for path in paths
    )

    unified_client_changed = any(path.startswith(UNIFIED_CLIENT_DIRS) for path in paths)
    seeds: set[str] = set(lock_members or ()) | set(manifest_members or ())
    if manifest_members is not None:
        # Cargo policy and one compile of the edited manifest always run.
        seeds.update(RUST_POLICY_CARRIER_PACKAGES)
    if not force_all:
        for path in paths:
            package = workspace.package_for_path(path)
            if package is not None:
                seeds.add(package)
                continue
            if path in PRODUCT_CHANGELOGS:
                continue
            if path.startswith(UNIFIED_CLIENT_DIRS) and (
                path.endswith((".js", ".ts", ".json", ".py", ".pyi", ".md", "/py.typed", "/pyproject.toml"))
            ):
                # These packages assemble native bindings outside Cargo.
                # Casework embeds the published declarations in a Rust test.
                if path == "crates/registry-stack-client-node/casework/client.d.ts":
                    seeds.add("registry-casework")
                continue
            if path.startswith("products/evidence/"):
                seeds.update(EVIDENCE_PACKAGES)
            elif path.startswith(("products/flow/", "crates/registry-flow/", "crates/registry-flow-host/")) or path in {
                "scripts/install-local.sh",
                "scripts/build_flow_local.py",
                "scripts/test_install_local.py",
            }:
                # The separately locked worker runs alongside its checker.
                seeds.update(SHARDS["flow"])
            elif path.startswith("products/discovery/"):
                seeds.update(DISCOVERY_PACKAGES)
            elif path.startswith("products/manifest/"):
                seeds.update(MANIFEST_PACKAGES)
            elif (readers := product_file_readers(path)) is not None:
                seeds.update(readers)
            elif path.startswith("products/platform/"):
                seeds.update(PLATFORM_PACKAGES)
            elif path.startswith("products/breg/"):
                seeds.update(BREG_PACKAGES)
            elif path.startswith("products/casework/"):
                seeds.update(CASEWORK_PACKAGES)
            elif path.startswith("products/scheduling/"):
                seeds.update(SCHEDULING_PACKAGES)
            elif path.startswith("products/messaging/"):
                seeds.update(MESSAGING_PACKAGES)
            elif path.startswith("products/documents/"):
                seeds.update(DOCUMENTS_PACKAGES)
            elif path.startswith("products/adapter/"):
                seeds.update(ADAPTER_PACKAGES)
            elif path.startswith("products/coordinator/"):
                seeds.add("registry-coordinator")
                if path.startswith("products/coordinator/generated/openapi/"):
                    # The client's decoder is tested against this document.
                    seeds.add("registry-coordinator-client")
            elif path.startswith("products/identifiers/"):
                # Catalog-only tooling does not require the full Rust matrix.
                pass
            elif path.startswith("products/registry-record/"):
                # Shared-profile material remains outside the broad Rust shard.
                # Cross-product commitments select the two owning product gates
                # explicitly below; each gate compiles and exercises its router.
                pass
            elif path.startswith(SHARED_PREVIEW_BUNDLE):
                seeds.add("registry-rstack-dev")
            elif path in RSTACK_RELEASE_MANIFEST_INPUTS:
                seeds.add("registry-rstack")
            elif path.startswith(("crates/", "products/")):
                # A new or moved Rust package must not silently escape the test matrix.
                force_all = True

    affected = (
        set(workspace.package_names)
        if force_all
        else workspace.affected_packages(seeds)
    )
    complete = run_all or force_all

    # The heavy integration tier covers PostgreSQL suites, tutorials and
    # composition journeys. Each keeps its path gate below.
    # A pull request runs it only when labeled `ci:full`. Every other event
    # runs it: the merge queue, the nightly sweep, manual runs and main
    # pushes. ci_event_routing.py leaves out what the queue already proved for
    # the same push, so the push run the release protected-ci checks read
    # stands for the whole tier.
    integration = full_sweep or ci_full or not pull_request
    # The production cross-compiled Linux client recipe runs only in the
    # nightly and manual full sweeps; review and the merge queue prove each
    # binding with the native binding job.
    release_linux_node_clients = full_sweep

    identifiers = complete or any(
        matches(path, *IDENTIFIER_CATALOG_INPUTS) for path in paths
    ) or (
        # The catalog compiles its exporters, so a routed change that reaches
        # one regenerates the catalog as the complete matrix did.
        bool(routed)
        and bool(affected & identifier_catalog_packages(workspace))
    )

    platform = complete or "platform_assurance" in security_workflow_gates or any(
        matches(path, "crates/registry-platform-*", *PLATFORM_FUZZ_INPUTS)
        or path in ROOT_RUST_INPUTS
        or platform_crate_input(path)
        for path in paths
    ) or (bool(routed) and bool(affected & PLATFORM_PACKAGES))
    # Fuzz smoke is broad assurance for the merge queue and the nightly sweep,
    # while review keeps Clippy. Line coverage runs on main and in
    # the nightly sweep only, outside the merge verdict.
    platform_assurance = platform and (full_sweep or not pull_request)
    platform_coverage = platform and (full_sweep or main_push)
    # The YAML reader boundary audits every Rust source, manifest, Cargo
    # configuration, and clippy configuration, because a suppression or a
    # crate-level clippy.toml anywhere can switch it off.
    platform_hygiene = complete or any(
        matches(
            path,
            "products/platform/scripts/*",
            "products/platform/config-formats.yaml",
            "*.rs",
            "*Cargo.toml",
            "*clippy.toml",
            "*.cargo/config",
            "*.cargo/config.toml",
        )
        or path in {"clippy.toml", "deny.toml", "rustfmt.toml"}
        for path in paths
    ) or manifest_members is not None or (
        lock_members is not None
        and lock_change is not None
        and bool(lock_change.packages & LOCK_YAML_READERS)
    )
    # Evidence fuzz smoke follows the platform fuzz policy: broad assurance
    # for the merge queue and the nightly sweep, deferred out of review.
    evidence_assurance = (
        bool(affected & EVIDENCE_PACKAGES)
        or "evidence_assurance" in security_workflow_gates
    ) and (full_sweep or not pull_request)
    format_paths, format_crates = config_format_inputs()
    config_conformance = (
        complete
        or any(
            path in format_paths
            or matches(path, *CONFIG_CONFORMANCE_INPUTS, *CONFIG_CONVENTIONS_INPUTS)
            for path in paths
        )
        or bool(
            affected
            & (CONFIG_CONFORMANCE_PACKAGES | CONFIG_CHECK_PACKAGES | format_crates)
        )
    )
    release_tool = (
        complete
        or unified_client_changed
        or any(path in PRODUCT_CHANGELOGS or path in UPGRADE_REQUEST_INPUTS for path in paths)
        or "release_tool" in security_workflow_gates
        or any(is_root_workflow(path) for path in paths)
        or any(
            path.startswith(("release/", "prototypes/compact/", *RELEASE_TOOL_ROSTER_INPUTS))
            or path
            in {
                # The release helper validates the workspace versions it locks
                # and the path dependency versions the manifest declares.
                "Cargo.toml",
                "Cargo.lock",
                "products/evidence/fuzz/Cargo.lock",
                "products/manifest/fuzz/Cargo.lock",
                "products/platform/fuzz/Cargo.lock",
                "THIRD_PARTY_NOTICES",
                # The gate inventory pins the CodeQL paths-ignore list.
                ".github/codeql/codeql-config.yml",
                "docs/site/src/content/docs/reference/errors.mdx",
            }
            for path in changed
        )
    )
    release_source_proof = (
        complete
        or unified_client_changed
        or "release_source_proof" in security_workflow_gates
        or any(
            path
            in {
                "Cargo.lock",
                "Cargo.toml",
                "release/scripts/check-release-source-model.sh",
                "release/scripts/test_check_release_source_model.py",
            }
            or path.startswith("release/manifests/")
            for path in changed
        )
    )
    # The docs suite scans every current page generated from repo-docs.yaml,
    # so a change to one of their owning sources needs a docs run.
    repo_docs = repo_docs_sources()
    # The posture drift check reads the Rust declarations named by this lookup.
    posture_lookup = REPO_ROOT / "docs/site/src/data/posture-diagnostics.json"
    posture_sources = frozenset(
        json.loads(posture_lookup.read_text(encoding="utf-8"))["sources"]
    )
    # The identity-surface drift check scans the Rust files this lookup names.
    identity_lookup = REPO_ROOT / "docs/site/src/data/identity-surface.json"
    identity_sources = frozenset(
        json.loads(identity_lookup.read_text(encoding="utf-8"))["sources"]
    )
    docs = complete or unified_client_changed or "docs" in security_workflow_gates or any(
        matches(
            path,
            "docs/site/*",
            "products/manifest/docs/*",
            # The Evidence configuration reference page is generated from the
            # frozen contracts and from the authoring-form schemas beside
            # them, so either going stale needs a docs rebuild.
            "products/evidence/contracts/*",
            "products/evidence/generated/registry-evidence.openapi.json",
            # The wallet delivery API reference is generated from the
            # supporting service's own description.
            "products/evidence/generated/registry-evidence-oid4vci.openapi.json",
            "crates/registry-evidencectl/schemas/authoring/*",
            # The same generator publishes the evidence-oid4vci runtime grammar
            # for the supporting service's configure page.
            "products/evidence/generated/oid4vci-runtime/*",
            # The wallet presentation API reference and the evidence-oid4vp
            # runtime grammar follow the same rule as the delivery service's.
            "products/evidence/generated/registry-evidence-oid4vp.openapi.json",
            "products/evidence/generated/oid4vp-runtime/*",
            "products/breg/generated/authoring/*",
            "products/breg/generated/runtime/*",
            # The Scheduling configuration reference page is generated from
            # these schemas.
            "products/scheduling/generated/project/*",
            "products/scheduling/generated/records/*",
            "products/scheduling/generated/fixture/*",
            "products/scheduling/generated/runtime/*",
            # The Messaging, Document Store, Coordinator, and Render
            # configuration reference pages are generated from these schemas,
            # and the Coordinator one from its operation catalogue as well.
            "products/messaging/generated/authoring/*",
            "products/messaging/generated/runtime/*",
            "products/documents/generated/project/*",
            "products/documents/generated/runtime/*",
            "products/coordinator/generated/project/*",
            "products/coordinator/generated/fixture/*",
            "products/coordinator/generated/runtime/*",
            "products/coordinator/generated/operations/catalog.json",
            "products/render/schemas/*",
            # The Render API reference, and the reference format the population
            # extract verifier page shares with the Render example.
            "products/render/generated/registry-render.openapi.json",
            "products/render/examples/specimen-verification/reference.mjs",
            # The BReg configuration generator publishes the `rstack dev`
            # schemas, and the vocabulary check reads the convention's table.
            "products/platform/generated/dev/*",
            "products/platform/CONFIG-CONVENTIONS.md",
            # The Casework configure and operate pages render tables generated
            # from these schemas.
            "products/casework/generated/project/*",
            "products/casework/generated/fixture/*",
            "products/casework/generated/holiday-set/*",
            "products/casework/generated/runtime/*",
            # The configuration files reference page is generated from the
            # format registry.
            "products/platform/config-formats.yaml",
            # The API reference pages are generated from these descriptions,
            # as the Evidence one is from its own above.
            "products/casework/generated/registry-casework.openapi.json",
            "products/messaging/generated/registry-messaging.openapi.json",
            "products/documents/generated/registry-documents.openapi.json",
            "products/scheduling/generated/registry-scheduling.openapi.json",
            "products/coordinator/generated/openapi/coordinator.openapi.json",
            # The client capabilities page imports this inventory at build.
            "products/breg/contracts/client-capabilities.json",
            "products/breg/evidence/**",
            "products/evidence/reference/authoring-projects/SOURCE-EXPORT.md",
            # The downloadable source-recipe archive contains these reviewed
            # inputs, so asset-only updates must rebuild and verify it.
            "products/evidence/source-recipes/**",
            "products/evidence/reference/request-adapter/deployment-projects/SOURCE-CREDENTIAL-ROTATION.md",
            # The same page names the product reference that explains each
            # schema, and the docs tests read those references to prove the
            # published key paths and the documented ones agree.
            "products/evidence/reference/*/CONFIG.md",
            # The published authoring guide states behavior enforced in these
            # modules, not only the generated question and marker schemas.
            *EVIDENCE_AUTHORING_GUIDE_IMPLEMENTATION_PATTERNS,
            *CLI_REFERENCE_PATTERNS,
            # The docs release suites (scripts/release-notes-drift.test.mjs,
            # scripts/deployment-documentation-truth.test.mjs) and the archive
            # lock check read every release manifest and release note name.
            "release/manifests/*",
            "release/notes/*",
        )
        or path in repo_docs
        or path in posture_sources
        or path in identity_sources
        or has_development_setting(path)
        or path
        in {
            # An operator document outside the site that the docs release-pin
            # suite (scripts/current-docs-release-pins.test.mjs) scans as a
            # current page.
            "docker/README.md",
            # Files outside the site that a docs script test holds a published
            # page against, each named by the test that reads it.
            # scripts/deployment-documentation-truth.test.mjs
            "README.md",
            # scripts/evidence-production-build-docs.test.mjs
            "docker/compose/README.md",
            "docker/compose/docker-compose.yaml",
            "docker/compose/runtime.docker.yaml",
            # scripts/breg-event-reference.test.mjs
            "crates/registry-platform-httputil/src/destination.rs",
            # scripts/publicschema-revision.test.mjs
            "crates/registry-linkml/publicschema/PIN.yaml",
            # scripts/openssf-evidence.test.mjs
            "release/openssf-best-practices-silver.yaml",
            # scripts/shell-fence-syntax.test.mjs
            "release/exercises/README.md",
            # scripts/release-notes-drift.test.mjs
            "products/manifest/CHANGELOG.md",
            # scripts/reader-yaml.test.mjs
            "crates/registry-breg-review/README.md",
            "products/coordinator/examples/product-events/README.md",
            "products/evidence/reference/request-adapter/deployment-projects/CONFIG.md",
        }
        for path in paths
    )
    # Rebuild immutable history only when archive inputs or assembly semantics
    # change. Publication workflows, this workflow and this classifier do not
    # alter archived bytes; their focused tests cover those contracts, and the
    # nightly full sweep replays the archive job's own recipe. Review defers
    # the rebuild to the merge queue.
    docs_archives = full_sweep or (
        not pull_request and any(path in DOCS_ARCHIVE_INPUTS for path in changed)
    )
    # Reverse dependents, not changed paths: bindings are Cargo path dependents
    # of each SDK, so an SDK or shared HTTP-contract change can move a native
    # surface without touching a binding crate.
    client_bindings = (
        complete
        or bool(affected & NATIVE_BINDING_PACKAGES)
        or unified_client_changed
        or "scripts/normalize-napi-loader.js" in changed_paths
        or any(path.startswith((
            "products/platform/examples/python-composition/",
            "products/coordinator/examples/reviewed-notice/",
        )) for path in changed_paths)
    )

    evidence_tutorial = integration and (
        complete
        or unified_client_changed
        or any(matches(path, *EVIDENCE_TUTORIAL_INPUTS) for path in paths)
        or bool(
            affected & (EVIDENCE_TUTORIAL_PACKAGES | ASSEMBLED_PYTHON_CLIENT_PACKAGES)
        )
    )

    breg_tutorial = integration and (
        complete
        or unified_client_changed
        or any(matches(path, *BREG_TUTORIAL_INPUTS) for path in paths)
        or bool(affected & BREG_TUTORIAL_PACKAGES)
    )

    casework_tutorial = integration and (
        complete
        or unified_client_changed
        or any(matches(path, *CASEWORK_TUTORIAL_INPUTS) for path in paths)
        or bool(affected & CASEWORK_TUTORIAL_PACKAGES)
    )

    messaging_tutorial = (
        complete
        or any(matches(path, *MESSAGING_TUTORIAL_INPUTS) for path in paths)
        or bool(affected & MESSAGING_TUTORIAL_PACKAGES)
    )

    documents_tutorial = (
        complete
        or any(matches(path, *DOCUMENTS_TUTORIAL_INPUTS) for path in paths)
        or bool(affected & DOCUMENTS_TUTORIAL_PACKAGES)
    )

    render_tutorial = (
        complete
        or any(matches(path, *RENDER_TUTORIAL_INPUTS) for path in paths)
        or bool(affected & RENDER_TUTORIAL_PACKAGES)
    )

    scheduling_tutorial = (
        complete
        or any(matches(path, *SCHEDULING_TUTORIAL_INPUTS) for path in paths)
        or bool(affected & SCHEDULING_TUTORIAL_PACKAGES)
    )

    breg_evidence_composition = integration and (
        complete
        or any(matches(path, *BREG_EVIDENCE_COMPOSITION_INPUTS) for path in paths)
        or bool(affected & BREG_EVIDENCE_COMPOSITION_PACKAGES)
    )

    scheduling_managed_journey = integration and (
        complete
        or any(matches(path, *SCHEDULING_MANAGED_JOURNEY_INPUTS) for path in paths)
        or bool(affected & (SCHEDULING_PACKAGES | SCHEDULING_MANAGED_JOURNEY_PACKAGES))
    )

    # The managed journey runs in the ThunderID leg, so selecting it selects
    # the acceptance journeys.
    acceptance_journeys = scheduling_managed_journey or (
        integration
        and (
            complete
            or any(matches(path, *JOURNEY_INPUTS) for path in paths)
            or bool(affected & JOURNEY_PACKAGES)
        )
    )

    # Running dev_run for a host change does not make the harness itself
    # an input change for tutorial and product contract jobs.
    rust_packages = affected | ({"registry-rstack"} if affected & RSTACK_DEV_HOST_PACKAGES else set())
    # Any Flow package runs the worker checks. When only a worker dependency
    # changed, select its delivery tests without routing unrelated product jobs.
    if affected & FLOW_WORKER_INPUTS and affected.isdisjoint(SHARDS["flow"]):
        rust_packages.add("registry-flow-delivery")
    # The PostgreSQL lane starts real Evidence and the native citizen/staff journeys.
    # Their test-only edges are not production runtime Cargo dependencies.
    breg_contracts = (
        registry_record_cross_product
        or bool(affected & BREG_PACKAGES)
        or bool(affected & RSTACK_DEV_HARNESS_PACKAGES)
        or bool(affected & (CASEWORK_PACKAGES | {"registry-mcp", "registry-mcp-edge"}))
        or "registry-evidence" in affected
        or any(
            matches(
                path,
                "crates/registry-casework/src/**",
                "crates/registry-casework-core/src/task_grant.rs",
                "crates/registry-thunderid-tooling/**",
            )
            for path in paths
        )
    )
    # The provisioning PostgreSQL suite runs in its own lane,
    # after the TLS setup makes its PostGIS 17 service TLS-only. It
    # joins only the breg_contracts output. The provisioning crate alone
    # does not select casework_postgres, which reads the selection above.
    # Each product's provisioning journey runs in the same lane after the
    # suite, so a product's provision command, its journey, its migrations, its
    # apply and start check or its tool's dispatch select the lane too.
    provision_postgres = "registry-platform-provision" in affected or any(
        matches(path, *PROVISION_JOURNEY_INPUTS) for path in paths
    )
    breg_contracts_lanes = BREG_CONTRACTS_LANES if integration else BREG_REVIEW_LANES
    if (breg_contracts or provision_postgres) and "registry-breg" not in rust_packages:
        breg_contracts_lanes += (BREG_ENGINE_LANE,)
    matrix = rust_test_matrix(rust_packages)
    adapter_contracts = bool(
        affected & (ADAPTER_PACKAGES | RSTACK_DEV_HARNESS_PACKAGES)
    ) or any(matches(path, *ADAPTER_CONTRACT_INPUTS) for path in paths)
    # These real-binary proofs are expensive. Select each only when one of its
    # direct inputs change; the scheduled full sweep runs both.
    adapter_native_boundaries = complete or any(
        matches(path,
            "crates/registry-adapter/**",
            "crates/registry-adapter-core/**",
            "crates/registry-adapter-engine/**",
            "crates/registry-adapterctl/**",
            "crates/registry-mcp/**",
            "crates/registry-mcp-edge/**",
            "crates/registry-rstack/**",
            "crates/registry-rstack-dev/**",
            "products/adapter/**",
            "products/platform/scripts/test-rstack-dev.py",
            "products/platform/examples/licensing/**",
        ) for path in paths
    )
    adapter_native_payment = complete or any(
        matches(path,
            "crates/registry-adapter/src/payments/**",
            "crates/registry-adapter/tests/payment_*.rs",
            "crates/registry-coordinator/**",
            "crates/registry-payment-*/**",
            "products/adapter/scripts/test-payment-native.mjs",
            "products/adapter/scripts/payment-native-support.mjs",
            "products/adapter/scripts/test-payment-native-ci.sh",
            "products/adapter/examples/payment-collections/**",
            "products/adapter/packs/payment-simulator/**",
            "products/breg/examples/payment-fee-issuance/**",
            "products/breg/scripts/test-postgres-tls.sh",
            "products/coordinator/examples/payment-collections/**",
            "tools/payment-simulator/**",
        ) for path in paths
    )
    # The payment host's real OpenBao Transit signing proof is heavy
    # integration: review runs it only with `ci:full`; every other event,
    # main pushes and manual runs included, runs it.
    adapter_openbao = integration and adapter_contracts

    service_previews = (
        complete
        or bool(affected & (RSTACK_DEV_HARNESS_PACKAGES | SERVICE_PREVIEW_PRODUCT_PACKAGES))
        or any(matches(path, *SERVICE_PREVIEW_INPUTS) for path in paths)
    )

    # The three contract validators read their cited tests with these scripts.
    cited_test_reader = any(
        path in {".github/scripts/cited_tests.py", ".github/scripts/rust_tests.py"}
        for path in paths
    )

    outputs = {
        "full_sweep": full_sweep,
        # A checkpoint includes the contract tests. Exercise the standalone
        # wrappers as well when either entry point changes or on a full sweep.
        "standalone_contracts": full_sweep or run_all or cited_test_reader or any(
            path.startswith(("products/scheduling/", "products/messaging/", "products/documents/"))
            and path.endswith(("/check-contracts.sh", "/check-checkpoint.sh", "/check-schemas.sh"))
            for path in paths
        ),
        "deployment": complete
        or any(matches(
            path,
            "deploy/**",
            # The chart and page contracts read the preview the host serves.
            "products/platform/examples/service-previews/business-registration/*",
            # The operator tests read the successor warnings bregctl prints.
            "crates/registry-bregctl/src/apply_lifecycle.rs",
            # The function host network test renders these release overlays.
            "release/scripts/candidate-host*.compose.yaml",
            # The runtime module test compares the function host lists here with its imports.
            "release/scripts/release_candidate.py",
            "release/scripts/build-release-image.sh",
        ) for path in paths),
        "reference_host_smoke": complete
        or bool(affected & (RSTACK_DEV_HARNESS_PACKAGES | {
            "registry-session", "registry-breg", "registry-bregctl",
            "registry-casework", "registry-caseworkctl",
            "registry-coordinator", "registry-messaging", "registry-messagingctl",
            "registry-service-runtime", "registry-compact",
        }))
        or any(matches(
            path,
            "release/docker/Dockerfile.registry-service-runtime",
            "release/docker/Dockerfile.registry-compact",
            "release/scripts/install-runtime-packages.sh",
            "deploy/examples/business-registration/**",
            "products/coordinator/examples/reviewed-notice/**",
            "products/coordinator/examples/reviewed-notice-service/**",
            "products/breg/acceptance/reviewed-evidence-journey/**",
            "clients/typescript/*.ts",
            "clients/typescript/tsconfig*.json",
            # The service function tests compile their bundle against this contract.
            "clients/typescript/tests/fixtures/breg-list.openapi.json",
            # The upgrade profile fetches the published release with this script.
            "release/scripts/rehearse-upgrade.py",
            "release/scripts/breg_answers.py",
            "products/casework/examples/standalone-decision/**",
            ".github/workflows/ci.yml",
            # The function host network test renders these release overlays.
            "release/scripts/candidate-host*.compose.yaml",
            *SERVICE_PREVIEW_INPUTS,
        ) for path in paths),
        # The chart cluster run serves the reference host's preview from the
        # Helm chart through stack_operator.py with the shared CI-profile binaries.
        "chart_cluster": complete
        or bool(affected & (RSTACK_DEV_HARNESS_PACKAGES | {
            "registry-session", "registry-breg", "registry-bregctl",
        }))
        or any(matches(
            path,
            "deploy/helm/**",
            "deploy/helm_service_bundle.py",
            "deploy/one_host_config.py",
            "deploy/stack_operator.py",
            "deploy/state_bundle.py",
            "deploy/bin/install-helm.sh",
            "deploy/examples/business-registration/**",
            "clients/typescript/*.ts",
            "clients/typescript/tsconfig*.json",
            ".github/workflows/ci.yml",
            *SERVICE_PREVIEW_INPUTS,
        ) for path in paths),
        "rust": bool(affected),
        # Its own output, so reusing an earlier run can leave out the package
        # tests and still run the policy checks, or the reverse.
        "rust_policy": bool(affected),
        "rust_matrix": {"include": matrix},
        "rust_packages": sorted(rust_packages),
        "platform_assurance": platform_assurance,
        "platform_coverage": platform_coverage,
        "platform_hygiene": platform_hygiene,
        "config_conformance": config_conformance,
        "discovery_contracts": complete
        or bool(affected & DISCOVERY_PACKAGES)
        or any(matches(path, *DISCOVERY_PROVIDER_INPUTS) for path in paths)
        or any(matches(path, *DISCOVERY_TUTORIAL_INPUTS) for path in paths),
        "breg_contracts": breg_contracts or provision_postgres,
        # The same selection. A separate output lets the merge queue add lanes
        # to a reviewed change without repeating this job.
        "breg_postgres_18": breg_contracts or provision_postgres,
        "evidence_doctor": bool(affected & {"registry-evidence", "registry-evidencectl"}),
        # The source neutrality sweep reads the workspace dependency table.
        "evidence_contracts": bool(affected & EVIDENCE_PACKAGES)
        or manifest_members is not None,
        "evidence_assurance": evidence_assurance,
        "evidence_postgres": bool(affected & EVIDENCE_POSTGRES_PACKAGES),
        "scheduling_contracts": cited_test_reader or bool(affected & SCHEDULING_PACKAGES),
        "breg_contracts_lanes": list(breg_contracts_lanes),
        # The Casework task approval journey drives the stock issuer through
        # Evidence, BReg, and the Scheduling authorization probe, so it runs on
        # every input of the BReg product gate and of the Scheduling runtime.
        # The report file journey drives the Document Store programs.
        "casework_postgres": (integration or "registry-platform-activation" in affected)
        and (
            bool(affected & CASEWORK_PACKAGES)
            or breg_contracts
            or "registry-scheduling" in affected
            or bool(affected & {"registry-documents", "registry-documentsctl"})
        ),
        "scheduling_postgres": (
            integration or "registry-platform-activation" in affected
        ) and bool(affected & (SCHEDULING_PACKAGES | {"registry-platform-dispatch"})),
        "scheduling_managed_journey": scheduling_managed_journey,
        "messaging_contracts": cited_test_reader or bool(affected & MESSAGING_PACKAGES),
        "messaging_postgres": bool(affected & MESSAGING_PACKAGES),
        "documents_contracts": cited_test_reader or bool(affected & DOCUMENTS_PACKAGES),
        "documents_postgres": bool(affected & DOCUMENTS_POSTGRES_PACKAGES),
        "adapter_contracts": adapter_contracts,
        "adapter_native_boundaries": adapter_native_boundaries,
        "adapter_native_payment": adapter_native_payment,
        "adapter_openbao": adapter_openbao,
        "coordinator": "registry-coordinator" in affected,
        # The session crate's ignored tests run the generated Lua and Envoy
        # configuration. They are light, so every tier runs them.
        "session_gateway": "registry-session" in affected
        or any(matches(path, *SESSION_GATEWAY_BROWSER_INPUTS) for path in paths),
        "release_tool": release_tool,
        "release_source_proof": release_source_proof,
        "docs": docs,
        "docs_archives": docs_archives,
        "client_bindings": client_bindings,
        "service_previews": service_previews,
        "typescript_clients": service_previews
        or any(matches(path, *TYPESCRIPT_CLIENT_INPUTS) for path in paths),
        "release_linux_node_clients": release_linux_node_clients,
        "evidence_tutorial": evidence_tutorial,
        "breg_tutorial": breg_tutorial,
        "casework_tutorial": casework_tutorial,
        "messaging_tutorial": messaging_tutorial,
        "documents_tutorial": documents_tutorial,
        "render_tutorial": render_tutorial,
        "scheduling_tutorial": scheduling_tutorial,
        "breg_evidence_composition": breg_evidence_composition,
        "acceptance_journeys": acceptance_journeys,
        "identifiers": identifiers,
    }
    outputs["ci_binaries"] = full_sweep or any(
        outputs[consumer] for consumer in CI_BINARY_CONSUMERS
    )
    outputs["journey_binaries"] = any(
        outputs[consumer] for consumer in JOURNEY_BINARY_CONSUMERS
    )
    outputs["tutorial_runner"] = any(
        outputs[consumer] for consumer in TUTORIAL_RUNNER_CONSUMERS
    )
    return outputs


def write_github_outputs(path: Path, outputs: dict[str, Any]) -> None:
    with path.open("a", encoding="utf-8") as output:
        for key, value in outputs.items():
            if isinstance(value, bool):
                rendered = str(value).lower()
            elif isinstance(value, (dict, list)):
                rendered = json.dumps(value, separators=(",", ":"), sort_keys=True)
            else:
                rendered = str(value)
            output.write(f"{key}={rendered}\n")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--metadata", type=Path, required=True)
    parser.add_argument("--changed-files", type=Path)
    parser.add_argument("--all", action="store_true", dest="run_all")
    parser.add_argument("--full-sweep", action="store_true")
    parser.add_argument("--github-output", type=Path, required=True)
    args = parser.parse_args()

    if not (args.run_all or args.full_sweep) and args.changed_files is None:
        parser.error("--changed-files is required unless --all or --full-sweep is set")

    metadata = json.loads(args.metadata.read_text(encoding="utf-8"))
    changed_paths = (
        args.changed_files.read_text(encoding="utf-8").splitlines()
        if args.changed_files is not None
        else ()
    )
    outputs = classify(
        Workspace(metadata), changed_paths, run_all=args.run_all, full_sweep=args.full_sweep
    )
    write_github_outputs(args.github_output, outputs)
    print(json.dumps(outputs, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
