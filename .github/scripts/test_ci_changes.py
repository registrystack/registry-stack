#!/usr/bin/env python3

from __future__ import annotations

import fnmatch
import importlib.util
import io
import itertools
import json
import os
import re
import runpy
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import unittest
from collections.abc import Callable
from contextlib import redirect_stdout
from copy import deepcopy
from itertools import pairwise
from pathlib import Path, PurePosixPath
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

import yaml

from ci_changes import (
    CI_BINARIES,
    CI_BINARY_CONSUMERS,
    CI_BINARY_PACKAGES,
    RSTACK_DEV_HOST_PACKAGES,
    BREG_CONTRACTS_LANES,
    BREG_POSTGRES_SHARDS,
    JOURNEY_BINARY_CONSUMERS,
    BREG_ENGINE_LANE,
    BREG_REVIEW_LANES,
    BREG_TUTORIAL_INPUTS,
    CASEWORK_TUTORIAL_INPUTS,
    CLI_REFERENCE_INPUTS,
    DISCOVERY_PROVIDER_IMPLEMENTATION_INPUTS,
    DISCOVERY_PROVIDER_INPUTS,
    DISCOVERY_TUTORIAL_INPUTS,
    DOCUMENTS_TUTORIAL_INPUTS,
    EVIDENCE_AUTHORING_GUIDE_IMPLEMENTATION_INPUTS,
    EVIDENCE_TUTORIAL_INPUTS,
    IDENTIFIER_CATALOG_INPUTS,
    JOURNEY_PACKAGES,
    REGISTRY_RECORD_CROSS_PRODUCT_INPUTS,
    TOKEN_FIXTURE_CORPUS,
    TOKEN_FIXTURE_PACKAGES,
    BREG_PACKAGES,
    CASEWORK_PACKAGES,
    DOCUMENTS_PACKAGES,
    ADAPTER_PACKAGES,
    MESSAGING_PACKAGES,
    MESSAGING_TUTORIAL_INPUTS,
    NATIVE_BINDING_PACKAGES,
    PROVISION_JOURNEY_INPUTS,
    PROVISION_JOURNEY_PACKAGES,
    RENDER_TUTORIAL_INPUTS,
    SCHEDULING_TUTORIAL_INPUTS,
    STACK_CLIENT_PACKAGES,
    CONFIG_CHECK_PACKAGES,
    CONFIG_CONFORMANCE_INPUTS,
    CONFIG_CONFORMANCE_PACKAGES,
    RUST_TEST_JOBS,
    RUST_TEST_PARTS,
    RUST_TEST_SPLITS,
    SECURITY_WORKFLOW_GATES,
    SHARDS,
    LockChange,
    ManifestChange,
    PRODUCT_FILE_READERS,
    ROUTED_PRODUCT_DIRECTORIES,
    RUST_POLICY_CARRIER_PACKAGES,
    RUST_POLICY_INPUTS,
    Workspace,
    classify,
    config_format_inputs,
    lock_change,
    manifest_change,
    matches,
    product_file_readers,
    repo_docs_sources,
    rust_test_matrix,
    TUTORIAL_RUNNER_CONSUMERS,
)
from product_file_references import (
    JobReads,
    crate_references,
    is_broad,
    tracked_files,
)
from run_cargo_packages import command_args, package_args, run_tests, test_commands
from rust_tests import feature_closure
from ci_event_routing import select_event, selection_outputs

# products/evidence/scripts is not a package, so reaching its key-path
# checker needs this path on sys.path, the same way that script's own test
# reaches it.
sys.path.insert(
    0, str(Path(__file__).resolve().parents[2] / "products/evidence/scripts")
)
from evidence_config_key_paths import CONTRACTS as KEY_PATH_CONTRACTS


def rust_shards(outputs: dict[str, Any]) -> list[dict[str, Any]]:
    """Return the selected packages by shard, whichever rust-tests job runs them."""
    owner = {part: shard for shard, parts in RUST_TEST_SPLITS.items() for part in parts}
    packages: dict[str, set[str]] = {}
    for row in outputs["rust_matrix"]["include"]:
        for run in row["runs"]:
            shard = owner.get(run["name"], run["name"])
            packages.setdefault(shard, set()).update(run["packages"])
    return [
        {"name": shard, "packages": sorted(selected), "all_features": False}
        for shard, selected in packages.items()
    ]


# The features a plain test run of the named package builds with, beyond its
# defaults. bregctl turns these on for registry-breg in a run of the shard.
RUST_TEST_FEATURES = {"registry-breg": {"runtime", "tooling", "schema"}}


def plain_test_targets(entry: dict[str, Any], features: set[str]) -> list[str]:
    """Name what `cargo test -p PACKAGE` runs, with the features given."""
    enabled = feature_closure(entry["features"], features, default_features=True)
    targets = []
    for target in entry["targets"]:
        kind = target["kind"][0]
        if kind in ("example", "custom-build") or not enabled.issuperset(
            target.get("required-features") or ()
        ):
            continue
        name = "lib" if kind not in ("bin", "test") else f"{kind}:{target['name']}"
        if target["test"]:
            targets.append(name)
        if target["doctest"]:
            targets.append("doc")
    return targets


def cargo_test_targets(command: list[str], metadata: dict[str, Any]) -> dict[str, list[str]]:
    """Name what a `cargo test` command runs in each package it selects."""
    packages = [value for flag, value in itertools.pairwise(command) if flag == "-p"]
    features = (
        command[command.index("--features") + 1].split(",") if "--features" in command else []
    )
    tests = [value for flag, value in itertools.pairwise(command) if flag == "--test"]
    ran = {}
    for entry in metadata["packages"]:
        if entry["name"] not in packages:
            continue
        requested = {
            feature.split("/")[1] for feature in features
            if feature.startswith(f"{entry['name']}/")
        }
        available = plain_test_targets(
            entry, requested or RUST_TEST_FEATURES.get(entry["name"], set())
        )
        if not {"--lib", "--bins", "--test", "--doc"}.intersection(command):
            ran[entry["name"]] = available
            continue
        ran[entry["name"]] = [
            target for target in available
            if (target == "lib" and "--lib" in command)
            or (target == "doc" and "--doc" in command)
            or (target.startswith("bin:") and "--bins" in command)
            or target.removeprefix("test:") in tests
        ]
    return ran


# The path the authoring-form routing tests classify. It names a file inside
# registry-evidence-authoring, so the classifier seeds that package alone and
# everything else in the result arrives through the dependency closure.
AUTHORING_FORM_CHANGE = ("crates/registry-evidence-authoring/src/lib.rs",)

# The docs generator that turns each Evidence configuration schema into a
# published page, and the directory the authoring-form schemas are committed to.
EVIDENCE_CONFIGURATION_GENERATOR = Path(
    "docs/site/scripts/generate-evidence-configuration.mjs"
)
AUTHORING_SCHEMA_DIRECTORY = Path("crates/registry-evidencectl/schemas/authoring")

# The acceptance journeys' directory and the ratchet-mode options every CI
# call of a journey script carries.
JOURNEYS = Path("products/platform/journeys")
JOURNEY_RATCHET = "--expected products/platform/journeys/expected-failures.yaml --strict"
JOURNEY_SCRIPTS = {
    "own-provider.sh": "own-provider",
    "promote.sh": "own-provider",
    "rstack-dev.sh": "rstack-dev",
}

# The provisioning suite owns its PostgreSQL service and TLS setup.
PROVISION_POSTGRES_LANE = "provisioning"

# The steps that give a coverage job the provisioning suite's two TLS
# servers, in their order before the coverage run, and the step after it
# that removes the PostgreSQL 16 server.
PROVISION_SERVER_STEPS = (
    "Serve the provisioning PostGIS service over TLS",
    "Start PostgreSQL 16 for the provisioning floor test",
    "Serve PostgreSQL 16 over TLS for the provisioning floor test",
    "Bundle the provisioning servers' CAs",
)
PROVISION_STOP_STEP = "Stop PostgreSQL 16 for the provisioning floor test"
# The steps a coverage job shares, key for key, with the provisioning lane.
PROVISION_LANE_STEPS = PROVISION_SERVER_STEPS[1:3] + (PROVISION_STOP_STEP,)


def provision_test_variables() -> set[str]:
    """Every PROVISION_TEST_* variable the provisioning PostgreSQL suite reads."""

    return set(
        re.findall(
            r'"(PROVISION_TEST_[A-Z_]+)"',
            Path("crates/registry-platform-provision/tests/postgres.rs").read_text(
                encoding="utf-8"
            ),
        )
    )


PROVISION_JOURNEY_STEP = "Product provisioning PostgreSQL journeys"


def provision_journeys() -> dict[str, tuple[str, tuple[str, ...]]]:
    """Each product's provisioning journey: package, test target and tests.

    A journey is an integration test target that reads the shared provisioning
    test environment. Its tests are every test in a file gated on
    postgres-test as a whole, or the tests after the first postgres-test gate
    in a file that also holds ungated command tests.
    """

    journeys = {}
    for target in sorted(Path("crates").glob("*/tests/*.rs")):
        package = target.parts[1]
        text = target.read_text(encoding="utf-8")
        if package == "registry-platform-provision" or "provision_test_env" not in text:
            continue
        gate = '#![cfg(feature = "postgres-test")]'
        if gate not in text:
            text = text[text.index('#[cfg(feature = "postgres-test")]') :]
        tests = re.findall(
            r"#\[(?:tokio::)?test[^\]]*\]\s*(?:#\[[^\]]*\]\s*)*(?:async\s+)?fn\s+(\w+)",
            text,
        )
        journeys[package] = (target.stem, tuple(tests))
    return journeys


def cargo_test_commands(run: str) -> list[str]:
    """Each cargo test command in a run script, continuation lines joined."""

    commands = []
    for line in run.replace("\\\n", " ").splitlines():
        for segment in re.split(r"\||&&|;", line):
            if "cargo test" in segment:
                commands.append(" ".join(segment.split()))
    return commands


def journey_products() -> dict[str, Any]:
    """The journeys' product column, read from its checked-in table."""

    return yaml.safe_load((JOURNEYS / "products.yaml").read_text(encoding="utf-8"))


def without_dependency_edges(metadata: dict[str, Any]) -> dict[str, Any]:
    """The same workspace with every dependency edge removed.

    A path then reaches only the packages the classifier seeds for it, so a
    test sees the path mapping itself rather than what the reverse-dependency
    closure adds.
    """

    return {
        **metadata,
        "packages": [
            {**package, "dependencies": []} for package in metadata["packages"]
        ],
    }


def folded_command(step: dict[str, Any]) -> str:
    """A step's run text with continuation lines joined and spaces collapsed."""

    return " ".join(step.get("run", "").replace("\\\n", " ").split())


def config_conformance_runner() -> Any:
    """The configuration conformance corpus runner, loaded as a module."""

    script = Path("products/platform/scripts/run-config-conformance.py")
    spec = importlib.util.spec_from_file_location("run_config_conformance", script)
    assert spec is not None and spec.loader is not None
    runner = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = runner
    spec.loader.exec_module(runner)
    return runner


def published_evidence_configuration_schemas() -> set[str]:
    """The schema paths the docs generator's own contract list names."""

    generator = EVIDENCE_CONFIGURATION_GENERATOR.read_text(encoding="utf-8")
    return set(re.findall(r"^\s+file: '([^']+)',$", generator, re.MULTILINE))


def evidence_configuration_generator_contracts() -> dict[str, dict[str, str]]:
    """Every CONTRACTS entry the docs generator declares, keyed by id.

    Each entry's `reference` field names a module-level `..._REFERENCE`
    constant rather than carrying the path as a literal, the same indirection
    `test_every_published_evidence_schema_and_reference_runs_docs` resolves
    below, so this reads those constants first and substitutes them in.
    """

    generator = EVIDENCE_CONFIGURATION_GENERATOR.read_text(encoding="utf-8")
    references = dict(
        re.findall(r"^const (\w+_REFERENCE) =\s*'([^']+)';$", generator, re.MULTILINE)
    )
    entries = re.findall(
        r"\{\s*"
        r"id: '([^']+)',\s*"
        r"file: '([^']+)',\s*"
        r"title: '[^']*',\s*"
        r"marker: '([^']+)',\s*"
        r"status: '[^']*',\s*"
        r"reference: (\w+),\s*"
        r"\},",
        generator,
    )
    return {
        contract_id: {
            "file": file,
            "marker": marker,
            "reference": references[reference_name],
        }
        for contract_id, file, marker, reference_name in entries
    }


def normal_dependency_metadata(metadata: dict[str, Any]) -> dict[str, Any]:
    """Rebuild cargo metadata keeping only the edges a package links against.

    Cargo reports normal, build and dev dependencies in one list per package
    and tells them apart with a `kind` of null, "build" or "dev". The
    classifier schedules a direct dev-dependent's tests without propagating
    through it, while this reduced workspace proves claims about code a
    shipped binary actually links. A link moved out of `[dependencies]` must
    therefore fail the stronger routing claim even if test-only edges remain.
    """

    packages = [
        {
            **package,
            "dependencies": [
                dependency
                for dependency in package["dependencies"]
                if dependency.get("kind") is None
            ],
        }
        for package in metadata["packages"]
    ]
    return {**metadata, "packages": packages}

def dev_only_dependency_metadata(
    metadata: dict[str, Any], *, consumer: str, dependency: str
) -> dict[str, Any]:
    """Rebuild cargo metadata with one link demoted to a test-only edge.

    This is the severing a routing claim about linked code has to survive: the
    consumer stops compiling the dependency in and keeps depending on it from
    its tests alone. Raising when there is no normal edge to demote keeps the
    fixture honest, because a mutation that quietly does nothing would let the
    test it feeds pass without exercising anything.
    """

    demoted = 0
    packages: list[dict[str, Any]] = []
    for package in metadata["packages"]:
        if package["name"] != consumer:
            packages.append(package)
            continue
        dependencies: list[dict[str, Any]] = []
        for entry in package["dependencies"]:
            if entry["name"] == dependency and entry.get("kind") is None:
                demoted += 1
                dependencies.append({**entry, "kind": "dev"})
            else:
                dependencies.append(entry)
        packages.append({**package, "dependencies": dependencies})

    if demoted == 0:
        raise ValueError(
            f"{consumer} has no normal dependency on {dependency} to demote"
        )
    return {**metadata, "packages": packages}


def replayed_tutorial_pages(toolset: str) -> list[str]:
    """Slugs of the pages whose frontmatter the named gate replays.

    The sections are the ones the gate walks, read from gate.mjs so an added
    opt-in section is covered here too. A page under an opt-in section is
    replayed only when it declares tutorial_test, which is the condition
    applied to every section here.
    """
    root = Path(__file__).resolve().parents[2]
    docs = root / "docs/site/src/content/docs"
    gate = (root / "docs/site/scripts/tutorial-runner/gate.mjs").read_text()
    sections = []
    for name in ("SECTIONS", "OPT_IN_SECTIONS"):
        declared = re.search(rf"^const {name} = \[([^\]]*)\];$", gate, re.M)
        assert declared is not None, name
        sections.extend(re.findall(r"'([^']+)'", declared.group(1)))
    assert "configure" in sections, sections
    slugs = []
    for section in sections:
        for page in sorted((docs / section).rglob("*.mdx")):
            frontmatter = yaml.safe_load(page.read_text().split("---\n")[1])
            declaration = frontmatter.get("tutorial_test") or {}
            if declaration.get("toolset") == toolset and "skip" not in declaration:
                slugs.append(page.relative_to(docs).with_suffix("").as_posix())
    return slugs


class CiRetirementTest(unittest.TestCase):
    def test_current_ci_surfaces_do_not_reference_retired_notary(self) -> None:
        current_ci_surfaces = (
            Path(".github/dependabot.yml"),
            Path(".github/scripts/ci_changes.py"),
            Path(".github/workflows/ci.yml"),
            Path(".github/workflows/nightly-rust-coverage.yml"),
            Path(".github/workflows/nightly-security.yml"),
        )
        for path in current_ci_surfaces:
            with self.subTest(path=path):
                self.assertNotRegex(path.read_text(encoding="utf-8"), r"(?i)notary")

        self.assertFalse(
            Path(".github/workflows/notary-postgres-conformance.yml").exists()
        )


class DependabotGroupingTest(unittest.TestCase):
    def test_every_version_update_joins_one_multi_ecosystem_group(self) -> None:
        configuration = yaml.safe_load(
            Path(".github/dependabot.yml").read_text(encoding="utf-8")
        )
        groups = configuration["multi-ecosystem-groups"]
        self.assertEqual(set(groups), {"registry-stack-dependencies"})
        self.assertEqual(
            groups["registry-stack-dependencies"]["schedule"]["interval"],
            "weekly",
        )
        for update in configuration["updates"]:
            with self.subTest(
                ecosystem=update["package-ecosystem"],
                paths=update.get("directories", update.get("directory")),
            ):
                self.assertEqual(
                    update["multi-ecosystem-group"],
                    "registry-stack-dependencies",
                )
                self.assertEqual(update["patterns"], ["*"])

    def test_the_pins_of_local_actions_are_updated_with_the_workflows(self) -> None:
        configuration = yaml.safe_load(Path(".github/dependabot.yml").read_text(encoding="utf-8"))
        actions = next(
            update for update in configuration["updates"] if update["package-ecosystem"] == "github-actions"
        )
        self.assertEqual(["/", "/.github/actions/*"], actions["directories"])


class PlatformRetirementTest(unittest.TestCase):
    def test_orphan_platform_crates_and_oid4vci_fuzz_surface_are_absent(self) -> None:
        retired_crates = (
            "registry-platform-cache",
            "registry-platform-oid4vci",
            "registry-platform-replay",
            "registry-platform-sts",
        )
        for crate in retired_crates:
            with self.subTest(crate=crate):
                self.assertNotIn(crate, SHARDS["platform"])
                self.assertFalse(Path("crates", crate).exists())

        self.assertNotIn("registry-platform-pdp", SHARDS["platform"])
        self.assertIn("registry-platform-sqlite", SHARDS["platform"])
        self.assertIn("registry-platform-testing", SHARDS["platform"])
        self.assertFalse(
            Path(
                "products/platform/fuzz/fuzz_targets/oid4vci_request_and_proof.rs"
            ).exists()
        )
        self.assertFalse(
            Path("products/platform/fuzz/corpus/oid4vci_request_and_proof").exists()
        )


def postgres_gated_tests(root: Path) -> set[str]:
    """Name the modules and tests of one target that need `postgres-test`.

    Follows `mod` declarations and `#[path]`, because a file name is not its
    module path. A single test is named by its function alone, because Cargo
    matches a filter anywhere in the test path.
    """
    found: set[str] = set()

    def visit(source: Path, module: tuple[str, ...], children: Path) -> None:
        attributes: list[str] = []
        for line in source.read_text().splitlines():
            text = line.strip()
            if text.startswith("#["):
                attributes.append(text)
                continue
            if not text or text.startswith("//"):
                continue
            gated = any(re.match(r'#\[cfg\(.*feature = "postgres-test"', item) for item in attributes)
            if declared := re.match(r"(?:pub(?:\([^)]*\))? )?mod (\w+)\s*([;{])", text):
                path = (*module, declared[1])
                if gated:
                    found.add("::".join(path) + "::")
                elif declared[2] == ";":
                    explicit = next((m[1] for item in attributes if (m := re.match(r'#\[path = "([^"]+)"', item))), None)
                    if explicit is not None:
                        # A file loaded by path looks for its own modules beside it.
                        file = source.parent / explicit
                        visit(file, path, file.parent)
                    else:
                        file = children / f"{declared[1]}.rs"
                        if not file.is_file():
                            file = children / declared[1] / "mod.rs"
                        visit(file, path, children / declared[1])
            elif gated and (function := re.match(r"(?:async )?fn (\w+)", text)):
                if any(re.match(r"#\[(tokio::)?test\b", item) for item in attributes):
                    found.add(function[1])
            attributes = []

    visit(root, (), root.parent)
    return found


class FeatureGatedTestTargetsTest(unittest.TestCase):
    """A gated integration test names its features, so Cargo can skip it."""

    GATE = re.compile(r"^#!\[cfg\((.*?)\)\]\s*$", re.MULTILINE | re.DOTALL)
    FEATURE = re.compile(r'feature\s*=\s*"([^"]+)"')
    MEMBER = re.compile(r'^#\[path = "\.\./(\w+)\.rs"\]$', re.MULTILINE)

    def undeclared(self, root: Path) -> list[str]:
        # Without required-features Cargo builds and links an empty program,
        # and naming the target without its feature passes with zero tests.
        failures = []
        for manifest in sorted(root.glob("crates/*/Cargo.toml")):
            document = tomllib.loads(manifest.read_text())
            declared = {}
            for target in document.get("test", ()):
                features = set(target.get("required-features", ()))
                declared[target.get("name")] = features
                # A program that joins files declares the features for all of them.
                root_file = manifest.parent / target.get("path", "")
                if root_file.name == "main.rs":
                    for file in self.MEMBER.findall(root_file.read_text()):
                        declared[file] = features
            for source in sorted((manifest.parent / "tests").glob("*.rs")):
                gate = self.GATE.search(source.read_text())
                if gate is None or re.search(r"\b(any|not)\(", gate[1]):
                    continue
                missing = set(self.FEATURE.findall(gate[1])) - declared.get(source.stem, set())
                if missing:
                    failures.append(f"{source.relative_to(root)}: {', '.join(sorted(missing))}")
        return failures

    def test_every_gated_integration_test_declares_its_features(self) -> None:
        self.assertEqual([], self.undeclared(Path(".")))

    def test_a_joined_program_declares_the_features_of_its_files(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            program = root / "crates/example/tests/joined"
            program.mkdir(parents=True)
            (program / "main.rs").write_text('#[path = "../gated.rs"]\nmod gated;\n')
            (program.parent / "gated.rs").write_text('#![cfg(feature = "postgres-test")]\n')
            manifest = root / "crates/example/Cargo.toml"
            target = '[[test]]\nname = "joined"\npath = "tests/joined/main.rs"\n'
            manifest.write_text(target)
            self.assertEqual(
                ["crates/example/tests/gated.rs: postgres-test"], self.undeclared(root)
            )
            manifest.write_text(target + 'required-features = ["postgres-test"]\n')
            self.assertEqual([], self.undeclared(root))

    def test_an_undeclared_gate_is_reported(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            crate = Path(directory) / "crates/example"
            (crate / "tests").mkdir(parents=True)
            (crate / "tests/ledger.rs").write_text('#![cfg(all(unix, feature = "postgres-test"))]\n')
            manifest = crate / "Cargo.toml"
            manifest.write_text('[package]\nname = "example"\n')
            self.assertEqual(
                ["crates/example/tests/ledger.rs: postgres-test"], self.undeclared(Path(directory))
            )
            manifest.write_text(
                '[package]\nname = "example"\n[[test]]\nname = "ledger"\n'
                'required-features = ["postgres-test"]\n'
            )
            self.assertEqual([], self.undeclared(Path(directory)))


class RustGateInventoryTest(unittest.TestCase):
    PACKAGE_RUNNER = ["python3", ".github/scripts/run_cargo_packages.py"]

    @classmethod
    def setUpClass(cls) -> None:
        root = Path(__file__).resolve().parents[2]
        cls.live_workflow = yaml.safe_load(
            (root / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        )
        reach_gate = runpy.run_path(
            str(root / "products/platform/scripts/check_dev_runner_reach.py")
        )
        # The tests also start the Evidence runtime alongside its development host.
        cls.dev_host_packages = reach_gate["DEV_RUNNER_HOSTS"] | {"registry-evidence"}

    def setUp(self) -> None:
        self.workflow = deepcopy(self.live_workflow)
        self.gates = self.assert_inventory(self.workflow)

    def assert_inventory(
        self, workflow: dict[str, Any]
    ) -> dict[str, tuple[list[dict[str, Any]], int]]:
        formatting = self.require_step(
            workflow, "rust-quality", "Format", ["cargo", "fmt", "--check"]
        )
        clippy = self.require_step(
            workflow,
            "rust-quality",
            "Affected package clippy",
            [*self.PACKAGE_RUNNER, "clippy"],
            env={"CI_RUST_PACKAGES": "${{ needs.changes.outputs.rust_packages }}"},
        )
        package_tests = self.require_step(
            workflow,
            "rust-tests",
            "Affected package tests",
            [*self.PACKAGE_RUNNER, "test"],
            env={
                "CI_RUST_RUNS": "${{ toJSON(matrix.runs) }}",
                "CI_RUST_ALL_FEATURES": "${{ matrix.all_features }}",
            },
        )
        build = self.require_step(
            workflow,
            "rust-tests",
            "Build the rstack dev hosts",
            self.builds_dev_hosts,
            condition=(
                "contains(matrix.shards, 'developer-tools') "
                "&& contains(matrix.packages, 'registry-rstack')"
            ),
        )
        self.assertLess(
            build[1],
            package_tests[1],
            "Build the rstack dev hosts before affected package tests",
        )
        evidence_runtime = self.require_step(
            workflow,
            "rust-tests",
            "Build the Evidence runtime for evidencectl tests",
            ["cargo", "build", "--locked", "-p", "registry-evidence", "--bin", "evidence"],
            condition=(
                "contains(matrix.shards, 'evidence') "
                "&& contains(matrix.packages, 'registry-evidencectl')"
            ),
        )
        self.assertLess(
            evidence_runtime[1],
            package_tests[1],
            "Build the Evidence runtime before affected package tests",
        )
        manifest = self.require_step(
            workflow,
            "rust-tests",
            "Manifest profile validation",
            [
                "cargo", "run", "--locked", "-p", "registry-manifest-cli",
                "--", "validate-profiles", "profiles",
            ],
            condition="contains(matrix.shards, 'manifest')",
            working_directory="products/manifest",
        )
        return {
            "format": formatting,
            "clippy": clippy,
            "test": package_tests,
            "build": build,
            "manifest": manifest,
        }

    def builds_dev_hosts(self, arguments: list[str]) -> bool:
        options, packages = arguments[4::2], arguments[5::2]
        return (
            arguments[:4] == ["cargo", "build", "--locked", "--bins"]
            and options == ["-p"] * len(self.dev_host_packages)
            and len(packages) == len(self.dev_host_packages)
            and set(packages) == self.dev_host_packages
        )

    def require_step(
        self,
        workflow: dict[str, Any],
        job_id: str,
        description: str,
        command: list[str] | Callable[[list[str]], bool],
        *,
        condition: str = "success()",
        working_directory: str = ".",
        env: dict[str, str] | None = None,
    ) -> tuple[list[dict[str, Any]], int]:
        job = workflow["jobs"].get(job_id, {})
        self.assertIs(
            job.get("continue-on-error", False),
            False,
            f"{job_id}: {description} must propagate failure",
        )
        defaults = (
            workflow.get("defaults", {}).get("run", {})
            | job.get("defaults", {}).get("run", {})
        )
        job_env = workflow.get("env", {}) | job.get("env", {})
        steps = job.get("steps", [])
        for index, step in enumerate(steps):
            step_condition = step.get("if", "success()")
            if (
                isinstance(step_condition, str)
                and step_condition.startswith("${{")
                and step_condition.endswith("}}")
            ):
                step_condition = step_condition[3:-2].strip()
            if (
                not isinstance(step_condition, str)
                or self.condition_tokens(step_condition) != self.condition_tokens(condition)
                or step.get("continue-on-error", False) is not False
            ):
                continue
            directory = step.get("working-directory", defaults.get("working-directory", "."))
            if PurePosixPath(directory) != PurePosixPath(working_directory):
                continue
            if step.get("shell", defaults.get("shell", "bash")) not in {"bash", "sh"}:
                continue
            effective_env = job_env | step.get("env", {})
            if env is not None and any(
                effective_env.get(key) != value for key, value in env.items()
            ):
                continue

            # A folded YAML scalar is already one shell line here. Join
            # shell continuations between words, leaving other line breaks intact.
            run = re.sub(r"(?<=[ \t])\\\n", "", step.get("run", "")).strip()
            if not run or "\n" in run:
                continue
            try:
                arguments = shlex.split(run)
            except ValueError:
                continue
            matches = command(arguments) if callable(command) else arguments == command
            if matches:
                return steps, index
        raise AssertionError(f"{job_id}: missing {description} with its required inputs")

    @staticmethod
    def condition_tokens(condition: str) -> list[str]:
        # Preserve whitespace inside GitHub's single-quoted string literals.
        return re.findall(r"'(?:''|[^'])*'|[\w.-]+|==|!=|&&|\|\||\S", condition)

    def step(self, gate: str) -> dict[str, Any]:
        steps, index = self.gates[gate]
        return steps[index]

    def test_real_workflow_has_the_rust_gates(self) -> None:
        self.assert_inventory(self.live_workflow)

    def test_equivalent_step_labels_and_command_formatting_pass(self) -> None:
        runner = " ".join(self.PACKAGE_RUNNER)
        for gate, folded in (
            ("format", "cargo fmt\n  '--check'"),
            ("clippy", f"{runner}\n  'clippy'"),
            ("test", f"{runner}\n  'test'"),
            (
                "manifest",
                "cargo run --locked -p registry-manifest-cli\n  -- validate-profiles 'profiles'",
            ),
        ):
            step = self.step(gate)
            step.update(yaml.safe_load(f"run: >-\n  {folded}\nname: Renamed {gate}"))
        self.step("manifest")["if"] = "${{ contains( matrix.shards,  'manifest' ) }}"
        self.step("build")["if"] = (
            "${{ contains(matrix.shards,'developer-tools') && contains( matrix.packages , 'registry-rstack' ) }}"
        )
        self.step("build").pop("name", None)
        self.assert_inventory(self.workflow)

    def test_spacing_inside_a_shard_literal_or_a_different_host_changes_the_guard(self) -> None:
        for gate, predicate in (
            ("manifest", "contains(matrix.shards, 'mani fest')"),
            ("build", "contains(matrix.shards, 'developer-tools') && contains(matrix.packages, 'registry-evidence')"),
        ):
            with self.subTest(gate=gate):
                workflow = deepcopy(self.live_workflow)
                step, index = self.assert_inventory(workflow)[gate]
                step[index]["if"] = predicate
                with self.assertRaisesRegex(AssertionError, "missing "):
                    self.assert_inventory(workflow)

    def test_literals_in_another_job_do_not_supply_the_step(self) -> None:
        steps, index = self.gates["format"]
        self.workflow["jobs"]["unrelated-job"] = {"steps": [steps.pop(index)]}
        with self.assertRaisesRegex(AssertionError, "Format"):
            self.assert_inventory(self.workflow)

    def test_rstack_host_build_is_required_and_ordered(self) -> None:
        steps, index = self.gates["build"]
        build = steps.pop(index)
        with self.assertRaisesRegex(AssertionError, "missing Build the rstack dev hosts"):
            self.assert_inventory(self.workflow)
        steps.insert(self.gates["test"][1], build)
        with self.assertRaisesRegex(AssertionError, "rstack dev hosts before"):
            self.assert_inventory(self.workflow)

    def test_nonblocking_rstack_host_build_cannot_supply_the_prerequisite(self) -> None:
        self.step("build")["continue-on-error"] = True
        with self.assertRaisesRegex(AssertionError, "rstack dev hosts"):
            self.assert_inventory(self.workflow)

    def test_rstack_host_build_requires_every_host(self) -> None:
        packages = self.dev_host_packages - {"registry-render"}
        self.step("build")["run"] = "cargo build --locked --bins " + " ".join(
            f"-p {package}" for package in sorted(packages)
        )
        with self.assertRaisesRegex(AssertionError, "rstack dev hosts"):
            self.assert_inventory(self.workflow)

    def test_affected_tests_require_the_runner_and_matrix_features(self) -> None:
        step = self.step("test")
        original_command = step["run"]
        step["run"] = " ".join([*self.PACKAGE_RUNNER, "skip-tests"])
        with self.assertRaisesRegex(AssertionError, "Affected package tests"):
            self.assert_inventory(self.workflow)
        step["run"] = original_command
        step.setdefault("env", {})["CI_RUST_ALL_FEATURES"] = "false"
        with self.assertRaisesRegex(AssertionError, "Affected package tests"):
            self.assert_inventory(self.workflow)
        step["env"] = {"CI_RUST_RUNS": "[]"}
        with self.assertRaisesRegex(AssertionError, "Affected package tests"):
            self.assert_inventory(self.workflow)

    def test_clippy_cannot_replace_the_selected_package_list(self) -> None:
        self.step("clippy").setdefault("env", {})["CI_RUST_PACKAGES"] = "[]"
        with self.assertRaisesRegex(AssertionError, "Affected package clippy"):
            self.assert_inventory(self.workflow)

    def test_manifest_validation_requires_the_profile_command_and_directory(self) -> None:
        step = self.step("manifest")
        original_command = step["run"]
        step["run"] = "cargo run --locked -p registry-manifest-cli -- skip-profile-validation"
        with self.assertRaisesRegex(AssertionError, "Manifest profile validation"):
            self.assert_inventory(self.workflow)
        step["run"] = original_command
        step["working-directory"] = "."
        with self.assertRaisesRegex(AssertionError, "Manifest profile validation"):
            self.assert_inventory(self.workflow)

    def test_flow_lints_both_feature_sets_in_the_separate_workspace(self) -> None:
        steps = self.workflow["jobs"]["rust-tests"]["steps"]
        command = "cargo clippy --locked --manifest-path crates/registry-flow/Cargo.toml --workspace --all-targets"
        [step] = [s for s in steps if command in s.get("run", "")]
        self.assertEqual("${{ !cancelled() && contains(matrix.shards, 'flow') }}", step["if"])
        for features in ("", " --all-features"):
            self.assertIn(command + features + " -- -D warnings", step["run"].splitlines())

    def test_flow_carry_runs_alone_on_fresh_databases(self) -> None:
        runner = "products/flow/scripts/test-host-carry.sh"
        steps = self.workflow["jobs"]["rust-tests"]["steps"]
        [step] = [step for step in steps if runner in step.get("run", "").splitlines()]
        # A sibling shard can fail before the separate Flow workspace runs.
        self.assertEqual("${{ !cancelled() && contains(matrix.shards, 'flow') }}", step["if"])
        self.assertIs(step.get("continue-on-error", False), False)
        # The permit test reads the delivered PDF back with pdftotext.
        commands = step["run"].splitlines()
        self.assertIn(
            "bash .github/scripts/install-apt-packages.sh poppler-utils",
            commands[: commands.index(runner)],
        )
        # Exercise the runner's database and test selection without starting Docker.
        trace = r"""
            docker() {
                case "$1" in
                    run) echo fixture ;;
                    port) echo 127.0.0.1:12345 ;;
                    exec) if [[ "$3" != pg_isready ]]; then echo "${*:3}" >&2; fi ;;
                esac
            }
            cargo() {
                local database="${FLOW_DELIVERY_TEST_DATABASE_URL:-${FLOW_TEST_DATABASE_URL:-}}"
                echo "${database##*/} $*" >&2
                echo "test result: ok. 1 passed; 0 failed"
            }
        """
        script = (Path(__file__).resolve().parents[2] / runner).read_text(encoding="utf-8")
        result = subprocess.run(
            ["bash", "-c", trace + script], text=True, capture_output=True, check=True
        )
        expected = []
        for database, test in (
            ("endpoint", "changed_endpoint_must_not_strand_a_prior_run"),
            ("projection", "changed_projection_must_not_strand_a_prior_run"),
            ("original", "open_runs_require_the_original_installation"),
            ("repeatable", "activation_rechecks_admission_under_repeatable_read"),
        ):
            expected.append(f"createdb -U postgres {database}")
            if database == "repeatable":
                expected.append(
                    "psql -U postgres -v ON_ERROR_STOP=1 -c ALTER DATABASE repeatable "
                    "SET default_transaction_isolation = 'repeatable read'"
                )
            expected.append(
                f"{database} test --locked --manifest-path crates/registry-flow/Cargo.toml "
                f"-p registry-flow-host --features schema --lib bootstrap::carry::{test} -- --ignored --exact"
            )
        for target in ("http_runtime", "notification", "postgres_recovery"):
            expected.append(f"createdb -U postgres {target}")
            expected.append(
                f"{target} test --locked --manifest-path crates/registry-flow/Cargo.toml "
                f"--features postgres-test --test {target}"
            )
        expected.extend([
            "createdb -U postgres delivery",
            "delivery test --locked -p registry-flow-delivery --features postgres-test "
            "--test owner_delivery --test postgres_handoff",
        ])
        # Check each PostgreSQL unit test against its source name and a
        # distinct ledger, independently of the list in the shell runner.
        from rust_tests import read_crate

        root = Path(__file__).resolve().parents[2]
        ledger_tests = sorted(
            test.path for test in read_crate(root, root / "crates/registry-flow")
            if test.kind == "lib" and test.ignored is None
            and any("postgres-test" in condition for condition in test.conditions)
        )
        runtime = "test --locked --manifest-path crates/registry-flow/Cargo.toml --features postgres-test"
        for index, name in enumerate(ledger_tests):
            expected.append(f"createdb -U postgres ledger_{index}")
            expected.append(f"ledger_{index} {runtime} --lib {name} -- --exact")
        for target in ("postgres_upgrade", "postgres_replay"):
            expected.append(f"createdb -U postgres {target}")
            expected.append(f"{target} {runtime} --test {target}")
        expected.extend([
            "createdb -U postgres assessment",
            "createdb -U postgres library",
            "createdb -U postgres handover",
            f"assessment {runtime} --test hosted_procedures",
            "createdb -U postgres replay_current",
            f"replay_current {runtime} --lib engine::replay_capture::current_writer -- --ignored --exact",
        ])
        self.assertEqual(result.stderr.splitlines(), expected)
        # Cargo succeeds when a stale exact filter selects zero tests.
        empty = trace.replace("1 passed", "0 passed")
        result = subprocess.run(["bash", "-c", empty + script], capture_output=True, check=False)
        self.assertNotEqual(result.returncode, 0)

    def test_two_shell_commands_do_not_count_as_one(self) -> None:
        self.step("format")["run"] = "cargo fmt\n--check\n"
        with self.assertRaisesRegex(AssertionError, "Format"):
            self.assert_inventory(self.workflow)


class CiChangesTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        metadata = subprocess.run(
            ("cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"),
            check=True,
            capture_output=True,
            text=True,
        )
        # Kept beside the workspace so a test can classify against a reduced or
        # deliberately broken copy of the same dependency graph.
        cls.metadata = json.loads(metadata.stdout)
        cls.workspace = Workspace(cls.metadata)
        # The corpus also runs the binaries from Flow's separately locked workspace.
        cls.flow_manifest = "crates/registry-flow/Cargo.toml"
        cls.flow_packages = json.loads(subprocess.check_output(
            ("cargo", "metadata", "--locked", "--no-deps", "--format-version", "1",
             "--manifest-path", cls.flow_manifest),
        ))["packages"]
        workflow = yaml.safe_load(Path(".github/workflows/ci.yml").read_text())
        cls.workflow_jobs = workflow["jobs"]
        cls.workflow_shell = workflow.get("defaults", {}).get("run", {}).get("shell", "bash")
        cls.routing_flags = workflow["env"]["CI_ROUTING_FLAGS"]

    def routing_outputs(self, **outputs: str) -> dict[str, str]:
        """A complete, well-formed routing output set, with overrides."""
        complete = {name: "false" for name in self.routing_flags.split()}
        complete.update(rust_matrix='{"include":[]}', rust_packages="[]", breg_contracts_lanes="[]")
        complete.update(outputs)
        return complete

    def aggregate_env(self, variable: str, results: dict[str, Any]) -> dict[str, str]:
        return {variable: json.dumps(results), "CI_ROUTING_FLAGS": self.routing_flags}

    @staticmethod
    def normalized_needs(job: dict[str, Any]) -> tuple[str, ...]:
        needs = job.get("needs", ())
        return (needs,) if isinstance(needs, str) else tuple(needs)

    @staticmethod
    def static_matrix_slots(job: dict[str, Any]) -> int:
        matrix = job.get("strategy", {}).get("matrix")
        if matrix is None:
            return 1
        if matrix == "${{ fromJSON(needs.changes.outputs.rust_matrix) }}":
            # Every job of the widest selection may run at once.
            if "max-parallel" in job["strategy"]:
                raise AssertionError("short Rust shards share jobs instead of waiting")
            return len(RUST_TEST_JOBS)
        if not isinstance(matrix, dict):
            raise AssertionError("directly eligible jobs must use a static matrix")
        if "include" in matrix:
            return len(matrix["include"])

        # A classifier-selected axis counts at its widest selection.
        dynamic_axes = {
            "${{ fromJSON(needs.changes.outputs.breg_contracts_lanes) }}": len(
                BREG_CONTRACTS_LANES
            ),
        }
        slots = 1
        for name, values in matrix.items():
            if name == "exclude":
                continue
            if isinstance(values, str):
                slots *= dynamic_axes[values]
            elif isinstance(values, list):
                slots *= len(values)
        return slots

    def test_critical_ci_work_remains_directly_eligible_after_classification(
        self,
    ) -> None:
        expected = {
            "platform-quality",
            "rust-policy",
            "evidence-contracts",
            "discovery-contracts",
            "breg-contracts",
            "breg-postgres-18",
            "evidence-tutorials",
            "docs",
            "client-bindings",
            "typescript-clients",
            "release-linux-node-clients",
            "ci-binaries",
            "ci-image-binaries",
            "journey-binaries",
            "rust-tests",
            "config-conformance",
            "casework-postgres",
            "coordinator-postgres",
            "adapter-contracts",
            "adapter-job-postgres",
            "adapter-native-payment",
            "breg-tutorial",
            "casework-tutorial",
            "scheduling-contracts",
            "messaging-contracts",
            "adapter-live-postgres",
        }
        direct = {
            name
            for name, job in self.workflow_jobs.items()
            if self.normalized_needs(job) == ("changes",)
        }

        self.assertEqual(expected, direct)
        slots = sum(self.static_matrix_slots(self.workflow_jobs[name]) for name in direct)
        # The BReg lanes and the Rust jobs share builds up to about ten minutes
        # each, and they all start at once within the budget.
        # Evidence doctor waits for Rust policy so the longer schema checks
        # can start alongside contract validation.
        # The longest jobs decide when a run finishes, so they start as soon as
        # classification does. Shorter jobs wait for Rust policy, which leaves
        # the long ones first in line for the account's 60 runners.
        # Deployment, the reference host, the chart cluster, the acceptance
        # journeys and the Casework development runs await the shared binaries
        # before exercising them.
        self.assertLessEqual(slots, 60)
        self.assertEqual(54, slots)

    def test_deferred_ci_work_keeps_its_selector_and_explicit_status_guard(
        self,
    ) -> None:
        selectors = {
            "evidence-doctor": "needs.changes.outputs.evidence_doctor == 'true'",
            "scheduling-postgres": (
                "needs.changes.outputs.scheduling_postgres == 'true'"
            ),
            "platform-hygiene": "needs.changes.outputs.platform_hygiene == 'true'",
            "messaging-postgres": (
                "needs.changes.outputs.messaging_postgres == 'true'"
            ),
            "session-gateway": "needs.changes.outputs.session_gateway == 'true'",
            "documents-contracts": (
                "needs.changes.outputs.documents_contracts == 'true'"
                " && (needs.changes.outputs.documents_postgres != 'true' || needs.changes.outputs.standalone_contracts == 'true')"
            ),
            "documents-postgres": (
                "needs.changes.outputs.documents_postgres == 'true'"
            ),
            "config-schemas": "needs.changes.outputs.config_conformance == 'true'",
            "adapter-native-boundaries": (
                "needs.changes.outputs.adapter_native_boundaries == 'true'"
            ),
            "adapter-openbao": "needs.changes.outputs.adapter_openbao == 'true'",
            "evidence-postgres": (
                "needs.changes.outputs.evidence_postgres == 'true'"
            ),
            "messaging-smtp": (
                "needs.changes.outputs.messaging_postgres == 'true'"
            ),
            "platform-fuzz": "needs.changes.outputs.platform_assurance == 'true'",
            "evidence-fuzz": "needs.changes.outputs.evidence_assurance == 'true'",
            "platform-coverage": (
                "needs.changes.outputs.platform_coverage == 'true'"
            ),
            "rust-quality": "needs.changes.outputs.rust == 'true'",
            "identifiers": "needs.changes.outputs.identifiers == 'true'",
            "release-tool": "needs.changes.outputs.release_tool == 'true'",
            "release-source-proof": (
                "needs.changes.outputs.release_source_proof == 'true'"
            ),
            "tutorial-runner": "needs.changes.outputs.tutorial_runner == 'true'",
            "messaging-tutorial": (
                "needs.changes.outputs.messaging_tutorial == 'true'"
            ),
            "documents-tutorial": (
                "needs.changes.outputs.documents_tutorial == 'true'"
            ),
            "render-tutorial": "needs.changes.outputs.render_tutorial == 'true'",
            "scheduling-tutorial": (
                "needs.changes.outputs.scheduling_tutorial == 'true'"
            ),
            "breg-evidence-composition": (
                "needs.changes.outputs.breg_evidence_composition == 'true'"
            ),
            "docs-archives": "needs.changes.outputs.docs_archives == 'true'",
        }
        deferred = {
            name
            for name, job in self.workflow_jobs.items()
            if self.normalized_needs(job) == ("changes", "rust-policy")
        }
        # The scheduled client job has an event selector and requires a
        # successful Rust policy job. ScheduledVerificationTest checks it.
        self.assertEqual(set(selectors) | {"typescript-live"}, deferred)

        # An explicit status-check function bypasses GitHub's implicit
        # success() dependency guard. Requiring a successful classifier keeps
        # its failure closed, while !cancelled() lets originally selected work
        # run after a failed or skipped policy dependency unless the workflow
        # was cancelled.
        for name, selector in selectors.items():
            with self.subTest(job=name):
                self.assertEqual(
                    "${{ !cancelled() && needs.changes.result == 'success' && "
                    f"{selector} }}}}",
                    self.workflow_jobs[name]["if"],
                )

    def test_disposable_postgres_services_relax_durability_before_use(self) -> None:
        name = "Relax durability of the disposable PostgreSQL service"
        script = ".github/scripts/relax-postgres-durability.sh"
        relaxed = {
            job for job, body in self.workflow_jobs.items()
            if any(step.get("name") == name for step in body.get("steps", ()))
        }
        self.assertEqual(
            {
                "adapter-native-boundaries",
                "adapter-native-payment",
                "breg-contracts",
                "casework-postgres",
                "coordinator-postgres",
                "documents-postgres",
                "evidence-postgres",
                "messaging-postgres",
                "scheduling-postgres",
            },
            relaxed,
        )
        for job in sorted(relaxed):
            with self.subTest(job=job):
                body = self.workflow_jobs[job]
                step = body["steps"][1]
                self.assertEqual(name, step["name"])
                self.assertNotIn("if", step)
                self.assertIn("postgres", body["services"])
                self.assertEqual(
                    "${{ job.services.postgres.id }}", step["env"]["POSTGRES_CONTAINER_ID"]
                )
                self.assertEqual(f'bash {script} "$POSTGRES_CONTAINER_ID"', step["run"])
        # Every database suite depends on the script, so a change runs them all.
        self.assertTrue(classify(self.workspace, (script,))["breg_contracts"])
        self.assertTrue(classify(self.workspace, (script,))["scheduling_postgres"])

    def test_postgres_checkpoints_cover_the_standalone_contracts(self) -> None:
        for product in ("scheduling", "messaging", "documents"):
            with self.subTest(product=product):
                scripts = Path("products") / product / "scripts"
                checkpoint = (scripts / "check-checkpoint.sh").read_text()
                steps = self.workflow_jobs[f"{product}-postgres"]["steps"]
                step = next(step for step in steps if f"{scripts}/check-checkpoint.sh" in step.get("run", ""))
                self.assertNotIn("if", step)
                self.assertIn(f"python3 {scripts}/validate_contracts.py", checkpoint)
                self.assertIn(f"python3 -m unittest discover -s {scripts} -p 'test_*.py'", checkpoint)
                if product == "scheduling":
                    self.assertIn(f"{scripts}/check-schemas.sh", checkpoint)
        messaging = {step["name"]: step for step in self.workflow_jobs["messaging-contracts"]["steps"]}
        self.assertNotIn("if", messaging["Enforce Messaging vendor neutrality"])

    def test_configuration_checks_are_split_and_each_half_is_required(self) -> None:
        verdict = self.workflow_jobs["ci-result"]["steps"][0]["run"]
        for name in ("config-conformance", "config-schemas"):
            self.assertIn(f'"{name}": "config_conformance"', verdict)
            self.assertIn("needs.changes.outputs.config_conformance == 'true'", self.workflow_jobs[name]["if"])
        # The conventions lint compares its register with the event baseline.
        checkout = self.workflow_jobs["config-schemas"]["steps"][0]
        self.assertEqual(0, checkout["with"]["fetch-depth"])

    def test_the_breg_tls_proof_runs_once_with_the_same_selection(self) -> None:
        script = "products/breg/scripts/test-postgres-tls.sh"
        proofs = [
            (name, step["name"])
            for name, job in self.workflow_jobs.items()
            for step in job.get("steps", ())
            if script in step.get("run", "") and "BREG_TEST_TLS_SETUP_ONLY=1" not in step["run"]
        ]
        self.assertEqual(
            [("breg-postgres-18", "Base Registry Engine PostgreSQL TLS proof")], proofs
        )
        # The job starts for every change that starts a breg-contracts lane.
        for path in (
            script,
            "crates/registry-breg/src/postgres/config.rs",
            "crates/registry-casework/src/lib.rs",
            "crates/registry-platform-provision/src/lib.rs",
            "docs/site/src/content/docs/index.mdx",
            "README.md",
        ):
            for review in (True, False):
                with self.subTest(path=path, review=review):
                    outputs = classify(self.workspace, (path,), pull_request=review)
                    self.assertEqual(outputs["breg_contracts"], outputs["breg_postgres_18"])

    def test_breg_contract_targets_are_left_only_to_the_breg_test_job(self) -> None:
        packages = ("registry-breg", "registry-bregctl")
        step = next(
            step for step in self.workflow_jobs["breg-contracts"]["steps"]
            if step.get("name") == "Base Registry Engine contract consistency"
        )
        selected = " && ".join(
            f"contains(fromJSON(needs.changes.outputs.rust_packages), '{package}')"
            for package in packages
        )
        self.assertEqual(
            "${{ " + selected + " }}", step["env"]["BREG_CONTRACT_TARGETS_RUN_SEPARATELY"]
        )
        # The script leaves out this one command, and the job runs its targets.
        script = Path("products/breg/scripts/check-contracts.sh").read_text().replace("\\\n", " ")
        guard = 'if [[ "${BREG_CONTRACT_TARGETS_RUN_SEPARATELY:-false}" != true ]]; then\n'
        self.assertEqual(1, script.count(guard))
        guarded = script.split(guard)[1].split("\nfi\n")[0]
        (command,) = [
            shlex.split(line) for line in guarded.splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        ]
        self.assertEqual(1, script.count("cargo test"))
        ran = cargo_test_targets(command, self.metadata)
        self.assertEqual(set(packages), set(ran))
        (row,) = rust_test_matrix(packages)
        (part_command,) = test_commands(row["runs"][0], False, self.metadata)
        in_the_job = cargo_test_targets(part_command, self.metadata)
        for package in packages:
            self.assertLessEqual(set(ran[package]), set(in_the_job[package]))
        features = set(command[command.index("--features") + 1].split(","))
        self.assertEqual({"registry-bregctl/schema"}, features - set(RUST_TEST_PARTS["breg"].features))
        # So no test of bregctl among them may need its schema feature.
        for target in ran["registry-bregctl"]:
            source = Path(f"crates/registry-bregctl/tests/{target.removeprefix('test:')}.rs").read_text()
            self.assertNotIn('feature = "schema"', source, target)

    def test_coordinator_database_filters_name_every_gated_test(self) -> None:
        """The database job runs only the gated tests of two shared targets."""
        script = Path("products/coordinator/scripts/test-postgres.sh").read_text().replace("\\\n", " ")
        commands = [shlex.split(line) for line in script.splitlines() if line.lstrip().startswith("cargo test ")]
        crate = Path("crates/registry-coordinator")
        for flag, root in ((["--lib"], "src/lib.rs"), (["--test", "procedure_draft"], "tests/procedure_draft.rs")):
            with self.subTest(target=flag[-1]):
                [command] = [c for c in commands if "--" in c and c[c.index("--") - len(flag):c.index("--")] == flag]
                self.assertIn("postgres-test", command)
                filters = {word for word in command[command.index("--") + 1:] if not word.startswith("-")}
                gated = postgres_gated_tests(crate / root)
                self.assertTrue(gated)
                self.assertEqual(gated, filters)

    def test_gated_test_names_follow_module_paths_not_file_names(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "lib.rs").write_text("mod event;\npub(crate) mod store;\n")
            (root / "event.rs").write_text('#[cfg(test)]\n#[path = "event_tests.rs"]\nmod tests;\n')
            (root / "event_tests.rs").write_text('#[cfg(feature = "postgres-test")]\nmod postgres {\n}\n')
            (root / "store").mkdir()
            (root / "store.rs").write_text("mod recovery;\n")
            (root / "store/recovery.rs").write_text(
                '#[cfg(feature = "postgres-test")]\n#[tokio::test]\nasync fn erased_once() {}\n'
                '#[cfg(feature = "postgres-test")]\nfn helper() {}\n'
            )
            self.assertEqual(
                {"event::tests::postgres::", "erased_once"},
                postgres_gated_tests(root / "lib.rs"),
            )

    def test_long_contract_checks_run_beside_their_postgres_suites(self) -> None:
        for product in ("scheduling", "messaging"):
            with self.subTest(product=product):
                selector = f"needs.changes.outputs.{product}_contracts"
                contracts = self.workflow_jobs[f"{product}-contracts"]
                self.assertEqual(f"{selector} == 'true'", contracts["if"])
                check = next(
                    step for step in contracts["steps"]
                    if f"products/{product}/scripts/check-contracts.sh" in step.get("run", "")
                )
                self.assertNotIn("if", check)
                # The checkpoint skips validation only when that job runs it.
                checkpoint = next(
                    step for step in self.workflow_jobs[f"{product}-postgres"]["steps"]
                    if f"products/{product}/scripts/check-checkpoint.sh" in step.get("run", "")
                )
                self.assertEqual(
                    f"${{{{ {selector} }}}}", checkpoint["env"]["CONTRACTS_CHECKED_SEPARATELY"]
                )
                script = Path(f"products/{product}/scripts/check-checkpoint.sh").read_text()
                self.assertIn(
                    'if [ "${CONTRACTS_CHECKED_SEPARATELY:-false}" != true ]; then\n'
                    f"  python3 products/{product}/scripts/validate_contracts.py\nfi\n",
                    script,
                )
                # A selected contracts job that was skipped fails the verdict.
                verdict = self.workflow_jobs["ci-result"]["steps"][0]["run"]
                self.assertIn(f'"{product}-contracts": "{product}_contracts"', verdict)

    def test_changed_contract_entry_points_run_even_with_postgres(self) -> None:
        self.assertTrue(classify(self.workspace, (), full_sweep=True)["standalone_contracts"])
        self.assertFalse(classify(self.workspace, ("products/adapter/scripts/check-contracts.sh",))["standalone_contracts"])
        for product in ("scheduling", "messaging", "documents"):
            ordinary = classify(self.workspace, (f"crates/registry-{product}/src/lib.rs",))
            self.assertFalse(ordinary["standalone_contracts"])
            for script in ("check-contracts.sh", "check-checkpoint.sh"):
                with self.subTest(product=product, script=script):
                    out = classify(self.workspace, (f"products/{product}/scripts/{script}",))
                    self.assertTrue(out["standalone_contracts"])
                    self.assertTrue(out[f"{product}_contracts"])
                    self.assertTrue(out[f"{product}_postgres"])

    def test_a_changed_test_reader_runs_the_contract_checks_that_use_it(self) -> None:
        for script in ("cited_tests.py", "rust_tests.py"):
            with self.subTest(script=script):
                out = classify(self.workspace, (f".github/scripts/{script}",))
                self.assertTrue(out["standalone_contracts"])
                for product in ("scheduling", "messaging", "documents"):
                    self.assertTrue(out[f"{product}_contracts"])
                    self.assertFalse(out[f"{product}_postgres"])

    def test_event_tiers_reach_the_workflow(self) -> None:
        workflow = yaml.safe_load(Path(".github/workflows/ci.yml").read_text())
        # PyYAML reads the bare `on` key as a boolean.
        pull_request = workflow[True]["pull_request"]
        # Adding the ci:full label has to start a run of its own.
        self.assertEqual(
            ["opened", "synchronize", "reopened", "labeled"], pull_request["types"]
        )
        outputs = self.workflow_jobs["changes"]["outputs"]
        for name in (
            "platform_coverage",
            "breg_contracts_lanes",
            "full_sweep",
            "casework_tutorial",
        ):
            with self.subTest(output=name):
                self.assertEqual(
                    f"${{{{ steps.filter.outputs.{name} }}}}", outputs[name]
                )

        breg = self.workflow_jobs["breg-contracts"]
        self.assertEqual(
            "${{ fromJSON(needs.changes.outputs.breg_contracts_lanes) }}",
            breg["strategy"]["matrix"]["lane"],
        )
        self.assertEqual(
            "github.event_name == 'push' && github.ref == 'refs/heads/main' && "
            "needs.changes.outputs.platform_coverage == 'true'",
            self.workflow_jobs["platform-coverage-upload"]["if"],
        )

        developer_journey = next(
            step
            for step in self.workflow_jobs["casework-tutorial"]["steps"]
            if step.get("name") == "Execute the canonical Casework developer journey"
        )
        self.assertNotIn("if", developer_journey)
        self.assertEqual(
            "needs.changes.outputs.casework_tutorial == 'true'",
            self.workflow_jobs["casework-tutorial"]["if"],
        )

    def test_ci_scheduling_graph_retains_every_job_and_aggregate_dependency(
        self,
    ) -> None:
        expected_jobs = {
            "changes",
            "repository-checks",
            "secrets",
            "platform-quality",
            "platform-coverage",
            "platform-coverage-upload",
            "platform-hygiene",
            "platform-fuzz",
            "evidence-fuzz",
            "rust-policy",
            "rust-quality",
            "rust-tests",
            "evidence-contracts",
            "evidence-doctor",
            "evidence-postgres",
            "discovery-contracts",
            "breg-contracts",
            "breg-postgres-18",
            "identifiers",
            "config-conformance",
            "config-schemas",
            "rust-result",
            "casework-postgres",
            "scheduling-contracts",
            "scheduling-postgres",
            "messaging-contracts",
            "messaging-postgres",
            "messaging-smtp",
            "documents-contracts",
            "documents-postgres",
            "adapter-contracts",
            "adapter-job-postgres",
            "adapter-live-postgres",
            "adapter-native-boundaries",
            "adapter-native-payment",
            "adapter-openbao",
            "coordinator-postgres",
            "session-gateway",
            "release-tool",
            "release-tool-required",
            "release-source-proof",
            "release-source-proof-required",
            "evidence-tutorials",
            "tutorial-runner",
            "breg-tutorial",
            "casework-tutorial",
            "casework-development",
            "messaging-tutorial",
            "documents-tutorial",
            "render-tutorial",
            "scheduling-tutorial",
            "breg-evidence-composition",
            "journey-binaries",
            "acceptance-journeys",
            "evidence-anchors",
            "docs",
            "docs-required",
            "docs-archives",
            "client-bindings",
            "typescript-clients",
            "service-previews",
            "typescript-live",
            "release-linux-node-clients",
            "deployment",
            "reference-host-smoke",
            "chart-cluster",
            "ci-binaries",
            "ci-image-binaries",
            "compile-cache",
            "ci-result",
        }
        self.assertEqual(expected_jobs, set(self.workflow_jobs))

        aggregate_needs = {
            "rust-result": (
                "changes",
                "rust-policy",
                "rust-quality",
                "rust-tests",
                "discovery-contracts",
                "evidence-contracts",
                "evidence-doctor",
                "evidence-postgres",
                "breg-contracts",
                "breg-postgres-18",
                "identifiers",
                "casework-postgres",
                "scheduling-postgres",
                "scheduling-contracts",
                "messaging-postgres",
                "messaging-contracts",
                "messaging-smtp",
                "documents-contracts",
                "documents-postgres",
                "adapter-contracts",
                "adapter-job-postgres",
                "adapter-live-postgres",
                "adapter-native-boundaries",
                "adapter-native-payment",
                "adapter-openbao",
                "coordinator-postgres",
                "session-gateway",
                "config-conformance",
                "config-schemas",
            ),
            "release-tool-required": ("changes", "release-tool"),
            "release-source-proof-required": ("changes", "release-source-proof"),
            "docs-required": ("changes", "docs", "docs-archives"),
            "ci-result": (
                "changes",
                "repository-checks",
                "secrets",
                "platform-quality",
                "platform-hygiene",
                "platform-fuzz",
                "rust-policy",
                "rust-quality",
                "rust-tests",
                "discovery-contracts",
                "evidence-contracts",
                "evidence-doctor",
                "evidence-postgres",
                "evidence-fuzz",
                "breg-contracts",
                "breg-postgres-18",
                "identifiers",
                "casework-postgres",
                "scheduling-postgres",
                "scheduling-contracts",
                "messaging-postgres",
                "messaging-contracts",
                "messaging-smtp",
                "documents-contracts",
                "documents-postgres",
                "adapter-contracts",
                "adapter-job-postgres",
                "adapter-live-postgres",
                "adapter-native-boundaries",
                "adapter-native-payment",
                "adapter-openbao",
                "coordinator-postgres",
                "session-gateway",
                "config-conformance",
                "config-schemas",
                "release-tool",
                "release-source-proof",
                "evidence-tutorials",
                "tutorial-runner",
                "breg-tutorial",
                "casework-tutorial",
                "casework-development",
                "messaging-tutorial",
                "documents-tutorial",
                "render-tutorial",
                "scheduling-tutorial",
                "breg-evidence-composition",
                "journey-binaries",
                "acceptance-journeys",
                "evidence-anchors",
                "docs",
                "client-bindings",
                "typescript-clients",
                "service-previews",
                "typescript-live",
                "release-linux-node-clients",
                "deployment",
                "reference-host-smoke",
                "chart-cluster",
                "ci-binaries",
                "ci-image-binaries",
            ),
        }
        for name, expected in aggregate_needs.items():
            with self.subTest(aggregate=name):
                self.assertEqual(expected, self.normalized_needs(self.workflow_jobs[name]))

    def test_final_aggregate_flattens_rust_results_with_equivalent_outcomes(
        self,
    ) -> None:
        rust_job = self.workflow_jobs["rust-result"]
        final_job = self.workflow_jobs["ci-result"]
        rust_needs = set(self.normalized_needs(rust_job))
        final_needs_entries = self.normalized_needs(final_job)
        final_needs = set(final_needs_entries)
        self.assertEqual(
            len(final_needs_entries), len(final_needs), "CI result needs must be unique"
        )

        self.assertEqual("Rust workspace", rust_job["name"])
        self.assertEqual("CI result", final_job["name"])
        self.assertEqual("always()", rust_job["if"])
        self.assertEqual("always()", final_job["if"])
        self.assertNotIn("rust-result", final_needs)
        previous_final_needs = {
            "changes",
            "repository-checks",
            "secrets",
            "platform-quality",
            "platform-hygiene",
            "platform-fuzz",
            "evidence-fuzz",
            "rust-result",
            "release-tool",
            "release-source-proof",
            "evidence-tutorials",
            "breg-tutorial",
            "casework-tutorial",
            "messaging-tutorial",
            "documents-tutorial",
            "render-tutorial",
            "scheduling-tutorial",
            "breg-evidence-composition",
            "acceptance-journeys",
            "evidence-anchors",
            "docs",
            "client-bindings",
            "typescript-clients",
            "release-linux-node-clients",
            "deployment",
            "ci-binaries",
        }
        self.assertEqual(
            final_needs,
            previous_final_needs.difference({"rust-result"}).union(
                rust_needs,
                {"typescript-live", "service-previews", "reference-host-smoke", "chart-cluster",
                 "ci-image-binaries", "journey-binaries", "casework-development", "tutorial-runner"},
            ),
        )
        # Platform line coverage publishes from main and the nightly sweep;
        # it does not hold the merge queue.
        self.assertNotIn("platform-coverage", final_needs)
        self.assertNotIn("platform-coverage-upload", final_needs)
        # Filling the compile cache for later runs judges nothing.
        self.assertNotIn("compile-cache", final_needs)

        def embedded_python(job: dict[str, Any]) -> str:
            run = job["steps"][0]["run"]
            prefix = "python3 - <<'PY'\n"
            self.assertTrue(run.startswith(prefix))
            return run.removeprefix(prefix).rsplit("\nPY", 1)[0]

        rust_script = embedded_python(rust_job)
        final_script = embedded_python(final_job)

        def run_aggregate(script: str, variable: str, results: dict[str, str]) -> int:
            jobs: dict[str, Any] = {name: {"result": result} for name, result in results.items()}
            jobs["changes"]["outputs"] = self.routing_outputs()
            completed = subprocess.run(
                (sys.executable, "-c", script),
                env=self.aggregate_env(variable, jobs),
                check=False,
                capture_output=True,
                text=True,
            )
            return completed.returncode

        for raw_job in sorted(rust_needs):
            for raw_result, accepted in (
                ("success", True),
                ("skipped", True),
                ("failure", False),
                ("cancelled", False),
            ):
                with self.subTest(raw_job=raw_job, raw_result=raw_result):
                    rust_results = {name: "success" for name in rust_needs}
                    rust_results[raw_job] = raw_result
                    final_results = {name: "success" for name in final_needs}
                    final_results.update(rust_results)

                    rust_status = run_aggregate(
                        rust_script,
                        "RUST_JOB_RESULTS",
                        rust_results,
                    )
                    final_status = run_aggregate(
                        final_script,
                        "CI_JOB_RESULTS",
                        final_results,
                    )
                    expected_status = 0 if accepted else 1
                    self.assertEqual(expected_status, rust_status)
                    self.assertEqual(rust_status, final_status)

    def test_ci_result_requires_the_repository_checks_to_succeed(self) -> None:
        final_job = self.workflow_jobs["ci-result"]
        script = final_job["steps"][0]["run"].removeprefix("python3 - <<'PY'\n").rsplit("\nPY", 1)[0]
        for result, expected in (("success", 0), ("skipped", 1), ("failure", 1), ("cancelled", 1)):
            with self.subTest(result=result):
                results = {name: {"result": "success"} for name in self.normalized_needs(final_job)}
                results["changes"]["outputs"] = self.routing_outputs()
                results["repository-checks"]["result"] = result
                completed = subprocess.run(
                    (sys.executable, "-c", script),
                    env=self.aggregate_env("CI_JOB_RESULTS", results),
                    check=False, capture_output=True, text=True,
                )
                self.assertEqual(expected, completed.returncode, completed.stderr)

    def test_aggregates_require_the_selected_rust_test_matrix(self) -> None:
        for job_name, variable in (
            ("rust-result", "RUST_JOB_RESULTS"),
            ("ci-result", "CI_JOB_RESULTS"),
        ):
            with self.subTest(aggregate=job_name):
                job = self.workflow_jobs[job_name]
                run = job["steps"][0]["run"]
                script = run.removeprefix("python3 - <<'PY'\n").rsplit(
                    "\nPY", 1
                )[0]
                results = {
                    name: {"result": "success"}
                    for name in self.normalized_needs(job)
                }
                results["changes"]["outputs"] = self.routing_outputs(rust="true")
                results["rust-tests"]["result"] = "skipped"
                completed = subprocess.run(
                    (sys.executable, "-c", script),
                    env=self.aggregate_env(variable, results),
                    check=False,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(1, completed.returncode)
                self.assertIn("rust-tests", completed.stderr)
                self.assertIn("skipped", completed.stderr)

    def test_bregctl_lifecycle_and_publicschema_run_on_the_contracts_lane_over_tls(self) -> None:
        step, = (
            step for step in self.workflow_jobs["breg-contracts"]["steps"]
            if "--test publicschema_inline_value_lists" in step.get("run", "")
        )
        self.assertEqual("matrix.lane == 'contracts'", step["if"])
        self.assertEqual("${{ env.BREG_TEST_TLS_DATABASE_URL }}", step["env"]["BREG_TEST_DATABASE_URL"])
        self.assertEqual("${{ env.BREG_TEST_TLS_CA_PEM_PATH }}", step["env"]["SSL_CERT_FILE"])
        self.assertEqual(
            "cargo test --locked -p registry-breg -p registry-bregctl "
            "--features registry-breg/runtime,registry-breg/tooling,registry-breg/schema,registry-bregctl/schema "
            "--test test_lifecycle --test publicschema_inline_value_lists -- --ignored",
            folded_command(step),
        )
        # check-contracts.sh built these packages and features earlier in the lane.
        package_set = re.search(r"cargo test --locked (.*?) --test ", folded_command(step)).group(1)
        self.assertIn(
            package_set,
            " ".join(Path("products/breg/scripts/check-contracts.sh").read_text().replace("\\\n", " ").split()),
        )

    def test_config_conformance_inputs_select_the_conformance_gate(self) -> None:
        for path in (
            "products/breg/scripts/test-approval-conditions.py",
            "products/flow/integration/test_grant_selection.py",
            "crates/registry-flow-host/src/main.rs",
            "crates/registry-breg-mcp/src/config.rs",
            "crates/registry-breg-review/src/config.rs",
            "crates/registry-platform-config/src/blocks.rs",
            "crates/registry-messaging/src/config.rs",
            "crates/registry-coordinator/src/runtime.rs",
            "products/coordinator/generated/runtime/runtime.schema.json",
            "products/messaging/generated/runtime/runtime.schema.json",
            "crates/registry-breg/src/runtime_config.rs",
            "crates/registry-render/src/manifest.rs",
            "crates/registry-discovery/src/startup.rs",
            "crates/registry-evidence/src/config.rs",
            "crates/registry-casework/src/config.rs",
            "crates/registry-scheduling/src/config.rs",
            "products/platform/generated/runtime-config-blocks.schema.json",
            "products/platform/scripts/check-config-conformance.py",
            "products/breg/generated/runtime/runtime.schema.json",
            "products/breg/generated/mcp-runtime/mcp-runtime.schema.json",
            "products/breg/generated/review-runtime/review-runtime.schema.json",
            "products/casework/generated/runtime/runtime.schema.json",
            "products/scheduling/generated/runtime/runtime.schema.json",
        ):
            with self.subTest(path=path):
                self.assertTrue(
                    classify(self.workspace, (path,))["config_conformance"]
                )
        self.assertFalse(
            classify(self.workspace, ("docs/site/src/content/docs/index.mdx",))[
                "config_conformance"
            ]
        )

    def test_config_conventions_inputs_select_the_conformance_gate(self) -> None:
        for path in (
            "products/platform/config-formats.yaml",
            "products/platform/config-conventions-exceptions.yaml",
            "products/platform/CONFIG-CONVENTIONS.md",
            "products/platform/scripts/check-config-conventions.py",
            "products/platform/scripts/test_check_config_conventions.py",
            "products/platform/API-CONVENTIONS.md",
            "products/platform/api-conventions-allowlist.yaml",
            "products/platform/scripts/check-api-conventions.py",
            "products/platform/scripts/test_check_api_conventions.py",
            # A schema nobody registered yet must reach the lint, which
            # refuses it until it is registered or declared out of scope.
            "products/render/generated/bundle/bundle.schema.json",
            "products/casework/contracts/cli/NewReport.schema.json",
            "products/evidence/contracts/new.schema.yaml",
            "products/discovery/schemas/new.schema.json",
            "crates/registry-render/schemas/new.schema.json",
            # Reader crates outside the runtime conformance rows.
            "crates/registry-bregctl/src/lib.rs",
            "crates/registry-manifest-cli/src/main.rs",
            "crates/registry-thunderid-tooling/src/lib.rs",
        ):
            with self.subTest(path=path):
                self.assertTrue(
                    classify(self.workspace, (path,))["config_conformance"]
                )

    def test_every_registered_configuration_format_input_is_routed(self) -> None:
        """config-formats.yaml names the files and reader crates the
        conventions lint reads; a change to any of them runs the lint. The
        classifier reads them by line, so this holds the result equal to a
        full YAML parse."""
        root = Path(__file__).resolve().parents[2]
        registry = yaml.safe_load(
            (root / "products/platform/config-formats.yaml").read_text(encoding="utf-8")
        )
        keys = {"path", "file", "example", "driftCheck", "differentialTest"}
        paths: set[str] = set()
        crates: set[str] = set()

        def collect(node: Any, key: str | None = None) -> None:
            if isinstance(node, dict):
                for name, value in node.items():
                    collect(value, name)
            elif isinstance(node, list):
                for value in node:
                    collect(value, key)
            elif isinstance(node, str) and key in keys and node != "none":
                paths.add(node)
            elif isinstance(node, str) and key == "crate":
                crates.add(node)

        collect(registry)
        self.assertIn("products/platform/conformance/projects/breg-project/registry.yaml", paths)
        self.assertIn(
            "products/platform/conformance/projects/breg/modules/contact-notes/module.yaml",
            paths,
        )
        self.assertIn("registry-bregctl", crates)
        self.assertEqual(config_format_inputs(root), (frozenset(paths), frozenset(crates)))
        self.assertLessEqual(
            crates, self.workspace.package_names | {pkg["name"] for pkg in self.flow_packages}
        )
        for path in sorted(paths):
            with self.subTest(path=path):
                self.assertTrue((root / path).is_file())
                self.assertTrue(
                    classify(self.workspace, (path,))["config_conformance"]
                )

    def test_every_config_conformance_row_is_routed(self) -> None:
        script = Path("products/platform/scripts/check-config-conformance.py")
        spec = importlib.util.spec_from_file_location("config_conformance", script)
        assert spec is not None and spec.loader is not None
        gate = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = gate
        spec.loader.exec_module(gate)
        packages = {
            Path(source).parts[1]
            for row in gate.ROWS
            for source in row.loader_sources
        }
        self.assertLessEqual(packages, CONFIG_CONFORMANCE_PACKAGES)
        self.assertIn("registry-session", packages)
        self.assertIn("registry-platform-config", CONFIG_CONFORMANCE_PACKAGES)
        schemas = {
            entry.path for row in gate.ROWS for entry in row.hand_schemas
        } | {
            row.runtime_schema
            for row in gate.ROWS
            if isinstance(row.runtime_schema, str)
        }
        for path in sorted(schemas):
            with self.subTest(path=path):
                self.assertTrue(
                    classify(self.workspace, (path,))["config_conformance"]
                )
        digest_tests = {
            row.digest_mismatch.path for row in gate.ROWS
            if isinstance(row.digest_mismatch, gate.TestRef)
        }
        for path in sorted(digest_tests):
            with self.subTest(path=path):
                self.assertTrue(
                    classify(self.workspace, (path,))["config_conformance"]
                )

    def test_config_conformance_corpus_inputs_select_the_conformance_gate_by_name(
        self,
    ) -> None:
        """The corpus, its harness, and its runner select the gate by name,
        not only through the platform packages a products/platform path seeds."""
        paths = [
            path.as_posix()
            for path in sorted(Path("products/platform/conformance").rglob("*"))
            if path.is_file()
        ] + [
            "products/platform/scripts/run-config-conformance.py",
            "products/platform/scripts/run-config-conformance.sh",
            "products/platform/scripts/test_run_config_conformance.py",
            "products/platform/scripts/test_check_config_conformance.py",
        ]
        self.assertIn("products/platform/conformance/yaml/formats.yaml", paths)
        self.assertIn("products/platform/conformance/yaml/expected-failures.yaml", paths)
        for path in paths:
            with self.subTest(path=path):
                self.assertTrue(matches(path, *CONFIG_CONFORMANCE_INPUTS))
                self.assertTrue(
                    classify(self.workspace, (path,))["config_conformance"]
                )

    def test_config_check_packages_build_the_programs_the_corpus_runs(self) -> None:
        """The corpus runner executes the registered check command of every
        format it reaches, the commands its harness prepares with, and the
        init commands its harness starts projects with. The packages whose
        binaries those are: the job builds them, and a change to any of them,
        or to anything they link, runs the job."""
        runner = config_conformance_runner()
        reached, _ = runner.partition_formats(
            runner.load_registry(Path(runner.REGISTRY))
        )
        harness = runner.load_harness(Path(runner.CORPUS) / "formats.yaml")
        commands = [str(fmt.check) for fmt in reached] + [
            command for entry in harness.values() for command in entry.get("prepare", ())
        ] + [entry["init"]["command"] for entry in harness.values() if "init" in entry]
        programs = {shlex.split(command)[0] for command in commands}
        binaries = {
            target["name"]: package["name"]
            for package in self.metadata["packages"] + self.flow_packages
            for target in package["targets"]
            if "bin" in target["kind"]
        }
        self.assertIn("messagingctl", programs)
        self.assertIn("registry-render", programs)
        self.assertLessEqual(programs, set(binaries))
        flow_checks = {pkg["name"] for pkg in self.flow_packages}
        self.assertEqual(
            {binaries[program] for program in programs}, CONFIG_CHECK_PACKAGES | flow_checks
        )
        steps = {
            step.get("name"): step
            for step in self.workflow_jobs["config-conformance"]["steps"]
        }
        build = steps["Build configuration check commands"]["run"].split()
        flow_build = steps["Build Flow configuration check commands"]["run"].split()
        self.assertEqual(
            flow_build,
            ["cargo", "build", "--locked", "--manifest-path", self.flow_manifest,
             "--workspace", "--bins", "--target-dir", "target"],
        )
        launcher = steps["Build the launcher check command"]["run"].split()
        self.assertEqual(launcher, "cargo build --locked -p registry-rstack".split())
        self.assertEqual(
            {build[index + 1] for index, word in enumerate(build) if word == "-p"}
            | {"registry-rstack"},
            CONFIG_CHECK_PACKAGES,
        )
        # Cargo's root metadata cannot propagate changes across the workspace
        # boundary. Check the worker and host and their local dependencies too.
        flow_inputs = {
            dep["name"]
            for pkg in self.flow_packages
            for dep in pkg["dependencies"]
            if dep.get("path") and dep["kind"] != "dev"
        }
        roots = self.workspace.roots | {
            pkg["name"]: Path(pkg["manifest_path"]).parent.relative_to(
                self.metadata["workspace_root"]
            ).as_posix()
            for pkg in self.flow_packages
        }
        for package in sorted(CONFIG_CHECK_PACKAGES | flow_checks | flow_inputs):
            source = "main.rs" if package in CONFIG_CHECK_PACKAGES | flow_checks else "lib.rs"
            path = f"{roots[package]}/src/{source}"
            with self.subTest(path=path):
                self.assertTrue(
                    classify(self.workspace, (path,))["config_conformance"]
                )

    def test_every_config_conformance_staged_project_is_routed(self) -> None:
        """The corpus runner stages a copy of each reached example's directory,
        or of the project and copies its harness names, so a change anywhere in
        one can change a result."""
        runner = config_conformance_runner()
        reached, _ = runner.partition_formats(
            runner.load_registry(Path(runner.REGISTRY))
        )
        harness = runner.load_harness(Path(runner.CORPUS) / "formats.yaml")
        sources = {
            entry.get("project", Path(str(fmt.example)).parent.as_posix())
            for fmt in reached
            for entry in (harness.get(fmt.id, {}),)
        } | {
            copy["from"]
            for entry in harness.values()
            for copy in (entry.get("copies") or {}).values()
        }
        self.assertIn("products/evidence/examples/standalone", sources)
        self.assertIn("products/platform/conformance/projects/breg-project", sources)
        self.assertIn("products/platform/conformance/projects/breg", sources)
        for source in sorted(sources):
            path = source if Path(source).is_file() else f"{source}/conformance-probe.yaml"
            with self.subTest(path=path):
                self.assertTrue(
                    classify(self.workspace, (path,))["config_conformance"]
                )

    def test_final_aggregate_refuses_a_selected_integration_job_that_skipped(
        self,
    ) -> None:
        # Review skips the heavy integration tier by design, so a skip passes
        # only where the classifier did not select the job; in the merge
        # queue a selected job has to succeed.
        final_job = self.workflow_jobs["ci-result"]
        run = final_job["steps"][0]["run"]
        script = run.removeprefix("python3 - <<'PY'\n").rsplit("\nPY", 1)[0]
        needs = self.normalized_needs(final_job)
        heavy = {
            "breg-contracts": "breg_contracts",
            "client-bindings": "client_bindings",
            "casework-postgres": "casework_postgres",
            "scheduling-postgres": "scheduling_postgres",
            "messaging-postgres": "messaging_postgres",
            "documents-postgres": "documents_postgres",
            "evidence-doctor": "evidence_doctor",
            "adapter-contracts": "adapter_contracts",
            "evidence-tutorials": "evidence_tutorial",
            "tutorial-runner": "tutorial_runner",
            "breg-tutorial": "breg_tutorial",
            "casework-tutorial": "casework_tutorial",
            "casework-development": "casework_tutorial",
            "breg-evidence-composition": "breg_evidence_composition",
            "journey-binaries": "journey_binaries",
            "acceptance-journeys": "acceptance_journeys",
            "adapter-openbao": "adapter_openbao",
            "session-gateway": "session_gateway",
            "deployment": "deployment",
            "reference-host-smoke": "reference_host_smoke",
            "chart-cluster": "chart_cluster",
            "service-previews": "service_previews",
            "typescript-clients": "typescript_clients",
            "rust-policy": "rust_policy",
            "breg-postgres-18": "breg_postgres_18",
        }

        def status(job: str, selected: str, result: str) -> int:
            results = {name: {"result": "success"} for name in needs}
            results["changes"]["outputs"] = self.routing_outputs(**{heavy[job]: selected})
            results[job]["result"] = result
            return subprocess.run(
                (sys.executable, "-c", script),
                env=self.aggregate_env("CI_JOB_RESULTS", results),
                check=False,
                capture_output=True,
                text=True,
            ).returncode

        for job in heavy:
            for selected, result, expected in (
                ("false", "skipped", 0),
                ("true", "success", 0),
                ("true", "skipped", 1),
                ("true", "failure", 1),
                ("false", "failure", 1),
            ):
                with self.subTest(job=job, selected=selected, result=result):
                    self.assertEqual(expected, status(job, selected, result))

    def test_shards_cover_every_workspace_package_once(self) -> None:
        assigned = [package for packages in SHARDS.values() for package in packages]
        self.assertCountEqual(assigned, self.workspace.package_names)
        self.assertEqual(len(assigned), len(set(assigned)))

    def test_rust_jobs_run_every_part_of_every_shard_once(self) -> None:
        jobs = [part for parts in RUST_TEST_JOBS for part in parts]
        self.assertCountEqual(RUST_TEST_PARTS, jobs)
        for shard, packages in SHARDS.items():
            with self.subTest(shard=shard):
                parts = RUST_TEST_SPLITS.get(shard, {shard: RUST_TEST_PARTS.get(shard)})
                self.assertEqual(
                    set(packages),
                    {package for part in parts.values() for package in part.packages},
                )
        rows = rust_test_matrix(self.workspace.package_names)
        self.assertEqual([list(job) for job in RUST_TEST_JOBS], [row["shards"] for row in rows])

    def test_a_rust_job_runs_only_the_selected_packages(self) -> None:
        self.assertEqual([], rust_test_matrix(()))
        for package in sorted(self.workspace.package_names):
            with self.subTest(package=package):
                rows = rust_test_matrix((package,))
                expected = [name for job in RUST_TEST_JOBS for name in job if package in RUST_TEST_PARTS[name].packages]
                self.assertEqual(expected, [run["name"] for row in rows for run in row["runs"]])
                for row in rows:
                    self.assertEqual([package], row["packages"])
                    self.assertEqual(", ".join(row["shards"]), row["name"])
                    self.assertTrue(all(run["packages"] == [package] for run in row["runs"]))

    def test_split_shards_run_every_cargo_target_of_a_plain_test_run(self) -> None:
        ran: dict[str, list[str]] = {}
        for row in rust_test_matrix(self.workspace.package_names):
            for run in row["runs"]:
                for command in test_commands(run, False, self.metadata):
                    named = cargo_test_targets(command, self.metadata)
                    for package, targets in named.items():
                        ran.setdefault(package, []).extend(targets)
        for entry in self.metadata["packages"]:
            with self.subTest(package=entry["name"]):
                expected = plain_test_targets(entry, RUST_TEST_FEATURES.get(entry["name"], set()))
                self.assertCountEqual(expected, ran[entry["name"]])

    def test_one_build_runs_every_registry_breg_target_with_its_schema_tests(self) -> None:
        def run_of(packages: tuple[str, ...]) -> dict[str, Any]:
            (row,) = rust_test_matrix(packages)
            (run,) = row["runs"]
            return run

        # A command that names no target builds the library, each program and
        # each target whose features are on.
        features = "registry-breg/runtime,registry-breg/tooling,registry-breg/schema"
        for packages in (("registry-breg",), SHARDS["breg"]):
            with self.subTest(packages=packages):
                run = run_of(packages)
                self.assertEqual(([], []), (run["only"], run["skip"]))
                (command,) = test_commands(run, False, self.metadata)
                named = [word for package in sorted(packages) for word in ("-p", package)]
                self.assertEqual(
                    ["cargo", "test", "--locked", *named, "--features", features], command
                )
        # Cargo refuses a feature of a package that the command does not name.
        dependents = tuple(package for package in SHARDS["breg"] if package != "registry-breg")
        self.assertEqual([], run_of(dependents)["features"])
        for path in ("crates/registry-breg/src/lib.rs", "products/breg/README.md", "Cargo.lock"):
            for pull_request in (True, False):
                with self.subTest(path=path, pull_request=pull_request):
                    outputs = classify(self.workspace, (path,), pull_request=pull_request)
                    self.assertTrue(outputs["rust"])
                    owners = [
                        run["features"] for row in outputs["rust_matrix"]["include"]
                        for run in row["runs"] if "registry-breg" in run["packages"]
                    ]
                    self.assertEqual([features.split(",")], owners)

    def test_the_engine_tests_run_once_wherever_the_breg_lanes_do(self) -> None:
        # The lane runs what the Rust job runs for the package on its own.
        (step,) = (
            step for step in self.workflow_jobs["breg-contracts"]["steps"]
            if BREG_ENGINE_LANE in str(step.get("if"))
        )
        self.assertEqual(f"matrix.lane == '{BREG_ENGINE_LANE}'", step["if"])
        ((run,),) = (row["runs"] for row in rust_test_matrix(("registry-breg",)))
        self.assertEqual(test_commands(run, False, self.metadata), [shlex.split(step["run"])])
        self.assertNotIn(BREG_ENGINE_LANE, BREG_CONTRACTS_LANES)
        owners = set()
        paths = [f"crates/{package}/src/lib.rs" for package in sorted(self.workspace.package_names)]
        for path in (*paths, "products/registry-record/fixtures/cross-product/semantic-gold.json"):
            for pull_request in (True, False):
                with self.subTest(path=path, pull_request=pull_request):
                    outputs = classify(self.workspace, (path,), pull_request=pull_request)
                    lane = BREG_ENGINE_LANE in outputs["breg_contracts_lanes"]
                    if not outputs["breg_contracts"]:
                        self.assertFalse(lane)
                        continue
                    self.assertNotEqual(lane, "registry-breg" in outputs["rust_packages"])
                    owners.add(lane)
        self.assertEqual({True, False}, owners)

    def test_flow_worker_templates_and_installer_select_flow_and_cli_catalog(self) -> None:
        for path in (
            "crates/registry-flow/src/worker.rs",
            "crates/registry-flow/Cargo.lock",
            "crates/registry-flow-host/src/owner.rs",
            "products/flow/examples/permit/flow.yaml",
            "scripts/install-local.sh",
            "scripts/build_flow_local.py",
            "scripts/test_install_local.py",
        ):
            with self.subTest(path=path):
                shards = rust_shards(classify(self.workspace, (path,)))
                self.assertEqual(["developer-tools", "flow"], [row["name"] for row in shards])
                self.assertEqual(["registry-cli-docs"], shards[0]["packages"])
                self.assertCountEqual(SHARDS["flow"], shards[1]["packages"])

    def test_flow_worker_runs_for_its_root_workspace_dependencies(self) -> None:
        dependencies = {
            dep["name"]
            for package in self.flow_packages
            for dep in package["dependencies"]
            if dep.get("path") and dep["name"] in self.workspace.package_names
        }
        for package in sorted(dependencies | {"registry-casework-client-py"}):
            with self.subTest(package=package):
                path = f"{self.workspace.roots[package]}/src/lib.rs"
                outputs = classify(self.workspace, (path,), pull_request=True)
                shards = {row["name"] for row in rust_shards(outputs)}
                self.assertEqual(package in dependencies, "flow" in shards)

    def test_long_shards_start_first_in_broad_and_sparse_matrices(self) -> None:
        for name, paths, expected_shards in (
            ("broad", (".github/workflows/ci.yml",), set(SHARDS)),
            (
                "sparse",
                ("crates/registry-evidence/src/source.rs",),
                {"casework", "developer-tools", "discovery", "evidence", "flow"},
            ),
        ):
            with self.subTest(selection=name):
                outputs = classify(self.workspace, paths)
                rows = outputs["rust_matrix"]["include"]
                self.assertGreater(len(rows), 1)
                order = [
                    next(index for index, job in enumerate(RUST_TEST_JOBS) if row["shards"][0] in job)
                    for row in rows
                ]
                self.assertEqual(sorted(set(order)), order)
                first = [
                    job[0] for job in RUST_TEST_JOBS[:4]
                    if any(row["shards"][0] == job[0] for row in rows)
                ]
                self.assertEqual(first, [row["shards"][0] for row in rows[:len(first)]])
                self.assertEqual(expected_shards, {row["name"] for row in rust_shards(outputs)})

    def test_evidence_shard_can_select_the_cli_without_the_runtime(self) -> None:
        for path, package in (
            ("crates/registry-evidencectl/tests/fixtures.rs", "registry-evidencectl"),
            ("crates/registry-evidence-oid4vci/src/main.rs", "registry-evidence-oid4vci"),
        ):
            with self.subTest(path=path):
                outputs = classify(self.workspace, (path,), pull_request=True)
                evidence = [
                    row for row in rust_shards(outputs)
                    if row["name"] == "evidence"
                ]
                self.assertEqual(
                    [{"name": "evidence", "packages": [package], "all_features": False}],
                    evidence,
                )

    def test_discovery_product_material_selects_the_complete_product_gate(self) -> None:
        outputs = classify(
            self.workspace,
            ("products/discovery/contracts/security-invariant-matrix.yaml",),
        )
        for package in SHARDS["discovery"]:
            self.assertIn(package, outputs["rust_packages"])
        # The product contract governs the shared provider-publication profile,
        # so its reverse-dependency closure must exercise the Evidence publisher
        # and its owning tooling as well as the Discovery crates themselves.
        self.assertIn("registry-evidence", outputs["rust_packages"])
        self.assertTrue(outputs["discovery_contracts"])
        self.assertEqual(
            {entry["name"] for entry in rust_shards(outputs)},
            {
                "casework",
                "developer-tools",
                "discovery",
                "evidence",
                "flow",
                "stack-client",
            },
        )

    def test_discovery_profile_changes_select_reverse_dependents_and_contracts(self) -> None:
        outputs = classify(
            self.workspace,
            ("crates/registry-discovery-profile/src/lib.rs",),
        )
        self.assertIn("registry-discovery-profile", outputs["rust_packages"])
        self.assertIn("registry-discovery", outputs["rust_packages"])
        self.assertIn("registry-discoveryctl", outputs["rust_packages"])
        self.assertTrue(outputs["discovery_contracts"])

    def test_every_provider_publication_implementation_path_selects_discovery_contracts(
        self,
    ) -> None:
        self.assertEqual(
            set(DISCOVERY_PROVIDER_IMPLEMENTATION_INPUTS),
            {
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
            },
        )
        for path in DISCOVERY_PROVIDER_IMPLEMENTATION_INPUTS:
            with self.subTest(path=path):
                self.assertTrue(Path(path).is_file())
                self.assertTrue(classify(self.workspace, (path,))["discovery_contracts"])

    def test_every_provider_publication_product_input_selects_discovery_contracts(
        self,
    ) -> None:
        product_patterns = set(DISCOVERY_PROVIDER_INPUTS).difference(
            DISCOVERY_PROVIDER_IMPLEMENTATION_INPUTS
        )
        self.assertTrue(product_patterns)
        for pattern in product_patterns:
            matches = sorted(Path().glob(pattern))
            with self.subTest(pattern=pattern):
                self.assertTrue(matches, f"provider input pattern matches nothing: {pattern}")
            for path in matches:
                with self.subTest(pattern=pattern, path=path):
                    self.assertTrue(
                        classify(self.workspace, (path.as_posix(),))[
                            "discovery_contracts"
                        ]
                    )

    def test_every_discovery_tutorial_input_replays_the_product_gate(self) -> None:
        for path in DISCOVERY_TUTORIAL_INPUTS:
            if path.endswith("/**"):
                continue
            with self.subTest(path=path):
                self.assertTrue(Path(path).is_file())
                self.assertTrue(classify(self.workspace, (path,))["discovery_contracts"])

    def test_discovery_tutorial_routing(self) -> None:
        infrastructure = (
            "docs/site/scripts/run-tutorial.mjs",
            "docs/site/scripts/tutorial-runner/toolsets.mjs",
            "docs/site/src/content/docs/tutorials/publish-and-consume-discovery-index.mdx",
            "docs/site/package.json",
            "products/discovery/tutorial/publication_server.py",
            "products/discovery/tutorial/project/origins.yaml",
            "products/discovery/fixtures/descriptions/evidence.jsonld",
        )
        for path in infrastructure:
            with self.subTest(path=path):
                self.assertTrue(
                    classify(self.workspace, (path,))["discovery_contracts"]
                )

    def test_discovery_tutorial_inputs_cover_every_replayed_tutorial(self) -> None:
        slugs = replayed_tutorial_pages("discovery")
        self.assertIn("tutorials/publish-and-consume-discovery-index", slugs)
        for slug in slugs:
            with self.subTest(slug=slug):
                page = f"docs/site/src/content/docs/{slug}.mdx"
                self.assertTrue(
                    any(
                        fnmatch.fnmatchcase(page, pattern)
                        for pattern in DISCOVERY_TUTORIAL_INPUTS
                    )
                )

    def test_every_identifier_source_selects_the_catalog_gate(self) -> None:
        for pattern in IDENTIFIER_CATALOG_INPUTS:
            sample = pattern.replace("**", "sample").replace("*", "sample")
            with self.subTest(pattern=pattern):
                self.assertTrue(classify(self.workspace, (sample,))["identifiers"])

    def test_registry_record_cross_product_inputs_select_the_breg_gate(self) -> None:
        for path in (
            "products/registry-record/profile/registry-record-v1.md",
            "products/registry-record/schema/registry-record-v1.schema.json",
            "products/registry-record/context/registry-record-v1.jsonld",
            "products/registry-record/fixtures/cross-product/semantic-gold.json",
        ):
            with self.subTest(path=path):
                outputs = classify(self.workspace, (path,))
                self.assertTrue(outputs["identifiers"])
                self.assertTrue(outputs["breg_contracts"])
                self.assertFalse(outputs["rust"])
                self.assertEqual([], rust_shards(outputs))

    def test_cross_product_registry_record_patterns_are_narrow_and_live(self) -> None:
        self.assertEqual(
            REGISTRY_RECORD_CROSS_PRODUCT_INPUTS,
            (
                "products/registry-record/schema/**",
                "products/registry-record/context/**",
                "products/registry-record/profile/**",
                "products/registry-record/fixtures/cross-product/**",
            ),
        )
        for pattern in REGISTRY_RECORD_CROSS_PRODUCT_INPUTS:
            with self.subTest(pattern=pattern):
                self.assertTrue(list(Path().glob(pattern)))

    def test_registry_record_tooling_and_ordinary_fixtures_stay_profile_only(
        self,
    ) -> None:
        for path in (
            "products/registry-record/fixtures/positive/single.json",
            "products/registry-record/scripts/test_contract.py",
        ):
            with self.subTest(path=path):
                outputs = classify(self.workspace, (path,))
                self.assertTrue(outputs["identifiers"])
                self.assertFalse(outputs["rust"])

    def test_identifier_exporters_and_indirect_inputs_select_the_catalog_gate(
        self,
    ) -> None:
        for path in (
            "crates/registry-evidence/examples/problem-catalog.rs",
            "crates/registry-evidence/src/problem.rs",
            "crates/registry-scheduling-core/examples/problem-catalog.rs",
            "crates/registry-breg/src/schema.rs",
            "crates/registry-manifest-core/src/lib.rs",
        ):
            with self.subTest(path=path):
                self.assertTrue(classify(self.workspace, (path,))["identifiers"])

    def test_ci_always_checks_repository_identifier_reference_closure(self) -> None:
        workflow = Path(".github/workflows/ci.yml").read_text(encoding="utf-8")
        self.assertIn(
            "products/identifiers/scripts/generate.py --check-references",
            workflow,
        )
        self.assertIn("products/registry-record/scripts/check.sh", workflow)

    def test_identifier_tooling_does_not_force_the_rust_matrix(self) -> None:
        outputs = classify(
            self.workspace,
            ("products/identifiers/scripts/generate.py",),
        )
        self.assertTrue(outputs["identifiers"])
        self.assertFalse(outputs["rust"])

    def test_casework_product_and_core_select_the_checkpoint_crates(self) -> None:
        product = classify(self.workspace, ("products/casework/README.md",))
        self.assertEqual(set(product["rust_packages"]) & CASEWORK_PACKAGES, set(CASEWORK_PACKAGES))
        selected = {row["name"] for row in rust_shards(product)}
        self.assertIn("casework", selected)
        self.assertTrue(product["casework_postgres"])
        core = classify(self.workspace, ("crates/registry-casework-core/src/adapter.rs",))
        shared_review_packages = {"registry-review-client", "registry-review-protocol"}
        self.assertLessEqual(
            CASEWORK_PACKAGES - shared_review_packages,
            set(core["rust_packages"]),
        )
        self.assertTrue(core["casework_postgres"])
        python = classify(
            self.workspace,
            ("crates/registry-casework-client-py/src/lib.rs",),
        )
        self.assertIn("registry-casework-client-py", python["rust_packages"])
        self.assertTrue(python["casework_postgres"])

    def test_messaging_product_and_core_select_the_checkpoint_crates(self) -> None:
        product = classify(self.workspace, ("products/messaging/README.md",))
        self.assertLessEqual(set(MESSAGING_PACKAGES), set(product["rust_packages"]))
        selected = {row["name"] for row in rust_shards(product)}
        self.assertIn("messaging", selected)
        self.assertTrue(product["messaging_contracts"])
        self.assertTrue(product["messaging_postgres"])
        core = classify(self.workspace, ("crates/registry-messaging-core/src/access.rs",))
        self.assertLessEqual(set(MESSAGING_PACKAGES), set(core["rust_packages"]))
        self.assertTrue(core["messaging_contracts"])
        self.assertTrue(core["messaging_postgres"])
        unrelated = classify(self.workspace, ("crates/registry-scheduling/src/lib.rs",))
        self.assertFalse(unrelated["messaging_contracts"])
        self.assertFalse(unrelated["messaging_postgres"])

    def test_rstack_dev_change_runs_the_native_messaging_role_check(self) -> None:
        # The check is an ignored registry-rstack-dev test that needs the
        # messagingctl the Messaging PostgreSQL job already builds. messagingctl
        # links registry-rstack-dev, so a change on either side selects that job.
        for path in (
            "crates/registry-rstack-dev/src/dev_facts.rs",
            "products/messaging/scripts/check-role-assignment.sh",
        ):
            with self.subTest(path=path):
                outputs = classify(self.workspace, (path,), pull_request=True)
                self.assertTrue(outputs["messaging_postgres"])
        unrelated = classify(
            self.workspace, ("crates/registry-scheduling/src/lib.rs",), pull_request=True
        )
        self.assertFalse(unrelated["messaging_postgres"])

    def test_messaging_role_check_runs_on_the_built_messagingctl(self) -> None:
        script = "products/messaging/scripts/check-role-assignment.sh"
        steps = self.workflow_jobs["messaging-postgres"]["steps"]
        runs = [str(step.get("run", "")) for step in steps]
        carriers = [index for index, run in enumerate(runs) if script in run]
        self.assertEqual(1, len(carriers))
        step = steps[carriers[0]]
        self.assertEqual(script, step["run"])
        self.assertNotIn("if", step)
        self.assertNotIn("continue-on-error", step)
        self.assertEqual(
            "${{ github.workspace }}/target/debug/messagingctl",
            step["env"]["MESSAGINGCTL_BIN"],
        )
        builds = [
            index
            for index, run in enumerate(runs)
            if run.startswith("cargo build") and "-p registry-messagingctl" in run
        ]
        self.assertTrue(builds and builds[0] < carriers[0])
        self_test = "products/messaging/scripts/test-check-role-assignment.sh"
        self.assertIn(
            self_test,
            [
                str(step.get("run", ""))
                for step in self.workflow_jobs["messaging-contracts"]["steps"]
            ],
        )

    def test_document_store_product_and_core_select_its_own_gates(self) -> None:
        for path in (
            "products/documents/README.md",
            "crates/registry-documents-core/src/project.rs",
            "crates/registry-documents/src/http.rs",
        ):
            with self.subTest(path=path):
                outputs = classify(self.workspace, (path,))
                self.assertIn(
                    "documents",
                    {row["name"] for row in rust_shards(outputs)},
                )
                self.assertTrue(outputs["documents_contracts"])
                self.assertTrue(outputs["documents_postgres"])
                self.assertFalse(outputs["messaging_postgres"])
        product = classify(self.workspace, ("products/documents/README.md",))
        self.assertLessEqual(set(DOCUMENTS_PACKAGES), set(product["rust_packages"]))
        unrelated = classify(self.workspace, ("crates/registry-messaging/src/lib.rs",))
        self.assertFalse(unrelated["documents_contracts"])
        self.assertFalse(unrelated["documents_postgres"])

    def test_adapter_crates_and_product_select_its_shard(self) -> None:
        for path in (
            "products/adapter/scripts/camel-port-table.yaml",
            "crates/registry-adapter-core/src/lib.rs",
            "crates/registry-adapter-engine/src/lib.rs",
            "crates/registry-adapter/src/lib.rs",
            "crates/registry-adapter-job/src/pass.rs",
            "crates/registry-adapterctl/src/main.rs",
            "crates/registry-payment-mifos-connector/src/lib.rs",
        ):
            with self.subTest(path=path):
                outputs = classify(self.workspace, (path,))
                self.assertIn(
                    "adapter",
                    {row["name"] for row in rust_shards(outputs)},
                )
                self.assertTrue(outputs["adapter_contracts"])
        product = classify(self.workspace, ("products/adapter/scripts/camel-port-table.yaml",))
        self.assertLessEqual(set(ADAPTER_PACKAGES), set(product["rust_packages"]))
        unrelated = classify(self.workspace, ("crates/registry-documents/src/lib.rs",))
        self.assertNotIn(
            "adapter",
            {row["name"] for row in rust_shards(unrelated)},
        )
        self.assertFalse(unrelated["adapter_contracts"])

    def test_evidence_runtime_and_ctl_changes_select_real_child_doctor(self) -> None:
        for package in ("registry-evidence", "registry-evidencectl"):
            with self.subTest(package=package):
                outputs = classify(
                    self.workspace, (f"crates/{package}/src/lib.rs",), pull_request=True
                )
                self.assertTrue(outputs["evidence_doctor"])
        self.assertFalse(
            classify(self.workspace, ("docs/site/README.md",), pull_request=True)[
                "evidence_doctor"
            ]
        )

    def test_shared_adapter_engine_selects_evidence_consumers(self) -> None:
        outputs = classify(
            self.workspace,
            ("crates/registry-adapter-engine/src/evidence.rs",),
            pull_request=True,
        )
        self.assertIn("registry-evidence", outputs["rust_packages"])
        self.assertIn(
            "evidence", {row["name"] for row in rust_shards(outputs)}
        )
        self.assertTrue(outputs["evidence_contracts"])
        self.assertTrue(outputs["evidence_postgres"])
        self.assertTrue(outputs["adapter_contracts"])

    def test_shared_transform_selects_offline_and_embedded_consumers(self) -> None:
        outputs = classify(
            self.workspace, ("crates/registry-adapter-transform/src/lib.rs",), pull_request=True
        )
        selected = {
            package for row in rust_shards(outputs) for package in row["packages"]
        }
        self.assertLessEqual(
            {
                "registry-adapter-transform",
                "registry-transform",
                "registry-adapter-core",
                "registry-adapter-engine",
                "registry-adapter-job",
                "registry-adapter",
                "registry-adapterctl",
                "registry-breg",
                "registry-evidence",
                "registry-evidencectl",
            },
            selected,
        )
        for gate in ("adapter_contracts", "breg_contracts", "evidence_contracts"):
            self.assertTrue(outputs[gate], gate)

    def test_standalone_transform_selects_its_own_tests_and_cli_reference(self) -> None:
        outputs = classify(
            self.workspace, ("crates/registry-transform/src/main.rs",), pull_request=True
        )
        self.assertEqual(outputs["rust_packages"], ["registry-cli-docs", "registry-transform"])
        self.assertEqual(
            {row["name"]: row["packages"] for row in rust_shards(outputs)},
            {"adapter": ["registry-transform"], "developer-tools": ["registry-cli-docs"]},
        )
        self.assertTrue(outputs["adapter_contracts"])
        self.assertFalse(outputs["breg_contracts"])
        self.assertFalse(outputs["evidence_contracts"])

    def test_payment_components_select_their_tests_and_consumers(self) -> None:
        for package in (
            "registry-payment-protocol",
            "registry-payment-client",
            "registry-payment-simulator-connector",
        ):
            with self.subTest(package=package):
                outputs = classify(self.workspace, (f"crates/{package}/src/lib.rs",))
                selected = {
                    name
                    for row in rust_shards(outputs)
                    for name in row["packages"]
                }
                self.assertIn(package, selected)
                if package != "registry-payment-client":
                    self.assertTrue(outputs["adapter_contracts"])
                if package != "registry-payment-simulator-connector":
                    self.assertTrue(outputs["coordinator"])

    def test_adapter_contract_job_runs_the_facade_recovery_runner(self) -> None:
        job = self.workflow_jobs["adapter-contracts"]
        self.assertFalse(job["strategy"]["fail-fast"])
        self.assertCountEqual(job["strategy"]["matrix"]["lane"], ["contracts", "ingestion", "connectors"])
        steps = job["steps"]
        check = next(step for step in steps if step.get("run") == "products/adapter/scripts/check-contracts.sh")
        self.assertNotIn("if", check)
        self.assertEqual(check["env"]["ADAPTER_CONTRACTS_LANE"], "${{ matrix.lane }}")
        self.assertEqual(check["env"]["ADAPTER_CONTRACTS_CLEAN_BETWEEN_LANES"], "1")
        runner = next(
            step
            for step in steps
            if step.get("name") == "Registry Adapter facade recovery runner"
        )
        self.assertEqual(
            runner["run"],
            "products/adapter/scripts/test-facade-recovery-runner.sh",
        )
        self.assertEqual("matrix.lane == 'contracts'", runner["if"])

    def test_adapter_contract_job_is_the_same_in_every_tier(self) -> None:
        # The OpenBao Transit proof has its own job, so the contract job runs
        # the same steps in review and in the merge queue.
        job = self.workflow_jobs["adapter-contracts"]
        self.assertNotIn("github.event", json.dumps(job))
        self.assertNotIn("ADAPTER_TEST_OPENBAO_TRANSIT", json.dumps(job))
        runs = [step.get("run", "") for step in job["steps"]]
        self.assertNotIn("products/adapter/scripts/test-payments-openbao.sh", runs)

    def test_adapter_openbao_job_runs_the_transit_proof(self) -> None:
        job = self.workflow_jobs["adapter-openbao"]
        transit = next(
            step
            for step in job["steps"]
            if step.get("run") == "products/adapter/scripts/test-payments-openbao.sh"
        )
        self.assertEqual(
            {
                "CARGO_TARGET_DIR": "${{ github.workspace }}/target",
                "OPENBAO_PULL": "true",
            },
            transit["env"],
        )

    def test_adapter_postgres_suites_run_in_parallel_jobs(self) -> None:
        # Each suite owns its disposable PostgreSQL and its build, so the two
        # run side by side instead of serially in one job.
        for job, script in (
            ("adapter-job-postgres", 'products/adapter/scripts/test-job-postgres.sh "--${{ matrix.part }}"'),
            ("adapter-live-postgres", "products/adapter/scripts/test-postgres.sh"),
        ):
            with self.subTest(job=job):
                scripts = {
                    step["run"]: step["env"]["CARGO_TARGET_DIR"]
                    for step in self.workflow_jobs[job]["steps"]
                    if step.get("run", "").startswith("products/adapter/scripts/")
                }
                self.assertEqual({script: "${{ github.workspace }}/target"}, scripts)

    def test_adapter_contract_job_leaves_the_postgres_suites_to_their_job(
        self,
    ) -> None:
        runs = [
            step.get("run", "")
            for step in self.workflow_jobs["adapter-contracts"]["steps"]
        ]
        self.assertFalse(any("products/adapter/scripts/test-job-postgres.sh" in run for run in runs))
        self.assertNotIn("products/adapter/scripts/test-postgres.sh", runs)

    def test_adapter_job_postgres_job_runs_the_ingestion_postgres_suite(self) -> None:
        steps = self.workflow_jobs["adapter-job-postgres"]["steps"]
        postgres = next(
            step
            for step in steps
            if step.get("name") == "Registry Adapter ingestion-job PostgreSQL recovery"
        )
        self.assertEqual(
            postgres["run"],
            'products/adapter/scripts/test-job-postgres.sh "--${{ matrix.part }}"',
        )
        self.assertNotIn("if", postgres)
        strategy = self.workflow_jobs["adapter-job-postgres"]["strategy"]
        self.assertEqual({"fail-fast": False, "matrix": {"part": ["hosts", "native"]}}, strategy)
        self.assertEqual(
            postgres["env"]["CARGO_TARGET_DIR"],
            "${{ github.workspace }}/target",
        )

    def test_native_adapter_and_payment_jobs_run_real_suites(self) -> None:
        boundary = self.workflow_jobs["adapter-native-boundaries"]
        payment = self.workflow_jobs["adapter-native-payment"]
        for path in (
            "products/adapter/scripts/test-source-tls-tunnel.py",
            "products/platform/scripts/test-rstack-dev.py",
            "crates/registry-mcp/tests/native_adapter.rs",
            "crates/registry-adapter-core/src/lib.rs",
            "crates/registry-adapter-engine/src/lib.rs",
        ):
            with self.subTest(path=path):
                selected = classify(self.workspace, (path,))
                self.assertTrue(selected["adapter_native_boundaries"])
        for path in (
            "products/adapter/scripts/test-payment-native.mjs",
            "products/breg/examples/payment-fee-issuance/run-native.sh",
            "products/breg/scripts/test-postgres-tls.sh",
            "products/coordinator/examples/payment-collections/workflow.yaml",
            "tools/payment-simulator/src/payment_simulator/api.py",
        ):
            with self.subTest(path=path):
                selected = classify(self.workspace, (path,))
                self.assertTrue(selected["adapter_native_payment"])
        unrelated = classify(self.workspace, ("docs/site/src/content/docs/index.mdx",))
        self.assertFalse(unrelated["adapter_native_boundaries"])
        self.assertFalse(unrelated["adapter_native_payment"])
        combined = "\n".join(
            step.get("run", "")
            for job in (boundary, payment)
            for step in job["steps"]
        )
        for command in (
            "--test native_adapter",
            "test-source-tls-tunnel.py",
            "--production-checks adapter",
        ):
            self.assertIn(command, combined)
        self.assertIn(
            "products/adapter/scripts/test-payment-native-ci.sh", combined
        )
        setup_node = next(
            step for step in payment["steps"]
            if step.get("name") == "Setup Node"
        )
        self.assertNotIn("cache", setup_node.get("with", {}))
        payment_runner = Path(
            "products/adapter/scripts/test-payment-native-ci.sh"
        ).read_text(encoding="utf-8")
        self.assertIn("test-payment-native.mjs", payment_runner)
        # The native runner's non-recursive mkdir must own a fresh state path.
        self.assertNotIn('mkdir -p "$run_root" "$acceptance_root"', payment_runner)
        self.assertIn('--state-dir "$acceptance_root"', payment_runner)
        self.assertIn('stop_fixture', payment_runner)
        self.assertIn('kill -0 "$breg_pid"', payment_runner)
        ci_result = self.workflow_jobs["ci-result"]
        self.assertIn("adapter-native-boundaries", self.normalized_needs(ci_result))
        self.assertIn("adapter-native-payment", self.normalized_needs(ci_result))

    def test_selected_native_skip_fails_both_aggregate_checks(self) -> None:
        for aggregate, variable in (
            ("rust-result", "RUST_JOB_RESULTS"),
            ("ci-result", "CI_JOB_RESULTS"),
        ):
            job = self.workflow_jobs[aggregate]
            run = job["steps"][0]["run"]
            script = run.removeprefix("python3 - <<'PY'\n").rsplit("\nPY", 1)[0]
            for skipped in ("adapter-native-boundaries", "adapter-native-payment"):
                with self.subTest(aggregate=aggregate, skipped=skipped):
                    results = {
                        name: {"result": "success"}
                        for name in self.normalized_needs(job)
                    }
                    results["changes"]["outputs"] = self.routing_outputs(
                        adapter_native_boundaries="true",
                        adapter_native_payment="true",
                    )
                    results[skipped]["result"] = "skipped"
                    completed = subprocess.run(
                        (sys.executable, "-c", script),
                        env=self.aggregate_env(variable, results),
                        check=False, capture_output=True, text=True,
                    )
                    self.assertEqual(1, completed.returncode)

    def test_evidence_status_store_and_dependencies_select_the_postgres_job(
        self,
    ) -> None:
        for path in (
            "products/evidence/README.md",
            "crates/registry-evidence/src/status/ledger.rs",
            "crates/registry-evidence-oid4vci/src/storage/postgres.rs",
            # Both crates depend on the verifier, so its status codec reaches
            # the job through the affected closure.
            "crates/registry-evidence-verifier/src/status_list.rs",
        ):
            with self.subTest(path=path):
                outputs = classify(self.workspace, (path,), pull_request=True)
                self.assertTrue(outputs["evidence_postgres"])
                self.assertTrue(outputs["evidence_contracts"])
                self.assertFalse(outputs["documents_postgres"])
        for path in (
            "crates/registry-evidencectl/src/main.rs",
            "crates/registry-messaging/src/lib.rs",
        ):
            with self.subTest(path=path):
                self.assertFalse(classify(self.workspace, (path,))["evidence_postgres"])

    def test_registry_render_selects_the_document_store_postgres_journey(self) -> None:
        """The journey suite drives the real registry-render binary."""
        outputs = classify(self.workspace, ("crates/registry-render/src/main.rs",))
        self.assertTrue(outputs["documents_postgres"])
        self.assertFalse(outputs["documents_contracts"])

    def test_service_runtime_is_checked_as_a_serving_binary(self) -> None:
        outputs = classify(self.workspace, ("crates/registry-service-runtime/src/main.rs",))
        for path in (
            "crates/registry-service-runtime/src/main.rs",
            "release/docker/Dockerfile.registry-service-runtime",
            "release/scripts/install-runtime-packages.sh",
        ):
            with self.subTest(path=path):
                self.assertTrue(classify(self.workspace, (path,))["reference_host_smoke"])
        self.assertIn("registry-service-runtime", outputs["rust_packages"])
        self.assertTrue(any(
            "registry-service-runtime" in item["packages"] for item in rust_shards(outputs)
        ))

    def test_the_shared_process_host_is_checked_as_a_serving_binary(self) -> None:
        for path in (
            "crates/registry-compact/src/main.rs",
            "crates/registry-compact/Cargo.toml",
            "release/docker/Dockerfile.registry-compact",
        ):
            with self.subTest(path=path):
                outputs = classify(self.workspace, (path,), pull_request=True)
                self.assertTrue(outputs["reference_host_smoke"])
                self.assertTrue(outputs["ci_binaries"])

    def test_serving_image_probes_select_their_tests(self) -> None:
        for path in ("prototypes/compact/production_image.py", "prototypes/compact/uv.lock"):
            with self.subTest(path=path):
                self.assertTrue(classify(self.workspace, (path,))["release_tool"])

    def test_coordinator_selects_its_runtime_consumers_and_postgres_proof(self) -> None:
        consumers = [
            "registry-cli-docs",
            "registry-compact",
            "registry-coordinator",
            "registry-rstack",
            "registry-service-runtime",
        ]
        for path in (
            "crates/registry-coordinator/src/worker.rs",
            "products/coordinator/examples/delayed-follow-up/workflow.yaml",
            "products/coordinator/scripts/test-postgres.sh",
        ):
            with self.subTest(path=path):
                outputs = classify(self.workspace, (path,))
                self.assertEqual(outputs["rust_packages"], consumers)
                self.assertTrue(outputs["coordinator"])
                self.assertFalse(outputs["messaging_postgres"])
                self.assertEqual(
                    rust_shards(outputs),
                    [
                        {
                            "name": "developer-tools",
                            "packages": [name for name in consumers if name != "registry-coordinator"],
                            "all_features": False,
                        },
                        {
                            "name": "coordinator",
                            "packages": ["registry-coordinator"],
                            "all_features": False,
                        },
                    ],
                )

        for dependency in (
            "registry-platform-dispatch",
            "registry-platform-testing",
            "registry-breg-client",
            "registry-casework-client",
            "registry-messaging-client",
            "registry-scheduling-client",
        ):
            with self.subTest(dependency=dependency):
                outputs = classify(self.workspace, (f"crates/{dependency}/src/lib.rs",))
                self.assertTrue(outputs["coordinator"])

    def test_coordinator_configuration_formats_run_the_existing_conformance_job(self) -> None:
        for path in (
            "products/coordinator/generated/project/project.schema.json",
            "products/coordinator/generated/runtime/runtime.schema.json",
            "products/coordinator/generated/fixture/fixture.schema.json",
            "products/coordinator/scripts/check-schemas.sh",
        ):
            with self.subTest(path=path):
                self.assertTrue(classify(self.workspace, (path,))["config_conformance"])
        steps = self.workflow_jobs["config-schemas"]["steps"]
        self.assertTrue(any(step.get("run") == "products/coordinator/scripts/check-schemas.sh" for step in steps))
        self.assertIn("registry-coordinator", CONFIG_CHECK_PACKAGES)

    def test_coordinator_postgres_proof_has_its_own_database_job(self) -> None:
        job = self.workflow_jobs["coordinator-postgres"]
        path = "products/coordinator/scripts/test-postgres.sh"
        self.assertCountEqual(["runtime", "office", "register", "events", "recovery"], job["strategy"]["matrix"]["part"])
        # The two halves of the suite run on two hosts, and nothing else runs it.
        halves = {step["if"]: step for step in job["steps"] if step.get("run", "").startswith(path)}
        self.assertEqual(
            {"matrix.part == 'runtime'": f"{path} --runtime", "matrix.part == 'recovery'": f"{path} --rest"},
            {condition: step["run"] for condition, step in halves.items()},
        )
        proof = halves["matrix.part == 'runtime'"]
        self.assertEqual(proof["env"], halves["matrix.part == 'recovery'"]["env"])
        # A Coordinator change pays only for its own suite, never Messaging's.
        self.assertNotIn("coordinator", self.workflow_jobs["messaging-postgres"]["if"])
        self.assertIn("COORDINATOR_TEST_DATABASE_URL", proof["env"])
        self.assertIn("COORDINATOR_MESSAGING_TEST_DATABASE_URL", proof["env"])
        self.assertIn("COORDINATOR_SCHEDULING_TEST_DATABASE_URL", proof["env"])
        database_urls = (
            proof["env"]["COORDINATOR_TEST_DATABASE_URL"],
            proof["env"]["COORDINATOR_MESSAGING_TEST_DATABASE_URL"],
            proof["env"]["COORDINATOR_SCHEDULING_TEST_DATABASE_URL"],
        )
        self.assertEqual(len(set(database_urls)), 3)
        database_preparation = "\n".join(
            step.get("run", "") for step in job["steps"]
        )
        self.assertTrue(database_urls[1].endswith("/coordinator_messaging"))
        self.assertIn("createdb coordinator_messaging", database_preparation)
        self.assertTrue(database_urls[2].endswith("/coordinator_scheduling"))
        self.assertIn("createdb coordinator_scheduling", database_preparation)
        script = Path("products/coordinator/scripts/test-postgres.sh").read_text()
        self.assertRegex(script, r"cargo test --locked -p registry-coordinator[^\n]*--lib")
        self.assertIn("--test messaging_integration", script)
        self.assertIn("--test process_restart", script)
        self.assertIn("--test worker_kill", script)
        self.assertIn("--test deployment_postgres", script)
        self.assertIn("cargo build --locked -p registry-messaging -p registry-messagingctl", script)

    def test_split_suites_keep_their_complete_command_inventory(self) -> None:
        # Each half skips only what the other half runs, and a run without an
        # option skips nothing. The halves may share only builds.
        for path, halves in (
            ("products/coordinator/scripts/test-postgres.sh", ("--runtime", "--rest")),
            ("products/adapter/scripts/test-job-postgres.sh", ("--hosts", "--native")),
        ):
            with self.subTest(script=path), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                script = root / path
                script.parent.mkdir(parents=True)
                script.write_text(Path(path).read_text())
                script.chmod(0o755)
                tools, home, log = root / "tools", root / "home/.cargo/bin", root / "log"
                tools.mkdir()
                home.mkdir(parents=True)
                recorder = '#!/bin/bash\nif [[ "$1" == metadata ]]; then echo \'{"target_directory": "/t"}\'; exit; fi\n'
                recorder += 'printf \'%s\\n\' "${0##*/} $*" >>"$COMMAND_LOG"\n'
                recorder += 'printf \'%s\\n\' "${!COORDINATOR_*}|$*" >>"$COMMAND_LOG.environment"\n'
                (tools / "docker").write_text("#!/bin/bash\n")
                # The shell's own python3 reads the metadata; it runs a script only for the native suite.
                (tools / "python3").write_text(
                    f'#!/bin/bash\n[[ "$1" == -c ]] && exec {shlex.quote(sys.executable)} "$@"\n' + recorder.split("\n", 1)[1]
                )
                tls = script.parent / "test-postgres-source-tls.sh"
                for file in (tools / "cargo", home / "cargo", tls):
                    file.write_text(recorder)
                for file in (*tools.iterdir(), home / "cargo", tls):
                    file.chmod(0o755)

                def commands(*options: str) -> list[str]:
                    log.write_text("")
                    subprocess.run(
                        ("bash", str(script), *options),
                        env={
                            "PATH": f"{tools}:{os.environ['PATH']}", "HOME": str(root / "home"),
                            "COMMAND_LOG": str(log), "CARGO_TARGET_DIR": "/t",
                            "ADAPTER_TEST_DATABASE_URL": "postgresql://127.0.0.1/adapter",
                            "COORDINATOR_TEST_DATABASE_URL": "coordinator",
                            "COORDINATOR_MESSAGING_TEST_DATABASE_URL": "messaging",
                            "COORDINATOR_SCHEDULING_TEST_DATABASE_URL": "scheduling",
                        },
                        check=True, capture_output=True, text=True,
                    )
                    return log.read_text().splitlines()

                first, second = (commands(half) for half in halves)
                self.assertTrue(first and second)
                shared = [command for command in second if command in first]
                self.assertTrue(all(command.startswith("cargo build ") for command in shared), shared)
                second = [command for command in second if command not in shared]
                self.assertTrue(second)
                # Every test program that starts a product gets its executables.
                for line in Path(f"{log}.environment").read_text().splitlines():
                    exported, _, arguments = line.partition("|")
                    for target in re.findall(r"--test (\w+)", arguments) if "-p registry-coordinator " in arguments else ():
                        program = Path(f"crates/registry-coordinator/tests/{target}.rs").read_text()
                        for product in ("Messaging", "Scheduling"):
                            if re.search(rf"\b{product}::start", program):
                                for suffix in ("", "CTL"):
                                    self.assertIn(f"COORDINATOR_{product.upper()}{suffix}_BIN", exported.split(), arguments)
                self.assertEqual(commands(), first + second)
                source = script.read_text().replace("\\\n", " ")
                self.assertEqual(len(re.findall(r"(?m)^[^#\n]*\bcargo (?:build|test) ", source)),
                                 sum(line.startswith("cargo ") for line in first + second))
                refused = subprocess.run(("bash", str(script), "--other"), capture_output=True, check=False,
                                         env={**os.environ, "CARGO_TARGET_DIR": "/t"})
                self.assertEqual(2, refused.returncode)

    def test_coordinator_office_journeys_run_every_ignored_casework_test(self) -> None:
        job = self.workflow_jobs["coordinator-postgres"]
        path = "products/coordinator/scripts/test-office-answer.sh"
        [office] = [step for step in job["steps"] if step.get("if") == "matrix.part == 'office'"]
        self.assertEqual([path, f"{path} --reminder"], office["run"].splitlines())
        names = [name for name in office["env"] if name.endswith("_DATABASE_URL")]
        self.assertEqual(3, len({office["env"][name] for name in names}))
        preparation = "\n".join(step.get("run", "") for step in job["steps"])
        self.assertIn("createdb coordinator_casework", preparation)
        # These programs need a built Casework, so every test in them is
        # ignored and no other job runs them.
        script = Path(path).read_text().replace("\\\n", " ")
        for target in ("withdrawal_native", "owner_question_native"):
            source = Path(f"crates/registry-coordinator/tests/{target}.rs").read_text()
            self.assertEqual(source.count("#[tokio::test"), source.count("#[ignore"), target)
            self.assertRegex(script, rf"--test {target} -- --ignored")

    def test_coordinator_register_journeys_run_against_a_real_register(self) -> None:
        job = self.workflow_jobs["coordinator-postgres"]
        # Each builds BReg with other features, so each has a host of its own.
        for part, command, product in (
            ("register", "products/coordinator/scripts/test-office-answer.sh --disposition", "CASEWORK"),
            ("events", "python3 products/coordinator/scripts/test-breg-action.py", "MESSAGING"),
        ):
            with self.subTest(part=part):
                [step] = [step for step in job["steps"] if command in step.get("run", "")]
                self.assertEqual(f"matrix.part == '{part}'", step["if"])
                self.assertEqual(command, step["run"])
                self.assertEqual(
                    {"COORDINATOR_TEST_DATABASE_URL", f"COORDINATOR_{product}_TEST_DATABASE_URL"}, set(step["env"])
                )
                self.assertEqual(2, len(set(step["env"].values())))

    def test_coordinator_recovery_scripts_run_with_the_tools_of_the_server(self) -> None:
        job = self.workflow_jobs["coordinator-postgres"]
        [recovery] = [step for step in job["steps"] if "test-restore.sh" in step.get("run", "")]
        self.assertEqual("matrix.part == 'recovery'", recovery["if"])
        # Each command names one test, and a filter that selects none exits 0.
        self.assertIn("script=products/coordinator/scripts/test-restore.sh\n", recovery["run"])
        self.assertIn("grep -c '^test result: ok\\. 1 passed'", recovery["run"])
        script = Path("products/coordinator/scripts/test-restore.sh").read_text()
        self.assertEqual(script.count("cargo test "), script.count("--exact"))
        names = [name for name in recovery["env"] if name.endswith("_DATABASE_URL")]
        self.assertEqual(2, len({recovery["env"][name] for name in names}))
        # pg_dump refuses a server of a later major version than its own, and
        # the runner carries an earlier one.
        major = re.search(r"postgres:(\d+)\.", job["services"]["postgres"]["image"])[1]
        [install] = [step for step in job["steps"] if f"postgresql-client-{major}" in step.get("run", "")]
        self.assertEqual(recovery["if"], install["if"])
        self.assertLess(job["steps"].index(install), job["steps"].index(recovery))
        tools = f"/usr/lib/postgresql/{major}/bin"
        self.assertEqual(f"{tools}/pg_dump", recovery["env"]["COORDINATOR_PG_DUMP"])
        self.assertEqual(f"{tools}/psql", recovery["env"]["COORDINATOR_PSQL"])

    def test_coordinator_standby_script_runs_on_the_image_of_the_service(self) -> None:
        job = self.workflow_jobs["coordinator-postgres"]
        [standby] = [step for step in job["steps"] if "test-standby.sh" in step.get("run", "")]
        self.assertEqual("matrix.part == 'recovery'", standby["if"])
        self.assertIn("script=products/coordinator/scripts/test-standby.sh\n", standby["run"])
        self.assertIn("grep -c '^test result: ok\\. 1 passed'", standby["run"])
        script = Path("products/coordinator/scripts/test-standby.sh").read_text()
        self.assertEqual(script.count("cargo test "), script.count("--exact"))
        # The runner has this image already, so the script pulls nothing.
        self.assertIn("${COORDINATOR_TEST_POSTGRES_IMAGE:-", script)
        self.assertEqual(
            job["services"]["postgres"]["image"], standby["env"]["COORDINATOR_TEST_POSTGRES_IMAGE"]
        )

    def test_every_ignored_or_cited_test_has_a_run(self) -> None:
        # Any crate, contract or page can add an ignored test or a citation, so
        # the check runs on every event.
        commands = [step.get("run") for step in self.workflow_jobs["repository-checks"]["steps"]]
        runner = "uv run --no-project --with PyYAML==6.0.2 python .github/scripts/"
        self.assertIn(f"{runner}check_test_runs.py", commands)
        self.assertIn(f"{runner}test_check_test_runs.py", commands)
        self.assertIn("python3 .github/scripts/test_rust_tests.py", commands)

    def test_the_checks_drawn_from_past_bugs_run_on_every_event(self) -> None:
        # Any file can repeat a bug, so no path filter may skip these.
        job = self.workflow_jobs["repository-checks"]
        self.assertNotIn("if", job)
        steps = [step for step in job["steps"] if "if" not in step and "continue-on-error" not in step]
        commands = "\n".join(step.get("run", "") for step in steps)
        for command in (
            "check_gated_test_runs.py",
            'check_new_code.py --base "${BASE}"',
            "test_check_cli_references.py",
        ):
            with self.subTest(command=command):
                self.assertIn(f".github/scripts/{command}", commands)

    def test_registry_session_and_its_dependencies_select_the_gateway_filter_job(
        self,
    ) -> None:
        # The job is light, so review runs it too: it is the only place the
        # generated Lua and Envoy configuration actually execute.
        for path in (
            "crates/registry-session/src/gateway.rs",
            "crates/registry-session/tests/binary.rs",
            "crates/registry-session/tests/browser/second-load.mjs",
            "crates/registry-platform-oidc/src/lib.rs",
            # One of its tests drives the browser these three install.
            "clients/typescript/package.json",
            "clients/typescript/package-lock.json",
            ".github/scripts/install-chromium.sh",
        ):
            for pull_request in (False, True):
                with self.subTest(path=path, pull_request=pull_request):
                    outputs = classify(
                        self.workspace, (path,), pull_request=pull_request
                    )
                    self.assertTrue(outputs["session_gateway"])
        for path in (
            "crates/registry-messaging/src/lib.rs",
            "clients/typescript/README.md",
            "README.md",
        ):
            with self.subTest(path=path):
                self.assertFalse(classify(self.workspace, (path,))["session_gateway"])
        self.assertTrue(classify(self.workspace, (), run_all=True)["session_gateway"])

    def test_session_gateway_job_runs_the_ignored_lua_and_envoy_tests(self) -> None:
        steps = self.workflow_jobs["session-gateway"]["steps"]

        def index_of(predicate: Callable[[dict[str, Any]], bool]) -> int:
            return next(index for index, step in enumerate(steps) if predicate(step))

        # The tests' lua() helper looks for lua5.4 first, and Ubuntu's lua5.4
        # package installs exactly that name.
        lua = index_of(lambda step: "install-apt-packages.sh" in step.get("run", ""))
        self.assertIn("lua5.4", steps[lua]["run"].split())
        self.assertIn("lua5.4 -v", steps[lua]["run"])
        helper = Path("crates/registry-session/src/gateway.rs").read_text()
        self.assertIn('["lua5.4", "lua5.3", "lua5.2", "lua"]', helper)

        # The Envoy tests run with --pull=never, so the job pulls the one
        # image every test names, by digest, before it runs them.
        binary = Path("crates/registry-session/tests/binary.rs").read_text()
        self.assertIn('"--pull=never"', binary)
        images = set(re.findall(r'let image = "([^"]+)";', binary))
        self.assertEqual(1, len(images))
        image = images.pop()
        self.assertRegex(image, r"^envoyproxy/envoy:v[0-9.]+@sha256:[0-9a-f]{64}$")
        pull = index_of(lambda step: step.get("run", "").startswith("docker pull "))
        self.assertEqual(f"docker pull {image}", steps[pull]["run"])

        run = index_of(lambda step: "cargo test" in step.get("run", ""))
        self.assertEqual(
            "cargo test --locked -p registry-session --all-features -- --include-ignored",
            steps[run]["run"],
        )
        self.assertNotIn("if", steps[run])
        self.assertLess(lua, run)
        self.assertLess(pull, run)

    def test_session_gateway_job_installs_the_browser_its_tests_drive(self) -> None:
        steps = self.workflow_jobs["session-gateway"]["steps"]

        def index_of(predicate: Callable[[dict[str, Any]], bool]) -> int:
            return next(index for index, step in enumerate(steps) if predicate(step))

        binary = Path("crates/registry-session/tests/binary.rs").read_text()
        self.assertIn(
            "clients/typescript/node_modules/playwright-core/index.mjs", binary
        )
        node = index_of(lambda step: step.get("uses", "").startswith("actions/setup-node@"))
        client = index_of(
            lambda step: step.get("run") == "npm --prefix clients/typescript ci"
        )
        chromium = index_of(
            lambda step: step.get("run")
            == 'bash "$GITHUB_WORKSPACE/.github/scripts/install-chromium.sh"'
        )
        run = index_of(lambda step: "cargo test" in step.get("run", ""))
        self.assertLess(node, client)
        self.assertLess(client, chromium)
        self.assertLess(chromium, run)

    def test_shared_review_protocol_selects_casework_and_breg_consumers(self) -> None:
        outputs = classify(
            self.workspace,
            ("crates/registry-review-protocol/src/lib.rs",),
        )
        selected = set(outputs["rust_packages"])
        self.assertIn("registry-review-protocol", selected)
        self.assertIn("registry-review-client", selected)
        self.assertIn("registry-casework-core", selected)
        self.assertIn("registry-casework", selected)
        self.assertIn("registry-breg", selected)
        self.assertTrue(outputs["casework_postgres"])
        self.assertTrue(outputs["breg_contracts"])

    def test_breg_paths_select_its_shard_and_product_gate(self) -> None:
        for path in (
            "crates/registry-breg/src/compiler.rs",
            "crates/registry-bregctl/src/main.rs",
            "products/breg/contracts/definition-of-done.yaml",
        ):
            with self.subTest(path=path):
                outputs = classify(self.workspace, (path,))
                self.assertTrue(outputs["breg_contracts"])
                self.assertTrue(
                    set(outputs["rust_packages"]) & BREG_PACKAGES
                )

        # The review page's real-registry journey runs in the PostgreSQL lane
        # of the product gate, so a change to the page selects that gate.
        review_outputs = classify(
            self.workspace, ("crates/registry-breg-review/src/pages.rs",)
        )
        self.assertTrue(review_outputs["breg_contracts"])
        self.assertIn("registry-breg-review", review_outputs["rust_packages"])

        product_outputs = classify(
            self.workspace,
            ("products/breg/contracts/definition-of-done.yaml",),
        )
        self.assertEqual(
            set(BREG_PACKAGES),
            set(product_outputs["rust_packages"]) & BREG_PACKAGES,
        )

    def test_evidence_runtime_changes_select_real_breg_composition_without_a_runtime_dependency(self) -> None:
        outputs = classify(self.workspace, ("crates/registry-evidence/src/source.rs",))
        self.assertTrue(outputs["breg_contracts"])
        self.assertNotIn("registry-breg", outputs["rust_packages"])

    def test_evidence_client_and_verifier_changes_select_breg_postgres_proof(self) -> None:
        for package in ("registry-evidence-client", "registry-evidence-verifier"):
            with self.subTest(package=package):
                outputs = classify(self.workspace, (f"crates/{package}/src/lib.rs",))
                self.assertTrue(outputs["breg_contracts"])
                self.assertIn("registry-breg", outputs["rust_packages"])

    def test_native_example_inputs_run_compiler_and_native_example_tests(self) -> None:
        for path in (
            "products/breg/examples/minimal/registry.yaml",
            "products/breg/examples/facility/registry.yaml",
        ):
            with self.subTest(path=path):
                outputs = classify(self.workspace, (path,))
                self.assertTrue(outputs["breg_contracts"])
                self.assertTrue(outputs["breg_tutorial"])
                self.assertLessEqual(
                    {"registry-breg", "registry-bregctl", "registry-linkml"},
                    set(outputs["rust_packages"]),
                )

    def test_manifest_core_changes_select_breg_through_linked_code(
        self,
    ) -> None:
        manifest_change = ("crates/registry-manifest-core/src/lib.rs",)
        outputs = classify(self.workspace, manifest_change)

        self.assertTrue(outputs["breg_contracts"])
        self.assertIn("registry-breg", outputs["rust_packages"])
        self.assertIn("registry-manifest-core", outputs["rust_packages"])

    def test_evidence_tutorial_inputs_cover_every_replayed_tutorial(self) -> None:
        # Each page's tutorial_test frontmatter is the source of truth for
        # which tutorials the gate replays. A replayed page missing here would
        # not trigger the job that replays it, so it could break without any
        # pull request noticing.
        slugs = replayed_tutorial_pages("evidence")
        self.assertIn("tutorials/first-evidence-assertion", slugs)
        # Gated how-to pages outside tutorials/ are replayed too.
        self.assertIn("configure/enable-sd-jwt-vc", slugs)
        self.assertIn("configure/evidence-oid4vci", slugs)
        for slug in slugs:
            with self.subTest(slug=slug):
                page = f"docs/site/src/content/docs/{slug}.mdx"
                self.assertTrue(
                    any(
                        fnmatch.fnmatchcase(page, pattern)
                        for pattern in EVIDENCE_TUTORIAL_INPUTS
                    )
                )

    def test_evidence_recipe_assets_rebuild_the_documentation_archive(self) -> None:
        for path in (
            "products/evidence/source-recipes/dhis2-tracker/source-export.json",
            "products/evidence/source-recipes/opencrvs-event-search/adapters/opencrvs-event-search-extract.rhai",
        ):
            with self.subTest(path=path):
                self.assertTrue(classify(self.workspace, (path,))["docs"])

    def test_evidence_tutorial_routing(self) -> None:
        infrastructure = (
            "docs/site/scripts/run-tutorial.mjs",
            "docs/site/scripts/tutorial-runner/toolsets.mjs",
            "docs/site/scripts/fixtures/fhir-tutorial-mock.py",
            "docs/site/src/content/docs/tutorials/first-evidence-assertion.mdx",
            "docs/site/src/content/docs/tutorials/build-and-deploy-evidence-project.mdx",
            "docs/site/package.json",
            "products/evidence/examples/fhir/serve-source.py",
            "products/evidence/examples/standalone/evidence.yaml",
            "products/evidence/source-recipes/dhis2-tracker/source-export.json",
            "products/evidence/source-recipes/opencrvs-event-search/fixture-validation/evidence.yaml",
        )
        for path in infrastructure:
            with self.subTest(path=path):
                self.assertTrue(
                    classify(self.workspace, (path,))["evidence_tutorial"]
                )
        self.assertTrue(
            classify(self.workspace, ("crates/registry-evidence/src/runtime.rs",))[
                "evidence_tutorial"
            ]
        )
        self.assertTrue(
            classify(self.workspace, ("crates/registry-evidencectl/src/scaffold.rs",))[
                "evidence_tutorial"
            ]
        )
        # The tutorials start and token their runs through the rstack binary.
        self.assertTrue(
            classify(self.workspace, ("crates/registry-rstack/src/cli.rs",))[
                "evidence_tutorial"
            ]
        )
        # The gate runs the stock issuer, so an issuer-tooling change that breaks the served
        # tutorial has to reach the job that replays it.
        self.assertTrue(
            classify(self.workspace, ("crates/registry-thunderid-tooling/src/lib.rs",))[
                "evidence_tutorial"
            ]
        )
        self.assertTrue(
            classify(
                self.workspace,
                ("crates/registry-evidence-oid4vci/src/service.rs",),
            )["evidence_tutorial"]
        )
        # The application tutorial imports the assembled client package, so the
        # scripts and the pinned build tool that produce it decide what the
        # replay imports.
        for path in (
            "release/requirements/maturin-1.9.6.txt",
            "release/scripts/assemble-registry-client-packages.py",
            "release/scripts/assemble-registry-client-wheel.py",
            "release/scripts/build-linux-python-client",
            "release/scripts/smoke-registry-client-package.py",
            "release/scripts/zig-glibc-compiler",
        ):
            with self.subTest(path=path):
                self.assertTrue(
                    classify(self.workspace, (path,))["evidence_tutorial"]
                )
        # The assembled package bundles every product's Python binding, so
        # each of them feeds what the replay imports, not only the Evidence
        # binding.
        for path in (
            "crates/registry-breg-client-py/src/lib.rs",
            "crates/registry-casework-client-py/src/lib.rs",
            "crates/registry-discovery-client-py/src/lib.rs",
            "crates/registry-evidence-client-py/src/lib.rs",
            "crates/registry-messaging-client-py/src/lib.rs",
            "crates/registry-scheduling-client-py/src/lib.rs",
            "crates/registry-coordinator-client-py/src/lib.rs",
        ):
            with self.subTest(path=path):
                self.assertTrue(
                    classify(self.workspace, (path,))["evidence_tutorial"]
                )
        self.assertFalse(
            classify(
                self.workspace,
                (
                    "docs/site/src/content/docs/tutorials/"
                    "publish-and-consume-discovery-index.mdx",
                ),
            )["evidence_tutorial"]
        )

    def test_the_tutorial_runner_is_tested_once_for_every_job_that_uses_it(self) -> None:
        def jobs_that_run(command: str) -> list[str]:
            return [name for name, job in self.workflow_jobs.items() for step in job["steps"]
                    if re.search(command, step.get("run", ""))]

        self.assertEqual(["tutorial-runner"], jobs_that_run(r"npm run test:tutorial:runner$"))
        selectors = [
            output for name in jobs_that_run(r"npm run check:tutorial:\w+:dry-run")
            for output in re.findall(r"needs\.changes\.outputs\.(\w+)", self.workflow_jobs[name]["if"])
        ]
        self.assertCountEqual(TUTORIAL_RUNNER_CONSUMERS, selectors)
        for path in ("products/messaging/README.md", "crates/registry-render/src/lib.rs",
                     "docs/site/scripts/tutorial-runner/page.mjs", "README.md", "Cargo.toml"):
            for pull_request in (True, False):
                outputs = classify(self.workspace, (path,), pull_request=pull_request)
                self.assertEqual(any(outputs[name] for name in TUTORIAL_RUNNER_CONSUMERS), outputs["tutorial_runner"])

    def test_breg_tutorial_runs_native_example_recovery(self) -> None:
        job = self.workflow_jobs["breg-tutorial"]
        self.assertEqual(job["strategy"]["matrix"]["shard"], ["1/2", "2/2"])
        # Each retained-state proof runs once, beside the shorter tutorial replay.
        steps = job["steps"]
        lifecycle, = [s for s in steps if "--restart breg" in s.get("run", "")]
        recovery, = [s for s in steps if "BREG_EXAMPLE_BIN_DIR" in s.get("env", {})]
        self.assertEqual(lifecycle["if"], "matrix.shard == '1/2'")
        self.assertEqual(recovery["if"], "matrix.shard == '1/2'")
        recovery_script = recovery["run"]
        tests = (
            "examples::recovery_tests::native_create_recovers_after_process_exit_without_duplicate_records",
            "examples::recovery_tests::native_invoke_recovers_original_conditions_after_restart",
            "examples::recovery_tests::native_proposal_recovers_start_submit_and_apply_after_restart",
            "examples::recovery_tests::live_run_examples_replay_the_same_attempt",
        )
        self.assertIn('"$test" -- --ignored --exact', recovery_script)
        # A renamed test would otherwise leave the step running zero tests.
        self.assertIn(
            "grep -q 'test result: ok\\. 1 passed' "
            '"${RUNNER_TEMP}/breg-example-recovery-${test}.log" || '
            '{ echo "::error::expected exactly one passing test for '
            '${test}"; exit 1; }',
            recovery_script,
        )
        source = Path("crates/registry-bregctl/src/examples/recovery_tests.rs").read_text()
        for test in tests:
            self.assertIn(test, recovery_script)
            self.assertIn(f"fn {test.rsplit('::', 1)[1]}()", source)

    def test_breg_tutorial_runs_the_publicschema_issued_permission_journey(self) -> None:
        steps = self.workflow_jobs["breg-tutorial"]["steps"]
        step = next(
            step
            for step in steps
            if step.get("name") == "Verify the PublicSchema issued-permission journeys"
        )
        built = next(
            step
            for step in steps
            if step.get("name") == "Build the Base Registry Engine toolset under test"
        )
        self.assertLess(steps.index(built), steps.index(step))
        self.assertEqual(step["if"], "matrix.shard == '1/2'")
        for binary in ("rstack", "breg"):
            self.assertEqual(
                step["env"][f"{binary.upper()}_BIN"],
                f"${{{{ github.workspace }}}}/target/debug/{binary}",
            )
        source = Path("crates/registry-bregctl/tests/publicschema_issued_permissions.rs")
        test = "generated_native_and_http_journeys_record_and_conceal_issued_permissions"
        self.assertIn(f"fn {test}()", source.read_text())
        self.assertIn(f"--test {source.stem}", step["run"])
        self.assertIn(f"-- --ignored --exact {test}", step["run"])
        self.assertIn("grep -q 'test result: ok\\. 1 passed'", step["run"])
        for path in (
            source.as_posix(),
            "products/breg/examples/formats/issued-permission-selection.yaml",
        ):
            with self.subTest(path=path):
                self.assertTrue(classify(self.workspace, (path,))["breg_tutorial"])

    def test_evidence_starter_authoring_and_fixture_proofs_run_exactly(
        self,
    ) -> None:
        step = next(
            step
            for step in self.workflow_jobs["evidence-tutorials"]["steps"]
            if step.get("name") == "Test the Evidence starter, authoring and fixture proofs"
        )
        script = step["run"]
        # The local lifecycle is `rstack dev`, replayed by the tutorial gate.
        self.assertNotIn("dev_lifecycle", script)
        self.assertEqual(
            "${{ github.workspace }}/target/debug/evidence", step["env"]["EVIDENCE_BIN"]
        )
        source_path = Path("crates/registry-evidencectl/tests/production_handoff.rs")
        source = source_path.read_text()
        # Authoring inspection and real compiled fixture evaluation are separate
        # current contracts; both exact filters must resolve and report one pass.
        for name, log in (
            ("offline_project_check_needs_no_disposable_signing_state", "evidence-authoring-check.log"),
            ("production_build_checks_and_evaluates_every_neutral_authoring_shape", "evidence-fixture-evaluation.log"),
        ):
            with self.subTest(test=name):
                self.assertRegex(
                    script,
                    rf"-p registry-evidencectl --test production_handoff \\\s*\n\s*{re.escape(name)} \\\s*\n\s*-- --ignored --exact \\",
                )
                self.assertIn(
                    "grep -q 'test result: ok\\. 1 passed' "
                    f'"${{RUNNER_TEMP}}/{log}" || '
                    '{ echo "::error::expected exactly one passing test for '
                    f'{name}"; exit 1; }}',
                    script,
                )
                self.assertRegex(
                    source, rf"#\[ignore = \"[^\"]+\"\]\s*\n\s*fn {name}\(\)"
                )
        for path in (
            str(source_path),
            "products/evidence/examples/standalone/evidence.yaml",
        ):
            with self.subTest(path=path):
                self.assertTrue(Path(path).is_file())
                self.assertTrue(classify(self.workspace, (path,))["evidence_tutorial"])

    def test_casework_postgres_runs_task_approval_and_local_session_exactly(
        self,
    ) -> None:
        workflow = Path(".github/workflows/ci.yml").read_text()
        casework_job = workflow.split("\n  casework-postgres:\n", 1)[1].split(
            "\n  scheduling-contracts:\n", 1
        )[0]
        cases = (
            (
                "task_grants::native_exchange_tests::"
                "approved_casework_tasks_reach_evidence_breg_and_scheduling_through_stock_thunderid",
                "casework-task-approval.log",
            ),
        )
        source_dir = Path("crates/registry-casework/src/task_grants")
        for test, log in cases:
            with self.subTest(test=test):
                self.assertIn(test, casework_job)
                # A renamed test would otherwise leave the step running zero
                # tests, and an inexact filter could silently match more than
                # one, so the step names each test exactly and fails unless
                # it reports one pass.
                self.assertRegex(
                    casework_job,
                    rf"-- --ignored --exact \\\s*\n\s*{re.escape(test)} \\",
                )
                self.assertIn(
                    "grep -q 'test result: ok\\. 1 passed' "
                    f'"${{RUNNER_TEMP}}/{log}" || '
                    '{ echo "::error::expected exactly one passing test for '
                    f'{test.rsplit("::", 1)[1]}"; exit 1; }}',
                    casework_job,
                )
                step = next(step for step in self.workflow_jobs["casework-postgres"]["steps"]
                            if test in step.get("run", ""))
                self.assertEqual("matrix.part == 'services'", step["if"])
                self.assertIn("services", self.workflow_jobs["casework-postgres"]["strategy"]["matrix"]["part"])
                module, name = test.rsplit("::", 2)[1:]
                module_source = (source_dir / f"{module}.rs").read_text()
                self.assertIn(f"fn {name}()", module_source)

    def test_backup_restore_proofs_run_on_every_input_they_exercise(self) -> None:
        workflow = Path(".github/workflows/ci.yml").read_text()
        breg_job = workflow.split("\n  breg-contracts:\n", 1)[1].split(
            "\n  breg-postgres-18:\n", 1
        )[0]
        casework_job = workflow.split("\n  casework-postgres:\n", 1)[1].split(
            "\n  scheduling-contracts:\n", 1
        )[0]
        self.assertIn(
            "if: matrix.lane == 'contracts-journeys'\n"
            "        env:\n"
            '          BREG_SKIP_BUILD: "1"\n'
            "        run: products/breg/scripts/test-backup-restore.sh",
            breg_job,
        )
        self.assertIn(
            "run: products/casework/scripts/test-backup-restore.sh", casework_job
        )
        steps = self.workflow_jobs["casework-postgres"]["steps"]
        drill = next(
            step for step in steps
            if step.get("run") == "products/casework/scripts/test-backup-restore.sh"
        )
        for binary in ("casework", "caseworkctl"):
            self.assertEqual(
                drill["env"][binary.upper() + "_BIN"],
                "${{ github.workspace }}/target/debug/" + binary,
            )
        # The BReg proof drives bregctl and breg; the Casework proof drives
        # the shared development runner and both runtimes, so a change to
        # either product or to either script selects the job that runs it.
        for path, outputs_required in (
            ("products/breg/scripts/test-backup-restore.sh", ("breg_contracts",)),
            ("crates/registry-breg/src/instance_claim.rs", ("breg_contracts", "casework_postgres")),
            ("crates/registry-bregctl/src/examples.rs", ("breg_contracts", "casework_postgres")),
            ("products/casework/scripts/test-backup-restore.sh", ("casework_postgres",)),
            ("crates/registry-casework/src/activation.rs", ("casework_postgres",)),
            ("products/casework/scripts/report-file-journey.py", ("casework_postgres",)),
            ("crates/registry-documents/src/service.rs", ("casework_postgres",)),
            ("crates/registry-documentsctl/src/lib.rs", ("casework_postgres",)),
        ):
            outputs = classify(self.workspace, (path,))
            for output in outputs_required:
                with self.subTest(path=path, output=output):
                    self.assertTrue(outputs[output])

    def test_platform_coverage_has_the_shared_activation_database(self) -> None:
        step = next(
            step for step in self.workflow_jobs["platform-coverage"]["steps"]
            if step.get("name") == "Enforce platform line coverage"
        )
        self.assertEqual(
            step["env"]["DISPATCH_TEST_DATABASE_URL"],
            step["env"]["ACTIVATION_TEST_DATABASE_URL"],
        )

    def test_nightly_platform_coverage_has_the_pull_request_database(self) -> None:
        # The nightly platform shard runs the same --all-features build as
        # platform-coverage, whose PostgreSQL tests fail rather than skip
        # without their databases, so it needs the same services, the same
        # provisioning servers and the same test variables.
        pull_request = self.workflow_jobs["platform-coverage"]
        nightly = yaml.safe_load(
            Path(".github/workflows/nightly-rust-coverage.yml").read_text()
        )["jobs"]["rust"]
        self.assertEqual(nightly.get("services"), pull_request["services"])

        def test_variables(job: dict[str, Any], step_name: str) -> dict[str, str]:
            step = next(step for step in job["steps"] if step.get("name") == step_name)
            return {
                name: value for name, value in step.get("env", {}).items()
                if "_TEST_" in name
            }

        expected = test_variables(pull_request, "Enforce platform line coverage")
        self.assertTrue(expected)
        self.assertLessEqual(provision_test_variables(), set(expected))
        # Only the nightly shard also holds registry-session, whose store tests
        # use the same server in schemas of their own.
        self.assertEqual(
            test_variables(nightly, "Run shard with coverage"),
            {**expected, "SESSION_TEST_DATABASE_URL": expected["DISPATCH_TEST_DATABASE_URL"]},
        )

        # The provisioning servers' steps match key for key. In the nightly
        # sweep only the platform shard, built with --all-features, runs them.
        pull_request_steps = {step.get("name"): step for step in pull_request["steps"]}
        nightly_names = [step.get("name") for step in nightly["steps"]]
        nightly_steps = dict(zip(nightly_names, nightly["steps"], strict=True))
        for name in (*PROVISION_SERVER_STEPS, PROVISION_STOP_STEP):
            with self.subTest(step=name):
                for key in ("id", "shell", "env", "run"):
                    self.assertEqual(
                        pull_request_steps[name].get(key), nightly_steps[name].get(key), key
                    )
        for name in PROVISION_SERVER_STEPS:
            with self.subTest(step=name):
                self.assertEqual("matrix.name == 'platform'", nightly_steps[name]["if"])
        self.assertEqual(
            "always() && matrix.name == 'platform' && "
            "steps.provision-postgres-16.outputs.container_id != ''",
            nightly_steps[PROVISION_STOP_STEP]["if"],
        )
        indices = [nightly_names.index(name) for name in PROVISION_SERVER_STEPS]
        run = nightly_names.index("Run shard with coverage")
        self.assertEqual(sorted(indices), indices)
        self.assertLess(nightly_names.index("Checkout"), indices[0])
        self.assertLess(indices[-1], run)
        self.assertLess(run, nightly_names.index(PROVISION_STOP_STEP))

    def test_platform_coverage_serves_the_provisioning_suite(self) -> None:
        # --all-features enables registry-platform-provision's postgres-test,
        # whose suite fails rather than skips without its two TLS servers.
        job = self.workflow_jobs["platform-coverage"]
        lane = self.workflow_jobs["breg-contracts"]
        service = job["services"]["postgis"]
        self.assertEqual(lane["services"]["postgres"]["image"], service["image"])
        self.assertEqual(["5432/tcp"], service["ports"])

        steps = job["steps"]
        names = [step.get("name") for step in steps]
        coverage = names.index("Enforce platform line coverage")
        indices = [names.index(name) for name in PROVISION_SERVER_STEPS]
        self.assertEqual(sorted(indices), indices)
        self.assertLess(names.index("Checkout"), indices[0])
        self.assertLess(indices[-1], coverage)
        stop = names.index(PROVISION_STOP_STEP)
        self.assertLess(coverage, stop)
        for index in indices:
            with self.subTest(step=names[index]):
                self.assertNotIn("if", steps[index])
        self.assertEqual(
            "always() && steps.provision-postgres-16.outputs.container_id != ''",
            steps[stop]["if"],
        )

        # The PostgreSQL 16 server is started, secured and removed exactly as
        # the provisioning lane does it.
        lane_steps = {step.get("name"): step for step in lane["steps"]}
        for name in PROVISION_LANE_STEPS:
            with self.subTest(step=name):
                for key in ("id", "shell", "env", "run"):
                    self.assertEqual(
                        lane_steps[name].get(key), steps[names.index(name)].get(key), key
                    )

        # The service is made TLS-only by the lane's own script.
        service_tls = steps[indices[0]]
        self.assertEqual(
            "${{ job.services.postgis.id }}", service_tls["env"]["SERVICE_CONTAINER_ID"]
        )
        self.assertIn("BREG_TEST_TLS_SETUP_ONLY=1", folded_command(service_tls))
        self.assertIn(
            "products/breg/scripts/test-postgres-tls.sh", folded_command(service_tls)
        )

        # The bundle joins the two CA files the TLS steps write.
        bundle = steps[indices[3]]
        self.assertEqual(
            service_tls["env"]["SERVICE_CA_PEM_PATH"], bundle["env"]["SERVICE_CA_PEM_PATH"]
        )
        self.assertEqual(
            lane_steps[PROVISION_SERVER_STEPS[2]]["env"]["OLD_CA_PEM_PATH"],
            bundle["env"]["OLD_CA_PEM_PATH"],
        )
        self.assertIn(
            'cat "${SERVICE_CA_PEM_PATH}" "${OLD_CA_PEM_PATH}" > "${BUNDLE_PATH}"',
            bundle["run"],
        )

        # Every variable the suite reads is set on the coverage run; each URL
        # verifies the server certificate and its host name.
        env = steps[coverage]["env"]
        self.assertEqual(bundle["env"]["BUNDLE_PATH"], env["PROVISION_TEST_DATABASE_CA"])
        self.assertEqual(
            "postgresql://provision:provision_test@localhost:"
            "${{ job.services.postgis.ports['5432'] }}/postgres?sslmode=verify-full",
            env["PROVISION_TEST_DATABASE_URL"],
        )
        self.assertEqual(
            "postgresql://provision:provision_test@localhost:"
            "${{ steps.provision-postgres-16.outputs.port }}/postgres?sslmode=verify-full",
            env["PROVISION_TEST_OLD_DATABASE_URL"],
        )
        self.assertLessEqual(provision_test_variables(), set(env))

    def test_source_client_tutorial_includes_messaging_before_release_admission(self) -> None:
        script = next(
            step["run"] for step in self.workflow_jobs["evidence-tutorials"]["steps"]
            if step.get("name") == "Assemble the client package the application tutorial imports"
        )
        self.assertIn("--include-messaging", script)
        self.assertIn("--python-profile ci", script)

    def test_shared_activation_selects_every_database_consumer_on_pull_requests(self) -> None:
        outputs = classify(
            self.workspace,
            ("crates/registry-platform-activation/src/lib.rs",),
            pull_request=True,
        )
        for package in (
            "registry-platform-activation",
            "registry-casework",
            "registry-scheduling",
            "registry-messaging",
        ):
            self.assertIn(package, outputs["rust_packages"])
        for lane in ("casework_postgres", "scheduling_postgres", "messaging_postgres"):
            self.assertTrue(outputs[lane], lane)

    def test_breg_tutorial_inputs_cover_every_replayed_tutorial(self) -> None:
        # Each page's tutorial_test frontmatter is the source of truth for
        # which tutorials the gate replays. A replayed page missing here would
        # not trigger the job that replays it, so it could break without any
        # pull request noticing.
        slugs = replayed_tutorial_pages("breg")
        self.assertIn("tutorials/first-breg", slugs)
        self.assertIn("configure/breg-access", slugs)
        for slug in slugs:
            with self.subTest(slug=slug):
                page = f"docs/site/src/content/docs/{slug}.mdx"
                self.assertTrue(
                    any(
                        fnmatch.fnmatchcase(page, pattern)
                        for pattern in BREG_TUTORIAL_INPUTS
                    )
                )
        # The pages are listed exactly, so a listed page the gate no longer
        # replays is a stale trigger.
        replayed = {f"docs/site/src/content/docs/{slug}.mdx" for slug in slugs}
        for pattern in BREG_TUTORIAL_INPUTS:
            if pattern.startswith("docs/site/src/content/docs/"):
                with self.subTest(listed=pattern):
                    self.assertIn(pattern, replayed)

    def test_breg_tutorial_routing(self) -> None:
        infrastructure = (
            "products/platform/scripts/test-rstack-dev.py",
            "docs/site/scripts/run-tutorial.mjs",
            "docs/site/scripts/tutorial-runner/gate.mjs",
            "docs/site/src/content/docs/tutorials/first-breg.mdx",
            "docs/site/src/content/docs/tutorials/query-breg-client.mdx",
            "docs/site/package.json",
        )
        for path in infrastructure:
            with self.subTest(path=path):
                self.assertTrue(classify(self.workspace, (path,))["breg_tutorial"])
        # Issuer tooling and BReg product changes select the replay that
        # builds the BReg toolset and serves it through rstack dev.
        for path in (
            "crates/registry-thunderid-tooling/src/local.rs",
            "products/breg/quickstart/run.sh",
        ):
            with self.subTest(path=path):
                self.assertTrue(classify(self.workspace, (path,))["breg_tutorial"])
        self.assertTrue(
            classify(self.workspace, ("crates/registry-breg/src/api/mod.rs",))[
                "breg_tutorial"
            ]
        )
        self.assertTrue(
            classify(self.workspace, ("crates/registry-bregctl/src/main.rs",))[
                "breg_tutorial"
            ]
        )
        # `rstack dev token` mints the operator token the tutorial's first
        # authenticated call carries.
        self.assertTrue(
            classify(self.workspace, ("crates/registry-thunderid-tooling/src/lib.rs",))[
                "breg_tutorial"
            ]
        )
        # An Evidence page shares the tutorials directory and reaches none of
        # the Base Registry Engine replay.
        self.assertFalse(
            classify(
                self.workspace,
                (
                    "docs/site/src/content/docs/tutorials/"
                    "first-evidence-assertion.mdx",
                ),
            )["breg_tutorial"]
        )
        # The replay starts BReg through `rstack dev` without an Evidence binary, and
        # it does not replay the composition page. The offline composition proof
        # owns the Evidence toolset and that page's commands.
        for path in (
            "crates/registry-evidence/src/source.rs",
            "crates/registry-evidencectl/src/source_cli.rs",
            "docs/site/src/content/docs/configure/breg-evidence.mdx",
            "docs/site/scripts/generate-breg-evidence-starter.mjs",
            # An opt-in page the gate does not replay.
            "docs/site/src/content/docs/configure/breg-mcp.mdx",
        ):
            with self.subTest(path=path):
                self.assertFalse(classify(self.workspace, (path,))["breg_tutorial"])
        # The opt-in pages the gate replays, and what the client tutorial
        # imports: every product's native binding and the scripts and pinned
        # tool that assemble them into the unified packages.
        for path in (
            "docs/site/src/content/docs/configure/breg-access.mdx",
            "docs/site/src/content/docs/configure/breg-journeys.mdx",
            "crates/registry-breg-client-node/src/lib.rs",
            "crates/registry-casework-client-py/src/lib.rs",
            "release/requirements/maturin-1.9.6.txt",
            "release/scripts/assemble-registry-client-packages.py",
        ):
            with self.subTest(path=path):
                self.assertTrue(classify(self.workspace, (path,))["breg_tutorial"])

    def test_casework_managed_journey_keeps_pinned_node_under_uv(self) -> None:
        job = self.workflow_jobs["casework-development"]
        steps = job["steps"]
        step = next(
            step
            for step in steps
            if "--database managed" in step.get("run", "")
        )
        self.assertEqual("matrix.database == 'managed'", step["if"])
        setup = next(step for step in steps if step.get("uses", "").startswith("actions/setup-node@"))
        self.assertEqual(setup["with"]["node-version"], "24.11.0")
        self.assertLess(steps.index(setup), steps.index(step))
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            pinned, system, tools = (root / name for name in ("pinned", "system", "tools"))
            for directory in (pinned, system, tools):
                directory.mkdir()
            scripts = {
                pinned / "node": "printf '%s\\n' v24.11.0\n",
                system / "node": "printf '%s\\n' v22.23.5\n",
                tools / "uv": 'shift 4\nexport PATH="$UV_SCRIPTS_DIR:$PATH"\nexec "$@"\n',
                tools / "python3": 'node --version\nprintf "%s\\n" "$@"\n',
            }
            for file, body in scripts.items():
                file.write_text("#!/usr/bin/env bash\nset -euo pipefail\n" + body)
                file.chmod(0o700)
            result = subprocess.run(
                ("bash", "-c", step["run"]),
                env={
                    **os.environ,
                    "PATH": f"{pinned}{os.pathsep}{tools}{os.pathsep}{os.environ['PATH']}",
                    "GITHUB_WORKSPACE": str(root),
                    "RUNNER_TEMP": str(root),
                    "UV_SCRIPTS_DIR": str(system),
                },
                capture_output=True,
                check=True,
                text=True,
            )
            self.assertEqual(
                result.stdout.splitlines(),
                [
                    "v24.11.0", "products/platform/scripts/test-rstack-dev.py",
                    "--bin-dir", str(root / "target/debug"), "--database", "managed",
                    "--scratch-parent", str(root), "--spatial",
                ],
            )

    def test_casework_development_runs_use_the_journey_binaries(self) -> None:
        job = self.workflow_jobs["casework-development"]
        self.assertEqual(("changes", "journey-binaries"), self.normalized_needs(job))
        self.assertEqual("needs.changes.outputs.casework_tutorial == 'true'", job["if"])
        self.assertEqual({"fail-fast": False, "matrix": {"database": ["native", "managed"]}}, job["strategy"])
        self.assertFalse(any("cargo" in step.get("run", "") for step in job["steps"]))
        native, managed = ({
            step["name"] for step in job["steps"] if step.get("if") == f"matrix.database == '{database}'"
        } for database in ("native", "managed"))
        self.assertEqual({
            "Install native PostgreSQL 18 and PostGIS for project development",
            "Verify the combined licensing development run with native PostgreSQL",
        }, native)
        self.assertEqual({
            "Install docs dependencies",
            "Verify the combined licensing development run with its own PostgreSQL in Docker",
            "Verify that Evidence runs alone with no database and no Docker",
            "Verify that Messaging runs alone with Mailpit and a mock gateway",
            "Execute the Registry Casework tutorials from a reader directory",
        }, managed)
        self.assertEqual({None} | {f"matrix.database == '{name}'" for name in ("native", "managed")},
                         {step.get("if") for step in job["steps"]})
        # The build selects every package whose binary these runs start.
        build = next(step for step in self.workflow_jobs["journey-binaries"]["steps"]
                     if step.get("name") == "Build the journey binaries")
        for package in ("casework", "caseworkctl", "breg", "bregctl", "rstack", "evidence", "evidencectl",
                        "messaging", "messagingctl"):
            self.assertIn(f" -p registry-{package} ", folded_command(build))
        self.assertIn("registry-breg/runtime", folded_command(build))

    def test_the_journey_binaries_are_built_once_for_their_consumers(self) -> None:
        job = self.workflow_jobs["journey-binaries"]
        self.assertEqual(
            "needs.changes.outputs.journey_binaries == 'true'", job["if"],
        )
        # The classifier selects the build exactly when a consumer runs.
        self.assertEqual(
            {"acceptance_journeys", "casework_tutorial"}, set(JOURNEY_BINARY_CONSUMERS)
        )
        for path in ("products/platform/journeys/lib.sh", "crates/registry-casework/src/lib.rs", "README.md"):
            for pull_request in (True, False):
                outputs = classify(self.workspace, (path,), pull_request=pull_request)
                self.assertEqual(
                    any(outputs[name] for name in JOURNEY_BINARY_CONSUMERS), outputs["journey_binaries"]
                )
        downloads = {
            name for name, consumer in self.workflow_jobs.items()
            for step in consumer.get("steps", ()) if step.get("with", {}).get("name") == "journey-binaries"
            and step.get("uses", "").startswith("actions/download-artifact@")
        }
        self.assertEqual({"acceptance-journeys", "casework-development"}, downloads)
        for name in downloads:
            consumer = self.workflow_jobs[name]
            self.assertIn("journey-binaries", consumer["needs"])
            unpack = next(step for step in consumer["steps"] if step.get("name") == "Unpack the journey binaries")
            self.assertNotIn("if", unpack)
            self.assertIn(
                'tar -C "${GITHUB_WORKSPACE}/target/debug" -xf "${RUNNER_TEMP}/journey-binaries.tar"', unpack["run"]
            )
        steps = {step.get("name"): step for step in job["steps"]}
        self.assertEqual("error", steps["Upload the journey binaries"]["with"]["if-no-files-found"])
        # The package keeps the names and folders of the build, and no library or build script.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            debug = root / "work/target/debug"
            (debug / "examples").mkdir(parents=True)
            for name, mode in (("rstack", 0o755), ("rstack.d", 0o644), ("libregistry.rlib", 0o644),
                               ("examples/journey-issuer", 0o755), ("examples/journey-issuer-0123", 0o755)):
                shutil.copy("/bin/true", debug / name)
                (debug / name).chmod(mode)
            subprocess.run(("bash", "-c", steps["Pack the journey binaries"]["run"]), cwd=root / "work", check=True,
                           env={**os.environ, "RUNNER_TEMP": str(root)})
            with tarfile.open(root / "journey-binaries.tar") as archive:
                files = {member.name.removeprefix("./"): member.mode for member in archive if member.isfile()}
        self.assertEqual({"rstack": 0o755, "examples/journey-issuer": 0o755}, files)

    def test_casework_schema_checks_run_once(self) -> None:
        [checkpoint] = [step for step in self.workflow_jobs["casework-postgres"]["steps"]
                        if step.get("run") == "products/casework/scripts/check-checkpoint.sh"]
        self.assertEqual("matrix.part == 'offline'", checkpoint["if"])
        self.assertEqual(
            "${{ contains(fromJSON(needs.changes.outputs.rust_packages), 'registry-casework') }}",
            checkpoint["env"]["SCHEMAS_CHECKED_SEPARATELY"],
        )
        # The package tests that make it true run the same script.
        [schemas] = [step for step in self.workflow_jobs["rust-tests"]["steps"]
                     if step.get("run") == "products/casework/scripts/check-schemas.sh"]
        self.assertEqual("contains(matrix.shards, 'casework')", schemas["if"])
        self.assertIn("registry-casework", SHARDS["casework"])
        self.assertIn(
            'if [ "${SCHEMAS_CHECKED_SEPARATELY:-false}" != true ]; then\n'
            "  products/casework/scripts/check-schemas.sh\nfi\n",
            Path("products/casework/scripts/check-checkpoint.sh").read_text(),
        )

    def test_casework_tutorial_inputs_cover_every_replayed_tutorial(self) -> None:
        # Each page's tutorial_test frontmatter is the source of truth for
        # which tutorials the gate replays. A replayed page missing here would
        # not trigger the job that replays it, so it could break without any
        # pull request noticing.
        slugs = replayed_tutorial_pages("casework")
        self.assertIn("tutorials/first-casework", slugs)
        # Gated pages outside tutorials/ are replayed too.
        self.assertIn("configure/casework", slugs)
        self.assertNotIn("configure/casework-directory", slugs)
        self.assertIn("operate/change-a-casework-package", slugs)
        for slug in slugs:
            with self.subTest(slug=slug):
                page = f"docs/site/src/content/docs/{slug}.mdx"
                self.assertTrue(
                    any(
                        fnmatch.fnmatchcase(page, pattern)
                        for pattern in CASEWORK_TUTORIAL_INPUTS
                    )
                )

    def test_casework_tutorial_routing(self) -> None:
        infrastructure = (
            "docs/site/scripts/run-tutorial.mjs",
            "docs/site/scripts/tutorial-runner/toolsets.mjs",
            "docs/site/src/content/docs/tutorials/first-casework.mdx",
            "docs/site/package.json",
            "products/platform/examples/licensing/dev.yaml",
            "products/platform/scripts/test-rstack-dev.py",
        )
        for path in infrastructure:
            with self.subTest(path=path):
                self.assertTrue(classify(self.workspace, (path,))["casework_tutorial"])
        # The replay builds and runs these three: the runtime the reader calls,
        # the tool that starts and seeds the local session, and stock issuer tooling,
        # which issues every token the reader's calls carry.
        for path in (
            "crates/registry-casework/src/http.rs",
            "crates/registry-thunderid-tooling/src/lib.rs",
            "crates/registry-breg/src/lib.rs",
            "crates/registry-bregctl/src/examples.rs",
        ):
            with self.subTest(path=path):
                self.assertTrue(classify(self.workspace, (path,))["casework_tutorial"])
        # The source-neutral core is linked by the runtime, so a change to the
        # transition rules reaches the replay through reverse dependencies.
        self.assertTrue(
            classify(self.workspace, ("crates/registry-casework-core/src/lib.rs",))[
                "casework_tutorial"
            ]
        )
        # The job also runs Evidence alone and Messaging alone under
        # `rstack dev`, so their runtimes, tools and example projects reach it.
        for path in (
            "crates/registry-evidence/src/main.rs",
            "crates/registry-evidencectl/src/main.rs",
            "crates/registry-messaging/src/lib.rs",
            "crates/registry-messagingctl/src/main.rs",
            "products/evidence/examples/standalone/dev.yaml",
            "products/messaging/examples/starter/dev.yaml",
        ):
            with self.subTest(path=path):
                self.assertTrue(classify(self.workspace, (path,))["casework_tutorial"])
        # Pages that share the tutorials directory and reach none of the
        # Registry Casework replay; the BReg review guide is skipped.
        for path in (
            "docs/site/src/content/docs/tutorials/first-breg.mdx",
            "docs/site/src/content/docs/tutorials/first-evidence-assertion.mdx",
            "docs/site/src/content/docs/tutorials/review-breg-changes-in-casework.mdx",
        ):
            with self.subTest(path=path):
                self.assertFalse(classify(self.workspace, (path,))["casework_tutorial"])

    def test_messaging_tutorial_inputs_cover_every_registered_tutorial(self) -> None:
        # The gate's registry is the source of truth for which tutorials it
        # replays. A tutorial missing here would not trigger the job that
        # replays it, so it could break without any pull request noticing.
        gate = (
            Path(__file__).resolve().parents[2]
            / "docs/site/scripts/check-messaging-tutorial.sh"
        )
        registry = re.search(
            r"^MESSAGING_TUTORIALS=\((.*?)^\)",
            gate.read_text(),
            re.DOTALL | re.MULTILINE,
        )
        if registry is None:
            self.fail("the gate must declare MESSAGING_TUTORIALS")
        slugs = registry.group(1).split()
        self.assertTrue(slugs, "the gate must register at least one tutorial")
        for slug in slugs:
            with self.subTest(slug=slug):
                page = f"docs/site/src/content/docs/{slug}.mdx"
                self.assertTrue(
                    any(
                        fnmatch.fnmatchcase(page, pattern)
                        for pattern in MESSAGING_TUTORIAL_INPUTS
                    )
                )

    def test_messaging_tutorial_routing(self) -> None:
        infrastructure = (
            "docs/site/scripts/check-messaging-tutorial.sh",
            "docs/site/scripts/check-messaging-tutorial.test.mjs",
            "docs/site/src/content/docs/tutorials/first-messaging.mdx",
            "docs/site/package.json",
        )
        for path in infrastructure:
            with self.subTest(path=path):
                self.assertTrue(classify(self.workspace, (path,))["messaging_tutorial"])
        # The replay builds Messaging and its CLI, and starts the service
        # with the shared development runner.
        for path in (
            "crates/registry-messaging/src/runtime.rs",
            "crates/registry-rstack-dev/src/messaging.rs",
            "crates/registry-messagingctl/src/lib.rs",
            "crates/registry-messagingctl/src/starter.rs",
        ):
            with self.subTest(path=path):
                self.assertTrue(classify(self.workspace, (path,))["messaging_tutorial"])
        # The source-neutral core is linked by the runtime, so a change to it
        # reaches the replay through reverse dependencies.
        self.assertTrue(
            classify(self.workspace, ("crates/registry-messaging-core/src/lib.rs",))[
                "messaging_tutorial"
            ]
        )
        # Pages that share the tutorials directory and reach none of the
        # Registry Messaging replay.
        for path in (
            "docs/site/src/content/docs/tutorials/first-casework.mdx",
            "docs/site/scripts/check-casework-tutorial.sh",
        ):
            with self.subTest(path=path):
                self.assertFalse(classify(self.workspace, (path,))["messaging_tutorial"])

    def test_render_tutorial_inputs_cover_the_replayed_tutorial(self) -> None:
        # The Render page runs under the runner's `none` toolset from the
        # package.json script, so the script is the registry of what it
        # replays.
        package = json.loads(
            (
                Path(__file__).resolve().parents[2] / "docs/site/package.json"
            ).read_text()
        )
        script = package["scripts"]["check:tutorial:render"]
        pages = [
            f"docs/site/{word}" for word in script.split() if word.endswith(".mdx")
        ]
        self.assertTrue(pages, "the script must name at least one page")
        for page in pages:
            with self.subTest(page=page):
                self.assertTrue(
                    any(
                        fnmatch.fnmatchcase(page, pattern)
                        for pattern in RENDER_TUTORIAL_INPUTS
                    )
                )

    def test_render_tutorial_routing(self) -> None:
        infrastructure = (
            "docs/site/scripts/run-tutorial.mjs",
            "docs/site/scripts/tutorial-runner/toolsets.mjs",
            "docs/site/src/content/docs/tutorials/first-render-document.mdx",
            "docs/site/package.json",
            "crates/registry-render/src/server.rs",
        )
        for path in infrastructure:
            with self.subTest(path=path):
                self.assertTrue(classify(self.workspace, (path,))["render_tutorial"])
        self.assertFalse(
            classify(self.workspace, ("docs/site/src/content/docs/start/registry-render.mdx",))[
                "render_tutorial"
            ]
        )

    def test_documents_tutorial_inputs_cover_the_replayed_tutorial(self) -> None:
        # The Document Store page runs under the runner's `none` toolset from
        # the package.json script, so the script is the registry of what it
        # replays.
        package = json.loads(
            (
                Path(__file__).resolve().parents[2] / "docs/site/package.json"
            ).read_text()
        )
        script = package["scripts"]["check:tutorial:documents"]
        pages = [
            f"docs/site/{word}" for word in script.split() if word.endswith(".mdx")
        ]
        self.assertTrue(pages, "the script must name at least one page")
        for page in pages:
            with self.subTest(page=page):
                self.assertTrue(
                    any(
                        fnmatch.fnmatchcase(page, pattern)
                        for pattern in DOCUMENTS_TUTORIAL_INPUTS
                    )
                )
        self.assertTrue(
            any(
                fnmatch.fnmatchcase("docs/site/scripts/run-tutorial.mjs", pattern)
                for pattern in DOCUMENTS_TUTORIAL_INPUTS
            )
        )

    def test_documents_tutorial_routing(self) -> None:
        infrastructure = (
            "docs/site/scripts/run-tutorial.mjs",
            "docs/site/scripts/tutorial-runner/toolsets.mjs",
            "docs/site/src/content/docs/tutorials/first-documents.mdx",
            "docs/site/package.json",
            "crates/registry-documents-core/src/project.rs",
            "crates/registry-documentsctl/src/main.rs",
        )
        for path in infrastructure:
            with self.subTest(path=path):
                self.assertTrue(
                    classify(self.workspace, (path,))["documents_tutorial"]
                )
        self.assertFalse(
            classify(self.workspace, ("docs/site/src/content/docs/start/documents.mdx",))[
                "documents_tutorial"
            ]
        )

    def test_scheduling_tutorial_inputs_cover_every_replayed_tutorial(self) -> None:
        # Each page's tutorial_test frontmatter is the source of truth for
        # which pages the gate replays; a replayed page missing here would not
        # trigger the job that replays it.
        slugs = replayed_tutorial_pages("scheduling")
        self.assertIn("tutorials/first-scheduling", slugs)
        self.assertIn("configure/scheduling", slugs)
        for slug in slugs:
            with self.subTest(slug=slug):
                page = f"docs/site/src/content/docs/{slug}.mdx"
                self.assertTrue(
                    any(
                        fnmatch.fnmatchcase(page, pattern)
                        for pattern in SCHEDULING_TUTORIAL_INPUTS
                    )
                )

    def test_scheduling_tutorial_routing(self) -> None:
        infrastructure = (
            "docs/site/scripts/run-tutorial.mjs",
            "docs/site/scripts/tutorial-runner/toolsets.mjs",
            "docs/site/src/content/docs/tutorials/first-scheduling.mdx",
            "docs/site/src/content/docs/configure/scheduling.mdx",
            "docs/site/package.json",
            "crates/registry-schedulingctl/src/lib.rs",
            "crates/registry-scheduling/src/http.rs",
        )
        for path in infrastructure:
            with self.subTest(path=path):
                self.assertTrue(classify(self.workspace, (path,))["scheduling_tutorial"])
        # The source-neutral core is linked by both binaries, so a change to
        # it reaches the replay through reverse dependencies.
        self.assertTrue(
            classify(self.workspace, ("crates/registry-scheduling-core/src/lib.rs",))[
                "scheduling_tutorial"
            ]
        )
        # Pages that share the directories and reach none of the replay.
        for path in (
            "docs/site/src/content/docs/start/scheduling.mdx",
            "docs/site/src/content/docs/tutorials/first-casework.mdx",
            "docs/site/scripts/check-messaging-tutorial.sh",
        ):
            with self.subTest(path=path):
                self.assertFalse(classify(self.workspace, (path,))["scheduling_tutorial"])

    def test_breg_evidence_composition_routing(self) -> None:
        # The proof drives bregctl, evidencectl and the Evidence runtime over
        # the reviewed teaching inputs, so a change to any of those three, to a
        # crate they link, or to the inputs themselves must select it.
        for path in (
            "crates/registry-breg/src/evidence_source.rs",
            "crates/registry-bregctl/src/main.rs",
            "crates/registry-evidence/src/source.rs",
            "crates/registry-evidencectl/src/source_cli.rs",
            "crates/registry-evidence-authoring/src/project.rs",
            "products/breg/evidence/registry/registry.yaml",
            "products/breg/evidence/tests/verify-composition.py",
        ):
            with self.subTest(path=path):
                self.assertTrue(
                    classify(self.workspace, (path,))["breg_evidence_composition"]
                )
        # Nothing the proof reads or runs: the pages that narrate the same
        # journey, the archive generator that publishes its inputs, and the
        # driver of the Docker-backed tutorial replay.
        for path in (
            "docs/site/src/content/docs/configure/breg-evidence.mdx",
            "docs/site/scripts/generate-breg-evidence-starter.mjs",
            "docs/site/scripts/run-tutorial.mjs",
        ):
            with self.subTest(path=path):
                self.assertFalse(
                    classify(self.workspace, (path,))["breg_evidence_composition"]
                )
        # The same reviewed inputs and the references that explain them are
        # published, so they also rebuild the documentation.
        for path in (
            "products/breg/evidence/starter/fixtures/record-active.yaml",
            "products/evidence/reference/authoring-projects/SOURCE-EXPORT.md",
            "products/evidence/reference/request-adapter/deployment-projects/SOURCE-CREDENTIAL-ROTATION.md",
        ):
            with self.subTest(path=path):
                self.assertTrue(classify(self.workspace, (path,))["docs"])

    def test_reverse_dependencies_are_included(self) -> None:
        outputs = classify(
            self.workspace,
            ("crates/registry-platform-crypto/src/lib.rs",),
        )
        self.assertIn("registry-platform-crypto", outputs["rust_packages"])

    def test_platform_fuzz_runner_changes_select_platform_gates(self) -> None:
        for path in (
            "products/platform/scripts/run-fuzz-smoke.sh",
            "products/platform/scripts/test_run_fuzz_smoke.py",
        ):
            with self.subTest(path=path):
                outputs = classify(self.workspace, (path,))
                self.assertTrue(outputs["platform_assurance"])
                self.assertTrue(outputs["platform_hygiene"])

    def test_yaml_reader_boundary_inputs_select_platform_hygiene(self) -> None:
        for path in (
            "crates/registry-casework/src/config.rs",
            "crates/registry-breg/tests/documented_access.rs",
            "crates/registry-casework/Cargo.toml",
            "Cargo.toml",
            "crates/registry-breg-mcp/clippy.toml",
            "crates/registry-casework/.clippy.toml",
            ".cargo/config.toml",
            "crates/registry-casework/.cargo/config",
            "products/platform/config-formats.yaml",
            "products/platform/scripts/check-no-cross-origin.sh",
            "products/platform/scripts/test_check_no_cross_origin.py",
            "products/platform/scripts/check-yaml-reader-boundary.sh",
            "products/platform/scripts/check-yaml-reader-boundary.py",
            "products/platform/scripts/test_check_yaml_reader_boundary.py",
            "products/platform/scripts/check-mcp-dependencies.py",
            "products/platform/scripts/test_check_mcp_dependencies.py",
            "products/platform/scripts/check-rstack-dependencies.py",
        ):
            with self.subTest(path=path):
                self.assertTrue(classify(self.workspace, (path,))["platform_hygiene"])

    def test_a_local_action_change_proves_every_job_that_uses_it(self) -> None:
        # The compile cache stands between Cargo and rustc in every Rust job.
        changed = classify(self.workspace, (".github/actions/compile-cache/start.sh",))
        self.assertEqual(classify(self.workspace, (".github/workflows/ci.yml",)), changed)
        self.assertTrue(changed["rust"])

    def test_session_dependency_gate_runs_for_manifest_and_gate_changes(self) -> None:
        for path in (
            "Cargo.toml",
            "crates/registry-session/Cargo.toml",
            "crates/registry-breg/Cargo.toml",
            "products/platform/scripts/check-session-dependencies.py",
            "products/platform/scripts/test_check_session_dependencies.py",
        ):
            with self.subTest(path=path):
                self.assertTrue(classify(self.workspace, (path,))["platform_hygiene"])

        steps = self.workflow_jobs["platform-hygiene"]["steps"]
        commands = [step["run"] for step in steps if "run" in step]
        fixture_test = "python3 -m unittest products/platform/scripts/test_check_session_dependencies.py"
        gate = "python3 products/platform/scripts/check-session-dependencies.py"
        self.assertIn(fixture_test, commands)
        self.assertIn(gate, commands)
        self.assertLess(commands.index(fixture_test), commands.index(gate))

    def test_documentation_alone_skips_platform_hygiene(self) -> None:
        for path in (
            "products/platform/README.md",
            "docs/site/src/content/docs/index.mdx",
        ):
            with self.subTest(path=path):
                self.assertFalse(classify(self.workspace, (path,))["platform_hygiene"])

    def test_shared_reader_changes_select_the_jobs_that_test_it(self) -> None:
        outputs = classify(
            self.workspace, ("crates/registry-platform-yaml/src/structure.rs",)
        )
        platform_shard = next(
            entry
            for entry in rust_shards(outputs)
            if entry["name"] == "platform"
        )
        self.assertIn("registry-platform-yaml", platform_shard["packages"])
        self.assertIn("registry-platform-config", outputs["rust_packages"])
        self.assertTrue(outputs["platform_assurance"])
        self.assertTrue(outputs["config_conformance"])
        for path in (
            "products/platform/fuzz/fuzz_targets/yaml_decode.rs",
            "products/platform/fuzz/fuzz_targets/yaml_reader.rs",
            "products/platform/fuzz/fuzz_targets/yaml_support.rs",
        ):
            with self.subTest(path=path):
                outputs = classify(self.workspace, (path,))
                self.assertTrue(outputs["platform_assurance"])

    def test_dispatch_changes_select_the_job_running_its_postgres_suite(self) -> None:
        # The dispatch core's PostgreSQL suite runs in the Scheduling
        # PostgreSQL job, whose service database it borrows. A dispatch
        # change must schedule that job whether or not a Scheduling crate
        # happens to depend on dispatch.
        for path in (
            "crates/registry-platform-dispatch/src/postgres/dispatcher.rs",
            "crates/registry-platform-dispatch/tests/postgres_dispatch.rs",
        ):
            with self.subTest(path=path):
                outputs = classify(self.workspace, (path,))
                self.assertIn("registry-platform-dispatch", outputs["rust_packages"])
                self.assertTrue(outputs["scheduling_postgres"])

    def test_ci_workflow_change_runs_the_complete_matrix(self) -> None:
        outputs = classify(self.workspace, (".github/workflows/ci.yml",))
        self.assertCountEqual(outputs["rust_packages"], self.workspace.package_names)
        self.assertTrue(outputs["docs"])
        # The workflow does not alter archived bytes; the nightly full sweep
        # replays the archive job's own recipe.
        self.assertFalse(outputs["docs_archives"])
        self.assertNotIn("editors", outputs)

    def test_casework_postgres_job_names_existing_integration_test_targets(self) -> None:
        self.assert_casework_postgres_targets(self.workflow_jobs["casework-postgres"])

    def test_casework_postgres_rejects_skipped_or_nonblocking_aggregate(self) -> None:
        job = self.workflow_jobs["casework-postgres"]
        step, = (
            step for step in job["steps"]
            if "breg_task_context_access_log" in step.get("run", "")
        )
        for scope, change in (
            (job["strategy"]["matrix"], {"exclude": [{"part": "runtime"}]}),
            (job, {"continue-on-error": True}),
            (step, {"shell": "echo {0}"}),
            (step, {"run": "# comment \\\nexit 0\n" + step["run"]}),
        ):
            with (
                self.subTest(change=change),
                patch.dict(scope, change),
                self.assertRaises(AssertionError),
            ):
                self.assert_casework_postgres_targets(job)

    def assert_casework_postgres_targets(self, job: dict[str, Any]) -> None:
        self.assertIs(job.get("continue-on-error", False), False)
        matrix = job["strategy"]["matrix"]
        self.assertEqual(set(matrix), {"part"})
        self.assertIsInstance(matrix["part"], list)
        self.assertIn("runtime", matrix["part"])
        shell = job.get("defaults", {}).get("run", {}).get("shell", self.workflow_shell)
        prefix = ["cargo", "test", "--locked", "-p", "registry-casework", "--features", "postgres-test"]
        required = {
            "review_acceptance_postgres",
            "review_migration_postgres",
            "review_directory_postgres",
            "review_postgres",
            "review_files_postgres",
            "review_http",
            "review_payment_fixture_postgres",
            "breg_review_journey",
            "breg_task_context_access_log",
        }
        databases = ("CASEWORK_REVIEW_TEST_DATABASE_URL", "BREG_TEST_DATABASE_URL")
        targets = set()
        selected = False
        for step in job["steps"]:
            # A backslash in a comment cannot continue it onto the next command.
            run = re.sub(r"(?m)^[ \t]*#.*$", "", step.get("run", ""))
            lines = run.replace("\\\n", "").split("\n")
            commands = (line for line in lines if line.strip(" \t"))
            for index, line in enumerate(commands):
                if "--test" not in line or "\r" in line:
                    continue
                # Only a separate shell word starts a comment. An attached # changes the name.
                args = shlex.split(re.split(r"[ \t]+#", line, maxsplit=1)[0])
                package = next((name for flag, name in pairwise(args) if flag == "-p"), None)
                targets.update((package, name) for flag, name in pairwise(args) if flag == "--test")
                # Check every target file, but only the first command can supply the aggregate.
                if index != 0 or args[:len(prefix)] != prefix:
                    continue
                if step.get("if") != "matrix.part == 'runtime'" or step.get("continue-on-error"):
                    continue
                if step.get("shell", shell) not in {"bash", "sh"}:
                    continue
                env = step.get("env") or {}
                if not all(isinstance(env.get(key), str) and env[key].strip() for key in databases):
                    continue
                # The sealed-package journey skips without the matching operator binaries.
                if env.get("BREGCTL_BIN") != "${{ github.workspace }}/target/debug/bregctl":
                    continue
                if env.get("CASEWORKCTL_BIN") != "${{ github.workspace }}/target/debug/caseworkctl":
                    continue
                # Accept only --test pairs. A filter can select zero tests and still pass.
                selectors = args[len(prefix):]
                if selectors[::2] == ["--test"] * len(required) and set(selectors[1::2]) == required:
                    selected = True
        self.assertTrue(
            selected,
            "casework-postgres must start the runtime step with all eight unfiltered targets "
            "including breg_task_context_access_log, with both databases and CLI paths",
        )
        for package, target in targets:
            with self.subTest(package=package, target=target):
                self.assertTrue(
                    Path(f"crates/{package}/tests", f"{target}.rs").is_file(),
                    f"casework-postgres invokes missing test target {target}",
                )

    def test_messaging_postgres_job_names_existing_integration_test_targets(
        self,
    ) -> None:
        commands = "\n".join(
            str(step.get("run", ""))
            for step in self.workflow_jobs["messaging-postgres"]["steps"]
        )
        targets = set(re.findall(r"--test\s+([a-zA-Z0-9_-]+)", commands))
        self.assertTrue(targets)
        for target in targets:
            with self.subTest(target=target):
                self.assertTrue(
                    Path("crates/registry-messaging/tests", f"{target}.rs").is_file(),
                    f"messaging-postgres invokes missing test target {target}",
                )

    def test_evidence_postgres_job_names_existing_integration_test_targets(
        self,
    ) -> None:
        commands = [
            str(step.get("run", ""))
            for step in self.workflow_jobs["evidence-postgres"]["steps"]
            if "--features postgres-test" in str(step.get("run", ""))
        ]
        self.assertEqual(2, len(commands))
        for command in commands:
            package = re.search(r"-p\s+([a-z0-9-]+)", command).group(1)
            targets = re.findall(r"--test\s+([a-zA-Z0-9_-]+)", command)
            self.assertTrue(targets)
            for target in targets:
                with self.subTest(package=package, target=target):
                    self.assertTrue(
                        Path("crates", package, "tests", f"{target}.rs").is_file(),
                        f"evidence-postgres invokes missing test target {target}",
                    )

    def test_messaging_checkpoint_is_the_one_schema_drift_step(self) -> None:
        # The checkpoint runs every schema-feature test of the runtime crate,
        # the drift tests among them, so no second step repeats them. That
        # leaves the checkpoint step as the only drift gate: it must run
        # unconditionally, unfiltered, and in a job that review selects.
        checkpoint = "products/messaging/scripts/check-checkpoint.sh"
        drift_scripts = (checkpoint, "products/messaging/scripts/check-schemas.sh")
        carriers = [
            (name, step)
            for name, job in self.workflow_jobs.items()
            for step in job.get("steps", ())
            if any(script in str(step.get("run", "")) for script in drift_scripts)
        ]
        self.assertEqual(["messaging-postgres"], [name for name, _ in carriers])
        step = carriers[0][1]
        self.assertEqual(f"{PinnedYamlGateStepTest.PINNED} {checkpoint}", step["run"])
        self.assertNotIn("if", step)
        self.assertNotIn("continue-on-error", step)
        self.assertEqual(
            ["cargo test --locked --quiet -p registry-messaging --features schema"],
            [
                line.strip()
                for line in Path(checkpoint).read_text().splitlines()
                if "--features schema" in line
            ],
        )
        for path in (
            "crates/registry-messaging/src/schema.rs",
            "crates/registry-messaging-core/src/lib.rs",
            "products/messaging/generated/registry-messaging.openapi.json",
            "products/messaging/generated/authoring/project.schema.json",
            "products/messaging/generated/runtime/runtime.schema.json",
        ):
            with self.subTest(path=path):
                self.assertTrue(
                    classify(self.workspace, (path,), pull_request=True)[
                        "messaging_postgres"
                    ]
                )

    def test_docs_only_change_skips_rust(self) -> None:
        outputs = classify(
            self.workspace,
            ("docs/site/src/content/docs/reference/glossary.mdx",),
        )
        self.assertFalse(outputs["rust"])
        self.assertEqual(outputs["rust_matrix"], {"include": []})
        self.assertTrue(outputs["docs"])
        self.assertFalse(outputs["docs_archives"])

    def test_deployment_changes_run_chart_contract_without_rust(self) -> None:
        outputs = classify(self.workspace, ("deploy/helm/registry-stack/values.yaml",), pull_request=True)
        self.assertTrue(outputs["deployment"])
        self.assertFalse(outputs["rust"])
        self.assertFalse(classify(self.workspace, ("README.md",), pull_request=True)["deployment"])
        self.assertTrue(classify(self.workspace, (), full_sweep=True)["deployment"])

    def test_bregctl_apply_warnings_run_the_deployment_tests(self) -> None:
        # The operator accepts exactly the successor warnings bregctl prints,
        # and its tests read them from this file.
        outputs = classify(
            self.workspace, ("crates/registry-bregctl/src/apply_lifecycle.rs",), pull_request=True
        )
        self.assertTrue(outputs["deployment"])

    def test_a_shipped_function_host_module_and_its_lists_run_the_runtime_module_test(self) -> None:
        # The deployment job runs tests/test_runtime_modules.py, which compares
        # each list of the function host's modules with its imports.
        outputs = classify(
            self.workspace, ("deploy/examples/business-registration/store.mjs",), pull_request=True
        )
        selected = {name for name, value in outputs.items() if value is True}
        self.assertLessEqual(
            {"deployment", "reference_host_smoke", "service_previews", "chart_cluster", "typescript_clients"},
            selected,
        )
        self.assertFalse(outputs["rust"])
        for path in ("release/scripts/release_candidate.py", "release/scripts/build-release-image.sh"):
            with self.subTest(path=path):
                self.assertTrue(classify(self.workspace, (path,), pull_request=True)["deployment"])

    def test_reference_host_function_inputs_run_the_reference_host_job(self) -> None:
        # The deployment job reads no client source. The reference host job runs
        # the service function tests against the built client.
        for path in (
            "clients/typescript/generate-service.ts",
            "clients/typescript/core.ts",
            "clients/typescript/holder-function.ts",
            "clients/typescript/preview/build.mjs",
            "clients/typescript/preview/host.mjs",
            "clients/typescript/package.json",
        ):
            with self.subTest(path=path):
                outputs = classify(self.workspace, (path,), pull_request=True)
                self.assertTrue(outputs["reference_host_smoke"])
                self.assertFalse(outputs["deployment"])
                self.assertFalse(outputs["rust"])
        outputs = classify(self.workspace, ("clients/typescript/browser.ts",), pull_request=True)
        self.assertFalse(outputs["deployment"])

    def test_the_fixture_contract_the_service_function_tests_build_against_runs_the_reference_host_job(self) -> None:
        # The reference host's service bundle compiles its functions against this
        # list contract, so a fixture-only change still runs those tests.
        outputs = classify(
            self.workspace, ("clients/typescript/tests/fixtures/breg-list.openapi.json",), pull_request=True
        )
        self.assertTrue(outputs["reference_host_smoke"])

    def test_deployment_pins_node_before_running_the_reference_host_wrapper(self) -> None:
        steps = self.workflow_jobs["deployment"]["steps"]
        setup = next(step for step in steps if step.get("name") == "Setup Node")
        self.assertTrue(setup["uses"].startswith("actions/setup-node@"))
        self.assertEqual("24.11.0", setup["with"]["node-version"])
        contracts = next(step for step in steps if step.get("name") == "Test deployment contracts")
        self.assertIn("unittest discover", contracts["run"])
        self.assertLess(steps.index(setup), steps.index(contracts))

    def test_evidence_code_and_product_contracts_select_its_shards_and_drift_gate(self) -> None:
        # A runtime change reaches the real Evidence router consumers, including
        # the Casework institutional exchange acceptance through its dev dependency.
        outputs = classify(self.workspace, ("crates/registry-evidence/src/source.rs",))
        self.assertTrue(outputs["evidence_contracts"])
        self.assertIn("registry-evidence", outputs["rust_packages"])
        self.assertEqual(
            {entry["name"] for entry in rust_shards(outputs)},
            {"casework", "developer-tools", "discovery", "evidence", "flow"},
        )

        # A products/evidence path belongs to no crate directory, so it seeds
        # every Evidence package and its closure runs wider than the runtime
        # crate's. The language server reads the authoring form, so a change
        # reaches the developer tooling that has to keep agreeing with it. A
        # product contract cannot say in advance which package it constrains,
        # so the closure reaches every dependent shard.
        for path in (
            "products/evidence/contracts/source-contract.yaml",
            "products/evidence/OPERATOR-CONTRACT.md",
            "products/evidence/reference/request-adapter/deployment-projects/dhis2-adult-status/bundle/fixtures/cases.yaml",
        ):
            with self.subTest(path=path):
                outputs = classify(self.workspace, (path,))
                self.assertTrue(outputs["evidence_contracts"])
                self.assertIn("registry-evidence", outputs["rust_packages"])
                self.assertEqual(
                    {entry["name"] for entry in rust_shards(outputs)},
                    {
                        "breg",
                        "casework",
                        "coordinator",
                        "discovery",
                        "evidence",
                        "flow",
                        "developer-tools",
                        "stack-client",
                    },
                )

    def test_an_authoring_form_change_runs_the_language_server_that_reads_it(self) -> None:
        # registry-language-server links registry-evidence-authoring to index
        # an adopter's Evidence documents. A change to the authoring form can
        # therefore break a language-server session or dependent build without
        # touching a host, so the closure has to carry it into their shards.
        # BReg also validates its
        # exported Evidence fragments against this form in a test, so the
        # direct dev-dependency selects the BReg test shard without propagating
        # through BReg's own dependents.
        outputs = classify(self.workspace, AUTHORING_FORM_CHANGE)
        self.assertTrue(outputs["evidence_contracts"])
        self.assertEqual(
            {entry["name"] for entry in rust_shards(outputs)},
            {"breg", "evidence", "developer-tools"},
        )
        self.assertIn("registry-language-server", outputs["rust_packages"])

        # The language server also dev-depends on the authoring form for its
        # own test suite. Repeating the closure over normal edges alone ties
        # the language-server routing claim to the link it actually compiles.
        strict = classify(
            Workspace(normal_dependency_metadata(self.metadata)),
            AUTHORING_FORM_CHANGE,
        )
        self.assertEqual(
            {entry["name"] for entry in rust_shards(strict)},
            {"evidence", "developer-tools"},
        )
        self.assertIn("registry-language-server", strict["rust_packages"])

    def test_language_server_routing_follows_its_dependency_closure(
        self,
    ) -> None:
        for path in (
            "crates/registry-evidence-authoring/src/lib.rs",
            "crates/registry-language-server/src/lib.rs",
        ):
            with self.subTest(path=path):
                outputs = classify(self.workspace, (path,))
                self.assertIn("registry-language-server", outputs["rust_packages"])
                self.assertIn(
                    "developer-tools",
                    {entry["name"] for entry in rust_shards(outputs)},
                )
                self.assertNotIn("editors", outputs)

        client_outputs = classify(
            self.workspace,
            ("crates/registry-evidence-client/src/lib.rs",),
        )
        self.assertNotIn("editors", client_outputs)

    def test_a_casework_schema_change_runs_its_drift_check_on_a_pull_request(
        self,
    ) -> None:
        # The casework test shard carries the schema drift step, so a pull
        # request that touches a committed schema has to select it.
        for path in (
            "products/casework/generated/project/project.schema.json",
            "products/casework/generated/runtime/runtime.schema.json",
            "crates/registry-casework-core/src/config.rs",
        ):
            with self.subTest(path=path):
                outputs = classify(self.workspace, (path,), pull_request=True)
                self.assertIn(
                    "casework",
                    {entry["name"] for entry in rust_shards(outputs)},
                )

    def test_a_test_only_editor_edge_does_not_satisfy_the_authoring_routing(
        self,
    ) -> None:
        # The check above is only worth its name if it can tell the two edges
        # apart, so hold it against the workspace where it must not hold: the
        # language server keeps the test-only dependency and loses the one it
        # compiles against. A dev edge still selects that direct test suite,
        # but cannot create a normal reverse-dependency cascade.
        mutated = dev_only_dependency_metadata(
            self.metadata,
            consumer="registry-language-server",
            dependency="registry-evidence-authoring",
        )

        blind = classify(Workspace(mutated), AUTHORING_FORM_CHANGE)
        self.assertIn("registry-language-server", blind["rust_packages"])
        self.assertNotIn("registryctl", blind["rust_packages"])

        strict = classify(
            Workspace(normal_dependency_metadata(mutated)),
            AUTHORING_FORM_CHANGE,
        )
        self.assertNotIn("registry-language-server", strict["rust_packages"])
        self.assertEqual(
            {entry["name"] for entry in rust_shards(strict)},
            {"developer-tools", "evidence"},
        )

    def test_binding_only_change_runs_contracts_but_not_the_tutorial_job(self) -> None:
        # A Node-binding-only change has no bearing on any tutorial's shell
        # commands or fixtures, so it must not replay them; but the binding's
        # own source neutrality still needs the contracts gate to run.
        outputs = classify(
            self.workspace,
            ("crates/registry-evidence-client-node/src/lib.rs",),
        )
        self.assertFalse(outputs["evidence_tutorial"])
        self.assertTrue(outputs["evidence_contracts"])
        self.assertTrue(outputs["client_bindings"])
        self.assertEqual(
            {entry["name"] for entry in rust_shards(outputs)},
            {"evidence"},
        )

    def test_breg_client_change_stays_on_breg_surfaces(self) -> None:
        outputs = classify(
            self.workspace,
            ("crates/registry-breg-client/src/lib.rs",),
        )
        self.assertTrue(outputs["breg_contracts"])
        self.assertIn("registry-breg", outputs["rust_packages"])
        # bregctl examples uses the SDK's recoverable write-attempt contract.
        self.assertIn("registry-bregctl", outputs["rust_packages"])
        # The parked adapter connector links the client behind its feature,
        # so a client change runs the adapter shard beside the BReg
        # surfaces. Flow's separately locked host also links this client.
        self.assertEqual(
            {entry["name"] for entry in rust_shards(outputs)},
            {"adapter", "breg", "casework", "coordinator", "flow", "stack-client", "developer-tools", "mcp"},
        )
        self.assertEqual(set(outputs["rust_packages"]) & set(SHARDS["flow"]), {"registry-flow-delivery"})

    def test_registry_record_change_runs_the_breg_client_and_facade(self) -> None:
        outputs = classify(
            self.workspace,
            ("crates/registry-record/src/lib.rs",),
        )
        self.assertTrue(outputs["breg_contracts"])
        self.assertTrue(BREG_PACKAGES & set(outputs["rust_packages"]))
        self.assertLessEqual(STACK_CLIENT_PACKAGES, set(outputs["rust_packages"]))

    def test_casework_authority_changes_replay_the_stock_breg_composition(self) -> None:
        for path in ("crates/registry-casework/src/task_grants.rs", "crates/registry-casework/src/auth.rs", "crates/registry-casework-core/src/task_grant.rs"):
            with self.subTest(path=path):
                self.assertTrue(classify(self.workspace, (path,))["breg_contracts"])

    def test_casework_task_approval_journey_runs_wherever_its_inputs_change(
        self,
    ) -> None:
        # The casework-postgres job owns the stock-issuer task approval
        # journey through Evidence, BReg, and Scheduling. It must run on every
        # change that selects the BReg product gate and on every change to the
        # Scheduling runtime whose probe example the journey builds. A change
        # that joins the BReg contracts lane only for another product's
        # provisioning journey does not select the BReg product gate.
        paths = [f"{root}/src/lib.rs" for root in self.workspace.roots.values()]
        paths.extend(
            (
                "products/registry-record/schema/registry-record-v1.schema.json",
                "crates/registry-casework/src/task_grants.rs",
                "crates/registry-casework-core/src/task_grant.rs",
                "crates/registry-thunderid-tooling/src/local.rs",
                "crates/registry-scheduling/examples/scheduling-auth-probe.rs",
                "crates/registry-scheduling-core/src/lib.rs",
            )
        )
        for path in paths:
            with self.subTest(path=path):
                outputs = classify(self.workspace, (path,))
                provisioning_only = matches(path, *PROVISION_JOURNEY_INPUTS) and not (
                    set(outputs["rust_packages"]) & BREG_PACKAGES
                )
                if (outputs["breg_contracts"] and not provisioning_only) or (
                    "registry-scheduling" in outputs["rust_packages"]
                ):
                    self.assertTrue(outputs["casework_postgres"])
        scheduling = classify(
            self.workspace,
            ("crates/registry-scheduling/examples/scheduling-auth-probe.rs",),
        )
        self.assertTrue(scheduling["casework_postgres"])

    def test_issuer_tooling_change_runs_the_replacement_journeys(self) -> None:
        outputs = classify(self.workspace, ("crates/registry-thunderid-tooling/src/local.rs",))
        self.assertIn("registry-thunderid-tooling", outputs["rust_packages"])
        self.assertTrue(outputs["evidence_tutorial"])
        self.assertTrue(outputs["breg_tutorial"])
        self.assertTrue(outputs["casework_tutorial"])

    def test_oid4vci_change_runs_rust_contracts_and_its_registered_tutorial(self) -> None:
        outputs = classify(
            self.workspace,
            ("crates/registry-evidence-oid4vci/src/lib.rs",),
        )
        self.assertIn("registry-evidence-oid4vci", outputs["rust_packages"])
        self.assertTrue(outputs["evidence_contracts"])
        self.assertTrue(outputs["evidence_tutorial"])
        self.assertEqual(
            {entry["name"] for entry in rust_shards(outputs)},
            {"developer-tools", "evidence"},
        )

    def test_mcp_gateway_change_runs_in_the_breg_shard(self) -> None:
        outputs = classify(
            self.workspace,
            ("crates/registry-breg-mcp/src/gateway.rs",),
        )
        self.assertIn("registry-breg-mcp", outputs["rust_packages"])
        breg = next(
            entry
            for entry in rust_shards(outputs)
            if entry["name"] == "breg"
        )
        self.assertIn("registry-breg-mcp", breg["packages"])
        mcp = next(
            entry
            for entry in rust_shards(outputs)
            if entry["name"] == "mcp"
        )
        self.assertEqual(mcp["packages"], ["registry-mcp"])
        # Its command tree reaches the docs only through the catalog test.
        command = classify(self.workspace, ("crates/registry-breg-mcp/src/cli.rs",))
        self.assertFalse(command["docs"])
        self.assertIn("registry-cli-docs", command["rust_packages"])

    def test_shared_mcp_edge_and_generic_runtime_run_in_the_mcp_shard(self) -> None:
        edge = classify(
            self.workspace,
            ("crates/registry-mcp-edge/src/core.rs",),
            pull_request=True,
        )
        edge_mcp = next(
            entry
            for entry in rust_shards(edge)
            if entry["name"] == "mcp"
        )
        self.assertEqual(
            edge_mcp["packages"],
            ["registry-mcp", "registry-mcp-edge"],
        )
        self.assertIn("registry-breg-mcp", edge["rust_packages"])
        self.assertTrue(edge["breg_contracts"])

        runtime = classify(
            self.workspace,
            ("crates/registry-mcp/src/casework.rs",),
            pull_request=True,
        )
        self.assertEqual(
            rust_shards(runtime),
            [
                {
                    "name": "mcp",
                    "packages": ["registry-mcp"],
                    "all_features": False,
                },
                {
                    "name": "developer-tools",
                    "packages": ["registry-cli-docs"],
                    "all_features": False,
                },
            ],
        )
        # The mcp shard shares a job, which still runs only what is selected.
        mcp_job = next(row for row in runtime["rust_matrix"]["include"] if "mcp" in row["shards"])
        self.assertEqual(("mcp", ["registry-mcp"]), (mcp_job["name"], mcp_job["packages"]))
        # The configured staff provider is now proved through real Casework/BReg.
        self.assertTrue(runtime["breg_contracts"])

    def test_native_citizen_journey_inputs_select_the_existing_postgres_lane(self) -> None:
        for path in (
            "crates/registry-breg-mcp/tests/native_citizen.rs",
            "crates/registry-breg-mcp/tests/support/citizen_project.rs",
            "crates/registry-breg-mcp/src/gateway.rs",
            "crates/registry-breg-review/tests/support/mod.rs",
            "crates/registry-breg-review/src/lib.rs",
            "crates/registry-breg-mcp/tests/support/breg_service.rs",
        ):
            with self.subTest(path=path):
                outputs = classify(
                    self.workspace, (path,), pull_request=True, ci_full=True
                )
                self.assertTrue(outputs["breg_contracts"])
                self.assertTrue(
                    any(
                        lane.startswith("postgres:")
                        for lane in outputs["breg_contracts_lanes"]
                    )
                )

    def test_native_citizen_journey_runs_with_built_services_and_owned_postgres(self) -> None:
        workflow = Path(".github/workflows/ci.yml").read_text()
        job = workflow.split("\n  breg-contracts:\n", 1)[1].split(
            "\n  breg-postgres-18:\n", 1
        )[0]
        step = job.split(
            "      - name: Native citizen gateway and review authority journey\n", 1
        )[1].split("\n      # The native worker", 1)[0]
        # The journey runs exactly once, on the first PostgreSQL shard.
        self.assertIn(f"if: matrix.lane == 'postgres:1/{BREG_POSTGRES_SHARDS}'", step)
        self.assertIn("shell: bash", step)
        # The fixture reads the job-wide BREG_TEST_DATABASE_URL directly.
        self.assertIn('echo "BREG_TEST_DATABASE_URL=', job)
        self.assertNotIn("COORDINATOR_", step)
        for variable, binary in (
            ("BREG_BIN", "breg"),
            ("BREGCTL_BIN", "bregctl"),
            ("BREG_REVIEW_NATIVE_BIN", "breg-review"),
        ):
            with self.subTest(binary=binary):
                self.assertIn(
                    f"{variable}: ${{{{ github.workspace }}}}/target/debug/{binary}", step
                )
                self.assertIn(f"--bin {binary}", step)
        self.assertIn("cargo build --locked", step)
        self.assertIn("--features registry-breg/postgres-test", step)
        self.assertIn(
            "cargo test --locked -p registry-breg-mcp --test native_citizen", step
        )
        self.assertIn(
            "-- --ignored --exact "
            "native_citizen_gateway_and_review_share_engine_owned_authority "
            "--test-threads=1",
            step,
        )
        self.assertIn("test result: ok\\. 1 passed", step)
        self.assertIn(
            "async fn native_citizen_gateway_and_review_share_engine_owned_authority()",
            Path("crates/registry-breg-mcp/tests/native_citizen.rs").read_text(),
        )

    def test_native_staff_mcp_inputs_select_real_product_postgres_proof(self) -> None:
        for path in (
            "crates/registry-mcp/src/casework.rs",
            "crates/registry-mcp/tests/native_casework.rs",
            "crates/registry-casework-client/src/client.rs",
            "crates/registry-casework-breg/src/lib.rs",
            "crates/registry-casework-core/src/adapter.rs",
        ):
            with self.subTest(path=path):
                outputs = classify(self.workspace, (path,), pull_request=True, ci_full=True)
                self.assertTrue(outputs["breg_contracts"])
                self.assertIn(f"postgres:1/{BREG_POSTGRES_SHARDS}", outputs["breg_contracts_lanes"])
        steps = self.workflow_jobs["breg-contracts"]["steps"]
        step = next(item for item in steps if item.get("name") == "Native delegated staff MCP authority journey")
        self.assertEqual(step["if"], f"matrix.lane == 'postgres:1/{BREG_POSTGRES_SHARDS}'")
        self.assertEqual(step["shell"], "bash")
        run = step["run"]
        for token in (
            "set -euo pipefail",
            "registry-casework/postgres-test",
            "CASEWORK_MCP_TEST_DATABASE_URL=",
            "cargo test --locked -p registry-mcp --test native_casework",
            "--ignored --exact native_staff_gateway_preserves_delegated_read_authority",
            "test result: ok\\. 1 passed",
        ):
            self.assertIn(token, run)
        for name in ("BREG_BIN", "BREGCTL_BIN", "CASEWORK_BIN", "CASEWORKCTL_BIN", "REGISTRY_STACK_FIXTURES_ROOT"):
            self.assertIn(name, step["env"])

    def test_review_page_source_runs_catalog_and_posture_docs(self) -> None:
        # `breg-review`'s Clap tree is built in its lib.rs, which the
        # registry-cli-docs snapshot test holds to the committed catalog. The
        # same file owns a DevelopmentSetting used in the posture reference.
        outputs = classify(
            self.workspace,
            ("crates/registry-breg-review/src/lib.rs",),
        )
        self.assertTrue(outputs["docs"])
        self.assertIn("registry-breg-review", outputs["rust_packages"])
        self.assertIn("registry-cli-docs", outputs["rust_packages"])
        self.assertFalse(
            classify(
                self.workspace, ("crates/registry-breg-review/src/pages.rs",)
            )["docs"]
        )

    def test_the_python_binding_and_its_sdk_replay_the_tutorial_that_imports_them(
        self,
    ) -> None:
        # `request-evidence-from-an-application` builds the Python binding and
        # asks for an assertion through it, so the binding, the SDK beneath it
        # and the verifier beneath that are all tutorial source under test.
        # Leaving any of them out is how a client that cannot authenticate
        # against an evidencectl deployment reached a published tutorial.
        for path in (
            "crates/registry-evidence-client-py/src/convert.rs",
            "crates/registry-evidence-client/src/private_key_jwt.rs",
            "crates/registry-evidence-verifier/src/lib.rs",
        ):
            with self.subTest(path=path):
                outputs = classify(self.workspace, (path,))
                self.assertTrue(outputs["evidence_tutorial"])

    def test_python_binding_only_change_runs_its_own_job_and_the_tutorial(
        self,
    ) -> None:
        # The tutorial reaches the binding through one journey. The npm suite,
        # the type-drift check and the Python unittest suite are what cover the
        # rest of its API, so earning a tutorial trigger must not cost a binding
        # its own job.
        outputs = classify(
            self.workspace,
            ("crates/registry-evidence-client-py/src/lib.rs",),
        )
        self.assertTrue(outputs["client_bindings"])
        self.assertTrue(outputs["evidence_tutorial"])

    def test_typescript_clients_run_for_their_sources_and_generation_inputs(
        self,
    ) -> None:
        for path in (
            "crates/registry-discovery/openapi.json",
            "products/evidence/generated/registry-evidence-oid4vp.openapi.json",
            "products/render/generated/registry-render.openapi.json",
            "clients/typescript/core.ts",
            "clients/typescript/package-lock.json",
            "clients/typescript/tests/webhook.test.ts",
            "products/platform/scripts/check-client-assumptions.py",
            "products/platform/scripts/test_check_client_assumptions.py",
            "products/evidence/generated/registry-evidence-oid4vci.openapi.json",
            "products/casework/generated/registry-casework.openapi.json",
            "products/coordinator/generated/openapi/coordinator.openapi.json",
            "products/documents/generated/registry-documents.openapi.json",
            "products/evidence/generated/registry-evidence.openapi.json",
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
        ):
            with self.subTest(path=path):
                self.assertTrue(classify(self.workspace, (path,))["typescript_clients"])

    def test_a_document_selects_the_client_that_is_tested_against_it(self) -> None:
        root = Path.cwd()
        tested = 0
        for source in sorted(root.glob("crates/*/src/openapi_tests.rs")):
            for document in re.findall(r'include_str!\(\s*"([^"]+\.json)"', source.read_text(encoding="utf-8")):
                path = (source.parent / document).resolve().relative_to(root).as_posix()
                with self.subTest(source=source.parts[-3], path=path):
                    self.assertIn(source.parts[-3], classify(self.workspace, (path,))["rust_packages"])
                tested += 1
        self.assertGreaterEqual(tested, 4)

    def test_typescript_clients_ignore_unrelated_changes(self) -> None:
        self.assertFalse(
            classify(self.workspace, ("docs/site/README.md",))["typescript_clients"]
        )

    def test_typescript_task_fixture_contracts_select_the_client_gate(self) -> None:
        test = Path("clients/typescript/tests/tasks-response-contracts.test.ts").read_text(
            encoding="utf-8"
        )
        inputs = set(re.findall(r"readJson\('\.\./\.\./\.\./(products/[^']+)\b'\)", test))
        self.assertEqual(inputs, {
            "products/breg/generated/facility/generated/openapi.json",
            "products/casework/generated/registry-casework.openapi.json",
            "products/documents/generated/registry-documents.openapi.json",
        })
        for path in sorted(inputs):
            with self.subTest(path=path):
                self.assertTrue(classify(self.workspace, (path,))["typescript_clients"])

    def test_typescript_clients_run_in_every_complete_sweep(self) -> None:
        self.assertTrue(classify(self.workspace, (), run_all=True)["typescript_clients"])
        self.assertTrue(
            classify(self.workspace, (), full_sweep=True)["typescript_clients"]
        )
        self.assertTrue(
            classify(self.workspace, (".github/workflows/ci.yml",))["typescript_clients"]
        )

    def test_typescript_clients_run_the_whole_compact_launcher_suite(self) -> None:
        for path in (
            "prototypes/compact/functions_host.py",
            "prototypes/compact/functions.test.mjs",
            "prototypes/compact/uv.lock",
            "crates/registry-compact/src/main.rs",
            "products/messaging/examples/starter/templates/appointment-reminder/1/template.yaml",
            "products/platform/examples/service-previews/permit-review/service.yaml",
            "clients/typescript/preview/host.mjs",
            "deploy/examples/business-registration/host.mjs",
            "scripts/cargo_runtime_library_path.py",
        ):
            with self.subTest(path=path):
                self.assertTrue(classify(self.workspace, (path,))["typescript_clients"])
        steps = self.workflow_jobs["typescript-clients"]["steps"]
        names = [step.get("name") for step in steps]
        compact = steps[names.index("Test the compact launcher")]
        self.assertNotIn("if", compact)
        # The Functions host needs the built client and the reference host dependencies.
        for earlier in ("Build", "Test the reference host store against PostgreSQL", "Install uv for the compact launcher"):
            self.assertLess(names.index(earlier), steps.index(compact))
        logical_lines = compact["run"].splitlines()
        self.assertEqual([words for line in logical_lines if (words := shlex.split(line, comments=True))], [
            ["set", "-euo", "pipefail"],
            ["export", "PATH=/usr/lib/postgresql/16/bin:$PATH"],
            ["export", "TMPDIR=$RUNNER_TEMP/compact"],
            ["install", "-d", "-m", "0700", "$TMPDIR"],
            ["uv", "run", "--frozen", "--project", "prototypes/compact",
             "python", "-m", "unittest", "discover", "-s", "prototypes/compact"],
            ["node", "--test", "prototypes/compact/functions.test.mjs"],
        ])

    def test_typescript_clients_run_the_reference_store_against_their_postgres(self) -> None:
        for path in (
            "deploy/examples/business-registration/store.mjs",
            "deploy/examples/business-registration/package-lock.json",
            "deploy/examples/business-registration/tests/store-postgres.test.mjs",
            "deploy/examples/business-registration/tests/migrations.test.mjs",
            "deploy/examples/business-registration/tests/function-parity.test.mjs",
            "deploy/examples/business-registration/tests/raw-http.mjs",
            "deploy/examples/business-registration/tests/service-bundle.mjs",
            "deploy/examples/business-registration/tests/statistics-bundle.mjs",
            "deploy/examples/business-registration/tests/stream-answers.mjs",
            "deploy/examples/business-registration/migrations.mjs",
            "clients/typescript/functions/store.ts",
            "clients/typescript/tests/store-suite.ts",
        ):
            with self.subTest(path=path):
                self.assertTrue(classify(self.workspace, (path,))["typescript_clients"])
        job = self.workflow_jobs["typescript-clients"]
        self.assertEqual(job["services"]["postgres"]["env"]["POSTGRES_DB"], "session")
        steps = job["steps"]
        names = [step.get("name") for step in steps]
        store = steps[names.index("Test the reference host store against PostgreSQL")]
        self.assertNotIn("if", store)
        self.assertEqual(
            store["env"],
            {
                "REGISTRY_STORE_TEST_DATABASE_URL": "postgresql://session:session_test@localhost:"
                "${{ job.services.postgres.ports['5432'] }}/session",
                "REGISTRY_MIGRATIONS_TEST_DATABASE_URL": "postgresql://session:session_test@localhost:"
                "${{ job.services.postgres.ports['5432'] }}/session",
            },
        )
        # The store suite wants an empty database, so it runs before the Session journeys use it.
        self.assertLess(names.index("Setup Node"), steps.index(store))
        self.assertLess(steps.index(store), names.index("Check preview Session sign-in and renewal journeys"))
        logical_lines = store["run"].replace("\\\n", "").splitlines()
        commands = [words for line in logical_lines if (words := shlex.split(line, comments=True))]
        # A skipped test is a failure: without a database every test in the file skips and passes.
        self.assertEqual(commands, [
            ["set", "-euo", "pipefail"],
            ["recipe=$GITHUB_WORKSPACE/deploy/examples/business-registration"],
            ["report=$RUNNER_TEMP/store-postgres.tap"],
            ["parity=$RUNNER_TEMP/store-parity.tap"],
            ["npm", "--prefix", "$recipe", "ci", "--ignore-scripts", "--no-audit", "--no-fund"],
            [
                "node", "--test", "--test-reporter=spec", "--test-reporter-destination=stdout",
                "--test-reporter=tap", "--test-reporter-destination=$report",
                "$recipe/tests/store-postgres.test.mjs", "$recipe/tests/migrations.test.mjs",
            ],
            # The store parity case through a function runs after the store suite, on the same
            # database, because the parity host's expiry cleanup would take entries the suite counts.
            [
                "REFERENCE_CLIENT_PACKAGE=$GITHUB_WORKSPACE/clients/typescript",
                "node", "--test", "--test-reporter=spec", "--test-reporter-destination=stdout",
                "--test-reporter=tap", "--test-reporter-destination=$parity",
                "$recipe/tests/function-parity.test.mjs",
            ],
            ["for", "tap", "in", "$report", "$parity;", "do"],
            ["if", "!", "grep", "-qx", "# skipped 0", "$tap;", "then"],
            ["echo", "::error::A PostgreSQL store, migration or store parity test skipped, so it proved nothing."],
            ["exit", "1"],
            ["fi"],
            ["done"],
        ])

    def test_python_composition_and_release_client_example_run_native_clients(self) -> None:
        for path in (
            "products/platform/examples/python-composition/service.py",
            "products/platform/examples/python-composition/uv.lock",
            "products/coordinator/examples/reviewed-notice/released_client.py",
            "products/coordinator/examples/reviewed-notice/tests/test_released_client.py",
        ):
            with self.subTest(path=path):
                self.assertTrue(classify(self.workspace, (path,))["client_bindings"])

    def test_changelogs_keep_release_checks_without_seeding_product_crates(self) -> None:
        source = "crates/registry-session/src/lib.rs"
        for file in Path("products").glob("*/CHANGELOG.md"):
            path = file.as_posix()
            for pr in (True, False):
                with self.subTest(path=path, pr=pr):
                    out = classify(self.workspace, (path,), pull_request=pr)
                    self.assertTrue(out["release_tool"])
                    self.assertFalse(out["rust"])
                    self.assertEqual([], rust_shards(out))
                    if path == "products/manifest/CHANGELOG.md":
                        self.assertTrue(out["docs"])
                    # The platform jobs build crates; none reads the changelog.
                    self.assertFalse(out["platform_assurance"])
                    mixed = classify(self.workspace, (source, path), pull_request=pr)
                    self.assertEqual(mixed["rust_packages"], classify(self.workspace, (source,))["rust_packages"])
        out = classify(self.workspace, ("products/new/CHANGELOG.md",))
        self.assertEqual(set(self.workspace.package_names), set(out["rust_packages"]))
        out = classify(self.workspace, ("products/render/nested/CHANGELOG.md",))
        self.assertEqual(
            self.workspace.affected_packages({"registry-render"}) | {"registry-rstack"},
            set(out["rust_packages"]),
        )

    def test_changelogs_do_not_suppress_scheduling_integration_tests(self) -> None:
        out = classify(self.workspace, ("products/scheduling/CHANGELOG.md", "crates/registry-scheduling/src/lib.rs"))
        self.assertTrue(out["release_tool"])
        self.assertTrue(out["rust"])
        steps = {step["name"]: step for step in self.workflow_jobs["rust-policy"]["steps"]}
        self.assertNotIn("if", steps["Install uv"])
        self.assertNotIn("if", steps["Test Scheduling integrations"])
        for suite in ("calendar-busy", "finite-series", "operational-reporting"):
            self.assertIn(suite, steps["Test Scheduling integrations"]["run"])

    def test_assembled_clients_keep_native_packaging_and_tutorial_coverage(self) -> None:
        for path in (
            "crates/registry-stack-client-node/render/client.js",
            "crates/registry-stack-client-node/package.json",
            "crates/registry-stack-client-py/python/registry_client/__init__.py",
            "crates/registry-stack-client-py/pyproject.toml",
        ):
            for pr in (True, False):
                with self.subTest(path=path, pr=pr):
                    out = classify(self.workspace, (path,), pull_request=pr)
                    for gate in ("client_bindings", "release_tool", "release_source_proof", "docs"):
                        self.assertTrue(out[gate], gate)
                    for gate in ("breg_tutorial", "casework_tutorial", "evidence_tutorial"):
                        self.assertEqual(not pr, out[gate], gate)
                    if path.endswith("/package.json"):
                        self.assertTrue(out["typescript_clients"])
                    self.assertFalse(out["rust"])
                    self.assertFalse(rust_shards(out))

    def test_assembled_clients_keep_embedded_types_and_unknown_files_in_rust(self) -> None:
        node = "crates/registry-stack-client-node/"
        types = node + "casework/client.d.ts"
        source = "crates/registry-casework/src/lib.rs"
        expected = classify(self.workspace, (source,))["rust_packages"]
        self.assertIn("registry-casework", expected)
        self.assertEqual(expected, classify(self.workspace, (types,))["rust_packages"])
        self.assertEqual(expected, classify(self.workspace, (node + "index.js", source))["rust_packages"])
        for name in ("src/lib.rs", "Cargo.toml", "future.input"):
            out = classify(self.workspace, (node + name,))
            self.assertEqual(set(self.workspace.package_names), set(out["rust_packages"]))
        full = classify(self.workspace, (node + "index.js",), full_sweep=True)
        self.assertEqual(set(self.workspace.package_names), set(full["rust_packages"]))

    def test_documents_node_binding_selects_native_clients(self) -> None:
        for path in (
            "crates/registry-documents-client/src/lib.rs",
            "crates/registry-documents-client-node/client.js",
            "crates/registry-stack-client-node/documents/client.js",
        ):
            with self.subTest(path=path):
                self.assertTrue(classify(self.workspace, (path,))["client_bindings"])

    def test_source_and_installed_clients_run_independently(self) -> None:
        job = self.workflow_jobs["client-bindings"]
        self.assertEqual(job["strategy"]["matrix"], {"suite": ["source", "installed"]})
        self.assertIs(job["strategy"]["fail-fast"], False)
        conditions = {step["name"]: step.get("if") for step in job["steps"]}
        for name in ("Checkout", "Cache Cargo registry"):
            self.assertIsNone(conditions[name])
        for name in ("Setup Node", "Build and test Node bindings", "Build and test Python bindings"):
            self.assertEqual(conditions[name], "matrix.suite == 'source'")
        for name in (
            "Install uv",
            "Test direct Python composition with the exact checkout client",
            "Test released-client Coordinator example",
        ):
            self.assertEqual(conditions[name], "matrix.suite == 'installed'")

    def test_native_bindings_reuse_python_bootstraps_and_keep_node_gates(self) -> None:
        steps = {
            step["name"]: step for step in self.workflow_jobs["client-bindings"]["steps"]
        }
        # Exercise the actual loops without installing packages or building addons.
        trace = r"""
            unset PATH
            record() { printf '%s %s\n' "${PWD##*/}" "$*"; }
            npm() { record npm "$@"; }
            python3() { record python3 "$@"; }
            cargo() { record cargo "$@"; }
            cmp() { record cmp "$@"; }
        """
        calls: dict[str, list[str]] = {}
        for language in ("Node", "Python"):
            script = steps[f"Build and test {language} bindings"]["run"]
            output = subprocess.check_output(["bash", "-c", trace + script], text=True)
            for line in output.splitlines():
                package, command = line.split(" ", 1)
                calls.setdefault(package, []).append(command)

        facade = "registry-stack-client-node"
        self.assertSetEqual(set(calls), NATIVE_BINDING_PACKAGES | {facade})
        license_check = "cmp ../../LICENSE LICENSE"
        self.assertEqual(
            calls[facade], ["npm ci", "npm test", "npm run check:types", license_check]
        )
        for package in sorted(NATIVE_BINDING_PACKAGES):
            with self.subTest(package=package):
                crate = Path("crates") / package
                if package.endswith("-node"):
                    self.assertEqual(
                        calls[package],
                        ["npm ci", "npm run build:debug", "npm test", "npm run check:types", license_check],
                    )
                else:
                    self.assertEqual(
                        calls[package], ["python3 -m unittest discover -s tests/python -v", license_check]
                    )
                    bootstrap = runpy.run_path(str(crate / "tests/python/bootstrap.py"))
                    failure = subprocess.CalledProcessError(1, "cargo")
                    with patch("subprocess.run", side_effect=failure) as build:
                        with self.assertRaises(subprocess.CalledProcessError):
                            bootstrap["ensure_built"]()
                    build.assert_called_once_with(
                        ["cargo", "build", "--locked", "-p", package, "--lib",
                         "--features", f"{package}/extension-module"],
                        cwd=Path.cwd(),
                        check=True,
                    )

    def test_render_bindings_and_facades_run_native_clients(self) -> None:
        for path in (
            "crates/registry-render-client-node/src/lib.rs",
            "crates/registry-render-client-py/src/lib.rs",
            "crates/registry-stack-client-node/render/client.js",
            "crates/registry-stack-client-py/python/registry_client/__init__.py",
        ):
            with self.subTest(path=path):
                self.assertTrue(classify(self.workspace, (path,))["client_bindings"])

    def test_shared_napi_loader_normalizer_runs_native_clients(self) -> None:
        outputs = classify(self.workspace, ("scripts/normalize-napi-loader.js",))
        self.assertTrue(outputs["client_bindings"])

    def test_casework_bindings_run_the_native_client_job(self) -> None:
        # The Casework bindings are covered only by the shared native-client
        # job, and the Python one also ships in the assembled package the
        # application tutorial imports.
        for path in (
            "crates/registry-casework-client-node/src/lib.rs",
            "crates/registry-casework-client-py/src/lib.rs",
        ):
            with self.subTest(path=path):
                self.assertTrue(classify(self.workspace, (path,))["client_bindings"])
        self.assertTrue(
            classify(
                self.workspace, ("crates/registry-casework-client-py/src/lib.rs",)
            )["evidence_tutorial"]
        )

    def test_messaging_bindings_run_the_native_client_job(self) -> None:
        # The Messaging bindings are covered only by the shared native-client
        # job, and the Python one also ships in the assembled package the
        # application tutorial imports.
        for path in (
            "crates/registry-messaging-client-node/src/lib.rs",
            "crates/registry-messaging-client-py/src/lib.rs",
        ):
            with self.subTest(path=path):
                outputs = classify(self.workspace, (path,))
                self.assertTrue(outputs["client_bindings"])
                self.assertTrue(outputs["messaging_contracts"])
        self.assertTrue(
            classify(
                self.workspace, ("crates/registry-messaging-client-py/src/lib.rs",)
            )["evidence_tutorial"]
        )

    def test_scheduling_bindings_run_the_native_client_job(self) -> None:
        # The Scheduling bindings are covered only by the shared native-client
        # job, and the Python one also ships in the assembled package the
        # application tutorial imports.
        for path in (
            "crates/registry-scheduling-client-node/src/lib.rs",
            "crates/registry-scheduling-client-py/src/lib.rs",
        ):
            with self.subTest(path=path):
                outputs = classify(self.workspace, (path,))
                self.assertTrue(outputs["client_bindings"])
                self.assertTrue(outputs["scheduling_contracts"])
        self.assertTrue(
            classify(
                self.workspace, ("crates/registry-scheduling-client-py/src/lib.rs",)
            )["evidence_tutorial"]
        )

    def test_a_scheduling_client_change_also_runs_the_binding_job(self) -> None:
        # Both bindings are Cargo path-dependents of the Rust client, so a
        # client change can alter the native surface the packages wrap.
        outputs = classify(
            self.workspace, ("crates/registry-scheduling-client/src/lib.rs",)
        )
        self.assertTrue(outputs["client_bindings"])
        self.assertIn("registry-scheduling-client-node", outputs["rust_packages"])
        self.assertIn("registry-scheduling-client-py", outputs["rust_packages"])

    def test_coordinator_bindings_run_the_native_client_job(self) -> None:
        # The Coordinator bindings are covered only by the shared native-client
        # job, and the Python one also ships in the assembled package the
        # application tutorial imports.
        for path in (
            "crates/registry-coordinator-client-node/src/lib.rs",
            "crates/registry-coordinator-client-py/src/lib.rs",
        ):
            with self.subTest(path=path):
                outputs = classify(self.workspace, (path,))
                self.assertTrue(outputs["client_bindings"])
                self.assertIn(
                    path.split("/")[1], outputs["rust_packages"]
                )
        self.assertTrue(
            classify(
                self.workspace, ("crates/registry-coordinator-client-py/src/lib.rs",)
            )["evidence_tutorial"]
        )

    def test_a_coordinator_client_change_also_runs_the_binding_job(self) -> None:
        # Both bindings are Cargo path-dependents of the Rust client, so a
        # client change can alter the native surface the packages wrap.
        outputs = classify(
            self.workspace, ("crates/registry-coordinator-client/src/lib.rs",)
        )
        self.assertTrue(outputs["client_bindings"])
        self.assertIn("registry-coordinator-client-node", outputs["rust_packages"])
        self.assertIn("registry-coordinator-client-py", outputs["rust_packages"])

    def test_an_sdk_or_verifier_change_also_runs_the_binding_job(self) -> None:
        # Both bindings are Cargo path-dependents of the SDK and the verifier,
        # so either can change the native surface or the error envelope the
        # packages wrap. Selecting the job from changed paths alone would skip
        # the npm suite, the type-drift check, and the Python unittest suite for
        # exactly the changes most able to break them.
        for path in (
            "crates/registry-discovery-client/src/client.rs",
            "crates/registry-evidence-client/src/client.rs",
            "crates/registry-evidence-verifier/src/lib.rs",
        ):
            with self.subTest(path=path):
                outputs = classify(self.workspace, (path,))
                self.assertTrue(outputs["client_bindings"])
                if "registry-discovery-client" in path:
                    self.assertIn(
                        "registry-discovery-client-node", outputs["rust_packages"]
                    )
                    self.assertIn(
                        "registry-discovery-client-py", outputs["rust_packages"]
                    )
                    continue
                self.assertIn(
                    "registry-evidence-client-node", outputs["rust_packages"]
                )
                self.assertIn("registry-evidence-client-py", outputs["rust_packages"])

    def test_current_contract_gates_replace_the_retired_notary_gate(self) -> None:
        workflow = Path(".github/workflows/ci.yml").read_text(encoding="utf-8")
        self.assertIn("\n  discovery-contracts:\n", workflow)
        self.assertIn("products/discovery/scripts/check-contracts.sh", workflow)
        self.assertIn(
            "node docs/site/scripts/run-tutorial.mjs --gate discovery", workflow
        )
        self.assertNotIn("products/discovery/scripts/test-adopter-tutorial.sh", workflow)
        self.assertIn("\n  evidence-contracts:\n", workflow)
        self.assertIn("products/evidence/scripts/check-contracts.sh", workflow)
        self.assertIn(
            "products/evidence/scripts/check-source-neutrality.sh", workflow
        )
        self.assertNotIn("\n  notary-contracts:\n", workflow)
        self.assertNotIn("notary_contracts", workflow)

        self.assertIn("\n  breg-contracts:\n", workflow)
        self.assertIn("name: Base Registry Engine product contracts", workflow)
        self.assertIn(
            "products/breg/scripts/check-contracts.sh", workflow
        )
        self.assertIn(
            "products/breg/scripts/test-postgres.sh", workflow
        )
        self.assertIn(
            "products/breg/scripts/test-adopter-workflow.sh", workflow
        )

        rust_result = workflow.split("\n  rust-result:\n", 1)[1].split(
            "\n  release-tool:\n", 1
        )[0]
        self.assertIn("\n      - discovery-contracts\n", rust_result)
        self.assertIn("\n      - evidence-contracts\n", rust_result)
        self.assertIn("\n      - breg-contracts\n", rust_result)
        self.assertNotIn("\n      - notary-contracts\n", rust_result)

    def test_breg_contracts_pin_postgresql_and_use_the_product_entry_points(
        self,
    ) -> None:
        workflow = Path(".github/workflows/ci.yml").read_text(encoding="utf-8")
        breg_job = workflow.split(
            "\n  breg-contracts:\n", 1
        )[1].split("\n  identifiers:\n", 1)[0]

        self.assertIn(
            "postgis/postgis@sha256:01a6a70e41e6c4467c8f55f6063555ed72db2d6662cd0d571040d42eadaeb6f6",
            breg_job,
        )
        self.assertIn(
            "ports:\n          - 5432/tcp",
            breg_job,
        )
        self.assertIn(
            "DATABASE_PORT: ${{ job.services.postgres.ports['5432'] }}",
            breg_job,
        )
        self.assertIn(
            "BREG_TEST_DATABASE_URL=postgresql://breg:breg_test@localhost:${DATABASE_PORT}/breg",
            breg_job,
        )
        self.assertIn(
            "BREG_TEST_TLS_DATABASE_URL=postgresql://breg:breg_test@localhost:${DATABASE_PORT}/breg",
            breg_job,
        )
        self.assertIn(
            "BREG_TEST_TLS_HOSTNAME_MISMATCH_DATABASE_URL=postgresql://breg:breg_test@127.0.0.1:${DATABASE_PORT}/breg",
            breg_job,
        )
        self.assertIn(
            "POSTGRES_CONTAINER_ID: ${{ job.services.postgres.id }}",
            breg_job,
        )
        self.assertIn(
            "TLS_CA_PEM_PATH: ${{ runner.temp }}/breg-postgres-trusted-ca.pem",
            breg_job,
        )
        self.assertIn(
            "uses: astral-sh/setup-uv@36300bab3f61b84e19f32b6bd26b7897f3c7e951",
            breg_job,
        )
        self.assertIn('version: "0.11.16"', breg_job)
        for entry_point in (
            "products/breg/scripts/check-contracts.sh",
            "products/breg/scripts/check-client-contract.sh",
            "products/breg/scripts/check-mcp-gateway-boundary.sh",
            "products/breg/scripts/check-service-dependencies.sh",
            "products/breg/scripts/test-postgres.sh",
            "products/breg/scripts/test-postgres-tls.sh",
            "products/breg/scripts/test-adopter-workflow.sh",
            "products/breg/scripts/test-backup-restore.sh",
            "products/breg/quickstart/run.sh --smoke",
        ):
            with self.subTest(entry_point=entry_point):
                self.assertIn(entry_point, breg_job)

    def test_discovery_contracts_pins_node_for_the_tutorial_runner(self) -> None:
        workflow = Path(".github/workflows/ci.yml").read_text(encoding="utf-8")
        discovery_job = workflow.split("\n  discovery-contracts:\n", 1)[1].split(
            "\n  casework-postgres:\n", 1
        )[0]

        self.assertIn(
            "uses: actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce",
            discovery_job,
        )
        self.assertIn("node-version: 24.11.0", discovery_job)
        self.assertIn("cache: npm", discovery_job)
        self.assertIn(
            "cache-dependency-path: docs/site/package-lock.json\n", discovery_job
        )

    def test_archive_content_is_immutable_during_routine_docs_changes(self) -> None:
        current_content = classify(
            self.workspace,
            ("docs/site/src/content/docs/reference/glossary.mdx",),
        )
        archive_lock = classify(
            self.workspace,
            ("docs/site/src/data/archive-lock.yaml",),
        )
        archive_assembler = classify(
            self.workspace,
            ("docs/site/scripts/assemble-archives.mjs",),
        )
        self.assertFalse(current_content["docs_archives"])
        self.assertTrue(archive_lock["docs_archives"])
        self.assertTrue(archive_assembler["docs_archives"])

    def test_archive_dependent_scripts_select_archive_verification(self) -> None:
        for path in (
            "docs/site/scripts/check-built-links.mjs",
            "docs/site/scripts/check-seo.mjs",
            "docs/site/scripts/docsets.mjs",
        ):
            with self.subTest(path=path):
                outputs = classify(self.workspace, (path,))
                self.assertTrue(outputs["docs_archives"])

    def test_release_or_classifier_changes_skip_historical_archive_rebuilds(
        self,
    ) -> None:
        for path in (
            ".github/scripts/ci_changes.py",
            ".github/workflows/docs-pages.yml",
            ".github/workflows/release.yml",
        ):
            with self.subTest(path=path):
                outputs = classify(self.workspace, (path,))
                self.assertFalse(outputs["docs_archives"])

    def test_full_sweep_selects_all_gates_and_owned_rust_packages(self) -> None:
        outputs = classify(self.workspace, (), full_sweep=True)
        for key, value in outputs.items():
            if isinstance(value, bool):
                with self.subTest(gate=key):
                    self.assertTrue(value)
        self.assertEqual(outputs["rust_packages"], sorted(self.workspace.package_names))
        self.assertEqual(
            {entry["name"]: entry["packages"] for entry in rust_shards(outputs)},
            {name: sorted(packages) for name, packages in SHARDS.items()},
        )

    def test_event_router_changes_select_complete_rust_proof(self) -> None:
        outputs = classify(self.workspace, (".github/scripts/ci_event_routing.py",))
        self.assertEqual(outputs["rust_packages"], sorted(self.workspace.package_names))

    def test_cargo_runtime_helper_changes_select_complete_rust_proof(self) -> None:
        for path in (
            "scripts/cargo-runtime-library-path.sh",
            "scripts/cargo_runtime_library_path.py",
        ):
            with self.subTest(path=path):
                outputs = classify(self.workspace, (path,))
                self.assertEqual(
                    outputs["rust_packages"], sorted(self.workspace.package_names)
                )

    def test_run_all_does_not_rebuild_immutable_archives_without_changed_paths(self) -> None:
        outputs = classify(self.workspace, (), run_all=True)
        self.assertTrue(outputs["docs"])
        self.assertFalse(outputs["docs_archives"])

    def test_run_all_keeps_archive_sensitive_changed_paths(self) -> None:
        outputs = classify(
            self.workspace,
            ("docs/site/scripts/archive-bundle.mjs",),
            run_all=True,
        )
        self.assertTrue(outputs["docs"])
        self.assertTrue(outputs["docs_archives"])

    def test_docs_pages_deploys_main_and_accepts_optional_dispatch(self) -> None:
        workflow = Path(".github/workflows/docs-pages.yml").read_text(encoding="utf-8")
        trigger_block = workflow.split("\npermissions:", 1)[0].rstrip()
        self.assertEqual(
            trigger_block,
            """name: Deploy RegistryStack Docs
run-name: Deploy RegistryStack Docs ${{ inputs.released_tag }} (${{ inputs.request_id }})

on:
  push:
    branches:
      - main
  workflow_dispatch:
    inputs:
      released_tag:
        description: Optional exact public docs-bearing release tag
        required: false
        type: string
      docs_sha256:
        description: Optional SHA-256 of that released documentation archive
        required: false
        type: string
      request_id:
        description: Optional release publication correlation ID
        required: false
        type: string
""".rstrip(),
        )

    def test_cli_reference_inputs_run_docs(self) -> None:
        # The docs job renders the CLI pages from the committed catalog and
        # the workspace version, and reads nothing else outside docs/site.
        self.assertEqual(
            {pattern for pattern, _source in CLI_REFERENCE_INPUTS},
            {"Cargo.toml", "crates/registry-cli-docs/catalog.json"},
        )
        for _pattern, source in CLI_REFERENCE_INPUTS:
            with self.subTest(source=source):
                self.assertTrue(Path(source).is_file())
                self.assertTrue(classify(self.workspace, (source,))["docs"])

    def test_command_changes_reach_docs_only_through_the_catalog(self) -> None:
        # A Clap change runs the registry-cli-docs snapshot test, which fails
        # until the catalog is regenerated; the catalog diff then runs docs.
        def snapshot_shard(outputs: dict[str, Any]) -> list[str]:
            return next(
                (
                    row["packages"]
                    for row in rust_shards(outputs)
                    if row["name"] == "developer-tools"
                ),
                [],
            )

        clap = classify(self.workspace, ("crates/registry-bregctl/src/lib.rs",))
        self.assertFalse(clap["docs"])
        self.assertIn("registry-cli-docs", snapshot_shard(clap))
        catalog = classify(
            self.workspace, ("crates/registry-cli-docs/catalog.json",)
        )
        self.assertTrue(catalog["docs"])
        self.assertIn("registry-cli-docs", snapshot_shard(catalog))

    def test_operator_docs_outside_the_site_run_docs(self) -> None:
        """The docs release-pin suite scans docker/README.md directly."""
        outputs = classify(self.workspace, ("docker/README.md",))
        self.assertTrue(outputs["docs"])
        self.assertFalse(outputs["rust"])

    def test_every_repo_docs_source_runs_docs(self) -> None:
        """Each current page the site generates from repo-docs.yaml is scanned
        by the docs suite, so a change to its owning source runs docs."""
        root = Path(__file__).resolve().parents[2]
        manifest = yaml.safe_load(
            (root / "docs/site/src/data/repo-docs.yaml").read_text(encoding="utf-8")
        )
        sources = {
            entry["src"]
            for repo in manifest["repos"].values()
            for entry in repo.get("docs", ())
        }
        self.assertIn("products/evidence/README.md", sources)
        self.assertEqual(repo_docs_sources(root), sources)
        for source in sorted(sources):
            with self.subTest(source=source):
                self.assertTrue(classify(self.workspace, (source,))["docs"])

    def test_casework_command_changes_select_the_catalog_test_and_product_checks(
        self,
    ) -> None:
        for path in (
            "crates/registry-casework/src/runtime.rs",
            "crates/registry-caseworkctl/src/lib.rs",
            "crates/registry-caseworkctl/src/main.rs",
        ):
            with self.subTest(path=path):
                outputs = classify(self.workspace, (path,))
                self.assertFalse(outputs["docs"])
                self.assertTrue(outputs["casework_postgres"])
                selected = {row["name"] for row in rust_shards(outputs)}
                self.assertIn("casework", selected)
                self.assertIn("developer-tools", selected)

    def test_messaging_command_changes_select_the_catalog_test_and_product_checks(
        self,
    ) -> None:
        for path in (
            "crates/registry-messaging/src/runtime.rs",
            "crates/registry-messagingctl/src/lib.rs",
            "crates/registry-messagingctl/src/main.rs",
        ):
            with self.subTest(path=path):
                outputs = classify(self.workspace, (path,))
                self.assertFalse(outputs["docs"])
                self.assertTrue(outputs["messaging_postgres"])
                selected = {row["name"] for row in rust_shards(outputs)}
                self.assertIn("messaging", selected)
                self.assertIn("developer-tools", selected)

    def test_rstack_dev_changes_run_the_harnesses_that_drive_it(self) -> None:
        """The BReg quickstart, statistics workflow, tutorials and the Adapter
        GovStack journey start their services with `rstack dev`, so a change to
        the tool or its library selects the jobs that run them."""
        for path in (
            "crates/registry-rstack/src/main.rs",
            "crates/registry-rstack-dev/src/lib.rs",
        ):
            outputs = classify(self.workspace, (path,))
            for output in ("breg_contracts", "breg_tutorial", "adapter_contracts"):
                with self.subTest(path=path, output=output):
                    self.assertTrue(outputs[output])

    def test_development_host_changes_select_the_rstack_shard(self) -> None:
        """Changes to the development runner or its hosts select rstack."""
        for path, packages in (
            (
                "crates/registry-rstack-dev/src/lib.rs",
                {"registry-rstack-dev", "registry-rstack"},
            ),
            ("crates/registry-bregctl/src/lib.rs", {"registry-rstack"}),
            ("crates/registry-caseworkctl/src/lib.rs", {"registry-rstack"}),
            ("crates/registry-adapterctl/src/lib.rs", {"registry-rstack"}),
            ("crates/registry-coordinator/src/cli.rs", {"registry-rstack"}),
            ("crates/registry-discoveryctl/src/lib.rs", {"registry-rstack"}),
            ("crates/registry-documentsctl/src/lib.rs", {"registry-rstack"}),
            ("crates/registry-evidencectl/src/lib.rs", {"registry-rstack"}),
            ("crates/registry-messagingctl/src/lib.rs", {"registry-rstack"}),
            ("crates/registry-render/src/cli.rs", {"registry-rstack"}),
            ("crates/registry-schedulingctl/src/lib.rs", {"registry-rstack"}),
        ):
            with self.subTest(path=path):
                outputs = classify(self.workspace, (path,))
                selected = next(
                    (
                        row["packages"]
                        for row in rust_shards(outputs)
                        if row["name"] == "developer-tools"
                    ),
                    [],
                )
                self.assertLessEqual(packages, set(selected))

    def test_service_preview_route_parity_selects_both_gateway_sources(self) -> None:
        for path in (
            "clients/typescript/preview/tests/route-parity.mjs",
            "clients/typescript/preview/tests/route-parity-fixtures.mjs",
            "crates/registry-session/src/gateway/verify.rs",
            "deploy/examples/business-registration/edge.yaml",
            "deploy/examples/business-registration/session.yaml",
            "products/platform/examples/service-previews/permit-review/dev.yaml",
        ):
            with self.subTest(path=path):
                outputs = classify(self.workspace, (path,))
                self.assertTrue(outputs["service_previews"])
                self.assertTrue(outputs["typescript_clients"])
        steps = self.workflow_jobs["typescript-clients"]["steps"]
        parity = next(step for step in steps if step.get("name") == "Check service preview browser route parity")
        self.assertIn("needs.changes.outputs.service_previews", parity["if"])
        self.assertIn("route-parity.mjs", parity["run"])
        build = next(step for step in steps if step.get("name") == "Build Session for preview gateway tests")
        self.assertIn("-p registry-session", build["run"])
        self.assertNotIn("-p registry-rstack ", build["run"])
        self.assertLess(steps.index(build), steps.index(parity))

    def test_candidate_host_overlays_run_the_function_host_network_render(self) -> None:
        # Both jobs run the function host network test over every composition,
        # these release overlays included. The reference host smoke job
        # requires Compose to do it.
        for path in (
            "release/scripts/candidate-host.compose.yaml",
            "release/scripts/candidate-host-casework.compose.yaml",
            "release/scripts/candidate-host-workflow.compose.yaml",
        ):
            with self.subTest(path=path):
                outputs = classify(self.workspace, (path,), pull_request=True)
                self.assertTrue(outputs["deployment"])
                self.assertTrue(outputs["reference_host_smoke"])
                self.assertTrue(outputs["release_tool"])

    def test_reference_host_egress_policy_gets_a_live_proxy_check(self) -> None:
        for path in (
            "deploy/examples/business-registration/egress.conf",
            "deploy/examples/business-registration/function-node.sh",
            "deploy/examples/business-registration/tcp-egress.compose.yaml",
            "deploy/examples/business-registration/tests/test-egress.sh",
        ):
            with self.subTest(path=path):
                self.assertTrue(classify(self.workspace, (path,))["reference_host_smoke"])
        steps = self.workflow_jobs["reference-host-smoke"]["steps"]
        setup = next(step for step in steps if step["name"] == "Setup Node")
        dockerfile = (Path(__file__).resolve().parents[2] / "deploy/examples/business-registration/Dockerfile").read_text()
        self.assertIn(f'FROM node:{setup["with"]["node-version"]}-alpine', dockerfile)
        proof = next(step for step in steps if step["name"] == "Verify the function egress proxy")
        self.assertEqual(proof["if"], "matrix.profile == 'breg'")
        self.assertIn('npm --prefix "$recipe" ci', proof["run"])
        self.assertIn('bash "$recipe/tests/test-egress.sh"', proof["run"])

    def test_the_upgrade_profile_starts_from_the_one_recorded_release(self) -> None:
        for path in (
            "release/scripts/rehearse-upgrade.py",
            "release/scripts/breg_answers.py",
            "deploy/examples/business-registration/tests/rehearse-upgrade.sh",
            "deploy/examples/business-registration/tests/upgrade-from.txt",
            "deploy/examples/business-registration/reviewed-notice/README.md",
            "crates/registry-coordinator/src/lib.rs",
        ):
            with self.subTest(path=path):
                outputs = classify(self.workspace, (path,), pull_request=True)
                self.assertTrue(outputs["reference_host_smoke"])
                self.assertTrue(outputs["ci_binaries"])
        # A manifest does not name the old release, so it says nothing about the upgrade.
        manifest = classify(self.workspace, ("release/manifests/registry-stack-beta-51.yaml",), pull_request=True)
        self.assertFalse(manifest["reference_host_smoke"])
        self.assertFalse(manifest["ci_binaries"])
        steps = self.workflow_jobs["reference-host-smoke"]["steps"]
        only = "matrix.profile == 'workflow-upgrade'"
        cosign = next(step for step in steps if step["name"] == "Install cosign for the upgrade rehearsal")
        rehearsal = next(step for step in steps if step["name"] == "Rehearse the upgrade from a published release")
        report = next(step for step in steps if step["name"] == "Upload the upgrade report")
        self.assertEqual([only] * 3, [step["if"] for step in (cosign, rehearsal, report)])
        self.assertLess(steps.index(cosign), steps.index(rehearsal))
        self.assertNotIn("continue-on-error", rehearsal)
        run = rehearsal["run"]
        # A newly published release must not change what this job tests.
        self.assertIn('tag=$(<"$recipe/tests/upgrade-from.txt")', run)
        self.assertNotRegex(run, r"v[0-9]+\.[0-9]+")
        self.assertIn('--fetch-only --compact-set --from-tag "$tag"', run)
        self.assertIn('git fetch --depth 1 --no-tags origin "refs/tags/$tag:refs/tags/$tag"', run)
        self.assertIn('bash "$recipe/tests/rehearse-upgrade.sh" "$tag"', run)
        self.assertEqual("error", report["with"]["if-no-files-found"])
        self.assertIn(report["with"]["path"].rsplit("/", 1)[1], run)

    def test_a_workspace_version_change_rehearses_the_upgrade(self) -> None:
        # A release pull request changes the version in Cargo.toml, and the lock entries of the workspace members.
        lock = LockChange(frozenset(), False, "workspace versions only")
        for paths, change in ((("Cargo.toml",), None), (("Cargo.toml", "Cargo.lock"), lock)):
            with self.subTest(paths=paths):
                outputs = classify(self.workspace, paths, pull_request=True, lock_change=change)
                self.assertTrue(outputs["reference_host_smoke"])
                self.assertTrue(outputs["ci_binaries"])
        self.assertIn("workflow-upgrade", self.workflow_jobs["reference-host-smoke"]["strategy"]["matrix"]["profile"])

    def test_reference_host_changes_require_both_browser_profiles(self) -> None:
        for path in (
            "deploy/examples/business-registration/casework/compose.yaml",
            "clients/typescript/browser.ts",
            "clients/typescript/core.ts",
            "clients/typescript/tsconfig.browser.json",
            "crates/registry-session/src/signin.rs",
            "crates/registry-casework/src/lib.rs",
            "crates/registry-breg/src/lib.rs",
            "products/platform/examples/service-previews/business-registration/dev.yaml",
            "products/platform/examples/service-previews/delegate-invitation/dev.yaml",
            "products/platform/examples/service-previews/delegate-invitation/project/registry.yaml",
            "products/breg/scripts/test-business-registration-claim.py",
            "products/breg/scripts/test-delegate-invitation.py",
            "products/coordinator/examples/reviewed-notice/workflow.yaml",
            "products/coordinator/examples/reviewed-notice-service/service.yaml",
            "products/breg/acceptance/reviewed-evidence-journey/casework/casework.yaml",
            "products/casework/contracts/source-pair-routes.json",
            "crates/registry-coordinator/src/lib.rs",
            "crates/registry-messaging/src/lib.rs",
        ):
            with self.subTest(path=path):
                self.assertTrue(classify(self.workspace, (path,))["reference_host_smoke"])
        self.assertFalse(classify(self.workspace, ("README.md",))["reference_host_smoke"])
        job = self.workflow_jobs["reference-host-smoke"]
        steps = [step.get("run", "") for step in job["steps"]]
        self.assertTrue(any("REFERENCE_COMPOSE_REQUIRED=1" in run and "test_function_host_network.py" in run
                            for run in steps))
        self.assertIn("needs.changes.outputs.reference_host_smoke", job["if"])
        self.assertCountEqual(job["strategy"]["matrix"]["profile"],
                              ["breg", "breg-ledger", "casework", "coordinator", "coordinator-image", "workflow",
                               "workflow-image", "workflow-process", "workflow-online-held", "workflow-online-released",
                               "workflow-upgrade", "source"])
        self.assertIn("reference-host-smoke", self.workflow_jobs["ci-result"]["needs"])
        # Both profiles run the shared CI-profile binaries; neither compiles.
        self.assertIn("reference_host_smoke", CI_BINARY_CONSUMERS)
        self.assertEqual(["changes", "ci-binaries", "ci-image-binaries"], job["needs"])
        for step in job["steps"]:
            self.assertNotIn("cargo", step.get("run", ""))
        unpack = next(
            step["run"] for step in job["steps"]
            if step.get("name") == "Unpack the shared CI-profile binaries"
        )
        self.assertIn(
            'tar -C "${RUNNER_TEMP}/ci-binaries" -xf "${RUNNER_TEMP}/ci-binaries.tar"', unpack
        )
        script = Path("deploy/examples/business-registration/tests/run-reference.sh").read_text()
        self.assertIn(
            "Pass the absolute directory containing the CI-profile or release-profile binaries",
            script,
        )
        browser = next(
            step for step in job["steps"]
            if step.get("name") == "Run the reference host and verify its browser receipt"
        )
        self.assertEqual(
            "matrix.profile == 'breg' || matrix.profile == 'casework' || matrix.profile == 'coordinator'",
            browser["if"],
        )
        chromium = next(step for step in job["steps"] if "install-chromium.sh" in step.get("run", ""))
        self.assertEqual(
            browser["if"] + " || matrix.profile == 'breg-ledger' || matrix.profile == 'coordinator-image'", chromium["if"]
        )
        self.assertLess(job["steps"].index(chromium), job["steps"].index(browser))
        build = next(step for step in job["steps"] if 'npm --prefix "$client" run build' in step.get("run", ""))
        self.assertNotIn("if", build)
        run = browser["run"]
        logical_lines = run.replace("\\\n", "").splitlines()
        commands = [words for line in logical_lines if (words := shlex.split(line, comments=True))]
        # Pin the sequence so an earlier successful exit cannot bypass either check.
        self.assertEqual(commands, [
            ["set", "-euo", "pipefail"],
            ["recipe=$GITHUB_WORKSPACE/deploy/examples/business-registration"],
            ["client=$GITHUB_WORKSPACE/clients/typescript"],
            [
                "REFERENCE_YAML_MODULE=$client/node_modules/yaml/dist/index.js",
                "node", "--test", "$recipe/tests/receipt.test.mjs", "$recipe/tests/routes.test.mjs",
                "$recipe/tests/relays.test.mjs", "$recipe/tests/prepare-inputs.test.mjs",
                "$recipe/tests/operator-steps.test.mjs", "$recipe/tests/coordinator.test.mjs",
                "$recipe/tests/door-probe.test.mjs", "$recipe/tests/provided-ledger.test.mjs",
                "$recipe/tests/ledger-logs.test.mjs",
            ],
            [
                "REFERENCE_CLIENT_PACKAGE=$client",
                "python3", "-B", "-m", "unittest", "discover", "-s", "$recipe/tests", "-p", "test_host_node.py",
            ],
            [
                "REFERENCE_COMPOSE_REQUIRED=1",
                "python3", "-B", "-m", "unittest", "discover", "-s", "$recipe/tests",
                "-p", "test_function_host_network.py",
            ],
            ["claim_args=()"],
            ["if", "[[", "$REFERENCE_PROFILE", "==", "breg", "]];", "then"],
            ["claim_args=(--claim)"],
            ["fi"],
            [
                "bash", "$recipe/tests/run-reference.sh", "${claim_args[@]}", "$REFERENCE_PROFILE",
                "$RUNNER_TEMP/ci-binaries",
                "$client/node_modules/playwright-core/index.mjs", "$client/node_modules/yaml/dist/index.js",
                "$RUNNER_TEMP/reference-host-receipt.json",
            ],
        ])
        ledger = next(
            step for step in job["steps"]
            if step.get("name") == "Run the BReg reference host without a claim"
        )
        self.assertEqual("matrix.profile == 'breg-ledger'", ledger["if"])
        self.assertEqual([shlex.split(line) for line in ledger["run"].replace("\\\n", "").splitlines()], [
            ["set", "-euo", "pipefail"],
            ["recipe=$GITHUB_WORKSPACE/deploy/examples/business-registration"],
            ["client=$GITHUB_WORKSPACE/clients/typescript"],
            [
                "bash", "$recipe/tests/run-reference.sh", "breg", "$RUNNER_TEMP/ci-binaries",
                "$client/node_modules/playwright-core/index.mjs", "$client/node_modules/yaml/dist/index.js",
                "$RUNNER_TEMP/reference-host-receipt.json",
            ],
        ])
        # Each profile that writes the browser receipt uploads it.
        checked = next(step for step in job["steps"] if step.get("name") == "Upload the checked browser receipt")
        self.assertEqual(
            "matrix.profile != 'coordinator-image' && !startsWith(matrix.profile, 'workflow-')", checked["if"]
        )
        claim = next(
            step for step in job["steps"]
            if step.get("name") == "Verify BReg claim configuration and PostgreSQL state"
        )
        uv = next(step for step in job["steps"] if step.get("name") == "Install uv for the BReg claim proof")
        node = next(step for step in job["steps"] if step.get("name") == "Setup Node")
        self.assertEqual(uv["if"], "matrix.profile == 'breg'")
        self.assertLess(job["steps"].index(uv), job["steps"].index(node))
        self.assertEqual(claim["if"], "matrix.profile == 'breg'")
        self.assertEqual([shlex.split(line) for line in claim["run"].splitlines()], [
            ["set", "-euo", "pipefail"],
            ["proof=$GITHUB_WORKSPACE/products/breg/scripts/test-business-registration-claim.py"],
            ["binaries=$RUNNER_TEMP/ci-binaries"],
            ["uv", "run", "--script", "$proof", "config", "--bregctl", "$binaries/bregctl"],
            ["uv", "run", "--script", "$proof", "postgres", "--bregctl", "$binaries/bregctl",
             "--breg", "$binaries/breg"],
        ])
        delegate = next(
            step for step in job["steps"]
            if step.get("name") == "Verify BReg delegate invitation PostgreSQL state"
        )
        self.assertLess(job["steps"].index(claim), job["steps"].index(delegate))
        self.assertEqual(delegate["if"], "matrix.profile == 'breg'")
        self.assertEqual([shlex.split(line) for line in delegate["run"].splitlines()], [
            ["set", "-euo", "pipefail"],
            ["proof=$GITHUB_WORKSPACE/products/breg/scripts/test-delegate-invitation.py"],
            ["binaries=$RUNNER_TEMP/ci-binaries"],
            ["uv", "run", "--script", "$proof", "--bregctl", "$binaries/bregctl",
             "--breg", "$binaries/breg"],
        ])
        journey = next(
            step for step in job["steps"]
            if step.get("name") == "Run the reviewed-notice workflow journey"
        )
        self.assertEqual("matrix.profile == 'workflow'", journey["if"])
        commands = [
            words for line in journey["run"].replace("\\\n", "").splitlines()
            if (words := shlex.split(line, comments=True))
        ]
        self.assertEqual(commands, [
            ["set", "-euo", "pipefail"],
            ["recipe=$GITHUB_WORKSPACE/deploy/examples/business-registration"],
            ["yaml_module=$GITHUB_WORKSPACE/clients/typescript/node_modules/yaml/dist/index.js"],
            [
                "REFERENCE_YAML_MODULE=$yaml_module", "node", "--test",
                "$recipe/tests/reviewed-notice-inputs.test.mjs", "$recipe/tests/jwks-diff.test.mjs",
            ],
            [
                "bash", "$recipe/tests/run-reviewed-notice.sh", "$RUNNER_TEMP/ci-binaries", "$yaml_module",
                "$RUNNER_TEMP/reference-host-receipt.json",
            ],
        ])
        compact = next(
            step for step in job["steps"]
            if step.get("name") == "Repeat the journey with one shared process"
        )
        self.assertEqual("matrix.profile == 'workflow-process'", compact["if"])
        # One run covers the overlay and the change to native containers and back.
        self.assertEqual(compact["env"], {
            "REFERENCE_COMPACT_IMAGE": "${{ steps.compact-image.outputs.image }}", "REFERENCE_COMPACT_ROLLBACK": "1",
            "REFERENCE_RECOVERY": "stopped",
        })
        self.assertIn('bash "$recipe/tests/run-reviewed-notice.sh"', compact["run"])
        # The parts of the recovery proof that run leaves out are profiles of their own.
        restore = next(
            step for step in job["steps"]
            if step.get("name") == "Back up the shared process without a stop and run the restore drill"
        )
        self.assertEqual("startsWith(matrix.profile, 'workflow-online-')", restore["if"])
        self.assertEqual(restore["env"], {
            "REFERENCE_COMPACT_IMAGE": "${{ steps.compact-image.outputs.image }}", "PROFILE": "${{ matrix.profile }}",
        })
        self.assertIn('bash "$recipe/tests/run-reviewed-notice.sh"', restore["run"])
        # The script names the parts of the drill, and each one has a profile.
        drill = Path("deploy/examples/business-registration/tests/online-backup-restore.sh").read_text()
        parts = re.search(r'case "\$drill_part" in all \| (.+?)\) ;;', drill)[1].split(" | ")
        self.assertEqual({f"workflow-online-{part}" for part in parts},
                         {profile for profile in job["strategy"]["matrix"]["profile"]
                          if profile.startswith("workflow-online-")})
        export, = [line.strip() for line in restore["run"].splitlines() if "REFERENCE_RECOVERY" in line]
        for part in parts:
            chosen = subprocess.run(["bash", "-c", export + '\nprintf %s "$REFERENCE_RECOVERY"'], check=True, text=True,
                                    capture_output=True, env={**os.environ, "PROFILE": f"workflow-online-{part}"})
            self.assertEqual(f"online-{part}", chosen.stdout)
        for step in (compact, restore):
            self.assertNotIn("continue-on-error", step)
        image = next(step for step in job["steps"] if step.get("id") == "compact-image")
        for condition in (compact["if"], restore["if"], "matrix.profile == 'workflow-upgrade'"):
            self.assertIn(condition, image["if"].split(" || "))
        for line in (
            '"$RUNNER_TEMP/ci-image-binaries/registry-compact"',
            "--file release/docker/Dockerfile.registry-compact",
            '.Config.Entrypoint == ["/usr/local/bin/registry-compact"]',
        ):
            self.assertIn(line, image["run"])
        receipt = next(
            step for step in job["steps"]
            if step.get("name") == "Upload the shared process journey receipt"
        )
        self.assertEqual(f"{compact['if']} || {restore['if']}", receipt["if"])
        self.assertEqual("error", receipt["with"]["if-no-files-found"])
        self.assertIn(receipt["with"]["path"].rsplit("/", 1)[1], compact["run"])
        source = next(
            step for step in job["steps"]
            if step.get("name") == "Run the reviewed-source journey"
        )
        self.assertEqual("matrix.profile == 'source'", source["if"])
        commands = [
            words for line in source["run"].replace("\\\n", "").splitlines()
            if (words := shlex.split(line, comments=True))
        ]
        self.assertEqual(commands, [
            ["set", "-euo", "pipefail"],
            ["recipe=$GITHUB_WORKSPACE/deploy/examples/business-registration"],
            ["yaml_module=$GITHUB_WORKSPACE/clients/typescript/node_modules/yaml/dist/index.js"],
            [
                "REFERENCE_YAML_MODULE=$yaml_module", "node", "--test",
                "$recipe/tests/reviewed-source-inputs.test.mjs", "$recipe/tests/token-scan.test.mjs",
            ],
            [
                "bash", "$recipe/tests/run-reviewed-source.sh", "$RUNNER_TEMP/ci-binaries", "$yaml_module",
                "$RUNNER_TEMP/reference-host-receipt.json",
            ],
        ])

    def test_chart_changes_run_the_cluster_one_host(self) -> None:
        for path in (
            "deploy/helm/registry-stack/templates/session-deployment.yaml",
            "deploy/helm/registry-stack/tests/cluster/run-one-host.sh",
            "deploy/helm_service_bundle.py",
            "deploy/one_host_config.py",
            "deploy/stack_operator.py",
            "deploy/state_bundle.py",
            "deploy/examples/business-registration/session.yaml",
            "crates/registry-session/src/gateway.rs",
            "crates/registry-breg/src/lib.rs",
            "products/platform/examples/service-previews/business-registration/dev.yaml",
        ):
            with self.subTest(path=path):
                outputs = classify(self.workspace, (path,))
                self.assertTrue(outputs["chart_cluster"])
                self.assertTrue(outputs["ci_binaries"])
        self.assertFalse(classify(self.workspace, ("README.md",))["chart_cluster"])
        job = self.workflow_jobs["chart-cluster"]
        self.assertIn("needs.changes.outputs.chart_cluster", job["if"])
        self.assertEqual(["changes", "ci-binaries"], job["needs"])
        self.assertIn("chart-cluster", self.workflow_jobs["ci-result"]["needs"])
        self.assertIn("chart_cluster", CI_BINARY_CONSUMERS)
        for step in job["steps"]:
            self.assertNotIn("cargo", step.get("run", ""))
        run = next(
            step["run"] for step in job["steps"]
            if step.get("name") == "Serve the preview from the chart on a k3d cluster"
        )
        self.assertIn("deploy/helm/registry-stack/tests/cluster/run-one-host.sh", run)
        self.assertIn('"$RUNNER_TEMP/ci-binaries"', run)

    def test_deployment_uses_the_real_session_for_the_door_contracts(self) -> None:
        self.assertIn("deployment", CI_BINARY_CONSUMERS)
        job = self.workflow_jobs["deployment"]
        self.assertEqual(job["needs"], ["changes", "ci-binaries"])
        run = next(step["run"] for step in job["steps"] if step.get("name") == "Test deployment contracts")
        self.assertIn('export REGISTRY_SESSION_BIN="$RUNNER_TEMP/ci-binaries/registry-session"', run)
        self.assertIn('[[ -x "$REGISTRY_SESSION_BIN" ]]', run)

    def test_the_shared_preview_bundle_fixture_runs_the_export_pin(self) -> None:
        # registry-rstack-dev pins the digest of this fixture, which the
        # reference host pins too.
        outputs = classify(
            self.workspace,
            ("deploy/examples/business-registration/tests/bundle/manifest.json",),
            pull_request=True,
        )
        self.assertIn("registry-rstack-dev", outputs["rust_packages"])
        self.assertTrue(outputs["deployment"])
        unrelated = classify(
            self.workspace,
            ("deploy/examples/business-registration/README.md",),
            pull_request=True,
        )
        self.assertNotIn("registry-rstack-dev", unrelated["rust_packages"])

    def test_preview_only_edits_keep_the_installed_proof_without_unrelated_rust(self) -> None:
        root = "products/platform/examples/service-previews/"
        for path in (
            root + "dhis2-publisher/functions/publish-dhis2/host.mjs",
            root + "dhis2-publisher/restricted/mapping.json",
            root + "dhis2-publisher/project/tests/journeys.yaml",
            root + "dhis2-publisher/README.md",
            root + "dhis2-publisher/web/src/page.ts",
            "products/platform/scripts/test-service-previews.mjs",
            "products/platform/scripts/service-previews.test.mjs",
            "products/platform/scripts/service-preview-current-source.mjs",
            "products/platform/scripts/service-preview-supervisor-probes.mjs",
            "products/platform/scripts/service-preview-guardian.mjs",
            "products/platform/scripts/prepare-service-preview-locks.mjs",
        ):
            for pr in (True, False):
                with self.subTest(path=path, pr=pr):
                    out = classify(self.workspace, (path,), pull_request=pr)
                    self.assertTrue(out["service_previews"])
                    self.assertTrue(out["typescript_clients"])
                    self.assertTrue(out["ci_binaries"])
                    self.assertTrue(out["reference_host_smoke"])
                    self.assertTrue(out["chart_cluster"])
                    # The platform jobs build crates, and none reads a preview.
                    self.assertFalse(out["platform_assurance"])
                    self.assertFalse(out["rust_packages"])
                    self.assertFalse(rust_shards(out))

    def test_preview_selection_preserves_rust_readers_and_full_sweeps(self) -> None:
        root = "products/platform/examples/service-previews/"
        preview = root + "dhis2-publisher/configure.mjs"
        for path, reader in (
            (root + "business-registration/dev.yaml", "registry-rstack-dev"),
            (root + "permit-review/web/src/page.ts", "registry-rstack"),
            (root + "permit-review/casework/casework.yaml", "registry-caseworkctl"),
            (root + "delegate-invitation/project/registry.yaml", "registry-bregctl"),
            (root + "dhis2-publisher/project/registry.yaml", "registry-breg"),
            # No crate source belongs in a preview, so one keeps the broad rule.
            (root + "dhis2-publisher/Cargo.toml", "registry-rstack-dev"),
            (root + "dhis2-publisher/src/main.rs", "registry-rstack-dev"),
            ("crates/registry-rstack-dev/src/lib.rs", "registry-rstack-dev"),
        ):
            with self.subTest(path=path):
                self.assertEqual(
                    classify(self.workspace, (path,))["rust_packages"],
                    classify(self.workspace, (preview, path))["rust_packages"],
                )
                self.assertIn(reader, classify(self.workspace, (preview, path))["rust_packages"])
        sweep = classify(self.workspace, (preview,), full_sweep=True)
        self.assertEqual(set(self.workspace.package_names), set(sweep["rust_packages"]))

    def test_chromium_installer_changes_run_the_browser_jobs(self) -> None:
        outputs = classify(self.workspace, (".github/scripts/install-chromium.sh",), pull_request=True)
        for name in ("service_previews", "chart_cluster", "reference_host_smoke", "ci_binaries"):
            self.assertTrue(outputs[name], name)

    def test_service_preview_inputs_select_installed_browser_proof(self) -> None:
        for path in (
            "crates/registry-rstack-service/src/lib.rs",
            "clients/typescript/registry-generate.js",
            "clients/typescript/preview/host.mjs",
            "clients/typescript/preview/tests/multi-project.test.mjs",
            ".github/scripts/prepare-preview-sandbox.sh",
            "products/platform/examples/service-previews/medical-renewal/dev.yaml",
            "products/platform/examples/service-previews/delegate-invitation/dev.yaml",
            "products/platform/examples/service-previews/delegate-invitation/functions/issue-invitation/issue.test.mjs",
            "products/platform/examples/service-previews/delegate-invitation/functions/redeem-invitation/redeem.test.mjs",
            "products/platform/examples/service-previews/delegate-invitation/functions/redeem-invitation/redeem-host.test.mjs",
            "products/platform/scripts/test-service-previews.mjs",
            "products/platform/scripts/service-previews.test.mjs",
            "products/platform/scripts/service-preview-public-functions.mjs",
            "products/platform/scripts/service-preview-session-probes.mjs",
            # The end-to-end export check serves the bundle with the reference host.
            "deploy/examples/business-registration/host.mjs",
            "deploy/examples/business-registration/migrations.mjs",
            "deploy/examples/business-registration/store.mjs",
            "deploy/examples/business-registration/egress-fetch.mjs",
            "deploy/examples/business-registration/static-types.json",
            "deploy/examples/business-registration/package.json",
            "deploy/examples/business-registration/package-lock.json",
            # permit-review starts Casework and the Coordinator.
            "crates/registry-casework/src/lib.rs",
            "crates/registry-caseworkctl/src/main.rs",
            "crates/registry-coordinator/src/lib.rs",
            "crates/registry-session/src/lib.rs",
            "crates/registry-scheduling/src/lib.rs",
            "crates/registry-schedulingctl/src/main.rs",
        ):
            with self.subTest(path=path):
                outputs = classify(self.workspace, (path,))
                self.assertTrue(outputs["service_previews"])
                self.assertTrue(outputs["typescript_clients"])
        self.assertFalse(classify(self.workspace, ("clients/typescript/discovery.ts",))["service_previews"])
        job = self.workflow_jobs["service-previews"]
        self.assertIn("service_previews", CI_BINARY_CONSUMERS)
        self.assertEqual("needs.changes.outputs.service_previews == 'true'", job["if"])
        self.assertEqual(["changes", "ci-binaries"], job["needs"])
        self.assertFalse(job["strategy"]["fail-fast"])
        self.assertCountEqual(job["strategy"]["matrix"]["group"], ["ui", "review", "sign-in", "examples", "failures", "probes"])
        steps = job["steps"]
        names = [step["name"] for step in steps]
        browser = next(step for step in steps if step.get("name") == "Run installed service previews in Chromium")
        for name in ("Build", "Prepare the preview function sandbox", "Install Chromium for previews",
                     "Unpack the shared CI-profile binaries"):
            self.assertLess(names.index(name), steps.index(browser))
        self.assertEqual("${{ matrix.group }}", browser["env"]["GROUP"])
        self.assertIn('if [[ "$GROUP" == probes ]]', browser["run"])
        self.assertIn('"--group=$GROUP"', browser["run"])
        self.assertIn('RSTACK_TEST_MULTI_PROJECT_BIN="${RUNNER_TEMP}/ci-binaries/rstack"', browser["run"])
        self.assertIn('RSTACK_TEST_MULTI_PROJECT_CLIENT="${RUNNER_TEMP}/${name}"', browser["run"])
        self.assertIn('node --test "${client_dir}/preview/tests/multi-project.test.mjs"', browser["run"])
        unit_tests = 'node --test "${GITHUB_WORKSPACE}/products/platform/scripts/service-previews.test.mjs"'
        self.assertIn(unit_tests, browser["run"])
        # The short failure group also runs the multi-project and harness
        # tests. Session probes and public functions run on two other hosts.
        harness = browser["run"].split('if [[ "$GROUP" == failures ]]', 1)[1].split("fi\n", 1)[0]
        self.assertIn(unit_tests, harness)
        self.assertIn("multi-project.test.mjs", harness)
        public = browser["run"].split('if [[ "$GROUP" == ui ]]', 1)[1].split("fi\n", 1)[0]
        self.assertIn("test-service-previews.mjs", public)
        self.assertIn("--public-functions", public)
        self.assertEqual(1, browser["run"].count("--public-functions"))
        probes = browser["run"].split('if [[ "$GROUP" == probes ]]', 1)[1].split("else\n", 1)[0]
        self.assertIn("service-preview-session-probes.mjs", probes)
        self.assertNotIn("multi-project.test.mjs", probes)
        self.assertIn("test-service-previews.mjs", browser["run"])
        self.assertLess(browser["run"].index(unit_tests), browser["run"].index("test-service-previews.mjs"))
        dhis2 = next(step for step in steps if step["name"] == "Test the DHIS2 publisher example offline")
        self.assertEqual("matrix.group == 'probes'", dhis2["if"])
        self.assertIn("# skipped 0", dhis2["run"])
        self.assertIn("dev export-preview", dhis2["run"])
        for package in (
            "registry-casework", "registry-caseworkctl", "registry-coordinator", "registry-session",
            "registry-scheduling", "registry-schedulingctl", "registry-documents", "registry-documentsctl",
        ):
            self.assertIn(package, CI_BINARY_PACKAGES)
        for binary in (
            "breg", "bregctl", "casework", "caseworkctl", "coordinator", "coordinatorctl", "registry-session",
            "scheduling", "schedulingctl", "documents", "documentsctl",
        ):
            self.assertIn(binary, CI_BINARIES)
            name = binary.removeprefix("registry-").upper()
            self.assertEqual(browser["env"][f"RSTACK_{name}_BIN"], "${{ runner.temp }}/ci-binaries/" + binary)
        # A candidate whose release ships the Coordinator installs it and must
        # pass permit-review; only one without it may skip, through the roster.
        candidate = yaml.safe_load(Path(".github/workflows/release-candidate.yml").read_text())
        runs = [
            step.get("run", "")
            for job in candidate["jobs"].values()
            for step in job.get("steps", [])
        ]
        install = next(run for run in runs if "rstack-${tag}-install.sh" in run)
        self.assertIn("coordinator-binaries-in-release", install)
        self.assertIn("components+=(casework coordinator)", install)
        smoke = next(run for run in runs if "test-service-previews.mjs" in run)
        self.assertIn("coordinator-binaries-in-release", smoke)
        self.assertIn("RSTACK_PREVIEW_SKIP_PERMIT_REVIEW=no-coordinator-in-release", smoke)
        # A roster failure fails the step: its output is assigned first, never
        # read inside [[ ]], where set -e does not stop a failed substitution.
        for run in (install, smoke):
            self.assertIn('coordinator_in_release="$(python3 release/scripts/release_roster.py', run)
            self.assertNotRegex(run, r'\$\(python3 release/scripts/release_roster\.py\s*\\?\s*coordinator-binaries-in-release[^)]*\)"\s*[!=]=')
        self.assertIn('for component in casework coordinator; do', install)
        self.assertIn('"${component}ctl ${version}"', install)

    def test_delegate_invitation_function_tests_run_in_source_preview_smoke(self) -> None:
        smoke = Path("products/platform/scripts/test-service-previews.mjs").read_text(encoding="utf-8")
        export_call = smoke.index("const exported = await exportPreview({")
        section = smoke[export_call:]
        self.assertIn("if (!managed && !process.env.RSTACK_PREVIEW_EXAMPLES_DIR)", section)
        self.assertIn("await exportBundle({", section)
        self.assertIn("await command(process.execPath, [", section)
        self.assertIn("'--test', '--test-timeout=30000',", section)
        for test_path in (
            "join(delegateProject, 'functions', 'issue-invitation', 'issue.test.mjs')",
            "join(delegateProject, 'functions', 'redeem-invitation', 'redeem.test.mjs')",
            "join(delegateProject, 'functions', 'redeem-invitation', 'redeem-host.test.mjs')",
        ):
            self.assertIn(test_path, section)
        self.assertIn("INVITATION_FUNCTION_BUNDLE:", section)
        self.assertIn("INVITATION_REFERENCE_HOST: join(scratch, 'reference-host', 'host.mjs')", section)

    def test_development_schema_drift_runs_in_the_conformance_job(self) -> None:
        for path in (
            "products/platform/generated/dev/dev.v1alpha1.schema.json",
            "products/platform/generated/dev/journeys.v1alpha1.schema.json",
            "products/platform/scripts/check-dev-schemas.sh",
            "crates/registry-rstack-dev/src/schema.rs",
        ):
            with self.subTest(path=path):
                self.assertTrue(classify(self.workspace, (path,))["config_conformance"])
        steps = self.workflow_jobs["config-schemas"]["steps"]
        self.assertTrue(
            any(
                step.get("run") == "products/platform/scripts/check-dev-schemas.sh"
                for step in steps
            )
        )

    def test_docs_rebuild_from_generator_inputs_without_rendered_changes(self) -> None:
        for path in (
            "crates/registry-cli-docs/catalog.json",
            "products/evidence/generated/registry-evidence.openapi.json",
        ):
            with self.subTest(path=path):
                outputs = classify(self.workspace, (path,))
                self.assertTrue(outputs["docs"])
                self.assertFalse(outputs["docs_archives"])

    def test_evidence_contract_change_runs_docs_and_evidence_contracts(self) -> None:
        """The docs Evidence configuration page is generated from these files."""
        for path in (
            "products/evidence/contracts/bundle.schema.yaml",
            "products/evidence/contracts/runtime.schema.yaml",
        ):
            with self.subTest(path=path):
                outputs = classify(self.workspace, (path,))
                self.assertTrue(outputs["docs"])
                self.assertTrue(outputs["evidence_contracts"])

    def test_server_config_schema_change_runs_docs_and_server_contracts(self) -> None:
        for path in (
            "products/breg/generated/authoring/registry-project.schema.json",
            "products/breg/generated/authoring/registry-module.schema.json",
            "products/breg/generated/runtime/runtime.schema.json",
        ):
            with self.subTest(path=path):
                outputs = classify(self.workspace, (path,))
                self.assertTrue(outputs["docs"])
                self.assertTrue(outputs["breg_contracts"])

    def test_scheduling_config_schema_change_runs_docs(self) -> None:
        """The docs Scheduling configuration page is generated from these files."""
        for path in (
            "products/scheduling/generated/project/project.schema.json",
            "products/scheduling/generated/records/records.schema.json",
            "products/scheduling/generated/fixture/fixture.schema.json",
            "products/scheduling/generated/runtime/runtime.schema.json",
        ):
            with self.subTest(path=path):
                self.assertTrue(Path(path).is_file())
                self.assertTrue(classify(self.workspace, (path,))["docs"])

    def test_messaging_coordinator_and_render_schema_changes_run_docs(self) -> None:
        """The docs configuration reference pages are generated from these files."""
        for path in (
            "products/messaging/generated/authoring/project.schema.json",
            "products/messaging/generated/authoring/template.schema.json",
            "products/messaging/generated/authoring/provider.schema.json",
            "products/messaging/generated/runtime/runtime.schema.json",
            "products/coordinator/generated/project/project.schema.json",
            "products/coordinator/generated/fixture/fixture.schema.json",
            "products/coordinator/generated/runtime/runtime.schema.json",
            "products/coordinator/generated/operations/catalog.json",
            "products/render/schemas/project.schema.json",
            "products/render/schemas/labels.schema.json",
            "products/render/schemas/runtime.schema.json",
        ):
            with self.subTest(path=path):
                self.assertTrue(Path(path).is_file())
                self.assertTrue(classify(self.workspace, (path,))["docs"])
        # An operation's own input schema is not read by any docs generator.
        self.assertFalse(
            classify(
                self.workspace,
                ("products/coordinator/generated/operations/evaluation.evaluate.v1.input.schema.json",),
            )["docs"]
        )

    def test_casework_config_schema_change_runs_docs(self) -> None:
        """The docs Casework configure and operate pages are generated from these files."""
        for path in (
            "products/casework/generated/project/project.schema.json",
            "products/casework/generated/fixture/fixture.schema.json",
            "products/casework/generated/holiday-set/holiday-set.schema.json",
            "products/casework/generated/runtime/runtime.schema.json",
        ):
            with self.subTest(path=path):
                self.assertTrue(Path(path).is_file())
                self.assertTrue(classify(self.workspace, (path,))["docs"])

    def test_config_format_registry_change_runs_docs(self) -> None:
        """The docs configuration files page is generated from the registry."""
        path = "products/platform/config-formats.yaml"
        self.assertTrue(Path(path).is_file())
        self.assertTrue(classify(self.workspace, (path,))["docs"])

    def test_posture_diagnostic_sources_run_docs(self) -> None:
        data = Path("docs/site/src/data/posture-diagnostics.json")
        sources = json.loads(data.read_text(encoding="utf-8"))["sources"]
        self.assertIn("crates/registry-platform-config/src/blocks.rs", sources)
        for path in sources:
            with self.subTest(path=path):
                self.assertTrue(Path(path).is_file())
                selected = classify(self.workspace, (path,), pull_request=True)
                self.assertTrue(selected["docs"])
                self.assertTrue(selected["rust"])

    def test_identity_surface_sources_run_docs(self) -> None:
        data = Path("docs/site/src/data/identity-surface.json")
        sources = json.loads(data.read_text(encoding="utf-8"))["sources"]
        self.assertIn("crates/registry-session/src/wire.rs", sources)
        for path in sources:
            with self.subTest(path=path):
                self.assertTrue(Path(path).is_file())
                selected = classify(self.workspace, (path,), pull_request=True)
                self.assertTrue(selected["docs"])

    def test_unrelated_rust_source_does_not_run_posture_diagnostic_drift(self) -> None:
        path = "crates/registry-breg/src/compiler/timezone.rs"
        self.assertTrue(Path(path).is_file())
        selected = classify(self.workspace, (path,), pull_request=True)
        self.assertFalse(selected["docs"])
        self.assertTrue(selected["rust"])

    def test_new_posture_declaration_routes_to_docs_before_lookup_changes(self) -> None:
        lookup = Path("docs/site/src/data/posture-diagnostics.json")
        source = "crates/registry-breg/src/compiler/posture_example.rs"
        self.assertNotIn(source, json.loads(lookup.read_text(encoding="utf-8"))["sources"])
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / lookup).parent.mkdir(parents=True)
            (root / lookup).write_bytes(lookup.read_bytes())
            identity = Path("docs/site/src/data/identity-surface.json")
            (root / identity).write_bytes(identity.read_bytes())
            for path, expected in (
                (source, True),
                ("crates/registry-breg/src/compiler/tests/posture_example.rs", False),
                ("crates/registry-breg/src/compiler/posture_example_tests.rs", False),
            ):
                with self.subTest(path=path):
                    file = root / path
                    file.parent.mkdir(parents=True, exist_ok=True)
                    file.write_text("const NEW_SETTING: DevelopmentSetting = example();\n", encoding="utf-8")
                    with patch("ci_changes.REPO_ROOT", root):
                        selected = classify(self.workspace, (path,), pull_request=True)
                    self.assertIs(selected["docs"], expected)
                    self.assertTrue(selected["rust"])

    def test_new_explicit_production_declaration_routes_to_docs(self) -> None:
        lookup = Path("docs/site/src/data/posture-diagnostics.json")
        source = "crates/registry-breg/src/compiler/explicit_example.rs"
        self.assertNotIn(source, json.loads(lookup.read_text(encoding="utf-8"))["sources"])
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / lookup).parent.mkdir(parents=True)
            (root / lookup).write_bytes(lookup.read_bytes())
            identity = Path("docs/site/src/data/identity-surface.json")
            (root / identity).write_bytes(identity.read_bytes())
            file = root / source
            file.parent.mkdir(parents=True)
            file.write_text(
                "static NEW_SETTING: ExplicitProductionSetting = example();\n",
                encoding="utf-8",
            )
            with patch("ci_changes.REPO_ROOT", root):
                selected = classify(self.workspace, (source,), pull_request=True)
            self.assertTrue(selected["docs"])
            self.assertTrue(selected["rust"])

            # A product's own struct of the same name is not a declaration.
            file.write_text(
                "struct ExplicitProductionSetting { code: String }\n"
                "fn found() -> ExplicitProductionSetting {\n"
                "    ExplicitProductionSetting { code: String::new() }\n"
                "}\n",
                encoding="utf-8",
            )
            with patch("ci_changes.REPO_ROOT", root):
                selected = classify(self.workspace, (source,), pull_request=True)
            self.assertFalse(selected["docs"])
            self.assertTrue(selected["rust"])

    def test_every_published_openapi_description_runs_docs(self) -> None:
        """Whatever description the site fetches, a change to it rebuilds the docs."""
        fetcher = Path("docs/site/scripts/fetch-openapi.mjs").read_text(
            encoding="utf-8"
        )
        sources = set(
            re.findall(r"^  '[\w-]+': '([^']+\.openapi\.json)',$", fetcher, re.MULTILINE)
        )
        self.assertIn(
            "products/scheduling/generated/registry-scheduling.openapi.json", sources
        )
        for path in sorted(sources):
            with self.subTest(path=path):
                self.assertTrue(Path(path).is_file())
                self.assertTrue(classify(self.workspace, (path,))["docs"])

    def test_client_capability_inventory_change_runs_docs(self) -> None:
        """The docs client capabilities page imports this inventory at build."""
        path = "products/breg/contracts/client-capabilities.json"
        self.assertTrue(Path(path).is_file())
        self.assertTrue(classify(self.workspace, (path,))["docs"])

    def test_scheduling_and_render_command_changes_select_the_catalog_test(
        self,
    ) -> None:
        """The command catalog holds these Clap trees with the others."""
        for path in (
            "crates/registry-cli-reference/src/lib.rs",
            "crates/registry-render/src/cli.rs",
            "crates/registry-render/src/check.rs",
            "crates/registry-scheduling/src/runtime.rs",
            "crates/registry-schedulingctl/src/lib.rs",
            "crates/registry-schedulingctl/src/main.rs",
        ):
            with self.subTest(path=path):
                self.assertTrue(Path(path).is_file())
                outputs = classify(self.workspace, (path,))
                self.assertFalse(outputs["docs"])
                self.assertIn("registry-cli-docs", outputs["rust_packages"])
                selected = {row["name"] for row in rust_shards(outputs)}
                self.assertIn("developer-tools", selected)

    def test_shared_reports_select_every_consuming_command_tree(self) -> None:
        outputs = classify(self.workspace, ("crates/registry-cli-report/src/lib.rs",))
        for package in (
            "registry-cli-report",
            "registry-bregctl",
            "registry-evidencectl",
            "registry-caseworkctl",
            "registry-messagingctl",
            "registry-schedulingctl",
            "registry-discoveryctl",
            "registry-manifest-cli",
            "registry-cli-docs",
        ):
            with self.subTest(package=package):
                self.assertIn(package, outputs["rust_packages"])

    def test_shared_api_changes_select_every_consuming_command_tree(self) -> None:
        outputs = classify(self.workspace, ("crates/registry-cli-api/src/api.rs",))
        for package in (
            "registry-cli-api",
            "registry-bregctl",
            "registry-evidencectl",
            "registry-caseworkctl",
            "registry-messagingctl",
            "registry-schedulingctl",
            "registry-discoveryctl",
            "registry-coordinator",
            "registry-cli-docs",
        ):
            with self.subTest(package=package):
                self.assertIn(package, outputs["rust_packages"])

    def test_files_the_docs_suite_holds_pages_against_run_docs(self) -> None:
        """The docs script tests read these files beside the pages they check."""
        for path in (
            "crates/registry-linkml/publicschema/PIN.yaml",
            "crates/registry-platform-httputil/src/destination.rs",
            "docker/compose/README.md",
            "docker/compose/docker-compose.yaml",
            "docker/compose/runtime.docker.yaml",
            "products/manifest/CHANGELOG.md",
            "release/exercises/README.md",
            "release/manifests/registry-stack-beta-51.yaml",
            "release/notes/v0.39.0.md",
            "release/openssf-best-practices-silver.yaml",
        ):
            with self.subTest(path=path):
                self.assertTrue(Path(path).is_file())
                self.assertTrue(classify(self.workspace, (path,))["docs"])

    def test_external_reader_yaml_examples_run_docs(self) -> None:
        for path in (
            "crates/registry-breg-review/README.md",
            "products/coordinator/examples/product-events/README.md",
            "products/evidence/reference/request-adapter/deployment-projects/CONFIG.md",
        ):
            with self.subTest(path=path):
                self.assertTrue(Path(path).is_file())
                self.assertTrue(classify(self.workspace, (path,), pull_request=True)["docs"])
                self.assertFalse(classify(self.workspace, (path,))["docs_archives"])

    def test_evidence_authoring_schema_change_runs_docs(self) -> None:
        """The same page publishes the authoring form beside the frozen ones."""
        for path in (
            "crates/registry-evidencectl/schemas/authoring/question.schema.json",
            "crates/registry-evidencectl/schemas/authoring/project-marker.schema.json",
        ):
            with self.subTest(path=path):
                outputs = classify(self.workspace, (path,))
                self.assertTrue(outputs["docs"])
                self.assertTrue(outputs["evidence_contracts"])

    def test_evidence_client_schema_change_runs_evidence_contracts(self) -> None:
        """The contracts job reproduces the client schemas from their readers."""
        for path in (
            "crates/registry-evidence-client/src/profile_file.rs",
            "crates/registry-evidence-client/src/schema.rs",
            "products/evidence/generated/client-profile/client-profile.schema.json",
            "products/evidence/generated/client-contracts/client-contracts.schema.json",
        ):
            with self.subTest(path=path):
                self.assertTrue(classify(self.workspace, (path,))["evidence_contracts"])

    def test_evidence_configuration_reference_change_runs_docs(self) -> None:
        """Docs tests read the reference that explains each published schema."""
        for path in (
            "products/evidence/reference/authoring-projects/CONFIG.md",
            "products/evidence/reference/request-adapter/deployment-projects/CONFIG.md",
        ):
            with self.subTest(path=path):
                outputs = classify(self.workspace, (path,))
                self.assertTrue(outputs["docs"])
                self.assertTrue(outputs["evidence_contracts"])

    def test_evidence_authoring_guide_implementation_changes_run_docs(self) -> None:
        """Implementation behind the published guide cannot change unnoticed."""
        for pattern, sample in EVIDENCE_AUTHORING_GUIDE_IMPLEMENTATION_INPUTS:
            with self.subTest(pattern=pattern):
                self.assertTrue(Path(sample).is_file())
                self.assertTrue(fnmatch.fnmatchcase(sample, pattern))
                self.assertTrue(classify(self.workspace, (sample,))["docs"])

    def test_unrelated_evidence_client_source_does_not_run_docs(self) -> None:
        """The guide routes owning modules, not every Evidence implementation."""
        outputs = classify(
            self.workspace,
            ("crates/registry-evidence-client/src/lib.rs",),
        )
        self.assertFalse(outputs["docs"])

    def test_every_published_evidence_schema_and_reference_runs_docs(self) -> None:
        """Whatever the generator publishes, a change to it rebuilds the docs."""
        generator = EVIDENCE_CONFIGURATION_GENERATOR.read_text(encoding="utf-8")
        published = published_evidence_configuration_schemas()
        references = set(
            re.findall(
                r"^const \w+_REFERENCE =\s*'([^']+)';$", generator, re.MULTILINE
            )
        )
        self.assertTrue(published)
        self.assertTrue(references)

        for path in sorted(published | references):
            with self.subTest(path=path):
                self.assertTrue(Path(path).is_file())
                self.assertTrue(classify(self.workspace, (path,))["docs"])

    def test_every_committed_authoring_schema_is_published(self) -> None:
        """A schema committed here that no page publishes documents nothing.

        The routing test above reads the generator's contract list, so it can
        only prove that what the list names reaches docs CI. It cannot see a
        schema committed under this directory that the list leaves out, and
        nothing else can either: `check-authoring-schema.sh` diffs the
        generator's output against this directory, so a third generated file
        diffs clean, and both key-path tools walk their own contract lists
        rather than the directory. Reading the directory is what makes the
        omission visible, and reading it is also why this test cannot itself
        grow the stale list it exists to catch.
        """
        committed = {
            path.as_posix()
            for path in AUTHORING_SCHEMA_DIRECTORY.rglob("*.json")
            if path.is_file()
        }
        self.assertTrue(committed)
        prefix = f"{AUTHORING_SCHEMA_DIRECTORY.as_posix()}/"
        self.assertEqual(
            committed,
            {
                path
                for path in published_evidence_configuration_schemas()
                if path.startswith(prefix)
            },
            "every committed authoring schema needs an entry in CONTRACTS in "
            f"{EVIDENCE_CONFIGURATION_GENERATOR}, in the CONTRACTS dict in "
            "products/evidence/scripts/evidence_config_key_paths.py, and a "
            "key-path block in the reference those two name",
        )

    def test_docs_and_key_path_contracts_agree(self) -> None:
        """The generator's CONTRACTS list and the python CONTRACTS dict must match.

        The test above only reads the docs generator's list, so a schema the
        generator names but the python dict leaves out, or names under a
        different marker or reference, would still leave that test green while
        `check-config-key-paths.sh --write` has nothing to generate or diff for
        it. This is what proves the two lists actually agree, rather than
        assuming it.
        """
        generator_contracts = evidence_configuration_generator_contracts()
        self.assertTrue(generator_contracts)
        self.assertEqual(set(generator_contracts), set(KEY_PATH_CONTRACTS))
        for contract_id, entry in generator_contracts.items():
            with self.subTest(contract_id=contract_id):
                key_path_contract = KEY_PATH_CONTRACTS[contract_id]
                self.assertEqual(entry["file"], key_path_contract.schema)
                self.assertEqual(entry["marker"], key_path_contract.marker)
                self.assertEqual(entry["reference"], key_path_contract.reference)

    def test_docs_routing_matrix(self) -> None:
        # The page manifest selects archives; deployment truth and evidence-link
        # tests also read the root README and release publication workflow.
        cases = (
            (
                "docs/site/src/data/repo-docs.yaml",
                {"docs": True, "docs_archives": True, "rust": False},
            ),
            ("README.md", {"docs": True, "docs_archives": False, "rust": False}),
            (".github/workflows/release.yml", {"docs": True, "rust": False}),
        )

        for path, expected in cases:
            with self.subTest(path=path):
                outputs = classify(self.workspace, (path,))
                for output, value in expected.items():
                    self.assertEqual(outputs[output], value, output)

    def test_docs_job_fetches_ignored_openapi_inputs_before_script_tests(self) -> None:
        workflow = Path(".github/workflows/ci.yml").read_text(encoding="utf-8")
        docs_job = workflow.split("\n  docs:\n", 1)[1].split("\n  docs-required:\n", 1)[0]
        fetch = "run: node scripts/fetch-openapi.mjs"
        test_scripts = "run: npm test"

        self.assertIn(fetch, docs_job)
        self.assertLess(docs_job.index(fetch), docs_job.index(test_scripts))

    def test_every_referenced_changes_output_is_declared_and_emitted(self) -> None:
        """Job conditions read outputs the changes job forwards.

        A condition naming an output the ``changes`` job never declares reads
        the empty string, so the job it guards never runs and nothing says so.
        """

        workflow = Path(".github/workflows/ci.yml").read_text(encoding="utf-8")
        referenced = set(
            re.findall(r"needs\.changes\.outputs\.([A-Za-z_][A-Za-z0-9_]*)", workflow)
        )
        self.assertTrue(referenced)

        outputs_block = workflow.split("\n    outputs:\n", 1)[1].split(
            "\n    steps:\n", 1
        )[0]
        declared = dict(
            re.findall(
                r"^      ([A-Za-z_][A-Za-z0-9_]*): "
                r"\$\{\{ steps\.filter\.outputs\.([A-Za-z_][A-Za-z0-9_]*) \}\}$",
                outputs_block,
                re.MULTILINE,
            )
        )
        emitted = set(selection_outputs(
            self.workspace, select_event(Path.cwd(), "schedule", {}, "")
        ))

        for name in sorted(referenced):
            with self.subTest(output=name):
                self.assertIn(name, declared)
                self.assertEqual(name, declared[name])
                self.assertIn(name, emitted)

    def test_other_workflow_changes_do_not_select_the_full_matrix(self) -> None:
        gate_outputs = {
            "docs",
            "evidence_assurance",
            "platform_assurance",
            "release_source_proof",
            "release_tool",
        }
        for workflow, gates in sorted(SECURITY_WORKFLOW_GATES.items()):
            with self.subTest(workflow=workflow):
                outputs = classify(
                    self.workspace,
                    (workflow,),
                )
                self.assertFalse(outputs["rust"])
                for output in gate_outputs:
                    self.assertEqual(output in gates, outputs[output], output)
                self.assertTrue(outputs["release_tool"])
                self.assertFalse(outputs["docs_archives"])

    def test_every_tracked_root_workflow_selects_release_checks(self) -> None:
        workflows = sorted(Path(".github/workflows").glob("*.y*ml"))
        self.assertTrue(workflows)
        for workflow in workflows:
            with self.subTest(workflow=workflow):
                outputs = classify(self.workspace, (workflow.as_posix(),))
                self.assertTrue(outputs["release_tool"])

    def test_rosters_the_release_tooling_pins_select_its_checks(self) -> None:
        # The release tooling suite pins the web client preview roster and
        # the rstack distribution-only list, so a change on that side alone
        # still runs it.
        for path in (
            "clients/typescript/preview/migrations.mjs",
            "clients/typescript/preview/static-types.json",
            "clients/typescript/package.json",
            "crates/registry-rstack/src/model.rs",
        ):
            with self.subTest(path=path):
                outputs = classify(self.workspace, (path,), pull_request=True)
                self.assertTrue(outputs["release_tool"])
        unrelated = classify(
            self.workspace, ("clients/typescript/src/browser.ts",), pull_request=True
        )
        self.assertFalse(unrelated["release_tool"])

    def test_release_manifest_inputs_select_the_rstack_parser(self) -> None:
        # registry-rstack parses the manifest these scripts build.
        for path in (
            "release/scripts/release_candidate.py",
            "release/scripts/release_roster.py",
            "release/scripts/rstack_components.py",
            "release/scripts/rstack_release_manifest.py",
        ):
            with self.subTest(path=path):
                outputs = classify(self.workspace, (path,), pull_request=True)
                self.assertIn("registry-rstack", outputs["rust_packages"])
                self.assertTrue(outputs["release_tool"])
        unrelated = classify(
            self.workspace, ("release/scripts/rehearse-upgrade.py",), pull_request=True
        )
        self.assertNotIn("registry-rstack", unrelated["rust_packages"])

    def test_the_requests_of_the_upgrade_rehearsal_select_the_release_tooling_suite(self) -> None:
        root = Path(__file__).resolve().parents[2]
        requests = "products/breg/contracts/rebuild-requests.yaml"
        projects = yaml.safe_load((root / requests).read_text(encoding="utf-8"))["projects"]
        for path in (requests, *(f"{project['path']}/registry.yaml" for project in projects)):
            with self.subTest(path=path):
                self.assertTrue(classify(self.workspace, (path,), pull_request=True)["release_tool"])

    def test_third_party_notice_selects_release_packaging_checks(self) -> None:
        outputs = classify(self.workspace, ("THIRD_PARTY_NOTICES",))

        self.assertTrue(outputs["release_tool"])

    def test_codeql_config_selects_the_gate_inventory(self) -> None:
        outputs = classify(self.workspace, (".github/codeql/codeql-config.yml",))

        self.assertTrue(outputs["release_tool"])

    def test_unclassified_root_workflow_fails_closed_to_release_checks(self) -> None:
        for workflow in (
            ".github/workflows/dco.yml",
            ".github/workflows/new-privileged.yml",
            ".github/workflows/new-privileged.yaml",
        ):
            with self.subTest(workflow=workflow):
                outputs = classify(self.workspace, (workflow,))
                self.assertTrue(outputs["release_tool"])
                self.assertTrue(outputs["release_source_proof"])
                self.assertTrue(outputs["docs"])
                self.assertTrue(outputs["platform_assurance"])
                self.assertTrue(outputs["rust"])

    def test_non_workflow_file_under_workflow_directory_stays_unselected(
        self,
    ) -> None:
        outputs = classify(
            self.workspace,
            (".github/workflows/README.md",),
        )
        self.assertFalse(outputs["release_tool"])

    def test_journey_packages_are_the_journey_product_column(self) -> None:
        column = journey_products()["products"]
        products = {
            package
            for product in column
            for package in (product["crate"], product["ctl"], *product["cargoPackages"])
            if package is not None
        }
        self.assertEqual(
            products
            | {"registry-rstack", "registry-rstack-dev", "registry-thunderid-tooling"},
            JOURNEY_PACKAGES,
        )
        self.assertLessEqual(JOURNEY_PACKAGES, self.workspace.package_names)

    def test_acceptance_journeys_routing(self) -> None:
        # Every package in the product column, and the rstack and ThunderID
        # harness packages, selects the journeys in the merge queue.
        for package in sorted(JOURNEY_PACKAGES):
            path = f"{self.workspace.roots[package]}/Cargo.toml"
            with self.subTest(path=path):
                self.assertTrue(classify(self.workspace, (path,))["acceptance_journeys"])

        # Without dependency edges a path reaches only what it seeds, so these
        # select the journeys through their own mapping: the harness and its
        # tables by path, each starter the journeys copy through the product
        # directory or product crate that holds it.
        edgeless = Workspace(without_dependency_edges(self.metadata))
        for path in (
            *sorted(path.as_posix() for path in JOURNEYS.iterdir() if path.is_file()),
            "products/platform/journeys/own-provider.sh",
            "products/platform/journeys/keycloak/realm.json",
            "crates/registry-thunderid-tooling/thunderid-version.json",
            "products/platform/journeys/projects/scheduling/runtime.yaml",
            "products/platform/scripts/test-rstack-dev.py",
            "crates/registry-bregctl/src/starters.rs",
            "crates/registry-documentsctl/src/starter.rs",
            "crates/registry-messagingctl/src/starter.rs",
            "crates/registry-evidencectl/templates/starter/README.md",
            "products/breg/evidence/starter/README.md",
            "products/documents/examples/starter/documents.yaml",
            "products/messaging/examples/starter/dev.yaml",
        ):
            with self.subTest(path=path):
                self.assertTrue(classify(edgeless, (path,))["acceptance_journeys"])

        # A platform path nobody mapped seeds only the platform crates, none of
        # which the journeys start.
        self.assertFalse(
            classify(edgeless, ("products/platform/unmapped.yaml",))[
                "acceptance_journeys"
            ]
        )
        # Review defers the journeys even for their own inputs.
        self.assertFalse(
            classify(
                self.workspace,
                ("products/platform/journeys/products.yaml",),
                pull_request=True,
            )["acceptance_journeys"]
        )

    def test_scheduling_managed_journey_routing(self) -> None:
        # Scheduling, the shared task-grant code it links, the rstack dev
        # runner, Casework and the ThunderID fixture select the managed journey
        # in the merge queue, and selecting it selects the acceptance journeys
        # whose ThunderID leg runs it. It never selects scheduling-postgres.
        for package in (
            "registry-scheduling",
            "registry-schedulingctl",
            "registry-platform-oidc",
            "registry-platform-authcommon",
            "registry-rstack",
            "registry-rstack-dev",
            "registry-casework",
            "registry-thunderid-tooling",
        ):
            path = f"{self.workspace.roots[package]}/Cargo.toml"
            with self.subTest(path=path):
                outputs = classify(self.workspace, (path,))
                self.assertTrue(outputs["scheduling_managed_journey"])
                self.assertTrue(outputs["acceptance_journeys"])

        edgeless = Workspace(without_dependency_edges(self.metadata))
        for path in (
            "products/platform/journeys/own-provider.sh",
            "products/platform/journeys/projects/composed_fixtures.py",
            "products/platform/journeys/expected-failures-thunderid.yaml",
            "products/scheduling/scripts/run_managed_task_authority_journey.py",
            "crates/registry-thunderid-tooling/thunderid-version.json",
        ):
            with self.subTest(path=path):
                outputs = classify(edgeless, (path,))
                self.assertTrue(outputs["scheduling_managed_journey"])
                self.assertTrue(outputs["acceptance_journeys"])
        # The ThunderID pin selects only the journey, which no longer starts
        # scheduling-postgres.
        pinned = classify(edgeless, ("crates/registry-thunderid-tooling/thunderid-version.json",))
        self.assertTrue(pinned["scheduling_managed_journey"])
        self.assertFalse(pinned["scheduling_postgres"])

        # Unrelated products and the Keycloak-only inputs do not select it.
        for path in (
            "crates/registry-messaging/Cargo.toml",
            "products/platform/journeys/keycloak/realm.json",
        ):
            with self.subTest(path=path):
                self.assertFalse(classify(edgeless, (path,))["scheduling_managed_journey"])
        # Review defers it with the rest of the integration tier.
        self.assertFalse(
            classify(
                self.workspace,
                ("crates/registry-scheduling/Cargo.toml",),
                pull_request=True,
            )["scheduling_managed_journey"]
        )
        self.assertTrue(
            classify(
                self.workspace,
                ("crates/registry-scheduling/Cargo.toml",),
                pull_request=True,
                ci_full=True,
            )["scheduling_managed_journey"]
        )

    def test_thunderid_leg_runs_the_managed_journey_when_selected(self) -> None:
        job = self.workflow_jobs["acceptance-journeys"]
        steps = job["steps"]
        names = [step.get("name") for step in steps]
        selected = (
            "matrix.leg == 'own-provider-thunderid' && "
            "needs.changes.outputs.scheduling_managed_journey == 'true'"
        )
        run = names.index("Run the managed Scheduling task-authority journey")
        # It reuses the leg's image pull and the shared binaries and fixture,
        # and follows the leg's own ThunderID journey.
        for earlier in (
            "Pull the ThunderID issuer image",
            "Unpack the journey binaries",
            "Run the ThunderID own-provider journey",
        ):
            self.assertLess(names.index(earlier), run)
        self.assertEqual(selected, steps[run]["if"])
        self.assertNotIn("continue-on-error", steps[run])
        builds = {step.get("name"): step for step in self.workflow_jobs["journey-binaries"]["steps"]}
        fixture = builds["Build the ThunderID journey fixture"]
        self.assertEqual(job["if"], fixture["if"])
        self.assertIn("--features session --example journey-issuer", folded_command(fixture))
        build = shlex.split(folded_command(builds["Build the journey binaries"]))
        for package in (
            "registry-breg", "registry-bregctl", "registry-casework", "registry-caseworkctl",
            "registry-scheduling", "registry-schedulingctl", "registry-rstack",
        ):
            self.assertIn(package, build)
        words = shlex.split(folded_command(steps[run]))
        self.assertIn("products/scheduling/scripts/run_managed_task_authority_journey.py", words)
        self.assertEqual("${GITHUB_WORKSPACE}/target/debug", words[words.index("--bin-dir") + 1])

        # scheduling-postgres keeps its 30-minute limit and runs no journey.
        postgres = self.workflow_jobs["scheduling-postgres"]
        self.assertEqual(30, postgres["timeout-minutes"])
        self.assertFalse(any(
            "run_managed_task_authority_journey" in step.get("run", "") for step in postgres["steps"]
        ))

    def test_acceptance_journeys_job_runs_each_leg_in_ratchet_mode(self) -> None:
        job = self.workflow_jobs["acceptance-journeys"]
        self.assertEqual("Acceptance journeys (${{ matrix.title }})", job["name"])
        self.assertEqual("ubuntu-24.04", job["runs-on"])
        self.assertFalse(job["strategy"]["fail-fast"])
        self.assertEqual(
            [
                {"leg": "own-provider", "title": "own-provider and promote"},
                {
                    "leg": "own-provider-thunderid",
                    "title": "own-provider ThunderID",
                },
                {"leg": "rstack-dev", "title": "rstack dev"},
            ],
            job["strategy"]["matrix"]["include"],
        )
        # A leg that passes 40 minutes moves to the nightly sweep and ci:full,
        # so the limit is that condition, and nothing retries.
        self.assertEqual(40, job["timeout-minutes"])
        self.assertNotIn("continue-on-error", job)
        steps = job["steps"]
        for step in steps:
            with self.subTest(step=step.get("name")):
                self.assertNotIn("continue-on-error", step)
                self.assertNotIn("retry", step.get("uses", "") + step.get("run", ""))

        def index_of(predicate: Any) -> int:
            found = [index for index, step in enumerate(steps) if predicate(step)]
            self.assertEqual(1, len(found))
            return found[0]

        install = index_of(lambda step: step.get("uses", "").startswith("astral-sh/setup-uv@"))
        self.assertNotIn("if", steps[install])
        for journey_step in (
            "Run the own-provider journey",
            "Run the ThunderID own-provider journey",
            "Run the managed Scheduling task-authority journey",
            "Run the rstack dev journey",
        ):
            with self.subTest(step=journey_step):
                self.assertLess(install, index_of(lambda step: step.get("name") == journey_step))

        # The build covers the product column's packages and features and
        # rstack, so every binary the journeys start comes from this commit.
        products = journey_products()
        self.assertEqual(("changes", "journey-binaries"), self.normalized_needs(job))
        self.assertEqual("needs.changes.outputs.acceptance_journeys == 'true'", job["if"])
        build = index_of(lambda step: step.get("name") == "Unpack the journey binaries")
        [compile_step] = [step for step in self.workflow_jobs["journey-binaries"]["steps"]
                          if step.get("name") == "Build the journey binaries"]
        self.assertNotIn("if", compile_step)
        words = shlex.split(folded_command(compile_step))
        self.assertEqual(["cargo", "build", "--locked"], words[:3])
        self.assertEqual("--bins", words[-1])
        packages = {words[index + 1] for index, word in enumerate(words) if word == "-p"}
        self.assertEqual(
            {
                package
                for product in products["products"]
                for package in product["cargoPackages"]
            }
            | {"registry-rstack"},
            packages,
        )
        features = {
            feature
            for index, word in enumerate(words)
            if word == "--features"
            for feature in words[index + 1].split(",")
        }
        self.assertEqual(
            {
                feature
                for product in products["products"]
                for feature in product.get("cargoFeatures") or ()
            },
            features,
        )
        for feature in sorted(features):
            package, name = feature.split("/")
            with self.subTest(feature=feature):
                self.assertIn(name, self.workspace.packages[package]["features"])

        # Keycloak comes from quay.io by the digest the product column pins.
        image = products["ownProviderIssuer"]["image"]
        self.assertRegex(image, r"^quay\.io/keycloak/keycloak:[0-9.]+@sha256:[0-9a-f]{64}$")
        pull = index_of(lambda step: folded_command(step).startswith("docker pull "))
        self.assertEqual(f"docker pull {image}", folded_command(steps[pull]))
        self.assertEqual("matrix.leg == 'own-provider'", steps[pull]["if"])

        calls = {
            script: index_of(
                lambda step, script=script, leg=leg: (
                    step.get("if") == f"matrix.leg == '{leg}'"
                    and f"products/platform/journeys/{script} " in folded_command(step)
                )
            )
            for script, leg in JOURNEY_SCRIPTS.items()
        }
        for script, leg in JOURNEY_SCRIPTS.items():
            command = folded_command(steps[calls[script]])
            with self.subTest(script=script):
                self.assertEqual(f"matrix.leg == '{leg}'", steps[calls[script]]["if"])
                self.assertTrue(
                    command.startswith(f"products/platform/journeys/{script} --all ")
                )
                self.assertIn('--bin-dir "${GITHUB_WORKSPACE}/target/debug"', command)
                self.assertIn(JOURNEY_RATCHET, command)
                self.assertIn(f'--out "${{RUNNER_TEMP}}/journeys/{script[:-3]}"', command)
                self.assertLess(build, calls[script])
        # Promote takes over the own-provider run that ended with --keep.
        self.assertIn("--keep", folded_command(steps[calls["own-provider.sh"]]))
        self.assertIn(
            '--from "${RUNNER_TEMP}/journeys/own-provider"',
            folded_command(steps[calls["promote.sh"]]),
        )
        self.assertLess(pull, calls["own-provider.sh"])
        self.assertLess(calls["own-provider.sh"], calls["promote.sh"])

        thunderid = index_of(
            lambda step: "--issuer thunderid" in folded_command(step)
        )
        [fixture] = [step for step in self.workflow_jobs["journey-binaries"]["steps"]
                     if step.get("name") == "Build the ThunderID journey fixture"]
        thunderid_pull = index_of(
            lambda step: step.get("name") == "Pull the ThunderID issuer image"
        )
        for index in (thunderid, thunderid_pull):
            self.assertEqual("matrix.leg == 'own-provider-thunderid'", steps[index]["if"])
        self.assertLess(thunderid_pull, thunderid)
        self.assertLess(build, thunderid)
        pin = Path("crates/registry-thunderid-tooling/thunderid-version.json")
        self.assertRegex(json.loads(pin.read_text())["image"], r"@sha256:[0-9a-f]{64}$")
        self.assertIn(str(pin), steps[thunderid_pull]["run"])
        self.assertIn('docker pull "$image"', steps[thunderid_pull]["run"])
        self.assertEqual(
            "cargo build --locked -p registry-thunderid-tooling "
            "--features session --example journey-issuer",
            folded_command(fixture),
        )
        self.assertEqual(
            "products/platform/journeys/own-provider.sh --all --issuer thunderid "
            '--bin-dir "${GITHUB_WORKSPACE}/target/debug" '
            "--expected products/platform/journeys/expected-failures-thunderid.yaml --strict "
            '--out "${RUNNER_TEMP}/journeys/own-provider-thunderid"',
            folded_command(steps[thunderid]),
        )

    def test_changes_job_checks_the_journey_tables_on_every_pull_request(self) -> None:
        steps = self.workflow_jobs["repository-checks"]["steps"]
        names = [step.get("name") for step in steps]
        tables = steps[names.index("Test the acceptance journey tables")]
        self.assertEqual(
            "uv run --no-project --with PyYAML==6.0.2 python -m unittest "
            "products/platform/journeys/test_journey_tables.py",
            tables["run"],
        )
        self.assertNotIn("if", tables)
        self.assertNotIn("if", self.workflow_jobs["repository-checks"])
        self.assertLess(names.index("Install uv"), names.index("Test the acceptance journey tables"))

    def test_token_fixture_packages_are_every_crate_that_characterises_tokens(
        self,
    ) -> None:
        characterising = {
            self.workspace.package_for_path(path.as_posix())
            for path in Path("crates").glob("*/**/token_characterisation.rs")
        }
        self.assertNotIn(None, characterising)
        self.assertEqual(
            characterising | {"registry-platform-testing"}, TOKEN_FIXTURE_PACKAGES
        )
        self.assertTrue(Path(TOKEN_FIXTURE_CORPUS).is_dir())

    def test_a_token_corpus_change_selects_every_crate_that_reads_it(self) -> None:
        corpus = f"{TOKEN_FIXTURE_CORPUS}fixtures/entra-id-token.json"
        edgeless = Workspace(without_dependency_edges(self.metadata))
        outputs = classify(edgeless, (corpus,))
        sharded = {
            package
            for entry in rust_shards(outputs)
            for package in entry["packages"]
        }
        self.assertLessEqual(TOKEN_FIXTURE_PACKAGES, sharded)
        self.assertIn("registry-evidence-oid4vp", sharded)
        # A platform path nobody mapped seeds only the platform crates.
        other = classify(edgeless, ("products/platform/unmapped.yaml",))
        self.assertLessEqual(set(SHARDS["platform"]), set(other["rust_packages"]))
        self.assertFalse(
            (TOKEN_FIXTURE_PACKAGES - set(SHARDS["platform"]))
            & set(other["rust_packages"])
        )
        # The real graph reaches them as well.
        self.assertLessEqual(
            TOKEN_FIXTURE_PACKAGES, set(classify(self.workspace, (corpus,))["rust_packages"])
        )

    def test_platform_mock_http_transport_is_opt_in(self) -> None:
        manifest = tomllib.loads(Path("crates/registry-platform-testing/Cargo.toml").read_text())
        self.assertTrue(manifest["dependencies"]["wiremock"].get("optional", False))
        self.assertNotIn("mock-http-upstream", manifest["features"]["default"])

    def test_platform_shard_runs_the_feature_gated_token_corpus_test(self) -> None:
        # No platform crate enables token-fixtures, so the shard's own run
        # skips the corpus test; this step runs it.
        self.assertIn("registry-platform-testing", SHARDS["platform"])
        manifest = Path("crates/registry-platform-testing/Cargo.toml").read_text(
            encoding="utf-8"
        )
        self.assertIn(
            '[[test]]\nname = "token_fixtures"\nrequired-features = ["token-fixtures"]',
            manifest,
        )
        steps = [
            step
            for step in self.workflow_jobs["rust-tests"]["steps"]
            if step.get("name") == "Test the token fixture corpus"
        ]
        self.assertEqual(1, len(steps))
        self.assertEqual(
            "contains(matrix.shards, 'platform') && "
            "contains(matrix.packages, 'registry-platform-testing')",
            steps[0]["if"],
        )
        self.assertEqual(
            "cargo test --locked -p registry-platform-testing "
            "--features token-fixtures --lib --test token_fixtures",
            steps[0]["run"],
        )

    def test_platform_shard_runs_the_feature_gated_refusal_trace_id_test(self) -> None:
        # No platform crate enables refusal-trace-id, so the shard's own run
        # compiles httpsec without the impl and skips its test; this step runs it.
        self.assertIn("registry-platform-httpsec", SHARDS["platform"])
        manifest = Path("crates/registry-platform-httpsec/Cargo.toml").read_text(
            encoding="utf-8"
        )
        self.assertIn(
            'refusal-trace-id = [\n    "server",\n    "dep:registry-platform-authcommon",\n',
            manifest,
        )
        steps = [
            step
            for step in self.workflow_jobs["rust-tests"]["steps"]
            if step.get("name") == "Test the refusal trace id implementation"
        ]
        self.assertEqual(1, len(steps))
        self.assertEqual(
            "contains(matrix.shards, 'platform') && "
            "contains(matrix.packages, 'registry-platform-httpsec')",
            steps[0]["if"],
        )
        self.assertEqual(
            "cargo test --locked -p registry-platform-httpsec "
            "--features refusal-trace-id --lib",
            steps[0]["run"],
        )

    def test_provisioning_changes_select_the_tls_postgres_lane(self) -> None:
        # Review must keep the provisioning lane.
        self.assertIn(PROVISION_POSTGRES_LANE, BREG_REVIEW_LANES)
        # Without dependency edges the provisioning crate reaches nothing
        # else, so its own mapping has to select the lane, not a dependent
        # that happens to link it.
        edgeless = Workspace(without_dependency_edges(self.metadata))
        for graph, workspace in (("real", self.workspace), ("edgeless", edgeless)):
            for path in (
                "crates/registry-platform-provision/src/lib.rs",
                "crates/registry-platform-provision/tests/postgres.rs",
            ):
                for event, outputs in (
                    ("pull_request", classify(workspace, (path,), pull_request=True)),
                    ("merge_group", classify(workspace, (path,))),
                ):
                    with self.subTest(graph=graph, path=path, event=event):
                        self.assertTrue(outputs["breg_contracts"])
                        self.assertLessEqual(
                            {PROVISION_POSTGRES_LANE},
                            set(outputs["breg_contracts_lanes"]),
                        )
        # The suite needs no other PostgreSQL job, so the provisioning crate on
        # its own selects none.
        alone = classify(edgeless, ("crates/registry-platform-provision/src/lib.rs",))
        self.assertFalse(alone["casework_postgres"])

    def test_provisioning_lane_runs_the_provisioning_postgres_suite(
        self,
    ) -> None:
        steps = self.workflow_jobs["breg-contracts"]["steps"]
        names = [step.get("name") for step in steps]
        plain = names.index("Loopback plaintext provisioning and rstack dev attach against PostgreSQL")
        tls = names.index("Serve PostgreSQL 17 over TLS for provisioning")
        self.assertLess(plain, tls)
        # The rstack dev migrations connect to 127.0.0.1, so its certificate
        # names that address too.
        self.assertEqual(
            "BREG_TEST_TLS_SETUP_ONLY=1 BREG_TEST_TLS_NAME_LOOPBACK=1 products/breg/scripts/test-postgres-tls.sh",
            steps[tls]["run"],
        )
        start = names.index("Start PostgreSQL 16 for the provisioning floor test")
        secure = names.index("Serve PostgreSQL 16 over TLS for the provisioning floor test")
        suite = names.index("Provisioning PostgreSQL suite")
        stop = names.index("Stop PostgreSQL 16 for the provisioning floor test")
        self.assertLess(tls, start)
        self.assertLess(start, secure)
        self.assertLess(secure, suite)
        self.assertLess(suite, stop)
        lane = f"matrix.lane == '{PROVISION_POSTGRES_LANE}'"
        for index in (plain, tls, start, secure, suite):
            with self.subTest(step=names[index]):
                self.assertEqual(lane, steps[index]["if"])
        self.assertEqual("provision-postgres-16", steps[start]["id"])
        self.assertEqual(
            f"always() && {lane} && "
            "steps.provision-postgres-16.outputs.container_id != ''",
            steps[stop]["if"],
        )

        self.assertRegex(
            steps[start]["run"],
            r"image='docker\.io/library/postgres:16\.[0-9]+@sha256:[0-9a-f]{64}'",
        )
        self.assertIn("--label org.registrystack.ci.postgres-service=true", folded_command(steps[start]))
        self.assertIn("--publish 127.0.0.1::5432", folded_command(steps[start]))

        # The lane's own TLS script gives the old server a throwaway CA.
        secure_command = folded_command(steps[secure])
        self.assertIn("BREG_TEST_TLS_SETUP_ONLY=1", secure_command)
        self.assertIn("products/breg/scripts/test-postgres-tls.sh", secure_command)

        # Every variable the suite reads is set, each URL verifies the
        # certificate and its host name, and a run that passes no test fails.
        suite_run = steps[suite]["run"]
        variables = provision_test_variables()
        self.assertEqual(
            {
                "PROVISION_TEST_DATABASE_URL",
                "PROVISION_TEST_DATABASE_CA",
                "PROVISION_TEST_OLD_DATABASE_URL",
            },
            variables,
        )
        for variable in sorted(variables):
            with self.subTest(variable=variable):
                self.assertRegex(suite_run, rf"(?m)^export {variable}=\S")
        self.assertEqual(2, suite_run.count("/postgres?sslmode=verify-full\""))
        # The suite target and the library's command tests, which need cli.
        for target, log in (("--lib", "lib"), ("--test postgres", "suite")):
            with self.subTest(target=target):
                self.assertIn(
                    "cargo test --locked -p registry-platform-provision "
                    f"--features postgres-test,cli {target} "
                    f'| tee "${{RUNNER_TEMP}}/provision-postgres-{log}.log"',
                    folded_command(steps[suite]),
                )
        self.assertIn(
            "for target in lib suite; do grep -Eq "
            "'^test result: ok\\. [1-9][0-9]* passed; 0 failed; 0 ignored' "
            '"${RUNNER_TEMP}/provision-postgres-${target}.log"',
            folded_command(steps[suite]),
        )

        stop_run = steps[stop]["run"]
        self.assertIn("org.registrystack.ci.postgres-service", stop_run)
        self.assertIn('docker rm --force "${CONTAINER_ID}"', stop_run)

    def test_product_provisioning_changes_select_the_tls_postgres_lane(self) -> None:
        # A package that adds a journey adds itself to the classifier's list.
        journeys = provision_journeys()
        self.assertEqual(set(PROVISION_JOURNEY_PACKAGES), set(journeys))
        edgeless = Workspace(without_dependency_edges(self.metadata))
        paths = [
            # A journey test target names its source: `provision_postgres.rs`
            # and `provision.rs` test `provision.rs`, `store_provision.rs`
            # tests `store_provision.rs`.
            *(
                f"crates/{package}/src/{target.removesuffix('_postgres')}.rs"
                for package, (target, _) in journeys.items()
            ),
            *(f"crates/{package}/tests/{target}.rs" for package, (target, _) in journeys.items()),
            "crates/registry-adapterctl/src/job_provision.rs",
            "crates/registry-adapterctl/tests/job_provision_postgres.rs",
            "crates/registry-adapter-job/src/main.rs",
            "crates/registry-adapter-job/src/store.rs",
            "crates/registry-adapter-job/src/store/migrations/0100_job_items.sql",
            "crates/registry-adapter-job/tests/support/fixture_receiver.rs",
            "crates/registry-adapter-job/tests/support/job_fixture.rs",
            "crates/registry-adapter-engine/src/job_sources.rs",
            "crates/registry-casework/migrations/0001_review_baseline.sql",
            "crates/registry-documents/migrations/0001_documents.sql",
            "crates/registry-messaging/migrations/0001_messaging.sql",
            "crates/registry-scheduling/migrations/0001_scheduling.sql",
            "crates/registry-casework/src/activation.rs",
            "crates/registry-documents/src/activation.rs",
            "crates/registry-messaging/src/activation.rs",
            "crates/registry-scheduling/src/store/activation.rs",
            "crates/registry-coordinator/src/deployment.rs",
            "crates/registry-coordinator/src/store.rs",
            "crates/registry-coordinator/src/cli.rs",
            *(
                f"crates/{package}/src/lib.rs"
                for package in journeys
                if package != "registry-coordinator"
            ),
        ]
        for graph, workspace in (("real", self.workspace), ("edgeless", edgeless)):
            for path in paths:
                for event, outputs in (
                    ("pull_request", classify(workspace, (path,), pull_request=True)),
                    ("merge_group", classify(workspace, (path,))),
                ):
                    with self.subTest(graph=graph, path=path, event=event):
                        self.assertTrue(outputs["breg_contracts"])
                        self.assertLessEqual(
                            {PROVISION_POSTGRES_LANE},
                            set(outputs["breg_contracts_lanes"]),
                        )

    def test_database_free_provisioning_tests_do_not_select_the_tls_postgres_lane(
        self,
    ) -> None:
        # `provision_cli.rs` reads no database, so the ordinary package tests
        # cover it and the TLS PostgreSQL journey need not run. The Base
        # Registry Engine tool is left out: any change to a breg package
        # selects the breg contracts for its own reasons.
        edgeless = Workspace(without_dependency_edges(self.metadata))
        checked = 0
        for package in PROVISION_JOURNEY_PACKAGES:
            path = f"crates/{package}/tests/provision_cli.rs"
            if package == "registry-bregctl" or not Path(path).exists():
                continue
            checked += 1
            for graph, workspace in (("real", self.workspace), ("edgeless", edgeless)):
                for event, outputs in (
                    ("pull_request", classify(workspace, (path,), pull_request=True)),
                    ("merge_group", classify(workspace, (path,))),
                ):
                    with self.subTest(graph=graph, path=path, event=event):
                        self.assertFalse(outputs["breg_contracts"])
        self.assertGreater(checked, 0)

    def test_provisioning_lane_runs_each_product_provisioning_journey(
        self,
    ) -> None:
        steps = self.workflow_jobs["breg-contracts"]["steps"]
        names = [step.get("name") for step in steps]
        suite = names.index("Provisioning PostgreSQL suite")
        journey = names.index(PROVISION_JOURNEY_STEP)
        stop = names.index("Stop PostgreSQL 16 for the provisioning floor test")
        self.assertLess(suite, journey)
        self.assertLess(journey, stop)
        step = steps[journey]
        self.assertEqual(f"matrix.lane == '{PROVISION_POSTGRES_LANE}'", step["if"])

        # The journeys read the two variables of the shared test helper, and
        # the URL verifies the server certificate and its host name.
        run = step["run"]
        self.assertRegex(
            run,
            r'(?m)^export PROVISION_TEST_DATABASE_URL="postgresql://breg:breg_test@'
            r'localhost:\$\{DATABASE_PORT\}/postgres\?sslmode=verify-full"$',
        )
        self.assertRegex(run, r"(?m)^export PROVISION_TEST_DATABASE_CA=\S")

        journeys = provision_journeys()
        command = folded_command(step)
        registry_tools = ("registry-bregctl", "registry-caseworkctl", "registry-evidencectl")
        # One package set and feature set for each command builds the tools once.
        self.assertIn(
            f"registry_tools=( -p {' -p '.join(registry_tools)} "
            f"--features \"{','.join(f'{tool}/postgres-test' for tool in registry_tools)}\" )",
            command,
        )
        # The packages whose logs are checked below are all of the journeys.
        (packages,) = re.findall(r"packages=\((.*?)\)", command)
        self.assertEqual(sorted(journeys), sorted(packages.split()))
        for package, (target, _) in journeys.items():
            with self.subTest(package=package):
                selection = (
                    '"${registry_tools[@]}"' if package in registry_tools
                    else f"-p {package} --features postgres-test"
                )
                journey_command = (
                    f"cargo test --locked {selection} "
                    f'--test {target} | tee "${{RUNNER_TEMP}}/provision-journey-{package}.log"'
                )
                self.assertEqual(1, command.count(journey_command))
        self.assertIn("cargo build --locked -p registry-adapter-job --bin adapter-job", command)
        self.assertIn('job_log="${RUNNER_TEMP}/provision-journey-adapter-job.log"', command)
        self.assertIn(
            "cargo test --locked -p registry-adapterctl --features postgres-test "
            '--test job_provision_postgres | tee "${job_log}"',
            command,
        )
        self.assertIn(
            "grep -Fxq 'test provision_then_initialize_and_run_with_split_roles ... ok'",
            command,
        )
        # A run that selected no test still exits 0, so every log needs a pass
        # count, no ignored test, and the journey's own line.
        self.assertIn('for package in "${packages[@]}"; do', command)
        self.assertIn(
            "grep -Eq '^test result: ok\\. [1-9][0-9]* passed; 0 failed; 0 ignored' "
            '"${log}"',
            command,
        )
        # Each log needs its journey's own line. A journey that serves
        # matches the shared serve pattern, and one that only provisions,
        # such as the Evidence stores, names its exact test.
        serve = re.compile(r"provision_then_(apply_then_)?serve_with_[a-z_]+")
        self.assertIn(
            "*) journey='^test ([a-z_]+::)?provision_then_(apply_then_)?serve_with_[a-z_]+ "
            "\\.\\.\\. ok$' ;;",
            command,
        )
        for package, (_, tests) in journeys.items():
            if any(serve.fullmatch(test) for test in tests):
                continue
            with self.subTest(package=package):
                self.assertEqual(1, len(tests), "a provision-only journey names one test")
                self.assertIn(
                    f"{package}) journey='^test {tests[0]} \\.\\.\\. ok$' ;;",
                    command,
                )
        self.assertIn('grep -Eq "${journey}" "${log}"', command)
        # The case holds exactly one arm per provision-only journey and the
        # shared default, so no arm can override a serving journey's check.
        case = re.search(r'case "\$\{package\}" in (.*?) esac', command)
        self.assertIsNotNone(case)
        arms = re.findall(r"(?:^|;;)\s*([^\s;)]+)\) journey=", case.group(1))
        provision_only = {
            package
            for package, (_, tests) in journeys.items()
            if not any(serve.fullmatch(test) for test in tests)
        }
        self.assertEqual(sorted(provision_only | {"*"}), sorted(arms))

    def test_provisioning_lane_runs_the_rstack_dev_postgres_tests(self) -> None:
        steps = self.workflow_jobs["breg-contracts"]["steps"]
        names = [step.get("name") for step in steps]
        suite = names.index("rstack dev PostgreSQL tests over TLS")
        self.assertLess(names.index("Serve PostgreSQL 17 over TLS for provisioning"), suite)
        self.assertEqual(f"matrix.lane == '{PROVISION_POSTGRES_LANE}'", steps[suite]["if"])
        command = folded_command(steps[suite])
        self.assertIn(
            "cargo test --locked -p registry-rstack-dev --features postgres-test --lib "
            "-- database::postgres_tests:: migrations::postgres_tests::",
            command,
        )
        # A filter that selects no test still exits 0, so each module needs a
        # passing test of its own.
        self.assertIn("for module in database migrations; do", command)
        self.assertIn('grep -Eq "^test ${module}::postgres_tests::[a-z_]+ \\.\\.\\. ok$"', command)
        self.assertIn("[1-9][0-9]* passed; 0 failed; 0 ignored", command)

        # The files that hold these tests select the lane by themselves.
        edgeless = Workspace(without_dependency_edges(self.metadata))
        for module in ("database", "migrations"):
            path = f"crates/registry-rstack-dev/src/{module}.rs"
            self.assertIn("mod postgres_tests {", Path(path).read_text(encoding="utf-8"))
            for event, outputs in (
                ("pull_request", classify(edgeless, (path,), pull_request=True)),
                ("merge_group", classify(edgeless, (path,))),
            ):
                with self.subTest(path=path, event=event):
                    self.assertTrue(outputs["breg_contracts"])
                    self.assertIn(PROVISION_POSTGRES_LANE, outputs["breg_contracts_lanes"])

    def test_every_workflow_roster_call_is_a_plain_assignment(self) -> None:
        # Inside [[ ]], [ ] or test, set -e does not stop a failed command
        # substitution, so a roster error would read as "not in release".
        # Every roster call assigns its answer to a variable first, so the
        # failure stops the step.
        assignment = re.compile(
            r'^\s*[A-Za-z_][A-Za-z0-9_]*="\$\((?:python3 )?\S*release_roster\.py [^()]*\)"\s*$'
        )
        checked = 0
        for workflow in sorted(Path(".github/workflows").glob("*.yml")):
            jobs = yaml.safe_load(workflow.read_text(encoding="utf-8"))["jobs"]
            for job_name, job in jobs.items():
                for step in job.get("steps", []):
                    logical = re.sub(r"\\\n\s*", " ", step.get("run", ""))
                    for line in logical.splitlines():
                        if not re.search(r"(?<![\w])release_roster\.py\b", line):
                            continue
                        checked += 1
                        with self.subTest(workflow=workflow.name, job=job_name, line=line.strip()):
                            self.assertRegex(line, assignment)
        self.assertGreater(checked, 0)

    def test_other_postgres_steps_leave_the_provisioning_journeys_to_the_tls_lane(
        self,
    ) -> None:
        # Product PostgreSQL lanes serve plaintext, and the journeys refuse a
        # server they cannot verify. A command there that runs a journey
        # package's every test target skips the journey's tests.
        journeys = provision_journeys()
        sources = []
        for workflow in sorted(Path(".github/workflows").glob("*.yml")):
            jobs = yaml.safe_load(workflow.read_text(encoding="utf-8"))["jobs"]
            for job_name, job in jobs.items():
                for step in job.get("steps", []):
                    if step.get("name") != PROVISION_JOURNEY_STEP:
                        source = f"{workflow.name}:{job_name}:{step.get('name')}"
                        sources.append((source, step.get("run", "")))
        for script in sorted(Path("products").glob("*/scripts/*.sh")):
            sources.append((str(script), script.read_text(encoding="utf-8")))

        checked = 0
        for source, run in sources:
            for command in cargo_test_commands(run):
                for package, (target, tests) in journeys.items():
                    if not re.search(rf"-p {re.escape(package)}(?=\s|$)", command):
                        continue
                    if "postgres-test" not in command:
                        continue
                    with self.subTest(source=source, package=package):
                        self.assertNotIn(f"--test {target} ", f"{command} ")
                        selectors = re.findall(
                            r"--(?:test|lib|bins?|examples?|doc)(?=\s|$)", command
                        )
                        every_target = "--tests" in command or "--all-targets" in command
                        if every_target or not selectors:
                            checked += 1
                            for test in tests:
                                self.assertIn(f"--skip {test}", command)
        # The Messaging lane's messagingctl run is one such command.
        self.assertGreaterEqual(checked, 1)


def edit_lock_package(text: str, name: str, **fields: str) -> str:
    """Return the lockfile with one uniquely named package's fields replaced."""

    blocks = text.split("\n[[package]]\n")
    matched = [
        index for index, block in enumerate(blocks)
        if block.startswith(f'name = "{name}"\n')
    ]
    if len(matched) != 1:
        raise AssertionError(f"expected one locked {name}, found {len(matched)}")
    block = blocks[matched[0]]
    for field, value in fields.items():
        block, count = re.subn(
            rf'^{field} = "[^"]*"$', f'{field} = "{value}"', block, flags=re.MULTILINE
        )
        if count != 1:
            raise AssertionError(f"locked {name} has no single {field}")
    blocks[matched[0]] = block
    return "\n[[package]]\n".join(blocks)


def bump_lock_package(text: str, name: str, version: str) -> str:
    """Model a lock-only upgrade: a new version with a new registry checksum."""

    return edit_lock_package(text, name, version=version, checksum="0" * 64)


class LockfileSelectionTest(unittest.TestCase):
    """A Cargo.lock-only change routes through the packages it can reach."""

    @classmethod
    def setUpClass(cls) -> None:
        metadata = subprocess.run(
            ("cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"),
            check=True,
            capture_output=True,
            text=True,
        )
        cls.workspace = Workspace(json.loads(metadata.stdout))
        cls.lock = Path("Cargo.lock").read_text(encoding="utf-8")

    def change(self, head: str | None, base: str | None = None) -> LockChange:
        return lock_change(self.lock if base is None else base, head, self.workspace)

    def assert_full(self, outputs: dict[str, Any]) -> None:
        self.assertEqual(outputs["rust_packages"], sorted(self.workspace.package_names))

    def test_lock_only_yaml_reader_bump_selects_platform_hygiene(self) -> None:
        # A reader release can move an entry point, which clippy reports only as
        # a warning; the boundary probes fail on it.
        change = self.change(bump_lock_package(self.lock, "serde_norway", "0.9.99"))
        self.assertFalse(change.native)
        outputs = classify(self.workspace, ("Cargo.lock",), lock_change=change)
        # The dependency graph can grow past the full-selection threshold.
        # Both selections must run the YAML reader's boundary probes.
        if change.members is None:
            self.assertRegex(
                change.reason,
                r"^Cargo\.lock change reaches \d+ of \d+ workspace members$",
            )
            self.assert_full(outputs)
        else:
            self.assertIn("serde_norway", change.packages)
            self.assertIn("registry-platform-yaml", change.members)
        self.assertTrue(outputs["platform_hygiene"])

    def test_lock_only_leaf_bump_selects_only_its_consumers(self) -> None:
        change = self.change(bump_lock_package(self.lock, "pdf-writer", "0.15.1"))
        self.assertEqual(change.members, frozenset({"registry-render"}))
        self.assertFalse(change.native)

        outputs = classify(self.workspace, ("Cargo.lock",), lock_change=change)
        expected = sorted(self.workspace.affected_packages({"registry-render"}) | {"registry-rstack"})
        self.assertEqual(outputs["rust_packages"], expected)
        self.assertLess(len(expected), len(self.workspace.package_names))
        self.assertFalse(outputs["platform_assurance"])
        self.assertFalse(outputs["platform_hygiene"])
        self.assertFalse(outputs["docs_archives"])
        self.assertFalse(outputs["breg_contracts"])
        # registry-render's command tree is in the CLI catalog. The snapshot
        # test covers it; the docs job reads the catalog, not the lock.
        self.assertIn("registry-cli-docs", outputs["rust_packages"])
        self.assertFalse(outputs["docs"])
        # The release helper validates workspace versions in the lock, and the
        # release source model binds the exact lock bytes.
        self.assertTrue(outputs["release_tool"])
        self.assertTrue(outputs["release_source_proof"])

    def test_lock_selection_follows_build_and_dev_edges_to_every_consumer(
        self,
    ) -> None:
        # tree-sitter-yaml compiles C, so it is proven by the full sweep; its
        # pure-Rust companion rhai reaches its consumers through normal edges.
        change = self.change(bump_lock_package(self.lock, "rhai", "1.26.2"))
        self.assertEqual(
            change.members,
            frozenset(
                {
                    "registry-adapter",
                    "registry-adapter-engine",
                    "registry-adapter-transform",
                    "registry-breg",
                    "registry-coordinator",
                    "registry-evidence",
                    "registry-evidence-authoring",
                    "registry-evidencectl",
                    "registry-flow-core",
                    "registry-messaging",
                    "registry-platform-hooks",
                    "registry-platform-script",
                }
            ),
        )
        outputs = classify(self.workspace, ("Cargo.lock",), lock_change=change)
        self.assertTrue(outputs["adapter_contracts"])
        self.assertTrue(outputs["platform_assurance"])
        self.assertTrue(outputs["breg_contracts"])
        review = classify(
            self.workspace, ("Cargo.lock",), pull_request=True, lock_change=change
        )
        self.assertTrue(review["breg_contracts"])
        self.assertTrue(outputs["evidence_contracts"])
        self.assertTrue(outputs["messaging_contracts"])

    def test_sys_bump_forces_full(self) -> None:
        change = self.change(bump_lock_package(self.lock, "libsqlite3-sys", "0.38.3"))
        self.assertIsNone(change.members)
        self.assertTrue(change.native)
        self.assertIn("libsqlite3-sys", change.reason)
        self.assert_full(classify(self.workspace, ("Cargo.lock",), lock_change=change))

    def test_links_and_c_compiling_bumps_force_full(self) -> None:
        for name, version in (
            ("ring", "0.17.15"),
            ("aws-lc-rs", "1.18.2"),
            ("tree-sitter-yaml", "0.7.3"),
        ):
            with self.subTest(package=name):
                change = self.change(bump_lock_package(self.lock, name, version))
                self.assertIsNone(change.members)
                self.assertTrue(change.native)
                self.assert_full(
                    classify(self.workspace, ("Cargo.lock",), lock_change=change)
                )

    def test_widely_used_bump_forces_full(self) -> None:
        # Widely used proc-macros and their syntax toolchain reach most of the
        # workspace; so does any other crate past the threshold.
        for name, version in (("itoa", "1.0.19"), ("serde_derive", "9.9.9")):
            with self.subTest(package=name):
                change = self.change(bump_lock_package(self.lock, name, version))
                self.assertIsNone(change.members)
                self.assertFalse(change.native)
                self.assert_full(
                    classify(self.workspace, ("Cargo.lock",), lock_change=change)
                )

    def test_toolchain_and_shared_build_inputs_stay_full(self) -> None:
        change = self.change(bump_lock_package(self.lock, "pdf-writer", "0.15.1"))
        for other in (
            "rust-toolchain.toml",
            "rust-toolchain",
            "Cargo.toml",
            ".cargo/config.toml",
            "clippy.toml",
            "deny.toml",
            "rustfmt.toml",
            ".github/workflows/ci.yml",
        ):
            with self.subTest(path=other):
                self.assert_full(
                    classify(
                        self.workspace, ("Cargo.lock", other), lock_change=change
                    )
                )

    def test_parse_failure_forces_full(self) -> None:
        for head in (
            "[[package]\nname = ",
            "version = 4\n",
            self.lock.replace('\n "bitflags",\n', '\n "no-such-package",\n', 1),
            None,
        ):
            with self.subTest(head=None if head is None else head[:24]):
                change = self.change(head)
                self.assertIsNone(change.members)
                self.assertTrue(change.native)
                self.assertIn("Cargo.lock", change.reason)
                self.assert_full(
                    classify(self.workspace, ("Cargo.lock",), lock_change=change)
                )

    def test_git_source_change_forces_full(self) -> None:
        head = edit_lock_package(
            self.lock,
            "pdf-writer",
            source="git+https://example.invalid/pdf-writer?rev=0#0",
        )
        change = self.change(head)
        self.assertIsNone(change.members)
        self.assertIn("git", change.reason)

    def test_lock_format_change_forces_full(self) -> None:
        change = self.change(self.lock.replace("\nversion = 4\n", "\nversion = 3\n", 1))
        self.assertIsNone(change.members)

    def test_change_reaching_no_member_forces_full(self) -> None:
        orphan = (
            '\n[[package]]\nname = "unreferenced-crate"\nversion = "1.0.0"\n'
            'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
            f'checksum = "{"1" * 64}"\n'
        )
        change = self.change(self.lock + orphan)
        self.assertIsNone(change.members)
        self.assertIn("no workspace member", change.reason)

    def test_unchanged_lock_text_forces_full(self) -> None:
        change = self.change(self.lock + "\n")
        self.assertIsNone(change.members)

    def test_lock_without_an_analysis_stays_full(self) -> None:
        self.assert_full(classify(self.workspace, ("Cargo.lock",)))

class ManifestSelectionTest(unittest.TestCase):
    """A root Cargo.toml change routes through the members that use it."""

    @classmethod
    def setUpClass(cls) -> None:
        metadata = subprocess.run(
            ("cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"),
            check=True,
            capture_output=True,
            text=True,
        )
        cls.workspace = Workspace(json.loads(metadata.stdout))
        cls.manifest = Path("Cargo.toml").read_text(encoding="utf-8")

    def edited(self, old: str, new: str) -> str:
        self.assertEqual(1, self.manifest.count(old), old)
        return self.manifest.replace(old, new)

    def change(self, head: str | None, base: str | None = None) -> ManifestChange:
        return manifest_change(
            self.manifest if base is None else base, head, self.workspace
        )

    def select(self, change: ManifestChange | None, *paths: str, **event: bool) -> dict[str, Any]:
        return classify(
            self.workspace, ("Cargo.toml", *paths), manifest_change=change, **event
        )

    def assert_full(self, outputs: dict[str, Any]) -> None:
        self.assertEqual(outputs["rust_packages"], sorted(self.workspace.package_names))

    def test_a_dependency_edit_selects_only_its_consumers(self) -> None:
        head = self.edited(
            'pdf-writer = { version = "0.15.0" }',
            'pdf-writer = { version = "0.15.0", features = ["std"] }',
        )
        change = self.change(head)
        self.assertEqual(frozenset({"registry-render"}), change.members)
        outputs = self.select(change)
        expected = self.workspace.affected_packages({"registry-render"})
        self.assertEqual(
            expected | RUST_POLICY_CARRIER_PACKAGES | {"registry-rstack"},
            set(outputs["rust_packages"]),
        )
        self.assertFalse(outputs["platform_assurance"])
        self.assertFalse(outputs["breg_contracts"])
        # These read the manifest itself.
        for gate in (
            "rust", "release_tool", "release_source_proof", "platform_hygiene",
            "evidence_contracts",
        ):
            self.assertTrue(outputs[gate], gate)

    def test_an_entry_is_matched_by_its_package_name(self) -> None:
        renamed = self.edited(
            'pdf-writer = { version = "0.15.0" }',
            'pdf-writer = { version = "0.15.0" }\n'
            'pdf-alias = { package = "pdf-writer", version = "0.15.0" }',
        )
        self.assertEqual(frozenset({"registry-render"}), self.change(renamed).members)

    def test_member_edits_select_the_added_member(self) -> None:
        member = '    "crates/registry-render",\n'
        base = self.edited(member, "")
        added = self.change(self.manifest, base)
        self.assertEqual(frozenset({"registry-render"}), added.members)
        # Nothing at the head can still use a removed member.
        self.assertEqual(frozenset(), self.change(base, self.manifest).members)
        unknown = self.edited(member, member + '    "crates/registry-*",\n')
        self.assertIsNone(self.change(unknown).members)

    def test_a_comment_edit_keeps_the_policy_job_and_manifest_readers(self) -> None:
        change = self.change(self.manifest + "# A note.\n")
        self.assertEqual(frozenset(), change.members)
        outputs = self.select(change)
        self.assertEqual(sorted(RUST_POLICY_CARRIER_PACKAGES), outputs["rust_packages"])
        self.assertTrue(outputs["rust"])
        self.assertTrue(outputs["platform_hygiene"])

    def test_everything_else_selects_the_complete_matrix(self) -> None:
        version = tomllib.loads(self.manifest)["workspace"]["package"]["version"]
        edits = {
            "version": self.edited(f'\nversion = "{version}"\n', '\nversion = "99.0.0"\n'),
            "rust-version": re.sub(r'\nrust-version = "[^"]+"', '\nrust-version = "1.1"', self.manifest),
            "resolver": self.edited('resolver = "2"', 'resolver = "3"'),
            "exclude": self.edited('    "products/manifest/fuzz",\n', ""),
            "lints": self.edited('unsafe_code = "forbid"', 'unsafe_code = "deny"'),
            "profile": self.manifest + "\n[profile.dev.package.pdf-writer]\nopt-level = 1\n",
            "patch": self.manifest + '\n[patch.crates-io]\nhex = { path = "x" }\n',
            "unknown table": self.manifest + "\n[future]\nkey = 1\n",
            "native": self.manifest + '\n[workspace.dependencies.probe-sys]\nversion = "1"\n',
            "git": self.manifest + '\n[workspace.dependencies.probe]\ngit = "https://example.invalid/x"\n',
            "foreign path": self.manifest + '\n[workspace.dependencies.probe]\npath = "vendor/probe"\n',
            "widely used": re.sub(r'\nserde_json = [^\n]+', '\nserde_json = "1.0.1"', self.manifest),
            "invalid": "[workspace",
            "no workspace": "[package]\n",
            "absent": None,
        }
        for name, head in edits.items():
            with self.subTest(edit=name):
                self.assertNotEqual(self.manifest, head)
                change = self.change(head)
                self.assertIsNone(change.members, change.reason)
                self.assert_full(self.select(change))
        self.assert_full(self.select(None))

    def test_a_routed_manifest_change_does_not_hide_other_paths(self) -> None:
        change = ManifestChange(frozenset({"registry-render"}), "test")
        self.assert_full(self.select(change, "rust-toolchain.toml"))
        self.assert_full(self.select(change, "Cargo.lock"))
        self.assertIn(
            "registry-session",
            self.select(change, "crates/registry-session/src/lib.rs")["rust_packages"],
        )
        lock = LockChange(frozenset({"registry-render"}), False, "test")
        both = classify(
            self.workspace, ("Cargo.toml", "Cargo.lock"),
            lock_change=lock, manifest_change=change,
        )
        self.assertLess(len(both["rust_packages"]), len(self.workspace.package_names))
        # A change value counts only when the path changed.
        unrelated = classify(self.workspace, ("README.md",), manifest_change=change)
        self.assertFalse(unrelated["rust"])


class ProductFileReadersTest(unittest.TestCase):
    """PRODUCT_FILE_READERS sends each product file to everything that reads it.

    product_file_references.py names what the scans cannot see.
    """

    ROOT = Path(__file__).resolve().parents[2]
    PREVIEWS = "products/platform/examples/service-previews"

    # A crate that names `products/` or a routed product directory as a base
    # joins paths to it. The scan resolves the literals it joins. The value
    # lists what the crate finds without a literal, because it walks the tree.
    # Look at what a new entry reads before you add it here.
    BASES: dict[tuple[str, str], tuple[str, ...]] = {
        # Compiles every BReg project under products/.
        ("crates/registry-breg/src/member_coverage/member_coverage_tests.rs", "products"): (
            "products/*/registry.yaml",
            "products/*/modules/*/module.yaml",
            "products/*/project/plans/*.rhai",
        ),
        ("crates/registry-breg/tests/postgres_restored_definitions.rs", "products"): (),
        ("crates/registry-compact/src/packages.rs", "products"): (),
        ("crates/registry-coordinator/tests/evidence_service.rs", "products"): (),
        ("crates/registry-discoveryctl/tests/dcat_and_dsp.rs", "products"): (),
        ("crates/registry-evidencectl/tests/file_check.rs", "products"): (),
        ("crates/registry-language-server/tests/starter_projects.rs", "products"): (),
        ("crates/registry-mcp/src/schema.rs", "products/platform"): (),
        ("crates/registry-render/src/schema.rs", "products/render"): (),
        ("crates/registry-rstack-dev/src/plan.rs", "products"): (),
        ("crates/registry-rstack/tests/dev_run.rs", "products"): (),
        ("crates/registry-session/src/schema.rs", "products/platform"): (),
        ("crates/registry-thunderid-tooling/src/check.rs", "products/platform"): (),
        ("crates/registry-thunderid-tooling/src/schema.rs", "products/platform"): (),
    }

    # A reference that names more than its code reads: the code that limits it,
    # and what the crate does read. Without that code the entry no longer holds.
    LIMITED: dict[tuple[str, str], tuple[str, tuple[str, ...]]] = {
        ("crates/registry-rstack-dev/tests/dev_schema.rs", f"{PREVIEWS}/*"): (
            'for name in ["medical-renewal", "business-registration"] {',
            tuple(
                f"products/platform/examples/service-previews/{name}/{file}.yaml"
                for name in ("medical-renewal", "business-registration")
                for file in ("dev", "service")
            ),
        ),
        ("crates/registry-thunderid-tooling/src/check.rs", "products/platform/examples"): (
            'for example in ["task-connection.yaml", "thunderid/session.json"] {',
            (
                "products/platform/examples/task-connection.yaml",
                "products/platform/examples/thunderid/session.json",
            ),
        ),
        ("crates/registry-thunderid-tooling/src/schema.rs", "products/platform/generated"): (
            '.join("generated")\n                .join(FUNCTION_CALLER_SCHEMA_FILE)',
            ("products/platform/generated/function-caller.v1alpha1.schema.json",),
        ),
        # A comparison with a second checkout, listed in manual_tests.toml.
        **{
            ("crates/registry-rstack-dev/src/roles/token_shapes.rs", target): (
                'std::env::var("RSTACK_ROLE_BASELINE_ROOT")', ()
            )
            for target in (
                "products/**/dev.yaml",
                "products/render/examples/starter",
                "products/render/examples/starter/dev.yaml",
            )
        },
    }

    # What a job names without reading it, or reads in a job that always runs
    # beside it.
    JOB_EXCEPTIONS: dict[tuple[str, str], str] = {
        ("adapter-native-boundaries", "products/platform/conformance/projects/breg-project-dev/*"):
            "runs test-rstack-dev.py with --production-checks adapter only",
        ("adapter-native-boundaries", f"{PREVIEWS}/medical-renewal/dev.yaml"):
            "runs test-rstack-dev.py with --production-checks adapter only",
        ("adapter-native-boundaries", "products/platform/scripts/test-application-ui.mjs"):
            "runs test-rstack-dev.py with --production-checks adapter only",
        ("deployment", f"{PREVIEWS}/permit-review/*"):
            "lints run-one-host.sh; chart-cluster runs it",
        ("deployment", "products/platform/scripts/prepare-service-preview-locks.mjs"):
            "lints run-one-host.sh; chart-cluster runs it",
        # The archives rebuild for the archive recipe's own inputs only.
        ("docs-archives", "products/platform/config-formats.yaml"): "docs job reads it",
        ("docs-archives", "products/platform/generated/dev/*"): "docs job reads it",
        ("docs-archives", "products/render/generated/registry-render.openapi.json"):
            "docs job reads it",
    }

    @classmethod
    def setUpClass(cls) -> None:
        metadata = subprocess.run(
            ("cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"),
            check=True, capture_output=True, text=True, cwd=cls.ROOT,
        )
        cls.workspace = Workspace(json.loads(metadata.stdout))
        cls.tracked = tracked_files(cls.ROOT)
        cls.routed = [
            path for path in cls.tracked if path.startswith(ROUTED_PRODUCT_DIRECTORIES)
        ]
        cls.outputs: dict[str, dict[str, Any]] = {}
        cls.references = crate_references(cls.ROOT, cls.workspace.roots, cls.tracked)

    def selected(self, path: str) -> dict[str, Any]:
        if path not in self.outputs:
            self.outputs[path] = classify(self.workspace, (path,))
        return self.outputs[path]

    def unrouted(self) -> set[tuple[str, str, str]]:
        """Return each (source, reference, product file) its crate would miss."""

        reads = []
        for reference in self.references:
            key = (reference.source, reference.target)
            if is_broad(reference.target):
                found = [
                    path for path in self.routed
                    if path.startswith(f"{reference.target}/")
                    and matches(path, *self.BASES.get(key, ()))
                ]
            elif key in self.LIMITED:
                found = [path for path in self.routed if matches(path, *self.LIMITED[key][1])]
            else:
                found = [path for path in reference.files if path.startswith(ROUTED_PRODUCT_DIRECTORIES)]
            reads += [(reference, path) for path in found]
        return {
            (reference.source, reference.target, path)
            for reference, path in reads
            if reference.package not in self.selected(path)["rust_packages"]
        }

    def test_every_crate_that_names_a_product_file_is_selected_for_it(self) -> None:
        self.assertEqual(set(), self.unrouted())

    def test_the_scan_sees_every_mapped_reader(self) -> None:
        # Each package the table names is there because the scan found it, so a
        # reader that moved away does not keep a stale entry.
        readers = {
            (reference.package, path)
            for reference in self.references
            for path in reference.files
            if not is_broad(reference.target)
        }
        for path in self.routed:
            readers |= {
                (reference.package, path)
                for reference in self.references
                if is_broad(reference.target)
                and matches(path, *self.BASES.get((reference.source, reference.target), ()))
            }
        for patterns, packages in PRODUCT_FILE_READERS:
            if patterns == RUST_POLICY_INPUTS:
                continue
            if packages >= TOKEN_FIXTURE_PACKAGES:
                # They read the corpus through registry-platform-testing.
                packages = packages - TOKEN_FIXTURE_PACKAGES | {"registry-platform-testing"}
            files = [path for path in self.routed if matches(path, *patterns)]
            for package in packages:
                with self.subTest(patterns=patterns[0], package=package):
                    self.assertTrue(any((package, path) in readers for path in files))

    def test_every_base_directory_is_reviewed(self) -> None:
        bases = {
            (reference.source, reference.target)
            for reference in self.references
            if is_broad(reference.target)
            and any(
                directory.startswith(f"{reference.target}/")
                for directory in ROUTED_PRODUCT_DIRECTORIES
            )
        }
        self.assertEqual(set(self.BASES), bases)

    def test_every_limited_reference_still_has_its_limit(self) -> None:
        found = {(reference.source, reference.target) for reference in self.references}
        for (source, target), (limit, _) in self.LIMITED.items():
            with self.subTest(source=source):
                self.assertIn((source, target), found)
                self.assertEqual(1, (self.ROOT / source).read_text(encoding="utf-8").count(limit))

    def test_a_missing_reader_is_reported(self) -> None:
        emptied = tuple((patterns, frozenset()) for patterns, _ in PRODUCT_FILE_READERS)
        saved, self.outputs = self.outputs, {}
        try:
            with patch("ci_changes.PRODUCT_FILE_READERS", emptied):
                missed = self.unrouted()
        finally:
            self.outputs = saved
        sources = {source for source, _, _ in missed}
        for source in (
            "crates/registry-session/src/schema.rs",
            "crates/registry-render/src/schema.rs",
            "crates/registry-thunderid-tooling/src/render.rs",
            "crates/registry-breg/src/member_coverage/member_coverage_tests.rs",
            "crates/registry-evidence-client-py/tests/python/test_errors.py",
            "crates/registry-rstack/tests/dev_run.rs",
        ):
            self.assertIn(source, sources)

    def test_unmapped_files_keep_the_broad_selection(self) -> None:
        for path in (
            "products/platform/new.yaml",
            "products/platform/scripts/check-new-gate.py",
            "products/platform/generated/new/new.schema.json",
            "products/platform/examples/new/service.yaml",
            f"{self.PREVIEWS}/dhis2-publisher/src/main.rs",
        ):
            with self.subTest(path=path):
                self.assertIsNone(product_file_readers(path))
                outputs = self.selected(path)
                self.assertGreater(len(outputs["rust_packages"]), 100)
                self.assertTrue(outputs["platform_assurance"])
        for path in ("products/identity/new.yaml", "products/new/file.yaml"):
            with self.subTest(path=path):
                self.assertEqual(
                    self.workspace.package_names, set(self.selected(path)["rust_packages"])
                )

    def test_no_entry_is_dead(self) -> None:
        for patterns, packages in PRODUCT_FILE_READERS:
            self.assertLessEqual(packages, self.workspace.package_names)
            for pattern in patterns:
                # No preview project has a module yet; BReg would compile one.
                if pattern == f"{self.PREVIEWS}/*/project/modules/*":
                    continue
                with self.subTest(pattern=pattern):
                    self.assertTrue(any(matches(path, pattern) for path in self.routed))

    def test_narrowed_files_select_their_readers_and_jobs(self) -> None:
        for path, readers, gates in (
            ("products/platform/generated/session-runtime/session-runtime.schema.json",
             {"registry-session"}, {"session_gateway", "config_conformance"}),
            ("products/platform/examples/session/runtime.yaml", {"registry-session"}, {"session_gateway"}),
            ("products/platform/config-formats.yaml", {"registry-bregctl"},
             {"config_conformance", "platform_hygiene", "docs"}),
            ("products/platform/config-conventions-exceptions.yaml", set(), {"config_conformance"}),
            ("products/platform/scripts/test-rstack-dev.py", set(),
             {"adapter_native_boundaries", "breg_tutorial", "casework_tutorial",
              "acceptance_journeys", "platform_hygiene"}),
            ("products/platform/journeys/products.yaml", set(), {"acceptance_journeys"}),
            ("products/platform/examples/mcp-runtime/runtime.example.yaml",
             {"registry-mcp", "registry-rstack"}, {"config_conformance"}),
            ("products/platform/fuzz/Cargo.lock", RUST_POLICY_CARRIER_PACKAGES,
             {"rust", "platform_assurance", "release_tool"}),
            ("products/platform/fuzz/fuzz_targets/yaml_reader.rs", set(),
             {"platform_assurance", "platform_hygiene"}),
            ("products/render/generated/registry-render.openapi.json",
             {"registry-render"}, {"docs", "typescript_clients", "render_tutorial"}),
            ("products/identity/thunderid/branding/branding.json",
             {"registry-thunderid-tooling"}, {"rust"}),
            ("products/identity/scripts/test-thunderid-integration.py", set(), set()),
        ):
            with self.subTest(path=path):
                self.assertEqual(readers, product_file_readers(path))
                outputs = self.selected(path)
                affected = self.workspace.affected_packages(readers)
                selected = set(outputs["rust_packages"])
                self.assertLessEqual(affected, selected)
                if path == "products/identity/thunderid/branding/branding.json":
                    # A change to the Evidence client runs the Flow host
                    # through the delivery shard of the root workspace.
                    self.assertIn("registry-evidence-client", affected)
                    self.assertEqual(selected - affected, {"registry-flow-delivery"})
                else:
                    # The installer runs with the binaries it installs.
                    self.assertLessEqual(selected - affected, {"registry-rstack"})
                self.assertLess(len(selected), 30)
                for gate in gates:
                    self.assertTrue(outputs[gate], gate)

    def test_every_job_is_selected_for_the_product_files_its_scripts_read(self) -> None:
        workflow = yaml.safe_load(
            (self.ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        )
        reads = JobReads(self.ROOT, self.tracked)
        used, unselected = set(), {}
        for name, job in workflow["jobs"].items():
            gates = re.findall(
                r"needs\.changes\.outputs\.(\w+)", str(job.get("if", ""))
            )
            # The full sweep runs every job.
            if not gates or gates == ["full_sweep"]:
                continue
            for path in reads.job_files(job):
                if not path.startswith(ROUTED_PRODUCT_DIRECTORIES):
                    continue
                outputs = self.selected(path)
                if any(outputs.get(gate) for gate in gates):
                    continue
                # Its contract check runs the conventions lint, which the
                # config-schemas job runs over the same files.
                if name == "adapter-contracts" and outputs["config_conformance"]:
                    continue
                exceptions = {
                    key for key in self.JOB_EXCEPTIONS if key[0] == name and matches(path, key[1])
                }
                used |= exceptions
                if not exceptions:
                    unselected.setdefault(name, []).append(path)
        self.assertEqual({}, unselected)
        self.assertEqual(set(self.JOB_EXCEPTIONS), used)

    def test_the_scan_reads_each_way_to_name_a_file(self) -> None:
        base = 'Path::new(env!("CARGO_MANIFEST_DIR"))'
        forms = {
            "include": 'include_str!("../../../products/platform/a/one.yaml");',
            "bytes": 'include_bytes!("../../../products/platform/a/one.yaml");',
            "concat": 'concat!(env!("CARGO_MANIFEST_DIR"), "/../../products/platform/a/one.yaml");',
            "join": f'{base}.join("../../products/platform/a/one.yaml");',
            "chain": f'{base}\n  .join("../..")\n  .join("products")\n  .join("platform")\n  .join("a/one.yaml");',
            "parts": '[env!("CARGO_MANIFEST_DIR"), "..", "..", "products", "platform", "a", "one.yaml"];',
            "root": 'repository().join("products/platform/a/one.yaml");',
            "raw": 'read(r#"products/platform/a/one.yaml"#);',
            "directory": f'read_dir({base}.join("../../products/platform/a"));',
            "format": 'read(format!("products/platform/{name}/one.yaml"));',
            "helper": f'fn p(x: &str) {{ {base}.join("../../products").join(x) }} fn t() {{ p("platform/a/one.yaml") }}',
            "constant": 'const P: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../products/platform"); fn t() { Path::new(P).join("a").join("one.yaml") }',
            "command": 'args(["check", "products/platform/a/one.yaml"]);',
        }
        silent = {
            "comment": "// products/platform/a/one.yaml\n/* \"products/platform/a/one.yaml\" */",
            "pointer": 'pointer("/products/0/platform");',
            "member": 'json!({"products": {"platform": 1}});',
        }
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            product = "products/platform/a/one.yaml"
            for name, text in {**forms, **silent}.items():
                source = f"crates/probe/src/{name}.rs"
                for path, content in ((product, "a: 1\n"), (source, text)):
                    (root / path).parent.mkdir(parents=True, exist_ok=True)
                    (root / path).write_text(content, encoding="utf-8")
                found = {
                    path
                    for reference in crate_references(root, {"probe": "crates/probe"}, (product, source))
                    if not is_broad(reference.target)
                    for path in reference.files
                }
                with self.subTest(form=name):
                    self.assertEqual({product} if name in forms else set(), found)
            for name, text in {
                "a.py": 'ROOT / "products/platform/a/one.yaml"',
                "b.py": 'ROOT / "products" / "platform" / "a" / "one.yaml"',
                "c.js": "path.join(__dirname, '..', '..', 'products', 'platform',\n 'a', 'one.yaml')",
                "Cargo.toml": 'path = "../../products/platform/a/one.yaml"',
            }.items():
                source = f"crates/probe/{name}"
                (root / source).write_text(text, encoding="utf-8")
                references = crate_references(root, {"probe": "crates/probe"}, (product, source))
                with self.subTest(form=name):
                    self.assertIn(product, {path for item in references for path in item.files})


class ScheduledVerificationTest(unittest.TestCase):
    evidence_cases = (
        ("scaffold", "the_generated_openapi_starter_passes_check_and_test"),
        ("source_recipes", "source_review_commands_accept_a_local_target_only_under_development"),
        ("production_handoff", "production_package_accepts_the_real_package_check_digest"),
        ("production_handoff", "offline_production_check_closes_without_target_host_mounts"),
        ("production_handoff", "package_refuses_a_file_audit_target_without_a_retention_period"),
        ("production_handoff", "explain_refuses_unknown_source_members_without_disclosing_values"),
        ("production_handoff", "offline_check_makes_private_staging_under_umask_022"),
        ("production_handoff", "explicit_evidence_grade_target_applies_its_own_strict_source_rules"),
        ("credential_status_package", "a_status_declaring_project_needs_the_target_block_and_then_passes_evidence_check"),
    )

    @classmethod
    def setUpClass(cls) -> None:
        cls.root = Path(__file__).resolve().parents[2]
        cls.workflow = yaml.safe_load(
            (cls.root / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        )
        cls.routing_flags = cls.workflow["env"]["CI_ROUTING_FLAGS"]
        metadata = subprocess.run(
            ("cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"),
            cwd=cls.root, check=True, capture_output=True, text=True,
        )
        cls.package_binaries = {
            package["name"]: {target["name"] for target in package["targets"] if target["kind"] == ["bin"]}
            for package in json.loads(metadata.stdout)["packages"]
        }

    def required_step(self, workflow, job_name, name, directory="."):
        job = workflow["jobs"][job_name]
        self.assertIs(job.get("continue-on-error", False), False, job_name)
        steps = [step for step in job["steps"] if step.get("name") == name]
        self.assertEqual(len(steps), 1, name)
        step = steps[0]
        self.assertIn(step.get("if", "success()"), ("success()", "${{ success() }}"), name)
        self.assertIs(step.get("continue-on-error", False), False, name)
        working_directory = "."
        shell = "bash"
        for scope in (workflow, job):
            defaults = scope.get("defaults", {}).get("run", {})
            working_directory = defaults.get("working-directory", working_directory)
            shell = defaults.get("shell", shell)
        if "run" in step:
            self.assertEqual(step.get("shell", shell), "bash", name)
        self.assertEqual(
            PurePosixPath(step.get("working-directory", working_directory)),
            PurePosixPath(directory),
            name,
        )
        return job, step

    def assert_live_workflow(self, workflow):
        selection = (
            "github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' "
            "&& needs.changes.outputs.full_sweep == 'true')"
        )
        job_name = "typescript-live"
        live, run = self.required_step(
            workflow, job_name, "Run live Node, Deno and Chromium tests", "clients/typescript",
        )
        self.assertEqual(set(live["needs"]), {"changes", "rust-policy"})
        self.assertEqual(
            "${{ !cancelled() && needs.changes.result == 'success' "
            "&& needs.rust-policy.result == 'success' && (" + selection + ") }}",
            live["if"],
        )
        self.assertEqual(shlex.split(run["run"]), ["npm", "run", "test:live", "--", "--require-deno"])
        _, checkout = self.required_step(workflow, job_name, "Checkout")
        self.assertTrue(checkout["uses"].startswith("actions/checkout@"))
        _, build = self.required_step(workflow, job_name, "Build the product binaries from source")
        _, node = self.required_step(workflow, job_name, "Setup Node")
        _, deno = self.required_step(workflow, job_name, "Setup Deno")
        _, package = self.required_step(
            workflow, job_name, "Build the TypeScript package and install Chromium", "clients/typescript",
        )
        for dependent in (build, node, deno, package, run):
            self.assertLess(live["steps"].index(checkout), live["steps"].index(dependent))
        for prerequisite in (build, node, deno, package):
            self.assertLess(live["steps"].index(prerequisite), live["steps"].index(run))
        for prerequisite in (node, deno):
            self.assertLess(live["steps"].index(prerequisite), live["steps"].index(package))
        self.assertTrue(node["uses"].startswith("actions/setup-node@"))
        self.assertTrue(deno["uses"].startswith("denoland/setup-deno@"))
        self.assertEqual(package["shell"], "bash")
        commands = [shlex.split(line) for line in package["run"].splitlines() if line.strip()]
        self.assertEqual(commands[0], ["set", "-euo", "pipefail"])
        for command in (
            ["npm", "ci"],
            ["npm", "run", "build"],
            ["bash", "$GITHUB_WORKSPACE/.github/scripts/install-chromium.sh"],
        ):
            self.assertIn(command, commands)
        args = shlex.split(build["run"])
        self.assertEqual(args[:2], ["cargo", "build"])
        self.assertIn("--locked", args)
        self.assertIn("--bins", args)
        self.assertIn("registry-breg/runtime", args[args.index("--features") + 1].split(","))
        packages = {args[index + 1] for index, value in enumerate(args) if value == "-p"}
        built = set().union(*(self.package_binaries[package] for package in packages))
        harness = (self.root / "clients/typescript/tests/live/harness.ts").read_text(encoding="utf-8")
        specs = harness.split("const binarySpecs: readonly BinarySpec[] = [", 1)[1].split("]", 1)[0]
        required = set(re.findall(r"\bname: '([^']+)'", specs))
        self.assertTrue(required)
        self.assertLessEqual(required, built, f"missing live binary builds: {required - built}")

        result, aggregate = self.required_step(workflow, "ci-result", "Require every selected CI job")
        self.assertEqual(result["if"], "always()")
        self.assertIn(job_name, result["needs"])
        self.assertEqual(result["env"]["TYPESCRIPT_LIVE_REQUIRED"], "${{ " + selection + " }}")
        return aggregate["run"]

    def assert_reviewed_evidence_workflow(self, workflow):
        job_name = "typescript-live"
        job, run = self.required_step(workflow, job_name, "Run the reviewed Evidence journey")
        _, uv = self.required_step(workflow, job_name, "Install uv for the reviewed Evidence journey")
        _, build = self.required_step(workflow, job_name, "Build the product binaries from source")
        self.assertTrue(uv["uses"].startswith("astral-sh/setup-uv@"))
        for prerequisite in (uv, build):
            self.assertLess(job["steps"].index(prerequisite), job["steps"].index(run))
        journey = "products/breg/acceptance/reviewed-evidence-journey"
        strict, command = (shlex.split(line) for line in run["run"].replace("\\\n", " ").splitlines())
        self.assertEqual(strict, ["set", "-euo", "pipefail"])
        self.assertEqual(
            command[:7],
            ["uv", "run", "--locked", "--project", journey, "python", f"{journey}/tests/run_live.py"],
        )
        self.assertEqual(command[command.index("--bin-dir") + 1], "${GITHUB_WORKSPACE}/target/debug")
        args = shlex.split(build["run"])
        packages = {args[index + 1] for index, value in enumerate(args) if value == "-p"}
        built = set().union(*(self.package_binaries[package] for package in packages))
        required = {"breg", "bregctl", "casework", "caseworkctl", "evidence", "evidencectl"}
        self.assertLessEqual(required, built, f"missing journey binary builds: {required - built}")

    def assert_journey_workflow(self, workflow):
        job, run = self.required_step(workflow, "repository-checks", "Test the acceptance journey harness")
        self.assertNotIn("if", job)
        self.assertEqual(shlex.split(run["run"]), ["bash", "products/platform/journeys/test_lib.sh"])

    def assert_evidence_workflow(self, workflow):
        name = "evidence-tutorials"
        evidence, test = self.required_step(workflow, name, "Test opt-in Evidence authoring cases")
        self.assertEqual(evidence["needs"], "changes")
        self.assertEqual(evidence["if"], "needs.changes.outputs.evidence_tutorial == 'true'")
        _, build = self.required_step(workflow, name, "Build the Evidence toolset under test")
        self.assertLess(evidence["steps"].index(build), evidence["steps"].index(test))
        self.assertEqual(test["env"]["EVIDENCE_BIN"], "${{ github.workspace }}/target/debug/evidence")
        self.assertEqual(test["shell"], "bash")
        build_line = re.search(r"^cargo build [^\n]+$", build["run"].replace("\\\n", " "), re.MULTILINE)
        self.assertIsNotNone(build_line)
        args = shlex.split(build_line.group())
        self.assertIn("--locked", args)
        self.assertIn("--bins", args)
        packages = {args[index + 1] for index, value in enumerate(args) if value == "-p"}
        self.assertIn("registry-evidence", packages)
        rows = re.search(r"^done <<'CASES'\n(.*?)^CASES$", test["run"], re.MULTILINE | re.DOTALL)
        self.assertIsNotNone(rows)
        actual = tuple(tuple(shlex.split(row)) for row in rows[1].splitlines())
        self.assertEqual(actual, self.evidence_cases)
        return test["run"]

    def test_typescript_live_requires_a_scheduled_or_explicit_full_run(self) -> None:
        script = self.assert_live_workflow(self.workflow)
        outputs = {name: "false" for name in self.routing_flags.split()}
        outputs.update(rust_matrix='{"include":[]}', rust_packages="[]", breg_contracts_lanes="[]")
        for required, result, expected in (
            ("true", "success", 0), ("true", "failure", 1),
            ("true", "skipped", 1), ("false", "skipped", 0),
        ):
            with self.subTest(required=required, result=result):
                environment = {
                    "CI_JOB_RESULTS": json.dumps({"changes": {"result": "success", "outputs": outputs},
                                                  "repository-checks": {"result": "success"},
                                                  "typescript-live": {"result": result}}),
                    "CI_ROUTING_FLAGS": self.routing_flags,
                    "TYPESCRIPT_LIVE_REQUIRED": required,
                }
                completed = subprocess.run(
                    ("bash", "-c", script), env=environment, capture_output=True, text=True,
                    check=False,
                )
                self.assertEqual(completed.returncode, expected, completed.stderr)

    def test_reviewed_evidence_journey_runs_with_the_scheduled_live_job(self) -> None:
        self.assert_reviewed_evidence_workflow(self.workflow)

    def test_opt_in_evidence_and_journey_verification_are_wired(self) -> None:
        self.assert_journey_workflow(self.workflow)
        script = self.assert_evidence_workflow(self.workflow)
        for suite, case in self.evidence_cases:
            with self.subTest(suite=suite, case=case):
                source = (self.root / f"crates/registry-evidencectl/tests/{suite}.rs").read_text()
                self.assertRegex(source, rf"#\[ignore[^\n]*\]\nfn {case}\(")

        stub = """cargo() {
          printf '%s\\n' "$*" >>"$RUNNER_TEMP/argv"
          case "$STUB_CASE" in
            failure) return 7 ;;
            empty) printf '%s\\n' 'test result: ok. 0 passed; 0 failed;' ;;
            pass) printf '%s\\n' 'test result: ok. 1 passed; 0 failed;' ;;
          esac
        }
        """
        for answer, expected in (("pass", 0), ("empty", 1), ("failure", 7)):
            with self.subTest(answer=answer), tempfile.TemporaryDirectory() as work:
                completed = subprocess.run(
                    ("bash", "-c", stub + script),
                    env={**os.environ, "RUNNER_TEMP": work, "STUB_CASE": answer},
                    capture_output=True, text=True,
                    check=False,
                )
                self.assertEqual(completed.returncode, expected, completed.stdout + completed.stderr)
                tested = self.evidence_cases if answer == "pass" else self.evidence_cases[:1]
                self.assertEqual(
                    (Path(work) / "argv").read_text().splitlines(),
                    [f"test --locked -p registry-evidencectl --test {suite} {case} -- --ignored --exact"
                     for suite, case in tested],
                )

    def test_disabled_advisory_or_incomplete_wiring_fails(self) -> None:
        for job_name, step_name, check in (
            ("typescript-live", "Run live Node, Deno and Chromium tests", self.assert_live_workflow),
            ("typescript-live", "Run the reviewed Evidence journey", self.assert_reviewed_evidence_workflow),
            ("repository-checks", "Test the acceptance journey harness", self.assert_journey_workflow),
            ("evidence-tutorials", "Test opt-in Evidence authoring cases", self.assert_evidence_workflow),
        ):
            for key, value in (("if", False), ("continue-on-error", True), ("working-directory", "docs")):
                with self.subTest(job=job_name, setting=key):
                    workflow = deepcopy(self.workflow)
                    steps = workflow["jobs"][job_name]["steps"]
                    step = next(step for step in steps if step.get("name") == step_name)
                    step[key] = value
                    with self.assertRaises(AssertionError):
                        check(workflow)

        workflow = deepcopy(self.workflow)
        workflow["jobs"]["typescript-live"]["continue-on-error"] = True
        with self.assertRaises(AssertionError):
            self.assert_live_workflow(workflow)

        workflow = deepcopy(self.workflow)
        _, build = self.required_step(workflow, "typescript-live", "Build the product binaries from source")
        build["run"] = build["run"].replace("-p registry-session", "")
        with self.assertRaisesRegex(AssertionError, "missing live binary builds"):
            self.assert_live_workflow(workflow)

        workflow = deepcopy(self.workflow)
        _, evidence = self.required_step(workflow, "evidence-tutorials", "Test opt-in Evidence authoring cases")
        evidence["run"] = evidence["run"].replace("\nscaffold ", "\n# scaffold ")
        with self.assertRaises(AssertionError):
            self.assert_evidence_workflow(workflow)

    def test_live_checkout_and_shell_are_required(self) -> None:
        for name, key, value in (
            ("Checkout", "if", False),
            ("Checkout", "continue-on-error", True),
            ("Run live Node, Deno and Chromium tests", "shell", 'bash -c "true" {0}'),
        ):
            with self.subTest(step=name, setting=key):
                workflow = deepcopy(self.workflow)
                steps = workflow["jobs"]["typescript-live"]["steps"]
                step = next(step for step in steps if step.get("name") == name)
                step[key] = value
                with self.assertRaises(AssertionError):
                    self.assert_live_workflow(workflow)


class EventScopedSelectionTest(unittest.TestCase):
    """Broad assurance and heavy integration wait for the merge queue."""

    @classmethod
    def setUpClass(cls) -> None:
        metadata = subprocess.run(
            ("cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"),
            check=True,
            capture_output=True,
            text=True,
        )
        cls.workspace = Workspace(json.loads(metadata.stdout))

    def test_platform_assurance_waits_for_the_merge_queue(self) -> None:
        for path in (
            "crates/registry-platform-crypto/src/lib.rs",
            "products/platform/fuzz/fuzz_targets/sqlite_statement.rs",
            "products/platform/scripts/run-fuzz-smoke.sh",
        ):
            with self.subTest(path=path):
                reviewed = classify(self.workspace, (path,), pull_request=True)
                self.assertFalse(reviewed["platform_assurance"])
                queued = classify(self.workspace, (path,))
                self.assertTrue(queued["platform_assurance"])
        swept = classify(self.workspace, (), pull_request=True, full_sweep=True)
        self.assertTrue(swept["platform_assurance"])
        unrelated = classify(self.workspace, ("README.md",))
        self.assertFalse(unrelated["platform_assurance"])

    def test_platform_coverage_runs_on_main_and_the_full_sweep_only(self) -> None:
        path = ("crates/registry-platform-crypto/src/lib.rs",)
        self.assertFalse(classify(self.workspace, path, pull_request=True)["platform_coverage"])
        self.assertFalse(classify(self.workspace, path)["platform_coverage"])
        self.assertTrue(classify(self.workspace, path, main_push=True)["platform_coverage"])
        self.assertTrue(classify(self.workspace, (), full_sweep=True)["platform_coverage"])
        self.assertFalse(
            classify(self.workspace, ("README.md",), main_push=True)["platform_coverage"]
        )

    def test_heavy_integration_waits_for_the_merge_queue_or_ci_full(self) -> None:
        heavy = (
            "casework_postgres",
            "scheduling_postgres",
            "evidence_tutorial",
            "breg_tutorial",
            "casework_tutorial",
            "breg_evidence_composition",
            "acceptance_journeys",
        )
        # Each heavy selector keeps its own path gate; this change reaches all.
        paths = (
            "crates/registry-breg/src/lib.rs",
            "crates/registry-evidence/src/lib.rs",
            "crates/registry-casework/src/lib.rs",
            "crates/registry-scheduling/src/lib.rs",
        )
        reviewed = classify(self.workspace, paths, pull_request=True)
        for name in heavy:
            with self.subTest(event="pull_request", output=name):
                self.assertFalse(reviewed[name])
        # Review keeps validator, schema, adopter and provisioning checks.
        self.assertTrue(reviewed["breg_contracts"])
        self.assertEqual(
            [
                "contracts",
                "contracts-journeys",
                "provisioning",
            ],
            reviewed["breg_contracts_lanes"],
        )
        self.assertTrue(reviewed["rust"])

        for event, outputs in (
            ("ci:full", classify(self.workspace, paths, pull_request=True, ci_full=True)),
            ("merge_group", classify(self.workspace, paths)),
            ("full sweep", classify(self.workspace, (), pull_request=True, full_sweep=True)),
        ):
            for name in heavy:
                with self.subTest(event=event, output=name):
                    self.assertTrue(outputs[name])
            self.assertEqual(
                [
                    "contracts",
                    "contracts-journeys",
                    "provisioning",
                    *(f"postgres:{shard}/7" for shard in range(1, 8)),
                ],
                outputs["breg_contracts_lanes"],
            )

        # Path gating still applies in the merge queue.
        unrelated = classify(self.workspace, ("README.md",))
        for name in heavy:
            with self.subTest(event="unrelated", output=name):
                self.assertFalse(unrelated[name])

    def test_adapter_openbao_transit_waits_for_the_merge_queue_or_ci_full(
        self,
    ) -> None:
        path = ("crates/registry-adapter/src/lib.rs",)
        reviewed = classify(self.workspace, path, pull_request=True)
        self.assertTrue(reviewed["adapter_contracts"])
        self.assertFalse(reviewed["adapter_openbao"])
        for event, outputs in (
            ("ci:full", classify(self.workspace, path, pull_request=True, ci_full=True)),
            # A partial workflow_dispatch classifies like the merge queue.
            ("merge_group", classify(self.workspace, path)),
            ("main push", classify(self.workspace, path, main_push=True)),
            ("full sweep", classify(self.workspace, (), pull_request=True, full_sweep=True)),
        ):
            with self.subTest(event=event):
                self.assertTrue(outputs["adapter_openbao"])
        self.assertFalse(classify(self.workspace, ("README.md",))["adapter_openbao"])

    def test_linux_release_recipe_runs_only_in_the_full_sweep(self) -> None:
        for paths in (
            ("release/scripts/build-linux-node-client",),
            ("crates/registry-evidence-client-py/build.rs",),
            ("crates/registry-casework-client-node/src/lib.rs",),
            ("rust-toolchain.toml",),
            (".github/workflows/ci.yml",),
            ("Cargo.lock",),
        ):
            for pull_request in (True, False):
                with self.subTest(paths=paths, pull_request=pull_request):
                    self.assertFalse(
                        classify(self.workspace, paths, pull_request=pull_request)[
                            "release_linux_node_clients"
                        ]
                    )
        self.assertTrue(
            classify(self.workspace, (), full_sweep=True)["release_linux_node_clients"]
        )

    def test_full_sweep_output_names_the_nightly_and_manual_sweep(self) -> None:
        self.assertTrue(classify(self.workspace, (), full_sweep=True)["full_sweep"])
        self.assertFalse(classify(self.workspace, (), run_all=True)["full_sweep"])
        self.assertFalse(
            classify(self.workspace, (".github/workflows/ci.yml",))["full_sweep"]
        )

    def test_archives_ignore_the_workflow_and_cargo_manifests(self) -> None:
        for paths in (
            (".github/workflows/ci.yml",),
            ("Cargo.lock",),
            ("Cargo.toml",),
            ("Cargo.lock", "Cargo.toml", ".github/workflows/ci.yml"),
        ):
            for pull_request in (True, False):
                with self.subTest(paths=paths, pull_request=pull_request):
                    outputs = classify(
                        self.workspace, paths, pull_request=pull_request
                    )
                    self.assertFalse(outputs["docs_archives"])
        self.assertTrue(classify(self.workspace, (), full_sweep=True)["docs_archives"])

    def test_every_archive_recipe_import_selects_archive_verification(self) -> None:
        # The archive-specific commands `check:archives` and
        # `check:archive-lock` run after the current-site build the docs job
        # already proves. Everything they import is an archive input.
        site = Path("docs/site")
        entries = [
            site / "scripts" / name
            for name in (
                "apply-archive-seo.mjs",
                "archive-lock.mjs",
                "assemble-archives.mjs",
                "check-built-links.mjs",
                "check-llms.mjs",
                "check-seo.mjs",
            )
        ]
        imports = re.compile(
            r"""(?:from\s*|import\(\s*|import\s+)['"](\.{1,2}/[^'"]+)['"]"""
        )
        seen: set[Path] = set()
        pending = list(entries)
        while pending:
            current = pending.pop()
            if current in seen:
                continue
            seen.add(current)
            for relative in imports.findall(current.read_text(encoding="utf-8")):
                target = Path(
                    os.path.normpath(current.parent / relative)
                )
                self.assertTrue(target.is_file(), f"{current} imports {target}")
                pending.append(target)
        self.assertGreater(len(seen), len(entries))
        for path in sorted(seen):
            with self.subTest(path=path.as_posix()):
                self.assertTrue(
                    classify(self.workspace, (path.as_posix(),))["docs_archives"]
                )
                # The archive comparison needs the merge queue's base.
                self.assertFalse(
                    classify(
                        self.workspace, (path.as_posix(),), pull_request=True
                    )["docs_archives"]
                )
        # check-llms reads this module's source text rather than importing it.
        self.assertTrue(
            classify(self.workspace, ("docs/site/src/lib/page-markdown.ts",))[
                "docs_archives"
            ]
        )


class RunCargoPackagesTest(unittest.TestCase):
    def test_builds_a_direct_cargo_argument_vector(self) -> None:
        packages = package_args('["registry-relay-v2","registry-evidence"]')
        self.assertEqual(
            command_args("test", packages, True),
            [
                "cargo",
                "test",
                "--locked",
                "-p",
                "registry-relay-v2",
                "-p",
                "registry-evidence",
                "--all-features",
            ],
        )

    def test_rejects_shell_syntax_in_package_names(self) -> None:
        with self.assertRaisesRegex(ValueError, "invalid Cargo package name"):
            package_args('["registry-relay-v2; id"]')

    def test_normal_rust_suite_preserves_package_default_features(self) -> None:
        packages = package_args('["registry-bregctl"]')
        self.assertEqual(
            command_args("test", packages, False),
            ["cargo", "test", "--locked", "-p", "registry-bregctl"],
        )

    def run_entry(self, name: str = "part", **values: Any) -> dict[str, Any]:
        return {
            "name": name, "packages": ["demo"], "features": [], "only": [], "skip": [], **values,
        }

    METADATA = {
        "packages": [
            {
                "name": "demo",
                "features": {"default": [], "extra": []},
                "targets": [
                    {"name": "demo", "kind": ["lib"], "test": True, "doctest": True},
                    {"name": "demo-cli", "kind": ["bin"], "test": True, "doctest": False},
                    {"name": "slow", "kind": ["test"], "test": True, "doctest": False},
                    {"name": "quick", "kind": ["test"], "test": True, "doctest": False},
                    {
                        "name": "gated", "kind": ["test"], "test": True, "doctest": False,
                        "required-features": ["extra"],
                    },
                ],
            }
        ]
    }

    def test_a_split_part_names_its_targets_and_the_other_part_names_the_rest(self) -> None:
        base = ["cargo", "test", "--locked", "-p", "demo"]
        self.assertEqual([base], test_commands(self.run_entry(), False, self.METADATA))
        self.assertEqual(
            [[*base, "--test", "slow"]],
            test_commands(self.run_entry(only=["test:slow"]), False, self.METADATA),
        )
        self.assertEqual(
            [[*base, "--bins", "--examples", "--lib", "--test", "quick"], [*base, "--doc"]],
            test_commands(self.run_entry(skip=["test:slow"]), False, self.METADATA),
        )
        gated = test_commands(
            self.run_entry(skip=["lib"], features=["demo/extra"]), False, self.METADATA
        )
        self.assertEqual(
            [
                [
                    *base, "--features", "demo/extra", "--bins", "--examples",
                    "--test", "slow", "--test", "quick", "--test", "gated",
                ],
                [*base, "--features", "demo/extra", "--doc"],
            ],
            gated,
        )

    def test_a_part_that_names_a_missing_target_or_shell_syntax_is_refused(self) -> None:
        for values, message in (
            ({"skip": ["test:renamed"]}, "has no target"),
            ({"only": ["test:slow; id"]}, "invalid Cargo target"),
            ({"features": ["demo/extra; id"]}, "invalid Cargo feature"),
            ({"packages": ["demo; id"]}, "invalid Cargo package name"),
            ({"packages": []}, "non-empty"),
            ({"packages": ["demo", "other"], "skip": ["lib"]}, "one package"),
            ({"only": ["lib"], "skip": ["test:slow"]}, "one package"),
        ):
            with self.subTest(values=values):
                with self.assertRaisesRegex(ValueError, message):
                    test_commands(self.run_entry(**values), False, self.METADATA)
        incomplete = self.run_entry()
        del incomplete["skip"]
        with self.assertRaisesRegex(ValueError, "incomplete"):
            test_commands(incomplete, False, self.METADATA)

    def test_every_part_runs_and_every_failure_is_named(self) -> None:
        started: list[list[str]] = []

        def cargo(command: Any, **_: Any) -> Any:
            if "metadata" in command:
                return SimpleNamespace(stdout=json.dumps(self.METADATA), returncode=0)
            started.append(list(command))
            return SimpleNamespace(returncode=101 if "slow" in command or "--doc" in command else 0)

        runs = [
            self.run_entry("first", only=["test:slow"]),
            self.run_entry("second"),
            # Its first command passes and its doctests fail.
            self.run_entry("third", skip=["test:slow"]),
        ]
        output = io.StringIO()
        with patch("run_cargo_packages.subprocess.run", cargo), redirect_stdout(output):
            failed = run_tests(json.dumps(runs), False)
        self.assertEqual(["first", "third"], failed)
        self.assertEqual(4, len(started))
        for line in ("FAILED  first", "passed  second", "FAILED  third"):
            self.assertIn(line, output.getvalue())
        for raw in ("null", "[]", "{}"):
            with self.subTest(raw=raw), self.assertRaisesRegex(ValueError, "non-empty"):
                run_tests(raw, False)


class ChromiumInstallTest(unittest.TestCase):
    def test_every_chromium_job_uses_the_ubuntu_installer(self) -> None:
        jobs = yaml.safe_load(Path(".github/workflows/ci.yml").read_text())["jobs"]
        for name in ("service-previews", "typescript-live", "reference-host-smoke", "chart-cluster"):
            with self.subTest(job=name):
                self.assertEqual(jobs[name]["runs-on"], "ubuntu-24.04")
                lines = [
                    line.strip() for step in jobs[name]["steps"]
                    for line in step.get("run", "").splitlines()
                ]
                self.assertIn('bash "$GITHUB_WORKSPACE/.github/scripts/install-chromium.sh"', lines)

    def test_only_ubuntu_indexes_are_active_during_install_even_on_failure(self) -> None:
        script = Path(".github/scripts/install-chromium.sh").read_text()
        # Run unprivileged against a disposable APT tree. Capture the config
        # while Playwright would run, then check that the override is gone.
        stub = r"""
        sudo() { command "$@"; }
        node() {
          printf '%s\n' "$*"
          cat apt/apt.conf.d/*
          return "$STATUS"
        }
        """
        for sources, status in ((True, 0), (True, 17), (False, 0)):
            with self.subTest(sources=sources, status=status), tempfile.TemporaryDirectory() as work:
                apt = Path(work, "apt")
                (apt / "apt.conf.d").mkdir(parents=True)
                (apt / "sources.list.d").mkdir()
                if sources:
                    (apt / "sources.list.d/ubuntu.sources").write_text("Types: deb\n")
                completed = subprocess.run(
                    ["bash", "-c", stub + script.replace("/etc/apt/", "apt/")],
                    cwd=work, env={"GITHUB_WORKSPACE": "/repo", "STATUS": str(status)},
                    capture_output=True, text=True,
                    check=False,
                )
                self.assertEqual(list((apt / "apt.conf.d").iterdir()), [])
                if not sources:
                    self.assertEqual(completed.returncode, 1, completed.stderr)
                    self.assertIn("Missing Ubuntu package sources", completed.stderr)
                    self.assertEqual(completed.stdout, "")
                    continue
                self.assertEqual(completed.returncode, status, completed.stderr)
                self.assertEqual(completed.stderr, "")
                self.assertEqual(completed.stdout.splitlines(), [
                    "/repo/clients/typescript/node_modules/playwright-core/cli.js install --with-deps chromium",
                    'Dir::Etc::sourcelist "apt/sources.list.d/ubuntu.sources";',
                    'Dir::Etc::sourceparts "-";',
                    'APT::Update::Error-Mode "any";',
                    'APT::Get::List-Cleanup "false";',
                ])


class AptInstallTest(unittest.TestCase):
    """Hold every package installation to the archives it needs."""

    SCRIPT = Path(".github/scripts/install-apt-packages.sh")

    def run_script(
        self, *arguments: str, sources: bool = True
    ) -> tuple[subprocess.CompletedProcess[str], list[str]]:
        # Run unprivileged against a disposable APT tree and show the sources
        # that apt-get would read.
        stub = r"""
        sudo() { "$@"; }
        env() { shift; "$@"; }
        apt-get() {
          printf '%s\n' "$*" >>calls
          local option
          for option in "$@"; do
            if [[ $option == Dir::Etc::sourceparts=* ]]; then
              (cd "${option#*=}" && printf 'source %s\n' *) >>calls
            fi
          done
        }
        """
        with tempfile.TemporaryDirectory() as work:
            parts = Path(work, "apt/sources.list.d")
            parts.mkdir(parents=True)
            (parts / "microsoft-prod.list").write_text("deb https://packages.example.invalid x y\n")
            if sources:
                (parts / "ubuntu.sources").write_text("Types: deb\n")
            Path(work, "key.asc").write_text("key\n")
            script = self.SCRIPT.read_text().replace("/etc/apt/", "apt/").replace(
                "/usr/share/postgresql-common/pgdg/apt.postgresql.org.asc", "key.asc"
            )
            completed = subprocess.run(
                ["bash", "-c", stub + script, "install-apt-packages.sh", *arguments],
                cwd=work, capture_output=True, text=True, check=False,
            )
            calls = Path(work, "calls")
            return completed, calls.read_text().splitlines() if calls.exists() else []

    def test_only_the_needed_archives_are_read(self) -> None:
        for arguments, expected in (
            (("zsh",), ["ubuntu.sources"]),
            (("--postgresql", "postgresql-18"), ["pgdg.sources", "ubuntu.sources"]),
        ):
            with self.subTest(arguments=arguments):
                completed, calls = self.run_script(*arguments)
                self.assertEqual(completed.returncode, 0, completed.stderr)
                read = [f"source {name}" for name in expected]
                update, install = calls[0], calls[1 + len(read)]
                self.assertEqual(calls, [update, *read, install, *read])
                self.assertTrue(update.endswith(" update"), update)
                self.assertIn("-o APT::Update::Error-Mode=any", update)
                self.assertTrue(
                    install.endswith(f" install --yes --no-install-recommends {arguments[-1]}"),
                    install,
                )

    def test_missing_sources_or_packages_install_nothing(self) -> None:
        for arguments, sources, status in ((("zsh",), False, 1), ((), True, 2), (("--postgresql",), True, 2)):
            with self.subTest(arguments=arguments, sources=sources):
                completed, calls = self.run_script(*arguments, sources=sources)
                self.assertEqual(completed.returncode, status, completed.stderr)
                self.assertEqual(calls, [])

    def test_no_workflow_reads_every_archive_of_the_runner(self) -> None:
        for path in (
            *sorted(Path(".github/workflows").glob("*.yml")),
            Path(".github/scripts/prepare-preview-sandbox.sh"),
        ):
            with self.subTest(path=path):
                text = path.read_text()
                self.assertNotIn("apt-get", text)
                self.assertNotIn("apt.postgresql.org.sh", text)

    def test_pinned_downloads_survive_a_lost_connection(self) -> None:
        # Each download is checked against a pinned digest, so repeating it
        # cannot change what is installed.
        for path in sorted(Path(".github/workflows").glob("*.yml")):
            for line, command in enumerate(
                re.sub(r"\\\n\s*", " ", path.read_text()).splitlines(), 1
            ):
                if re.match(r"\s*curl .*releases/download/", command):
                    with self.subTest(path=path, line=line):
                        self.assertIn("--retry 5 --retry-all-errors", command)


class DocsInstallTest(unittest.TestCase):
    """Hold the docs installs off the rate-limited Vale postinstall download."""

    STEPS = (
        ("ci.yml", "docs"),
        ("ci.yml", "docs-archives"),
        ("docs-pages.yml", "build"),
    )

    @staticmethod
    def steps(name: str, job: str) -> list[dict[str, Any]]:
        workflow = yaml.safe_load(Path(".github/workflows", name).read_text())
        return workflow["jobs"][job]["steps"]

    def test_docs_installs_skip_install_scripts_without_retrying(self) -> None:
        for name, job in self.STEPS:
            (step,) = (
                step
                for step in self.steps(name, job)
                if step.get("name") == "Install docs dependencies"
            )
            with self.subTest(workflow=name, job=job):
                self.assertEqual(step["run"].strip(), "npm ci --ignore-scripts")

    def test_the_docs_job_runs_vale_from_a_pinned_verified_release(self) -> None:
        steps = self.steps("ci.yml", "docs")
        names = [step.get("name") for step in steps]
        (vale,) = (step for step in steps if step.get("name") == "Install pinned Vale")
        checks = next(
            index
            for index, step in enumerate(steps)
            if "npm run check" in step.get("run", "")
        )
        self.assertLess(names.index("Install pinned Vale"), checks)
        run = vale["run"]
        self.assertIn("/releases/download/v${VALE_VERSION}/", run)
        self.assertNotIn("api.github.com", run)
        self.assertIn('echo "${VALE_LINUX_X64_SHA256}  ', run)
        self.assertIn("sha256sum --check --strict", run)
        self.assertIn('echo "VALE_BIN=${RUNNER_TEMP}/bin/vale" >> "${GITHUB_ENV}"', run)

    def test_the_vale_pin_matches_the_locked_docs_package(self) -> None:
        env = yaml.safe_load(Path(".github/workflows/ci.yml").read_text())["env"]
        lock = json.loads(Path("docs/site/package-lock.json").read_text())
        locked = lock["packages"]["node_modules/@vvago/vale"]["version"]
        self.assertEqual(env["VALE_VERSION"], locked.split("-")[0])
        self.assertRegex(env["VALE_LINUX_X64_SHA256"], r"^[0-9a-f]{64}$")


class PinnedYamlTestStepTest(unittest.TestCase):
    """Hold every ci.yml test module that reads YAML to the pinned PyYAML."""

    PINNED = "uv run --no-project --with PyYAML==6.0.2 python"
    SETUP_UV = "astral-sh/setup-uv@"
    TEST_MODULE = re.compile(r"[\w./-]*\btest_\w+\.py\b")
    YAML_IMPORT = re.compile(r"^\s*import yaml\b", re.MULTILINE)

    @classmethod
    def reads_yaml(cls, module: Path) -> bool:
        """Whether the module, or a file beside it that it names, imports yaml."""
        text = module.read_text()
        named = (
            sibling
            for sibling in sorted(module.parent.iterdir())
            if sibling.is_file()
            and sibling != module
            and (
                sibling.name in text
                or (
                    sibling.suffix == ".py"
                    and re.search(rf"\b{re.escape(sibling.stem)}\b", text)
                )
            )
        )
        return any(
            cls.YAML_IMPORT.search(candidate.read_text(errors="replace"))
            for candidate in (module, *named)
        )

    def test_a_test_module_that_reads_yaml_runs_with_the_pinned_pyyaml(self) -> None:
        workflow = yaml.safe_load(Path(".github/workflows/ci.yml").read_text())
        held = 0
        for job_name, job in workflow["jobs"].items():
            uv_installed = False
            for step in job.get("steps", ()):
                uv_installed = uv_installed or self.SETUP_UV in step.get("uses", "")
                command = step.get("run", "")
                for module in map(Path, self.TEST_MODULE.findall(command)):
                    if not module.is_file() or not self.reads_yaml(module):
                        continue
                    held += 1
                    with self.subTest(job=job_name, module=module.as_posix()):
                        self.assertIn(self.PINNED, command)
                        self.assertTrue(
                            uv_installed, "Install uv must come before this step"
                        )
        self.assertGreater(held, 0)


class PinnedYamlGateStepTest(unittest.TestCase):
    """YAML-reading gate entry points keep their declared gates and pinned parser."""

    PINNED = "uv run --no-project --with PyYAML==6.0.2"
    GATES = {
        "ci.yml": (
            ("evidence-contracts", "products/evidence/scripts/check-config-key-paths.sh", ""),
            ("scheduling-contracts", "products/scheduling/scripts/check-contracts.sh", ""),
            ("scheduling-postgres", "products/scheduling/scripts/check-checkpoint.sh", ""),
            ("messaging-contracts", "products/messaging/scripts/check-contracts.sh", ""),
            ("messaging-postgres", "products/messaging/scripts/check-checkpoint.sh", ""),
            ("breg-contracts", "products/breg/scripts/check-contracts.sh", ""),
            ("release-tool", "release/scripts/registry-release validate-current", "python3 "),
            ("release-tool", "release/scripts/registry-release validate-docsets", "python3 "),
            ("release-tool", "release/scripts/registry-release audit", "python3 "),
            ("release-source-proof", "release/scripts/check-release-source-model.sh", ""),
        ),
        "docs-pages.yml": (
            ("build", "release/scripts/registry-release validate-docsets", "python3 "),
        ),
        "release-candidate.yml": (
            ("validate", "release/scripts/registry-release validate-source-commit", "python3 "),
            ("validate", 'python3 - "${REQUEST_VERSION}" "${REQUEST_RELEASE_ID}"', ""),
            ("validate", "release/scripts/registry-release validate ", "python3 "),
            ("validate", "release/scripts/registry-release validate-docsets", "python3 "),
            ("validate", "release/scripts/check-release-source-model.sh", ""),
        ),
        "release-repeatability.yml": (
            ("rebuild", 'python3 - "source" "${TAG}"', ""),
        ),
        "release-rehearsal.yml": (
            ("rehearse", "release/scripts/rehearse-release", ""),
        ),
    }

    def test_yaml_gate_steps_use_the_pinned_parser_after_uv_setup(self) -> None:
        for name, gates in self.GATES.items():
            workflow = yaml.safe_load(Path(f".github/workflows/{name}").read_text())
            for job_name, entry_point, interpreter in gates:
                with self.subTest(workflow=name, job=job_name, gate=entry_point):
                    steps = workflow["jobs"][job_name]["steps"]
                    matches = [
                        (index, step)
                        for index, step in enumerate(steps)
                        if entry_point
                        in " ".join(step.get("run", "").replace("\\\n", " ").split())
                    ]
                    self.assertEqual(len(matches), 1)
                    index, step = matches[0]
                    command = " ".join(step["run"].replace("\\\n", " ").split())
                    self.assertIn(f"{self.PINNED} {interpreter}{entry_point}", command)
                    condition = {
                        ("ci.yml", "breg-contracts"): "matrix.lane == 'contracts'",
                    }.get((name, job_name))
                    self.assertEqual(
                        step.get("if"), condition, "The gate condition must remain unchanged"
                    )
                    self.assertTrue(
                        any(
                            "astral-sh/setup-uv@" in before.get("uses", "")
                            for before in steps[:index]
                        ),
                        "Install uv must come before this gate",
                    )


class ClassificationInputsTest(unittest.TestCase):
    """Path classification reads the workspace with the repository's own toolchain."""

    ROOT = Path(__file__).resolve().parents[2]

    def test_the_routing_toolchain_matches_rust_toolchain_toml(self) -> None:
        workflow = yaml.safe_load((self.ROOT / ".github/workflows/ci.yml").read_text())
        step = next(
            step
            for step in workflow["jobs"]["changes"]["steps"]
            if step.get("id") == "filter"
        )
        pinned = step["env"]["RUSTUP_TOOLCHAIN"]
        self.assertRegex(pinned, r"^[0-9]+\.[0-9]+\.[0-9]+$")
        channel = tomllib.loads(
            (self.ROOT / "rust-toolchain.toml").read_text(encoding="utf-8")
        )["toolchain"]["channel"]
        self.assertEqual(channel, pinned)

    def test_a_stale_lockfile_stops_the_run_before_any_build(self) -> None:
        workflow = yaml.safe_load((self.ROOT / ".github/workflows/ci.yml").read_text())
        steps = workflow["jobs"]["changes"]["steps"]
        classify_step = next(step for step in steps if step.get("id") == "filter")
        check = next(
            step for step in steps if step.get("name") == "Check the workspace lockfile"
        )
        self.assertLess(steps.index(classify_step), steps.index(check))
        self.assertEqual("steps.filter.outputs.rust == 'true'", check["if"])
        self.assertEqual(classify_step["env"], check["env"])
        self.assertIn("cargo update --workspace --locked", check["run"])
        # Cargo reads configuration from its working directory, so the check
        # leaves the checkout before it runs.
        self.assertLess(
            check["run"].index('cd "${isolated}"'), check["run"].index("cargo update")
        )
        self.assertNotIn("continue-on-error", check)

    def test_the_host_list_matches_the_gate_module(self) -> None:
        import runpy

        gate = runpy.run_path(
            str(self.ROOT / "products/platform/scripts/check_dev_runner_reach.py")
        )
        self.assertEqual(gate["DEV_RUNNER_HOSTS"], RSTACK_DEV_HOST_PACKAGES)


class SharedBinariesTest(unittest.TestCase):
    """One job builds the CI-profile binaries that other jobs run."""

    @classmethod
    def setUpClass(cls) -> None:
        root = Path(__file__).resolve().parents[2]
        cls.jobs = yaml.safe_load((root / ".github/workflows/ci.yml").read_text())["jobs"]
        metadata = subprocess.run(
            ("cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"),
            check=True, capture_output=True, text=True, cwd=root,
        )
        cls.metadata = json.loads(metadata.stdout)
        cls.workspace = Workspace(cls.metadata)

    def test_the_builder_is_selected_exactly_when_a_consumer_is(self) -> None:
        for label, outputs in (
            ("full sweep", classify(self.workspace, (), full_sweep=True)),
            ("review", classify(self.workspace, ("crates/registry-breg/src/lib.rs",), pull_request=True)),
            ("queue", classify(self.workspace, ("crates/registry-session/src/lib.rs",))),
            ("unrelated", classify(self.workspace, ("README.md",))),
        ):
            with self.subTest(case=label):
                self.assertEqual(
                    outputs["full_sweep"]
                    or any(outputs[consumer] for consumer in CI_BINARY_CONSUMERS),
                    outputs["ci_binaries"],
                )

    def test_each_binary_comes_from_a_listed_package(self) -> None:
        binaries = {
            target["name"]: package["name"]
            for package in self.metadata["packages"]
            for target in package["targets"]
            if "bin" in target["kind"]
        }
        self.assertEqual(
            set(CI_BINARY_PACKAGES), {binaries[binary] for binary in CI_BINARIES}
        )

    def test_serving_builds_are_isolated_from_native_cargo_features(self) -> None:
        job = self.jobs["ci-image-binaries"]
        self.assertEqual("changes", job["needs"])
        self.assertEqual("needs.changes.outputs.reference_host_smoke == 'true'", job["if"])
        steps = job["steps"]
        self.assertFalse(any("registry-compact" in step.get("run", "") or "registry-service-runtime" in step.get("run", "")
                             for step in self.jobs["ci-binaries"]["steps"]))
        for package in ("registry-service-runtime", "registry-compact"):
            with self.subTest(package=package):
                builds = [step for step in steps if f"-p {package}" in step.get("run", "")]
                self.assertEqual(len(builds), 1)
                runtime = builds[0]
                self.assertNotIn("if", runtime)
                self.assertEqual(re.findall(r"-p (registry-[a-z-]+)", runtime["run"]), [package])
                self.assertIn(f"cargo build --locked --profile ci --bin {package}", runtime["run"])
                self.assertIn(f'"${{RUNNER_TEMP}}/ci-image-binaries/{package}"', runtime["run"])
        [archive] = [step for step in steps if "tar -C" in step.get("run", "")]
        self.assertIn("-p registry-compact", archive["run"])
        [upload] = [step for step in steps if step.get("uses", "").startswith("actions/upload-artifact@")]
        self.assertEqual("ci-image-binaries", upload["with"]["name"])
        self.assertEqual("error", upload["with"]["if-no-files-found"])
        # The profiles that build an image from them take them from this job.
        host = self.jobs["reference-host-smoke"]
        self.assertIn("ci-image-binaries", host["needs"])
        download = next(step for step in host["steps"] if step.get("with", {}).get("name") == "ci-image-binaries")
        self.assertEqual(
            "matrix.profile == 'coordinator-image' || startsWith(matrix.profile, 'workflow-')", download["if"]
        )
        self.assertFalse(any(f"/ci-binaries/{package}" in step.get("run", "") for step in host["steps"]
                             for package in ("registry-service-runtime", "registry-compact")))

    def test_the_builder_builds_and_publishes_the_listed_binaries(self) -> None:
        job = self.jobs["ci-binaries"]
        self.assertEqual("Shared CI-profile binaries", job["name"])
        self.assertEqual("changes", job["needs"])
        self.assertEqual("needs.changes.outputs.ci_binaries == 'true'", job["if"])
        steps = {step["name"]: step for step in job["steps"]}
        build = steps["Build the shared CI-profile binaries"]["run"]
        packages = re.findall(r"-p (registry-[a-z-]+)", build)
        self.assertEqual(list(CI_BINARY_PACKAGES), packages)
        self.assertIn(
            "cargo build --locked --profile ci --bins --features registry-breg/runtime", build
        )
        self.assertIn(f"for binary in {' '.join(CI_BINARIES)}; do", build)
        self.assertIn('install -s -m 0755 "target/ci/${binary}" "${RUNNER_TEMP}/ci-binaries/${binary}"', build)
        self.assertIn('tar -C "${RUNNER_TEMP}/ci-binaries" -cf "${RUNNER_TEMP}/ci-binaries.tar" .', build)
        upload = steps["Upload the shared CI-profile binaries"]
        self.assertEqual(
            "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9", upload["uses"]
        )
        self.assertEqual(
            {
                "name": "ci-binaries",
                "path": "${{ runner.temp }}/ci-binaries.tar",
                "if-no-files-found": "error",
                "retention-days": 1,
                "compression-level": 1,
            },
            upload["with"],
        )

    def test_every_consumer_job_runs_after_the_builder(self) -> None:
        def downloads(job: dict) -> list[dict]:
            return [
                step for step in job.get("steps", [])
                if str(step.get("uses", "")).startswith("actions/download-artifact@")
                and step.get("with", {}).get("name") == "ci-binaries"
            ]

        selected = {
            job_id: set(re.findall(r"needs\.changes\.outputs\.([a-z_]+)\b", str(job.get("if", ""))))
            & set(CI_BINARY_CONSUMERS)
            for job_id, job in self.jobs.items()
        }
        selected = {job_id: outputs for job_id, outputs in selected.items() if outputs}
        # The builder of the image binaries has a consumer's selector and compiles by itself.
        del selected["ci-image-binaries"]
        # Every listed consumer selects a job, and the jobs that download the
        # binaries are exactly the jobs a listed consumer selects.
        for consumer in CI_BINARY_CONSUMERS:
            with self.subTest(consumer=consumer):
                self.assertTrue(any(consumer in outputs for outputs in selected.values()))
        downloading = {job_id for job_id, job in self.jobs.items() if downloads(job)}
        self.assertEqual(set(selected), downloading)
        for job_id in selected:
            with self.subTest(job=job_id):
                job = self.jobs[job_id]
                needs = job["needs"] if isinstance(job["needs"], list) else [job["needs"]]
                self.assertIn("ci-binaries", needs)
                self.assertEqual(1, len(downloads(job)))

    def test_ci_result_requires_a_selected_builder(self) -> None:
        final = self.jobs["ci-result"]
        self.assertIn("ci-binaries", final["needs"])
        self.assertIn('"ci-binaries": "ci_binaries",', final["steps"][0]["run"])
        self.assertIn("ci-image-binaries", final["needs"])
        self.assertIn('"ci-image-binaries": "reference_host_smoke",', final["steps"][0]["run"])

if __name__ == "__main__":
    unittest.main()
