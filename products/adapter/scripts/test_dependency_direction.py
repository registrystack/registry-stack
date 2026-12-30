#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch


SCRIPT = Path(__file__).with_name("check_dependency_direction.py")
SPEC = importlib.util.spec_from_file_location("adapter_dependency_direction", SCRIPT)
assert SPEC and SPEC.loader
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)

NAMES = {
    "payment-protocol": "registry-payment-protocol",
    "payment-provider": "registry-payment-simulator-connector",
    "payment-mifos": "registry-payment-mifos-connector",
    "engine": "registry-adapter",
    "shared-engine": "registry-adapter-engine",
    "transform": "registry-adapter-transform",
    "offline": "registry-transform",
    "core": "registry-adapter-core",
    "ctl": "registry-adapterctl",
    "job": "registry-adapter-job",
    "connectors": "registry-adapter-connectors",
    "record": "registry-record",
    "platform": "registry-platform-httputil",
    "platform-testing": "registry-platform-testing",
    "platform-script": "registry-platform-script",
    "serde": "serde",
    "breg": "registry-breg",
    "server": "registry-language-server",
    "breg-client": "registry-breg-client",
    "bregctl": "registry-bregctl",
    "breg-mcp": "registry-breg-mcp",
    "booking": "registry-booking",
    "booking-client": "registry-booking-client",
    "bookingctl": "registry-bookingctl",
    "documents": "registry-documents",
    "documents-client": "registry-documents-client",
    "documentsctl": "registry-documentsctl",
    "notifications": "registry-notifications",
    "notifications-client": "registry-notifications-client",
    "stack-client": "registry-stack-client",
    "cli-docs": "registry-cli-docs",
    "cli-report": "registry-cli-report",
    "platform-config": "registry-platform-config",
    "thunderid-tooling": "registry-thunderid-tooling",
    "rstack-dev": "registry-rstack-dev",
    "evidence": "registry-evidence",
    "casework": "registry-casework",
    "caseworkctl": "registry-caseworkctl",
    "evidence-core": "registry-evidence-core",
    "notifications-core": "registry-notifications-core",
    "axum-alias": "axum",
    "postgres-alias": "tokio-postgres",
    "sqlite": "rusqlite",
    "clap": "clap",
}

INTENDED = {
    "payment-protocol": ["serde"],
    "payment-provider": ["payment-protocol", "platform", "serde"],
    "payment-mifos": ["payment-protocol", "platform", "serde"],
    "engine": ["shared-engine", "core", "platform", "platform-script", "serde", ("platform-testing", "dev")],
    "shared-engine": ["core", "transform", "platform", "platform-script", "serde"],
    "core": ["transform", "platform", "serde"],
    "transform": ["platform-config", "platform-script", "serde"],
    "offline": ["transform", "core", "clap"],
    "ctl": ["core", "transform", ("engine", "dev")],
    "job": ["shared-engine", "core", "connectors", "platform", "serde"],
    # The job's off-by-default direct feature reaches a connector with exactly
    # one product client. The closure check reads it with all features on, so
    # the fixture lists it as a normal edge.
    "connectors": [
        "core",
        "breg-client",
        "serde",
    ],
    "record": ["serde"],
    "platform": ["serde"],
    "platform-testing": ["platform"],
    "platform-script": ["serde"],
    "serde": [],
    "breg": ["record", "platform", "shared-engine", "core"],
    "breg-client": ["record", "platform"],
    "bregctl": ["breg"],
    "breg-mcp": ["breg-client"],
    "booking": ["platform"],
    "booking-client": ["platform"],
    "bookingctl": ["booking"],
    "documents": ["platform"],
    "documents-client": ["platform"],
    "documentsctl": ["documents"],
    "notifications": ["breg-client", "platform"],
    "notifications-client": ["platform"],
    "stack-client": ["breg-client", "notifications-client"],
    "cli-docs": ["engine", "ctl", "job", "offline"],
    "cli-report": ["serde"],
    "platform-config": ["serde"],
    "thunderid-tooling": ["platform-config"],
    "evidence": ["shared-engine", "core", "platform"],
    "casework": ["platform", "breg"],
    "caseworkctl": ["casework"],
    "evidence-core": ["platform"],
    "notifications-core": ["platform"],
    "axum-alias": ["serde"],
    "postgres-alias": ["serde"],
}


def dependency(entry) -> dict:
    package_id, kind = entry if isinstance(entry, tuple) else (entry, None)
    return {
        "pkg": package_id,
        "name": NAMES[package_id],
        "dep_kinds": [{"kind": kind, "target": None}],
    }


def metadata(**changes: list) -> dict:
    edges = {**INTENDED, **{name.replace("_", "-"): deps for name, deps in changes.items()}}
    packages = [{"id": package_id, "name": name} for package_id, name in NAMES.items()]
    job = next(package for package in packages if package["name"] == "registry-adapter-job")
    job["dependencies"] = [
        {
            "name": "registry-adapter-connectors",
            "optional": True,
            "uses_default_features": False,
        },
    ]
    job["features"] = {
        "default": [],
        "direct-breg": [
            "dep:registry-adapter-connectors",
            "dep:registry-platform-httputil",
            "registry-adapter-connectors/breg",
        ],
        "native-test-support": [
            "direct-breg",
            "registry-adapter-connectors/native-test-support",
        ],
    }
    connector = next(
        package
        for package in packages
        if package["name"] == "registry-adapter-connectors"
    )
    connector["features"] = {
        "default": [],
    }
    return {
        "packages": packages,
        "resolve": {
            "nodes": [
                {"id": package_id, "deps": [dependency(entry) for entry in entries]}
                for package_id, entries in edges.items()
            ]
        },
    }


def failures(**changes: list) -> str:
    return "\n".join(MODULE.violations(metadata(**changes)))


class TransformTests(unittest.TestCase):
    def test_runtime_hosts_link_the_library_even_without_test_dependencies(self):
        for owner in ("shared-engine", "offline"):
            with self.subTest(owner=owner):
                found = failures(**{owner: ["core", ("transform", "dev")]})
                self.assertIn(f"{NAMES[owner]} must link registry-adapter-transform", found)

    def test_offline_and_shared_code_refuse_hosts_and_database_dependencies(self):
        for owner in ("transform", "offline"):
            for dependency in (
                "shared-engine", "engine", "job", "connectors", "ctl", "payment-protocol",
                "breg-client", "axum-alias", "postgres-alias", "sqlite",
            ):
                with self.subTest(owner=owner, dependency=dependency):
                    graph = metadata(**{owner: [*INTENDED[owner], (dependency, "dev")]})
                    self.assertTrue(any(
                        error.startswith(f"{NAMES[owner]} reaches") and NAMES[dependency] in error
                        for error in MODULE.violations(graph)
                    ))

    def test_library_cannot_reach_core_cli_or_transitive_database_driver(self):
        for dependency in ("core", "offline", "clap", "postgres-alias", "sqlite"):
            with self.subTest(dependency=dependency):
                graph = metadata(platform_config=[dependency])
                self.assertTrue(any(
                    error.startswith("registry-adapter-transform reaches")
                    and NAMES[dependency] in error
                    for error in MODULE.violations(graph)
                ))

    def test_embedding_products_may_only_reach_the_library_through_adapter(self):
        for dependency in ("transform", "offline"):
            with self.subTest(dependency=dependency):
                found = failures(evidence=[*INTENDED["evidence"], dependency])
                self.assertIn(f"it is not listed for: {NAMES[dependency]}", found)

    def test_authoring_does_not_activate_the_runtime(self):
        # All-feature workspace metadata unifies features. Resolve each consumer
        # alone so its own feature choices determine the actual build.
        for package, features, runtime in (
            ("transform", ["--no-default-features"], False),
            ("transform", ["--no-default-features", "--features", "schema"], False),
            ("core", ["--features", "schema"], False),
            ("transform", [], True),
            ("shared-engine", [], True),
            ("offline", [], True),
        ):
            with self.subTest(package=package, features=features):
                tree = subprocess.run(
                    ["cargo", "tree", "--locked", "-p", NAMES[package], *features,
                     "--target", "all", "--edges", "normal,build", "--prefix", "none"],
                    cwd=SCRIPT.resolve().parents[3],
                    check=True,
                    capture_output=True,
                    text=True,
                )
                names = {line.split()[0] for line in tree.stdout.splitlines() if line.strip()}
                self.assertIn(NAMES["transform"], names)
                for dependency in ("registry-platform-script", "rhai", "jsonschema"):
                    self.assertEqual(dependency in names, runtime, dependency)


class EngineTests(unittest.TestCase):
    def test_authoring_replays_a_payment_provider_without_reaching_product_clients(self):
        graph = metadata(ctl=[*INTENDED["ctl"], "payment-mifos"])
        self.assertEqual(MODULE.violations(graph), [])
        self.assertIn(
            NAMES["breg-client"],
            failures(ctl=[*INTENDED["ctl"], "breg-client"]),
        )

    def test_platform_config_can_use_the_cli_report_type(self):
        graph = metadata(
            core=[*INTENDED["core"], "platform-config"],
            **{"platform-config": ["cli-report"]},
        )
        self.assertEqual(MODULE.violations(graph), [])

    def test_only_adapterctl_has_a_direct_identity_tooling_edge(self):
        graph = metadata(ctl=[*INTENDED["ctl"], "thunderid-tooling"])
        self.assertEqual(MODULE.violations(graph), [])
        for owner in ("core", "shared-engine", "engine", "job", "connectors"):
            with self.subTest(owner=owner):
                self.assertIn(
                    NAMES["thunderid-tooling"],
                    failures(**{owner: [*INTENDED[owner], "thunderid-tooling"]}),
                )

    def test_identity_tooling_and_cli_report_dependencies_are_still_checked(self):
        graph = metadata(
            core=[*INTENDED["core"], "platform-config", "cli-report"],
            ctl=[*INTENDED["ctl"], "thunderid-tooling"],
            **{
                "platform-config": ["cli-report"],
                "cli-report": ["notifications"],
                "thunderid-tooling": ["bregctl"],
            },
        )
        refused = "\n".join(MODULE.violations(graph))
        self.assertIn("registry-adapter-core reaches package(s)", refused)
        self.assertIn(NAMES["cli-report"], refused)
        self.assertIn(NAMES["notifications"], refused)
        self.assertIn(NAMES["bregctl"], refused)

    def test_authoring_reports_through_the_shared_cli_report_crate_only(self):
        graph = metadata(ctl=[*INTENDED["ctl"], "cli-report"])
        self.assertEqual(MODULE.violations(graph), [])
        for reached in ("bregctl", "breg-client", "notifications"):
            with self.subTest(reached=reached):
                self.assertIn(
                    NAMES[reached],
                    failures(ctl=[*INTENDED["ctl"], "cli-report", reached]),
                )
        for owner in ("shared-engine", "engine", "job"):
            with self.subTest(owner=owner):
                self.assertIn(
                    NAMES["cli-report"],
                    failures(**{owner: [*INTENDED[owner], "cli-report"]}),
                )

    def test_only_authoring_may_reach_the_development_run_helper(self):
        graph = metadata(
            ctl=[*INTENDED["ctl"], "rstack-dev"],
            rstack_dev=["thunderid-tooling"],
        )
        self.assertEqual(MODULE.violations(graph), [])
        for owner in ("core", "shared-engine", "engine", "job"):
            with self.subTest(owner=owner):
                self.assertIn(
                    NAMES["rstack-dev"],
                    failures(**{owner: [*INTENDED[owner], "rstack-dev"]}),
                )

    def test_authoring_refuses_a_product_runtime_behind_the_development_run_helper(self):
        graph = metadata(ctl=[*INTENDED["ctl"], "rstack-dev"], **{"rstack-dev": ["breg"]})
        self.assertTrue(
            any(
                finding.startswith("registry-adapterctl reaches") and "registry-breg" in finding
                for finding in MODULE.violations(graph)
            ),
            MODULE.violations(graph),
        )

    def test_only_the_payment_host_reaches_the_payment_contract_and_breg_client(self):
        graph = metadata(engine=[*INTENDED["engine"], "payment-protocol", "payment-provider", "breg-client"])
        self.assertEqual(MODULE.violations(graph), [])
        for owner in ("shared-engine", "core", "job"):
            for payment in ("payment-protocol", "payment-provider", "breg-client"):
                with self.subTest(owner=owner, payment=payment):
                    self.assertIn(NAMES[payment], failures(**{owner: [*INTENDED[owner], payment]}))

    def test_payment_provider_remains_independent_of_product_clients_and_runtimes(self):
        for dependency in ("breg-client", "breg", "notifications", "engine"):
            with self.subTest(dependency=dependency):
                self.assertIn(NAMES[dependency], failures(payment_provider=[*INTENDED["payment-provider"], dependency]))

    def test_the_extracted_engine_crate_is_an_accepted_engine_boundary(self):
        self.assertEqual(MODULE.violations(metadata()), [])

    def test_the_extracted_engine_cannot_reach_the_facade_host(self):
        found = failures(**{
            "shared-engine": [*INTENDED["shared-engine"], "engine"],
        })
        self.assertIn("registry-adapter-engine reaches package(s)", found)
        self.assertIn("registry-adapter", found)

    def test_the_extracted_engine_refuses_aliased_axum_and_postgres_packages(self):
        for dependency, package in (
            ("axum-alias", "axum"),
            ("postgres-alias", "tokio-postgres"),
        ):
            with self.subTest(dependency=dependency):
                found = failures(**{
                    "shared-engine": [*INTENDED["shared-engine"], dependency],
                })
                self.assertIn(package, found)

    def test_intended_direction_is_accepted(self):
        self.assertEqual(MODULE.violations(metadata()), [])

    def test_an_engine_crate_reaching_a_product_runtime_is_refused(self):
        for engine in ("engine", "shared-engine", "core", "ctl"):
            for product in ("breg", "booking", "documents", "notifications", "evidence", "casework"):
                with self.subTest(engine=engine, product=product):
                    self.assertIn(
                        f"{NAMES[engine]} reaches package(s) outside registry-platform-*",
                        failures(**{engine: [*INTENDED[engine], product]}),
                    )

    def test_an_engine_crate_reaching_a_product_client_is_refused(self):
        for client in ("breg-client", "booking-client", "documents-client", "notifications-client"):
            with self.subTest(client=client):
                self.assertIn(
                    NAMES[client],
                    failures(shared_engine=[*INTENDED["shared-engine"], client]),
                )

    def test_an_engine_crate_reaching_the_connector_crate_is_refused(self):
        for engine in ("engine", "shared-engine", "core", "ctl"):
            with self.subTest(engine=engine):
                self.assertIn(
                    "registry-adapter-connectors",
                    failures(**{engine: [*INTENDED[engine], "connectors"]}),
                )

    def test_an_engine_crate_reaching_adopter_tooling_is_refused(self):
        found = failures(engine=[*INTENDED["engine"], "bregctl", "bookingctl", "documentsctl"])
        self.assertIn("registry-bregctl", found)
        self.assertIn("registry-bookingctl", found)
        self.assertIn("registry-documentsctl", found)

    def test_a_dev_dependency_of_an_engine_crate_counts(self):
        self.assertIn(
            "registry-breg-client",
            failures(shared_engine=[*INTENDED["shared-engine"], ("breg-client", "dev")]),
        )

    def test_a_dev_dependency_of_a_reached_platform_crate_is_not_followed(self):
        self.assertEqual(
            MODULE.violations(
                metadata(platform=["serde", ("booking", "dev")])
            ),
            [],
        )

    def test_a_product_runtime_behind_a_client_is_refused(self):
        # A product client that itself reaches a product runtime puts the
        # runtime in the connector's closure; the connector's rule refuses
        # it, exactly as the engine's rule would.
        found = failures(breg_client=["record", "platform", "breg"])
        self.assertIn("registry-breg", found)
        self.assertIn("registry-adapter-connectors reaches", found)

    def test_the_unified_facade_is_refused_everywhere_in_the_adapter(self):
        for crate in ("engine", "shared-engine", "core", "ctl", "connectors"):
            with self.subTest(crate=crate):
                found = failures(**{crate: [*INTENDED[crate], "stack-client"]})
                self.assertIn("registry-stack-client", found)


class ConnectorTests(unittest.TestCase):
    def test_the_connector_reaches_exactly_one_client(self):
        self.assertEqual(
            MODULE.CONNECTOR_CLIENTS,
            {"registry-breg-client"},
        )

    def test_another_product_client_is_refused(self):
        for client in ("booking-client", "documents-client"):
            with self.subTest(client=client):
                self.assertIn(
                    NAMES[client],
                    failures(connectors=[*INTENDED["connectors"], client]),
                )

    def test_the_connector_reaching_a_product_runtime_is_refused(self):
        for product in ("breg", "booking", "documents"):
            with self.subTest(product=product):
                self.assertIn(
                    NAMES[product],
                    failures(connectors=[*INTENDED["connectors"], product]),
                )

    def test_the_connector_reaching_a_product_client_outside_the_set_is_refused(self):
        self.assertIn(
            "registry-notifications-client",
            failures(connectors=[*INTENDED["connectors"], "notifications-client"]),
        )

    def test_the_connector_reaching_another_products_core_crate_is_refused(self):
        for core in ("evidence-core", "notifications-core"):
            with self.subTest(core=core):
                self.assertIn(
                    NAMES[core],
                    failures(connectors=[*INTENDED["connectors"], core]),
                )

    def test_the_connector_reaching_adopter_tooling_is_refused(self):
        found = failures(connectors=[*INTENDED["connectors"], "bregctl", "documentsctl"])
        self.assertIn("registry-bregctl", found)
        self.assertIn("registry-documentsctl", found)

    def test_the_connector_reaching_the_engine_runtime_is_refused(self):
        found = failures(connectors=[*INTENDED["connectors"], "engine"])
        self.assertIn("registry-adapter-connectors reaches", found)
        self.assertIn("registry-adapter-core, and registry-platform-*: registry-adapter", found)

    def test_the_connector_may_reach_adapter_core(self):
        self.assertIn("core", INTENDED["connectors"])
        self.assertEqual(MODULE.violations(metadata()), [])

    def test_a_connector_test_cannot_link_what_the_connector_may_not(self):
        self.assertIn(
            "registry-casework",
            failures(connectors=[*INTENDED["connectors"], ("casework", "dev")]),
        )


class LanguageServerTests(unittest.TestCase):
    def graph(self, *extra, **options):
        graph = metadata(server=["breg", *extra])
        server = next(p for p in graph["packages"] if p["id"] == "server")
        server["dependencies"] = [{
            "name": NAMES["breg"], "kind": None, "optional": False,
            "uses_default_features": False, "features": [], **options,
        }]
        return graph

    def test_workspace_feature_unification_is_allowed_only_through_the_compiler(self):
        self.assertEqual(MODULE.violations(self.graph()), [])
        for edge in ("core", "shared-engine", "transform", ("core", "dev"),
                     ("evidence", "build"), "bregctl"):
            with self.subTest(edge=edge):
                found = MODULE.violations(self.graph(edge))
                self.assertTrue(any(f.startswith(NAMES["server"]) for f in found), found)

    def test_compiler_dependency_cannot_request_features_or_defaults(self):
        for options in (
            {"uses_default_features": True}, {"features": ["runtime"]},
            {"features": ["tooling"]}, {"kind": "dev"}, {"kind": "build"},
            {"optional": True}, {"rename": "compiler"}, {"target": "cfg(unix)"},
        ):
            with self.subTest(options=options):
                self.assertTrue(MODULE.violations(self.graph(**options)))
        graph = self.graph()
        server = next(p for p in graph["packages"] if p["id"] == "server")
        server["features"] = {"serve": ["registry-breg/runtime"]}
        self.assertTrue(MODULE.violations(graph))

    def test_featureless_declaration_requires_a_linked_compiler_edge(self):
        graph = self.graph()
        server = next(n for n in graph["resolve"]["nodes"] if n["id"] == "server")
        server["deps"] = [dependency(("breg", "dev"))]
        self.assertTrue(MODULE.violations(graph))

    def test_isolated_server_never_builds_adapter_or_activates_breg_features(self):
        with patch.object(MODULE.subprocess, "run") as run:
            run.return_value.stdout = (
                "\tregistry-language-server v1\n"
                "runtime,tooling\tregistry-breg v1\n"
                "\tregistry-adapter-engine v1\n"
            )
            self.assertEqual(MODULE.language_server_violations(SCRIPT.parent), [
                "registry-language-server builds registry-adapter-engine in isolation",
                "registry-language-server enables registry-breg features: runtime,tooling",
            ])

    def language_server_failures(self, whole, pruned):
        def tree(command, **_):
            names = pruned if "--prune" in command else whole
            return SimpleNamespace(stdout="".join(f"\t{name} v1\n" for name in names))

        with patch.object(MODULE.subprocess, "run", side_effect=tree):
            return MODULE.language_server_violations(SCRIPT.parent)

    def test_isolated_server_links_only_the_packages_it_is_listed_for(self):
        listed = sorted(MODULE.LANGUAGE_SERVER_PACKAGES)
        self.assertEqual(self.language_server_failures([*listed, "pg_query", "serde"], listed[:1]), [])
        for name in ("registry-evidence", "registry-breg-client", "registry-platform-new"):
            with self.subTest(name=name):
                self.assertEqual(self.language_server_failures([*listed, name], []), [
                    f"registry-language-server links {name}, which it is not listed for",
                ])
        for name in ("axum", "tokio-postgres", "rusqlite"):
            with self.subTest(name=name):
                self.assertEqual(self.language_server_failures([*listed, name], []), [
                    f"registry-language-server links the runtime dependency {name}",
                ])

    def test_only_the_evidence_contract_crates_bring_transport_and_cryptography(self):
        listed = sorted(MODULE.LANGUAGE_SERVER_PACKAGES)
        for name in ("reqwest", "hickory-resolver", "aws-lc-rs", "registry-platform-crypto"):
            with self.subTest(name=name):
                self.assertEqual(self.language_server_failures([*listed, name], []), [])
                self.assertEqual(self.language_server_failures([*listed, name], [name]), [
                    f"registry-language-server reaches {name} outside "
                    "registry-evidence-client and registry-evidence-verifier",
                ])


class DependentTests(unittest.TestCase):
    def test_any_outside_crate_depending_on_an_adapter_crate_is_refused(self):
        for outside in ("breg", "notifications", "evidence", "casework", "stack-client", "breg-mcp"):
            with self.subTest(outside=outside):
                self.assertIn(
                    f"{NAMES[outside]} depends on Adapter package(s) it is not listed for:",
                    failures(**{outside: [*INTENDED[outside], "connectors"]}),
                )

    def test_breg_projection_host_cannot_reach_the_adapter_facade_or_job_host(self):
        for edge in ("engine", "job", "ctl", "connectors"):
            with self.subTest(edge=edge):
                found = failures(breg=[*INTENDED["breg"], edge])
                self.assertIn(
                    "registry-breg depends on Adapter package(s) it is not listed for:",
                    found,
                )
                self.assertIn(NAMES[edge], found)

    def test_evidence_cannot_reach_the_facade_host_even_for_tests(self):
        for edge in ("engine", ("engine", "dev")):
            with self.subTest(edge=edge):
                found = failures(evidence=[*INTENDED["evidence"], edge])
                self.assertIn(
                    "registry-evidence depends on Adapter package(s) it is not listed for: "
                    "registry-adapter",
                    found,
                )

    def test_cli_docs_carries_the_host_and_offline_command_trees(self):
        shared = frozenset({
            "registry-adapter-core", "registry-adapter-engine", "registry-adapter-transform"
        })
        self.assertEqual(
            MODULE.ALLOWED_DEPENDENTS,
            {
                "registry-compact": shared | {"registry-adapter"},
                "registry-service-runtime": shared,
                "registry-cli-docs": shared | {
                    "registry-adapter", "registry-adapter-connectors",
                    "registry-adapter-job", "registry-adapterctl", "registry-transform",
                },
                "registry-breg": shared,
                "registry-bregctl": shared,
                "registry-evidence": shared,
                "registry-casework": shared,
                "registry-caseworkctl": shared,
                "registry-discovery-client": shared,
                "registry-evidence-client": shared,
                "registry-evidencectl": shared,
            },
        )

    def test_cli_docs_reaching_the_connector_crate_is_refused(self):
        self.assertIn(
            "registry-cli-docs depends on Adapter package(s) it is not listed for: "
            "registry-adapter-connectors",
            failures(**{"cli-docs": [*INTENDED["cli-docs"], "connectors"]}),
        )

    def test_reaching_the_engine_outside_the_cli_reference_is_refused(self):
        found = failures(bregctl=["breg", "ctl"])
        self.assertIn(
            "registry-bregctl depends on Adapter package(s) it is not listed for:",
            found,
        )

    def test_an_unknown_adapter_crate_needs_a_rule(self):
        names = {**NAMES, "adapter-extra": "registry-adapter-extra"}
        document = metadata()
        document["packages"] = [
            {"id": package_id, "name": name} for package_id, name in names.items()
        ]
        document["resolve"]["nodes"].append({"id": "adapter-extra", "deps": []})
        self.assertEqual(
            MODULE.violations(document),
            [
                "registry-adapter-extra is an Adapter crate this gate does not know; "
                "name its rule here"
            ],
        )


class CommandTests(unittest.TestCase):
    def run_gate(self, document: dict) -> subprocess.CompletedProcess:
        with tempfile.TemporaryDirectory() as directory:
            fixture = Path(directory) / "metadata.json"
            fixture.write_text(json.dumps(document), encoding="utf-8")
            return subprocess.run(
                [sys.executable, str(SCRIPT), "--metadata", str(fixture)],
                capture_output=True,
                text=True,
                check=False,
            )

    def test_an_accepted_graph_exits_zero(self):
        completed = self.run_gate(metadata())
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stderr, "")

    def test_a_violation_exits_one_and_names_it(self):
        completed = self.run_gate(metadata(engine=[*INTENDED["engine"], "notifications"]))
        self.assertEqual(completed.returncode, 1)
        self.assertIn("dependency-direction violation: registry-adapter", completed.stderr)

    def test_a_graph_without_a_resolve_exits_two(self):
        completed = self.run_gate({"packages": []})
        self.assertEqual(completed.returncode, 2)
        self.assertIn("did not include a resolved dependency graph", completed.stderr)


class EngineModuleBoundaryTests(unittest.TestCase):
    """The import-level boundary inside the extracted engine crate."""

    def tree(self, files: dict[str, str]) -> Path:
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        base = Path(root.name)
        engine = base / "crates/registry-adapter-engine/src"
        engine.mkdir(parents=True)
        for name, body in files.items():
            (engine / name).parent.mkdir(parents=True, exist_ok=True)
            (engine / name).write_text(body, encoding="utf-8")
        return base

    def test_a_clean_engine_module_passes(self):
        root = self.tree(
            {
                "route.rs": "use crate::exchange::Exchange;\nuse serde_json::Value;\n",
            }
        )
        self.assertEqual(MODULE.module_violations(root), [])

    def test_a_facade_module_name_refuses(self):
        root = self.tree({"route.rs": "use crate::facade::Problems;\n"})
        failures = MODULE.module_violations(root)
        self.assertTrue(any("facade module facade" in item for item in failures))

    def test_a_super_super_facade_name_refuses(self):
        root = self.tree({"sub.rs": "use super::super::serve::Listener;\n"})
        failures = MODULE.module_violations(root)
        self.assertTrue(any("facade module serve" in item for item in failures))

    def test_a_facade_only_dependency_refuses(self):
        root = self.tree({"egress.rs": "use axum::http::StatusCode;\n"})
        failures = MODULE.module_violations(root)
        self.assertTrue(any("facade-only dependency axum" in item for item in failures))

    def test_comments_do_not_refuse(self):
        root = self.tree(
            {
                "processor.rs": (
                    "//! The idempotentConsumer EIP holds the seam's bound "
                    "(section 9);\n"
                    "// the facade journal once carried it.\n"
                    "pub struct Step;\n"
                ),
            }
        )
        self.assertEqual(MODULE.module_violations(root), [])

    def test_a_brace_import_naming_a_facade_module_refuses(self):
        for body in (
            "use crate::{facade, audit};\n",
            "use crate::{exchange, facade::Problems};\n",
            "use crate::{\n    exchange,\n    audit::Entry,\n};\n",
        ):
            with self.subTest(body=body):
                root = self.tree({"route.rs": body})
                self.assertTrue(
                    any("facade module" in item for item in MODULE.module_violations(root))
                )

    def test_a_brace_import_of_engine_modules_passes(self):
        root = self.tree({"route.rs": "use crate::{exchange, route};\n"})
        self.assertEqual(MODULE.module_violations(root), [])

    def test_a_brace_import_names_each_facade_module_it_lists(self):
        root = self.tree({"route.rs": "use crate::{facade, audit};\n"})
        found = "\n".join(MODULE.module_violations(root))
        self.assertIn("facade module facade", found)
        self.assertIn("facade module audit", found)

    def test_super_from_the_engine_root_module_reaches_the_crate_root(self):
        for body in (
            "use super::audit::Entry;\n",
            "use super::{audit, engine_thing};\n",
        ):
            with self.subTest(body=body):
                root = self.tree({"mod.rs": body})
                self.assertTrue(
                    any("facade module" in item for item in MODULE.module_violations(root))
                )

    def test_super_from_a_sibling_file_stays_inside_the_engine(self):
        root = self.tree({"route.rs": "use super::audit_helper::Entry;\nuse super::exchange;\n"})
        self.assertEqual(MODULE.module_violations(root), [])

    def test_super_super_from_a_nested_module_reaches_the_crate_root(self):
        root = self.tree({"sub/mod.rs": "use super::super::serve::Listener;\n"})
        self.assertTrue(
            any("facade module serve" in item for item in MODULE.module_violations(root))
        )

    def test_a_facade_only_dependency_under_an_alias_refuses(self):
        for body in (
            "use tokio_postgres as pg;\n",
            "extern crate axum as web;\n",
            "use tokio_postgres;\n",
            "use ::axum as web;\n",
        ):
            with self.subTest(body=body):
                root = self.tree({"egress.rs": body})
                self.assertTrue(
                    any(
                        "facade-only dependency" in item
                        for item in MODULE.module_violations(root)
                    )
                )

    def test_a_longer_crate_name_sharing_a_facade_dependency_prefix_passes(self):
        root = self.tree({"egress.rs": "use axum_extra_unrelated as other;\n"})
        self.assertEqual(MODULE.module_violations(root), [])

    def test_a_missing_engine_module_names_itself(self):
        with tempfile.TemporaryDirectory() as empty:
            failures = MODULE.module_violations(Path(empty))
            self.assertEqual(len(failures), 1)
            self.assertIn("engine crate boundary is not assembled", failures[0])

    def test_strip_comments_removes_line_and_block_forms(self):
        text = "let a = 1; // crate::facade\n/* crate::serve */ let b = 2;\n"
        stripped = MODULE.strip_comments(text)
        self.assertNotIn("crate::facade", stripped)
        self.assertNotIn("crate::serve", stripped)
        self.assertIn("let a = 1;", stripped)
        self.assertIn("let b = 2;", stripped)

class GovStackProtocolBoundaryTests(unittest.TestCase):
    """Fixed GovStack wire behavior stays in the facade host."""

    def tree(self, files: dict[str, str]) -> Path:
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        base = Path(root.name)
        engine = base / "crates/registry-adapter-engine/src"
        engine.mkdir(parents=True)
        for name, body in files.items():
            path = engine / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(body, encoding="utf-8")
        return base

    def test_generic_consultation_metadata_and_transform_code_pass(self):
        root = self.tree(
            {
                "load.rs": (
                    "let metadata = project.consultation.as_ref();\n"
                    "fn attach_project_transform() {}\n"
                    "struct ConsultationFacade;\n"
                ),
                "project_transform.rs": (
                    "fn compile_consultation_input_filters() {}\n"
                    "fn consultation_output_schema() {}\n"
                ),
            }
        )
        self.assertEqual(MODULE.govstack_protocol_violations(root), [])

    def test_a_consultation_protocol_module_in_the_engine_refuses(self):
        root = self.tree({"consultation.rs": "pub const PROFILE_ID: &str = \"fixed\";\n"})
        found = "\n".join(MODULE.govstack_protocol_violations(root))
        self.assertIn("protocol module path", found)
        self.assertIn("consultation.rs", found)

    def test_a_govstack_module_path_in_the_engine_refuses(self):
        root = self.tree({"govstack/consultation.rs": "pub struct Protocol;\n"})
        found = "\n".join(MODULE.govstack_protocol_violations(root))
        self.assertIn("protocol module path", found)
        self.assertIn("govstack/consultation.rs", found)

    def test_an_engine_reference_to_the_protocol_module_refuses(self):
        for body in (
            "use crate::consultation::ConsultationCapability;\n",
            "use crate::govstack::consultation;\n",
            "let path = super::super::consultation::CAPABILITIES_PATH;\n",
        ):
            with self.subTest(body=body):
                root = self.tree({"sub/mod.rs": body})
                self.assertTrue(
                    any(
                        "protocol module consultation" in failure
                        or "protocol module govstack" in failure
                        for failure in MODULE.govstack_protocol_violations(root)
                    )
                )

    def test_fixed_wire_types_and_urls_in_the_engine_refuse(self):
        for marker in (
            "ConsultationCapability",
            "CallerCapabilities",
            "CapabilityCollection",
            "CapabilityOperation",
            "CAPABILITIES_PATH",
            "/govstack/registries",
        ):
            with self.subTest(marker=marker):
                root = self.tree({"load.rs": f'let marker = "{marker}";\n'})
                found = "\n".join(MODULE.govstack_protocol_violations(root))
                self.assertIn("fixed GovStack wire marker", found)

    def test_comments_about_the_boundary_pass(self):
        root = self.tree(
            {
                "load.rs": (
                    "//! crate::consultation once owned ConsultationCapability.\n"
                    "// The host mounts /govstack/registries.\n"
                    "pub struct GenericPlan;\n"
                )
            }
        )
        self.assertEqual(MODULE.govstack_protocol_violations(root), [])


class JobHostGraphTests(unittest.TestCase):
    """registry-adapter-job is one of the engine crates."""

    def test_the_direct_breg_edge_is_accepted_only_through_the_job_host(self):
        self.assertEqual(MODULE.violations(metadata()), [])
        self.assertEqual(MODULE.job_feature_violations(metadata()), [])

    def test_the_connector_dependency_must_stay_optional(self):
        document = metadata()
        job = next(
            package
            for package in document["packages"]
            if package["name"] == "registry-adapter-job"
        )
        job["dependencies"][0]["optional"] = False
        self.assertIn("optional normal dependency", "\n".join(
            MODULE.job_feature_violations(document)
        ))

    def test_the_connector_dependency_must_not_take_default_features(self):
        document = metadata()
        job = next(
            package
            for package in document["packages"]
            if package["name"] == "registry-adapter-job"
        )
        job["dependencies"][0]["uses_default_features"] = True
        self.assertIn("default-features = false", "\n".join(
            MODULE.job_feature_violations(document)
        ))

    def test_a_default_off_feature_cannot_become_a_default_feature(self):
        for crate in ("registry-adapter-job", "registry-adapter-connectors"):
            for feature in ("direct-breg", "native-test-support", "breg"):
                document = metadata()
                package = next(
                    item for item in document["packages"] if item["name"] == crate
                )
                package["features"]["default"] = [feature]
                self.assertIn(
                    "default-off feature(s) by default",
                    "\n".join(MODULE.job_feature_violations(document)),
                    f"{crate} default [{feature}]",
                )

    def test_the_direct_breg_feature_cannot_gain_another_edge(self):
        document = metadata()
        job = next(
            package
            for package in document["packages"]
            if package["name"] == "registry-adapter-job"
        )
        job["features"]["direct-breg"].append("registry-breg-client")
        self.assertIn("must contain exactly", "\n".join(
            MODULE.job_feature_violations(document)
        ))

    def test_the_job_host_cannot_reach_another_product_client(self):
        found = failures(job=[*INTENDED["job"], "notifications-client"])
        self.assertIn("registry-adapter-job reaches package(s)", found)
        self.assertIn("registry-notifications-client", found)

    def test_the_job_host_cannot_link_the_breg_client_directly(self):
        found = failures(job=[*INTENDED["job"], "breg-client"])
        self.assertIn("registry-adapter-job reaches package(s)", found)
        self.assertIn("registry-breg-client", found)

    def test_the_job_nonconnector_subtrees_cannot_reach_the_breg_client(self):
        found = failures(platform=[*INTENDED["platform"], "breg-client"])
        self.assertIn("registry-adapter-job reaches package(s)", found)
        self.assertIn("registry-breg-client", found)

    def test_the_job_host_cannot_reach_the_facade_host(self):
        found = failures(job=[*INTENDED["job"], "engine"])
        self.assertIn("registry-adapter-job reaches package(s)", found)
        self.assertIn("registry-adapter", found)

    def test_the_job_host_reaching_the_engine_is_accepted(self):
        edges = {**INTENDED, "job": ["shared-engine", "core", "platform", "serde"]}
        names = {**NAMES, "job": "registry-adapter-job"}
        self.assertEqual(
            MODULE.violations(
                {
                    "packages": [
                        {"id": package_id, "name": name} for package_id, name in names.items()
                    ],
                    "resolve": {
                        "nodes": [
                            {"id": package_id, "deps": [dependency(e) for e in entries]}
                            for package_id, entries in edges.items()
                        ]
                    },
                }
            ),
            [],
        )

    def test_the_job_host_reaching_a_product_refuses(self):
        edges = {**INTENDED, "job": ["shared-engine", "core", "breg"]}
        names = {**NAMES, "job": "registry-adapter-job"}
        failures = MODULE.violations(
            {
                "packages": [
                    {"id": package_id, "name": name} for package_id, name in names.items()
                ],
                "resolve": {
                    "nodes": [
                        {"id": package_id, "deps": [dependency(e) for e in entries]}
                        for package_id, entries in edges.items()
                    ]
                },
            }
        )
        self.assertTrue(
            any("registry-adapter-job reaches package(s)" in item for item in failures)
        )


if __name__ == "__main__":
    unittest.main()
