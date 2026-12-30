# SPDX-License-Identifier: Apache-2.0
"""Check Flow's offline and runtime boundaries with Cargo metadata fixtures."""

import runpy
import unittest
from pathlib import Path

check = runpy.run_path(str(Path(__file__).with_name("check_dependency_direction.py")))
CORE = "registry-flow-core"
CLI = "registry-flowctl"
LANGUAGE = "registry-flow-feel"
HOST = "registry-flow"
ADAPTER = "registry-flow-casework"
POLICY = "registry-casework-core"
CLIENT = "registry-casework-client"
CONFIG = "registry-platform-config"
TESTING = "registry-platform-testing"


def graph(*edges, members=(CORE, CLI, HOST, ADAPTER)):
    packages = set(members) | {name for edge in edges for name in edge[:2]}
    return {
        "workspace_members": list(members),
        "packages": [{"name": p, "id": p} for p in packages],
        "resolve": {"nodes": [
            {
                "id": p,
                "deps": [
                    {"pkg": e[1], "dep_kinds": [{"kind": e[2] if len(e) == 3 else None}]}
                    for e in edges if e[0] == p
                ],
            }
            for p in packages
        ]},
    }


class FlowDependencyTests(unittest.TestCase):
    def test_only_the_catalogue_can_read_the_offline_command_tree(self):
        docs = "registry-cli-docs"
        members = (docs, CORE, CLI, HOST, "registry-breg")
        allowed = [(docs, CLI), (CLI, CORE)]
        self.assertEqual(check["violations"](graph(*allowed, members=members)), [])
        for extra, target in [
            ([(docs, CORE)], CORE),
            ([(docs, HOST)], HOST),
            ([(docs, "bridge"), ("bridge", CLI)], CLI),
            ([(docs, "bridge"), ("bridge", CORE)], CORE),
            ([("registry-breg", docs)], "registry-breg"),
            ([(CLI, "reqwest")], "reqwest"),
        ]:
            with self.subTest(extra=extra):
                self.assert_rejects(graph(*allowed, *extra, members=members), target)

    def assert_rejects(self, metadata, refused):
        failures = check["violations"](metadata)
        self.assertTrue(any(refused in failure for failure in failures), failures)

    def test_clients_and_platform_primitives_are_composable(self):
        metadata = graph(
            (CLI, CORE), (CORE, CONFIG), (HOST, CORE), (HOST, ADAPTER),
            (ADAPTER, CLIENT), (CLIENT, POLICY), (HOST, "duroxide-pg"),
            (CLIENT, "reqwest"), (HOST, TESTING, "dev"),
            (CONFIG, "postgres", "dev"),
        )
        self.assertEqual(check["violations"](metadata), [])

    def test_the_condition_language_stands_below_the_checker(self):
        members = (CORE, LANGUAGE, HOST)
        self.assertEqual(
            check["violations"](graph((CORE, LANGUAGE), (HOST, CORE), members=members)), []
        )
        self.assert_rejects(graph((LANGUAGE, CORE), members=members), CORE)

    def test_offline_checker_has_no_hidden_client_or_runtime_edge(self):
        for denied in [
            HOST, ADAPTER, "duroxide", "duroxide-pg", "reqwest", "hyper",
            "tokio-postgres", "sqlx-postgres", "registry-platform-postgres",
            "registry-breg-client", "registry-breg",
        ]:
            with self.subTest(denied=denied):
                self.assert_rejects(
                    graph((CLI, CORE), (CORE, "bridge"), ("bridge", denied, "build")),
                    denied,
                )

    def test_runtime_cannot_use_another_service_or_product_tool(self):
        for denied in [
            "registry-session", "registry-booking", "registry-booking-client",
            "registry-casework", "registry-bregctl", "registry-stack-client",
            "registry-evidence-client", "registry-service-runtime",
        ]:
            with self.subTest(denied=denied):
                self.assert_rejects(graph((HOST, "bridge", "dev"), ("bridge", denied)), denied)

    def test_only_the_product_host_uses_evidence_through_its_maintained_client(self):
        host, client, verifier = "registry-flow-host", "registry-evidence-client", "registry-evidence-verifier"
        allowed = [(host, client), (client, verifier)]
        members = (host, HOST, CORE, CLI)
        self.assertEqual(check["violations"](graph(*allowed, members=members)), [])
        for source, target in [(CORE, client), (HOST, client), (CLI, client),
                               (host, "registry-evidence"), (host, verifier)]:
            with self.subTest(source=source, target=target):
                self.assert_rejects(graph(*allowed, (source, target), members=members), target)

    def test_product_core_must_come_through_its_client_on_every_path(self):
        self.assert_rejects(
            graph((ADAPTER, CLIENT), (CLIENT, POLICY), (ADAPTER, "bridge"), ("bridge", POLICY)),
            POLICY,
        )

    def test_delivery_gateway_may_load_the_document_project_only_in_tests(self):
        crate, owner = "registry-flow-delivery", "registry-documents-core"
        fixture = graph((crate, owner, "dev"), members=(crate,))
        self.assertEqual(check["violations"](fixture), [])
        self.assert_rejects(graph((crate, owner), members=(crate,)), owner)
        self.assert_rejects(graph((crate, owner, "build"), members=(crate,)), owner)
        self.assert_rejects(graph((HOST, owner, "dev")), owner)
        self.assert_rejects(
            graph((crate, owner, "dev"), (crate, "bridge"), ("bridge", owner), members=(crate,)),
            owner,
        )

    def test_testing_is_only_available_to_tests(self):
        self.assert_rejects(graph((HOST, "bridge"), ("bridge", TESTING)), TESTING)
        self.assert_rejects(graph((CORE, TESTING, "build")), TESTING)

    def test_products_do_not_gain_authority_by_importing_flow(self):
        for package in ["registry-breg", "registry-compact", "registry-service-runtime"]:
            with self.subTest(package=package):
                self.assert_rejects(
                    graph((package, "bridge"), ("bridge", HOST), members=(CORE, HOST, package)),
                    package,
                )

    def test_absent_or_incomplete_cargo_resolution_is_not_a_pass(self):
        with self.assertRaises(ValueError):
            check["violations"]({"packages": [], "resolve": None})
        metadata = graph((CORE, CONFIG))
        metadata["resolve"]["nodes"] = []
        with self.assertRaises(ValueError):
            check["violations"](metadata)
        metadata = graph((CORE, "bridge"), ("bridge", "reqwest"))
        metadata["resolve"]["nodes"] = [
            node for node in metadata["resolve"]["nodes"] if node["id"] != "bridge"
        ]
        with self.assertRaises(ValueError):
            check["violations"](metadata)
