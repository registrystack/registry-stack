#!/usr/bin/env python3
import importlib.util
import subprocess
import unittest
from pathlib import Path
from unittest import mock


SCRIPT = Path(__file__).with_name("check_dependency_direction.py")
SPEC = importlib.util.spec_from_file_location("casework_dependency_direction", SCRIPT)
assert SPEC and SPEC.loader
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


def metadata(edges: dict[str, list[str]]) -> dict:
    names = {
        "core": "registry-casework-core",
        "client": "registry-casework-client",
        "review-protocol": "registry-review-protocol",
        "review-client": "registry-review-client",
        "adapter": "registry-casework-breg",
        "breg": "registry-breg",
        "breg-client": "registry-breg-client",
        "runtime": "registry-casework",
        "ctl": "registry-caseworkctl",
        "coordinator": "registry-coordinator",
        "coordinator-client": "registry-coordinator-client",
        "stack-client": "registry-stack-client",
        "documents-client": "registry-documents-client",
        "documents-core": "registry-documents-core",
        "documents": "registry-documents",
        "serde": "serde",
    }
    return {
        "packages": [{"id": package_id, "name": name} for package_id, name in names.items()],
        "resolve": {
            "nodes": [
                {
                    "id": package_id,
                    "deps": [{"pkg": dependency, "name": names[dependency]} for dependency in dependencies],
                }
                for package_id, dependencies in edges.items()
            ]
        },
    }


class DependencyDirectionTests(unittest.TestCase):
    def test_only_the_runtime_and_its_cli_reach_the_document_store_client(self):
        documents = {"documents-client": ["documents-core"], "documents-core": ["serde"], "serde": []}
        graph = metadata({"runtime": ["documents-client"], "ctl": ["runtime"], "client": ["serde"], **documents})
        self.assertEqual(MODULE.violations(graph), [])
        for start, name in (
            ("core", "registry-casework-core"),
            ("client", "registry-casework-client"),
            ("review-client", "registry-review-client"),
            ("adapter", "registry-casework-breg"),
        ):
            with self.subTest(start):
                failures = MODULE.violations(metadata({start: ["documents-client"], **documents}))
                self.assertIn(
                    f"{name} transitively depends on Document Store package(s): registry-documents-client",
                    failures,
                )

    def test_the_document_store_runtime_and_core_are_out_of_reach(self):
        for package in ("documents", "documents-core"):
            with self.subTest(package):
                failures = "\n".join(MODULE.violations(metadata({"runtime": [package], package: ["serde"], "serde": []})))
                self.assertIn("registry-casework transitively depends on Document Store", failures)

    def test_intended_adapter_direction_is_accepted(self):
        graph = metadata(
            {
                "core": ["serde"],
                "client": ["core"],
                "review-protocol": ["serde"],
                "review-client": ["review-protocol"],
                "adapter": ["core", "breg-client"],
                "breg": ["serde"],
                "breg-client": ["serde"],
                "serde": [],
            }
        )
        self.assertEqual(MODULE.violations(graph), [])

    def test_transitive_breg_dependency_from_generic_client_is_rejected(self):
        graph = metadata(
            {
                "core": ["serde"],
                "client": ["serde"],
                "review-protocol": ["serde"],
                "review-client": ["review-protocol"],
                "adapter": ["core", "breg-client"],
                "breg": [],
                "breg-client": [],
                "serde": ["breg-client"],
            }
        )
        self.assertIn("registry-casework-client transitively depends", "\n".join(MODULE.violations(graph)))

    def test_transitive_breg_dependency_from_core_is_rejected(self):
        graph = metadata(
            {
                "core": ["serde"],
                "client": ["core"],
                "review-protocol": ["serde"],
                "review-client": ["review-protocol"],
                "adapter": ["core", "breg-client"],
                "breg": [],
                "breg-client": [],
                "serde": ["breg-client"],
            }
        )
        self.assertIn("registry-casework-core transitively depends", "\n".join(MODULE.violations(graph)))

    def test_breg_dependency_on_casework_is_rejected(self):
        graph = metadata(
            {
                "core": [],
                "client": ["core"],
                "review-protocol": [],
                "review-client": ["review-protocol"],
                "adapter": ["core", "breg-client"],
                "breg": ["serde"],
                "breg-client": [],
                "serde": ["core"],
            }
        )
        failures = "\n".join(MODULE.violations(graph))
        self.assertIn("registry-breg transitively depends on Casework", failures)

    def test_product_neutral_review_protocol_may_be_used_by_breg(self):
        graph = metadata(
            {
                "core": ["review-protocol"],
                "client": ["core", "review-client"],
                "review-protocol": ["serde"],
                "review-client": ["review-protocol"],
                "adapter": ["core", "breg-client"],
                "breg": ["review-client"],
                "breg-client": ["serde"],
                "serde": [],
            }
        )
        self.assertEqual(MODULE.violations(graph), [])

    def test_review_protocol_dependency_on_casework_is_rejected(self):
        graph = metadata(
            {
                "core": ["serde"],
                "client": ["core"],
                "review-protocol": ["serde"],
                "review-client": ["review-protocol"],
                "adapter": ["core", "breg-client"],
                "breg": [],
                "breg-client": [],
                "serde": ["core"],
            }
        )
        failures = "\n".join(MODULE.violations(graph))
        self.assertIn("registry-review-protocol transitively depends on Casework", failures)
        self.assertIn("registry-review-client transitively depends on Casework", failures)

    def test_a_casework_review_or_breg_crate_reaching_the_coordinator_is_rejected(self):
        for crate, name in (
            ("core", "registry-casework-core"),
            ("client", "registry-casework-client"),
            ("adapter", "registry-casework-breg"),
            ("runtime", "registry-casework"),
            ("ctl", "registry-caseworkctl"),
            ("review-protocol", "registry-review-protocol"),
            ("review-client", "registry-review-client"),
            ("breg", "registry-breg"),
            ("breg-client", "registry-breg-client"),
        ):
            for coordinator in ("coordinator", "coordinator-client"):
                with self.subTest(crate=crate, coordinator=coordinator):
                    edges = {
                        "core": ["serde"],
                        "client": ["core"],
                        "review-protocol": ["serde"],
                        "review-client": ["review-protocol"],
                        "adapter": ["core", "breg-client"],
                        "runtime": ["core"],
                        "ctl": ["core"],
                        "breg": [],
                        "breg-client": [],
                        "coordinator": [],
                        "coordinator-client": [],
                        "serde": [],
                    }
                    edges[crate] = [*edges[crate], coordinator]
                    failures = "\n".join(MODULE.violations(metadata(edges)))
                    self.assertIn(
                        f"{name} transitively depends on Coordinator package(s): "
                        f"registry-{coordinator}",
                        failures,
                    )

    def test_the_coordinator_may_use_the_casework_client(self):
        graph = metadata(
            {
                "core": ["review-protocol"],
                "client": ["core", "review-client"],
                "review-protocol": ["serde"],
                "review-client": ["review-protocol"],
                "adapter": ["core", "breg-client"],
                "runtime": ["core"],
                "ctl": ["runtime"],
                "breg": [],
                "breg-client": [],
                "coordinator": ["client", "breg-client"],
                "coordinator-client": ["serde"],
                "serde": [],
            }
        )
        self.assertEqual(MODULE.violations(graph), [])

    def test_the_coordinator_reaching_casework_core_other_than_through_the_client_is_rejected(self):
        for coordinator, name in (
            ("coordinator", "registry-coordinator"),
            ("coordinator-client", "registry-coordinator-client"),
        ):
            for edges in ({coordinator: ["client", "core"]}, {coordinator: ["review-client"], "review-client": ["core"]}):
                with self.subTest(coordinator=coordinator, edges=edges):
                    graph = metadata(
                        {
                            "core": ["serde"],
                            "client": ["core"],
                            "review-client": [],
                            "serde": [],
                            **edges,
                        }
                    )
                    self.assertIn(
                        f"{name} transitively depends on Casework package(s) other than "
                        "its client: registry-casework-core",
                        "\n".join(MODULE.violations(graph)),
                    )

    def test_tooling_dependencies_never_reach_the_coordinator_client(self):
        for kinds in (["dev"], [None], ["build"], ["dev", None]):
            with self.subTest(kinds=kinds):
                graph = metadata({
                    "ctl": ["stack-client"],
                    "stack-client": ["coordinator-client"],
                    "coordinator-client": [],
                })
                graph["resolve"]["nodes"][0]["deps"][0]["dep_kinds"] = [
                    {"kind": kind} for kind in kinds
                ]
                failures = MODULE.violations(graph)
                self.assertIn(
                    "registry-caseworkctl transitively depends on Coordinator",
                    "\n".join(failures),
                )

    def test_tooling_tests_never_reach_the_coordinator_runtime(self):
        graph = metadata({"ctl": ["coordinator"], "coordinator": []})
        graph["resolve"]["nodes"][0]["deps"][0]["dep_kinds"] = [{"kind": "dev"}]
        self.assertIn(
            "registry-caseworkctl transitively depends on Coordinator",
            "\n".join(MODULE.violations(graph)),
        )

    def test_a_dependency_test_edge_does_not_enter_the_consumers_closure(self):
        graph = metadata({
            "runtime": ["core"], "core": ["coordinator-client"],
            "coordinator-client": [],
        })
        graph["resolve"]["nodes"][1]["deps"][0]["dep_kinds"] = [{"kind": "dev"}]
        failures = MODULE.violations(graph)
        self.assertEqual(len(failures), 1)
        self.assertIn("registry-casework-core transitively depends on Coordinator", failures[0])

    def test_the_coordinator_reaching_the_casework_runtime_tooling_or_adapter_is_rejected(self):
        for target, reached in (
            ("runtime", "registry-casework"),
            ("ctl", "registry-casework, registry-caseworkctl"),
            ("adapter", "registry-casework-breg"),
        ):
            for coordinator, name in (
                ("coordinator", "registry-coordinator"),
                ("coordinator-client", "registry-coordinator-client"),
            ):
                with self.subTest(coordinator=coordinator, target=target):
                    graph = metadata(
                        {
                            "core": ["serde"],
                            "client": ["core"],
                            "adapter": ["breg-client"],
                            "runtime": [],
                            "ctl": ["runtime"],
                            "breg-client": [],
                            coordinator: ["client", target],
                            "serde": [],
                        }
                    )
                    failures = "\n".join(MODULE.violations(graph))
                    self.assertIn(
                        f"{name} transitively depends on Casework package(s) other than "
                        f"its client: {reached}",
                        failures,
                    )

    def test_cargo_metadata_resolves_every_feature(self):
        # An edge behind an optional feature is absent from the default graph,
        # so the gate must resolve the graph with every feature enabled.
        empty = '{"packages": [], "resolve": {"nodes": []}}'
        with mock.patch.object(
            MODULE.subprocess,
            "run",
            return_value=subprocess.CompletedProcess([], 0, stdout=empty, stderr=""),
        ) as run:
            MODULE.load_metadata(Path("/repository"), None)

        command = run.call_args.args[0]
        self.assertEqual(["cargo", "metadata"], command[:2])
        self.assertIn("--locked", command)
        self.assertIn("--all-features", command)


if __name__ == "__main__":
    unittest.main()
