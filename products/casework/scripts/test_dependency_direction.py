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

    def test_a_second_path_to_the_document_store_core_is_rejected(self):
        for caller, name in (("runtime", "registry-casework"), ("ctl", "registry-caseworkctl")):
            for path, extra in (
                ("documents-core", {}),
                ("review-client", {"review-client": ["documents-core"]}),
            ):
                with self.subTest(caller=caller, path=path):
                    graph = metadata({
                        caller: ["documents-client", path],
                        "documents-client": ["documents-core"],
                        **extra,
                    })
                    self.assertIn(
                        f"{name} transitively depends on Document Store package(s): "
                        "registry-documents-core",
                        MODULE.violations(graph),
                    )

    def test_tooling_dependencies_never_reach_the_document_store_core_directly(self):
        for kinds in (["dev"], [None], ["build"], ["dev", None]):
            with self.subTest(kinds=kinds):
                graph = metadata({
                    "ctl": ["documents-core"],
                    "documents-core": [],
                })
                graph["resolve"]["nodes"][0]["deps"][0]["dep_kinds"] = [
                    {"kind": kind} for kind in kinds
                ]
                self.assertIn(
                    "registry-caseworkctl transitively depends on Document Store package(s): "
                    "registry-documents-core",
                    MODULE.violations(graph),
                )

    def test_tooling_tests_never_reach_the_document_store_runtime(self):
        graph = metadata({"ctl": ["documents"], "documents": []})
        graph["resolve"]["nodes"][0]["deps"][0]["dep_kinds"] = [{"kind": "dev"}]
        self.assertIn(
            "registry-caseworkctl transitively depends on Document Store package(s): "
            "registry-documents",
            MODULE.violations(graph),
        )

    def test_a_dependency_test_edge_does_not_enter_the_consumers_closure(self):
        graph = metadata({"runtime": ["core"], "core": ["documents-core"]})
        graph["resolve"]["nodes"][1]["deps"][0]["dep_kinds"] = [{"kind": "dev"}]
        self.assertEqual(MODULE.violations(graph), [
            "registry-casework-core transitively depends on Document Store package(s): "
            "registry-documents-core",
        ])

    def test_breg_and_review_crates_cannot_reach_casework_through_the_unified_client(self):
        for source in ("breg", "breg-client", "review-client", "review-protocol"):
            with self.subTest(source=source):
                graph = metadata({source: ["stack-client"], "stack-client": ["client"]})
                self.assertIn(
                    f"registry-{source} transitively depends on Casework package(s): "
                    "registry-casework-client",
                    MODULE.violations(graph),
                )

    def test_breg_and_review_crates_cannot_reach_casework_runtime_tooling_or_adapter(self):
        for target, reached in (
            ("runtime", "registry-casework"),
            ("ctl", "registry-casework, registry-caseworkctl"),
            ("adapter", "registry-casework-breg"),
        ):
            for source in ("breg", "breg-client", "review-protocol", "review-client"):
                with self.subTest(source=source, target=target):
                    graph = metadata({source: [target], "ctl": ["runtime"]})
                    self.assertIn(
                        f"registry-{source} transitively depends on Casework package(s): {reached}",
                        MODULE.violations(graph),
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
