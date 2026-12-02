#!/usr/bin/env python3
"""Exercise the Session dependency check with resolved Cargo graphs."""

import importlib.util
import unittest
from pathlib import Path


SCRIPT = Path(__file__).with_name("check-session-dependencies.py")
SPEC = importlib.util.spec_from_file_location("session_dependencies", SCRIPT)
assert SPEC and SPEC.loader
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)

SESSION = "registry-session"
PLATFORM = "registry-platform-config"
DOCS = "registry-cli-docs"
PRODUCT = "registry-breg"
REPORT = "registry-cli-report"
BRIDGE = "registry-external-bridge"


def metadata(*edges: tuple[str, str, str | None]) -> dict:
    members = [SESSION, PLATFORM, DOCS, PRODUCT, REPORT, "tooling"]
    packages = [*members, BRIDGE]
    return {
        "workspace_members": members,
        "packages": [{"id": package, "name": package} for package in packages],
        "resolve": {
            "nodes": [
                {
                    "id": package,
                    "deps": [
                        {"pkg": target, "dep_kinds": [{"kind": kind}]}
                        for source, target, kind in edges
                        if source == package
                    ],
                }
                for package in packages
            ],
        },
    }


class SessionDependencyTests(unittest.TestCase):
    def test_platform_and_external_dependencies_and_cli_docs_are_allowed(self) -> None:
        graph = metadata((SESSION, PLATFORM, None), (PLATFORM, BRIDGE, None), (DOCS, SESSION, None))
        self.assertEqual(MODULE.violations(graph), [])

    def test_dev_edges_do_not_count_in_either_direction(self) -> None:
        graph = metadata((SESSION, PLATFORM, None), (SESSION, PRODUCT, "dev"),
                         (PLATFORM, REPORT, "dev"), (DOCS, SESSION, None), (PRODUCT, DOCS, "dev"))
        self.assertEqual(MODULE.violations(graph), [])

    def test_session_rejects_products_and_cli_report_in_its_linked_closure(self) -> None:
        graph = metadata((SESSION, PRODUCT, "build"), (SESSION, PLATFORM, None),
                         (PLATFORM, BRIDGE, None), (BRIDGE, REPORT, None))
        self.assertEqual(MODULE.violations(graph), [
            "registry-session reaches workspace packages outside registry-platform-*: "
            "registry-breg, registry-cli-report",
        ])

    def test_session_rejects_non_platform_workspace_crates_regardless_of_name(self) -> None:
        graph = metadata((SESSION, "tooling", None))
        self.assertEqual(MODULE.violations(graph), [
            "registry-session reaches workspace packages outside registry-platform-*: tooling",
        ])

    def test_only_cli_docs_may_link_session_even_indirectly(self) -> None:
        graph = metadata((DOCS, SESSION, None), (PRODUCT, BRIDGE, None),
                         (BRIDGE, DOCS, "build"), ("tooling", SESSION, "build"))
        self.assertEqual(MODULE.violations(graph), [
            "registry-breg reaches registry-session; only registry-cli-docs may link it",
            "tooling reaches registry-session; only registry-cli-docs may link it",
        ])

    def test_missing_session_is_a_violation(self) -> None:
        graph = metadata()
        graph["workspace_members"].remove(SESSION)
        self.assertEqual(MODULE.violations(graph), [
            "workspace must contain exactly one registry-session package",
        ])

    def test_unresolved_metadata_is_rejected(self) -> None:
        graph = metadata()
        graph["resolve"] = None
        with self.assertRaisesRegex(ValueError, "resolved dependency graph"):
            MODULE.violations(graph)


if __name__ == "__main__":
    unittest.main()
