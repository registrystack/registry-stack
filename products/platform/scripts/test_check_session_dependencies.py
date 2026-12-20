#!/usr/bin/env python3
"""Exercise the Session dependency check with resolved Cargo graphs."""

import importlib.util
import subprocess
from pathlib import Path
from unittest import TestCase, main, mock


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
BRIDGE = "external-bridge"
# A registry crate Cargo resolves outside the workspace: an excluded path, git
# or registry package.
OUTSIDE = "registry-unrelated-tool"


def metadata(*edges: tuple[str, str, str | None]) -> dict:
    members = [SESSION, PLATFORM, DOCS, PRODUCT, REPORT, "tooling"]
    packages = [*members, BRIDGE, OUTSIDE]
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


class SessionDependencyTests(TestCase):
    def test_platform_and_external_dependencies_and_cli_docs_are_allowed(self) -> None:
        graph = metadata((SESSION, PLATFORM, None), (PLATFORM, BRIDGE, None), (DOCS, SESSION, None))
        self.assertEqual(MODULE.violations(graph), [])

    def test_own_dev_edges_count_but_reached_dev_edges_do_not(self) -> None:
        graph = metadata((SESSION, PLATFORM, None), (SESSION, PRODUCT, "dev"),
                         (PLATFORM, REPORT, "dev"), (DOCS, SESSION, None), ("tooling", DOCS, "dev"))
        self.assertEqual(MODULE.violations(graph), [
            (
                "registry-session reaches registry-breg, outside registry-platform-*: "
                "registry-session -dev-> registry-breg"
            ),
            (
                "tooling reaches registry-session, and only registry-cli-docs may: "
                "tooling -dev-> registry-cli-docs -> registry-session"
            ),
        ])

    def test_session_rejects_products_and_cli_report_with_the_path_to_each(self) -> None:
        graph = metadata((SESSION, PRODUCT, "build"), (SESSION, PLATFORM, None),
                         (PLATFORM, BRIDGE, None), (BRIDGE, REPORT, None))
        self.assertEqual(MODULE.violations(graph), [
            (
                "registry-session reaches registry-breg, outside registry-platform-*: "
                "registry-session -> registry-breg"
            ),
            (
                "registry-session reaches registry-cli-report, outside registry-platform-*: "
                "registry-session -> registry-platform-config -> external-bridge -> registry-cli-report"
            ),
        ])

    def test_session_rejects_non_platform_workspace_crates_regardless_of_name(self) -> None:
        graph = metadata((SESSION, PLATFORM, None), (SESSION, "tooling", None))
        self.assertEqual(MODULE.violations(graph), [
            "registry-session reaches tooling, outside registry-platform-*: "
            "registry-session -> tooling",
        ])

    def test_registry_crates_outside_the_workspace_are_checked_both_ways(self) -> None:
        graph = metadata((SESSION, PLATFORM, None), (PLATFORM, OUTSIDE, None))
        self.assertEqual(MODULE.violations(graph), [
            "registry-session reaches registry-unrelated-tool, outside registry-platform-*: "
            "registry-session -> registry-platform-config -> registry-unrelated-tool",
        ])
        graph = metadata((SESSION, PLATFORM, None), (OUTSIDE, SESSION, None))
        self.assertEqual(MODULE.violations(graph), [
            "registry-unrelated-tool reaches registry-session, and only registry-cli-docs may: "
            "registry-unrelated-tool -> registry-session",
        ])

    def test_only_cli_docs_may_link_session_even_indirectly(self) -> None:
        graph = metadata((SESSION, PLATFORM, None), (DOCS, SESSION, None), (PRODUCT, BRIDGE, None),
                         (BRIDGE, DOCS, "build"), ("tooling", SESSION, "build"))
        self.assertEqual(MODULE.violations(graph), [
            (
                "registry-breg reaches registry-session, and only registry-cli-docs may: "
                "registry-breg -> external-bridge -> registry-cli-docs -> registry-session"
            ),
            (
                "tooling reaches registry-session, and only registry-cli-docs may: "
                "tooling -> registry-session"
            ),
        ])

    def test_session_must_reach_a_platform_crate(self) -> None:
        graph = metadata((DOCS, SESSION, None))
        self.assertEqual(MODULE.violations(graph), [
            "registry-session reaches no registry-platform-* package; "
            "the resolved graph is incomplete",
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

    def test_cargo_failure_reports_cargo_stderr(self) -> None:
        failed = subprocess.CompletedProcess(
            args=["cargo"], returncode=101, stdout="",
            stderr="error: the lock file needs to be updated but --locked was passed\n",
        )
        with mock.patch.object(MODULE.subprocess, "run", return_value=failed):
            with self.assertRaisesRegex(
                ValueError, r"(?s)exit 101.*the lock file needs to be updated"
            ):
                MODULE.load_metadata(Path("."), None)


if __name__ == "__main__":
    main()
