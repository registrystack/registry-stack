#!/usr/bin/env python3
"""The rstack installation model must match the exact release payload roster."""

from __future__ import annotations

import json
import re
import tomllib
import unittest
from unittest import mock
from pathlib import Path

from release.scripts import release_candidate, rstack_components, rstack_release_manifest


def payloads(version: str) -> list[dict[str, object]]:
    return [
        {"name": name, "kind": kind, "size": 17, "sha256": "a" * 64}
        for name, kind in release_candidate._release_payload_inventory(version).items()
    ]


def payloads_at_first_release() -> list[dict[str, object]]:
    """Return the v0.57.0 payload records with the Document Store released."""
    with mock.patch.object(release_candidate.release_roster, "DOCUMENTS_FIRST_RELEASE", (0, 57, 0)):
        return payloads("0.57.0")


def component_name_enum(node: object) -> list[str]:
    """Return the enum that closes the candidate's rstack component names."""
    if isinstance(node, dict):
        components = node.get("components")
        if isinstance(components, dict) and "propertyNames" in components:
            return components["propertyNames"]["enum"]
        children = node.values()
    elif isinstance(node, list):
        children = node
    else:
        return []
    for child in children:
        found = component_name_enum(child)
        if found:
            return found
    return []


class ComponentManifestTests(unittest.TestCase):
    def test_only_new_releases_declare_the_update_floor(self):
        for version in ("0.62.0", "0.63.0", "0.63.10", "0.64.0", "0.64.1", "0.65.0"):
            manifest = rstack_components.build_component_manifest(version, payloads(version))
            if version == "0.62.0":
                self.assertNotIn("oldest_release_to_update_from", manifest)
            elif version.startswith("0.63."):
                self.assertEqual("v0.63.0", manifest["oldest_release_to_update_from"])
            else:
                self.assertEqual("v0.64.0", manifest["oldest_release_to_update_from"])

    def test_release_inventory_ships_launcher_on_each_published_platform(self) -> None:
        inventory = release_candidate._release_payload_inventory("0.44.0")
        for platform in rstack_components.PLATFORMS:
            self.assertEqual(inventory[f"rstack-v0.44.0-{platform}" + (".tar.gz" if platform == "macos-arm64" else "")], "binary")
        self.assertEqual(inventory["rstack-v0.44.0-install.sh"], "installer")
        self.assertEqual(inventory["rstack-install.sh"], "installer")
        self.assertNotIn("rstack-v0.43.0-linux-amd64", release_candidate._release_payload_inventory("0.43.0"))

    def test_retirement_preserves_the_other_components_and_the_older_inventory(self):
        old = rstack_components.build_component_manifest("0.62.0", payloads("0.62.0"))
        new = rstack_components.build_component_manifest("0.63.0", payloads("0.63.0"))
        self.assertIn("coordinator", old["components"])
        renamed = {"scheduling": "booking", "messaging": "notifications", "render": "document-generation"}
        self.assertEqual(
            {renamed.get(name, name) for name in old["components"] if name != "coordinator"} | {"flow"},
            set(new["components"]),
        )
        for product, tool in (("booking", "bookingctl"), ("notifications", "notificationsctl"),
                              ("document-generation", "registry-document-generation")):
            component = new["components"][product]
            self.assertEqual(component["entrypoint"], tool)
            self.assertEqual(set(component["platforms"]), set(rstack_components.PLATFORMS))
            for platform in component["platforms"].values():
                self.assertTrue(platform["capabilities"]["runtime"])
                self.assertEqual(len(platform["assets"]), 1 if product == "document-generation" else 2)
        for src, dst, name in (("0.62.0", "0.63.0", "schedulingctl"), ("0.63.0", "0.62.0", "bookingctl")):
            foreign = next(row for row in payloads(src) if row["name"].startswith(f"{name}-"))
            with self.assertRaisesRegex(ValueError, "unclassified"):
                rstack_components.build_component_manifest(dst, payloads(dst) + [
                    {**foreign, "name": foreign["name"].replace(src, dst)}
                ])
        with self.assertRaisesRegex(ValueError, "unclassified"):
            rstack_components.build_component_manifest("0.63.0", payloads("0.63.0") + [
                {**row, "name": row["name"].replace("0.62.0", "0.63.0")}
                for row in payloads("0.62.0") if row["name"].startswith("coordinator")
            ])

    def test_all_published_components_are_available_on_every_platform(self) -> None:
        document = rstack_components.build_component_manifest("0.44.0", payloads("0.44.0"))
        self.assertEqual(document["schema_version"], "registry-stack.components.v1")
        self.assertEqual(document["release"], "v0.44.0")
        self.assertEqual(set(document["launcher"]), set(rstack_components.PLATFORMS))
        scheduling = document["components"]["scheduling"]
        self.assertEqual(scheduling["entrypoint"], "schedulingctl")
        self.assertTrue(scheduling["platforms"]["macos-arm64"]["capabilities"]["runtime"])
        self.assertTrue(scheduling["platforms"]["linux-amd64"]["capabilities"]["runtime"])
        self.assertEqual(
            set(document["components"]["coordinator"]["platforms"]),
            set(rstack_components.PLATFORMS),
        )
        self.assertEqual(
            set(document["components"]["manifest"]["platforms"]),
            set(rstack_components.PLATFORMS),
        )

    def test_adapter_installs_from_v0_46_0_with_its_job_host_as_a_capability(self) -> None:
        self.assertNotIn(
            "adapter",
            rstack_components.build_component_manifest("0.45.0", payloads("0.45.0"))["components"],
        )
        adapter = rstack_components.build_component_manifest("0.46.0", payloads("0.46.0"))[
            "components"
        ]["adapter"]
        self.assertEqual("adapterctl", adapter["entrypoint"])
        self.assertEqual(set(rstack_components.PLATFORMS), set(adapter["platforms"]))
        for platform, supported in adapter["platforms"].items():
            with self.subTest(platform=platform):
                self.assertEqual(
                    {"tooling": True, "runtime": True},
                    supported["capabilities"],
                )

    def test_booking_cannot_be_installed_without_its_runtime(self):
        rows = [row for row in payloads("0.63.0") if row["name"] != "booking-v0.63.0-linux-arm64"]
        with self.assertRaisesRegex(ValueError, "incomplete booking baseline on linux-arm64"):
            rstack_components.build_component_manifest("0.63.0", rows)

    def test_language_server_remains_a_distribution_only_binary(self) -> None:
        document = rstack_components.build_component_manifest(
            "0.46.1", payloads("0.46.1")
        )
        self.assertNotIn("language-server", document["components"])
        self.assertIn(
            "registry-language-server",
            rstack_components.DISTRIBUTION_ONLY_BINARIES,
        )

    def test_flow_requires_the_complete_native_component_from_the_pair_cutover(self):
        previous = rstack_components.build_component_manifest("0.62.99", payloads("0.62.99"))
        self.assertNotIn("flow", previous["components"])
        current = payloads("0.63.0")
        component = rstack_components.build_component_manifest("0.63.0", current)["components"]["flow"]
        self.assertEqual(component["entrypoint"], "flow")
        for platform in rstack_components.PLATFORMS:
            selected = component["platforms"][platform]
            self.assertEqual(
                [asset["name"].split("-v")[0] for asset in selected["assets"]],
                ["flow", "flow-host", "flow-runtime"],
            )
            self.assertTrue(selected["capabilities"]["runtime"])
        with self.assertRaisesRegex(ValueError, "incomplete flow"):
            rstack_components.build_component_manifest("0.63.0", [
                row for row in current if row["name"] != "flow-host-v0.63.0-linux-amd64"
            ])
        with self.assertRaisesRegex(ValueError, "incomplete flow"):
            rstack_components.build_component_manifest("0.63.0", [
                row for row in current
                if not (row["name"].startswith("flow-") and row["name"].endswith("-linux-arm64"))
            ])

    def test_compact_is_installable_on_linux_amd64_from_its_first_release(self) -> None:
        before = rstack_components.build_component_manifest("0.60.0", payloads("0.60.0"))
        self.assertNotIn("compact", before["components"])
        document = rstack_components.build_component_manifest("0.61.0", payloads("0.61.0"))
        self.assertEqual(set(before["components"]) | {"compact"}, set(document["components"]))
        compact = document["components"]["compact"]
        self.assertEqual("registry-compact", compact["entrypoint"])
        self.assertEqual({"linux-amd64"}, set(compact["platforms"]))
        supported = compact["platforms"]["linux-amd64"]
        self.assertEqual(
            ["registry-compact-v0.61.0-linux-amd64"],
            [asset["name"] for asset in supported["assets"]],
        )
        self.assertEqual({"tooling": True, "runtime": True}, supported["capabilities"])

    def test_the_previous_rstack_accepts_every_binary_of_this_release(self) -> None:
        # An installed rstack refuses the whole manifest over one binary that no
        # component covers, and then cannot update. It accepts a component name
        # it does not know. A name may join this set only once a release whose
        # rstack exempts it is out. rstack v0.60.0 exempts this one.
        exempt_in_the_previous_release = {"registry-language-server"}
        version = tomllib.loads(
            (Path(__file__).resolve().parents[2] / "Cargo.toml").read_text(encoding="utf-8")
        )["workspace"]["package"]["version"]
        current = payloads(version)
        document = rstack_components.build_component_manifest(version, current)
        covered = {asset["name"] for asset in document["launcher"].values()} | {
            asset["name"]
            for component in document["components"].values()
            for platform in component["platforms"].values()
            for asset in platform["assets"]
        }
        refused = {
            payload["name"]
            for payload in current
            if payload["kind"] == "binary"
            and payload["name"] not in covered
            and rstack_components._binary_name(payload["name"], f"v{version}")[0]
            not in exempt_in_the_previous_release
        }
        self.assertEqual(set(), refused)

    def test_session_is_a_distribution_only_binary_when_it_joins_the_release(self) -> None:
        with mock.patch.object(release_candidate.release_roster, "SESSION_FIRST_RELEASE", (0, 51, 0)):
            current = payloads("0.51.0")
        self.assertIn(
            "registry-session-v0.51.0-linux-amd64",
            {payload["name"] for payload in current},
        )
        document = rstack_components.build_component_manifest("0.51.0", current)
        self.assertNotIn("session", document["components"])

    def test_session_is_installable_on_all_supported_platforms_from_v0_55(self) -> None:
        for version in ("0.51.0", "0.54.0"):
            with self.subTest(version=version):
                document = rstack_components.build_component_manifest(version, payloads(version))
                self.assertNotIn("session", document["components"])

        document = rstack_components.build_component_manifest("0.55.0", payloads("0.55.0"))
        self.assertIn("session", document["components"])
        session = document["components"]["session"]
        self.assertEqual(session["entrypoint"], "registry-session")
        self.assertEqual(set(session["platforms"]), set(rstack_components.PLATFORMS))
        for platform, supported in session["platforms"].items():
            with self.subTest(platform=platform):
                suffix = ".tar.gz" if platform == "macos-arm64" else ""
                self.assertEqual(
                    [asset["name"] for asset in supported["assets"]],
                    [f"registry-session-v0.55.0-{platform}{suffix}"],
                )
                self.assertTrue(supported["capabilities"]["runtime"])

    def test_evidence_oid4vp_joins_evidence_component_from_v0_56_1(self) -> None:
        self.assertEqual(
            release_candidate.release_roster.EVIDENCE_OID4VP_FIRST_RELEASE,
            rstack_components.OPTIONAL_BINARY_FIRST_RELEASE["evidence-oid4vp"],
        )
        for version in ("0.52.0", "0.56.0"):
            previous = rstack_components.build_component_manifest(version, payloads(version))
            for platform, supported in previous["components"]["evidence"]["platforms"].items():
                with self.subTest(version=version, platform=platform):
                    self.assertEqual(
                        {"tooling": True, "runtime": True, "evidence-oid4vci": True},
                        supported["capabilities"],
                    )
                    self.assertNotIn("evidence-oid4vp", supported["capabilities"])
                    self.assertFalse(
                        any(asset["name"].startswith("evidence-oid4vp-") for asset in supported["assets"])
                    )
        with self.assertRaisesRegex(ValueError, "unclassified"):
            rstack_components.build_component_manifest(
                "0.56.0",
                payloads("0.56.0")
                + [
                    {
                        "name": "evidence-oid4vp-v0.56.0-linux-amd64",
                        "kind": "binary",
                        "size": 17,
                        "sha256": "a" * 64,
                    }
                ],
            )
        current = rstack_components.build_component_manifest("0.56.1", payloads("0.56.1"))
        for platform, supported in current["components"]["evidence"]["platforms"].items():
            with self.subTest(version="0.56.1", platform=platform):
                suffix = ".tar.gz" if platform == "macos-arm64" else ""
                self.assertEqual(
                    {
                        "tooling": True,
                        "runtime": True,
                        "evidence-oid4vci": True,
                        "evidence-oid4vp": True,
                    },
                    supported["capabilities"],
                )
                self.assertIn(
                    f"evidence-oid4vp-v0.56.1-{platform}{suffix}",
                    [asset["name"] for asset in supported["assets"]],
                )

    def test_document_store_is_installable_from_its_first_release(self) -> None:
        roster = release_candidate.release_roster
        with mock.patch.object(roster, "DOCUMENTS_FIRST_RELEASE", None):
            held = {
                version: rstack_components.build_component_manifest(version, payloads(version))
                for version in ("0.56.0", "0.57.0")
            }
        self.assertNotIn("documents", held["0.57.0"]["components"])
        with mock.patch.object(roster, "DOCUMENTS_FIRST_RELEASE", (0, 57, 0)):
            # An earlier release keeps its component model unchanged.
            self.assertEqual(
                held["0.56.0"],
                rstack_components.build_component_manifest("0.56.0", payloads("0.56.0")),
            )
            document = rstack_components.build_component_manifest("0.57.0", payloads("0.57.0"))
        self.assertEqual(
            set(held["0.57.0"]["components"]) | {"documents"}, set(document["components"])
        )
        documents = document["components"]["documents"]
        self.assertEqual("documentsctl", documents["entrypoint"])
        self.assertEqual(set(rstack_components.PLATFORMS), set(documents["platforms"]))
        for platform, supported in documents["platforms"].items():
            with self.subTest(platform=platform):
                suffix = ".tar.gz" if platform == "macos-arm64" else ""
                self.assertEqual(
                    [
                        f"documentsctl-v0.57.0-{platform}{suffix}",
                        f"documents-v0.57.0-{platform}{suffix}",
                    ],
                    [asset["name"] for asset in supported["assets"]],
                )
                self.assertEqual({"tooling": True, "runtime": True}, supported["capabilities"])
        # A partial Document Store roster fails closed.
        without_runtime = [
            payload
            for payload in payloads_at_first_release()
            if payload["name"] != "documents-v0.57.0-linux-arm64"
        ]
        with self.assertRaisesRegex(ValueError, "incomplete documents baseline on linux-arm64"):
            rstack_components.build_component_manifest("0.57.0", without_runtime)

    def test_sample_release_manifest_uses_the_workspace_inventory(self) -> None:
        root = Path(__file__).resolve().parents[2]
        version = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))[
            "workspace"]["package"]["version"]
        document = rstack_release_manifest.sample_release_manifest(version)
        inventory = release_candidate._release_payload_inventory(version)
        self.assertEqual(
            {(row["name"], row["kind"]) for row in document["payloads"]},
            set(inventory.items()),
        )
        self.assertEqual(document["components"]["release"], f"v{version}")
        # crates/registry-rstack/tests/release_manifest.rs parses this output
        # with the rstack validator and selects every component.

    def test_rstack_validator_exempts_the_same_distribution_only_binaries(self) -> None:
        model = (
            Path(__file__).resolve().parents[2] / "crates/registry-rstack/src/model.rs"
        ).read_text(encoding="utf-8")
        declaration = re.search(
            r"const DISTRIBUTION_ONLY_BINARIES: \[&str; \d+\] = \[([^\]]*)\];",
            model,
        )
        self.assertIsNotNone(declaration, "rstack declares no distribution-only binaries")
        self.assertEqual(
            set(rstack_components.DISTRIBUTION_ONLY_BINARIES),
            set(re.findall(r'"([^"]+)"', declaration.group(1))),
        )

    def test_rstack_knows_every_installable_product(self) -> None:
        cli = (
            Path(__file__).resolve().parents[2] / "crates/registry-rstack/src/cli.rs"
        ).read_text(encoding="utf-8")
        declaration = re.search(
            r"const PRODUCTS: \[&str; \d+\] = \[([^\]]*)\];",
            cli,
        )
        self.assertIsNotNone(declaration, "rstack declares no product list")
        self.assertEqual(
            set(rstack_components.PRODUCTS) - {"session", "compact", "coordinator"},
            set(re.findall(r'"([^"]+)"', declaration.group(1))),
        )

    def test_candidate_schemas_admit_every_component_name(self) -> None:
        schemas = Path(__file__).resolve().parent.parent / "schemas"
        for schema_name in ("release-candidate-v2.schema.json", "release-candidate-v3.schema.json"):
            with self.subTest(schema=schema_name):
                schema = json.loads((schemas / schema_name).read_text(encoding="utf-8"))
                self.assertEqual(
                    set(rstack_components.PRODUCTS) | set(rstack_components.PREVIOUS_PRODUCTS),
                    set(component_name_enum(schema)),
                )

    def test_plain_macos_binary_is_limited_to_registry_manifest(self) -> None:
        self.assertEqual(
            ("registry-manifest", "macos-arm64"),
            rstack_components._binary_name(
                "registry-manifest-v0.44.0-macos-arm64", "v0.44.0"
            ),
        )
        with self.assertRaisesRegex(ValueError, "unclassified"):
            rstack_components._binary_name("breg-v0.44.0-macos-arm64", "v0.44.0")

    def test_asset_references_retain_size_and_digest(self) -> None:
        document = rstack_components.build_component_manifest("0.44.0", payloads("0.44.0"))
        asset = document["components"]["breg"]["platforms"]["linux-amd64"]["assets"][0]
        self.assertEqual(asset["size"], 17)
        self.assertEqual(asset["sha256"], "a" * 64)
        self.assertTrue(asset["name"].endswith("-v0.44.0-linux-amd64"))

    def test_unclassified_or_incomplete_binary_roster_fails_closed(self) -> None:
        actual = payloads("0.44.0")
        with self.assertRaisesRegex(ValueError, "unclassified"):
            rstack_components.build_component_manifest(
                "0.44.0", actual + [{"name": "mystery-v0.44.0-linux-amd64", "kind": "binary", "size": 5, "sha256": "b" * 64}]
            )
        without_ctl = [item for item in actual if item["name"] != "bregctl-v0.44.0-linux-amd64"]
        with self.assertRaisesRegex(ValueError, "incomplete"):
            rstack_components.build_component_manifest("0.44.0", without_ctl)


if __name__ == "__main__":
    unittest.main()
