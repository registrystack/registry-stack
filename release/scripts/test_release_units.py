#!/usr/bin/env python3
from __future__ import annotations

import importlib.util
import json
import tempfile
from pathlib import Path
from unittest import TestCase, main, mock


SCRIPT = Path(__file__).with_name("release_units.py")


def load_module():
    spec = importlib.util.spec_from_file_location("release_units", SCRIPT)
    if spec is None or spec.loader is None:
        raise ImportError(f"could not load module spec from {SCRIPT}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ReleaseUnitsTest(TestCase):
    def setUp(self) -> None:
        self.module = load_module()

    def test_registry_maps_every_approved_release_unit(self) -> None:
        registry = self.module.load_registry()
        self.assertEqual(
            {
                "adapter",
                "breg-casework-evidence",
                "breg-mcp",
                "breg-review",
                "confirmation",
                "registry-mcp",
                "clients",
                "compact",
                "coordinator",
                "discovery",
                "documents",
                "evidence-oid4vci",
                "evidence-oid4vp",
                "flow",
                "language-server",
                "manifest",
                "booking",
                "document-generation",
                "notifications",
                "messaging",
                "render",
                "scheduling",
                "session",
            },
            set(registry.names),
        )
        for old, new in (("scheduling", "booking"), ("messaging", "notifications"),
                         ("render", "document-generation"),
                         ("breg-mcp", "registry-mcp"), ("breg-review", "confirmation")):
            self.assertEqual("retired", registry.get(old).status)
            self.assertEqual("held", registry.get(new).status)
            for unit, version in ((old, "0.62.0"), (new, "0.63.0")):
                binary = registry.get(unit).members[0]
                self.assertEqual(unit, registry.artifact_owner(f"{binary}-v{version}-linux-amd64"))
        self.assertEqual("retired", registry.get("coordinator").status)
        self.assertEqual("coordinator", registry.artifact_owner("coordinator-v0.62.0-linux-amd64"))
        self.assertEqual("discovery", registry.require_pilot("discovery").name)
        for held in set(registry.names) - {"discovery"}:
            with self.subTest(unit=held):
                with self.assertRaisesRegex(
                    self.module.UnitRegistryError, "not enabled for the release pilot"
                ):
                    registry.require_pilot(held)

    def test_flow_unit_owns_each_native_payload(self):
        registry = self.module.load_registry()
        for binary in ("flow", "flow-host", "flow-runtime"):
            self.assertEqual("flow", registry.artifact_owner(f"{binary}-v0.64.0-linux-amd64"))

    def test_language_server_owns_only_its_standalone_artifacts(self) -> None:
        registry = self.module.load_registry()
        unit = registry.get("language-server")
        self.assertEqual(("registry-language-server",), unit.members)
        self.assertEqual(
            "language-server",
            registry.artifact_owner(
                "registry-language-server-v0.46.1-linux-amd64"
            ),
        )
        self.assertEqual(
            "language-server",
            registry.artifact_owner(
                "registry-language-server-v0.46.1-macos-arm64.tar.gz"
            ),
        )

    def test_compact_owns_only_its_linux_amd64_artifact(self) -> None:
        registry = self.module.load_registry()
        self.assertEqual(("registry-compact",), registry.get("compact").members)
        self.assertEqual(
            "compact", registry.artifact_owner("registry-compact-v0.61.0-linux-amd64")
        )

    def test_evidence_oid4vp_owns_only_its_native_platform_artifacts(self) -> None:
        registry = self.module.load_registry()
        unit = registry.get("evidence-oid4vp")
        self.assertEqual(("evidence-oid4vp",), unit.members)
        for name in (
            "evidence-oid4vp-v0.56.1-linux-amd64",
            "evidence-oid4vp-v0.56.1-linux-arm64",
            "evidence-oid4vp-v0.56.1-macos-arm64.tar.gz",
        ):
            with self.subTest(name=name):
                self.assertEqual("evidence-oid4vp", registry.artifact_owner(name))

    def test_session_owns_only_its_native_platform_artifacts(self) -> None:
        registry = self.module.load_registry()
        unit = registry.get("session")
        self.assertEqual(("registry-session",), unit.members)
        for name in (
            "registry-session-v0.51.0-linux-amd64",
            "registry-session-v0.51.0-linux-arm64",
            "registry-session-v0.51.0-macos-arm64.tar.gz",
        ):
            with self.subTest(name=name):
                self.assertEqual("session", registry.artifact_owner(name))

    def test_discovery_identity_and_candidate_roster_are_unit_scoped(self) -> None:
        self.assertEqual("v1.2.3", self.module.asset_tag("1.2.3"))
        self.assertEqual(
            "discovery/v1.2.3", self.module.release_tag("discovery", "1.2.3")
        )
        self.assertEqual(
            "registry-discovery-v1.2.3-candidate.tar.gz",
            self.module.candidate_bundle_name("discovery", "1.2.3"),
        )
        self.assertEqual(
            "registry-discovery-v1.2.3-release-manifest.json",
            self.module.public_manifest_name("discovery", "1.2.3"),
        )
        self.assertEqual(
            "registry-discovery-v1.2.3.sbom.spdx.json",
            self.module.sbom_name("discovery", "1.2.3"),
        )
        self.assertEqual(
            "registry-discovery-v1.2.3-security-evidence.tar.gz",
            self.module.security_evidence_name("discovery", "1.2.3"),
        )
        self.assertEqual(
            {
                "THIRD_PARTY_NOTICES": "notice",
                "discovery-install.sh": "installer",
                "discovery-v1.2.3-install.sh": "installer",
                "discovery-v1.2.3-linux-amd64": "binary",
                "discoveryctl-v1.2.3-linux-amd64": "binary",
                "registry-discovery-v1.2.3-security-evidence.tar.gz": "security-evidence",
                "registry-discovery-v1.2.3.sbom.spdx.json": "sbom",
            },
            self.module.payload_inventory("discovery", "1.2.3"),
        )
        self.assertEqual({"discovery"}, self.module.image_names("discovery"))

    def test_registry_parser_is_closed_and_rejects_duplicate_members(self) -> None:
        registry = json.loads(self.module.REGISTRY_PATH.read_text(encoding="utf-8"))
        discovery = registry["units"]["discovery"]
        discovery["unknown"] = True
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "units.yaml"
            path.write_text(json.dumps(registry), encoding="utf-8")
            with self.assertRaisesRegex(
                self.module.UnitRegistryError, "must contain exactly"
            ):
                self.module.load_registry(path)

        del discovery["unknown"]
        discovery["members"].append(discovery["members"][0])
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "units.yaml"
            path.write_text(json.dumps(registry), encoding="utf-8")
            with self.assertRaisesRegex(
                self.module.UnitRegistryError, "must not contain duplicates"
            ):
                self.module.load_registry(path)

    def test_unknown_unit_and_noncanonical_version_are_refused(self) -> None:
        with self.assertRaisesRegex(self.module.UnitRegistryError, "unknown release unit"):
            self.module.release_tag("unknown", "1.2.3")
        for version in ("v1.2.3", "01.2.3", "1.2", "1.2.3-dev"):
            with self.subTest(version=version):
                with self.assertRaisesRegex(
                    self.module.UnitRegistryError, "canonical semantic version"
                ):
                    self.module.asset_tag(version)

    def test_current_stack_payloads_have_one_declared_owner(self) -> None:
        candidate_script = SCRIPT.with_name("release_candidate.py")
        spec = importlib.util.spec_from_file_location(
            "release_candidate_for_unit_ownership", candidate_script
        )
        if spec is None or spec.loader is None:
            raise ImportError(f"could not load module spec from {candidate_script}")
        candidate = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(candidate)
        registry = self.module.load_registry()
        for name in candidate._release_payload_inventory("0.45.0"):
            with self.subTest(name=name):
                self.assertIn(
                    registry.artifact_owner(name),
                    set(registry.names) | {"distribution"},
                )
        for name in candidate._release_payload_inventory("0.46.0"):
            with self.subTest(name=name):
                self.assertIn(
                    registry.artifact_owner(name),
                    set(registry.names) | {"distribution"},
                )
        for name in (
            "adapter-v0.46.0-linux-amd64",
            "adapterctl-v0.46.0-macos-arm64.tar.gz",
            "adapter-v0.46.0-install.sh",
            "adapter-install.sh",
        ):
            with self.subTest(name=name):
                self.assertEqual("adapter", registry.artifact_owner(name))
        with mock.patch.object(candidate.release_roster, "DOCUMENTS_FIRST_RELEASE", (0, 57, 0)):
            first = candidate._release_payload_inventory("0.57.0")
        documents = [name for name in first if name.startswith("documents")]
        self.assertEqual(8, len(documents))
        for name in first:
            with self.subTest(name=name):
                self.assertIn(
                    registry.artifact_owner(name),
                    set(registry.names) | {"distribution"},
                )
        for name in documents:
            with self.subTest(name=name):
                self.assertEqual("documents", registry.artifact_owner(name))
        self.assertEqual("clients", registry.artifact_owner("registrystack-client-0.45.0.tgz"))
        self.assertEqual("clients", registry.artifact_owner("registrystack-client-0.49.0.tgz"))
        self.assertEqual("clients", registry.artifact_owner("registrystack-client-node-0.49.0.tgz"))
        self.assertEqual("clients", registry.artifact_owner("registry_stack_client-0.45.0-cp311-abi3-manylinux.whl"))
        self.assertEqual("distribution", registry.artifact_owner("registry-docs-v0.45.0.tar.gz"))
        self.assertEqual("distribution", registry.artifact_owner("rstack-v0.45.0-linux-amd64"))
        self.assertEqual("distribution", registry.artifact_owner("rstack-install.sh"))
        self.assertEqual(
            ("docs", "rstack"),
            registry.distribution_members,
        )


if __name__ == "__main__":
    main()
