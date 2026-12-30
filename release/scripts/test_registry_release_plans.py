#!/usr/bin/env python3
from __future__ import annotations

from unittest.mock import patch as roster_patch

import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from importlib.machinery import SourceFileLoader
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[2]
TOOL = ROOT / "release/scripts/registry-release"
CROSSWALK_REF = "1" * 40


def _load_registry_release():
    module_name = "registry_release_module_for_plans_test"
    loader = SourceFileLoader(module_name, str(TOOL))
    spec = importlib.util.spec_from_loader(module_name, loader)
    if spec is None:
        raise ImportError(f"could not load module spec from {TOOL}")
    module = importlib.util.module_from_spec(spec)
    sys.path.insert(0, str(TOOL.parent))
    try:
        loader.exec_module(module)
    finally:
        sys.path.pop(0)
    return module


# Read from the production module so this fixture's release thresholds cannot
# drift from registry-release's own values.
REGISTRY_RELEASE = _load_registry_release()
CASEWORK_RELEASE_MINIMUM_VERSION = (
    REGISTRY_RELEASE.CASEWORK_RELEASE_MINIMUM_VERSION
)
SCHEDULING_RELEASE_MINIMUM_VERSION = (
    REGISTRY_RELEASE.SCHEDULING_RELEASE_MINIMUM_VERSION
)
SCHEDULINGCTL_RELEASE_MINIMUM_VERSION = (
    REGISTRY_RELEASE.SCHEDULINGCTL_RELEASE_MINIMUM_VERSION
)
MINT_RETIREMENT_VERSION = REGISTRY_RELEASE.release_candidate.MINT_RETIREMENT_VERSION
FIXTURE_IDENTIFIER_CATALOG = {
    "version": 1,
    "entries": [{"status": "active"}],
}
FIXTURE_IDENTIFIER_CATALOG_SHA256 = hashlib.sha256(
    (json.dumps(FIXTURE_IDENTIFIER_CATALOG, indent=2) + "\n").encode()
).hexdigest()
RELAY_V2_ARTIFACT_INVENTORY = (
    "evidence",
    "evidence-client-node",
    "evidence-client-python",
    "evidence-oid4vci",
    "evidencectl",
    "evidencectl-installer",
    "mint",
    "registry-docs",
    "registry-manifest",
    "relay",
    "relay-installer",
    "relayctl",
)
RELAY_CLIENT_PACKAGE_MINIMUM_VERSION = (0, 19, 1)
DISCOVERY_CLIENT_PACKAGE_MINIMUM_VERSION = (0, 23, 0)
DISCOVERY_RUNTIME_MINIMUM_VERSION = (0, 24, 0)
BREG_RELEASE_MINIMUM_VERSION = (0, 26, 0)
UNIFIED_CLIENT_PACKAGE_MINIMUM_VERSION = (0, 26, 1)


def run(
    *args: str,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(TOOL), *args],
        cwd=cwd or ROOT,
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )


def write(path: Path, body: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8")


def write_yaml(path: Path, data: object) -> None:
    write(path, yaml.safe_dump(data, sort_keys=False))


def write_json(path: Path, data: object) -> None:
    write(path, json.dumps(data, indent=2) + "\n")


def binding_loader(version: str, expected_version: str | None = None) -> str:
    expected_version = version if expected_version is None else expected_version
    return (
        f"if (bindingPackageVersion !== '{version}' && "
        "process.env.NAPI_RS_ENFORCE_VERSION_CHECK && "
        "process.env.NAPI_RS_ENFORCE_VERSION_CHECK !== '0') {\n"
        "  throw new Error(`Native binding package version mismatch, "
        f"expected {expected_version} but got ${{bindingPackageVersion}}. "
        "You can reinstall dependencies to fix this issue.`)\n"
        "}\n"
    )


def git(repo: Path, *args: str) -> str:
    result = subprocess.run(
        ["git", *args], cwd=repo, text=True, capture_output=True, check=False
    )
    if result.returncode != 0:
        raise AssertionError(result.stderr)
    return result.stdout.strip()


def manifest(version: str, release_id: str, source_ref: str, status: str) -> dict:
    version_tuple = tuple(int(part) for part in version.split("."))
    inventory = tuple(
        artifact
        for artifact in RELAY_V2_ARTIFACT_INVENTORY
        if artifact != "relay-installer" or version_tuple >= (0, 19, 1)
    )
    if version_tuple >= UNIFIED_CLIENT_PACKAGE_MINIMUM_VERSION:
        inventory = tuple(
            item
            for item in inventory
            if item not in {"evidence-client-node", "evidence-client-python"}
        )
        inventory += ("registry-client-node", "registry-client-python")
    else:
        if version_tuple >= RELAY_CLIENT_PACKAGE_MINIMUM_VERSION:
            inventory += ("relay-client-node", "relay-client-python")
        if version_tuple >= DISCOVERY_CLIENT_PACKAGE_MINIMUM_VERSION:
            inventory += ("discovery-client-node", "discovery-client-python")
    if version_tuple >= DISCOVERY_RUNTIME_MINIMUM_VERSION:
        inventory += ("discovery",)
    if REGISTRY_RELEASE.release_roster.discoveryctl_in_release(version_tuple):
        inventory += ("discoveryctl",)
    if version_tuple >= BREG_RELEASE_MINIMUM_VERSION:
        inventory += (
            "breg",
            "bregctl",
            "breg-installer",
        )
    if version_tuple >= MINT_RETIREMENT_VERSION:
        inventory = tuple(name for name in inventory if name != "mint")
    if version_tuple >= CASEWORK_RELEASE_MINIMUM_VERSION:
        inventory += (
            "casework",
            "caseworkctl",
            "casework-installer",
        )
    if version_tuple >= SCHEDULING_RELEASE_MINIMUM_VERSION:
        inventory += ("scheduling",)
    if version_tuple >= SCHEDULINGCTL_RELEASE_MINIMUM_VERSION:
        inventory += ("schedulingctl",)
    if REGISTRY_RELEASE.release_roster.breg_services_in_release(version_tuple):
        inventory += ("breg-mcp", "breg-review")
    if REGISTRY_RELEASE.release_roster.messaging_in_release(version_tuple):
        inventory += ("messaging", "messagingctl")
    if REGISTRY_RELEASE.release_roster.render_in_release(version_tuple):
        inventory += ("registry-render",)
    if REGISTRY_RELEASE.release_roster.coordinator_binaries_in_release(version_tuple):
        inventory += ("coordinator", "coordinatorctl")
    if REGISTRY_RELEASE.release_roster.adapter_in_release(version_tuple):
        inventory += ("adapter", "adapterctl")
    if version_tuple >= (0, 63, 0):
        inventory += ("flow", "flow-host", "flow-runtime")
    if REGISTRY_RELEASE.release_roster.documents_in_release(version_tuple):
        inventory += ("documents", "documentsctl")
    if REGISTRY_RELEASE.release_roster.rstack_in_release(version_tuple):
        inventory += ("rstack", "rstack-installer")
    if REGISTRY_RELEASE.release_roster.language_server_in_release(version_tuple):
        inventory += ("registry-language-server",)
    if REGISTRY_RELEASE.release_roster.session_in_release(version_tuple):
        inventory += ("registry-session",)
    if REGISTRY_RELEASE.release_roster.evidence_oid4vp_in_release(version_tuple):
        inventory += ("evidence-oid4vp",)
    if REGISTRY_RELEASE.release_roster.compact_in_release(version_tuple):
        inventory += ("registry-compact",)
    if REGISTRY_RELEASE.release_roster.scheduling_installer_in_release(version_tuple):
        inventory += ("scheduling-installer",)
    if version_tuple >= (0, 39, 0):
        inventory = tuple(name for name in inventory if not name.startswith("relay"))
    inventory += tuple(
        f"{name}-installer"
        for name in REGISTRY_RELEASE.release_roster.additional_installers(version_tuple)
    )
    if version_tuple >= REGISTRY_RELEASE.release_roster.PRODUCT_NAMES_FIRST_RELEASE:
        inventory = tuple(
            "booking-installer" if name == "scheduling-installer"
            else REGISTRY_RELEASE.release_roster.release_name(version_tuple, name)
            for name in inventory
        )
    data = {
        "stack": {
            "release": release_id,
            "version": version,
            "source_repo": "registrystack/registry-stack",
            "source_ref": source_ref,
            "source_tag": f"v{version}",
            "status": status,
        },
        "artifacts": {name: version for name in inventory},
        "external": {
            "crosswalk": {
                "repo": "PublicSchema/crosswalk",
                "ref": CROSSWALK_REF,
                "status": "tested external input",
            }
        },
    }
    if version_tuple >= (0, 19, 1):
        data["identifier_catalog"] = {
            "path": "products/identifiers/generated/catalog.v1.json",
            "sha256": FIXTURE_IDENTIFIER_CATALOG_SHA256,
            "entry_count": len(FIXTURE_IDENTIFIER_CATALOG["entries"]),
        }
    return data


class FixtureRepo:
    def __init__(self, root: Path) -> None:
        self.root = root
        root.mkdir(parents=True)
        git(root, "init", "-b", "main")
        git(root, "config", "user.email", "release-test@example.invalid")
        git(root, "config", "user.name", "Release Test")
        write(root / "seed", "candidate\n")
        write_json(
            root / "products/identifiers/generated/catalog.v1.json",
            FIXTURE_IDENTIFIER_CATALOG,
        )
        git(root, "add", "seed", "products/identifiers/generated/catalog.v1.json")
        git(root, "commit", "-m", "candidate")
        self.candidate = git(root, "rev-parse", "HEAD")
        git(root, "tag", "v1.0.0")
        self._write_surfaces()
        git(root, "add", ".")
        git(root, "commit", "-m", "promote release metadata")
        self.promotion = git(root, "rev-parse", "HEAD")
        self.origin = root.parent / "origin.git"
        git(
            root.parent,
            "init",
            "--bare",
            "--initial-branch=main",
            str(self.origin),
        )
        git(root, "remote", "add", "origin", str(self.origin))
        git(root, "push", "--set-upstream", "origin", "main")
        git(root, "push", "origin", "refs/tags/v1.0.0")

    def _write_surfaces(self) -> None:
        root = self.root
        write_json(
            root / "products/identifiers/generated/catalog.v1.json",
            FIXTURE_IDENTIFIER_CATALOG,
        )
        write(
            root / "Cargo.toml",
            '''[workspace]
members = ["crates/registry-core", "crates/registry-evidence"]

[workspace.package]
version = "1.1.0"

[workspace.dependencies]
registry-core = { path = "crates/registry-core", version = "1.1.0" }
''',
        )
        write(
            root / "Cargo.lock",
            '''version = 4

[[package]]
name = "registry-core"
version = "1.1.0"

[[package]]
name = "registry-evidence"
version = "1.1.0"

''',
        )
        packages = ""
        for name in ("registry-flow", "registry-flow-host"):
            package = f'[package]\nname = "{name}"\nversion = "1.1.0"\n'
            write(root / "crates" / name / "Cargo.toml", package)
            packages += package.replace("[package]", "[[package]]")
        write(root / "crates/registry-flow/Cargo.lock", packages)
        write_yaml(
            root / "release/manifests/registry-stack-beta-7.yaml",
            manifest("1.0.0", "beta-7", self.candidate, "released"),
        )
        write_yaml(
            root / "release/manifests/registry-stack-beta-9.yaml",
            manifest("1.1.0", "beta-9", self.candidate, "release-candidate"),
        )
        docsets = {
            "current": "latest",
            "docsets": [
                {
                    "id": "latest",
                    "status": "current",
                    "availability": "unreleased",
                    "products": {
                        "registry-stack": {
                            "version": "main source (unreleased)",
                            "ref": "HEAD",
                        }
                    },
                },
                {
                    "id": "v1.1.0",
                    "label": "v1.1.0",
                    "path": "/v/1.1.0/",
                    "status": "archived",
                    "availability": "candidate",
                    "source": "registry-stack-v1.1.0",
                    "products": {
                        "registry-stack": {
                            "version": "v1.1.0",
                            "ref": self.candidate,
                        },
                        "registry-platform": {
                            "version": "v1.1.0",
                            "ref": self.candidate,
                        },
                        "registry-manifest": {
                            "version": "v1.1.0",
                            "ref": self.candidate,
                        },
                        "registry-evidence": {
                            "version": "v1.1.0",
                            "ref": self.candidate,
                        },
                        "registry-relay-v2": {
                            "version": "main source (unreleased)",
                            "ref": self.candidate,
                        },
                        "crosswalk": {
                            "version": "crosswalk-core-v0.2.0",
                            "ref": CROSSWALK_REF,
                        },
                    },
                },
                {
                    "id": "v1.0.0",
                    "label": "v1.0.0",
                    "path": "/v/1.0.0/",
                    "status": "archived",
                    "availability": "released",
                    "source": "registry-stack-v1.0.0",
                    "products": {
                        "registry-stack": {
                            "version": "v1.0.0",
                            "ref": self.candidate,
                        },
                        "crosswalk": {
                            "version": "crosswalk-core-v0.2.0",
                            "ref": CROSSWALK_REF,
                        },
                    },
                },
            ],
        }
        data = root / "docs/site/src/data"
        write_yaml(
            data / "docset-release-artifacts.yaml",
            {
                "applies_from": "v0.43.0",
                "products": {
                    "registry-stack": "registry-docs",
                    "registry-platform": "registry-docs",
                    "registry-manifest": "registry-manifest",
                    "registry-evidence": "evidence",
                    "registry-relay-v2": "relay",
                    "registry-coordinator": "coordinator",
                },
            },
        )
        write_yaml(data / "docsets.yaml", docsets)
        write_json(data / "generated/docsets.json", docsets)
        write_yaml(
            data / "archive-lock.yaml",
            {
                "schema_version": "registry-docs.archive-lock.v1",
                "archives": {
                    "v1.1.0": {
                        "bundle_sha256": "a" * 64,
                        "root_tree_sha256": "b" * 64,
                        "version_tree_sha256": "c" * 64,
                    }
                },
            },
        )
        write_yaml(
            data / "repo-docs.yaml",
            {
                "repos": {
                    "registry-core": {
                        "ref": "HEAD",
                        "version": "main source (unreleased)",
                    },
                    "registry-relay-v2": {
                        "ref": "HEAD",
                        "version": "main source (unreleased)",
                        "docs": [
                            {"src": "products/relay-v2/CONCEPT.md"},
                        ],
                    }
                }
            },
        )
        candidate_url = (
            "https://github.com/registrystack/registry-stack/blob/"
            f"{self.candidate}/crates/registry-core/src/lib.rs#L10"
        )
        contracts = [
            {
                "id": "registry-core",
                "source_of_truth": {"url": candidate_url},
                "consumer_note": f"arbitrary occurrence {self.candidate} is not a ref field",
            },
            {
                "id": "external",
                "source_of_truth": {
                    "url": f"https://example.invalid/{self.candidate}/contract"
                },
            },
        ]
        standards = [
            {
                "id": "example",
                "evidence_docs": [
                    {
                        "url": candidate_url.replace(
                            "crates/registry-core/src/lib.rs#L10",
                            f"docs/standard.md?candidate={self.candidate}&plain=1#L4-L7",
                        )
                    },
                    {"url": "https://www.example.invalid/standard"},
                ],
            }
        ]
        write_yaml(data / "contracts.yaml", contracts)
        write_json(data / "generated/contracts.json", contracts)
        write_yaml(data / "standards.yaml", standards)
        write_json(data / "generated/standards.json", standards)
        write(
            root / "docs/site/scripts/release-identity.test.mjs",
            "const version = 'v1.1.0'; const train = 'beta-9';\n",
        )
        write(
            root / "docs/site/src/content/docs/changelog.mdx",
            "---\ntitle: Changelog\n---\n\n## v1.1.0 beta-9\n",
        )
        for relative_root, name in (
            (
                "crates/registry-discovery-client-node",
                "@registrystack/discovery-client",
            ),
            (
                "crates/registry-evidence-client-node",
                "@registrystack/evidence-client",
            ),
            (
                "crates/registry-relay-client-node",
                "@registrystack/relay-client",
            ),
            (
                "crates/registry-breg-client-node",
                "@registrystack/breg-client-native",
            ),
            (
                "crates/registry-casework-client-node",
                "@registrystack/casework-client-native",
            ),
            (
                "crates/registry-notifications-client-node",
                "@registrystack/notifications-client-native",
            ),
            (
                "crates/registry-booking-client-node",
                "@registrystack/booking-client-native",
            ),
        ):
            client_root = self.root / relative_root
            write_json(
                client_root / "package.json",
                {"name": name, "version": "1.1.0"},
            )
            write_json(
                client_root / "package-lock.json",
                {
                    "name": name,
                    "version": "1.1.0",
                    "lockfileVersion": 3,
                    "packages": {"": {"name": name, "version": "1.1.0"}},
                },
            )
            for platform in (
                "darwin-arm64",
                "linux-arm64-gnu",
                "linux-x64-gnu",
            ):
                write_json(
                    client_root / "npm" / platform / "package.json",
                    {
                        "name": f"{name}-{platform}",
                        "version": "1.1.0",
                    },
                )
            write(
                client_root / "index.js",
                binding_loader("1.1.0"),
            )
        web_client = self.root / "clients/typescript"
        web_identity = {"name": "@registrystack/client", "version": "1.1.0"}
        write_json(web_client / "package.json", web_identity)
        write_json(
            web_client / "package-lock.json",
            {"version": "1.1.0", "lockfileVersion": 3, "packages": {"": web_identity}},
        )
        unified_node = self.root / "crates/registry-stack-client-node"
        write_json(
            unified_node / "package.json",
            {"name": "@registrystack/client-node", "version": "1.1.0"},
        )
        write_json(
            unified_node / "package-lock.json",
            {
                "name": "@registrystack/client-node",
                "version": "1.1.0",
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "@registrystack/client-node", "version": "1.1.0"}
                },
            },
        )
        write(unified_node / "native.js", "const PACKAGE_VERSION = '1.1.0';\n")
        for platform in ("darwin-arm64", "linux-arm64-gnu", "linux-x64-gnu"):
            write_json(
                unified_node / "npm" / platform / "package.json",
                {
                    "name": f"@registrystack/client-node-{platform}",
                    "version": "1.1.0",
                },
            )
        for relative_root, name, dependency in (
            (
                "crates/registry-discovery-client-py",
                "registry-discovery-client",
                "discovery-client-sdk",
            ),
            (
                "crates/registry-evidence-client-py",
                "registry-evidence-client",
                "evidence-client-sdk",
            ),
            (
                "crates/registry-relay-client-py",
                "registry-relay-client",
                "relay-client-sdk",
            ),
            (
                "crates/registry-breg-client-py",
                "registry-breg-client-native",
                "breg-client-sdk",
            ),
            (
                "crates/registry-casework-client-py",
                "registry-casework-client-native",
                "casework-client-sdk",
            ),
            (
                "crates/registry-notifications-client-py",
                "registry-notifications-client-native",
                "notifications-client-sdk",
            ),
            (
                "crates/registry-booking-client-py",
                "registry-booking-client-native",
                "booking-client-sdk",
            ),
        ):
            client_root = self.root / relative_root
            write(
                client_root / "pyproject.toml",
                f'''[project]
name = "{name}"
version = "1.1.0"
''',
            )
            write(
                client_root / "Cargo.toml",
                f'''[package]
name = "{name}-py"
version.workspace = true

[dependencies]
{dependency} = {{ package = "{name}", path = "../{name}", version = "1.1.0" }}
''',
            )
        write(
            self.root / "crates/registry-stack-client-py/pyproject.toml",
            '''[project]
name = "registry-stack-client"
version = "1.1.0"
''',
        )
        write(
            self.root
            / "crates/registry-stack-client-py/python/registry_client/__init__.py",
            '__version__ = "1.1.0"\n',
        )
        for relative in (
            "products/evidence/fuzz/Cargo.lock",
            "products/manifest/fuzz/Cargo.lock",
            "products/platform/fuzz/Cargo.lock",
        ):
            write(
                self.root / relative,
                '''version = 4

[[package]]
name = "registry-core"
version = "1.1.0"
''',
            )
        write_json(
            root / "crates/registry-stack-client/compatibility.json",
            {
                "namespaces": {
                    "discovery": {
                        "testedServerBaseline": "1.1.0",
                        "compatibleServerPatchLine": "1.1.x",
                    }
                }
            },
        )
        write(
            root / "products/manifest/CHANGELOG.md",
            "# Changelog\n\n## [1.1.0]\n\n- Ready.\n",
        )
        write(
            root / "products/platform/CHANGELOG.md",
            "# Changelog\n\n## [1.1.0]\n\n- Ready.\n",
        )
        write(
            root / "products/manifest/docs/release-notes.md",
            "# Release Notes\n\n## 1.1.0\n\n- Ready.\n",
        )
        write(
            root / "release/notes/v1.1.0.md",
            "# Registry Stack v1.1.0\n\n"
            f"The beta-9 release uses Crosswalk `{CROSSWALK_REF}`.\n",
        )
        write_json(
            root / "products/evidence/generated/registry-evidence.openapi.json",
            {
                "openapi": "3.1.0",
                "info": {"title": "Evidence", "version": "1.1.0"},
            },
        )

    def snapshot(self) -> dict[str, str]:
        return {
            str(path.relative_to(self.root)): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in self.root.rglob("*")
            if path.is_file() and ".git" not in path.parts
        }

    def git_read_state(self) -> dict[str, str | None]:
        fetch_head = Path(git(self.root, "rev-parse", "--git-path", "FETCH_HEAD"))
        if not fetch_head.is_absolute():
            fetch_head = self.root / fetch_head
        return {
            "refs": git(
                self.root,
                "for-each-ref",
                "--format=%(refname) %(objectname)",
            ),
            "fetch_head": (
                fetch_head.read_text(encoding="utf-8") if fetch_head.exists() else None
            ),
        }


class RegistryReleasePlanTest(unittest.TestCase):
    def test_fixture_inventory_preserves_published_mint_release(self) -> None:
        owner = _load_registry_release()
        for version, includes_mint in (
            ("0.30.0", True),
            ("0.30.1", True),
            ("0.31.0", False),
        ):
            with self.subTest(version=version):
                document = manifest(version, "beta-fixture", f"v{version}", "candidate")
                self.assertEqual(includes_mint, "mint" in document["artifacts"])
                self.assertEqual(
                    [],
                    owner.artifact_inventory_errors(version, document["artifacts"]),
                )

    def test_render_artifact_joins_only_the_v0_38_manifest_inventory(self) -> None:
        owner = _load_registry_release()
        historical = manifest("0.37.99", "beta-fixture", "v0.37.99", "candidate")
        current = manifest("0.38.0", "beta-fixture", "v0.38.0", "candidate")
        self.assertNotIn("registry-render", historical["artifacts"])
        self.assertIn("registry-render", current["artifacts"])
        self.assertNotIn("discoveryctl", historical["artifacts"])
        self.assertIn("discoveryctl", current["artifacts"])
        self.assertEqual(
            [],
            owner.artifact_inventory_errors("0.37.99", historical["artifacts"]),
        )
        self.assertEqual(
            [],
            owner.artifact_inventory_errors("0.38.0", current["artifacts"]),
        )

    def test_rstack_artifacts_join_only_the_v0_44_manifest_inventory(self) -> None:
        owner = _load_registry_release()
        historical = manifest("0.43.0", "beta-fixture", "v0.43.0", "candidate")
        current = manifest("0.44.0", "beta-fixture", "v0.44.0", "candidate")
        for name in ("rstack", "rstack-installer"):
            with self.subTest(name=name):
                self.assertNotIn(name, historical["artifacts"])
                self.assertIn(name, current["artifacts"])
        self.assertEqual(
            [],
            owner.artifact_inventory_errors("0.43.0", historical["artifacts"]),
        )
        self.assertEqual(
            [],
            owner.artifact_inventory_errors("0.44.0", current["artifacts"]),
        )

    def test_language_server_artifact_joins_only_the_v0_46_1_manifest_inventory(
        self,
    ) -> None:
        owner = _load_registry_release()
        historical = manifest("0.46.0", "beta-fixture", "v0.46.0", "candidate")
        current = manifest("0.46.1", "beta-fixture", "v0.46.1", "candidate")
        self.assertNotIn("registry-language-server", historical["artifacts"])
        self.assertEqual(
            "0.46.1", current["artifacts"]["registry-language-server"]
        )
        self.assertEqual(
            [],
            owner.artifact_inventory_errors("0.46.0", historical["artifacts"]),
        )
        self.assertEqual(
            [],
            owner.artifact_inventory_errors("0.46.1", current["artifacts"]),
        )

    @roster_patch("release_roster.COORDINATOR_FIRST_RELEASE", (0, 42, 0))
    def test_coordinator_artifacts_join_only_the_v0_42_manifest_inventory(self) -> None:
        owner = _load_registry_release()
        historical = manifest("0.40.0", "beta-fixture", "v0.40.0", "candidate")
        current = manifest("0.42.0", "beta-fixture", "v0.42.0", "candidate")
        for name in ("coordinator", "coordinatorctl"):
            with self.subTest(name=name):
                self.assertNotIn(name, historical["artifacts"])
                self.assertIn(name, current["artifacts"])
        self.assertEqual(
            [],
            owner.artifact_inventory_errors("0.40.0", historical["artifacts"]),
        )
        self.assertEqual(
            [],
            owner.artifact_inventory_errors("0.42.0", current["artifacts"]),
        )

    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.repo = FixtureRepo(Path(self.temporary.name) / "repo")

    def prepare(self, *extra: str) -> subprocess.CompletedProcess[str]:
        return run(
            "prepare",
            "--version",
            "1.1.0",
            "--release-id",
            "beta-9",
            "--repo",
            str(self.repo.root),
            *extra,
        )

    def test_prepare_requires_explicit_release_identity(self) -> None:
        cases = (
            (
                ("prepare", "--release-id", "beta-9", "--repo", str(self.repo.root)),
                "--version",
            ),
            (
                ("prepare", "--version", "1.1.0", "--repo", str(self.repo.root)),
                "--release-id",
            ),
        )
        for args, missing in cases:
            with self.subTest(missing=missing):
                result = run(*args)
                self.assertEqual(2, result.returncode)
                self.assertEqual("", result.stdout)
                self.assertIn(f"the following arguments are required: {missing}", result.stderr)

    def test_prepare_rejects_pre_v0_19_before_manifest_discovery(self) -> None:
        result = run(
            "prepare",
            "--version",
            "0.18.0",
            "--release-id",
            "historical",
            "--repo",
            str(self.repo.root),
        )

        self.assertEqual(1, result.returncode)
        self.assertIn(
            "pre-v0.19 releases are immutable historical evidence; use the "
            "corresponding v0.18.0 Git tag and archived assets",
            result.stderr,
        )

    @roster_patch("release_roster.COORDINATOR_FIRST_RELEASE", (0, 42, 0))
    def test_prepare_emits_stable_json_plan_without_mutating_repo(self) -> None:
        before = self.repo.snapshot()
        result = self.prepare()

        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual("", result.stderr)
        plan = json.loads(result.stdout)
        self.assertEqual(
            {
                "schema_version",
                "operation",
                "status",
                "requested",
                "previous",
                "selected",
                "checks",
                "changes",
            },
            set(plan),
        )
        self.assertEqual("registry-release.plan.v1", plan["schema_version"])
        self.assertEqual("prepare", plan["operation"])
        self.assertEqual("1.0.0", plan["previous"]["version"])
        self.assertEqual("beta-8", plan["previous"]["advisory_next_release_id"])
        self.assertEqual(
            {"version": "1.1.0", "release_id": "beta-9"}, plan["requested"]
        )
        self.assertEqual("ready", plan["status"])
        self.assertEqual(
            {
                "release-history",
                "release-identity",
                "immutable-release-tag",
                "workspace-versions",
                "client-package-versions",
                "excluded-fuzz-locks",
                "docsets",
                "docs-archive-lock",
                "active-release-identity-surfaces",
                "repo-docs",
                "release-documents",
                "openapi-versions",
            },
            {check["name"] for check in plan["checks"]},
        )
        self.assertTrue(all(check["status"] == "passed" for check in plan["checks"]))
        self.assertTrue(
            all(set(check) == {"name", "status", "detail"} for check in plan["checks"])
        )
        self.assertTrue(
            all(set(change) == {"path", "kind", "from", "to"} for change in plan["changes"])
        )
        self.assertIn(
            "docs/site/src/data/repo-docs.yaml",
            {change["path"] for change in plan["changes"]},
        )
        self.assertIn(
            "docs/site/src/data/docsets.yaml",
            {change["path"] for change in plan["changes"]},
        )
        self.assertNotIn(
            "docs/site/src/data/generated/docsets.json",
            {change["path"] for change in plan["changes"]},
        )
        for required_surface in (
            "crates/registry-flow/Cargo.toml",
            "crates/registry-flow-host/Cargo.toml",
            "crates/registry-flow/Cargo.lock",
            "crates/registry-discovery-client-node/package.json",
            "crates/registry-discovery-client-node/index.js",
            "crates/registry-discovery-client-py/pyproject.toml",
            "crates/registry-evidence-client-node/package.json",
            "crates/registry-evidence-client-node/index.js",
            "crates/registry-casework-client-node/package.json",
            "crates/registry-casework-client-node/index.js",
            "crates/registry-notifications-client-node/package.json",
            "crates/registry-notifications-client-node/index.js",
            "crates/registry-notifications-client-py/pyproject.toml",
            "crates/registry-booking-client-node/package.json",
            "crates/registry-booking-client-node/index.js",
            "crates/registry-booking-client-py/pyproject.toml",
            "crates/registry-breg-client-py/pyproject.toml",
            "products/evidence/fuzz/Cargo.lock",
            "products/manifest/fuzz/Cargo.lock",
            "products/platform/fuzz/Cargo.lock",
            "docs/site/src/data/archive-lock.yaml",
            "docs/site/src/data/repo-docs.yaml",
        ):
            self.assertIn(
                required_surface,
                {change["path"] for change in plan["changes"]},
            )
        keys = [(change["path"], change.get("pointer")) for change in plan["changes"]]
        self.assertEqual(len(keys), len(set(keys)))
        self.assertEqual(
            json.dumps(plan, indent=2, sort_keys=True) + "\n", result.stdout
        )
        repeated = self.prepare()
        self.assertEqual(0, repeated.returncode, repeated.stderr)
        self.assertEqual(result.stdout, repeated.stdout)
        self.assertEqual(before, self.repo.snapshot())

    def test_prepare_ignores_generated_docs_build_state(self) -> None:
        data_dir = self.repo.root / "docs/site/src/data"
        (data_dir / "generated/docsets.json").unlink()
        without_generated = self.prepare()
        self.assertEqual(0, without_generated.returncode, without_generated.stderr)

        write_json(data_dir / "generated/docsets.json", {"stale": "v1.1.0"})
        for relative in (
            "docs/site/src/data/generated/cli-reference.json",
            "docs/site/src/content/docs/reference/cli/index.mdx",
            "docs/site/src/content/docs/products/example/index.mdx",
        ):
            write(self.repo.root / relative, "v1.1.0 beta-9 generated output\n")
        with_generated = self.prepare()
        self.assertEqual(0, with_generated.returncode, with_generated.stderr)
        self.assertEqual(without_generated.stdout, with_generated.stdout)

    def test_flow_manifest_inventory_rejects_missing_and_premature_assets(self):
        for version in ("0.62.99", "0.63.0"):
            artifacts = manifest(version, "beta-fixture", f"v{version}", "candidate")["artifacts"]
            self.assertEqual([], REGISTRY_RELEASE.artifact_inventory_errors(version, artifacts))
            for name in ("flow", "flow-host", "flow-runtime"):
                changed = dict(artifacts)
                if version == "0.63.0":
                    del changed[name]
                else:
                    changed[name] = version
                self.assertIn(name, " ".join(REGISTRY_RELEASE.artifact_inventory_errors(version, changed)))

    def test_flow_workspace_rejects_stale_package_or_lock(self):
        for relative in ("registry-flow/Cargo.toml", "registry-flow-host/Cargo.toml", "registry-flow/Cargo.lock"):
            with self.subTest(relative=relative):
                path = self.repo.root / "crates" / relative
                original = path.read_text()
                path.write_text(original.replace("1.1.0", "1.0.0", 1))
                with self.assertRaisesRegex(REGISTRY_RELEASE.ReleasePlanError, relative):
                    REGISTRY_RELEASE.validate_workspace_versions(self.repo.root, "1.1.0")
                path.write_text(original)

    def test_flow_lock_requires_both_packages_and_only_matching_path_versions(self):
        lock = self.repo.root / "crates/registry-flow/Cargo.lock"
        original = lock.read_text()
        for contents in (
            original.replace("registry-flow-host", "registry-flow"),
            original + '[[package]]\nname = "registry-flow-core"\nversion = "1.0.0"\n',
            'package = "invalid"',
        ):
            lock.write_text(contents)
            with self.assertRaisesRegex(REGISTRY_RELEASE.ReleasePlanError, "registry-flow/Cargo.lock"):
                REGISTRY_RELEASE.validate_workspace_versions(self.repo.root, "1.1.0")

    def test_prepare_requires_release_docs_metadata(self) -> None:
        data_dir = self.repo.root / "docs/site/src/data"
        (data_dir / "docsets.yaml").unlink()
        (data_dir / "generated/docsets.json").unlink()
        (data_dir / "repo-docs.yaml").unlink()

        result = self.prepare()

        self.assertEqual(1, result.returncode)
        self.assertIn("required release surface is missing", result.stderr)
        self.assertIn("docs/site/src/data/docsets.yaml", result.stderr)

    def test_prepare_rejects_stale_client_loader_and_excluded_fuzz_lock(self) -> None:
        loader = self.repo.root / "crates/registry-evidence-client-node/index.js"
        write(loader, binding_loader("1.0.0"))
        stale_loader = self.prepare()
        self.assertEqual(1, stale_loader.returncode)
        self.assertIn("generated binding loader must use only version 1.1.0", stale_loader.stderr)

        write(loader, binding_loader("1.1.0"))
        fuzz_lock = self.repo.root / "products/platform/fuzz/Cargo.lock"
        write(
            fuzz_lock,
            '''version = 4

[[package]]
name = "registry-core"
version = "1.0.0"
''',
        )
        stale_lock = self.prepare()
        self.assertEqual(1, stale_lock.returncode)
        self.assertIn(
            "products/platform/fuzz/Cargo.lock path packages must use version 1.1.0",
            stale_lock.stderr,
        )

    def test_prepare_rejects_stale_loader_diagnostics_with_current_guards(self) -> None:
        for client in ("discovery", "evidence", "breg", "casework", "notifications"):
            with self.subTest(client=client):
                loader = self.repo.root / f"crates/registry-{client}-client-node/index.js"
                write(
                    loader,
                    binding_loader("1.1.0") + binding_loader("1.1.0", "1.0.0"),
                )

                result = self.prepare()

                self.assertEqual(1, result.returncode)
                self.assertIn(str(loader.relative_to(self.repo.root)), result.stderr)
                self.assertIn("expected-version diagnostics", result.stderr)
                write(loader, binding_loader("1.1.0") * 2)
                corrected = self.prepare()
                self.assertEqual(0, corrected.returncode, corrected.stderr)

    def test_prepare_requires_a_version_diagnostic_for_each_loader_guard(self) -> None:
        loader = self.repo.root / "crates/registry-evidence-client-node/index.js"
        write(
            loader,
            binding_loader("1.1.0")
            + "if (bindingPackageVersion !== '1.1.0') throw new Error();\n",
        )

        result = self.prepare()

        self.assertEqual(1, result.returncode)
        self.assertIn("expected-version diagnostics", result.stderr)

    def test_prepare_accepts_the_maintained_generated_loaders(self) -> None:
        for client in ("discovery", "evidence", "breg", "casework", "notifications"):
            relative_root = Path(f"crates/registry-{client}-client-node")
            package = json.loads((ROOT / relative_root / "package.json").read_text())
            loader = (ROOT / relative_root / "index.js").read_text()
            write(
                self.repo.root / relative_root / "index.js",
                loader.replace(package["version"], "1.1.0"),
            )

        result = self.prepare()

        self.assertEqual(0, result.returncode, result.stderr)

        loader_path = self.repo.root / "crates/registry-discovery-client-node/index.js"
        loader = loader_path.read_text()
        write(
            loader_path,
            loader.replace(
                "WASI binding package version mismatch, expected 1.1.0",
                "WASI binding package version mismatch, expected 1.0.0",
            ),
        )
        stale_wasi = self.prepare()
        self.assertEqual(1, stale_wasi.returncode)
        self.assertIn("expected-version diagnostics", stale_wasi.stderr)

    def test_prepare_rejects_stale_web_client_lock_version(self) -> None:
        path = self.repo.root / "clients/typescript/package-lock.json"
        lock = json.loads(path.read_text(encoding="utf-8"))
        lock["packages"][""]["version"] = "1.0.0"
        write_json(path, lock)
        result = self.prepare()
        self.assertEqual(1, result.returncode)
        self.assertIn("clients/typescript package and lock must identify", result.stderr)

    def test_prepare_rejects_stale_client_platform_package_version(self) -> None:
        for client in ("evidence", "discovery"):
            with self.subTest(client=client):
                platform = (
                    self.repo.root
                    / f"crates/registry-{client}-client-node/npm/"
                    "linux-x64-gnu/package.json"
                )
                package = json.loads(platform.read_text(encoding="utf-8"))
                package["version"] = "1.0.0"
                write_json(platform, package)

                result = self.prepare()

                self.assertEqual(1, result.returncode)
                self.assertIn(
                    f"{client}-client-linux-x64-gnu at version 1.1.0",
                    result.stderr,
                )
                package["version"] = "1.1.0"
                write_json(platform, package)

    def test_prepare_rejects_checked_in_platform_version_binding(self) -> None:
        # The release binds these when it packs the root package. Carrying them
        # in the tree names a version that is unpublished at preparation time,
        # so npm writes placeholder lock entries and `npm ci` stops resolving
        # on the default branch from the moment that release publishes.
        client_root = self.repo.root / "crates/registry-evidence-client-node"
        optional = {"@registrystack/evidence-client-linux-x64-gnu": "1.1.0"}
        for relative, holder in (
            ("package.json", lambda document: document),
            ("package-lock.json", lambda document: document["packages"][""]),
        ):
            with self.subTest(surface=relative):
                path = client_root / relative
                original = path.read_text(encoding="utf-8")
                document = json.loads(original)
                holder(document)["optionalDependencies"] = optional
                write_json(path, document)

                result = self.prepare()

                self.assertEqual(1, result.returncode)
                self.assertIn(
                    "must not bind platform package versions",
                    result.stderr,
                )
                write(path, original)

    def test_prepare_requires_exact_release_archive_lock(self) -> None:
        archive_lock = self.repo.root / "docs/site/src/data/archive-lock.yaml"
        document = yaml.safe_load(archive_lock.read_text(encoding="utf-8"))
        document["archives"]["v1.1.0"].pop("root_tree_sha256")
        write_yaml(archive_lock, document)

        result = self.prepare()

        self.assertEqual(1, result.returncode)
        self.assertIn(
            "archive-lock.yaml v1.1.0 must contain exactly",
            result.stderr,
        )

    def test_prepare_writes_an_identical_optional_plan_output(self) -> None:
        output = Path(self.temporary.name) / "release-plan.json"
        result = self.prepare("--plan-output", str(output))

        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual(result.stdout, output.read_text(encoding="utf-8"))

    def test_prepare_rejects_noncanonical_version_and_release_id(self) -> None:
        cases = (
            ("01.1.0", "beta-9", "canonical SemVer"),
            ("1.1.0", "bad/id", "release ID must start"),
        )
        for version, release_id, expected in cases:
            with self.subTest(version=version, release_id=release_id):
                result = run(
                    "prepare",
                    "--version",
                    version,
                    "--release-id",
                    release_id,
                    "--repo",
                    str(self.repo.root),
                )
                self.assertEqual(1, result.returncode)
                self.assertEqual("", result.stdout)
                self.assertIn(expected, result.stderr)

    def test_prepare_rejects_reused_version_and_release_id(self) -> None:
        cases = (
            ("1.0.0", "beta-8", "already assigned to release ID beta-7"),
            ("1.0.0", "beta-9", "has version 1.1.0, not requested version 1.0.0"),
        )
        for version, release_id, expected in cases:
            with self.subTest(version=version, release_id=release_id):
                result = run(
                    "prepare",
                    "--version",
                    version,
                    "--release-id",
                    release_id,
                    "--repo",
                    str(self.repo.root),
                )
                self.assertEqual(1, result.returncode)
                self.assertEqual("", result.stdout)
                self.assertIn(expected, result.stderr)

    def test_prepare_binds_crosswalk_manifest_and_docset(self) -> None:
        target = self.repo.root / "release/manifests/registry-stack-beta-9.yaml"
        data = yaml.safe_load(target.read_text(encoding="utf-8"))
        data["external"]["crosswalk"]["ref"] = "2" * 40
        write_yaml(target, data)

        result = self.prepare()

        self.assertEqual(1, result.returncode)
        self.assertEqual("", result.stdout)
        self.assertIn(
            "docset v1.1.0 external crosswalk ref must match the selected manifest",
            result.stderr,
        )

    def test_prepare_skips_external_image_pins_in_docsets(self) -> None:
        target = self.repo.root / "release/manifests/registry-stack-beta-9.yaml"
        data = yaml.safe_load(target.read_text(encoding="utf-8"))
        data["external"]["pinned-image"] = {
            "kind": "image-pin",
            "repo": "example/pinned-image",
            "ref": "3" * 40,
            "version": "1.0.0",
            "images": {"pinned-image": "ghcr.io/example/pinned-image:1.0.0@sha256:" + "4" * 64},
        }
        write_yaml(target, data)

        result = self.prepare()

        self.assertEqual(0, result.returncode, result.stderr)

    def test_prepare_rejects_images_on_a_docset_product(self) -> None:
        docsets_path = self.repo.root / "docs/site/src/data/docsets.yaml"
        docsets = yaml.safe_load(docsets_path.read_text(encoding="utf-8"))
        selected = next(item for item in docsets["docsets"] if item["id"] == "v1.1.0")
        name = next(iter(selected["products"]))
        selected["products"][name]["images"] = {"x": "ghcr.io/example/x@sha256:" + "1" * 64}
        write_yaml(docsets_path, docsets)
        write_json(self.repo.root / "docs/site/src/data/generated/docsets.json", docsets)

        result = self.prepare()

        self.assertEqual(1, result.returncode)
        self.assertIn(f"docset v1.1.0 product {name} must not declare images", result.stderr)

    def test_prepare_selects_evidence_openapi_and_ignores_retired_surfaces(
        self,
    ) -> None:
        result = self.prepare()
        self.assertEqual(0, result.returncode, result.stderr)

        evidence_openapi = (
            self.repo.root
            / "products/evidence/generated/registry-evidence.openapi.json"
        )
        document = json.loads(evidence_openapi.read_text(encoding="utf-8"))
        document["info"]["version"] = "1.0.0"
        write_json(evidence_openapi, document)

        stale = self.prepare()
        self.assertEqual(1, stale.returncode)
        self.assertIn(
            "products/evidence/generated/registry-evidence.openapi.json",
            stale.stderr,
        )
        self.assertIn("info.version must be '1.1.0'", stale.stderr)

    def test_prepare_ignores_current_docset_product_inventory(self) -> None:
        data_dir = self.repo.root / "docs/site/src/data"
        docsets_path = data_dir / "docsets.yaml"
        docsets = yaml.safe_load(docsets_path.read_text(encoding="utf-8"))
        selected = next(
            item for item in docsets["docsets"] if item["id"] == "v1.1.0"
        )
        selected["products"]["archived-example"] = {
            "version": "v1.1.0",
            "ref": self.repo.candidate,
        }
        write_yaml(docsets_path, docsets)
        write_json(data_dir / "generated/docsets.json", docsets)
        artifacts_path = data_dir / "docset-release-artifacts.yaml"
        artifacts = yaml.safe_load(artifacts_path.read_text(encoding="utf-8"))
        artifacts["products"]["archived-example"] = "registry-docs"
        write_yaml(artifacts_path, artifacts)

        result = self.prepare()

        self.assertEqual(0, result.returncode, result.stderr)

    def test_prepare_binds_unshipped_docset_labels_and_refs(self) -> None:
        data_dir = self.repo.root / "docs/site/src/data"
        artifacts_path = data_dir / "docset-release-artifacts.yaml"
        artifacts = yaml.safe_load(artifacts_path.read_text(encoding="utf-8"))
        artifacts["products"]["unshipped-example"] = "unshipped-service"
        write_yaml(artifacts_path, artifacts)
        docsets_path = data_dir / "docsets.yaml"
        docsets = yaml.safe_load(docsets_path.read_text(encoding="utf-8"))
        selected = next(item for item in docsets["docsets"] if item["id"] == "v1.1.0")
        for label, ref, succeeds in (
            ("main source (unreleased)", self.repo.candidate, True),
            ("v1.1.0", self.repo.candidate, False),
            ("main source (unreleased)", "HEAD", False),
        ):
            with self.subTest(label=label, ref=ref):
                selected["products"]["unshipped-example"] = {"version": label, "ref": ref}
                write_yaml(docsets_path, docsets)
                write_json(data_dir / "generated/docsets.json", docsets)
                result = self.prepare()
                self.assertEqual(0 if succeeds else 1, result.returncode, result.stderr)
                if not succeeds:
                    self.assertIn("docset v1.1.0 product unshipped-example", result.stderr)

    def test_prepare_reads_the_artifact_name_of_the_release(self) -> None:
        data_dir = self.repo.root / "docs/site/src/data"
        artifacts_path = data_dir / "docset-release-artifacts.yaml"
        docsets_path = data_dir / "docsets.yaml"
        docsets = yaml.safe_load(docsets_path.read_text(encoding="utf-8"))
        selected = next(item for item in docsets["docsets"] if item["id"] == "v1.1.0")
        selected["products"]["renamed-example"] = {
            "version": "v1.1.0", "ref": self.repo.candidate,
        }
        write_yaml(docsets_path, docsets)
        write_json(data_dir / "generated/docsets.json", docsets)
        artifacts = yaml.safe_load(artifacts_path.read_text(encoding="utf-8"))
        artifacts["products"]["renamed-example"] = "earlier-example"
        for first, succeeds in (("v1.1.0", True), ("v1.2.0", False)):
            with self.subTest(first=first):
                artifacts["renamed"] = {first: {"renamed-example": "registry-docs"}}
                write_yaml(artifacts_path, artifacts)
                result = self.prepare()
                self.assertEqual(0 if succeeds else 1, result.returncode, result.stderr)

    def test_prepare_rejects_unreleased_label_for_shipped_product(self) -> None:
        docsets_path = self.repo.root / "docs/site/src/data/docsets.yaml"
        docsets = yaml.safe_load(docsets_path.read_text(encoding="utf-8"))
        selected = next(item for item in docsets["docsets"] if item["id"] == "v1.1.0")
        selected["products"]["registry-stack"]["version"] = "main source (unreleased)"
        write_yaml(docsets_path, docsets)

        result = self.prepare()

        self.assertEqual(1, result.returncode)
        self.assertIn("product registry-stack must use version v1.1.0", result.stderr)

    def test_prepare_rejects_product_without_release_artifact_mapping(self) -> None:
        artifacts_path = self.repo.root / "docs/site/src/data/docset-release-artifacts.yaml"
        artifacts = yaml.safe_load(artifacts_path.read_text(encoding="utf-8"))
        del artifacts["products"]["registry-stack"]
        write_yaml(artifacts_path, artifacts)

        result = self.prepare()

        self.assertEqual(1, result.returncode)
        self.assertIn("product registry-stack names no release artifact", result.stderr)

    def test_prepare_rejects_missing_required_artifacts(self) -> None:
        target = self.repo.root / "release/manifests/registry-stack-beta-9.yaml"
        data = yaml.safe_load(target.read_text())

        data["artifacts"].pop("evidence")
        write_yaml(target, data)
        missing_evidence = self.prepare()
        self.assertEqual(1, missing_evidence.returncode)
        self.assertEqual("", missing_evidence.stdout)
        self.assertIn("missing evidence", missing_evidence.stderr)

        data["artifacts"]["evidence"] = "1.1.0"
        data["artifacts"]["registryctl"] = "1.1.0"
        write_yaml(target, data)
        incomplete_inventory = self.prepare()
        self.assertEqual(1, incomplete_inventory.returncode)
        self.assertEqual("", incomplete_inventory.stdout)
        self.assertIn(
            "artifact inventory for version 0.19.0 or later must be exactly",
            incomplete_inventory.stderr,
        )
        self.assertIn("unexpected registryctl", incomplete_inventory.stderr)

    def test_prepare_uses_identifier_catalog_from_recorded_source_ref(self) -> None:
        write_json(
            self.repo.root / "products/identifiers/generated/catalog.v1.json",
            {
                "version": 1,
                "entries": [{"status": "active"}, {"status": "active"}],
            },
        )

        result = self.prepare()

        self.assertEqual(0, result.returncode, result.stderr)

    def test_prepare_rejects_identifier_catalog_drift_at_recorded_source_ref(
        self,
    ) -> None:
        write_json(
            self.repo.root / "products/identifiers/generated/catalog.v1.json",
            {
                "version": 1,
                "entries": [{"status": "active"}, {"status": "active"}],
            },
        )
        git(self.repo.root, "add", "products/identifiers/generated/catalog.v1.json")
        git(self.repo.root, "commit", "-m", "change release catalog")
        changed_source = git(self.repo.root, "rev-parse", "HEAD")
        target = self.repo.root / "release/manifests/registry-stack-beta-9.yaml"
        data = yaml.safe_load(target.read_text(encoding="utf-8"))
        data["stack"]["source_ref"] = changed_source
        write_yaml(target, data)

        result = self.prepare()

        self.assertEqual(1, result.returncode)
        self.assertEqual("", result.stdout)
        self.assertIn(
            "identifier_catalog.sha256 does not match the committed catalog bytes",
            result.stderr,
        )


    def test_prepare_rejects_dangling_candidate_source_ref(self) -> None:
        target = self.repo.root / "release/manifests/registry-stack-beta-9.yaml"
        data = yaml.safe_load(target.read_text())
        data["stack"]["source_ref"] = "f" * 40
        write_yaml(target, data)

        result = self.prepare()

        self.assertEqual(1, result.returncode)
        self.assertEqual("", result.stdout)
        self.assertIn(
            "selected manifest stack.source_ref does not resolve to an existing commit",
            result.stderr,
        )

    def test_prepare_accepts_stable_tag_identity_without_future_source_or_status(
        self,
    ) -> None:
        target = self.repo.root / "release/manifests/registry-stack-beta-9.yaml"
        data = yaml.safe_load(target.read_text())
        data["stack"].pop("source_ref")
        data["stack"].pop("status")
        write_yaml(target, data)
        data_dir = self.repo.root / "docs/site/src/data"
        docsets = yaml.safe_load(
            (data_dir / "docsets.yaml").read_text(encoding="utf-8")
        )
        selected = next(
            item for item in docsets["docsets"] if item["id"] == "v1.1.0"
        )
        for name, product in selected["products"].items():
            if name != "crosswalk":
                product["ref"] = "v1.1.0"
        write_yaml(data_dir / "docsets.yaml", docsets)
        write_json(data_dir / "generated/docsets.json", docsets)
        result = self.prepare()

        self.assertEqual(0, result.returncode, result.stderr)
        plan = json.loads(result.stdout)
        self.assertNotIn("source_ref", plan["selected"])
        self.assertNotIn("status", plan["selected"])

    def test_finalize_and_capsule_commands_are_not_active(self) -> None:
        help_result = run("--help")
        self.assertEqual(0, help_result.returncode, help_result.stderr)
        self.assertNotIn("finalize", help_result.stdout)
        self.assertNotIn("render-capsule", help_result.stdout)
        self.assertNotIn("closeout", help_result.stdout)
        self.assertNotIn("source-ref", help_result.stdout)
        self.assertIn("verify-candidate", help_result.stdout)
        self.assertIn("verify-public", help_result.stdout)
        request_help = run("request-candidate", "--help")
        self.assertEqual(0, request_help.returncode, request_help.stderr)
        self.assertNotIn("--proof-level", request_help.stdout)
        self.assertNotIn("--milestone", request_help.stdout)
        self.assertNotIn("--measurement-bootstrap", request_help.stdout)
        self.assertIn("--wait-for-ci", request_help.stdout)
        self.assertIn("--wait", request_help.stdout)
        self.assertNotIn("--coordinator-reference-host", request_help.stdout)
        public_help = run("verify-public", "--help")
        self.assertEqual(0, public_help.returncode, public_help.stderr)
        self.assertIn("--tag", public_help.stdout)

    def test_prepare_rejects_stale_local_tag_when_origin_has_target(self) -> None:
        git(self.repo.root, "tag", "--annotate", "v1.1.0", "--message", "release")
        git(self.repo.root, "push", "origin", "refs/tags/v1.1.0")
        git(self.repo.root, "tag", "--delete", "v1.1.0")
        before = self.repo.git_read_state()

        result = self.prepare()

        self.assertEqual(1, result.returncode)
        self.assertEqual("", result.stdout)
        self.assertIn("release tag v1.1.0 on origin", result.stderr)
        self.assertEqual(before, self.repo.git_read_state())

    def test_prepare_fails_closed_when_origin_cannot_be_read(self) -> None:
        git(
            self.repo.root,
            "remote",
            "set-url",
            "origin",
            str(Path(self.temporary.name) / "missing-origin.git"),
        )
        before = self.repo.git_read_state()

        result = self.prepare()

        self.assertEqual(1, result.returncode)
        self.assertEqual("", result.stdout)
        self.assertIn(
            "cannot determine whether release tag v1.1.0 exists on origin",
            result.stderr,
        )
        self.assertEqual(before, self.repo.git_read_state())

    def test_prepare_remains_usable_without_gh_or_cosign(self) -> None:
        tool_dir = Path(self.temporary.name) / "isolated-bin"
        tool_dir.mkdir()
        (tool_dir / "git").symlink_to(shutil.which("git"))
        env = {**os.environ, "PATH": str(tool_dir)}
        baseline = self.prepare()
        self.assertEqual(0, baseline.returncode, baseline.stderr)

        for broken_tools in (False, True):
            if broken_tools:
                for name in ("gh", "cosign"):
                    stub = tool_dir / name
                    stub.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
                    stub.chmod(0o755)
            isolated = run(
                "prepare", "--version", "1.1.0", "--release-id", "beta-9",
                "--repo", str(self.repo.root), env=env,
            )
            self.assertEqual(0, isolated.returncode, isolated.stderr)
            self.assertEqual("", isolated.stderr)
            self.assertEqual(baseline.stdout, isolated.stdout)


    def test_prepare_refuses_manifest_with_invalid_warnings(self) -> None:
        """prepare validates manifest warnings through validate_selected_manifest."""
        target = self.repo.root / "release/manifests/registry-stack-beta-9.yaml"
        data = yaml.safe_load(target.read_text(encoding="utf-8"))

        # Invalid breaking warning missing required fields is refused through prepare.
        data["warnings"] = [
            {
                "code": "missing-fields-breaking",
                "classification": "breaking-change",
                "detail": "Missing migration fields.",
            }
        ]
        write_yaml(target, data)
        invalid = self.prepare()
        self.assertEqual(1, invalid.returncode)
        self.assertEqual("", invalid.stdout)
        self.assertIn("missing-fields-breaking", invalid.stderr)
        self.assertIn("surface", invalid.stderr)

        # Versioned - BREAKING: changelog line without a breaking warning is refused through prepare
        # when using the working tree (active manifest without source_ref/status).
        data.pop("warnings", None)
        data["stack"].pop("source_ref")
        data["stack"].pop("status")
        write_yaml(target, data)
        data_dir = self.repo.root / "docs/site/src/data"
        docsets = yaml.safe_load(
            (data_dir / "docsets.yaml").read_text(encoding="utf-8")
        )
        selected = next(
            item for item in docsets["docsets"] if item["id"] == "v1.1.0"
        )
        for name, product in selected["products"].items():
            if name != "crosswalk":
                product["ref"] = "v1.1.0"
        write_yaml(data_dir / "docsets.yaml", docsets)
        write_json(data_dir / "generated/docsets.json", docsets)
        write(
            self.repo.root / "products/platform/CHANGELOG.md",
            "# Changelog\n\n## [1.1.0]\n\n- BREAKING: Tighten runtime config mode.\n",
        )

        missing_breaking = self.prepare()
        self.assertEqual(1, missing_breaking.returncode)
        self.assertEqual("", missing_breaking.stdout)
        self.assertIn("products/platform/CHANGELOG.md:5", missing_breaking.stderr)
        self.assertIn("- BREAKING: Tighten runtime config mode.", missing_breaking.stderr)

        # Adding a matching valid breaking warning and notes heading makes prepare pass.
        write(
            self.repo.root / "release/notes/v1.1.0.md",
            "# Registry Stack v1.1.0\n\n"
            f"The beta-9 release uses Crosswalk `{CROSSWALK_REF}`.\n\n"
            "## Compatibility and upgrade\n\n"
            "### Runtime configuration files\n\n"
            "Tighten runtime config permissions.\n",
        )
        data["warnings"] = [
            {
                "code": "runtime-config-mode",
                "classification": "breaking-change",
                "surface": "configuration",
                "products": ["platform"],
                "detail": "Platform services refuse group-writable production runtime files.",
                "action": "Remove group and other write bits on each runtime configuration file.",
                "notes": "Runtime configuration files",
                "example": {
                    "file": "Runtime configuration file",
                    "before": "-rw-rw-r--  registry  staff  runtime.yaml",
                    "after": "-rw-r-----  root  registry  runtime.yaml",
                },
                "check": ["examplectl check --runtime-config runtime.yaml"],
            }
        ]
        write_yaml(target, data)

        valid = self.prepare()
        self.assertEqual(0, valid.returncode, valid.stderr)

        # Recorded source_ref snapshot differs from working tree: self.candidate only has
        # products/identifiers/ and no release/notes/v1.1.0.md, so prepare checks the snapshot.
        data["stack"]["source_ref"] = self.repo.candidate
        data["stack"]["status"] = "release-candidate"
        write_yaml(target, data)
        snapshot_product_mismatch = self.prepare()
        self.assertEqual(1, snapshot_product_mismatch.returncode)
        self.assertEqual("", snapshot_product_mismatch.stdout)
        self.assertIn("unknown product 'platform'", snapshot_product_mismatch.stderr)

        data["warnings"][0]["products"] = ["identifiers"]
        write_yaml(target, data)
        snapshot_notes_mismatch = self.prepare()
        self.assertEqual(1, snapshot_notes_mismatch.returncode)
        self.assertEqual("", snapshot_notes_mismatch.stdout)
        self.assertIn("release/notes/v1.1.0.md", snapshot_notes_mismatch.stderr)


    def test_prepare_refuses_explicit_null_warnings(self) -> None:
        """prepare refuses explicit warnings: null on manifests from 0.60.0 onward."""
        target = self.repo.root / "release/manifests/registry-stack-beta-9.yaml"
        data = yaml.safe_load(target.read_text(encoding="utf-8"))
        data["warnings"] = None
        write_yaml(target, data)

        result = self.prepare()
        self.assertEqual(1, result.returncode)
        self.assertEqual("", result.stdout)
        self.assertIn("warnings must be a list", result.stderr)

    def test_prepare_refuses_unreleased_breaking_in_non_manifest_product(self) -> None:
        """prepare refuses missing breaking warning when a non-platform/non-manifest product uses Unreleased."""
        target = self.repo.root / "release/manifests/registry-stack-beta-9.yaml"
        data = yaml.safe_load(target.read_text(encoding="utf-8"))
        data.pop("warnings", None)
        data["stack"].pop("source_ref")
        data["stack"].pop("status")
        write_yaml(target, data)
        data_dir = self.repo.root / "docs/site/src/data"
        docsets = yaml.safe_load(
            (data_dir / "docsets.yaml").read_text(encoding="utf-8")
        )
        selected = next(
            item for item in docsets["docsets"] if item["id"] == "v1.1.0"
        )
        for name, product in selected["products"].items():
            if name != "crosswalk":
                product["ref"] = "v1.1.0"
        write_yaml(data_dir / "docsets.yaml", docsets)
        write_json(data_dir / "generated/docsets.json", docsets)

        # Platform and manifest keep clean 1.1.0 headings; only BReg carries - BREAKING: under Unreleased.
        breaking_line = "- BREAKING: Require explicit BReg runtime ownership."
        write(
            self.repo.root / "products/breg/CHANGELOG.md",
            f"# Changelog\n\n## Unreleased\n\n{breaking_line}\n\n## 1.0.0\n\n- Initial release.\n",
        )
        refused = self.prepare()
        self.assertEqual(1, refused.returncode)
        self.assertEqual("", refused.stdout)
        self.assertIn("products/breg/CHANGELOG.md:5", refused.stderr)
        self.assertIn("from Unreleased", refused.stderr)
        self.assertIn(breaking_line, refused.stderr)

        # Adding an empty 1.1.0 section on BReg suppresses fallback and lets prepare pass.
        write(
            self.repo.root / "products/breg/CHANGELOG.md",
            f"# Changelog\n\n## Unreleased\n\n{breaking_line}\n\n## 1.1.0\n\n## 1.0.0\n\n- Initial release.\n",
        )
        suppressed = self.prepare()
        self.assertEqual(0, suppressed.returncode, suppressed.stderr)

        # Without 1.1.0 on BReg, adding a matching breaking warning and release-note heading passes.
        write(
            self.repo.root / "products/breg/CHANGELOG.md",
            f"# Changelog\n\n## Unreleased\n\n{breaking_line}\n\n## 1.0.0\n\n- Initial release.\n",
        )
        write(
            self.repo.root / "release/notes/v1.1.0.md",
            "# Registry Stack v1.1.0\n\n"
            f"The beta-9 release uses Crosswalk `{CROSSWALK_REF}`.\n\n"
            "## Compatibility and upgrade\n\n"
            "### BReg runtime ownership\n\n"
            "Set explicit ownership on runtime files.\n",
        )
        data["warnings"] = [
            {
                "code": "breg-runtime-ownership",
                "classification": "breaking-change",
                "surface": "configuration",
                "products": ["breg"],
                "detail": "BReg refuses group-writable production runtime files.",
                "action": "Set owner-only write permissions on the runtime file.",
                "notes": "BReg runtime ownership",
                "example": {
                    "file": "BReg runtime file",
                    "before": "-rw-rw-r--  registry  staff  runtime.yaml",
                    "after": "-rw-r-----  root  registry  runtime.yaml",
                },
                "check": ["examplectl check --runtime-config runtime.yaml"],
            }
        ]
        write_yaml(target, data)
        accepted = self.prepare()
        self.assertEqual(0, accepted.returncode, accepted.stderr)


if __name__ == "__main__":
    unittest.main()
