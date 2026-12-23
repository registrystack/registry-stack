#!/usr/bin/env python3
"""Focused tests for the release source-model shell validator."""

from __future__ import annotations

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path


SCRIPT_DIR = Path(__file__).resolve().parent
VALIDATOR_PATH = SCRIPT_DIR / "check-release-source-model.sh"

MANIFEST_YAML = """\
stack:
  release: test
  version: 0.0.1

artifacts:
  registry-lab: 0.0.1

external:
  crosswalk:
    repo: PublicSchema/crosswalk
    ref: 1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a
  registry-atlas:
    repo: example/registry-atlas
    ref: 2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b
  esignet-relay-authenticator:
    repo: example/esignet-relay-authenticator
    ref: 3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c
"""

POST_LAB_MANIFEST_YAML = """\
stack:
  release: test
  version: 0.0.1

external:
  crosswalk:
    repo: PublicSchema/crosswalk
    ref: 1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a
"""

PINNED_MANIFEST_YAML = """stack:
  release: test
  version: 0.46.0

external:
  thunderid:
    kind: image-pin
    repo: thunder-id/thunderid
    ref: 12f517c4384004e360e26eb7eb1ab0501b678bb2
    version: 1.0.1
    images:
      thunderid: ghcr.io/thunder-id/thunderid:1.0.1@sha256:d3c0613ff447a551fd440768a15bdfb6668948e80809cbb50f82d6752f22ab3e
"""

NO_EXTERNAL_MANIFEST_YAML = """\
stack:
  release: test
  version: 0.19.1

external: {}
"""


class MonorepoSourceModelTest(unittest.TestCase):
    def test_requires_coordinator_release_sources(self) -> None:
        for relative in ("crates/registry-coordinator", "crates/registry-coordinator/src/main.rs", "crates/registry-coordinator/src/ctl.rs", "products/coordinator/generated/runtime/runtime.schema.json", "products/coordinator/generated/openapi/coordinator.openapi.json"):
            with self.subTest(relative=relative), MonorepoFixture() as stack_root:
                path = stack_root / relative
                if path.is_dir():
                    shutil.rmtree(path)
                else:
                    path.unlink()
                result = run_validator(stack_root)
                self.assertNotEqual(0, result.returncode)
                self.assertIn("coordinator", result.stderr)

    def test_passes_without_lab_directory(self) -> None:
        with MonorepoFixture() as stack_root:
            result = run_validator(stack_root)

        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("release-source registry-stack", result.stdout)
        self.assertNotIn("lab", result.stdout)

    def test_passes_without_retired_notary_crates(self) -> None:
        with MonorepoFixture() as stack_root:
            shutil.rmtree(stack_root / "crates" / "registry-notary-server")

            result = run_validator(stack_root)

        self.assertEqual(0, result.returncode, result.stderr)

    def test_rejects_arguments(self) -> None:
        for argument in ("monorepo", "vendor"):
            with self.subTest(argument=argument), MonorepoFixture() as stack_root:
                result = run_validator(stack_root, argument)

            self.assertEqual(2, result.returncode)
            self.assertIn(
                "usage: release/scripts/check-release-source-model.sh",
                result.stderr,
            )

    def test_rejects_missing_evidence_oid4vci_crate(self) -> None:
        with MonorepoFixture() as stack_root:
            shutil.rmtree(stack_root / "crates" / "registry-evidence-oid4vci")

            result = run_validator(stack_root)

        self.assertNotEqual(0, result.returncode)
        self.assertIn("registry-evidence-oid4vci crate", result.stderr)

    def test_rejects_missing_evidence_oid4vp_crate(self) -> None:
        with MonorepoFixture() as stack_root:
            shutil.rmtree(stack_root / "crates" / "registry-evidence-oid4vp")

            result = run_validator(stack_root)

        self.assertNotEqual(0, result.returncode)
        self.assertIn("registry-evidence-oid4vp crate", result.stderr)

    def test_rejects_missing_compact_crate(self) -> None:
        with MonorepoFixture() as stack_root:
            shutil.rmtree(stack_root / "crates" / "registry-compact")

            result = run_validator(stack_root)

        self.assertNotEqual(0, result.returncode)
        self.assertIn("registry-compact crate", result.stderr)

    def test_requires_both_breg_service_crates(self) -> None:
        for crate, name in (
            ("registry-breg-mcp", "registry-breg-mcp gateway crate"),
            ("registry-breg-review", "registry-breg-review page crate"),
        ):
            with self.subTest(crate=crate):
                with MonorepoFixture() as stack_root:
                    shutil.rmtree(stack_root / "crates" / crate)

                    result = run_validator(stack_root)

                self.assertNotEqual(0, result.returncode)
                self.assertIn(name, result.stderr)

    def test_requires_configurable_mcp_sources(self) -> None:
        for crate, name in (
            ("registry-mcp-edge", "registry-mcp shared edge crate"),
            ("registry-mcp", "registry-mcp source-build-only service crate"),
        ):
            with self.subTest(crate=crate):
                with MonorepoFixture() as stack_root:
                    shutil.rmtree(stack_root / "crates" / crate)

                    result = run_validator(stack_root)

                self.assertNotEqual(0, result.returncode)
                self.assertIn(name, result.stderr)

    def test_requires_every_casework_crate(self) -> None:
        for crate, name in (
            ("registry-casework-core", "registry-casework core crate"),
            ("registry-casework-breg", "registry-casework BReg source adapter crate"),
            ("registry-casework", "registry-casework runtime crate"),
            ("registry-caseworkctl", "registry-caseworkctl crate"),
            ("registry-casework-client", "registry-casework client crate"),
            (
                "registry-casework-client-node",
                "registry-casework Node client binding",
            ),
            (
                "registry-casework-client-py",
                "registry-casework Python client binding",
            ),
        ):
            with self.subTest(crate=crate):
                with MonorepoFixture() as stack_root:
                    shutil.rmtree(stack_root / "crates" / crate)

                    result = run_validator(stack_root)

                self.assertNotEqual(0, result.returncode)
                self.assertIn(name, result.stderr)

    def test_requires_every_messaging_client_crate(self) -> None:
        for crate, name in (
            ("registry-messaging-client", "registry-messaging client crate"),
            (
                "registry-messaging-client-node",
                "registry-messaging Node client binding",
            ),
            (
                "registry-messaging-client-py",
                "registry-messaging Python client binding",
            ),
        ):
            with self.subTest(crate=crate):
                with MonorepoFixture() as stack_root:
                    shutil.rmtree(stack_root / "crates" / crate)

                    result = run_validator(stack_root)

                self.assertNotEqual(0, result.returncode)
                self.assertIn(name, result.stderr)

    def test_requires_every_document_store_source_path(self) -> None:
        for path, name in (
            ("crates/registry-documents-core", "registry-documents core crate"),
            ("crates/registry-documents", "registry-documents runtime crate"),
            ("crates/registry-documentsctl", "registry-documentsctl crate"),
            ("crates/registry-documents-client", "registry-documents client crate"),
            ("crates/registry-documents-client-node", "registry-documents Node client binding"),
            (
                "products/documents/generated/runtime/runtime.schema.json",
                "registry-documents runtime schema",
            ),
            (
                "products/documents/generated/registry-documents.openapi.json",
                "registry-documents HTTP contract",
            ),
        ):
            with self.subTest(path=path):
                with MonorepoFixture() as stack_root:
                    target = stack_root / path
                    if target.is_dir():
                        shutil.rmtree(target)
                    else:
                        target.unlink()

                    result = run_validator(stack_root)

                self.assertNotEqual(0, result.returncode)
                self.assertIn(name, result.stderr)

    def test_requires_every_scheduling_client_crate(self) -> None:
        for crate, name in (
            ("registry-scheduling-client", "registry-scheduling client crate"),
            (
                "registry-scheduling-client-node",
                "registry-scheduling Node client binding",
            ),
            (
                "registry-scheduling-client-py",
                "registry-scheduling Python client binding",
            ),
        ):
            with self.subTest(crate=crate):
                with MonorepoFixture() as stack_root:
                    shutil.rmtree(stack_root / "crates" / crate)

                    result = run_validator(stack_root)

                self.assertNotEqual(0, result.returncode)
                self.assertIn(name, result.stderr)

    def test_requires_every_render_client_crate(self) -> None:
        for crate, name in (
            ("registry-render-client", "registry-render client crate"),
            (
                "registry-render-client-node",
                "registry-render Node client binding",
            ),
            (
                "registry-render-client-py",
                "registry-render Python client binding",
            ),
        ):
            with self.subTest(crate=crate):
                with MonorepoFixture() as stack_root:
                    shutil.rmtree(stack_root / "crates" / crate)

                    result = run_validator(stack_root)

                self.assertNotEqual(0, result.returncode)
                self.assertIn(name, result.stderr)

    def test_requires_every_coordinator_client_crate(self) -> None:
        for crate, name in (
            ("registry-coordinator-client", "registry-coordinator client crate"),
            (
                "registry-coordinator-client-node",
                "registry-coordinator Node client binding",
            ),
            (
                "registry-coordinator-client-py",
                "registry-coordinator Python client binding",
            ),
        ):
            with self.subTest(crate=crate):
                with MonorepoFixture() as stack_root:
                    shutil.rmtree(stack_root / "crates" / crate)

                    result = run_validator(stack_root)

                self.assertNotEqual(0, result.returncode)
                self.assertIn(name, result.stderr)

    def test_records_all_declared_external_release_refs(self) -> None:
        with MonorepoFixture() as stack_root:
            result = run_validator(stack_root)

        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn(
            "release-source-external registry-stack-test.yaml crosswalk",
            result.stdout,
        )
        self.assertIn(
            "release-source-external registry-stack-test.yaml registry-atlas",
            result.stdout,
        )

    def test_rejects_malformed_external_ref(self) -> None:
        with MonorepoFixture() as stack_root:
            manifest = stack_root / "release" / "manifests" / "registry-stack-test.yaml"
            manifest.write_text(
                manifest.read_text(encoding="utf-8").replace(
                    "2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b",
                    "not-a-commit",
                ),
                encoding="utf-8",
            )

            result = run_validator(stack_root)

        self.assertNotEqual(0, result.returncode)
        self.assertIn("external.registry-atlas", result.stderr)

    def test_allows_omitting_historical_lab_externals(self) -> None:
        with MonorepoFixture() as stack_root:
            manifest = stack_root / "release" / "manifests" / "registry-stack-test.yaml"
            manifest.write_text(POST_LAB_MANIFEST_YAML, encoding="utf-8")

            result = run_validator(stack_root)

        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn(
            "release-source-external registry-stack-test.yaml crosswalk",
            result.stdout,
        )
        self.assertNotIn("registry-atlas", result.stdout)
        self.assertNotIn("esignet-relay-authenticator", result.stdout)

    def test_records_image_pins_apart_from_external_source_dependencies(self) -> None:
        with MonorepoFixture() as stack_root:
            manifest = stack_root / "release" / "manifests" / "registry-stack-test.yaml"
            manifest.write_text(PINNED_MANIFEST_YAML, encoding="utf-8")

            result = run_validator(stack_root)

        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn(
            "release-source-pin registry-stack-test.yaml thunderid thunder-id/thunderid",
            result.stdout,
        )
        self.assertNotIn("release-source-external registry-stack-test.yaml thunderid", result.stdout)

    def test_allows_no_external_source_dependencies(self) -> None:
        with MonorepoFixture() as stack_root:
            manifest = stack_root / "release" / "manifests" / "registry-stack-test.yaml"
            manifest.write_text(NO_EXTERNAL_MANIFEST_YAML, encoding="utf-8")

            result = run_validator(stack_root)

        self.assertEqual(0, result.returncode, result.stderr)
        self.assertNotIn("release-source-external", result.stdout)

    def test_requires_externals_for_historical_lab_artifact(self) -> None:
        with MonorepoFixture() as stack_root:
            manifest = stack_root / "release" / "manifests" / "registry-stack-test.yaml"
            manifest.write_text(
                MANIFEST_YAML.replace(
                    "  registry-atlas:\n"
                    "    repo: example/registry-atlas\n"
                    "    ref: 2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b\n",
                    "",
                ),
                encoding="utf-8",
            )

            result = run_validator(stack_root)

        self.assertNotEqual(0, result.returncode)
        self.assertIn("missing required external.registry-atlas", result.stderr)

    def test_rejects_missing_manifests(self) -> None:
        with MonorepoFixture() as stack_root:
            shutil.rmtree(stack_root / "release" / "manifests")

            result = run_validator(stack_root)

        self.assertNotEqual(0, result.returncode)
        self.assertIn("no release manifest", result.stderr)


class MonorepoFixture:
    """A minimal registry-stack-shaped checkout with release tooling."""

    def __enter__(self) -> Path:
        self.tmp = tempfile.TemporaryDirectory()
        stack_root = Path(self.tmp.name) / "registry-stack"
        stack_root.mkdir()
        git(stack_root, "init")
        configure_identity(stack_root)
        (stack_root / "Cargo.toml").write_text(
            "[workspace]\n"
            "members = []\n\n"
            "[workspace.dependencies]\n",
            encoding="utf-8",
        )
        (stack_root / "Cargo.lock").write_text(
            "version = 4\n",
            encoding="utf-8",
        )
        for crate_dir in (
            "crates/registry-platform-authcommon",
            "crates/registry-manifest-core",
            "crates/registry-notary-server",
            "crates/registry-discovery-profile",
            "crates/registry-discovery",
            "crates/registry-discoveryctl",
            "crates/registry-discovery-client",
            "crates/registry-discovery-client-node",
            "crates/registry-discovery-client-py",
            "crates/registry-evidence",
            "crates/registry-evidencectl",
            "crates/registry-evidence-oid4vci",
            "crates/registry-evidence-oid4vp",
            "crates/registry-compact",
            "crates/registry-breg",
            "crates/registry-bregctl",
            "crates/registry-breg-client",
            "crates/registry-breg-client-node",
            "crates/registry-breg-client-py",
            "crates/registry-breg-mcp",
            "crates/registry-mcp-edge",
            "crates/registry-mcp",
            "crates/registry-breg-review",
            "crates/registry-casework-core",
            "crates/registry-casework-breg",
            "crates/registry-casework",
            "crates/registry-caseworkctl",
            "crates/registry-casework-client",
            "crates/registry-casework-client-node",
            "crates/registry-casework-client-py",
            "crates/registry-messaging-client",
            "crates/registry-messaging-client-node",
            "crates/registry-messaging-client-py",
            "crates/registry-scheduling-client",
            "crates/registry-scheduling-client-node",
            "crates/registry-scheduling-client-py",
            "crates/registry-render-client",
            "crates/registry-render-client-node",
            "crates/registry-render-client-py",
            "crates/registry-coordinator-client",
            "crates/registry-coordinator-client-node",
            "crates/registry-coordinator-client-py",
            "crates/registry-stack-client-node",
            "crates/registry-stack-client-py",
            "crates/registry-coordinator",
            "crates/registry-documents-core",
            "crates/registry-documents",
            "crates/registry-documentsctl",
            "crates/registry-documents-client",
            "crates/registry-documents-client-node",
        ):
            (stack_root / crate_dir).mkdir(parents=True)
            (stack_root / crate_dir / ".keep").write_text("", encoding="utf-8")
        release_scripts = stack_root / "release" / "scripts"
        coordinator = stack_root / "products" / "coordinator"
        coordinator.mkdir(parents=True)
        for source in ("crates/registry-coordinator/src/main.rs", "crates/registry-coordinator/src/ctl.rs", "products/coordinator/generated/runtime/runtime.schema.json", "products/coordinator/generated/openapi/coordinator.openapi.json"):
            target = stack_root / source
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("test source\n", encoding="utf-8")
        for source in (
            "products/documents/generated/runtime/runtime.schema.json",
            "products/documents/generated/registry-documents.openapi.json",
        ):
            target = stack_root / source
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("test source\n", encoding="utf-8")
        release_scripts.mkdir(parents=True)
        shutil.copy2(VALIDATOR_PATH, release_scripts / VALIDATOR_PATH.name)
        manifests = stack_root / "release" / "manifests"
        manifests.mkdir()
        (manifests / "registry-stack-test.yaml").write_text(
            MANIFEST_YAML,
            encoding="utf-8",
        )
        git(stack_root, "add", "-A")
        git(stack_root, "commit", "-m", "Seed monorepo checkout")
        self.stack_root = stack_root
        return stack_root

    def __exit__(self, exc_type, exc, tb) -> None:  # noqa: ANN001
        self.tmp.cleanup()


def run_validator(
    stack_root: Path,
    *arguments: str,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", "release/scripts/check-release-source-model.sh", *arguments],
        cwd=stack_root,
        text=True,
        capture_output=True,
        check=False,
    )


def configure_identity(repo: Path) -> None:
    git(repo, "config", "user.email", "test@example.invalid")
    git(repo, "config", "user.name", "Registry Stack Test")


def git(repo: Path, *args: str) -> str:
    return subprocess.check_output(["git", *args], cwd=repo, text=True)


if __name__ == "__main__":
    unittest.main()
