#!/usr/bin/env python3
"""Hold the build-release-image.sh command line and its platform selection.

The script drives `docker buildx` through a stand-in `docker` on PATH that
records its arguments, so no daemon, registry or base image is needed.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "release/scripts/build-release-image.sh"
BUILDKIT_IMAGE = (
    "ghcr.io/registrystack/buildkit:v0.31.2@sha256:"
    "2f5adac4ecd194d9f8c10b7b5d7bceb5186853db1b26e5abd3a657af0b7e26ec"
)
BUILDKIT_REPO_DIGEST = (
    "ghcr.io/registrystack/buildkit@sha256:"
    "2f5adac4ecd194d9f8c10b7b5d7bceb5186853db1b26e5abd3a657af0b7e26ec"
)

FAKE_DOCKER = f"""#!/usr/bin/env bash
set -euo pipefail
printf '%s\\n' "$*" >> "${{FAKE_DOCKER_LOG}}"
case "$1 ${{2:-}}" in
  "buildx version") echo "github.com/docker/buildx v0.33.0 fixture" ;;
  "buildx inspect") printf 'Driver: docker-container\\nBuildKit version: v0.31.2\\n' ;;
  "ps --all") echo "buildx_buildkit_fixture0" ;;
  "inspect --format") echo "{BUILDKIT_IMAGE}" ;;
  "image inspect") echo "{BUILDKIT_REPO_DIGEST}" ;;
  "buildx build") : ;;
  *) echo "unexpected docker call: $*" >&2; exit 99 ;;
esac
"""


class BuildReleaseImageTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.tmp = Path(self.temp.name)
        fake_bin = self.tmp / "bin"
        fake_bin.mkdir()
        docker = fake_bin / "docker"
        docker.write_text(FAKE_DOCKER, encoding="utf-8")
        docker.chmod(0o755)
        self.fake_bin = fake_bin
        self.log = self.tmp / "docker.log"
        self.log.write_text("", encoding="utf-8")

    def run_script(self, name: str = "breg", *, version: str = "1.2.3", **overrides: str) -> subprocess.CompletedProcess:
        environment = {
            key: value
            for key, value in os.environ.items()
            if not key.startswith("RELEASE_IMAGE_")
        }
        environment.update(
            {
                "PATH": f"{self.fake_bin}{os.pathsep}{environment['PATH']}",
                "FAKE_DOCKER_LOG": str(self.log),
                "RELEASE_BUILDX_BUILDER": "fixture",
                "RELEASE_IMAGE_OCI_LAYOUT": str(self.tmp / "layout.oci"),
            }
        )
        environment.update(overrides)
        return subprocess.run(
            [
                str(SCRIPT),
                name,
                "ghcr.io/registrystack/breg-candidate:fixture",
                "https://example.invalid/source",
                "0123456789abcdef0123456789abcdef01234567",
                version,
                str(self.tmp / "meta/metadata.json"),
            ],
            text=True,
            capture_output=True,
            check=False,
            env=environment,
        )

    def build_calls(self) -> list[str]:
        return [
            line
            for line in self.log.read_text(encoding="utf-8").splitlines()
            if line.startswith("buildx build ")
        ]

    def expected_build_call(self, name: str, platform: str) -> str:
        return " ".join(
            [
                "buildx build --builder fixture",
                f"--platform {platform}",
                f"--file {ROOT}/release/docker/Dockerfile.{name}",
                "--tag ghcr.io/registrystack/breg-candidate:fixture",
                "--provenance=false",
                "--label org.opencontainers.image.source=https://example.invalid/source",
                "--label org.opencontainers.image.revision=0123456789abcdef0123456789abcdef01234567",
                "--label org.opencontainers.image.version=1.2.3",
                "--build-arg SOURCE_DATE_EPOCH=0",
                f"--metadata-file {self.tmp}/meta/metadata.json",
                f"--output type=oci,dest={self.tmp}/layout.oci,tar=false,"
                "rewrite-timestamp=true,compatibility-version=20",
                ".",
            ]
        )

    def test_default_command_line_is_the_amd64_release_command_line(self) -> None:
        result = self.run_script()
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual(
            [self.expected_build_call("breg", "linux/amd64")], self.build_calls()
        )

    def test_explicit_amd64_matches_the_default(self) -> None:
        result = self.run_script(RELEASE_IMAGE_PLATFORM="linux/amd64")
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual(
            [self.expected_build_call("breg", "linux/amd64")], self.build_calls()
        )

    def test_arm64_changes_only_the_platform(self) -> None:
        result = self.run_script(RELEASE_IMAGE_PLATFORM="linux/arm64")
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual(
            [self.expected_build_call("breg", "linux/arm64")], self.build_calls()
        )

    def test_unsupported_platforms_are_refused_before_any_docker_call(self) -> None:
        for platform in ("linux/arm", "linux/amd64,linux/arm64", "darwin/arm64", "arm64", ""):
            with self.subTest(platform=platform):
                self.log.write_text("", encoding="utf-8")
                result = self.run_script(RELEASE_IMAGE_PLATFORM=platform)
                self.assertEqual(2, result.returncode)
                self.assertIn("RELEASE_IMAGE_PLATFORM must be", result.stderr)
                self.assertEqual("", self.log.read_text(encoding="utf-8"))

    def test_functions_host_builds_the_reference_source(self) -> None:
        result = self.run_script("functions-host")
        self.assertEqual(0, result.returncode, result.stderr)
        reference = ROOT / "deploy/examples/business-registration"
        expected = self.expected_build_call("functions-host", "linux/amd64").replace(
            str(ROOT / "release/docker/Dockerfile.functions-host"),
            str(reference / "Dockerfile"),
        )
        expected = expected.replace("--metadata-file", "--build-arg FUNCTIONS_HOST_VERSION=1.2.3 --metadata-file")
        self.assertEqual([expected.removesuffix(".") + str(reference)], self.build_calls())

    def test_functions_host_validates_host_modules_in_build_context(self) -> None:
        # host.mjs imports these sibling modules, so the image needs the release source's bytes.
        for module in ("migrations.mjs", "store.mjs"):
            with self.subTest(module=module):
                self.assert_functions_host_validates_module(module)

    def assert_functions_host_validates_module(self, module: str) -> None:
        context = self.tmp / f"context-{module}"
        installer = context / "release/scripts/install-runtime-packages.sh"
        installer.parent.mkdir(parents=True)
        shutil.copy2(ROOT / "release/scripts/install-runtime-packages.sh", installer)
        reference = ROOT / "deploy/examples/business-registration"
        staged = context / "deploy/examples/business-registration"
        staged.mkdir(parents=True)
        for name in (
            ".dockerignore",
            "package.json",
            "package-lock.json",
            "host.mjs",
            "migrations.mjs",
            "store.mjs",
            "static-types.json",
            "egress-fetch.mjs",
        ):
            shutil.copy2(reference / name, staged / name)

        self.log.write_text("", encoding="utf-8")
        matching = self.run_script("functions-host", RELEASE_IMAGE_CONTEXT=str(context))
        self.assertEqual(0, matching.returncode, matching.stderr)

        (staged / module).unlink()
        self.log.write_text("", encoding="utf-8")
        missing = self.run_script("functions-host", RELEASE_IMAGE_CONTEXT=str(context))
        self.assertEqual(2, missing.returncode)
        self.assertIn(
            f"Functions host build context does not match release source: {module}",
            missing.stderr,
        )
        self.assertEqual("", self.log.read_text(encoding="utf-8"))

        (staged / module).write_text("// drifted\n", encoding="utf-8")
        self.log.write_text("", encoding="utf-8")
        drifted = self.run_script("functions-host", RELEASE_IMAGE_CONTEXT=str(context))
        self.assertEqual(2, drifted.returncode)
        self.assertIn(
            f"Functions host build context does not match release source: {module}",
            drifted.stderr,
        )
        self.assertEqual("", self.log.read_text(encoding="utf-8"))

        (staged / module).unlink()
        (staged / module).symlink_to(reference / module)
        self.log.write_text("", encoding="utf-8")
        symlinked = self.run_script("functions-host", RELEASE_IMAGE_CONTEXT=str(context))
        self.assertEqual(2, symlinked.returncode)
        self.assertIn(
            f"Functions host build context does not match release source: {module}",
            symlinked.stderr,
        )
        self.assertEqual("", self.log.read_text(encoding="utf-8"))

    def test_adapter_is_a_recognised_image(self) -> None:
        result = self.run_script("adapter")
        self.assertEqual(0, result.returncode, result.stderr)
        calls = self.build_calls()
        self.assertEqual(1, len(calls))
        self.assertIn(f"--file {ROOT}/release/docker/Dockerfile.adapter ", calls[0])
        self.assertIn("--platform linux/amd64 ", calls[0])

    def test_service_runtime_only_builds_a_local_layout_from_staged_inputs(self) -> None:
        name = "registry-service-runtime"
        context = self.tmp / "context"
        overrides = {"RELEASE_IMAGE_CONTEXT": str(context)}
        for source in ("release/scripts/install-runtime-packages.sh", "LICENSE", "THIRD_PARTY_NOTICES"):
            destination = context / source
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / source, destination)
        binary = context / "dist/image-bin" / name
        binary.parent.mkdir(parents=True)
        missing = self.run_script(name, **overrides)
        self.assertEqual(2, missing.returncode)
        self.assertIn("dist/image-bin/registry-service-runtime", missing.stderr)
        binary.write_bytes(b"staged")
        binary.chmod(0o755)
        push = self.run_script(name, **overrides, RELEASE_IMAGE_OCI_LAYOUT="")
        self.assertEqual(2, push.returncode)
        self.assertIn("RELEASE_IMAGE_OCI_LAYOUT", push.stderr)
        export = self.run_script(name, **overrides, RELEASE_IMAGE_CACHE_TO="type=registry,ref=fixture")
        self.assertEqual(2, export.returncode)
        self.assertIn("RELEASE_IMAGE_CACHE_TO", export.stderr)
        installer = context / "release/scripts/install-runtime-packages.sh"
        original = ROOT / "release/scripts/install-runtime-packages.sh"
        for invalid in ("missing", "symlink", "changed", "not executable"):
            with self.subTest(installer=invalid):
                installer.unlink()
                if invalid == "symlink":
                    installer.symlink_to(original)
                elif invalid == "changed":
                    installer.write_bytes(original.read_bytes() + b"\n")
                    installer.chmod(0o755)
                elif invalid == "not executable":
                    shutil.copyfile(original, installer)
                    installer.chmod(0o644)
                refused = self.run_script(name, **overrides)
                self.assertEqual(2, refused.returncode)
                self.assertIn("runtime package installer", refused.stderr)
                self.assertEqual("", self.log.read_text())
                if installer.is_symlink():
                    installer.unlink()
                shutil.copy2(original, installer)
        self.assertEqual("", self.log.read_text())
        result = self.run_script(name, **overrides)
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual([self.expected_build_call(name + "-standard", "linux/amd64")], self.build_calls())
        self.assertNotEqual(0, self.run_script(name, **overrides, RELEASE_IMAGE_PLATFORM="linux/arm64").returncode)
        tool = binary.with_name("registry-service-tools")
        shutil.copy2(binary, tool)
        for version in ("0.62.99", "0.62.0-nightly.20261229." + "a" * 40):
            early = self.run_script(tool.name, version=version, **overrides)
            self.assertEqual(2, early.returncode)
            self.assertIn("predates the standard roster", early.stderr)
        for version in ("0.63.0", "0.63.0-nightly.20261229." + "a" * 40):
            for image, recipe in ((name, name + "-standard"), (tool.name, tool.name)):
                selected = self.run_script(image, version=version, **overrides)
                self.assertEqual(0, selected.returncode, selected.stderr)
                self.assertIn(f"--file {ROOT}/release/docker/Dockerfile.{recipe} ", self.build_calls()[-1])
        result = self.run_script(tool.name, **overrides)
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual(self.expected_build_call(tool.name, "linux/amd64"), self.build_calls()[-1])
        self.assertNotEqual(0, self.run_script(tool.name, **overrides, RELEASE_IMAGE_OCI_LAYOUT="").returncode)

    def test_evidence_oid4vp_is_a_recognised_image(self) -> None:
        result = self.run_script("evidence-oid4vp")
        self.assertEqual(0, result.returncode, result.stderr)
        calls = self.build_calls()
        self.assertEqual(1, len(calls))
        self.assertIn(
            f"--file {ROOT}/release/docker/Dockerfile.evidence-oid4vp ", calls[0]
        )
        self.assertIn("--platform linux/amd64 ", calls[0])

    def test_compact_is_a_recognised_image(self) -> None:
        result = self.run_script("registry-compact")
        self.assertEqual(0, result.returncode, result.stderr)
        calls = self.build_calls()
        self.assertEqual(1, len(calls))
        self.assertIn(f"--file {ROOT}/release/docker/Dockerfile.registry-compact ", calls[0])
        self.assertIn("--platform linux/amd64 ", calls[0])

    def test_documents_is_a_recognised_image(self) -> None:
        result = self.run_script("documents")
        self.assertEqual(0, result.returncode, result.stderr)
        calls = self.build_calls()
        self.assertEqual(1, len(calls))
        self.assertIn(f"--file {ROOT}/release/docker/Dockerfile.documents ", calls[0])
        self.assertIn("--platform linux/amd64 ", calls[0])


if __name__ == "__main__":
    unittest.main()
