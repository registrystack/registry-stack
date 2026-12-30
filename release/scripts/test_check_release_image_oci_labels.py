#!/usr/bin/env python3
"""Focused tests for the release image OCI label checker."""

from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path


SCRIPT = Path(__file__).with_name("check-release-image-oci-labels.py")
SMOKE_SCRIPT = Path(__file__).with_name("smoke-release-image-oci-labels.sh")
ROOT = SCRIPT.parents[2]
IMAGE_REF = "example.invalid/relay@sha256:" + "a" * 64
SOURCE = "https://github.com/registrystack/registry-stack"
REVISION = "b" * 40
VERSION = "v0.19.1"
EXPECTED_POLICY_LABEL = "org.registrystack.release.policy"
EXPECTED_POLICY = "verified"
RUNTIME_IDENTITY_LABELS = {
    "org.registrystack.runtime.uid": "65532",
    "org.registrystack.runtime.gid": "65532",
}
BUILDKIT_IMAGE = (
    "ghcr.io/registrystack/buildkit:v0.31.2@sha256:"
    "2f5adac4ecd194d9f8c10b7b5d7bceb5186853db1b26e5abd3a657af0b7e26ec"
)
BUILDKIT_REPO_DIGEST = "ghcr.io/registrystack/buildkit@sha256:2f5adac4ecd194d9f8c10b7b5d7bceb5186853db1b26e5abd3a657af0b7e26ec"


def load_module():
    spec = importlib.util.spec_from_file_location(
        "check_release_image_oci_labels", SCRIPT
    )
    if spec is None or spec.loader is None:
        raise ImportError(f"could not load module spec from {SCRIPT}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def config_json(labels: object, *, user: str = "65532") -> str:
    if isinstance(labels, dict):
        labels = {**RUNTIME_IDENTITY_LABELS, **labels}
    return json.dumps({"User": user, "Labels": labels})


def write_oci_layout(layout: Path, labels: dict[str, str]) -> Path:
    labels = {**RUNTIME_IDENTITY_LABELS, **labels}
    blobs = layout / "blobs/sha256"
    blobs.mkdir(parents=True)

    def write_blob(document: dict[str, object]) -> str:
        content = json.dumps(document, sort_keys=True, separators=(",", ":")).encode()
        value = hashlib.sha256(content).hexdigest()
        (blobs / value).write_bytes(content)
        return f"sha256:{value}"

    config_digest = write_blob(
        {
            "architecture": "amd64",
            "os": "linux",
            "config": {"User": "65532", "Labels": labels},
            "rootfs": {"type": "layers", "diff_ids": []},
        }
    )
    manifest_digest = write_blob(
        {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": config_digest,
                "size": 0,
            },
            "layers": [],
        }
    )
    (layout / "index.json").write_text(
        json.dumps(
            {
                "schemaVersion": 2,
                "manifests": [
                    {
                        "mediaType": "application/vnd.oci.image.manifest.v1+json",
                        "digest": manifest_digest,
                        "size": 0,
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    return blobs / config_digest.removeprefix("sha256:")


class ReleaseImageOciLabelsTest(unittest.TestCase):
    def setUp(self) -> None:
        self.module = load_module()
        self.argv = [
            IMAGE_REF,
            "--source",
            SOURCE,
            "--revision",
            REVISION,
            "--version",
            VERSION,
        ]

    def run_with_inspect(
        self,
        *,
        stdout: str = "",
        stderr: str = "",
        returncode: int = 0,
        extra_args: list[str] | None = None,
    ) -> tuple[int, str, str, unittest.mock.Mock]:
        completed = subprocess.CompletedProcess(
            args=[], returncode=returncode, stdout=stdout, stderr=stderr
        )
        run = unittest.mock.Mock(return_value=completed)
        captured_stdout = io.StringIO()
        captured_stderr = io.StringIO()
        with (
            unittest.mock.patch.object(self.module.subprocess, "run", run),
            contextlib.redirect_stdout(captured_stdout),
            contextlib.redirect_stderr(captured_stderr),
        ):
            result = self.module.main(self.argv + (extra_args or []))
        return result, captured_stdout.getvalue(), captured_stderr.getvalue(), run

    def test_default_inspection_reads_full_image_config_and_accepts_exact_labels(
        self,
    ) -> None:
        labels = {
            "org.opencontainers.image.source": SOURCE,
            "org.opencontainers.image.revision": REVISION,
            "org.opencontainers.image.version": VERSION,
        }

        result, stdout, stderr, run = self.run_with_inspect(
            stdout=config_json(labels)
        )

        self.assertEqual(0, result, stderr)
        self.assertIn("verified release image OCI labels", stdout)
        run.assert_called_once_with(
            [
                "docker",
                "buildx",
                "imagetools",
                "inspect",
                "--format",
                "{{json .Image.Config}}",
                IMAGE_REF,
            ],
            check=False,
            capture_output=True,
            text=True,
        )

    def test_oci_layout_is_verified_without_registry_inspection(self) -> None:
        labels = {
            "org.opencontainers.image.source": SOURCE,
            "org.opencontainers.image.revision": REVISION,
            "org.opencontainers.image.version": VERSION,
        }
        with tempfile.TemporaryDirectory() as temporary:
            layout = Path(temporary) / "layout"
            write_oci_layout(layout, labels)
            self.argv[0] = f"oci-layout://{layout}"
            result, stdout, stderr, run = self.run_with_inspect()

        self.assertEqual(0, result, stderr)
        self.assertIn("verified release image OCI labels", stdout)
        run.assert_not_called()

    def test_oci_layout_rejects_corrupted_config_blob(self) -> None:
        labels = {
            "org.opencontainers.image.source": SOURCE,
            "org.opencontainers.image.revision": REVISION,
            "org.opencontainers.image.version": VERSION,
        }
        with tempfile.TemporaryDirectory() as temporary:
            layout = Path(temporary) / "layout"
            config_blob = write_oci_layout(layout, labels)
            config_blob.write_bytes(config_blob.read_bytes() + b"corrupt")
            self.argv[0] = f"oci-layout://{layout}"
            result, _, stderr, run = self.run_with_inspect()

        self.assertEqual(1, result)
        self.assertIn("OCI blob digest mismatch", stderr)
        run.assert_not_called()

    def test_inspection_command_failure_is_rejected(self) -> None:
        result, _, stderr, _ = self.run_with_inspect(
            returncode=1, stderr="template evaluation failed"
        )

        self.assertEqual(1, result)
        self.assertIn("imagetools inspect failed", stderr)
        self.assertIn("template evaluation failed", stderr)

    def test_default_inspection_falls_back_from_index_to_linux_amd64_manifest(
        self,
    ) -> None:
        application_digest = "sha256:" + "c" * 64
        labels = {
            "org.opencontainers.image.source": SOURCE,
            "org.opencontainers.image.revision": REVISION,
            "org.opencontainers.image.version": VERSION,
        }
        run = unittest.mock.Mock(
            side_effect=[
                subprocess.CompletedProcess(
                    args=[],
                    returncode=1,
                    stdout="",
                    stderr='template: :1: executing "" at <.Image.Config>: cannot evaluate field Config',
                ),
                subprocess.CompletedProcess(
                    args=[],
                    returncode=0,
                    stdout=json.dumps(
                        {
                            "manifests": [
                                {
                                    "digest": application_digest,
                                    "platform": {
                                        "os": "linux",
                                        "architecture": "amd64",
                                    },
                                }
                            ]
                        }
                    ),
                    stderr="",
                ),
                subprocess.CompletedProcess(
                    args=[], returncode=0, stdout=config_json(labels), stderr=""
                ),
            ]
        )

        with unittest.mock.patch.object(self.module.subprocess, "run", run):
            config = self.module.inspect_image_config(
                IMAGE_REF, self.module.DEFAULT_FORMAT_TEMPLATE
            )

        self.assertEqual({**RUNTIME_IDENTITY_LABELS, **labels}, config["Labels"])
        self.assertEqual(3, run.call_count)
        self.assertEqual(
            ["docker", "buildx", "imagetools", "inspect", "--raw", IMAGE_REF],
            run.call_args_list[1].args[0],
        )
        self.assertEqual(
            f"example.invalid/relay@{application_digest}",
            run.call_args_list[2].args[0][-1],
        )

    def test_invalid_json_is_rejected(self) -> None:
        result, _, stderr, _ = self.run_with_inspect(stdout="not json")

        self.assertEqual(1, result)
        self.assertIn("invalid image config JSON", stderr)

    def test_missing_labels_object_is_rejected(self) -> None:
        result, _, stderr, _ = self.run_with_inspect(stdout=json.dumps({}))

        self.assertEqual(1, result)
        self.assertIn("missing the Labels object", stderr)

    def test_runtime_identity_must_match_the_declared_nonroot_user(self) -> None:
        labels = {
            "org.opencontainers.image.source": SOURCE,
            "org.opencontainers.image.revision": REVISION,
            "org.opencontainers.image.version": VERSION,
        }
        result, _, stderr, _ = self.run_with_inspect(
            stdout=config_json(labels, user="0")
        )
        self.assertEqual(1, result)
        self.assertIn("config User", stderr)

        for label in RUNTIME_IDENTITY_LABELS:
            mismatched = {**labels, **RUNTIME_IDENTITY_LABELS, label: "1000"}
            result, _, stderr, _ = self.run_with_inspect(
                stdout=json.dumps({"User": "65532", "Labels": mismatched})
            )
            self.assertEqual(1, result)
            self.assertIn(label, stderr)

    def test_non_object_labels_are_rejected(self) -> None:
        result, _, stderr, _ = self.run_with_inspect(stdout=config_json(None))

        self.assertEqual(1, result)
        self.assertIn("Labels", stderr)
        self.assertIn("must be a JSON object", stderr)

    def test_missing_required_label_is_rejected(self) -> None:
        labels = {
            "org.opencontainers.image.source": SOURCE,
            "org.opencontainers.image.revision": REVISION,
        }

        result, _, stderr, _ = self.run_with_inspect(stdout=config_json(labels))

        self.assertEqual(1, result)
        self.assertIn("missing required OCI label", stderr)
        self.assertIn("org.opencontainers.image.version", stderr)

    def test_wrong_label_value_is_rejected(self) -> None:
        labels = {
            "org.opencontainers.image.source": SOURCE,
            "org.opencontainers.image.revision": "wrong",
            "org.opencontainers.image.version": VERSION,
        }

        result, _, stderr, _ = self.run_with_inspect(stdout=config_json(labels))

        self.assertEqual(1, result)
        self.assertIn("org.opencontainers.image.revision", stderr)
        self.assertIn("expected exactly", stderr)

    def test_additional_expected_label_is_verified(self) -> None:
        labels = {
            "org.opencontainers.image.source": SOURCE,
            "org.opencontainers.image.revision": REVISION,
            "org.opencontainers.image.version": VERSION,
            EXPECTED_POLICY_LABEL: EXPECTED_POLICY,
        }

        result, _, stderr, _ = self.run_with_inspect(
            stdout=config_json(labels),
            extra_args=[
                "--expected-label",
                f"{EXPECTED_POLICY_LABEL}={EXPECTED_POLICY}",
            ],
        )

        self.assertEqual(0, result, stderr)

    def test_missing_additional_expected_label_is_rejected(self) -> None:
        labels = {
            "org.opencontainers.image.source": SOURCE,
            "org.opencontainers.image.revision": REVISION,
            "org.opencontainers.image.version": VERSION,
        }

        result, _, stderr, _ = self.run_with_inspect(
            stdout=config_json(labels),
            extra_args=[
                "--expected-label",
                f"{EXPECTED_POLICY_LABEL}={EXPECTED_POLICY}",
            ],
        )

        self.assertEqual(1, result)
        self.assertIn(EXPECTED_POLICY_LABEL, stderr)

    def test_malformed_additional_expected_label_is_rejected(self) -> None:
        result, _, stderr, _ = self.run_with_inspect(
            stdout=config_json(
                {
                    "org.opencontainers.image.source": SOURCE,
                    "org.opencontainers.image.revision": REVISION,
                    "org.opencontainers.image.version": VERSION,
                }
            ),
            extra_args=["--expected-label", "missing-separator"],
        )

        self.assertEqual(1, result)
        self.assertIn("KEY=VALUE", stderr)

    def test_format_template_override_is_passed_to_docker(self) -> None:
        result, _, stderr, run = self.run_with_inspect(
            returncode=1,
            stderr="cannot evaluate field config",
            extra_args=["--format-template", "{{json .Image.config}}"],
        )

        self.assertEqual(1, result)
        self.assertIn("cannot evaluate field config", stderr)
        self.assertEqual("{{json .Image.config}}", run.call_args.args[0][5])


class ReleaseImageBuildWrapperTest(unittest.TestCase):
    def run_wrapper(
        self,
        *,
        builder_inspect: str,
        builder_containers: str,
        builder_container_image: str,
        buildkit_repo_digests: str = BUILDKIT_REPO_DIGEST,
        oci_layout: bool = False,
        mismatched_installer: bool = False,
    ) -> subprocess.CompletedProcess[str]:
        image_builder = ROOT / "release/scripts/build-release-image.sh"
        with tempfile.TemporaryDirectory() as temporary:
            fake_bin = Path(temporary) / "bin"
            fake_bin.mkdir()
            fake_docker = fake_bin / "docker"
            fake_docker.write_text(
                "#!/usr/bin/env bash\n"
                "set -euo pipefail\n"
                "if [[ \"${1:-} ${2:-}\" == 'buildx build' ]]; then "
                "printf 'BUILD_ARGS'; printf ' <%s>' \"$@\"; printf '\\n'; fi\n"
                "case \"${1:-} ${2:-}\" in\n"
                "  'buildx version') echo 'github.com/docker/buildx v0.33.0 test' ;;\n"
                "  'buildx inspect') printf '%s\\n' \"${BUILDER_INSPECT}\" ;;\n"
                "  'ps --all') printf '%s\\n' \"${BUILDER_CONTAINERS}\" ;;\n"
                "  'inspect --format') printf '%s\\n' \"${BUILDER_CONTAINER_IMAGE}\" ;;\n"
                "  'image inspect') printf '%s\\n' \"${BUILDKIT_REPO_DIGESTS}\" ;;\n"
                "esac\n",
                encoding="utf-8",
            )
            fake_docker.chmod(0o755)
            metadata = Path(temporary) / "metadata.json"
            environment = os.environ.copy()
            environment.update(
                {
                    "PATH": f"{fake_bin}{os.pathsep}{environment['PATH']}",
                    "RELEASE_BUILDX_BUILDER": "release-builder",
                    "BUILDER_INSPECT": builder_inspect,
                    "BUILDER_CONTAINERS": builder_containers,
                    "BUILDER_CONTAINER_IMAGE": builder_container_image,
                    "BUILDKIT_REPO_DIGESTS": buildkit_repo_digests,
                }
            )
            if oci_layout:
                environment["RELEASE_IMAGE_OCI_LAYOUT"] = str(
                    Path(temporary) / "layout"
                )
            if mismatched_installer:
                context = Path(temporary) / "context"
                installer = context / "release/scripts/install-runtime-packages.sh"
                installer.parent.mkdir(parents=True)
                installer.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                environment["RELEASE_IMAGE_CONTEXT"] = str(context)
            return subprocess.run(
                [
                    str(image_builder),
                    "evidence",
                    "example.invalid/evidence:test",
                    SOURCE,
                    REVISION,
                    VERSION,
                    str(metadata),
                ],
                cwd=ROOT,
                text=True,
                capture_output=True,
                check=False,
                env=environment,
            )

    def test_reused_builder_requires_pinned_standard_buildkit_container(self) -> None:
        result = self.run_wrapper(
            builder_inspect="Driver: docker-container\nBuildKit version: v0.31.2",
            builder_containers="buildx_buildkit_release-builder0",
            builder_container_image=BUILDKIT_IMAGE,
        )

        self.assertEqual(0, result.returncode, result.stderr)
        self.assertNotIn("--provenance=false", result.stdout)
        self.assertNotIn(EXPECTED_POLICY_LABEL, result.stdout)

    def test_retained_oci_layout_disables_timestamped_provenance(self) -> None:
        result = self.run_wrapper(
            builder_inspect="Driver: docker-container\nBuildKit version: v0.31.2",
            builder_containers="buildx_buildkit_release-builder0",
            builder_container_image=BUILDKIT_IMAGE,
            oci_layout=True,
        )

        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("--provenance=false", result.stdout)

    def test_reused_builder_rejects_non_container_driver(self) -> None:
        result = self.run_wrapper(
            builder_inspect="Driver: docker\nBuildKit version: v0.31.2",
            builder_containers="buildx_buildkit_release-builder0",
            builder_container_image=BUILDKIT_IMAGE,
        )

        self.assertNotEqual(0, result.returncode)
        self.assertIn("must use the docker-container driver", result.stderr)

    def test_reused_builder_rejects_unpinned_container_image(self) -> None:
        result = self.run_wrapper(
            builder_inspect="Driver: docker-container\nBuildKit version: v0.31.2",
            builder_containers="buildx_buildkit_release-builder0",
            builder_container_image="ghcr.io/registrystack/buildkit:v0.31.2",
        )

        self.assertNotEqual(0, result.returncode)
        self.assertIn("must use", result.stderr)
        self.assertIn("must use", result.stderr)

    def test_reused_builder_rejects_wrong_repo_digest(self) -> None:
        result = self.run_wrapper(
            builder_inspect="Driver: docker-container\nBuildKit version: v0.31.2",
            builder_containers="buildx_buildkit_release-builder0",
            builder_container_image=BUILDKIT_IMAGE,
            buildkit_repo_digests="ghcr.io/registrystack/buildkit@sha256:" + "0" * 64,
        )

        self.assertNotEqual(0, result.returncode)
        self.assertIn("must resolve", result.stderr)

    def test_reused_builder_rejects_nonstandard_container_shape(self) -> None:
        result = self.run_wrapper(
            builder_inspect="Driver: docker-container\nBuildKit version: v0.31.2",
            builder_containers="buildx_buildkit_release-builder0\nbuildx_buildkit_release-builder1",
            builder_container_image=BUILDKIT_IMAGE,
        )

        self.assertNotEqual(0, result.returncode)
        self.assertIn("must have exactly one standard BuildKit container", result.stderr)

    def test_external_context_rejects_substituted_runtime_package_installer(self) -> None:
        result = self.run_wrapper(
            builder_inspect="Driver: docker-container\nBuildKit version: v0.31.2",
            builder_containers="buildx_buildkit_release-builder0",
            builder_container_image=BUILDKIT_IMAGE,
            mismatched_installer=True,
        )

        self.assertNotEqual(0, result.returncode)
        self.assertIn(
            "fixed runtime package installer does not match the release source",
            result.stderr,
        )


class ReleaseImageOciLabelsSmokeTest(unittest.TestCase):
    def test_smoke_builds_all_release_dockerfiles_via_shared_wrapper(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fake_bin = Path(temporary) / "bin"
            fake_bin.mkdir()
            docker_log = Path(temporary) / "docker.log"
            checker_log = Path(temporary) / "checker.log"
            fake_docker = fake_bin / "docker"
            fake_docker.write_text(
                "#!/usr/bin/env bash\n"
                "set -euo pipefail\n"
                "{ printf 'BEGIN\\n'; printf '%s\\n' \"$@\"; printf 'END\\n'; } "
                '>> "${DOCKER_LOG}"\n'
                'case "$*" in\n'
                "  'buildx version') echo 'github.com/docker/buildx v0.33.0 test' ;;\n"
                "  'buildx create '* )\n"
                "    for ((argument = 1; argument <= $#; argument++)); do\n"
                "      if [[ \"${!argument}\" == '--name' ]]; then\n"
                "        next=$((argument + 1))\n"
                '        printf \'buildx_buildkit_%s0\\n\' "${!next}" > "${DOCKER_STATE}"\n'
                "      fi\n"
                "    done ;;\n"
                "  'buildx inspect '* ) printf 'Driver: docker-container\\nBuildKit version: v0.31.2\\n' ;;\n"
                "  'ps --all '* ) cat \"${DOCKER_STATE}\" ;;\n"
                "  'inspect --format '* )\n"
                "    echo 'ghcr.io/registrystack/buildkit:v0.31.2@sha256:2f5adac4ecd194d9f8c10b7b5d7bceb5186853db1b26e5abd3a657af0b7e26ec' ;;\n"
                "  'image inspect '* ) echo 'ghcr.io/registrystack/buildkit@sha256:2f5adac4ecd194d9f8c10b7b5d7bceb5186853db1b26e5abd3a657af0b7e26ec' ;;\n"
                "  'port '* ) echo '127.0.0.1:5000' ;;\n"
                "  'buildx build '* )\n"
                '    "$TEST_PYTHON" - "${!#}" >> "$STAGED_LOG" <<\'PY\'\n'
                "import json, os, sys\n"
                "from pathlib import Path\n"
                "inputs = (Path(sys.argv[1]) / 'dist/image-bin').iterdir()\n"
                "print(json.dumps({p.name: p.stat().st_mtime_ns for p in inputs if os.access(p, os.X_OK)}))\n"
                "PY\n"
                "    ;;\n"
                "esac\n",
                encoding="utf-8",
            )
            fake_docker.chmod(0o755)
            fake_python = fake_bin / "python3"
            fake_python.write_text(
                "#!/usr/bin/env bash\n"
                "set -euo pipefail\n"
                "{ printf 'BEGIN\\n'; printf '%s\\n' \"$@\"; printf 'END\\n'; } "
                '>> "${CHECKER_LOG}"\n'
                'case "$*" in\n'
                '  *release_roster.py*standard-service-images*) exec "$TEST_PYTHON" "$@" ;;\n'
                "  *check-release-image-oci-labels.py*missing-version*|"
                "*check-release-image-oci-labels.py*wrong-revision*|"
                "*check-release-image-oci-labels.py*'{{json .Image.config}}'*) "
                "exit 1 ;;\n"
                "esac\n",
                encoding="utf-8",
            )
            fake_python.chmod(0o755)
            environment = os.environ.copy()
            environment["PATH"] = f"{fake_bin}{os.pathsep}{environment['PATH']}"
            environment["DOCKER_LOG"] = str(docker_log)
            environment["DOCKER_STATE"] = str(Path(temporary) / "docker-state")
            environment["CHECKER_LOG"] = str(checker_log)
            staged_log = Path(temporary) / "staged.log"
            environment["STAGED_LOG"] = str(staged_log)
            environment["TEST_PYTHON"] = sys.executable

            result = subprocess.run(
                [str(SMOKE_SCRIPT)],
                cwd=ROOT,
                text=True,
                capture_output=True,
                check=False,
                env=environment,
            )

            self.assertEqual(0, result.returncode, result.stderr)

            def read_calls(path: Path) -> list[list[str]]:
                calls: list[list[str]] = []
                current: list[str] | None = None
                for line in path.read_text(encoding="utf-8").splitlines():
                    if line == "BEGIN":
                        current = []
                    elif line == "END":
                        self.assertIsNotNone(current)
                        calls.append(current or [])
                        current = None
                    else:
                        self.assertIsNotNone(current)
                        current.append(line)
                self.assertIsNone(current)
                return calls

            build_calls = [
                call for call in read_calls(docker_log) if call[:2] == ["buildx", "build"]
            ]
            self.assertEqual(38, len(build_calls))
            dockerfiles = []
            for call in build_calls:
                self.assertEqual(["buildx", "build"], call[:2])
                self.assertIn("--builder", call)
                self.assertIn("--platform", call)
                self.assertEqual("linux/amd64", call[call.index("--platform") + 1])
                self.assertIn("--provenance=false", call)
                self.assertIn("--no-cache", call)
                self.assertIn("--build-arg", call)
                self.assertEqual(
                    "SOURCE_DATE_EPOCH=0", call[call.index("--build-arg") + 1]
                )
                output = call[call.index("--output") + 1]
                self.assertTrue(output.startswith("type=oci,dest="), output)
                self.assertTrue(
                    output.endswith(
                        ",tar=false,rewrite-timestamp=true,compatibility-version=20"
                    ),
                    output,
                )
                dockerfiles.append(call[call.index("--file") + 1])

            self.assertEqual(
                {
                    str(ROOT / "release/docker/Dockerfile.discovery"),
                    str(ROOT / "release/docker/Dockerfile.evidence"),
                    str(ROOT / "release/docker/Dockerfile.evidence-oid4vci"),
                    str(ROOT / "release/docker/Dockerfile.evidence-oid4vp"),
                    str(ROOT / "release/docker/Dockerfile.registry-document-generation"),
                    str(ROOT / "release/docker/Dockerfile.breg"),
                    str(ROOT / "release/docker/Dockerfile.breg-mcp"),
                    str(ROOT / "release/docker/Dockerfile.breg-review"),
                    str(ROOT / "release/docker/Dockerfile.casework"),
                    str(ROOT / "release/docker/Dockerfile.booking"),
                    str(ROOT / "release/docker/Dockerfile.notifications"),
                    str(ROOT / "release/docker/Dockerfile.adapter"),
                    str(ROOT / "release/docker/Dockerfile.documents"),
                    str(ROOT / "release/docker/Dockerfile.registry-session"),
                    str(ROOT / "release/docker/Dockerfile.registry-service-runtime"),
                    str(ROOT / "release/docker/Dockerfile.registry-service-runtime-standard"),
                    str(ROOT / "release/docker/Dockerfile.registry-service-tools"),
                    str(ROOT / "release/docker/Dockerfile.registry-compact"),
                },
                set(dockerfiles),
            )
            self.assertEqual(
                4,
                dockerfiles.count(
                    str(ROOT / "release/docker/Dockerfile.evidence")
                ),
            )
            for name in (
                "discovery",
                "evidence-oid4vci",
                "evidence-oid4vp",
                "registry-document-generation",
                "breg",
                "breg-mcp",
                "breg-review",
                "casework",
                "booking",
                "notifications",
                "adapter",
                "documents",
                "registry-session",
                "registry-service-runtime",
                "registry-service-runtime-standard",
                "registry-service-tools",
                "registry-compact",
            ):
                self.assertEqual(
                    2,
                    dockerfiles.count(str(ROOT / f"release/docker/Dockerfile.{name}")),
                )
            # Each build sees an executable stand-in for every binary a
            # release Dockerfile installs, including the operator tools the
            # stateful product images carry beside their runtime.
            snapshots = [
                json.loads(line)
                for line in staged_log.read_text(encoding="utf-8").splitlines()
            ]
            for name in ("registry-service-runtime-standard", "registry-service-tools"):
                recipe = ROOT / f"release/docker/Dockerfile.{name}"
                first, second = [
                    inputs
                    for path, inputs in zip(dockerfiles, snapshots, strict=True)
                    if path == str(recipe)
                ]
                for line in recipe.read_text().splitlines():
                    if line.startswith("COPY --chmod=0755 dist/image-bin/"):
                        binary = Path(line.split()[2]).name
                        with self.subTest(image=name, binary=binary):
                            self.assertIn(binary, first)
                            self.assertIn(binary, second)
                            self.assertNotEqual(first[binary], second[binary])
            staged = {tuple(sorted(inputs)) for inputs in snapshots}
            self.assertEqual(
                {
                    tuple(
                        sorted(
                            (
                                "evidence",
                                "evidence-oid4vci",
                                "evidence-oid4vp",
                                "registry-document-generation",
                                "discovery",
                                "breg",
                                "breg-mcp",
                                "breg-review",
                                "bregctl",
                                "casework",
                                "caseworkctl",
                                "booking",
                                "bookingctl",
                                "notifications",
                                "notificationsctl",
                                "adapter",
                                "adapterctl",
                                "documents",
                                "documentsctl",
                                "registry-session",
                                "registry-service-runtime",
                                "registry-service-tools",
                                "evidencectl",
                                "flow",
                                "discoveryctl",
                                "flow-host",
                                "flow-runtime",
                                "registry-mcp",
                                "confirmation",
                                "registry-compact",
                            )
                        )
                    )
                },
                staged,
            )
            python_calls = read_calls(checker_log)
            inspected_layouts = {
                call[1]
                for call in python_calls
                if len(call) > 1
                and call[0].endswith("check-release-image-oci-labels.py")
                and "/correct-" in call[1]
            }
            self.assertEqual(
                {
                    "correct-discovery-first",
                    "correct-evidence-first",
                    "correct-evidence-oid4vci-first",
                    "correct-evidence-oid4vp-first",
                    "correct-registry-document-generation-first",
                    "correct-breg-first",
                    "correct-breg-mcp-first",
                    "correct-breg-review-first",
                    "correct-casework-first",
                    "correct-booking-first",
                    "correct-notifications-first",
                    "correct-adapter-first",
                    "correct-documents-first",
                    "correct-registry-session-first",
                    "correct-registry-service-runtime-first",
                    "correct-registry-service-runtime-standard-first",
                    "correct-registry-service-tools-first",
                    "correct-registry-compact-first",
                },
                {
                    Path(layout.removeprefix("oci-layout://")).name
                    for layout in inspected_layouts
                },
            )
            evidence_checks = [
                call
                for call in python_calls
                if call
                and call[0].endswith("check-release-image-oci-labels.py")
                and len(call) > 1
                and "correct-evidence-first" in call[1]
                and "--format-template" not in call
            ]
            self.assertEqual(1, len(evidence_checks))
            self.assertNotIn("--expected-label", evidence_checks[0])
            comparisons = [
                call
                for call in python_calls
                if call and call[0].endswith("compare-release-image-layouts.py")
            ]
            self.assertEqual(19, len(comparisons))
            self.assertIn(
                (
                    "correct-registry-service-runtime-first",
                    "correct-registry-service-runtime-second",
                ),
                [tuple(Path(arg).name for arg in call[1:]) for call in comparisons],
            )
            self.assertEqual(1, sum("--rootfs-only" in call for call in comparisons))


if __name__ == "__main__":
    unittest.main()
