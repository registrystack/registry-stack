#!/usr/bin/env python3
from __future__ import annotations

import hashlib
import json
import importlib.util
import os
import re
import subprocess
import sys
import tempfile
import unittest
from itertools import pairwise
from unittest import mock
from pathlib import Path

import yaml


SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import release_roster  # noqa: E402


ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github" / "workflows"
LATEST_RELEASE_HELPER = ROOT / "release/scripts/verify_latest_published_release.py"
LINUX_NODE_BUILD_HELPER = ROOT / "release/scripts/build-linux-node-client"
SETUP_GO_ACTION = "actions/setup-go@d8cbb8045d7f43706b9177cceb36c1f91a6644d5"
# Go builds AWS-LC-FIPS and is not shipped. Every hosted job installs this one
# release, and every cache that holds its output names it.
GO_VERSION = "1.27.2"
GO_CACHE_TOKEN_RE = re.compile(r"\bgo-([0-9]+(?:\.[0-9]+)+)")


def workflow(name: str) -> tuple[str, dict]:
    text = (WORKFLOWS / name).read_text(encoding="utf-8")
    return text, yaml.safe_load(text)


def step_run(document: dict, job: str, name: str) -> str:
    return next(
        step["run"]
        for step in document["jobs"][job]["steps"]
        if step.get("name") == name
    )


def assert_pinned_go(test: unittest.TestCase, document: dict, job: str) -> None:
    step = next(
        item
        for item in document["jobs"][job]["steps"]
        if item.get("name") == "Install Go for the AWS-LC-FIPS source build"
    )
    test.assertEqual(step["uses"], SETUP_GO_ACTION)
    test.assertEqual(step["with"], {"go-version": GO_VERSION, "cache": False})


def verify_latest_release_fixture(
    metadata: list[dict],
    expected_tag: str,
    expected_sha256: str,
) -> subprocess.CompletedProcess[str]:
    with tempfile.TemporaryDirectory() as temporary_directory:
        metadata_path = Path(temporary_directory) / "release.json"
        metadata_path.write_text(json.dumps(metadata), encoding="utf-8")
        return subprocess.run(
            [
                "python3",
                str(LATEST_RELEASE_HELPER),
                "--metadata",
                str(metadata_path),
                "--expected-tag",
                expected_tag,
                "--expected-sha256",
                expected_sha256,
            ],
            capture_output=True,
            text=True,
            check=False,
        )


class EvidenceDevelopmentWorkflowStructureTest(unittest.TestCase):
    def test_pins_go_for_every_native_build_and_cache_identity(self) -> None:
        _, document = workflow("evidence-dev.yml")
        for job in ("build", "clients"):
            assert_pinned_go(self, document, job)
            self.assertEqual(
                document["jobs"][job]["env"]["AWS_LC_FIPS_SYS_STATIC"],
                "1",
            )
            cache = next(
                step
                for step in document["jobs"][job]["steps"]
                if "Cargo cache" in step.get("name", "")
            )
            self.assertIn(f"go-{GO_VERSION}", cache["with"]["key"])

    def test_native_build_selects_the_installed_toolchain(self) -> None:
        # Without the override, rustup adds rust-toolchain.toml's rustfmt and
        # clippy in a second install, which the ubuntu-24.04-arm image refuses
        # as a file conflict. The build needs neither component.
        import tomllib

        _, document = workflow("evidence-dev.yml")
        channel = tomllib.loads(
            (ROOT / "rust-toolchain.toml").read_text(encoding="utf-8")
        )["toolchain"]["channel"]
        job = document["jobs"]["build"]
        self.assertEqual(job["env"]["RUSTUP_TOOLCHAIN"], channel)
        native = step_run(
            document, "build", "Build native Evidence development binaries"
        )
        self.assertIn(
            f"rustup toolchain install {channel} \\\n  --profile minimal", native
        )

    def test_is_manual_main_only_with_one_narrow_publication_job(self) -> None:
        text, document = workflow("evidence-dev.yml")
        trigger = text.split("permissions:", 1)[0]
        self.assertIn("workflow_dispatch:", trigger)
        self.assertNotIn("push:", trigger)
        self.assertNotIn("pull_request:", trigger)
        self.assertNotIn("schedule:", trigger)
        self.assertEqual(
            list(document["jobs"]),
            ["validate", "build", "clients", "assemble", "publish"],
        )
        self.assertEqual(
            document["jobs"]["validate"]["permissions"],
            {"actions": "read", "contents": "read"},
        )
        self.assertEqual(
            document["jobs"]["clients"]["permissions"],
            {"contents": "read"},
        )
        self.assertEqual(
            document["jobs"]["assemble"]["permissions"],
            {"actions": "read", "contents": "read"},
        )
        self.assertEqual(
            document["jobs"]["publish"]["permissions"],
            {"actions": "read", "contents": "write"},
        )
        self.assertEqual(text.count("contents: write"), 1)
        publish_uses = {
            step.get("uses", "") for step in document["jobs"]["publish"]["steps"]
        }
        self.assertFalse(
            any(action.startswith("actions/checkout@") for action in publish_uses)
        )

    def test_binds_a_unique_dev_tag_to_successful_protected_main(self) -> None:
        _, document = workflow("evidence-dev.yml")
        validation = step_run(
            document,
            "validate",
            "Validate manual source and successful CI",
        )
        self.assertIn('"${GITHUB_REF}" != refs/heads/main', validation)
        self.assertIn(
            '"$(git rev-parse refs/remotes/origin/main)" != "${GITHUB_SHA}"',
            validation,
        )
        self.assertIn(
            "actions/workflows/ci.yml/runs?head_sha=${GITHUB_SHA}", validation
        )
        self.assertIn('.event == "push"', validation)
        self.assertIn(
            'tag="v${version}-dev.${GITHUB_RUN_ID}.${GITHUB_RUN_ATTEMPT}"',
            validation,
        )
        self.assertIn("Cannot prove development tag ${tag} is absent", validation)
        for job_name in ("build", "assemble"):
            checkout = next(
                step
                for step in document["jobs"][job_name]["steps"]
                if step.get("uses", "").startswith("actions/checkout@")
            )
            self.assertEqual(
                checkout["with"]["ref"],
                "${{ needs.validate.outputs.source_sha }}",
            )
            self.assertFalse(checkout["with"]["persist-credentials"])

    def test_builds_and_smokes_the_released_toolset_shape(self) -> None:
        _, document = workflow("evidence-dev.yml")
        matrix = document["jobs"]["build"]["strategy"]["matrix"]["include"]
        self.assertEqual(
            {(entry["target"], entry["asset"]) for entry in matrix},
            {
                ("x86_64-unknown-linux-gnu", "linux-amd64"),
                ("aarch64-unknown-linux-gnu", "linux-arm64"),
                ("aarch64-apple-darwin", "macos-arm64"),
            },
        )
        build = step_run(
            document,
            "build",
            "Build native Evidence development binaries",
        )
        for package in (
            "registry-evidence",
            "registry-evidencectl",
            "registry-evidence-oid4vci",
        ):
            self.assertIn(f"-p {package}", build)
        self.assertIn("cargo build --release --locked", build)
        self.assertIn("for binary in evidence evidencectl evidence-oid4vci", build)

        assemble = step_run(
            document,
            "assemble",
            "Assemble development assets and checksums",
        )
        smoke = step_run(
            document,
            "assemble",
            "Smoke the development installer before publication",
        )
        self.assertIn('$0 == "default_version=\\"\\""', assemble)
        self.assertIn("registry.evidence-development-build/v1", assemble)
        self.assertIn("sha256sum --", assemble)
        self.assertIn("EVIDENCECTL_ASSET_DIR", smoke)
        self.assertIn("bash development-assets/evidencectl-install.sh", smoke)

    def test_development_binaries_report_a_development_version(self) -> None:
        _, document = workflow("evidence-dev.yml")
        build = step_run(
            document,
            "build",
            "Build native Evidence development binaries",
        )
        smoke = step_run(
            document,
            "assemble",
            "Smoke the development installer before publication",
        )
        expected = (
            'test "${observed}" = "${binary} ${{ needs.validate.outputs.version }}-dev"'
        )
        self.assertIn(expected, build)
        self.assertIn(expected, smoke)
        # These assets are development builds, so the build must stay unmarked:
        # the suffix above is the proof a tester cannot mistake one for the
        # eventual release of the same version.
        self.assertNotIn("REGISTRY_RELEASE_TAG", build)

    def test_builds_and_smokes_the_relying_party_client_packages(self) -> None:
        _, document = workflow("evidence-dev.yml")
        clients = document["jobs"]["clients"]
        matrix = clients["strategy"]["matrix"]["include"]
        self.assertEqual(
            {
                (
                    entry["asset"],
                    entry["target"],
                    entry["wheel_tag"],
                    entry["napi_platform"],
                )
                for entry in matrix
            },
            {
                (
                    "linux-amd64",
                    "x86_64-unknown-linux-gnu",
                    "cp311-abi3-linux_x86_64",
                    "linux-x64-gnu",
                ),
                (
                    "linux-arm64",
                    "aarch64-unknown-linux-gnu",
                    "cp311-abi3-linux_aarch64",
                    "linux-arm64-gnu",
                ),
                (
                    "macos-arm64",
                    "aarch64-apple-darwin",
                    "cp311-abi3-macosx_11_0_arm64",
                    "darwin-arm64",
                ),
            },
        )
        self.assertEqual(clients["env"]["RUSTUP_TOOLCHAIN"], "1.95.0")

        wheel = step_run(document, "clients", "Build the Python client wheel")
        # The published wheel name has to be predictable from the source, since
        # the roster below names it exactly: hence a stated Linux platform tag
        # instead of maturin's symbol-derived manylinux audit, and exactly one
        # wheel per platform rather than one per interpreter version.
        self.assertIn("--compatibility linux", wheel)
        self.assertIn("release/scripts/build-linux-python-client", wheel)
        self.assertIn('--target "${{ matrix.target }}"', wheel)
        self.assertIn('--zig-python "${RUNNER_TEMP}/maturin/bin/python"', wheel)
        self.assertNotIn(" --zig ", wheel)
        self.assertIn("--require-hashes --only-binary=:all:", wheel)
        self.assertIn("expected exactly one wheel", wheel)
        node = step_run(document, "clients", "Build the Node client package")
        self.assertIn(
            "package/evidence-client.${{ matrix.napi_platform }}.node",
            node,
        )

        # Both smokes load a prebuilt native artifact and exercise it offline.
        # Neither may carry a credential, and each addresses a reserved host
        # that cannot resolve, so a request would fail rather than leave.
        for name in ("Smoke the Python client wheel", "Smoke the Node client package"):
            smoke = step_run(document, "clients", name)
            self.assertIn("placeholder-not-a-credential", smoke)
            self.assertIn("https://evidence.invalid", smoke)
            self.assertIn("P-256", smoke)
            self.assertIn("ES256", smoke)
            self.assertNotIn("Ed25519", smoke)
            self.assertNotIn("EdDSA", smoke)

        python_smoke = step_run(document, "clients", "Smoke the Python client wheel")
        self.assertIn('JWKS, [], "placeholder-not-a-credential"', python_smoke)
        self.assertIn('"response_format": "signed-jws"', python_smoke)
        node_smoke = step_run(document, "clients", "Smoke the Node client package")
        self.assertIn("revokedKeyIds: []", node_smoke)
        self.assertIn("responseFormat: 'signed-jws'", node_smoke)

        roster = step_run(
            document,
            "publish",
            "Reverify the closed development asset roster",
        )
        self.assertIn('echo "evidence-client-node-${tag}-${platform}.tgz"', roster)
        self.assertIn(
            'echo "registry_evidence_client-${python_version}-cp311-abi3-${wheel_platform}.whl"',
            roster,
        )
        self.assertIn(
            "for wheel_platform in linux_x86_64 linux_aarch64 macosx_11_0_arm64",
            roster,
        )

    def test_publishes_one_unique_prerelease_and_prints_its_curl_command(self) -> None:
        text, document = workflow("evidence-dev.yml")
        verify = step_run(
            document,
            "publish",
            "Reverify the closed development asset roster",
        )
        publish = step_run(
            document,
            "publish",
            "Publish unique development prerelease",
        )
        self.assertIn("diff -u", verify)
        self.assertIn("sha256sum --check --strict SHA256SUMS", verify)
        self.assertIn("gh release create", publish)
        self.assertIn('--target "${source_sha}"', publish)
        self.assertIn("--prerelease", publish)
        self.assertIn("--latest=false", publish)
        self.assertIn(
            'download_url="https://github.com/${GITHUB_REPOSITORY}/releases/download/${tag}"',
            publish,
        )
        self.assertIn('install_url="${download_url}/evidencectl-install.sh"', publish)
        for forbidden in (
            "gh release upload",
            "gh release delete",
            "--clobber",
            "git push",
            "git update-ref",
        ):
            self.assertNotIn(forbidden, text)


class CandidateWorkflowStructureTest(unittest.TestCase):
    def test_pins_go_for_every_host_native_artifact_build(self) -> None:
        _, document = workflow("release-candidate.yml")
        for job in ("build-platforms", "build-macos-platforms", "clients"):
            assert_pinned_go(self, document, job)

    @mock.patch.object(release_roster, "COORDINATOR_FIRST_RELEASE", (0, 42, 0))
    def test_current_release_pipeline_has_no_pre_v0_19_surface(self) -> None:
        paths = (
            WORKFLOWS / "release-candidate.yml",
            WORKFLOWS / "release.yml",
            WORKFLOWS / "release-canary.yml",
            ROOT / "release/scripts/build-release-binaries.sh",
            ROOT / "release/scripts/build-release-image.sh",
        )
        for path in paths:
            with self.subTest(path=path.relative_to(ROOT)):
                self.assertNotIn(
                    "registry-notary",
                    path.read_text(encoding="utf-8").lower(),
                )
                self.assertNotIn(
                    "registryctl",
                    path.read_text(encoding="utf-8").lower(),
                )
        self.assertFalse((ROOT / "release/docker/Dockerfile.registry-notary").exists())

        repeatability = (WORKFLOWS / "release-repeatability.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn(
            ".images[] | [.name,.final_ref,.digest] | @tsv",
            repeatability,
        )
        self.assertNotIn("image_lock", repeatability)
        self.assertNotIn("minor < 19", repeatability)

        module_path = ROOT / "release/scripts/release_candidate.py"
        spec = importlib.util.spec_from_file_location("release_candidate", module_path)
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        self.assertEqual({"relay"}, module._candidate_image_names("0.20.1"))
        self.assertEqual(
            {"evidence", "mint", "relay"},
            module._candidate_image_names("0.21.0"),
        )
        self.assertEqual(
            {"discovery", "evidence", "mint", "relay"},
            module._candidate_image_names("0.24.0"),
        )
        self.assertEqual(
            {"discovery", "evidence", "mint", "breg", "relay"},
            module._candidate_image_names("0.26.0"),
        )
        self.assertEqual(
            {"breg", "casework", "discovery", "evidence", "relay"},
            module._candidate_image_names("0.32.0"),
        )
        self.assertEqual(
            {
                "breg",
                "casework",
                "discovery",
                "evidence",
                "relay",
                "scheduling",
            },
            module._candidate_image_names("0.33.0"),
        )
        self.assertEqual(
            module._candidate_image_names("0.33.0"),
            module._candidate_image_names("0.34.0"),
        )
        # Neither Messaging nor breg-mcp and breg-review join a release until
        # release_roster names their first one.
        for version in ("0.35.0", "0.36.0", "0.37.0"):
            with self.subTest(version=version):
                self.assertEqual(
                    module._candidate_image_names("0.33.0"),
                    module._candidate_image_names(version),
                )
        for version in ("0.38.0", "1.0.0"):
            with self.subTest(version=version):
                self.assertEqual(
                    (module._candidate_image_names("0.37.0")
                     | {"registry-render", "messaging", "evidence-oid4vci", "breg-mcp", "breg-review"})
                    if version == "0.38.0" else {
                        "registry-session", "functions-host", "registry-compact",
                        "registry-service-runtime", "registry-service-tools",
                    },
                    module._candidate_image_names(version),
                )
        # Coordinator joins a release only from the one release_roster names.
        self.assertNotIn("coordinator", module._candidate_image_names("0.40.0"))
        self.assertEqual(
            module._candidate_image_names("0.40.0") | {"coordinator"},
            module._candidate_image_names("0.42.0"),
        )
        with mock.patch.object(
            module.release_roster, "MESSAGING_FIRST_RELEASE", (0, 36, 0)
        ):
            self.assertEqual(
                module._candidate_image_names("0.33.0"),
                module._candidate_image_names("0.35.0"),
            )
            self.assertEqual(
                {
                    "breg",
                    "casework",
                    "discovery",
                    "evidence",
                    "messaging",
                    "relay",
                    "scheduling",
                },
                module._candidate_image_names("0.36.0"),
            )
        self.assertFalse(
            any(
                "registry-notary" in name
                for name in module.SECURITY_EVIDENCE_REQUIRED_FILES
            )
        )

    def test_pre_v0_19_requests_fail_before_release_discovery(self) -> None:
        _, candidate_document = workflow("release-candidate.yml")
        candidate = step_run(
            candidate_document,
            "validate",
            "Validate request, source, and destinations",
        )
        self.assertIn(
            "pre-v0.19 releases are immutable historical evidence",
            candidate,
        )
        self.assertIn("Git tag and archived assets", candidate)
        for discovery in ("git fetch", "git ls-remote", "gh api"):
            self.assertLess(
                candidate.index("pre-v0.19 releases"),
                candidate.index(discovery),
            )

        _, publication_document = workflow("release.yml")
        publication = step_run(
            publication_document,
            "verify",
            "Resolve exact tag identity",
        )
        self.assertIn(
            "pre-v0.19 releases are immutable historical evidence",
            publication,
        )
        self.assertIn("Git tag and archived assets", publication)
        self.assertLess(
            publication.index("pre-v0.19 releases"),
            publication.index("git fetch"),
        )

    def test_keeps_one_candidate_pipeline_with_narrow_permissions(self) -> None:
        _, document = workflow("release-candidate.yml")
        self.assertEqual(
            list(document["jobs"]),
            [
                "validate",
                "protected-ci",
                "build-canonical-binaries",
                "build-canonical",
                "build-docs",
                "build-platforms",
                "build-macos-platforms",
                "clients",
                "assemble",
                "attest",
                "reference-host",
            ],
        )
        for job in (
            "protected-ci",
            "build-canonical-binaries",
            "build-canonical",
            "build-docs",
            "build-platforms",
            "build-macos-platforms",
            "clients",
            "reference-host",
        ):
            permissions = document["jobs"][job]["permissions"]
            self.assertNotEqual(permissions.get("packages"), "write")
            self.assertNotEqual(permissions.get("id-token"), "write")
        self.assertEqual(
            document["jobs"]["assemble"]["permissions"]["packages"], "write"
        )
        self.assertEqual(document["jobs"]["attest"]["permissions"]["id-token"], "write")

    def test_validates_exact_main_source_ci_and_unused_destinations(self) -> None:
        text, document = workflow("release-candidate.yml")
        validation = step_run(
            document,
            "validate",
            "Validate request, source, and destinations",
        )
        self.assertIn(
            '[[ "${REQUEST_SOURCE_SHA}" != "${workflow_revision}" ]]', validation
        )
        self.assertIn("github.event.client_payload.request_id", text)
        self.assertIn('[[ ! "${REQUEST_ID}" =~ ^[0-9a-f]{32}$ ]]', validation)
        self.assertIn("refs/remotes/origin/main", validation)
        self.assertIn("registry-release validate-source-commit", validation)
        self.assertIn('--source-sha "${REQUEST_SOURCE_SHA}"', validation)
        self.assertLess(
            validation.index("validate-source-commit"),
            validation.index("git ls-remote --exit-code --tags"),
        )
        ci = document["jobs"]["protected-ci"]
        self.assertEqual(ci["needs"], "validate")
        _, protected_workflow = workflow("ci.yml")
        ci_timeouts = []
        for name, job in protected_workflow["jobs"].items():
            timeout = job.get("timeout-minutes", 0)
            self.assertIsInstance(timeout, int, name)
            ci_timeouts.append(timeout)
        longest_ci_job = max(ci_timeouts)
        self.assertGreater(ci["timeout-minutes"], longest_ci_job)
        self.assertIn("protected-ci", document["jobs"]["attest"]["needs"])
        self.assertNotIn("if", document["jobs"]["attest"])
        self.assertIn("registry-release wait-for-ci", ci["steps"][-1]["run"])
        self.assertIn("needs.validate.outputs.source_sha", ci["steps"][-1]["run"])
        self.assertIn("git ls-remote --exit-code --tags", validation)
        self.assertIn("require-image-tag-absent", validation)
        self.assertNotIn("select-canary", validation)
        self.assertNotIn("canary", validation.lower())
        self.assertIn(
            '--source-sha "${{ needs.validate.outputs.source_sha }}"',
            text,
        )

    def test_builds_once_scans_exact_images_and_attests_the_candidate(self) -> None:
        text, document = workflow("release-candidate.yml")
        self.assertIn("Build canonical Linux binary shard", text)
        self.assertIn("Merge and smoke the canonical Linux payload", text)
        self.assertIn("Build private candidate image layouts once", text)
        self.assertIn("Verify and scan exact candidate images", text)
        self.assertIn("release-candidate-manifest.json", text)
        self.assertIn("Seal compact candidate manifest and bundle", text)
        self.assertIn("Reverify all bytes before requesting OIDC", text)
        self.assertIn("Attest manifest and bundle after re-verification", text)

        stage = step_run(
            document, "build-canonical", "Stage canonical build products"
        )
        self.assertIn("cp -R dist/bin candidate-canonical/dist/bin", stage)
        self.assertIn("cp -R dist/images candidate-canonical/dist/images", stage)
        self.assertNotIn("dist/image-bin", stage)
        assemble_runs = "\n".join(
            step["run"]
            for step in document["jobs"]["assemble"]["steps"]
            if "run" in step
        )
        self.assertIn(
            'cp "${canonical}"/dist/bin/* candidate/bundle-root/', assemble_runs
        )
        self.assertIn(
            '"oci-layout://${canonical}/dist/images/${name}.oci"', assemble_runs
        )
        self.assertNotIn("/dist/image-bin", assemble_runs)

    def test_service_runtime_verifies_the_private_layout_against_the_merged_input(
        self,
    ) -> None:
        for filename, job in (
            ("release-rehearsal.yml", "canonical-linux"),
            ("release-candidate.yml", "build-canonical"),
        ):
            _, document = workflow(filename)
            smoke = step_run(
                document, job, "Merge and smoke the canonical Linux payload"
            )
            self.assertIn("service-runtime-image-in-release", smoke)
            self.assertIn("dist/image-bin/registry-service-runtime --version", smoke)
            self.assertNotIn("dist/bin/registry-service-runtime", smoke)
        _, document = workflow("release-candidate.yml")
        build = step_run(
            document, "build-canonical", "Build private candidate image layouts once"
        )
        self.assertIn("dist/image-bin/SHA256SUMS", build)
        self.assertIn('--ready --rstack "dist/bin/rstack-${{ needs.validate.outputs.tag }}-linux-amd64"', build)
        self.assertIn('--postgres-bin-dir /usr/lib/postgresql/17/bin', build)
        self.assertIn('"${probe[@]}"', build)

        guard, verify = build.split("release/scripts/verify-service-runtime-image.py", 1)
        self.assertIn(
            'if [[ "${name}" == registry-service-runtime || "${name}" == registry-service-tools || "${name}" == registry-compact ]]',
            guard,
        )
        for arg in (
            '--name "${name}"',
            '--layout "${layout}"',
            '--metadata "${metadata}"',
            '--revision "${{ needs.validate.outputs.source_sha }}"',
            '--version "${{ needs.validate.outputs.version }}"',
            "--binary-sha256",
            "--checksums dist/image-bin/SHA256SUMS",
            "--smoke",
        ):
            self.assertIn(arg, verify)

    def test_canonical_linux_builds_have_the_same_and_enough_time(self) -> None:
        # The rehearsal must not pass a shard that the candidate would cut off,
        # and the clean rebuild compiles every shard in one job.
        _, rehearsal = workflow("release-rehearsal.yml")
        _, candidate = workflow("release-candidate.yml")
        _, rebuild = workflow("release-repeatability.yml")
        shard = candidate["jobs"]["build-canonical-binaries"]["timeout-minutes"]
        self.assertGreaterEqual(shard, 150)
        self.assertEqual(
            shard, rehearsal["jobs"]["canonical-linux-binaries"]["timeout-minutes"]
        )
        self.assertGreater(rebuild["jobs"]["rebuild"]["timeout-minutes"], shard)

    def test_nightly_and_benchmark_builds_have_the_time_of_the_candidate(self) -> None:
        # They compile the same binaries, and a cut-off nightly saves no cache,
        # so the next one starts cold again.
        _, candidate = workflow("release-candidate.yml")
        for filename, job, counterpart in (
            ("nightly-release.yml", "linux", "build-canonical-binaries"),
            ("nightly-release.yml", "macos", "build-macos-platforms"),
            ("nightly-release.yml", "arm64", "build-platforms"),
            ("release-native-benchmark.yml", "build", "build-macos-platforms"),
        ):
            with self.subTest(workflow=filename, job=job):
                _, document = workflow(filename)
                self.assertGreaterEqual(
                    document["jobs"][job]["timeout-minutes"],
                    candidate["jobs"][counterpart]["timeout-minutes"],
                )

    def test_docs_archive_build_has_time_for_a_slow_runner(self) -> None:
        # A stopped archive build loses the whole candidate.
        _, candidate = workflow("release-candidate.yml")
        self.assertGreaterEqual(
            candidate["jobs"]["build-docs"]["timeout-minutes"], 30
        )

    def test_client_packages_have_time_for_a_slow_macos_runner(self) -> None:
        # The hosted macOS runner needs about 40 minutes without a Cargo cache.
        # A stopped client build loses the whole candidate.
        _, candidate = workflow("release-candidate.yml")
        self.assertGreaterEqual(candidate["jobs"]["clients"]["timeout-minutes"], 75)

    def test_compact_smoke_checks_the_download_and_the_image_input(self) -> None:
        for filename, job in (
            ("release-rehearsal.yml", "canonical-linux"),
            ("release-candidate.yml", "build-canonical"),
        ):
            with self.subTest(workflow=filename):
                _, document = workflow(filename)
                smoke = step_run(
                    document, job, "Merge and smoke the canonical Linux payload"
                )
                binary = smoke[smoke.index("compact-in-release"):]
                self.assertIn('"dist/bin/registry-compact-', binary)
                image = binary[binary.index("compact-image-in-release"):]
                self.assertIn("dist/image-bin/registry-compact --version", image)

    def test_assembled_notifications_smoke_marks_binaries_executable(self) -> None:
        # Downloaded artifacts lose their execute bit, so each Notifications
        # binary is marked executable before the smoke runs it.
        _, document = workflow("release-candidate.yml")
        assemble = step_run(
            document,
            "assemble",
            "Assemble public payload and validate version-appropriate install inputs",
        )
        start = assemble.index('notifications_in_release="$(')
        notifications = assemble[start : assemble.index("evidencectl_installer=", start)]
        binary = (
            '"candidate/bundle-root/${notifications_binary}-'
            '${{ needs.validate.outputs.tag }}-linux-amd64"'
        )
        loop = notifications.index("for notifications_binary in notifications notificationsctl; do")
        chmod = re.compile(r"chmod 0755 \\\s+" + re.escape(binary)).search(
            notifications, loop
        )
        self.assertIsNotNone(chmod)
        self.assertLess(chmod.start(), notifications.index(f"{binary} --version", loop))

    def test_current_candidate_builds_and_seals_registry_docs(self) -> None:
        text, _ = workflow("release-candidate.yml")
        self.assertIn("registry-docs-", text)
        self.assertIn("kind=docs", text)
        self.assertIn("docs_name", text)
        self.assertIn("validate-docsets", text)
        self.assertIn("npm run build:archive", text)
        self.assertIn("--verify-lock", text)

    def test_every_published_binary_is_built_as_a_release_build(self) -> None:
        _, document = workflow("release-candidate.yml")
        native = next(
            step
            for step in document["jobs"]["build-platforms"]["steps"]
            if step.get("name") == "Build native platform payload once"
        )
        self.assertEqual(
            native.get("env"),
            {"REGISTRY_RELEASE_TAG": "${{ needs.validate.outputs.tag }}"},
        )
        for fragment in (
            "-p registry-mcp --bin registry-mcp",
            "-p registry-confirmation --bin confirmation",
            'breg_services_in_release="$(python3 release/scripts/release_roster.py \\\n'
            '  breg-services-in-release "${{ needs.validate.outputs.version }}")"',
            'if [[ "${breg_services_in_release}" == true ]]; then',
            'asset="${breg_service}-${{ needs.validate.outputs.tag }}-${{ matrix.asset }}"',
        ):
            self.assertIn(fragment, native["run"])
        # The canonical Linux shard builder carries the same marker through
        # build-release-binaries.sh rather than a step-level environment.
        canonical = step_run(
            document, "build-canonical-binaries", "Build canonical Linux binary shard"
        )
        self.assertIn("release/scripts/build-release-binaries.sh", canonical)

    def test_canonical_binary_shards_are_exact_source_inputs_to_one_consumer(
        self,
    ) -> None:
        _, document = workflow("release-candidate.yml")
        shards = document["jobs"]["build-canonical-binaries"]
        self.assertEqual("validate", shards["needs"])
        self.assertFalse(shards["strategy"]["fail-fast"])
        self.assertEqual(
            "${{ fromJSON(needs.validate.outputs.binary_groups) }}",
            shards["strategy"]["matrix"]["group"],
        )
        checkout = shards["steps"][0]
        self.assertEqual(
            "${{ needs.validate.outputs.source_sha }}", checkout["with"]["ref"]
        )
        build = next(
            step
            for step in shards["steps"]
            if step.get("name") == "Build canonical Linux binary shard"
        )
        self.assertEqual(
            "${{ needs.validate.outputs.source_sha }}",
            build["env"]["RELEASE_SOURCE_SHA"],
        )
        self.assertIn('--group "${{ matrix.group }}"', build["run"])
        upload = next(step for step in shards["steps"] if "upload-artifact@" in str(step))
        self.assertIn("${{ matrix.group }}", upload["with"]["name"])
        self.assertIn("${{ needs.validate.outputs.source_sha }}", upload["with"]["name"])
        self.assertIn("${{ github.run_attempt }}", upload["with"]["name"])

        consumer = document["jobs"]["build-canonical"]
        self.assertEqual(["validate", "build-canonical-binaries"], consumer["needs"])
        downloads = [
            step for step in consumer["steps"] if "download-artifact@" in str(step)
        ]
        self.assertEqual(6, len(downloads))
        self.assertEqual(
            {
                "binary-shards/core",
                "binary-shards/breg",
                "binary-shards/casework",
                "binary-shards/booking",
                "binary-shards/notifications",
                "binary-shards/discovery",
            },
            {step["with"]["path"] for step in downloads},
        )
        merge = step_run(
            document, "build-canonical", "Merge and smoke the canonical Linux payload"
        )
        for binding in (
            '--source-sha "${{ needs.validate.outputs.source_sha }}"',
            "--core binary-shards/core",
            "--breg binary-shards/breg",
            "--casework binary-shards/casework",
            "--booking binary-shards/booking",
            "--notifications binary-shards/notifications",
            '--builder-image "${RELEASE_BUILDER_IMAGE}"',
        ):
            self.assertIn(binding, merge)
        operator_tools = merge.split(
            "if (( release_major > 0 || release_minor >= 36 )); then", 1
        )[1]
        self.assertIn(
            '"dist/bin/bookingctl-${{ needs.validate.outputs.tag }}-linux-amd64" --version',
            operator_tools,
        )
        self.assertIn(
            "for operator_tool in bregctl caseworkctl bookingctl; do",
            operator_tools,
        )
        self.assertIn('"dist/image-bin/${operator_tool}" --version', operator_tools)
        notifications_gate = (
            'notifications_in_release="$(python3 release/scripts/release_roster.py \\\n'
            '  messaging-in-release "${{ needs.validate.outputs.version }}")"\n'
            'if [[ "${notifications_in_release}" == true ]]; then\n'
        )
        self.assertIn(notifications_gate, merge)
        notifications_smoke = merge.split(notifications_gate, 1)[1].split("\nfi", 1)[0]
        for binary in ("notifications", "notificationsctl"):
            self.assertIn(
                f'"dist/bin/{binary}-${{{{ needs.validate.outputs.tag }}}}-linux-amd64" --version',
                notifications_smoke,
            )
            self.assertIn(
                f'"{binary} ${{{{ needs.validate.outputs.version }}}}"',
                notifications_smoke,
            )
        # The Notifications image's operator tool is checked only inside the
        # hold-out gate, so a release without Notifications never stages it.
        self.assertIn("dist/image-bin/notificationsctl --version", notifications_smoke)
        self.assertNotIn(
            "notificationsctl", operator_tools.split(notifications_gate, 1)[0]
        )
        self.assertNotIn("coordinator", merge)
        breg_services = merge.split(
            'breg_services_in_release="$(python3 release/scripts/release_roster.py \\\n'
            '  breg-services-in-release "${{ needs.validate.outputs.version }}")"\n'
            'if [[ "${breg_services_in_release}" == true ]]; then\n',
            1,
        )[1]
        self.assertTrue(
            breg_services.startswith("  for breg_service in registry-mcp confirmation; do")
        )
        self.assertIn(
            'dist/bin/${breg_service}-${{ needs.validate.outputs.tag }}-linux-amd64',
            merge,
        )
        self.assertIn('dist/image-bin/${breg_service}" --version', merge)
        assemble_download = next(
            step
            for step in document["jobs"]["assemble"]["steps"]
            if step.get("name") == "Download exact build products"
        )
        self.assertTrue(assemble_download["with"]["pattern"].startswith("candidate-"))
        self.assertTrue(
            all(
                not step["with"]["name"].startswith("candidate-")
                for step in downloads
            )
        )

    def test_arm64_platform_build_links_at_the_glibc_floor_and_is_checked(
        self,
    ) -> None:
        _, document = workflow("release-candidate.yml")
        matrix = document["jobs"]["build-platforms"]["strategy"]["matrix"]["include"]
        self.assertEqual(
            {(entry["runner"], entry["target"], entry["asset"]) for entry in matrix},
            {
                ("ubuntu-24.04-arm", "aarch64-unknown-linux-gnu", "linux-arm64"),
            },
        )
        steps = document["jobs"]["build-platforms"]["steps"]
        floor_check = next(
            step
            for step in steps
            if step.get("name")
            == "Check arm64 Linux binaries against the glibc floor"
        )
        self.assertEqual(
            floor_check.get("if"), "matrix.target == 'aarch64-unknown-linux-gnu'"
        )
        native = step_run(
            document, "build-platforms", "Build native platform payload once"
        )
        # The runner's own glibc is newer than the floor, so the build reaches
        # the floor through the shared Zig toolchain, installed before the
        # first compile and never configured in the workflow itself.
        toolchain = native.index(". release/scripts/zig-glibc-toolchain.sh\n")
        install = native.index(
            'install_zig_glibc_toolchain "${RUNNER_TEMP:?RUNNER_TEMP is required}'
            '/zig-glibc-toolchain"\n'
        )
        self.assertLess(toolchain, install)
        self.assertLess(install, native.index("cargo build"))
        self.assertNotIn("REGISTRY_ZIG_TARGET", native)
        self.assertNotIn("_LINKER", native)
        bookingctl = native.split(
            "if (( release_major > 0 || release_minor >= 36 )); then", 1
        )[1]
        self.assertIn("-p registry-bookingctl --bin bookingctl", bookingctl)
        self.assertIn(
            'asset="bookingctl-${{ needs.validate.outputs.tag }}-${{ matrix.asset }}"',
            bookingctl,
        )
        self.assertIn("release/scripts/check-glibc-floor.sh", floor_check["run"])
        self.assertIn(
            'if [[ "${{ needs.validate.outputs.exclude_discovery }}" == true ]]; then',
            native,
        )
        self.assertIn("component_args+=(--exclude-unit discovery)", native)
        self.assertIn('"${component_args[@]}"', native)
        upload_index = next(
            index
            for index, step in enumerate(steps)
            if step.get("name") == "Upload native platform payload"
        )
        self.assertLess(steps.index(floor_check), upload_index)

    def test_arm64_platform_build_selects_the_installed_toolchain(self) -> None:
        # Without the override, rustup adds rust-toolchain.toml's rustfmt and
        # clippy in a second install, which the ubuntu-24.04-arm image refuses
        # as a file conflict. The build needs neither component.
        import tomllib

        _, document = workflow("release-candidate.yml")
        channel = tomllib.loads(
            (ROOT / "rust-toolchain.toml").read_text(encoding="utf-8")
        )["toolchain"]["channel"]
        job = document["jobs"]["build-platforms"]
        self.assertEqual(job["env"]["RUSTUP_TOOLCHAIN"], channel)
        native = step_run(
            document, "build-platforms", "Build native platform payload once"
        )
        self.assertIn(
            f"rustup toolchain install {channel} \\\n  --profile minimal", native
        )

    def test_native_macos_shards_are_exact_source_inputs_to_assembly(self) -> None:
        _, document = workflow("release-candidate.yml")
        shards = document["jobs"]["build-macos-platforms"]
        self.assertEqual("validate", shards["needs"])
        self.assertEqual("macos-26", shards["runs-on"])
        self.assertFalse(shards["strategy"]["fail-fast"])
        self.assertEqual(
            ["core", "breg", "bregctl", "casework", "booking"],
            shards["strategy"]["matrix"]["group"],
        )
        checkout = shards["steps"][0]
        self.assertEqual(
            "${{ needs.validate.outputs.source_sha }}", checkout["with"]["ref"]
        )
        build = step_run(
            document, "build-macos-platforms", "Build native macOS release shard"
        )
        self.assertIn("rustup toolchain install 1.95.0", build)
        self.assertIn("--profile minimal --target aarch64-apple-darwin", build)
        self.assertIn("release/scripts/build-release-native-platform.sh", build)
        self.assertIn('--group "${{ matrix.group }}"', build)
        self.assertIn("--purpose candidate_input", build)
        self.assertIn('--source-sha "${{ needs.validate.outputs.source_sha }}"', build)
        self.assertIn("component_args+=(--exclude-unit discovery)", build)
        self.assertIn('${component_args[@]+"${component_args[@]}"}', build)
        upload = next(
            step for step in shards["steps"] if "upload-artifact@" in str(step)
        )
        for binding in (
            "${{ needs.validate.outputs.version }}",
            "${{ matrix.group }}",
            "${{ needs.validate.outputs.source_sha }}",
            "${{ github.run_id }}",
            "${{ github.run_attempt }}",
        ):
            self.assertIn(binding, upload["with"]["name"])

        assemble = document["jobs"]["assemble"]
        self.assertIn("build-macos-platforms", assemble["needs"])
        merge = step_run(
            document, "assemble", "Merge exact native macOS release shards"
        )
        self.assertIn("release/scripts/merge-release-native-platform-shards.py", merge)
        self.assertIn("--purpose candidate_input", merge)
        self.assertIn('--core "inputs/${prefix}-core-${suffix}"', merge)
        self.assertIn('--breg "inputs/${prefix}-breg-${suffix}"', merge)
        self.assertIn('--bregctl "inputs/${prefix}-bregctl-${suffix}"', merge)
        self.assertIn('--casework "inputs/${prefix}-casework-${suffix}"', merge)
        self.assertIn('--booking "inputs/${prefix}-booking-${suffix}"', merge)
        self.assertIn("component_args+=(--exclude-unit discovery)", merge)
        self.assertIn('"${component_args[@]}"', merge)
        self.assertIn(
            'inputs/candidate-macos-arm64-${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT}',
            merge,
        )
        steps = assemble["steps"]
        merge_index = next(
            index
            for index, step in enumerate(steps)
            if step.get("name") == "Merge exact native macOS release shards"
        )
        tools_index = next(
            index
            for index, step in enumerate(steps)
            if step.get("name") == "Install pinned candidate inspection tools"
        )
        self.assertLess(merge_index, tools_index)

    def test_native_macos_optional_component_args_execute_under_system_bash(
        self,
    ) -> None:
        _, document = workflow("release-candidate.yml")
        build = step_run(
            document, "build-macos-platforms", "Build native macOS release shard"
        ).split("# These groups contain complete installer toolsets.", 1)[0]
        source_sha = "a" * 40
        replacements = {
            "${{ matrix.group }}": "booking",
            "${{ needs.validate.outputs.source_sha }}": source_sha,
            "${{ needs.validate.outputs.version }}": "0.44.0",
        }
        for expression, value in replacements.items():
            build = build.replace(expression, value)

        for exclude_discovery, optional_args in (
            ("false", []),
            ("true", ["--exclude-unit", "discovery"]),
        ):
            with self.subTest(exclude_discovery=exclude_discovery):
                rendered = build.replace(
                    "${{ needs.validate.outputs.exclude_discovery }}",
                    exclude_discovery,
                )
                self.assertNotIn("${{", rendered)
                with tempfile.TemporaryDirectory(
                    prefix="candidate-macos-component-args-"
                ) as temporary_directory:
                    root = Path(temporary_directory)
                    stub_bin = root / "bin"
                    build_script = (
                        root / "release/scripts/build-release-native-platform.sh"
                    )
                    stub_bin.mkdir(parents=True)
                    build_script.parent.mkdir(parents=True)
                    rustup = stub_bin / "rustup"
                    rustup.write_text(
                        "#!/usr/bin/env bash\nset -euo pipefail\n",
                        encoding="utf-8",
                    )
                    build_script.write_text(
                        "#!/usr/bin/env bash\n"
                        "set -euo pipefail\n"
                        'printf "%s\\n" "$@" > "${CAPTURE_ARGS:?}"\n',
                        encoding="utf-8",
                    )
                    rustup.chmod(0o755)
                    build_script.chmod(0o755)
                    arguments = root / "arguments.txt"
                    environment = {
                        **os.environ,
                        "CAPTURE_ARGS": str(arguments),
                        "PATH": f"{stub_bin}{os.pathsep}{os.environ['PATH']}",
                    }
                    result = subprocess.run(
                        ["/bin/bash"],
                        input=rendered,
                        cwd=root,
                        env=environment,
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(result.stdout, "")
                    self.assertEqual(result.stderr, "")
                    self.assertEqual(
                        arguments.read_text(encoding="utf-8").splitlines(),
                        [
                            "--group",
                            "booking",
                            "--purpose",
                            "candidate_input",
                            "--source-sha",
                            source_sha,
                            "--version",
                            "0.44.0",
                            "--output",
                            "candidate-native-shard",
                            *optional_args,
                        ],
                    )

    def test_release_pinned_rstack_smoke_reuses_custom_installation_paths(
        self,
    ) -> None:
        _, document = workflow("release-candidate.yml")
        smoke = step_run(
            document,
            "assemble",
            "Smoke release-pinned rstack installation from verified local assets",
        )
        post_install = (
            'set -euo pipefail\nversion="0.44.0"\n'
            'destination="${RUNNER_TEMP}/rstack-install-smoke"\n'
            'documents_component=false\n'
            + 'test -L '
            + smoke.split("test -L ", 1)[1]
        )

        with tempfile.TemporaryDirectory(
            prefix="candidate-rstack-smoke-"
        ) as temporary_directory:
            root = Path(temporary_directory)
            runner_temp = root / "runner temp"
            destination = runner_temp / "rstack-install-smoke"
            bin_dir = destination / "bin"
            install_root = destination / "lib"
            stub_dir = root / "stub commands"
            stub = stub_dir / "rstack"
            invocation_log = root / "rstack arguments"
            isolated_home = root / "isolated home"
            bin_dir.mkdir(parents=True)
            install_root.mkdir(parents=True)
            stub_dir.mkdir(parents=True)
            isolated_home.mkdir(parents=True)
            stub.write_text(
                "#!/usr/bin/env bash\n"
                "set -euo pipefail\n"
                'printf "%s\\037" "$@" >> "${CAPTURE_ARGS:?}"\n'
                'printf "\\n" >> "${CAPTURE_ARGS:?}"\n'
                'install_root="${HOME}/.local/lib/registrystack"\n'
                'bin_dir="${HOME}/.local/bin"\n'
                'arguments=("$@")\n'
                "command=()\n"
                'for ((index = 0; index < ${#arguments[@]}; index++)); do\n'
                '  case "${arguments[index]}" in\n'
                "    --install-root)\n"
                "      ((index += 1))\n"
                '      install_root="${arguments[index]}"\n'
                "      ;;\n"
                "    --bin-dir)\n"
                "      ((index += 1))\n"
                '      bin_dir="${arguments[index]}"\n'
                "      ;;\n"
                "    --format)\n"
                "      ((index += 1))\n"
                "      ;;\n"
                "    *)\n"
                '      command+=("${arguments[index]}")\n'
                "      ;;\n"
                "  esac\n"
                "done\n"
                "selected=false\n"
                'if [[ "${install_root}" == "${EXPECTED_INSTALL_ROOT:?}" '
                '&& "${bin_dir}" == "${EXPECTED_BIN_DIR:?}" ]]; then\n'
                "  selected=true\n"
                "fi\n"
                'case "${command[*]}" in\n'
                '  "--version")\n'
                "    printf 'rstack 0.44.0\\n'\n"
                "    ;;\n"
                '  "components list")\n'
                '    if [[ "${selected}" == true ]]; then\n'
                "      printf '%s\\n' "
                "'{\"schema_version\":\"registry.rstack.components.v1\","
                "\"components\":[{\"name\":\"breg\",\"installed\":true},"
                "{\"name\":\"evidence\",\"installed\":true},{\"name\":\"casework\",\"installed\":true}]}'\n"
                "    else\n"
                "      printf '%s\\n' "
                "'{\"schema_version\":\"registry.rstack.components.v1\","
                "\"components\":[{\"name\":\"breg\",\"installed\":false},"
                "{\"name\":\"evidence\",\"installed\":false},{\"name\":\"casework\",\"installed\":false}]}'\n"
                "    fi\n"
                "    ;;\n"
                '  "breg --version")\n'
                '    [[ "${selected}" == true ]]\n'
                "    printf 'bregctl 0.44.0\\n'\n"
                "    ;;\n"
                '  "evidence --version")\n'
                '    [[ "${selected}" == true ]]\n'
                "    printf 'evidencectl 0.44.0\\n'\n"
                "    ;;\n"
                '  "casework --version")\n'
                '    [[ "${selected}" == true ]]\n'
                "    printf 'caseworkctl 0.44.0\\n'\n"
                "    ;;\n"
                "  *)\n"
                "    exit 2\n"
                "    ;;\n"
                "esac\n",
                encoding="utf-8",
            )
            stub.chmod(0o755)
            (bin_dir / "rstack").symlink_to(stub)
            environment = {
                **os.environ,
                "CAPTURE_ARGS": str(invocation_log),
                "EXPECTED_BIN_DIR": str(bin_dir),
                "EXPECTED_INSTALL_ROOT": str(install_root),
                "HOME": str(isolated_home),
                "RUNNER_TEMP": str(runner_temp),
            }
            result = subprocess.run(
                ["/bin/bash", "--noprofile", "--norc"],
                input=post_install,
                cwd=root,
                env=environment,
                capture_output=True,
                text=True,
                check=False,
            )
            invocations = [
                [argument for argument in line.split("\x1f") if argument]
                for line in invocation_log.read_text(encoding="utf-8").splitlines()
            ]
            command = [
                "--bin-dir",
                str(bin_dir),
                "--install-root",
                str(install_root),
            ]
            self.assertEqual(
                result.returncode,
                0,
                f"stdout={result.stdout!r} stderr={result.stderr!r} "
                f"invocations={invocations!r}",
            )
            self.assertEqual(result.stdout, "")
            self.assertEqual(result.stderr, "")
            self.assertEqual(
                invocations,
                [
                    [*command, "--version"],
                    [*command, "components", "list", "--format", "json"],
                    [*command, "components", "list", "--format", "json"],
                    [*command, "breg", "--version"],
                    [*command, "evidence", "--version"],
                    [*command, "components", "list", "--format", "json"],
                    [*command, "casework", "--version"],
                ],
            )

    def test_every_built_rstack_refuses_a_changed_release(self) -> None:
        """Each platform asks the bytes that it ships, before it hands them on."""
        _, document = workflow("release-candidate.yml")
        name = "Check that the built rstack refuses a changed release"
        for job, condition, asset, upload in (
            (
                "build-platforms",
                None,
                '"candidate-platform/platform/rstack-${{ needs.validate.outputs.tag }}-${{ matrix.asset }}"',
                "Upload native platform payload",
            ),
            (
                "build-macos-platforms",
                "matrix.group == 'core'",
                '"candidate-native-shard/platform/${asset}.tar.gz"',
                "Upload native macOS release shard",
            ),
            (
                "assemble",
                "needs.validate.outputs.unit == 'stack'",
                '"candidate/bundle-root/rstack-${{ needs.validate.outputs.tag }}-linux-amd64"',
                "Upload one candidate manifest and bundle",
            ),
        ):
            with self.subTest(job=job):
                steps = document["jobs"][job]["steps"]
                names = [step.get("name") for step in steps]
                step = steps[names.index(name)]
                self.assertEqual(condition, step.get("if"))
                self.assertIn(asset, step["run"])
                self.assertIn("release/scripts/check-candidate-rstack.sh", step["run"])
                self.assertLess(names.index(name), names.index(upload))

    def test_release_embeds_evidencectl_tag_and_publishes_latest_alias(self) -> None:
        _, document = workflow("release-candidate.yml")
        assemble = step_run(
            document,
            "assemble",
            "Assemble public payload and validate version-appropriate install inputs",
        )
        self.assertIn('$0 == "default_version=\\"\\""', assemble)
        self.assertIn('version="${{ needs.validate.outputs.tag }}"', assemble)
        self.assertIn(
            'cp "candidate/bundle-root/${evidencectl_installer}" \\\n'
            "  candidate/bundle-root/evidencectl-install.sh",
            assemble,
        )
        self.assertIn(
            "chmod 0755 candidate/bundle-root/evidencectl-install.sh",
            assemble,
        )
        self.assertIn("component_args+=(--exclude-unit discovery)", assemble)
        self.assertIn(
            "release/scripts/additional_installers.py --package", assemble
        )
        self.assertIn(
            "release/scripts/additional_installers.py --smoke", assemble
        )

    def test_candidate_checks_the_casework_package_sum_file_it_emits(self) -> None:
        _, document = workflow("release-candidate.yml")
        assemble = step_run(
            document,
            "assemble",
            "Assemble public payload and validate version-appropriate install inputs",
        )
        self.assertIn(
            'test -f "${casework_package}/SHA256SUMS"',
            assemble,
        )
        self.assertNotIn('test -f "${casework_package}/package.json"', assemble)

    def test_next_release_excludes_retired_relay_installers_and_smokes(self) -> None:
        _, document = workflow("release-candidate.yml")
        assemble = step_run(
            document,
            "assemble",
            "Assemble public payload and validate version-appropriate install inputs",
        )
        for retired in ("relay_installer", "registry-relay", "RELAY_INSTALL_DIR", "relayctl-"):
            self.assertNotIn(retired, assemble)
        self.assertIn("crates/registry-evidencectl/install.sh", assemble)

    def test_builds_and_smokes_stable_native_client_packages(self) -> None:
        text, document = workflow("release-candidate.yml")
        clients = document["jobs"]["clients"]
        matrix = clients["strategy"]["matrix"]["include"]
        self.assertEqual(
            {
                (
                    entry["asset"],
                    entry["target"],
                    entry["wheel_tag"],
                    entry["registry_wheel_tag"],
                    entry["napi_platform"],
                )
                for entry in matrix
            },
            {
                (
                    "linux-amd64-glibc",
                    "x86_64-unknown-linux-gnu",
                    "cp311-abi3-linux_x86_64",
                    "cp311-abi3-manylinux_2_17_x86_64.manylinux2014_x86_64",
                    "linux-x64-gnu",
                ),
                (
                    "linux-arm64-glibc",
                    "aarch64-unknown-linux-gnu",
                    "cp311-abi3-linux_aarch64",
                    "cp311-abi3-manylinux_2_17_aarch64.manylinux2014_aarch64",
                    "linux-arm64-gnu",
                ),
                (
                    "macos-arm64",
                    "aarch64-apple-darwin",
                    "cp311-abi3-macosx_11_0_arm64",
                    "cp311-abi3-macosx_11_0_arm64",
                    "darwin-arm64",
                ),
            },
        )
        self.assertEqual(
            clients["env"]["CLIENT_VERSION"],
            "${{ needs.validate.outputs.version }}",
        )
        self.assertEqual(clients["env"]["AWS_LC_FIPS_SYS_STATIC"], "1")
        setup_node = next(
            step for step in clients["steps"] if step.get("name") == "Setup Node"
        )
        self.assertEqual(setup_node["with"]["node-version"], "24.21.0")
        minimum_node = next(
            step for step in clients["steps"]
            if step.get("name") == "Setup minimum Node runtime"
        )
        self.assertEqual(minimum_node["with"]["node-version"], "24.11.0")
        self.assertFalse(minimum_node["with"]["package-manager-cache"])
        retain_minimum = step_run(
            document, "clients", "Retain minimum Node runtime for package smokes"
        )
        self.assertIn('minimum_node_bin="$(command -v node)"', retain_minimum)
        self.assertIn('[[ "${minimum_node_bin}" == /* ]]', retain_minimum)
        self.assertIn('test "$("${minimum_node_bin}" --version)" = v24.11.0', retain_minimum)
        self.assertIn("MINIMUM_NODE_BIN=%s\\n", retain_minimum)
        self.assertIn('"${GITHUB_ENV}"', retain_minimum)
        step_names = [step.get("name") for step in clients["steps"]]
        ordered_steps = (
            "Setup minimum Node runtime",
            "Retain minimum Node runtime for package smokes",
            "Setup Node",
            "Smoke Node client packages",
        )
        for earlier, later in pairwise(ordered_steps):
            self.assertLess(step_names.index(earlier), step_names.index(later))
        cargo_cache = next(
            step
            for step in clients["steps"]
            if step.get("name") == "Restore native client Cargo cache"
        )
        cache_key = cargo_cache["with"]["key"]
        restore_key = cargo_cache["with"]["restore-keys"]
        self.assertEqual(
            cargo_cache["with"]["path"].splitlines(),
            [
                "~/.cargo/registry",
                "~/.cargo/git",
                "target/release-client-python",
                "target/release-client-node",
            ],
        )
        self.assertIn("release-isolated-clients", cache_key)
        self.assertIn("release-isolated-clients", restore_key)
        macos_recipe = "${{ matrix.asset == 'macos-arm64' && 'macos-26-deployment-11.0-' || '' }}"
        self.assertIn(macos_recipe, cache_key)
        self.assertIn(macos_recipe, restore_key)
        self.assertIn(".github/workflows/release-candidate.yml", cache_key)
        self.assertIn(f"go-{GO_VERSION}", cache_key)
        self.assertIn(f"go-{GO_VERSION}", restore_key)
        self.assertIn("zig-0.12.1-glibc-2.17", cache_key)
        self.assertIn("release/requirements/maturin-1.9.6.txt", cache_key)
        self.assertIn("release/scripts/zig-glibc-compiler", cache_key)
        self.assertIn("release/scripts/build-linux-python-client", cache_key)
        self.assertIn("release/scripts/build-linux-node-client", cache_key)
        self.assertIn(
            "crates/registry-evidence-client-node/package-lock.json", cache_key
        )
        self.assertNotIn("registry-relay", cache_key)
        wheel = step_run(document, "clients", "Build Python client wheels")
        self.assertIn("compatibility=linux", wheel)
        self.assertIn("compatibility=manylinux_2_17", wheel)
        self.assertIn("release/scripts/build-linux-python-client", wheel)
        self.assertIn('--target "${{ matrix.target }}"', wheel)
        self.assertIn('--zig-python "${RUNNER_TEMP}/maturin/bin/python"', wheel)
        self.assertNotIn(" --zig ", wheel)
        self.assertIn("matrix.registry_wheel_tag", wheel)
        self.assertIn("registry_${client}_client", wheel)
        self.assertIn("expected_wheels=2", wheel)
        self.assertIn("--require-hashes --only-binary=:all:", wheel)
        self.assertIn("release/requirements/maturin-1.9.6.txt", wheel)
        python_step = next(
            step
            for step in clients["steps"]
            if step.get("name") == "Build Python client wheels"
        )
        node_step = next(
            step
            for step in clients["steps"]
            if step.get("name") == "Build Node client packages"
        )
        self.assertEqual(
            python_step["env"]["CARGO_TARGET_DIR"],
            "${{ github.workspace }}/target/release-client-python",
        )
        self.assertEqual(
            node_step["env"]["CARGO_TARGET_DIR"],
            "${{ github.workspace }}/target/release-client-node",
        )
        self.assertNotEqual(
            python_step["env"]["CARGO_TARGET_DIR"],
            node_step["env"]["CARGO_TARGET_DIR"],
        )
        node = step_run(document, "clients", "Build Node client packages")
        self.assertNotIn("--use-napi-cross", node)
        self.assertIn(
            "release/scripts/build-linux-node-client \\\n"
            '      --client "${client}" \\\n'
            '      --target "${{ matrix.target }}" \\\n'
            '      --napi-platform "${{ matrix.napi_platform }}" \\\n'
            '      --zig-python "${RUNNER_TEMP}/maturin/bin/python"',
            node,
        )
        helper_call = "release/scripts/build-linux-node-client"
        self.assertLess(
            node.index('(cd "${client_dir}" && npm ci)'), node.index(helper_call)
        )
        self.assertLess(
            node.index(helper_call), node.index('(cd "${client_dir}" && npm pack')
        )
        normalize_loader = '(cd "${client_dir}" && npm run normalize:loader)'
        self.assertIn(
            f'if [[ "${{client}}" == discovery ]]; then\n    {normalize_loader}\n  fi',
            node,
        )
        self.assertLess(node.index(helper_call), node.index(normalize_loader))
        self.assertLess(
            node.index(normalize_loader),
            node.index('(cd "${client_dir}" && npm pack'),
        )
        self.assertIn(
            '(cd "${client_dir}" && ./node_modules/.bin/napi build \\\n'
            '      --platform --release --target "${{ matrix.target }}")',
            node,
        )

        helper = LINUX_NODE_BUILD_HELPER.read_text(encoding="utf-8")
        self.assertIn('zig_version="$("${zig_python}" -m ziglang version)"', helper)
        self.assertIn('if [[ "${zig_version}" != 0.12.1 ]]', helper)
        for routed_variable in (
            "HOST_CC",
            "HOST_CXX",
            "TARGET_CC",
            "TARGET_CXX",
        ):
            self.assertIn(f"export {routed_variable}=", helper)
        for routed_variable in (
            "CC_${target_env}",
            "CXX_${target_env}",
            "CARGO_TARGET_${cargo_target_env}_LINKER",
        ):
            self.assertIn(f'export "{routed_variable}=', helper)
        napi_build = "./node_modules/.bin/napi build"
        self.assertIn('--platform --release --target "${rust_target}"', helper)
        self.assertNotIn("--use-napi-cross", helper)
        self.assertLess(helper.index("export HOST_CC="), helper.index(napi_build))
        self.assertLess(helper.index("export HOST_CXX="), helper.index(napi_build))
        self.assertIn(
            'unversioned_imports="$(\n'
            '  readelf --wide --dyn-syms "${addon}" \\\n'
            '    | awk \'$7 == "UND" && $5 != "WEAK" && '
            "$8 !~ /@/ && $8 !~ /^(napi_|node_api_)/ { print $8 }' \\\n"
            "    | sort -u\n"
            ')"',
            helper,
        )
        self.assertIn(
            'if [[ -n "${unversioned_imports}" ]]; then\n'
            "  printf 'native addon has strong unversioned imports:"
            "\\n%s\\n' \\\n"
            '    "${unversioned_imports}" >&2\n'
            "  exit 1",
            helper,
        )
        guard_start = helper.index('unversioned_imports="$(')
        self.assertLess(helper.index(napi_build), guard_start)
        self.assertLess(
            guard_start,
            helper.index('readelf --version-info "${addon}"'),
        )
        predicate_marker = "| awk '"
        predicate_start = helper.index(predicate_marker, guard_start) + len(
            predicate_marker
        )
        predicate_end = helper.index("' \\", predicate_start)
        predicate = helper[predicate_start:predicate_end]
        dynsym_fixtures = {
            "observed ISO C23 import": (
                "  1: 0000000000000000 0 FUNC GLOBAL DEFAULT UND __isoc23_sscanf\n",
                ["__isoc23_sscanf"],
            ),
            "generic strong unversioned import": (
                "  2: 0000000000000000 0 FUNC GLOBAL DEFAULT UND malloc\n",
                ["malloc"],
            ),
            "intentional Node-API imports": (
                "  3: 0000000000000000 0 FUNC GLOBAL DEFAULT UND "
                "napi_create_function\n"
                "  4: 0000000000000000 0 FUNC GLOBAL DEFAULT UND "
                "node_api_get_module_file_name\n",
                [],
            ),
            "versioned import": (
                "  5: 0000000000000000 0 FUNC GLOBAL DEFAULT UND malloc@GLIBC_2.2.5\n",
                [],
            ),
            "weak import": (
                "  6: 0000000000000000 0 FUNC WEAK DEFAULT UND getrandom\n",
                [],
            ),
        }
        for fixture_name, (dynsym, expected) in dynsym_fixtures.items():
            with self.subTest(fixture=fixture_name):
                guard = subprocess.run(
                    ["awk", predicate],
                    input=dynsym,
                    capture_output=True,
                    text=True,
                    check=True,
                )
                self.assertEqual(guard.stdout.splitlines(), expected)
        self.assertIn("readelf --version-info", helper)
        self.assertIn("GLIBC_2.17", helper)
        self.assertIn(
            "package/${client}-client.${{ matrix.napi_platform }}.node",
            node,
        )
        self.assertIn('"./npm/${{ matrix.napi_platform }}"', node)
        self.assertIn("registry-${client}-client-node", node)
        for name in ("Smoke Python client wheels", "Smoke Node client packages"):
            smoke = step_run(document, "clients", name)
            self.assertIn("smoke-${client}-client-package", smoke)
            self.assertIn("for client in discovery evidence", smoke)
        node_smoke = step_run(document, "clients", "Smoke Node client packages")
        self.assertIn("node-root-registry", node_smoke)
        self.assertIn("smoke-registry-client-package.js", node_smoke)
        self.assertIn("smoke-registry-client-package.mjs", node_smoke)
        self.assertIn('messaging-in-release "${CLIENT_VERSION}"', node_smoke)
        self.assertIn(
            'if [[ "${notifications_in_release}" == true ]]; then\n'
            '      expected_addons=$((expected_addons + 1))\n'
            "    fi",
            node_smoke,
        )
        self.assertIn('scheduling-client-in-release "${CLIENT_VERSION}"', node_smoke)
        self.assertIn(
            'if [[ "${booking_in_release}" == true ]]; then\n'
            '      expected_addons=$((expected_addons + 1))\n'
            "    fi",
            node_smoke,
        )
        self.assertNotIn("coordinator", node_smoke)
        self.assertIn(
            "node_modules/@registrystack/client-node-${{ matrix.napi_platform }}",
            node_smoke,
        )
        self.assertIn(
            'if [[ "${{ matrix.asset }}" == linux-amd64-glibc ]]; then',
            node_smoke,
        )
        unified_root_copy = (
            'cp "${root_package}" \\\n'
            '      "${GITHUB_WORKSPACE}/candidate-client-package/clients/"'
        )
        self.assertIn(unified_root_copy, node_smoke)
        self.assertLess(
            node_smoke.index("node smoke-registry-client-package.js"),
            node_smoke.index(unified_root_copy),
        )
        self.assertIn("node-root-${client}", node_smoke)
        self.assertIn("root_package", node_smoke)
        self.assertIn("platform_package", node_smoke)
        self.assertIn('packages=("${root_package}" "${platform_package}")', node_smoke)
        self.assertIn("docker run --rm --network none", node_smoke)
        for script in (
            "smoke-registry-client-package.js",
            "smoke-registry-client-package.mjs",
            '"smoke-${client}-client-package.js"',
        ):
            minimum_smoke = f'"${{MINIMUM_NODE_BIN}}" {script}'
            self.assertIn(minimum_smoke, node_smoke)
            container_smoke = re.search(
                r'"\$\{NODE_RUNTIME_SMOKE_IMAGE\}" \\\n\s+node ' + re.escape(script),
                node_smoke,
            )
            self.assertIsNotNone(container_smoke)
            self.assertLess(
                node_smoke.index(minimum_smoke),
                container_smoke.start(),
            )
        self.assertIn('"${NODE_RUNTIME_SMOKE_IMAGE}"', node_smoke)
        self.assertIn(
            '"${NODE_RUNTIME_SMOKE_IMAGE}" \\\n'
            "      node smoke-registry-client-package.js",
            node_smoke,
        )
        self.assertIn(
            '"${NODE_RUNTIME_SMOKE_IMAGE}" \\\n'
            "      node smoke-registry-client-package.mjs",
            node_smoke,
        )
        self.assertLess(
            node_smoke.index("node smoke-registry-client-package.mjs"),
            node_smoke.index(unified_root_copy),
        )
        baseline = clients["env"]["NODE_RUNTIME_SMOKE_IMAGE"]
        self.assertRegex(
            baseline, r"^registry\.access\.redhat\.com/ubi8/nodejs-24-minimal:1-[0-9]+@sha256:[0-9a-f]{64}$"
        )
        self.assertIn("-maxdepth 1 -name '*.node'", node_smoke)
        self.assertIn("node_modules/@registrystack/${client}-client-", node_smoke)
        root_copy = (
            'cp "${root_package}" \\\n'
            '      "${GITHUB_WORKSPACE}/candidate-client-package/clients/"'
        )
        self.assertIn('"${{ matrix.asset }}" == linux-amd64-glibc', node_smoke)
        self.assertIn(root_copy, node_smoke)
        self.assertLess(
            node_smoke.index("docker run --rm --network none"),
            node_smoke.index(root_copy),
        )
        self.assertIn(
            "crates/registry-discovery-client-node/package-lock.json",
            str(clients),
        )
        self.assertIn(
            "crates/registry-evidence-client-node/package-lock.json",
            str(clients),
        )
        self.assertNotIn("registry-relay", str(clients))
        upload = next(
            step
            for step in clients["steps"]
            if step.get("name") == "Upload native client packages"
        )
        self.assertEqual(upload["with"]["path"], "candidate-client-package")
        self.assertEqual(upload["with"]["compression-level"], 0)
        assemble = step_run(
            document,
            "assemble",
            "Assemble public payload and validate version-appropriate install inputs",
        )
        self.assertIn("candidate-clients-${platform}", assemble)
        self.assertIn('"${client_root}"/* candidate/bundle-root/', assemble)
        self.assertIn("expected-client-assets", assemble)
        self.assertIn("actual-client-assets", assemble)
        self.assertIn("diff -u", assemble)
        self.assertIn("expected_client_assets=2", assemble)
        self.assertNotIn("relay-client", assemble)
        self.assertIn('"${platform}" == linux-amd64-glibc', assemble)
        self.assertIn(
            'if [[ "${platform}" == linux-amd64-glibc ]]; then\n'
            '    if [[ "${include_unified_client}" -eq 1 ]]; then\n'
            "      expected_client_assets=$((expected_client_assets + 1))\n"
            '    elif [[ "${include_registry_packages}" -eq 1 ]]; then',
            assemble,
        )
        self.assertIn(
            "expected_client_assets=$((expected_client_assets + 2))",
            assemble,
        )
        self.assertIn(
            "expected_client_assets=$((expected_client_assets + 1))",
            assemble,
        )
        self.assertIn("discovery-client-node-", assemble)
        self.assertIn("registrystack-evidence-client-${version}.tgz", assemble)
        self.assertIn("registrystack-discovery-client-${version}.tgz", assemble)
        self.assertIn("for client in discovery evidence", assemble)
        self.assertIn("client_registry.py validate-dist", assemble)
        self.assertIn("registry_discovery_client-", assemble)
        assemble_steps = document["jobs"]["assemble"]["steps"]
        self.assertFalse(
            any(
                step.get("name") == "Setup Node for deterministic package assembly"
                for step in assemble_steps
            )
        )
        for forbidden in ("npm ci", "npm pack", "bind-optional-deps"):
            self.assertNotIn(forbidden, assemble)
        self.assertIn("kind=client-package", text)
        self.assertIn("kind=notice", text)
        self.assertIn("cp THIRD_PARTY_NOTICES candidate/bundle-root/", assemble)
        self.assertIn("client_minor >= 33", assemble)
        self.assertIn("discovery-client-node-*.tgz", text)
        self.assertIn("registrystack-discovery-client-*.tgz", text)
        self.assertIn("registry_discovery_client-*.whl", text)
        self.assertIn("registrystack-evidence-client-*.tgz", text)
        seal = step_run(
            document,
            "assemble",
            "Seal compact candidate manifest and bundle",
        )
        self.assertIn("registrystack-client-node-*.tgz", seal)
        self.assertIn("registry_stack_client-*.whl", seal)
        for forbidden in ("npm publish", "maturin publish", "twine upload"):
            self.assertNotIn(forbidden, text)

    def test_web_client_is_packed_once_and_promoted_from_the_sealed_bundle(self) -> None:
        _, candidate = workflow("release-candidate.yml")
        pack = step_run(candidate, "clients", "Pack and smoke the web client")
        self.assertIn("matrix.asset", next(step["if"] for step in candidate["jobs"]["clients"]["steps"]
            if step.get("name") == "Pack and smoke the web client"))
        self.assertIn("npm pack --ignore-scripts", pack)
        self.assertIn("validate-web-npm", pack)
        assemble = step_run(candidate, "assemble", "Assemble public payload and validate version-appropriate install inputs")
        self.assertIn('echo "${web_package}"', assemble)
        self.assertIn('validate-web-npm', assemble)
        seal = step_run(candidate, "assemble", "Seal compact candidate manifest and bundle")
        self.assertIn('"${web_package}"|', seal)

        _, publication = workflow("release.yml")
        publish = step_run(publication, "publish_client_npm", "Reconcile platform packages, then publish the root package")
        self.assertIn('root_packages+=("${web_package}")', publish)
        self.assertLess(publish.index('for name in "${platform_packages[@]}"'),
                        publish.index('for root_package in "${root_packages[@]}"'))
        self.assertNotIn("npm pack", publish)

    def test_candidate_client_smoke_counts_and_internal_wheel_names(self) -> None:
        _, document = workflow("release-candidate.yml")
        node = step_run(document, "clients", "Smoke Node client packages")
        count = node.split("expected_addons=3", 1)[1].split('test "$(find', 1)[0]
        for notifications, booking, expected in (
            ("false", "false", "4"),
            ("true", "false", "5"),
            ("true", "true", "6"),
        ):
            with self.subTest(
                notifications_in_release=notifications,
                booking_in_release=booking,
            ):
                result = subprocess.run(
                    [
                        "bash",
                        "-c",
                        f"include_casework=1\nnotifications_in_release={notifications}\n"
                        f"booking_in_release={booking}\n"
                        f"expected_addons=3{count}\nprintf '%s' \"${{expected_addons}}\"",
                    ],
                    capture_output=True,
                    text=True,
                    check=True,
                )
                self.assertEqual(expected, result.stdout)
        python = step_run(document, "clients", "Build Python client wheels")
        stem = python.split('wheel_stem="registry_${client}_client"', 1)[1].split(
            'wheel="${wheel_stem}', 1
        )[0]
        for product in (
            "breg",
            "casework",
            "notifications",
            "booking",
            "discovery",
            "evidence",
        ):
            with self.subTest(product=product):
                result = subprocess.run(
                    [
                        "bash",
                        "-c",
                        f"client={product}\n"
                        'wheel_stem="registry_${client}_client"'
                        f"{stem}\nprintf '%s' \"${{wheel_stem}}\"",
                    ],
                    capture_output=True,
                    text=True,
                    check=True,
                )
                suffix = (
                    "_native"
                    if product
                    in {"breg", "casework", "notifications", "booking"}
                    else ""
                )
                self.assertEqual(f"registry_{product}_client{suffix}", result.stdout)

    def test_scopes_canonical_cache_to_exact_builder_recipe(self) -> None:
        text, document = workflow("release-candidate.yml")
        recipe_prefix = (
            "registry-stack-release-${{ runner.os }}-"
            "${{ matrix.group }}-"
            "${{ hashFiles('rust-toolchain.toml', "
            "'release/scripts/build-release-binaries.sh', "
            "'release/docker/Dockerfile.builder', "
            "'release/requirements/ziglang-0.12.1.txt', "
            "'release/glibc-floor.env', "
            "'release/scripts/zig-glibc-compiler', "
            "'release/scripts/zig-glibc-toolchain.sh') }}-"
        )
        for filename, job_name in (
            ("release-candidate.yml", "build-canonical-binaries"),
            ("release-rehearsal.yml", "canonical-linux-binaries"),
        ):
            with self.subTest(workflow=filename):
                _, cache_workflow = workflow(filename)
                job = cache_workflow["jobs"][job_name]
                cache = next(
                    step
                    for step in job["steps"]
                    if step.get("name") == "Restore reusable Cargo cache"
                )
                self.assertEqual(
                    cache["with"]["key"],
                    recipe_prefix + "${{ hashFiles('Cargo.lock', 'crates/registry-flow/Cargo.lock') }}",
                )
                self.assertEqual(
                    cache["with"]["restore-keys"].splitlines(), [recipe_prefix]
                )
                self.assertNotIn("cache-hit", str(job))
        self.assertIn("created_at} + 7 days", text)
        final_upload = next(
            step
            for step in document["jobs"]["assemble"]["steps"]
            if step.get("name") == "Upload one candidate manifest and bundle"
        )
        self.assertEqual(final_upload["with"]["retention-days"], 8)
        self.assertNotIn("Rehearse forced 1.x release-lock runtime contract", text)

    def test_only_pre_oidc_reverification_accepts_the_current_run(self) -> None:
        text, document = workflow("release-candidate.yml")
        reverify = step_run(
            document,
            "attest",
            "Reverify all bytes before requesting OIDC",
        )
        self.assertEqual(text.count("--allow-current-run-in-progress"), 1)
        self.assertIn("--allow-current-run-in-progress", reverify)

    def test_runs_each_candidate_image_before_it_scans_it(self) -> None:
        _, document = workflow("release-candidate.yml")
        scan = step_run(
            document,
            "assemble",
            "Verify and scan exact candidate images",
        )
        # Syft and Grype fill an image target's architecture and os only from
        # a daemon-backed provider, and check-advisory-baselines.py rejects
        # evidence that leaves them empty. Running the image is what puts it
        # in the daemon, so moving either scan ahead of it fails the gate with
        # a linux/amd64 message on an image that is amd64.
        run_image = scan.index('"${candidate_ref}" --version')
        self.assertIn("docker run --rm", scan[:run_image])
        self.assertLess(run_image, scan.index('syft "${candidate_ref}"'))
        self.assertLess(run_image, scan.index("scan_image \\"))


class NativeBenchmarkWorkflowStructureTest(unittest.TestCase):
    def test_is_manual_read_only_and_cannot_qualify_as_release_rehearsal(self) -> None:
        text, document = workflow("release-native-benchmark.yml")
        trigger = text.split("permissions:", 1)[0]
        self.assertIn("workflow_dispatch:", trigger)
        self.assertNotIn("repository_dispatch:", trigger)
        self.assertNotIn("push:", trigger)
        self.assertNotIn("schedule:", trigger)
        self.assertEqual({}, document["permissions"])
        self.assertEqual(["validate", "build", "merge"], list(document["jobs"]))
        self.assertEqual(
            {"contents": "read"}, document["jobs"]["validate"]["permissions"]
        )
        self.assertEqual(
            {"contents": "read"}, document["jobs"]["build"]["permissions"]
        )
        self.assertEqual(
            {"actions": "read", "contents": "read"},
            document["jobs"]["merge"]["permissions"],
        )
        for forbidden in (
            "contents: write",
            "packages: write",
            "id-token: write",
            "attestations: write",
            "git push",
            "git tag ",
            "gh release",
            "docker ",
            "oras ",
            "crane ",
            "release/scripts/rehearse-release",
            "Exercise future-tag release paths",
        ):
            self.assertNotIn(forbidden, text)

    def test_builds_bound_shards_and_merges_one_review_only_payload(self) -> None:
        text, document = workflow("release-native-benchmark.yml")
        validation = step_run(
            document, "validate", "Validate source and version binding"
        )
        self.assertIn('test "$(git rev-parse HEAD)" = "${SOURCE_SHA}"', validation)
        self.assertIn('["workspace"]["package"]["version"]', validation)
        build = document["jobs"]["build"]
        assert_pinned_go(self, document, "build")
        self.assertEqual("macos-26", build["runs-on"])
        self.assertFalse(build["strategy"]["fail-fast"])
        self.assertEqual(
            ["core", "breg", "bregctl", "casework", "booking"],
            build["strategy"]["matrix"]["group"],
        )
        build_run = step_run(
            document, "build", "Build review-only native macOS shard"
        )
        self.assertIn("release/scripts/build-release-native-platform.sh", build_run)
        self.assertIn("--purpose review_only", build_run)
        upload = next(
            step for step in build["steps"] if "upload-artifact@" in str(step)
        )
        for binding in (
            "${{ needs.validate.outputs.version }}",
            "${{ matrix.group }}",
            "${{ needs.validate.outputs.source_sha }}",
            "${{ github.run_id }}",
            "${{ github.run_attempt }}",
        ):
            self.assertIn(binding, upload["with"]["name"])

        merge = document["jobs"]["merge"]
        self.assertEqual(["validate", "build"], merge["needs"])
        downloads = [
            step for step in merge["steps"] if "download-artifact@" in str(step)
        ]
        self.assertEqual(5, len(downloads))
        self.assertEqual(
            {
                "native-shards/core",
                "native-shards/breg",
                "native-shards/bregctl",
                "native-shards/casework",
                "native-shards/booking",
            },
            {step["with"]["path"] for step in downloads},
        )
        merge_run = step_run(
            document, "merge", "Merge review-only native macOS shards"
        )
        self.assertIn("release/scripts/merge-release-native-platform-shards.py", merge_run)
        self.assertIn("--purpose review_only", merge_run)
        self.assertIn("--casework native-shards/casework", merge_run)
        self.assertIn("--booking native-shards/booking", merge_run)
        self.assertIn("registry-stack.release-native-benchmark.v1", merge_run)
        self.assertIn("purpose=review_only", merge_run)
        self.assertIn("group=merged", merge_run)
        self.assertIn('0o644 if binary.name.endswith(".tar.gz") else 0o755', merge_run)
        self.assertIn("stat.S_IMODE(binary.stat().st_mode) != expected_mode", merge_run)
        self.assertEqual(text.count("actions/upload-artifact@"), 2)


class NotificationsClientWorkflowStructureTest(unittest.TestCase):
    """Client packaging follows Notifications's shared release boundary."""

    def test_render_and_oid4vci_smokes_follow_the_shared_release_roster(self) -> None:
        catalog = json.loads(
            (ROOT / "crates/registry-cli-docs/catalog.json").read_text(
                encoding="utf-8"
            )
        )
        render = next(
            binary
            for binary in catalog["binaries"]
            if binary["invocation"] == "registry-document-generation"
        )
        compile_command = next(
            command
            for command in render["subcommands"]
            if command["invocation"] == "registry-document-generation compile"
        )
        compile_options = {
            option
            for entry in compile_command["options"]
            for option in re.findall(r"--[a-z][a-z-]*", entry["display"])
        }
        for name, job in (
            ("release-candidate.yml", "build-canonical"),
            ("release-rehearsal.yml", "canonical-linux"),
        ):
            with self.subTest(workflow=name):
                _, document = workflow(name)
                smoke = step_run(document, job, "Merge and smoke the canonical Linux payload")
                self.assertIn("discoveryctl-in-release", smoke)
                self.assertIn("scheduling-binary-in-release", smoke)
                self.assertIn("render-in-release", smoke)
                self.assertIn("evidence-oid4vci-image-in-release", smoke)
                self.assertIn("dist/image-bin/evidence-oid4vci --version", smoke)
                self.assertIn("dist/image-bin/registry-document-generation --version", smoke)
                self.assertIn("crates/registry-document-generation/src/lib.rs", smoke)
                self.assertIn('"${render_binary}" init "${render_project}"', smoke)
                self.assertIn('"${render_binary}" package --bundle "${render_project}"', smoke)
                self.assertIn('"${render_binary}" compile --bundle "${render_package}"', smoke)
                self.assertIn("--issued-at 2026-01-01T00:00:00Z", smoke)
                compile_invocation = smoke.split(
                    '"${render_binary}" compile ', 1
                )[1].split('\n  test -s "${RUNNER_TEMP}/release-document-generation-letter.pdf"', 1)[0]
                used_options = set(
                    re.findall(r"(?<!\S)--[a-z][a-z-]*", compile_invocation)
                )
                self.assertLessEqual(used_options, compile_options)
                self.assertIn("--output", used_options)

    def test_adapter_smokes_follow_the_shared_release_roster(self) -> None:
        for name, job in (
            ("release-candidate.yml", "build-canonical"),
            ("release-rehearsal.yml", "canonical-linux"),
        ):
            with self.subTest(workflow=name):
                _, document = workflow(name)
                smoke = step_run(document, job, "Merge and smoke the canonical Linux payload")
                self.assertIn("adapter-in-release", smoke)
                adapter = smoke.split("adapter-in-release", 1)[1].split("\nfi\n", 1)[0]
                self.assertIn('if [[ "${adapter_in_release}" == true ]]; then', adapter)
                self.assertIn("for adapter_binary in adapter adapterctl; do", adapter)
                self.assertIn("--version", adapter)
                self.assertIn(
                    "check products/adapter/examples/dhis2-tracker/project.yaml",
                    adapter,
                )
                self.assertNotIn("dist/image-bin/adapter", adapter)

    def test_document_store_smokes_follow_the_shared_release_roster(self) -> None:
        for name, job in (
            ("release-candidate.yml", "build-canonical"),
            ("release-rehearsal.yml", "canonical-linux"),
        ):
            with self.subTest(workflow=name):
                _, document = workflow(name)
                smoke = step_run(document, job, "Merge and smoke the canonical Linux payload")
                self.assertIn("documents-in-release", smoke)
                documents = smoke.split("documents-in-release", 1)[1].split("\nfi\n", 1)[0]
                self.assertIn('if [[ "${documents_in_release}" == true ]]; then', documents)
                self.assertIn("for documents_binary in documents documentsctl; do", documents)
                self.assertIn("--version", documents)
                self.assertIn("check \\\n    products/documents/examples/starter \\", documents)
                self.assertIn(
                    "--runtime-config products/documents/examples/starter/runtime.example.yaml",
                    documents,
                )
                # The staged image binaries are smoked only when the held
                # image joins the roster.
                image = documents.split("documents-image-in-release", 1)[1]
                self.assertIn(
                    'if [[ "${documents_image_in_release}" == true ]]; then', image
                )
                self.assertIn('"dist/image-bin/${documents_binary}" --version', image)
                self.assertNotIn(
                    "dist/image-bin", documents.split("documents-image-in-release", 1)[0]
                )

    def test_rstack_smoke_installs_the_document_store_only_when_released(self) -> None:
        _, document = workflow("release-candidate.yml")
        smoke = step_run(
            document,
            "assemble",
            "Smoke release-pinned rstack installation from verified local assets",
        )
        self.assertIn(
            """if jq -e '.components.components | has("documents")' """
            "candidate/release-candidate-manifest.json >/dev/null; then\n"
            "  documents_component=true\n"
            "  components+=(documents)\n",
            smoke,
        )
        verified = smoke.split('if [[ "${documents_component}" == true ]]; then', 1)[1]
        self.assertIn('any(.name == "documents" and .installed == true)', verified)
        self.assertIn(
            'test "$("${rstack[@]}" documents --version)" = "documentsctl ${version}"',
            verified,
        )

    def test_release_client_jobs_select_notifications_from_the_shared_roster(self) -> None:
        for name, job, steps in (
            ("release-candidate.yml", "clients", ("Build Python client wheels", "Build Node client packages")),
            ("release-rehearsal.yml", "node-clients", ("Build, package, and smoke Linux Node clients",)),
        ):
            for step in steps:
                with self.subTest(workflow=name, step=step):
                    _, document = workflow(name)
                    build = step_run(document, job, step)
                    self.assertIn('messaging-in-release "${CLIENT_VERSION}"', build)
                    self.assertIn('clients+=(notifications)', build)
        _, candidate = workflow("release-candidate.yml")
        python = step_run(candidate, "clients", "Build Python client wheels")
        self.assertIn('--notifications-wheel', python)
        self.assertIn('"${notifications_wheel_args[@]}"', python)
        node = step_run(candidate, "clients", "Build Node client packages")
        self.assertIn('platform_clients+=(notifications)', node)

    def test_retired_coordinator_is_absent_from_build_and_rehearsal_jobs(self) -> None:
        for name in ("release-candidate.yml", "release-rehearsal.yml", "release-repeatability.yml"):
            with self.subTest(workflow=name):
                text, _ = workflow(name)
                self.assertNotIn("coordinator", text.lower())


class HeldClientRosterWorkflowStructureTest(unittest.TestCase):
    def test_release_platform_packages_are_packed_from_the_projected_staging_tree(self) -> None:
        for name in ("release-candidate.yml", "release-rehearsal.yml"):
            with self.subTest(workflow=name):
                _text, document = workflow(name)
                scripts = [step.get("run", "") for job in document["jobs"].values()
                    for step in job.get("steps", [])
                    if "bind-optional-deps" in step.get("run", "") and "--client stack" in step.get("run", "")]
                self.assertTrue(scripts)
                for script in scripts:
                    packed = re.search(r'\(cd "\$\{root_stage\}" && npm pack \\\s*"\./npm/\$\{\{ matrix\.napi_platform \}\}"', script)
                    self.assertIsNotNone(packed, "platform package must come from the roster-projected root staging tree")
                    self.assertGreater(packed.start(), script.index("bind-optional-deps"))


class MacOSFipsWorkflowStructureTest(unittest.TestCase):
    def test_candidate_packages_shared_fips_before_client_publication(self) -> None:
        _, document = workflow("release-candidate.yml")
        python = step_run(document, "clients", "Build Python client wheels")
        node = step_run(document, "clients", "Build Node client packages")
        for build in (python, node):
            self.assertIn('[[ "${RUNNER_OS}" == macOS ]] &&', build)
            self.assertIn("client_major > 0 || client_minor >= 33", build)
            self.assertIn("export AWS_LC_FIPS_SYS_STATIC=0", build)
            self.assertIn("export MACOSX_DEPLOYMENT_TARGET=11.0", build)
        self.assertIn('--macos-library-root "${CARGO_TARGET_DIR}"', python)
        self.assertIn('"${macos_wheel_args[@]}"', python)
        bundle = "release/scripts/bundle-client-macos-fips.py"
        smoke = step_run(document, "clients", "Smoke Node client packages")
        pack = '(cd "${root_stage}" && npm pack'
        self.assertIn(bundle, node)
        steps = [step.get("name") for step in document["jobs"]["clients"]["steps"]]
        self.assertLess(steps.index("Build Node client packages"), steps.index("Smoke Node client packages"))
        self.assertLess(smoke.index("bind-optional-deps"), smoke.index(pack))
        self.assertIn('--library-directory "${platform_dir}"', node)

    def test_candidate_optional_wheel_arguments_expand_empty_under_macos_bash(self) -> None:
        # The macOS runner's bash is 3.2, where expanding an empty array under
        # `set -u` fails as an unbound variable.
        _, document = workflow("release-candidate.yml")
        python = step_run(document, "clients", "Build Python client wheels")
        for name in (
            "macos_wheel_args",
            "casework_wheel_args",
            "notifications_wheel_args",
            "booking_wheel_args",
        ):
            with self.subTest(array=name):
                expansion = f'"${{{name}[@]}}"'
                guarded = f"${{{name}[@]+{expansion}}}"
                self.assertIn(f"{name}=()", python)
                self.assertIn(guarded, python)
                self.assertEqual(python.count(expansion), python.count(guarded))

    def test_installed_client_smokes_cannot_use_build_directory_libraries(self) -> None:
        _, document = workflow("release-candidate.yml")
        for name in ("Smoke Python client wheels", "Smoke Node client packages"):
            smoke = step_run(document, "clients", name)
            self.assertIn("unset DYLD_LIBRARY_PATH DYLD_FALLBACK_LIBRARY_PATH DYLD_INSERT_LIBRARIES", smoke)
            self.assertIn('mv -- "${build_root}" "${hidden_build_root}"', smoke)
            self.assertIn('trap \'mv -- "${hidden_build_root}" "${build_root}"\' EXIT', smoke)


class IndependentUnitWorkflowTest(unittest.TestCase):
    def test_distribution_installs_original_bytes_and_exercises_packaged_sdk(self):
        _, document = workflow("release-candidate.yml")
        steps = document["jobs"]["assemble"]["steps"]
        smoke = next(step for step in steps if step.get("name") ==
                     "Install carried-forward Discovery and smoke the current unified SDK")
        self.assertEqual(smoke["if"], "needs.validate.outputs.exclude_discovery == 'true'")
        self.assertIn("release_distribution.py install", smoke["run"])
        self.assertIn("smoke_discovery_distribution.py", smoke["run"])
        self.assertIn('--client-tarball "candidate/bundle-root/registrystack-client-node-', smoke["run"])
        setup = next(step for step in steps if step.get("name") == "Install Node for the distribution SDK smoke")
        self.assertEqual(setup["with"]["node-version"], "24.11.0")

    def test_publication_binds_both_verifiers_to_selected_unit(self):
        _, document = workflow("release.yml")
        step = next(step for step in document["jobs"]["verify"]["steps"]
                    if step.get("name") == "Verify binding, candidate, and attestations")
        for command in ("verify-tag-binding", "verify-candidate"):
            invocation = step["run"].split(f"release_candidate.py {command}", 1)[1].split("\n          ", 1)[0]
            self.assertIn('--unit "${{ steps.identity.outputs.unit }}"', invocation)

    def test_discovery_uses_shared_candidate_with_no_unrelated_build_jobs(self):
        text, document = workflow("release-candidate.yml")
        jobs = document["jobs"]
        for name in ("clients", "build-docs", "build-platforms", "build-macos-platforms"):
            self.assertEqual(jobs[name]["if"], "needs.validate.outputs.unit == 'stack'")
        self.assertIn("needs.build-canonical.result == 'success'", jobs["assemble"]["if"])
        self.assertIn("needs.validate.outputs.unit == 'discovery'", jobs["assemble"]["if"])
        self.assertIn("binary_groups='[\"discovery\"]'", text)
        self.assertIn("unsupported release unit", text)
        self.assertIn("'$tag | @uri'", text)
        self.assertIn('releases/tags/${encoded_tag}', text)
        self.assertIn("REGISTRY_PRODUCT_RELEASE_TAG", (ROOT / "release/scripts/build-release-binaries.sh").read_text())
        for step in jobs["build-canonical"]["steps"]:
            if "download-artifact@" in str(step):
                expected = "discovery" if step["with"]["path"].endswith("/discovery") else "stack"
                self.assertEqual(step["if"], f"needs.validate.outputs.unit == '{expected}'")

    def test_scoped_publication_never_replaces_recommended_latest(self):
        text, document = workflow("release.yml")
        self.assertIn("latest_args+=(-f make_latest=false)", text)
        self.assertIn("latest_args+=(--latest=false)", text)
        self.assertIn("needs.verify.outputs.unit == 'stack'", document["jobs"]["publish-identifiers"]["if"])
        self.assertIn("client_registries=false", text)
        self.assertIn(".release.unit", text)


class PublicationWorkflowStructureTest(unittest.TestCase):
    def test_is_a_manual_main_workflow_with_recoverable_jobs(self) -> None:
        text, document = workflow("release.yml")
        self.assertIn("workflow_dispatch:", text.split("permissions:", 1)[0])
        self.assertNotIn("push:", text.split("permissions:", 1)[0])
        self.assertIn("${{ inputs.tag }}", text)
        self.assertEqual(
            document["run-name"],
            "Publish RegistryStack ${{ inputs.tag }} (${{ inputs.request_id }})",
        )
        self.assertIn('"${GITHUB_REF}" != refs/heads/main', text)
        self.assertEqual(
            list(document["jobs"]),
            [
                "verify",
                "stage-draft",
                "promote-images",
                "finalize-assets",
                "check-previous-rstack",
                "publish",
                "closeout-published",
                "publish_client_npm",
                "publish_client_pypi",
                "dispatch-docs",
                "publish-identifiers",
            ],
        )
        self.assertEqual(
            document["jobs"]["promote-images"]["permissions"],
            {"actions": "read", "contents": "write", "packages": "write"},
        )

    def test_correlates_publication_and_docs_without_approving_environments(self) -> None:
        text, document = workflow("release.yml")
        inputs = document[True]["workflow_dispatch"]["inputs"]
        self.assertFalse(inputs["request_id"]["required"])
        identity = next(
            step
            for step in document["jobs"]["verify"]["steps"]
            if step.get("name") == "Resolve exact tag identity"
        )
        self.assertEqual(identity["env"]["REQUEST_ID"], "${{ inputs.request_id }}")
        self.assertIn('[[ -n "${REQUEST_ID}"', identity["run"])
        dispatch = step_run(
            document,
            "dispatch-docs",
            "Dispatch authenticated docs promotion",
        )
        self.assertIn('-f "request_id=${{ inputs.request_id }}"', dispatch)
        self.assertNotIn("pending_deployments", text)
        self.assertNotIn("approve", text.lower())

    def test_image_promotion_can_reread_the_bound_draft(self) -> None:
        _, document = workflow("release.yml")
        promote = document["jobs"]["promote-images"]
        self.assertEqual("write", promote["permissions"]["contents"])
        reconcile = step_run(
            document,
            "promote-images",
            "Reconcile exact staged draft before first public image write",
        )
        self.assertIn(
            'gh api "repos/${GITHUB_REPOSITORY}/releases/${release_id}"',
            reconcile,
        )

    def test_binds_an_annotated_tag_to_exact_candidate_and_main_revisions(self) -> None:
        text, document = workflow("release.yml")
        identity = next(
            step
            for step in document["jobs"]["verify"]["steps"]
            if step.get("name") == "Resolve exact tag identity"
        )
        self.assertEqual(identity["env"]["RELEASE_TAG"], "${{ inputs.tag }}")
        self.assertNotIn("${{ inputs.tag }}", identity["run"])
        self.assertIn('"${unit}" == stack && "${asset_tag%%.*}" != v0', identity["run"])
        self.assertIn('git cat-file -t "refs/tags/${tag}"', text)
        self.assertIn("git merge-base --is-ancestor", text)
        self.assertIn("promotion_revision", text)
        self.assertIn("verify-tag-binding", text)
        self.assertIn("--trusted-run-metadata promotion/trusted-run.json", text)
        self.assertNotIn("select-canary", text)

    def test_client_registry_publication_begins_with_v0_21_1(self) -> None:
        _, document = workflow("release.yml")
        verify = step_run(
            document,
            "verify",
            "Verify binding, candidate, and attestations",
        )
        self.assertIn(
            "from release_candidate import CLIENT_REGISTRY_PACKAGE_MINIMUM_VERSION",
            verify,
        )
        self.assertIn(
            "version >= CLIENT_REGISTRY_PACKAGE_MINIMUM_VERSION",
            verify,
        )

    def test_checks_out_the_protected_workflow_before_running_repo_scripts(
        self,
    ) -> None:
        _, document = workflow("release.yml")
        for job_name, job in document["jobs"].items():
            script_indexes = [
                index
                for index, step in enumerate(job.get("steps", []))
                if "release/scripts/" in step.get("run", "")
            ]
            if not script_indexes:
                continue
            checkout_indexes = [
                index
                for index, step in enumerate(job["steps"])
                if step.get("uses", "").startswith("actions/checkout@")
            ]
            self.assertTrue(checkout_indexes, job_name)
            self.assertLess(min(checkout_indexes), min(script_indexes), job_name)

    def test_reconciles_only_absent_or_exact_public_image_tags(self) -> None:
        _, document = workflow("release.yml")
        promotion = step_run(
            document,
            "promote-images",
            "Reconcile exact image digests",
        )
        self.assertIn("reconcile-image-tag", promotion)
        self.assertIn('--expected-digest "${digest}"', promotion)
        self.assertIn('if [[ "${state}" == absent ]]', promotion)
        self.assertIn('crane copy "${candidate_ref}" "${final_ref}"', promotion)
        self.assertIn('test "$(crane digest "${final_ref}")" = "${digest}"', promotion)
        self.assertNotIn("require-image-tag-absent", promotion)

    def test_preserves_exact_draft_binding_without_overwriting_assets(self) -> None:
        text, document = workflow("release.yml")
        self.assertIn("Reconcile bound draft and upload exact staged inventory", text)
        self.assertIn("registry-stack-release-candidate-v2 manifest_sha256:", text)
        self.assertIn(".draft == true", text)
        self.assertIn(".prerelease == false", text)
        self.assertNotIn("--prerelease", text)
        self.assertNotIn("--clobber", text)
        tagged_checkout = next(
            step
            for step in document["jobs"]["stage-draft"]["steps"]
            if step.get("name") == "Checkout exact tagged product source"
        )
        self.assertEqual(
            tagged_checkout["with"]["ref"],
            "${{ needs.verify.outputs.source_sha }}",
        )
        stage = step_run(
            document,
            "stage-draft",
            "Reconcile bound draft and upload exact staged inventory",
        )
        self.assertIn(
            'cp "product-source/release/notes/${tag}.md"',
            stage,
        )

    def test_fresh_retry_closes_out_only_an_exact_published_release(self) -> None:
        _, document = workflow("release.yml")
        classify = step_run(
            document,
            "verify",
            "Classify absent, draft, or exact published release destination",
        )
        self.assertIn(".prerelease == false", classify)
        self.assertIn(".tag_name == $tag", classify)
        self.assertIn(".name == $title", classify)
        self.assertIn("contains($marker)", classify)
        self.assertIn(".draft == true and .published_at == null", classify)
        self.assertIn(".draft == false", classify)
        self.assertIn('state="$(jq -r', classify)
        self.assertEqual(
            document["jobs"]["stage-draft"]["if"],
            "needs.verify.outputs.destination_state != 'published'",
        )
        closeout = document["jobs"]["closeout-published"]
        self.assertEqual(
            closeout["if"],
            "needs.verify.outputs.destination_state == 'published'",
        )
        public_verify = step_run(
            document,
            "closeout-published",
            "Verify the minimum immutable public contract",
        )
        self.assertIn("registry-release verify-public", public_verify)
        self.assertIn(
            "needs.closeout-published.result == 'success'",
            document["jobs"]["dispatch-docs"]["if"],
        )

    def test_recovers_only_the_closed_final_asset_roster(self) -> None:
        _, document = workflow("release.yml")
        stage = step_run(
            document,
            "stage-draft",
            "Reconcile bound draft and upload exact staged inventory",
        )
        promote = step_run(
            document,
            "promote-images",
            "Reconcile exact staged draft before first public image write",
        )
        finalize = step_run(
            document,
            "finalize-assets",
            "Clean retryable final additions and reverify exact staged assets",
        )
        current_retryable_names = (
            "SHA256SUMS",
            '"${{ needs.verify.outputs.asset_prefix }}-SHA256SUMS.sigstore.json"',
            '"${{ needs.verify.outputs.asset_prefix }}-SHA256SUMS.intoto.jsonl"',
        )
        retryable_roster = stage[
            stage.index("printf '%s\\n'") : stage.index(
                "> contract/retryable-final-assets"
            )
        ]
        for name in current_retryable_names:
            self.assertIn(name, retryable_roster)
        self.assertNotIn("registryctl", retryable_roster)
        self.assertNotIn("minor < 19", retryable_roster)
        for name in current_retryable_names:
            self.assertNotIn(name, finalize)
        self.assertLess(
            stage.index('"${RUNNER_TEMP}/staged-draft.json" >/dev/null'),
            stage.index("> contract/retryable-final-assets"),
        )
        self.assertIn("cat contract/expected-staged-assets", stage)
        self.assertIn("cat contract/retryable-final-assets", stage)
        self.assertIn("contract/allowed-staged-assets", stage)
        self.assertIn("[[ -s contract/unexpected-staged-assets ]]", stage)
        self.assertLess(
            promote.index("contract/draft-release.json >/dev/null"),
            promote.index("contract/final-assets.json"),
        )
        self.assertEqual(2, promote.count("contract/final-assets.json"))
        self.assertNotIn("contract/staged-assets.json", promote)
        self.assertNotIn("contract/retryable-final-assets", promote)
        self.assertIn(
            "diff -u contract/expected-assets contract/actual-assets", promote
        )
        self.assertLess(
            finalize.index("require_bound_draft\n"),
            finalize.index("cat contract/retryable-final-assets"),
        )
        self.assertLess(
            finalize.index("require_bound_draft\n"),
            finalize.index("gh api --method DELETE"),
        )

    def test_rechecks_candidate_immediately_before_public_image_access(self) -> None:
        text, document = workflow("release.yml")
        expiry = text.index(
            "Recheck candidate expiry immediately before registry login"
        )
        login = text.index("Log in for exact candidate promotion", expiry)
        copy = text.index('crane copy "${candidate_ref}" "${final_ref}"', login)
        self.assertLess(expiry, login)
        self.assertLess(login, copy)
        expiry_run = step_run(
            document,
            "promote-images",
            "Recheck candidate expiry immediately before registry login",
        )
        self.assertIn(".validity.expires_at", expiry_run)
        self.assertNotIn("verify-candidate", expiry_run)

    def test_downloads_the_exact_promotion_artifact_to_its_consumed_path(self) -> None:
        _, document = workflow("release.yml")
        for job_name, step_name in (
            ("promote-images", "Download verified candidate and draft contract"),
            ("finalize-assets", "Download exact candidate and staged draft contract"),
        ):
            download = next(
                step
                for step in document["jobs"][job_name]["steps"]
                if step.get("name") == step_name
            )
            self.assertEqual(
                download["with"]["name"],
                "release-promotion-input-${{ github.run_id }}",
            )
            self.assertEqual(download["with"]["path"], "promotion")
            self.assertNotIn("pattern", download["with"])
        expiry = step_run(
            document,
            "promote-images",
            "Recheck candidate expiry immediately before registry login",
        )
        promote = step_run(
            document,
            "promote-images",
            "Reconcile exact image digests",
        )
        for run in (expiry, promote):
            self.assertIn(
                "manifest=promotion/release-candidate-manifest.json",
                run,
            )
            self.assertNotIn("inputs/release-promotion-input", run)

    def test_signs_one_checksum_closure_without_beta_only_ceremony(self) -> None:
        text, _ = workflow("release.yml")
        self.assertIn("SHA256SUMS.sigstore.json", text)
        self.assertIn("cosign sign-blob --yes", text)
        self.assertIn(
            ".github/workflows/release.yml@refs/heads/main",
            text,
        )
        self.assertNotIn("release-provenance", text)
        self.assertNotIn("slsa-framework/slsa-github-generator", text)
        self.assertNotIn("Generate signed 1.x lock", text)
        self.assertNotIn("registry-release-lock.v1.json", text)

    def test_attests_the_checksum_closure_and_publishes_its_provenance(self) -> None:
        _, document = workflow("release.yml")
        finalize = document["jobs"]["finalize-assets"]
        self.assertEqual(finalize["permissions"]["attestations"], "write")
        self.assertEqual(finalize["permissions"]["id-token"], "write")
        steps = finalize["steps"]
        names = [step.get("name") for step in steps]
        sign = names.index("Sign the checksum closure")
        attest = names.index("Attest the signed checksum closure")
        upload = names.index("Upload the checksum closure and its provenance")
        self.assertLess(sign, attest)
        self.assertLess(attest, upload)
        self.assertTrue(
            steps[attest]["uses"].startswith("actions/attest-build-provenance@")
        )
        self.assertEqual(steps[attest]["id"], "provenance")
        self.assertEqual(
            steps[attest]["with"]["subject-path"].strip(),
            "release-assets/SHA256SUMS",
        )
        self.assertIn("cosign sign-blob --yes", steps[sign]["run"])
        self.assertNotIn("gh release upload", steps[sign]["run"])
        provenance_asset = (
            'release-assets/${{ needs.verify.outputs.asset_prefix }}-SHA256SUMS.intoto.jsonl'
        )
        self.assertEqual(
            steps[upload]["env"]["PROVENANCE_BUNDLE"],
            "${{ steps.provenance.outputs.bundle-path }}",
        )
        self.assertIn('cp "${PROVENANCE_BUNDLE}"', steps[upload]["run"])
        self.assertIn(provenance_asset, steps[upload]["run"])
        before_upload = steps[upload]["run"].split("gh release upload", 1)[0]
        for required in (
            "cosign verify-blob release-assets/SHA256SUMS",
            ".github/workflows/release.yml@refs/heads/main",
            "--certificate-oidc-issuer https://token.actions.githubusercontent.com",
            "gh attestation verify release-assets/SHA256SUMS",
            '--bundle "${provenance_asset}"',
            '--signer-workflow "${GITHUB_REPOSITORY}/.github/workflows/release.yml"',
            "--source-ref refs/heads/main",
            "--deny-self-hosted-runners",
        ):
            self.assertIn(required, before_upload)
        self.assertLess(
            steps[upload]["run"].index(provenance_asset),
            steps[upload]["run"].index("gh release upload"),
        )
        publish = document["jobs"]["publish"]
        self.assertEqual(publish["permissions"]["attestations"], "read")
        recheck = step_run(
            document,
            "publish",
            "Recheck complete signed release and exact public images",
        )
        self.assertIn(
            'gh attestation verify draft/SHA256SUMS',
            recheck,
        )
        self.assertIn(
            '"draft/${{ needs.verify.outputs.asset_prefix }}-SHA256SUMS.intoto.jsonl"',
            recheck,
        )
        self.assertIn(
            '"${GITHUB_REPOSITORY}/.github/workflows/release.yml"',
            recheck,
        )
        self.assertIn("--source-ref refs/heads/main", recheck)
        self.assertIn("--deny-self-hosted-runners", recheck)
        required = recheck[recheck.index("required=(") : recheck.index(")", recheck.index("required=("))]
        self.assertIn("SHA256SUMS.sigstore.json", required)
        self.assertIn("SHA256SUMS.intoto.jsonl", required)

    def test_dispatches_docs_for_current_release_candidates(self) -> None:
        text, document = workflow("release.yml")
        self.assertIn("Recheck complete signed release and exact public images", text)
        self.assertIn("Publish immutable release", text)
        self.assertIn("-F draft=false", text)
        self.assertIn("-F prerelease=false", text)
        self.assertNotIn("registry-docs-", text)
        verify = step_run(
            document,
            "verify",
            "Verify binding, candidate, and attestations",
        )
        self.assertNotIn("minor >= 16", verify)
        self.assertNotIn("minor < 19", verify)
        self.assertIn("major > 0", verify)
        self.assertIn("(minor == 19 && patch >= 1)", verify)
        self.assertIn(".docs.sha256", verify)
        self.assertIn("docs_sha256=${docs_sha256}", verify)
        self.assertEqual(
            document["jobs"]["verify"]["outputs"]["docs_sha256"],
            "${{ steps.candidate.outputs.docs_sha256 }}",
        )
        dispatch = document["jobs"]["dispatch-docs"]
        self.assertIn("needs.verify.outputs.docs_sha256 != ''", dispatch["if"])
        self.assertIn("needs.publish.result == 'success'", dispatch["if"])
        self.assertIn("needs.closeout-published.result == 'success'", dispatch["if"])
        self.assertEqual(dispatch["needs"], ["verify", "publish", "closeout-published"])
        dispatch_run = step_run(
            document,
            "dispatch-docs",
            "Dispatch authenticated docs promotion",
        )
        self.assertIn("released_tag=${{ needs.verify.outputs.tag }}", dispatch_run)
        self.assertIn(
            "docs_sha256=${{ needs.verify.outputs.docs_sha256 }}",
            dispatch_run,
        )

    def test_dispatches_and_waits_for_exact_identifier_publication(self) -> None:
        _, document = workflow("release.yml")
        verify = step_run(
            document,
            "verify",
            "Verify binding, candidate, and attestations",
        )
        self.assertIn(
            "products/identifiers/generated/catalog.v1.json",
            verify,
        )
        self.assertIn(
            "identifier_catalog_sha256=${identifier_catalog_sha256}",
            verify,
        )
        self.assertEqual(
            document["jobs"]["verify"]["outputs"]["identifier_catalog_sha256"],
            "${{ steps.candidate.outputs.identifier_catalog_sha256 }}",
        )

        publication = document["jobs"]["publish-identifiers"]
        self.assertIn("needs.publish.result == 'success'", publication["if"])
        self.assertIn(
            "needs.closeout-published.result == 'success'",
            publication["if"],
        )
        self.assertEqual(
            publication["needs"],
            ["verify", "publish", "closeout-published"],
        )
        run = step_run(
            document,
            "publish-identifiers",
            "Dispatch and verify exact identifier publication",
        )
        self.assertIn(
            "repos/registrystack/registrystack-id/actions/workflows/"
            "deploy-cloudflare-workers.yml/dispatches",
            run,
        )
        self.assertIn(
            '-f "inputs[source_sha]=${{ needs.verify.outputs.source_sha }}"',
            run,
        )
        self.assertIn(
            '-f "inputs[catalog_sha256]='
            '${{ needs.verify.outputs.identifier_catalog_sha256 }}"',
            run,
        )
        # A rerun dispatches under the same request ID, so only the run the
        # dispatch itself created may be watched, never one found by title.
        self.assertIn("--jq .workflow_run_id", run)
        self.assertNotIn("displayTitle", run)
        self.assertNotIn("gh run list", run)
        self.assertIn('gh run watch "${target_run_id}"', run)
        self.assertIn("--exit-status", run)

    def test_waits_for_the_dispatched_identifier_run_to_be_visible(self) -> None:
        _, document = workflow("release.yml")
        script = step_run(
            document,
            "publish-identifiers",
            "Dispatch and verify exact identifier publication",
        )
        inputs = {
            "tag": "v1.2.3",
            "source_sha": "a" * 40,
            "identifier_catalog_sha256": "b" * 64,
        }
        for key, value in inputs.items():
            script = script.replace("${{ needs.verify.outputs." + key + " }}", value)
        self.assertNotIn("${{", script)
        repository = "registrystack/registrystack-id"
        run_id = "12345"
        dispatch = [
            "api", "--method", "POST",
            f"repos/{repository}/actions/workflows/deploy-cloudflare-workers.yml/dispatches",
            "-f", "ref=main",
            "-f", f"inputs[released_tag]={inputs['tag']}",
            "-f", f"inputs[source_sha]={inputs['source_sha']}",
            "-f", f"inputs[catalog_sha256]={inputs['identifier_catalog_sha256']}",
            "-f", "inputs[request_id]=fixture-request",
            "-F", "return_run_details=true",
            "--jq", ".workflow_run_id",
        ]
        probe = ["api", f"repos/{repository}/actions/runs/{run_id}", "--silent"]
        watch = ["run", "watch", run_id, "--repo", repository, "--exit-status"]

        for replies, watch_status, expected_probes, expected_status, expected_error in (
            (["404", "visible"], 0, 2, 0, ""),
            # The GitHub CLI may print a notice after the 404 line.
            (["404-notice", "visible"], 0, 2, 0, ""),
            (["404"], 0, 10, 1, "gh: Not Found (HTTP 404)\n"),
            (["401"], 0, 1, 1, "gh: Bad credentials (HTTP 401)\n"),
            (["visible"], 1, 1, 1, "fixture child run failed\n"),
        ):
            with self.subTest(replies=replies, watch_status=watch_status):
                with tempfile.TemporaryDirectory() as temporary_directory:
                    root = Path(temporary_directory)
                    gh = root / "gh"
                    gh.write_text(
                        f"#!{sys.executable}\n"
                        "import json, os, sys\n"
                        "from pathlib import Path\n"
                        "fixture = json.loads(os.environ['FIXTURE'])\n"
                        "events = Path('commands.jsonl')\n"
                        "prior = [json.loads(line) for line in events.read_text().splitlines()] "
                        "if events.exists() else []\n"
                        "args = sys.argv[1:]\n"
                        "with events.open('a') as stream:\n"
                        "    stream.write(json.dumps(args) + '\\n')\n"
                        "if args == fixture['dispatch']:\n"
                        "    print(fixture['id'])\n"
                        "elif args == fixture['probe']:\n"
                        "    replies = fixture['replies']\n"
                        "    reply = replies[min(prior.count(args), len(replies) - 1)]\n"
                        "    if reply == 'visible':\n"
                        "        sys.exit(0)\n"
                        "    if reply == '404-notice':\n"
                        "        sys.exit('gh: Not Found (HTTP 404)\\n"
                        "A new release of gh is available')\n"
                        "    message = {'404': 'Not Found', '401': 'Bad credentials'}[reply]\n"
                        "    sys.exit(f'gh: {message} (HTTP {reply})')\n"
                        "elif args == fixture['watch']:\n"
                        "    if prior.count(fixture['probe']) < fixture['expected_probes']:\n"
                        "        sys.exit('gh: Not Found (HTTP 404)')\n"
                        "    if fixture['watch_status']:\n"
                        "        sys.exit('fixture child run failed')\n"
                        "else:\n"
                        "    sys.exit(f'unexpected gh command: {args}')\n",
                        encoding="utf-8",
                    )
                    gh.chmod(0o755)
                    sleep = root / "sleep"
                    sleep.write_text("#!/usr/bin/env bash\nset -euo pipefail\n", encoding="utf-8")
                    sleep.chmod(0o755)
                    fixture = {
                        "id": run_id, "dispatch": dispatch, "probe": probe, "watch": watch,
                        "replies": replies, "watch_status": watch_status,
                        "expected_probes": expected_probes,
                    }
                    result = subprocess.run(
                        ["/bin/bash", "--noprofile", "--norc"],
                        input=script,
                        cwd=root,
                        env={
                            "PATH": f"{root}:/usr/bin:/bin",
                            "RELEASE_REQUEST_ID": "fixture-request",
                            "FIXTURE": json.dumps(fixture),
                        },
                        capture_output=True,
                        text=True,
                        timeout=10,
                        check=False,
                    )
                    events = [
                        json.loads(line)
                        for line in (root / "commands.jsonl").read_text(
                            encoding="utf-8"
                        ).splitlines()
                    ]
                self.assertEqual(result.returncode, expected_status, result.stderr)
                self.assertEqual(result.stderr, expected_error)
                expected = [dispatch, *([probe] * expected_probes)]
                if replies[-1] == "visible":
                    expected.append(watch)
                self.assertEqual(events, expected)

    def test_the_visibility_retry_keeps_the_dispatched_identifier_run(self) -> None:
        _, document = workflow("release.yml")
        script = step_run(
            document,
            "publish-identifiers",
            "Dispatch and verify exact identifier publication",
        )
        self.assertEqual(script.count("target_run_id="), 1)
        loop = script[script.index("for ((attempt"):]
        loop = loop[: loop.index("\ndone\n")]
        self.assertIn('actions/runs/${target_run_id}"', loop)
        self.assertNotIn("target_run_id=", loop)
        self.assertIn('*"(HTTP 404)"*', loop)

    def test_promotes_exact_client_packages_with_oidc_and_retry_safety(self) -> None:
        text, document = workflow("release.yml")
        npm = document["jobs"]["publish_client_npm"]
        pypi = document["jobs"]["publish_client_pypi"]
        for job, environment in ((npm, "npm"),):
            self.assertEqual(job["environment"], environment)
            self.assertEqual(
                job["permissions"],
                {"actions": "read", "contents": "read", "id-token": "write"},
            )
            self.assertIn("needs.verify.outputs.client_registries == 'true'", job["if"])
            self.assertIn(
                "needs.verify.outputs.destination_state != 'published'", job["if"]
            )
            self.assertEqual(
                job["strategy"]["matrix"],
                "${{ fromJSON(needs.verify.outputs.client_registry_matrix) }}",
            )
        self.assertEqual(pypi["environment"], "${{ matrix.environment }}")
        self.assertEqual(
            pypi["strategy"]["matrix"],
            "${{ fromJSON(needs.verify.outputs.client_registry_pypi_matrix) }}",
        )
        self.assertEqual(
            pypi["permissions"],
            {"actions": "read", "contents": "read", "id-token": "write"},
        )
        self.assertIn("needs.verify.outputs.client_registries == 'true'", pypi["if"])
        self.assertIn(
            "needs.verify.outputs.destination_state != 'published'", pypi["if"]
        )
        candidate = step_run(
            document,
            "verify",
            "Verify binding, candidate, and attestations",
        )
        self.assertIn("DISCOVERY_CLIENT_PACKAGE_MINIMUM_VERSION", candidate)
        self.assertIn("client_registry_matrix=", candidate)
        self.assertIn("client_registry_pypi_matrix=", candidate)
        self.assertIn(
            '{"client": "evidence", "environment": "pypi-evidence"}',
            candidate,
        )
        for client in ("discovery", "relay"):
            self.assertIn(
                f'{{"client": "{client}", "environment": "pypi"}}',
                candidate,
            )
        needs = ["verify", "finalize-assets", "check-previous-rstack", "promote-images"]
        self.assertEqual(npm["needs"], needs)
        self.assertEqual(pypi["needs"], needs)
        publish = document["jobs"]["publish"]
        self.assertIn("publish_client_npm", publish["needs"])
        self.assertIn("publish_client_pypi", publish["needs"])
        self.assertIn("needs.publish_client_npm.result == 'success'", publish["if"])
        self.assertIn("needs.publish_client_pypi.result == 'success'", publish["if"])
        npm_publish = step_run(
            document,
            "publish_client_npm",
            "Reconcile platform packages, then publish the root package",
        )
        self.assertEqual(npm["timeout-minutes"], 30)
        self.assertEqual(pypi["timeout-minutes"], 20)
        self.assertIn("client_registry.py npm-state", npm_publish)
        self.assertIn('npm publish "./${tarball}"', npm_publish)
        self.assertIn('npm publish "./${root_tarball}"', npm_publish)
        self.assertEqual(npm_publish.count("--provenance"), 2)
        self.assertNotIn("|| absent", npm_publish)
        self.assertNotIn("NODE_AUTH_TOKEN", npm_publish)
        self.assertIn("require_unexpired_candidate", npm_publish)
        platform_phase = npm_publish[: npm_publish.index("platform_deadline=")]
        platform_classification = platform_phase[
            : platform_phase.index('for name in "${absent_platforms[@]}"')
        ]
        platform_publication = platform_phase[
            platform_phase.index('for name in "${absent_platforms[@]}"') :
        ]
        platform_poll = npm_publish[
            npm_publish.index("platform_deadline=") : npm_publish.index(
                'root_tarball="dist/${root_package}"'
            )
        ]
        root_phase = npm_publish[
            npm_publish.index('root_tarball="dist/${root_package}"') :
        ]
        for platform in ("darwin-arm64", "linux-arm64-gnu", "linux-x64-gnu"):
            self.assertIn(
                f"registrystack-${{client}}-client-{platform}-${{version}}.tgz",
                platform_classification,
            )
        self.assertNotIn("npm publish", platform_classification)
        self.assertEqual(
            platform_classification.count("client_registry.py npm-state"), 1
        )
        self.assertIn('npm publish "./${tarball}"', platform_publication)
        self.assertNotIn("root_state=", platform_phase)
        self.assertIn("absent_platforms", platform_poll)
        self.assertIn("platform_deadline=$((SECONDS + 600))", platform_poll)
        self.assertIn("sleep 10", platform_poll)
        self.assertIn("root_state=", root_phase)
        self.assertIn("root_deadline=$((SECONDS + 600))", root_phase)
        self.assertIn("sleep 10", root_phase)
        self.assertIn('test "${observed}" = present', platform_poll)
        self.assertNotIn("root_state=", platform_poll)
        self.assertLess(
            platform_publication.index("require_unexpired_candidate"),
            platform_publication.index('npm publish "./${tarball}"'),
        )
        self.assertLess(
            root_phase.index("require_unexpired_candidate"),
            root_phase.index('npm publish "./${root_tarball}"'),
        )
        pypi_publish = next(
            step
            for step in pypi["steps"]
            if step.get("uses", "").startswith("pypa/gh-action-pypi-publish@")
        )
        self.assertEqual(pypi_publish["with"]["packages-dir"], "dist")
        self.assertTrue(pypi_publish["with"]["skip-existing"])
        pypi_verify = step_run(
            document,
            "publish_client_pypi",
            "Verify the complete immutable PyPI release",
        )
        self.assertIn("deadline=$((SECONDS + 600))", pypi_verify)
        self.assertIn("sleep 10", pypi_verify)
        self.assertNotIn('test "${state}" = absent', pypi_verify)
        self.assertNotIn("|| absent", pypi_verify)
        pypi_expiry_index = next(
            index
            for index, step in enumerate(pypi["steps"])
            if step.get("name")
            == "Recheck candidate expiry immediately before PyPI publication"
        )
        pypi_publish_index = pypi["steps"].index(pypi_publish)
        self.assertEqual(pypi_expiry_index + 1, pypi_publish_index)
        immediate_pypi_expiry = pypi["steps"][pypi_expiry_index]["run"]
        self.assertIn(".validity.expires_at", immediate_pypi_expiry)
        self.assertIn("now_epoch >= expires_epoch", immediate_pypi_expiry)
        for job_name in ("publish_client_npm", "publish_client_pypi"):
            expiry = step_run(
                document,
                job_name,
                "Recheck candidate expiry after environment approval",
            )
            self.assertIn(".validity.expires_at", expiry)
            self.assertIn("now_epoch >= expires_epoch", expiry)
        self.assertNotIn("NODE_AUTH_TOKEN", text)
        self.assertNotIn("PYPI_TOKEN", text)

    def test_every_node_setup_pins_the_build_runtime(self) -> None:
        _, document = workflow("release.yml")
        setup_node_steps = [
            (job_name, step)
            for job_name, job in document["jobs"].items()
            for step in job.get("steps", ())
            if step.get("uses", "").startswith("actions/setup-node@")
        ]
        self.assertIn(
            "publish_client_npm", [job_name for job_name, _ in setup_node_steps]
        )
        for job_name, step in setup_node_steps:
            with self.subTest(job=job_name, step=step.get("name")):
                self.assertEqual(step["with"]["node-version"], "24.21.0")


    def test_client_publication_matrices_preserve_historical_relay_only(self) -> None:
        _, document = workflow("release.yml")
        candidate = step_run(document, "verify", "Verify binding, candidate, and attestations")
        for variable, field in (("client_registry_matrix", "client"), ("client_registry_pypi_matrix", "include")):
            program = candidate.split(f'{variable}="$(\n', 1)[1].split("<<'PY'\n", 1)[1].split("\nPY", 1)[0]
            for version, expected in (
                ("0.22.0", ["evidence", "relay"]),
                ("0.23.0", ["discovery", "evidence", "relay"]),
                ("0.26.0", ["discovery", "evidence", "relay"]),
                ("0.26.1", ["stack"]),
                ("0.38.0", ["stack"]),
                ("0.39.0", ["stack"]),
            ):
                with self.subTest(matrix=variable, version=version):
                    result = subprocess.run(
                        [sys.executable, "-c", program, version], cwd=ROOT,
                        env={**os.environ, "PYTHONPATH": str(ROOT / "release/scripts")},
                        capture_output=True, text=True, check=True,
                    )
                    selected = json.loads(result.stdout)[field]
                    if field == "include":
                        selected = [entry["client"] for entry in selected]
                    self.assertEqual(expected, selected)


class PreviousRstackWorkflowStructureTest(unittest.TestCase):
    """The new and the previous rstack must accept a release before it is public."""

    JOB = "check-previous-rstack"
    ANNOUNCEMENT = "Check that the draft notes give the announced reason"
    REASON = "The signing job moves to another workflow."
    MARKER = "registry-stack-release-candidate-v2 manifest_sha256:" + "0" * 64
    NOTES_WITH_THE_REASON = (
        f"Before.\n\n{REASON}\n",
        "Before.\r\n\r\nThe signing job moves\r\n  to another workflow.\r\n",
        f"<!-- one -->\n{REASON}\n<!-- two\nlines -->",
    )
    NOTES_WITHOUT_THE_REASON = (
        "Notes.",
        "The signing job moves.",
        REASON.lower(),
        # Nobody sees a hidden comment.
        f"Notes.\n<!-- {REASON} -->",
        f"Notes.\n<!--\n{REASON}\n-->\nMore.",
    )

    def setUp(self) -> None:
        _, self.document = workflow("release.yml")
        self.jobs = self.document["jobs"]

    def test_every_later_public_step_needs_the_check(self) -> None:
        for name in (
            "promote-images",
            "publish_client_npm",
            "publish_client_pypi",
            "publish",
        ):
            self.assertIn(self.JOB, self.jobs[name]["needs"], name)
        # publish starts also when a client job was skipped, so it names every
        # job that must have passed.
        self.assertIn(
            f"needs.{self.JOB}.result == 'success' &&", self.jobs["publish"]["if"]
        )

    def test_images_wait_for_the_verified_signed_draft(self) -> None:
        finalize = self.jobs["finalize-assets"]
        self.assertNotIn("promote-images", finalize["needs"])
        promote = self.jobs["promote-images"]
        self.assertIn("finalize-assets", promote["needs"])
        self.assertNotIn("if", promote)
        self.assertNotIn("continue-on-error", promote)
        contract = "release-final-contract-${{ github.run_id }}"
        self.assertIn(
            contract, [step.get("with", {}).get("name") for step in finalize["steps"]]
        )
        self.assertEqual(
            [contract],
            [
                step["with"]["name"]
                for step in promote["steps"]
                if step.get("with", {}).get("path") == "contract"
            ],
        )

    UPLOAD = "Upload the checksum closure and its provenance"
    RECONCILE = "Reconcile exact staged draft before first public image write"
    EXPIRY = "Recheck candidate expiry immediately before registry login"

    def test_draft_checks_cannot_be_skipped_or_ignored(self) -> None:
        for name in ("finalize-assets", "promote-images"):
            job = self.jobs[name]
            self.assertNotIn("continue-on-error", job)
            for step in job["steps"]:
                self.assertNotIn("continue-on-error", step, step.get("name"))
                if step.get("name") in (self.UPLOAD, self.RECONCILE, self.EXPIRY):
                    self.assertNotIn("if", step)
                    self.assertEqual(step["shell"], "bash")
        steps = [step["name"] for step in self.jobs["promote-images"]["steps"]]
        self.assertLess(steps.index(self.RECONCILE), steps.index(self.EXPIRY))
        self.assertLess(steps.index(self.EXPIRY), steps.index("Log in for exact candidate promotion"))

    def run_draft_step(self, root: Path, name: str, refuse: str = "") -> subprocess.CompletedProcess[str]:
        job = "finalize-assets" if name == self.UPLOAD else "promote-images"
        script = (
            step_run(self.document, job, name)
            .replace("${{ needs.verify.outputs.tag }}", "v0.63.0")
            .replace("${{ needs.verify.outputs.asset_prefix }}", "stack")
            .replace("${{ needs.verify.outputs.manifest_sha256 }}", "0" * 64)
        )
        self.assertNotIn("${{", script)
        stubs = """
cosign() {
    [[ "$1 $2" == "verify-blob release-assets/SHA256SUMS" ]] || return 90
    [[ "$REFUSE" != signature ]] || return 41
}
gh() {
    case "$1 $2" in
        "attestation verify") [[ "$REFUSE" != provenance ]] || return 42 ;;
        "api repos/example/stack/releases/7") cat contract/draft-release.json ;;
        "release upload") touch uploaded ;;
        "release download") cp release-assets/* draft/ ;;
        *) return 91 ;;
    esac
}
"""
        return subprocess.run(
            ["/bin/bash", "--noprofile", "--norc", "-eo", "pipefail"], input=stubs + script, cwd=root,
            env={"PATH": "/usr/bin:/bin", "GITHUB_REPOSITORY": "example/stack",
                 "PROVENANCE_BUNDLE": "bundle.json", "REFUSE": refuse, "LC_ALL": "C"},
            capture_output=True, text=True, timeout=10, check=False,
        )

    def test_only_a_verified_draft_can_reach_image_promotion(self) -> None:
        for case in ("valid", "signature", "provenance", "extra", "checksum"):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                assets = root / "release-assets"
                assets.mkdir()
                (assets / "payload").write_bytes(b"fixture")
                digest = "0" * 64 if case == "checksum" else hashlib.sha256(b"fixture").hexdigest()
                (assets / "SHA256SUMS").write_text(f"{digest}  payload\n")
                (assets / "stack-SHA256SUMS.sigstore.json").write_text("{}")
                (root / "bundle.json").write_text('{"dsseEnvelope":{"payloadType":"application/vnd.in-toto+json"}}')
                contract = root / "contract"
                contract.mkdir()
                (contract / "staged-assets.json").write_text('[{"name":"payload"}]')
                draft = {"id": 7, "draft": True, "prerelease": False, "tag_name": "v0.63.0",
                         "name": "RegistryStack v0.63.0", "body": self.MARKER}
                release = contract / "draft-release.json"
                release.write_text(json.dumps(draft))
                result = self.run_draft_step(root, self.UPLOAD, case)
                expected = {"signature": 41, "provenance": 42}.get(case, 0)
                self.assertEqual(result.returncode, expected, result.stderr)
                self.assertEqual((root / "uploaded").exists(), expected == 0)
                if expected:
                    continue

                # Match the upload contract even when SHA256SUMS itself lists a wrong digest.
                files = json.loads((contract / "final-assets.json").read_text())
                draft["assets"] = [{"name": f["name"], "digest": "sha256:" + f["sha256"]} for f in files]
                if case == "extra":
                    draft["assets"].append({"name": "unexpected-file"})
                release.write_text(json.dumps(draft))
                result = self.run_draft_step(root, self.RECONCILE)
                self.assertEqual(result.returncode, 0 if case == "valid" else 1, result.stderr)
                if case != "valid":
                    self.assertIn("unexpected-file" if case == "extra" else "payload: FAILED", result.stdout)

    def test_image_promotion_rejects_an_expired_candidate(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "promotion").mkdir()
            manifest = root / "promotion/release-candidate-manifest.json"
            for year, expected in ((2099, 0), (2000, 1)):
                manifest.write_text(json.dumps({"validity": {"expires_at": f"{year}-01-01T00:00:00Z"}}))
                result = self.run_draft_step(root, self.EXPIRY)
                self.assertEqual(result.returncode, expected, result.stderr)
                if expected:
                    self.assertIn("Candidate expired before public image promotion", result.stderr)

    def test_the_check_only_reads_and_nothing_switches_it_off(self) -> None:
        job = self.jobs[self.JOB]
        self.assertEqual(["verify", "stage-draft", "finalize-assets"], job["needs"])
        self.assertEqual({"contents": "read"}, job["permissions"])
        self.assertEqual(10, job["timeout-minutes"])
        for key in ("if", "environment", "continue-on-error"):
            self.assertNotIn(key, job)
        text = json.dumps(job)
        for switch in ("inputs.", "vars.", "secrets.", "continue-on-error", "|| true"):
            self.assertNotIn(switch, text)

    def test_the_check_passes_for_a_unit_that_rstack_does_not_install(self) -> None:
        # A skipped job would skip the jobs that need it, so only steps are
        # conditional, and one step runs for each unit.
        conditions = [step["if"] for step in self.jobs[self.JOB]["steps"]]
        self.assertEqual("needs.verify.outputs.unit != 'stack'", conditions[0])
        self.assertEqual({"needs.verify.outputs.unit == 'stack'"}, set(conditions[1:]))

    def test_the_check_reads_the_files_that_this_run_signed(self) -> None:
        steps = self.jobs["finalize-assets"]["steps"]
        names = [step.get("name") for step in steps]
        handover = steps[names.index("Hand over the signed files")]
        self.assertGreater(
            names.index("Hand over the signed files"),
            names.index("Upload the checksum closure and its provenance"),
        )
        prefix = "release-assets/${{ needs.verify.outputs.asset_prefix }}"
        self.assertEqual(
            [
                "release-assets/SHA256SUMS",
                f"{prefix}-SHA256SUMS.sigstore.json",
                f"{prefix}-release-manifest.json",
                "release-assets/rstack-${{ needs.verify.outputs.tag }}-install.sh",
                "release-assets/rstack-${{ needs.verify.outputs.tag }}-linux-amd64",
            ],
            handover["with"]["path"].splitlines(),
        )
        self.assertEqual("error", handover["with"]["if-no-files-found"])
        self.assertTrue(handover["with"]["overwrite"])
        download = next(
            step
            for step in self.jobs[self.JOB]["steps"]
            if "actions/download-artifact@" in step.get("uses", "")
        )
        self.assertEqual(handover["with"]["name"], download["with"]["name"])
        self.assertEqual("signed-files", download["with"]["path"])

    def test_the_check_gets_the_reason_that_the_notes_give(self) -> None:
        job = self.jobs[self.JOB]
        step = next(step for step in job["steps"] if step.get("id") == "rstack")
        self.assertEqual(
            "${{ needs.stage-draft.outputs.break_reason }}", step["env"]["BREAK_REASON"]
        )
        self.assertEqual(
            [
                "set -euo pipefail",
                "release/scripts/check-previous-rstack.sh",
                '"${{ needs.verify.outputs.tag }}"',
                "signed-files",
            ],
            [line.strip(" \\") for line in step["run"].splitlines()],
        )
        self.assertEqual({"answer": "${{ steps.rstack.outputs.answer }}"}, job["outputs"])

    def run_announcement(
        self, manifest: str, notes: str
    ) -> tuple[subprocess.CompletedProcess[str], str]:
        """Run the last step of stage-draft, and return what it hands over."""
        job = self.jobs["stage-draft"]
        step = job["steps"][-1]
        self.assertEqual(self.ANNOUNCEMENT, step["name"])
        self.assertEqual("needs.verify.outputs.unit == 'stack'", step["if"])
        self.assertEqual(
            {"break_reason": f"${{{{ steps.{step['id']}.outputs.break_reason }}}}"},
            job["outputs"],
        )
        checkout = next(
            step for step in job["steps"] if "actions/checkout@" in step.get("uses", "")
        )
        self.assertEqual(
            "${{ needs.verify.outputs.promotion_revision }}", checkout["with"]["ref"]
        )
        self.assertNotIn("path", checkout["with"])
        script = (
            step["run"]
            .replace("${{ needs.verify.outputs.tag }}", "v0.64.0")
            .replace("${{ needs.verify.outputs.release_id }}", "beta-1")
        )
        self.assertNotIn("${{", script)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "release/manifests").mkdir(parents=True)
            (root / "release/manifests/registry-stack-beta-1.yaml").write_text(
                f"stack:\n  version: 0.64.0\n{manifest}", encoding="utf-8"
            )
            (root / "staged-draft.json").write_text(
                json.dumps({"body": f"{notes}\n<!-- {self.MARKER} -->\n"}),
                encoding="utf-8",
            )
            output = root / "output"
            output.touch()
            result = subprocess.run(
                ["bash"],
                input=script,
                cwd=root,
                env={
                    **os.environ,
                    "RUNNER_TEMP": str(root),
                    "GITHUB_OUTPUT": str(output),
                },
                capture_output=True,
                text=True,
                check=False,
            )
            return result, output.read_text(encoding="utf-8")

    def test_the_draft_notes_give_the_reason_before_anything_is_signed(self) -> None:
        manifest = (
            "publisher_check_break:\n  reason: |\n"
            "    The signing job moves\n    to another workflow.\n"
        )
        for notes in self.NOTES_WITH_THE_REASON:
            with self.subTest(notes=notes):
                result, output = self.run_announcement(manifest, notes)
                self.assertEqual(0, result.returncode, result.stdout + result.stderr)
                self.assertEqual(f"break_reason={self.REASON}\n", output)
        for notes in self.NOTES_WITHOUT_THE_REASON:
            with self.subTest(notes=notes):
                result, output = self.run_announcement(manifest, notes)
                self.assertEqual(1, result.returncode, result.stdout + result.stderr)
                self.assertEqual("", output)
                self.assertIn(self.REASON, result.stdout)
                self.assertIn("::error title=The draft notes lack", result.stdout)
        self.assertIn("stage-draft", self.jobs["promote-images"]["needs"])
        self.assertIn("stage-draft", self.jobs["finalize-assets"]["needs"])

    def test_a_release_without_a_reason_needs_no_notes(self) -> None:
        for manifest in ("", "publisher_check_break:\n  reason: '  '\n"):
            with self.subTest(manifest=manifest):
                result, output = self.run_announcement(manifest, "Notes.")
                self.assertEqual(0, result.returncode, result.stdout + result.stderr)
                self.assertEqual("break_reason=\n", output)

    def run_publication(
        self,
        state: str,
        reason: str,
        notes: str,
        answer: str = "accepted",
        unit: str = "stack",
        tag: str = "v0.64.0",
    ) -> tuple[subprocess.CompletedProcess[str], bool]:
        """Run the last step of publish, and tell whether it published."""
        step = next(
            step
            for step in self.jobs["publish"]["steps"]
            if step.get("name") == "Publish immutable release"
        )
        self.assertEqual(
            "${{ needs.stage-draft.outputs.break_reason }}", step["env"]["BREAK_REASON"]
        )
        self.assertEqual(
            "${{ needs.check-previous-rstack.outputs.answer }}",
            step["env"]["RSTACK_ANSWER"],
        )
        script = (
            step["run"]
            .replace("${{ needs.verify.outputs.tag }}", tag)
            .replace("${{ needs.verify.outputs.unit }}", unit)
            .replace("${{ needs.verify.outputs.manifest_sha256 }}", "0" * 64)
        )
        self.assertNotIn("${{", script)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            draft = {
                "id": 7,
                "draft": True,
                "published_at": None,
                "prerelease": False,
                "tag_name": tag,
                "name": f"RegistryStack {tag}",
                "body": f"{notes}\n<!-- {self.MARKER} -->\n",
            }
            published = {**draft, "draft": False, "published_at": "2027-01-01T00:00:00Z"}
            (root / "after.json").write_text(json.dumps(published), encoding="utf-8")
            (root / "state.json").write_text(
                json.dumps(draft if state == "draft" else published), encoding="utf-8"
            )
            stub = root / "gh"
            stub.write_text(
                "#!/usr/bin/env bash\n"
                "set -euo pipefail\n"
                'if [[ " $* " == *" PATCH "* ]]; then\n'
                "  cp after.json state.json\n"
                "  touch patched\n"
                "else\n"
                "  cat state.json\n"
                "fi\n",
                encoding="utf-8",
            )
            stub.chmod(0o755)
            result = subprocess.run(
                ["bash"],
                input=script,
                cwd=root,
                env={
                    **os.environ,
                    "PATH": f"{root}:{os.environ['PATH']}",
                    "GITHUB_REPOSITORY": "registrystack/registry-stack",
                    "EXPECTED_RELEASE_ID": "7",
                    "EXPECTED_RELEASE_STATE": state,
                    "BREAK_REASON": reason,
                    "RSTACK_ANSWER": answer,
                },
                capture_output=True,
                text=True,
                check=False,
            )
            return result, (root / "patched").exists()

    def test_publish_accepts_proof_of_a_new_installation_even_after_an_abandoned_tag(self) -> None:
        for tag in ("v0.63.0", "v0.63.1", "v0.64.0", "v0.64.1", "v0.65.0"):
            result, published = self.run_publication("draft", "", "", answer="new-installation", tag=tag)
            self.assertTrue(published, result.stderr)

    def test_publish_refuses_draft_notes_without_the_announced_reason(self) -> None:
        for notes in self.NOTES_WITHOUT_THE_REASON:
            with self.subTest(notes=notes):
                result, published = self.run_publication("draft", self.REASON, notes)
                self.assertNotEqual(0, result.returncode)
                self.assertFalse(published)
                self.assertIn(self.REASON, result.stderr)
                self.assertIn("draft notes", result.stderr)

    def test_publish_finds_the_reason_in_the_notes(self) -> None:
        for notes in self.NOTES_WITH_THE_REASON:
            with self.subTest(notes=notes):
                result, published = self.run_publication("draft", self.REASON, notes)
                self.assertEqual(0, result.returncode, result.stderr)
                self.assertTrue(published)

    def test_publish_needs_an_answer_and_a_reason_for_a_refusal(self) -> None:
        for answer, reason, unit, expected in (
            ("accepted", "", "stack", True),
            ("unexpected", "", "stack", False),
            ("refused", self.REASON, "stack", True),
            ("refused", "", "stack", False),
            ("", "", "stack", False),
            ("", self.REASON, "stack", False),
            ("", "", "discovery", True),
        ):
            with self.subTest(answer=answer, reason=reason, unit=unit):
                result, published = self.run_publication(
                    "draft", reason, self.REASON, answer=answer, unit=unit
                )
                self.assertEqual(expected, published, result.stderr)
                self.assertEqual(expected, result.returncode == 0, result.stderr)

    def test_a_retry_after_publication_changes_nothing(self) -> None:
        result, published = self.run_publication("published", self.REASON, "Notes.")
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertFalse(published)


class MirrorBuildkitWorkflowStructureTest(unittest.TestCase):
    def test_is_dispatch_only_with_narrow_scopes_and_a_single_mirror_job(self) -> None:
        text, document = workflow("mirror-buildkit.yml")
        trigger = text.split("permissions:", 1)[0]
        self.assertIn("repository_dispatch:", trigger)
        self.assertNotIn("workflow_dispatch:", trigger)
        self.assertNotIn("push:", trigger)
        self.assertNotIn("pull_request:", trigger)
        self.assertNotIn("schedule:", trigger)
        self.assertEqual(document["permissions"], {"contents": "read"})
        self.assertEqual(list(document["jobs"]), ["mirror"])
        self.assertEqual(
            document["jobs"]["mirror"]["permissions"],
            {"contents": "read", "packages": "write"},
        )
        self.assertEqual(text.count("packages: write"), 1)

    def test_mirrors_one_digest_preserving_copy_behind_input_validation(self) -> None:
        text, document = workflow("mirror-buildkit.yml")
        validation = step_run(document, "mirror", "Validate mirror request")
        self.assertIn('"${GITHUB_REPOSITORY}" != "registrystack/registry-stack"', validation)
        self.assertIn("client_payload.tag must be a canonical vMAJOR.MINOR.PATCH value", validation)
        self.assertIn("client_payload.digest must be a lowercase sha256:<64 hex> value", validation)
        mirror = step_run(document, "mirror", "Mirror the pinned image digest")
        self.assertIn("crane copy", mirror)
        self.assertIn("no longer resolves to", mirror)
        self.assertIn("must preserve", mirror)
        self.assertNotIn("--insecure", mirror)
        install = step_run(document, "mirror", "Install pinned crane")
        self.assertIn("sha256sum --check --strict", install)
        visibility = step_run(
            document, "mirror", "Require the mirror package to stay public"
        )
        self.assertIn("require-package-visibility", visibility)
        self.assertIn("--visibility public", visibility)
        self.assertIn('"${MIRROR_PACKAGE}"', visibility)
        checkout = next(
            step
            for step in document["jobs"]["mirror"]["steps"]
            if step.get("uses", "").startswith("actions/checkout@")
        )
        self.assertEqual(checkout["with"]["ref"], "${{ github.sha }}")
        self.assertFalse(checkout["with"]["persist-credentials"])


class SupportingWorkflowStructureTest(unittest.TestCase):
    def test_upgrade_selection_requires_a_published_release_and_follows_the_boundary(self) -> None:
        _, document = workflow("release-upgrade-rehearsal.yml")
        steps = document["jobs"]["rehearse"]["steps"]
        self.assertTrue(steps[1]["uses"].startswith("astral-sh/setup-uv@"))
        target = steps[2]
        self.assertEqual(target["id"], "target")
        self.assertEqual(target["shell"], "bash")
        self.assertIn("uv run --no-project --with PyYAML==6.0.2", target["run"])
        for step in steps[3:-1]:
            self.assertEqual(step.get("if"), "steps.target.outputs.from_tag != 'new-installation'", step["name"])
        upgrade = next(step for step in steps if step.get("id") == "upgrade")
        self.assertEqual(upgrade["env"]["FROM_TAG"], "${{ steps.target.outputs.from_tag }}")
        self.assertIn('--from-tag "${FROM_TAG}"', upgrade["run"])
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            scripts = root / "release/scripts"
            scripts.mkdir(parents=True)
            for name in ("rehearse-upgrade.py", "release_roster.py", "breg_answers.py"):
                (scripts / name).write_bytes((ROOT / "release/scripts" / name).read_bytes())
            manifests = root / "release/manifests"
            manifests.mkdir()
            (manifests / "registry-stack-test.yaml").write_text(
                "stack:\n  version: 0.63.0\n  status: released\n")
            gh = root / "gh"
            gh.write_text('#!/usr/bin/env bash\nset -euo pipefail\ncat releases.json\n')
            gh.chmod(0o755)
            for version, published, requested, expected in (
                ("0.64.0", "v0.63.0", "", "new-installation"),
                ("0.64.0", "v0.63.0", "v0.63.0", "new-installation"),
                ("0.64.0", "v0.63.9", "", "new-installation"),
                ("0.64.1", "v0.63.0", "", "new-installation"),
                ("0.64.1", "v0.64.0", "", "v0.64.0"),
                ("0.65.0", "v0.64.0", "", "v0.64.0"),
                ("0.65.0", "v0.64.0", "v0.63.0", None),
                ("0.64.1", "v0.63.0", "v0.64.0", None),
                ("0.64.0", None, "", None), ("0.64.0", "", "", None),
                ("0.64.1", "invalid", "", None), ("0.65.0", "", "v0.64.0", None),
            ):
                with self.subTest(version=version, published=published, requested=requested):
                    (root / "Cargo.toml").write_text(f'workspace.package.version = "{version}"\n')
                    releases = root / "releases.json"
                    if published is None:
                        releases.unlink(missing_ok=True)
                    elif published == "invalid":
                        releases.write_text("invalid json")
                    else:
                        releases.write_text(json.dumps([{"tagName": published}] if published else []))
                    output = root / "output"
                    output.write_text("")
                    result = subprocess.run(
                        ["bash", "-c", target["run"]], cwd=root,
                        env={"PATH": f"{root}:{os.environ['PATH']}", "GITHUB_OUTPUT": str(output), "FROM_TAG": requested},
                        capture_output=True, text=True, timeout=10, check=False,
                    )
                    self.assertEqual(result.returncode == 0, expected is not None, result.stderr)
                    self.assertEqual(output.read_text().strip(), f"from_tag={expected}" if expected else "")
                    message = f"nothing to rehearse: v{version} is for new installations only"
                    self.assertEqual(message in result.stdout, expected == "new-installation")

    def test_upgrade_rehearsal_retains_only_the_report_even_on_failure(self) -> None:
        _, document = workflow("release-upgrade-rehearsal.yml")
        steps = document["jobs"]["rehearse"]["steps"]
        upload = steps[-1]
        self.assertRegex(upload.get("uses", ""), r"^actions/upload-artifact@[0-9a-f]{40}$")
        self.assertEqual(upload["if"], "always() && steps.upgrade.outcome != 'skipped'")
        self.assertEqual(upload["with"]["path"], "${{ runner.temp }}/upgrade-rehearsal-report.json")
        self.assertEqual(upload["with"]["if-no-files-found"], "error")
        self.assertEqual(upload["with"]["retention-days"], 8)
        run = next(step["run"] for step in steps if step.get("id") == "upgrade")
        self.assertIn('--report "${RUNNER_TEMP}/upgrade-rehearsal-report.json"', run)

    def test_upgrade_rehearsal_runs_when_breg_its_requests_or_their_projects_change(self) -> None:
        _, document = workflow("release-upgrade-rehearsal.yml")
        requests = "products/breg/contracts/rebuild-requests.yaml"
        projects = yaml.safe_load((ROOT / requests).read_text(encoding="utf-8"))["projects"]
        # YAML reads the key `on` as true.
        paths = document[True]["pull_request"]["paths"]
        for path in ("crates/registry-breg/**", "crates/registry-bregctl/**", "release/scripts/breg_answers.py", requests,
                     *(f"{project['path']}/**" for project in projects)):
            with self.subTest(path=path):
                self.assertIn(path, paths)

    @staticmethod
    def open_work_report():
        return {
            "booking": {"liveHoldsRetained": 1, "holdConfirmations": 1, "unsafePlanRefused": True,
                        "secondPlanClean": True, "lastPlaceProtected": True},
            "notifications": {"providerRequests": 2, "uncertainSettled": 1, "queuedRetained": 2,
                              "callbacksReplayed": 1, "rollbackVerified": True},
        }

    def test_upgrade_report_check_requires_every_verified_leg(self) -> None:
        _, document = workflow("release-upgrade-rehearsal.yml")
        check = step_run(document, "rehearse", "Check the upgrade report")
        products = ("evidence", "notifications", "breg", "casework", "booking")
        legs = dict.fromkeys((*products, "breg-answers", "casework-v053-migration"), "passed")
        report = {
            "from": "v0.64.0", "toWorkspaceVersion": "0.65.0",
            "fromProvenance": "cosign and SHA256SUMS verified",
            "legs": legs, "omitted": {},
            **{product: {"checked": True} for product in products}, **self.open_work_report(),
            "caseworkV053Migration": {
                "from": "v0.53.0", "schemaVersionsApplied": [203],
                "fromProvenance": "cosign, checksum provenance, and SHA256SUMS verified",
            },
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "upgrade-rehearsal-report.json"
            for change in (
                {}, {"legs": {k: v for k, v in legs.items() if k != "booking"}},
                {"legs": {**legs, "casework-v053-migration": "not run"}},
                {"legs": {**legs, "notifications": "failed"}}, {"legs": {**legs, "extra": "passed"}},
                {"legs": {**legs, "breg-answers": "failed"}},
                {"booking": {**report["booking"], "liveHoldsRetained": 0}},
                {"notifications": {**report["notifications"], "providerRequests": 3}},
                {"casework": None}, {"caseworkV053Migration": None},
                {"caseworkV053Migration": {"from": "v0.53.0"}},
                {"fromProvenance": "UNVERIFIED local override"}, {"from": None},
            ):
                with self.subTest(change=change):
                    path.write_text(json.dumps({**report, **change}))
                    result = subprocess.run(
                        ["bash", "-c", check], env={**os.environ, "RUNNER_TEMP": directory},
                        capture_output=True, text=True,
                        check=False,
                    )
                    self.assertEqual(result.returncode == 0, not change, result.stderr)

    def test_upgrade_report_check_accepts_uncompared_answers_only_where_no_comparison_is_possible(self) -> None:
        _, document = workflow("release-upgrade-rehearsal.yml")
        check = step_run(document, "rehearse", "Check the upgrade report")
        script = (ROOT / "release/scripts/rehearse-upgrade.py").read_text(encoding="utf-8")
        floor = re.search(r"^BREG_UNTOUCHED_PACKAGE_FIRST_PREDECESSOR = \((.+)\)$", script, re.MULTILINE)
        self.assertIn(f">= [{floor[1]}] and", check)
        products = ("evidence", "notifications", "breg", "casework", "booking")
        skipped = "not compared: a reason"
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "upgrade-rehearsal-report.json"
            for predecessor, version, answers, accepted in (
                ("v0.63.0", "0.64.0", skipped, False), ("v0.63.0", "0.64.0", "passed", False),
                ("v0.63.0", "0.64.0", "not compared: ", False), ("v0.63.0", "0.64.0", "not run", False),
                ("v0.63.0", "0.64.0", None, False),
                ("v0.64.0", "0.64.0", skipped, True), ("v0.64.0", "0.64.1", skipped, False),
                ("v0.64.0", "0.65.0", "passed", True), ("v0.64.0", "0.65.0", skipped, False),
                ("v0.64.10", "0.65.0", skipped, False), ("v1.0.0", "1.0.1", skipped, False),
            ):
                with self.subTest(predecessor=predecessor, version=version, answers=answers):
                    legs = dict.fromkeys((*products, "casework-v053-migration"), "passed")
                    path.write_text(json.dumps({
                        "from": predecessor, "toWorkspaceVersion": version,
                        "fromProvenance": "cosign and SHA256SUMS verified", "omitted": {},
                        "legs": {**legs, **({"breg-answers": answers} if answers is not None else {})},
                        **{product: {"checked": True} for product in products}, **self.open_work_report(),
                        "caseworkV053Migration": {
                            "from": "v0.53.0",
                            "fromProvenance": "cosign, checksum provenance, and SHA256SUMS verified"},
                    }))
                    result = subprocess.run(
                        ["bash", "-c", check], env={**os.environ, "RUNNER_TEMP": directory},
                        capture_output=True, text=True,
                        check=False,
                    )
                    self.assertEqual(result.returncode == 0, accepted, result.stderr)

    def test_release_manifest_ci_uses_the_event_comparison_source(self) -> None:
        _, document = workflow("ci.yml")
        step = next(
            item
            for item in document["jobs"]["release-tool"]["steps"]
            if item.get("name") == "Validate release manifest"
        )
        self.assertEqual(
            step["env"]["RELEASE_MANIFEST_BASE_REF"],
            "${{ needs.changes.outputs.archive_base_ref }}",
        )
        self.assertEqual(
            step["env"]["RELEASE_MANIFEST_COMPARISON_REQUIRED"],
            "${{ needs.changes.outputs.archive_comparison_required }}",
        )
        run = step["run"]
        self.assertIn("registry-release validate-current-ci", run)
        self.assertIn('--base-ref "${RELEASE_MANIFEST_BASE_REF}"', run)
        self.assertNotIn("registry-release validate-current\n", run)

    def test_render_golden_pins_go_and_scopes_its_native_cache(self) -> None:
        _, document = workflow("document-generation-golden.yml")
        assert_pinned_go(self, document, "golden")
        cache = next(
            step
            for step in document["jobs"]["golden"]["steps"]
            if step.get("name") == "Cache Cargo registry and build artifacts"
        )
        self.assertIn(f"go-{GO_VERSION}", cache["with"]["key"])

    def test_every_go_setup_pins_the_supported_toolchain(self) -> None:
        setup_go_jobs = set()
        for path in sorted(WORKFLOWS.glob("*.yml")):
            text, document = workflow(path.name)
            for job_name, job in document["jobs"].items():
                steps = job.get("steps", ())
                setup_go_steps = [
                    step
                    for step in steps
                    if step.get("uses", "").startswith("actions/setup-go@")
                ]
                if not setup_go_steps:
                    continue
                setup_go_jobs.add((path.name, job_name))
                for step in setup_go_steps:
                    with self.subTest(workflow=path.name, job=job_name):
                        self.assertEqual(step["uses"], SETUP_GO_ACTION)
                        self.assertEqual(
                            step["with"], {"go-version": GO_VERSION, "cache": False}
                        )
                # Cargo does not track the Go release as a build input, so a
                # restored target directory keeps AWS-LC-FIPS objects built by
                # whichever Go produced them. The key has to name the release.
                for step in steps:
                    if not step.get("uses", "").startswith(
                        ("actions/cache@", "Swatinem/rust-cache@")
                    ):
                        continue
                    keys = [step["with"]["key"]]
                    keys += step["with"].get("restore-keys", "").splitlines()
                    with self.subTest(
                        workflow=path.name, job=job_name, cache=step.get("name")
                    ):
                        for key in keys:
                            self.assertIn(f"go-{GO_VERSION}", key)
            with self.subTest(workflow=path.name, check="cache identity"):
                self.assertLessEqual(
                    set(GO_CACHE_TOKEN_RE.findall(text)), {GO_VERSION}
                )
        self.assertEqual(
            setup_go_jobs,
            {
                ("ci.yml", "repository-checks"),
                ("ci.yml", "release-linux-node-clients"),
                ("evidence-dev.yml", "build"),
                ("evidence-dev.yml", "clients"),
                ("flow-journeys.yml", "installed"),
                ("macos-contributor.yml", "direct-cargo-binaries"),
                ("nightly-release.yml", "arm64"),
                ("nightly-release.yml", "macos"),
                ("release-candidate.yml", "build-macos-platforms"),
                ("release-candidate.yml", "build-platforms"),
                ("release-candidate.yml", "clients"),
                ("release-native-benchmark.yml", "build"),
                ("release-rehearsal.yml", "node-clients"),
                ("document-generation-golden.yml", "golden"),
            },
        )

    def test_public_verification_selects_the_versioned_image_roster(self) -> None:
        verify = (ROOT / "release/VERIFY.md").read_text(encoding="utf-8")
        jq_filter = verify.split('jq -e --arg tag "${tag}" \'\n', 1)[1].split(
            '\n\' "${manifest}"', 1
        )[0]
        cases = {
            "v0.20.2": ["relay"],
            "v0.21.0": ["evidence", "mint", "relay"],
            "v0.24.0": ["discovery", "evidence", "mint", "relay"],
            "v0.26.0": ["breg", "discovery", "evidence", "mint", "relay"],
            "v0.29.0": ["breg", "discovery", "evidence", "mint", "relay"],
            "v0.30.0": [
                "breg",
                "casework",
                "discovery",
                "evidence",
                "mint",
                "relay",
            ],
            "v0.30.1": [
                "breg",
                "casework",
                "discovery",
                "evidence",
                "mint",
                "relay",
            ],
            "v0.31.0": [
                "breg",
                "casework",
                "discovery",
                "evidence",
                "relay",
            ],
            "v0.32.0": [
                "breg",
                "casework",
                "discovery",
                "evidence",
                "relay",
            ],
            "v0.33.0": [
                "breg",
                "casework",
                "discovery",
                "evidence",
                "relay",
                "scheduling",
            ],
            "v0.34.0": [
                "breg",
                "casework",
                "discovery",
                "evidence",
                "relay",
                "scheduling",
            ],
            # The new services join at v0.38; historical releases stay unchanged.
            "v0.35.0": [
                "breg",
                "casework",
                "discovery",
                "evidence",
                "relay",
                "scheduling",
            ],
            "v0.36.0": [
                "breg",
                "casework",
                "discovery",
                "evidence",
                "relay",
                "scheduling",
            ],
            "v0.37.0": [
                "breg",
                "casework",
                "discovery",
                "evidence",
                "relay",
                "scheduling",
            ],
            "v0.38.0": [
                "breg",
                "breg-mcp",
                "breg-review",
                "casework",
                "discovery",
                "evidence",
                "evidence-oid4vci",
                "messaging",
                "registry-render",
                "relay",
                "scheduling",
            ],
            "v0.39.0": [
                "breg",
                "breg-mcp",
                "breg-review",
                "casework",
                "discovery",
                "evidence",
                "evidence-oid4vci",
                "messaging",
                "registry-render",
                "scheduling",
            ],
        }
        cases["v0.40.0"] = list(cases["v0.39.0"])
        cases["v0.42.0"] = list(cases["v0.39.0"])
        cases["v0.44.0"] = list(cases["v0.39.0"])
        cases["v0.51.0"] = list(cases["v0.39.0"])
        cases["v0.52.0"] = sorted([*cases["v0.51.0"], "coordinator", "registry-session"])
        cases["v0.56.0"] = list(cases["v0.52.0"])
        cases["v0.56.1"] = sorted([*cases["v0.56.0"], "evidence-oid4vp", "functions-host"])
        cases["v0.56.2"] = list(cases["v0.56.1"])
        cases["v0.57.0"] = sorted([*cases["v0.56.1"], "documents"])
        cases["v0.60.99"] = list(cases["v0.57.0"])
        cases["v0.61.0"] = sorted([*cases["v0.60.99"], "registry-compact", "registry-service-runtime"])
        cases["v0.62.0"] = list(cases["v0.61.0"])
        cases["v0.63.0"] = sorted([
            "registry-session", "functions-host", "registry-compact",
            "registry-service-runtime", "registry-service-tools",
        ])
        cases["v0.64.0"] = list(cases["v0.63.0"])
        cases["v1.0.0"] = list(cases["v0.64.0"])
        manifests = {}
        for tag, image_names in cases.items():
            with self.subTest(tag=tag):
                images = [
                    {
                        "name": name,
                        "digest": "sha256:fixture",
                        "final_ref": f"ghcr.io/registrystack/{name}:{tag}",
                        "candidate_ref": (
                            f"ghcr.io/registrystack/{name}-candidate@sha256:fixture"
                        ),
                    }
                    for name in image_names
                ]
                manifest = {
                    "schema_version": "registry-stack.release-candidate.v2",
                    "repository": "registrystack/registry-stack",
                    "release": {"tag": tag, "source_sha": "a" * 40},
                    "workflow": {
                        "path": ".github/workflows/release-candidate.yml",
                        "revision": "b" * 40,
                        "run_id": 1,
                        "run_attempt": 1,
                    },
                    "images": images,
                    "advisory": {"verdict": "passed"},
                }
                manifests[tag] = manifest
                result = subprocess.run(
                    ["jq", "-e", "--arg", "tag", tag, jq_filter],
                    input=json.dumps(manifest),
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(0, result.returncode, result.stderr)

        missing_casework = dict(manifests["v0.30.0"])
        missing_casework["images"] = [
            image
            for image in missing_casework["images"]
            if image["name"] != "casework"
        ]
        rejected = subprocess.run(
            ["jq", "-e", "--arg", "tag", "v0.30.0", jq_filter],
            input=json.dumps(missing_casework),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(0, rejected.returncode)

        missing_scheduling = dict(manifests["v0.33.0"])
        missing_scheduling["images"] = [
            image
            for image in missing_scheduling["images"]
            if image["name"] != "scheduling"
        ]
        rejected = subprocess.run(
            ["jq", "-e", "--arg", "tag", "v0.33.0", jq_filter],
            input=json.dumps(missing_scheduling),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(0, rejected.returncode)

        for tag in ("v0.35.0", "v0.36.0", "v0.37.0"):
            with self.subTest(tag=tag, unexpected="messaging"):
                with_messaging = dict(manifests[tag])
                with_messaging["images"] = [
                    *with_messaging["images"],
                    {
                        "name": "messaging",
                        "digest": "sha256:fixture",
                        "final_ref": f"ghcr.io/registrystack/messaging:{tag}",
                        "candidate_ref": (
                            "ghcr.io/registrystack/messaging-candidate@sha256:fixture"
                        ),
                    },
                ]
                rejected = subprocess.run(
                    ["jq", "-e", "--arg", "tag", tag, jq_filter],
                    input=json.dumps(with_messaging),
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(0, rejected.returncode)

        with_coordinator = dict(manifests["v0.40.0"])
        with_coordinator["images"] = [
            *with_coordinator["images"],
            {
                "name": "coordinator",
                "digest": "sha256:fixture",
                "final_ref": "ghcr.io/registrystack/coordinator:v0.40.0",
                "candidate_ref": (
                    "ghcr.io/registrystack/coordinator-candidate@sha256:fixture"
                ),
            },
        ]
        for tag in ("v0.40.0", "v0.42.0", "v0.44.0", "v0.51.0", "v0.63.0", "v1.0.0"):
            with self.subTest(tag=tag, changed="coordinator"):
                changed = dict(manifests[tag])
                changed["images"] = [
                    *changed["images"],
                    {
                        **with_coordinator["images"][-1],
                        "final_ref": f"ghcr.io/registrystack/coordinator:{tag}",
                    },
                ]
                rejected = subprocess.run(
                    ["jq", "-e", "--arg", "tag", tag, jq_filter],
                    input=json.dumps(changed),
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(0, rejected.returncode)

        for tag in ("v0.36.0", "v0.37.0"):
            for service in ("breg-mcp", "breg-review"):
                with self.subTest(tag=tag, unexpected=service):
                    with_service = dict(manifests[tag])
                    with_service["images"] = [
                        *with_service["images"],
                        {
                            "name": service,
                            "digest": "sha256:fixture",
                            "final_ref": f"ghcr.io/registrystack/{service}:{tag}",
                            "candidate_ref": (
                                f"ghcr.io/registrystack/{service}-candidate"
                                "@sha256:fixture"
                            ),
                        },
                    ]
                    rejected = subprocess.run(
                        ["jq", "-e", "--arg", "tag", tag, jq_filter],
                        input=json.dumps(with_service),
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertNotEqual(0, rejected.returncode)

        self.assertIn(
            "breg|breg-mcp|breg-review|casework|coordinator|discovery|documents|evidence|evidence-oid4vci|evidence-oid4vp|functions-host|messaging|mint|registry-compact|registry-render|registry-service-runtime|registry-service-tools|registry-session|relay|scheduling)",
            verify,
        )
        self.assertIn("Registry Coordinator binaries join", verify)
        self.assertIn("`COORDINATOR_BINARY_FIRST_RELEASE`", verify)
        self.assertIn("`COORDINATOR_CLIENT_FIRST_RELEASE`", verify)
        self.assertIn("`COORDINATOR_FIRST_RELEASE`", verify)
        self.assertIn("from `v0.57.0` under `DOCUMENTS_FIRST_RELEASE`", verify)
        self.assertIn(
            "joins the numbered roster in `v0.57.0` under `DOCUMENTS_IMAGE_FIRST_RELEASE`",
            " ".join(verify.split()),
        )
        self.assertIn("Registry Casework joins at `v0.30.0`", verify)
        self.assertIn("Registry Scheduling joins at `v0.33.0`", verify)
        self.assertIn("Registry Messaging", verify)
        self.assertIn("v0.38.0", verify)
        self.assertIn("`MESSAGING_FIRST_RELEASE`", verify)
        self.assertIn("breg|breg-mcp", verify)
        self.assertIn("`BREG_SERVICES_FIRST_RELEASE`", verify)

    def test_operator_docs_match_the_latest_non_prerelease_contract(self) -> None:
        operations = (ROOT / "release/OPERATIONS.md").read_text(encoding="utf-8")
        verify = (ROOT / "release/VERIFY.md").read_text(encoding="utf-8")
        self.assertIn("public, non-prerelease", operations)
        self.assertIn("GitHub Release", operations)
        self.assertNotIn("marked as a prerelease", operations)
        self.assertIn(".isPrerelease == false", verify)
        self.assertNotIn(".isPrerelease == true", verify)

    def test_advisory_renewal_pulls_the_candidate_before_scanning_it(self) -> None:
        operations = (ROOT / "release/OPERATIONS.md").read_text(encoding="utf-8")
        renewal = next(
            block
            for block in operations.split("```")
            if 'syft "${candidate_ref}"' in block
        )
        # The renewal commands are run by hand, so they carry the daemon-backed
        # pull the candidate workflow gets incidentally from running the image.
        # Without it Syft and Grype leave the target's architecture and os
        # empty and check-advisory-baselines.py rejects the evidence as not
        # linux/amd64.
        pull = renewal.index('docker pull --platform linux/amd64 "${candidate_ref}"')
        self.assertLess(pull, renewal.index('syft "${candidate_ref}"'))
        self.assertLess(pull, renewal.index('grype "${candidate_ref}"'))

    def test_docs_deploys_main_and_rechecks_latest_docs_release(self) -> None:
        text, document = workflow("docs-pages.yml")
        releases_endpoint = '"repos/${GITHUB_REPOSITORY}/releases?per_page=100"'
        helper = "release/scripts/verify_latest_published_release.py"
        self.assertEqual(text.count(releases_endpoint), 2)
        self.assertEqual(text.count(f"python3 {helper}"), 2)
        trigger = text.split("permissions:", 1)[0]
        self.assertIn("push:", trigger)
        self.assertIn("- main", trigger)
        self.assertIn("required: false", trigger)
        self.assertEqual(
            document["run-name"],
            "Deploy RegistryStack Docs ${{ inputs.released_tag }} "
            "(${{ inputs.request_id }})",
        )
        self.assertFalse(
            document[True]["workflow_dispatch"]["inputs"]["request_id"]["required"]
        )
        self.assertIn("ref: ${{ github.sha }}", text)
        self.assertIn(".prerelease==false", text)
        self.assertIn(
            ".github/workflows/release.yml@refs/heads/main",
            text,
        )
        cosign = next(
            step
            for step in document["jobs"]["build"]["steps"]
            if step.get("name") == "Install cosign"
        )
        self.assertEqual(cosign["with"]["cosign-release"], "v3.0.6")
        deploy_steps = document["jobs"]["deploy"]["steps"]
        recheck = next(
            index
            for index, step in enumerate(deploy_steps)
            if step.get("name")
            == "Recheck latest published docs release immediately before deployment"
        )
        deployment = next(
            index
            for index, step in enumerate(deploy_steps)
            if step.get("name") == "Deploy to GitHub Pages"
        )
        self.assertEqual(recheck + 1, deployment)
        self.assertEqual(deploy_steps[deployment]["with"]["timeout"], 600_000)

    def test_docs_gates_the_released_docset_on_the_published_release(self) -> None:
        _, document = workflow("docs-pages.yml")
        build_steps = document["jobs"]["build"]["steps"]
        resolve = next(
            index
            for index, step in enumerate(build_steps)
            if step.get("name") == "Resolve latest published docs release"
        )
        gate = next(
            index
            for index, step in enumerate(build_steps)
            if step.get("name")
            == "Gate the released docset selector on the published release"
        )
        self.assertLess(resolve, gate)
        run = build_steps[gate]["run"]
        self.assertIn("registry-release validate-docsets", run)
        self.assertIn("--published-releases", run)
        # The published release list is the only signal that moves when a
        # release becomes public. A prepared release note is written before
        # its tag exists, so the gate must never read one.
        self.assertNotIn("release/notes", run)

    def test_latest_docs_release_fixture_rejects_stale_or_nonpublished_dispatches(
        self,
    ) -> None:
        digest = "a" * 64
        release = {
            "tag_name": "v1.4.0",
            "draft": False,
            "prerelease": False,
            "published_at": "2026-07-29T10:00:00Z",
            "assets": [
                {
                    "name": "registry-docs-v1.4.0.tar.gz",
                    "digest": f"sha256:{digest}",
                },
                {"name": "SHA256SUMS"},
                {"name": "registry-stack-v1.4.0-SHA256SUMS.sigstore.json"},
            ],
        }
        self.assertEqual(
            verify_latest_release_fixture([release], "v1.4.0", digest).returncode,
            0,
        )
        no_docs = {
            **release,
            "tag_name": "v1.5.0",
            "assets": [],
        }
        self.assertEqual(
            verify_latest_release_fixture(
                [release, no_docs], "v1.4.0", digest
            ).returncode,
            0,
        )
        stale = verify_latest_release_fixture([release], "v1.3.0", digest)
        self.assertNotEqual(stale.returncode, 0)
        self.assertIn("is stale", stale.stderr)
        mismatched_digest = verify_latest_release_fixture([release], "v1.4.0", "b" * 64)
        self.assertNotEqual(mismatched_digest.returncode, 0)
        self.assertIn("does not match", mismatched_digest.stderr)
        incomplete = {
            **release,
            "assets": release["assets"][:-1],
        }
        missing_signature = verify_latest_release_fixture(
            [incomplete], "v1.4.0", digest
        )
        self.assertNotEqual(missing_signature.returncode, 0)
        self.assertIn("must carry exactly one", missing_signature.stderr)
        duplicated = {
            **release,
            "assets": [*release["assets"], release["assets"][0]],
        }
        duplicate_docs = verify_latest_release_fixture([duplicated], "v1.4.0", digest)
        self.assertNotEqual(duplicate_docs.returncode, 0)
        self.assertIn("must carry exactly one", duplicate_docs.stderr)
        for field in ("draft", "prerelease"):
            with self.subTest(field=field):
                invalid = dict(release)
                invalid[field] = True
                result = verify_latest_release_fixture([invalid], "v1.4.0", digest)
                self.assertNotEqual(result.returncode, 0)

    def test_canary_is_async_and_has_no_public_write_permission(self) -> None:
        text, document = workflow("release-canary.yml")
        trigger = text.split("permissions:", 1)[0]
        self.assertIn("schedule:", trigger)
        self.assertIn("workflow_dispatch:", trigger)
        for job in document["jobs"].values():
            permissions = job.get("permissions", {})
            self.assertNotEqual(permissions.get("contents"), "write")
            self.assertNotEqual(permissions.get("packages"), "write")
        self.assertIn("registry-docs-", text)
        self.assertIn("docs: {", text)
        self.assertNotIn("docs-dispatch", text)

    def test_canary_manifest_carries_components_from_the_first_rstack_release(
        self,
    ) -> None:
        # The candidate validator requires `components` on every stack
        # candidate at or after the first rstack release, so a canary
        # version past that release must build the member the same way
        # release-candidate.yml does.
        _, document = workflow("release-canary.yml")
        script = "\n".join(
            step.get("run", "")
            for job in document["jobs"].values()
            for step in job.get("steps", [])
        )
        version = re.search(r"^version=(\d+)\.(\d+)\.(\d+)$", script, re.M)
        self.assertIsNotNone(version)
        canary_version = tuple(int(part) for part in version.groups())
        self.assertIsNotNone(release_roster.RSTACK_FIRST_RELEASE)
        self.assertGreaterEqual(canary_version, release_roster.RSTACK_FIRST_RELEASE)
        self.assertIn(
            'python3 release/scripts/rstack_components.py --version "${version}"',
            script,
        )
        self.assertIn("components: $components[0]", script)

    def test_canary_compares_the_sigstore_trust_root_of_rstack(self) -> None:
        _, document = workflow("release-canary.yml")
        job = document["jobs"]["sigstore-trust-root"]
        self.assertEqual({"contents": "read"}, job["permissions"])
        for key in ("if", "needs", "continue-on-error"):
            self.assertNotIn(key, job)
        script = step_run(
            document,
            "sigstore-trust-root",
            "Refuse a trust root that Sigstore has changed",
        )
        self.assertTrue(script.startswith("set -euo pipefail\n"))
        self.assertNotIn("|| true", script)
        self.assertIn(
            "for name in trusted_root.json signing_config.v0.2.json; do", script
        )
        self.assertIn(
            '"https://raw.githubusercontent.com/sigstore/root-signing/main/targets/${name}"',
            script,
        )
        self.assertIn(
            "python3 release/scripts/check_sigstore_trust_root.py \\\n"
            '  --published-root "${published}/trusted_root.json" \\\n'
            '  --signing-config "${published}/signing_config.v0.2.json"',
            script,
        )

    def test_scorecard_is_schedule_or_manual_only(self) -> None:
        text, _ = workflow("scorecard.yml")
        trigger = text.split("permissions:", 1)[0]
        self.assertIn("schedule:", trigger)
        self.assertIn("workflow_dispatch:", trigger)
        self.assertNotIn("push:", trigger)
        self.assertNotIn("pull_request:", trigger)


class NightlyRustCoverageWorkflowStructureTest(unittest.TestCase):
    def test_plans_a_deterministic_shard_for_every_entry_in_the_shard_inventory(
        self,
    ) -> None:
        _, document = workflow("nightly-rust-coverage.yml")
        plan_script = step_run(
            document,
            "plan",
            "Build coverage matrix from the CI shard inventory",
        )

        module_path = ROOT / ".github/scripts/ci_changes.py"
        spec = importlib.util.spec_from_file_location("ci_changes", module_path)
        module = importlib.util.module_from_spec(spec)
        # Dataclasses resolve their module through sys.modules while the
        # classifier executes.
        with mock.patch.dict(sys.modules, {spec.name: module}):
            spec.loader.exec_module(module)

        with tempfile.TemporaryDirectory() as temporary_directory:
            output_path = Path(temporary_directory) / "github_output"
            output_path.write_text("", encoding="utf-8")
            env = {**os.environ, "GITHUB_OUTPUT": str(output_path)}
            result = subprocess.run(
                ["bash", "-c", plan_script],
                capture_output=True,
                text=True,
                cwd=ROOT,
                env=env,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            outputs = output_path.read_text(encoding="utf-8")

        matrix_line = next(
            line for line in outputs.splitlines() if line.startswith("matrix=")
        )
        matrix = json.loads(matrix_line[len("matrix=") :])["include"]

        # Every shard the CI inventory can currently enumerate must plan, not
        # just the ones with an explicit flag override.
        self.assertEqual({entry["name"] for entry in matrix}, set(module.SHARDS))
        flags = {entry["name"]: entry["flag"] for entry in matrix}
        self.assertEqual(flags["platform"], "platform")
        self.assertEqual(flags["manifest"], "manifest-unit")
        self.assertEqual(flags["developer-tools"], "developer-tools")
        for name in module.SHARDS.keys() - {"platform", "manifest", "developer-tools"}:
            with self.subTest(shard=name):
                self.assertEqual(flags[name], name)



MESSAGING_ROSTER = "release/scripts/release_roster.py"
# Every script and workflow that decides whether a release ships Messaging.
MESSAGING_ROSTER_CONSUMERS = (
    "release/scripts/merge-release-binary-shards.py",
    "release/scripts/registry-release",
    "release/scripts/release_candidate.py",
    "release/scripts/build-release-binaries.sh",
    ".github/workflows/release-candidate.yml",
    ".github/workflows/release-rehearsal.yml",
)
# A release version written into code: a version tuple, an X.Y.Z comparison,
# a major or minor comparison, or a named minimum or first-release constant.
VERSION_LITERAL = re.compile(
    r"\(\s*\d+\s*,\s*\d+\s*,\s*\d+\s*\)"
    r"|(?:>=|<=|>|<)\s*[\"']?v?\d+\.\d+\.\d+"
    r"|\b\w*(?:major|minor)\b[}\"'\s]*(?:>=|<=|>|<|==|-ge|-gt|-le|-lt|-eq)\s*\d+"
    r"|\w*_MINIMUM_VERSION\b|\w*_FIRST_RELEASE\b"
)
# A numeric gate: a comparison against a version number written in place.
NUMERIC_VERSION_GATE = re.compile(
    r"(?:>=|<=|>|<)\s*\(\s*\d+\s*,"
    r"|(?:>=|<=|>|<)\s*[\"']?v?\d+\.\d+\.\d+"
    r"|\b\w*(?:major|minor)\b[}\"'\s]*(?:>=|<=|>|<|==|-ge|-gt|-le|-lt|-eq)\s*\d+"
)
# A mention of the roster's constant that does not assign it.
ROSTER_CONSTANT_READ = re.compile(r"MESSAGING_FIRST_RELEASE(?!\s*(?::[^=\n]*)?=(?!=))")
# How many indented lines after a numeric gate count as its body.
GATE_BODY_LINES = 3


def indentation(line: str) -> int:
    return len(line) - len(line.lstrip())


def gate_body(lines: list[str], index: int) -> list[str]:
    """Return the first lines indented under the gate at ``index``."""
    body = []
    for line in lines[index + 1 :]:
        if line.strip() and indentation(line) <= indentation(lines[index]):
            break
        body.append(line)
        if len(body) == GATE_BODY_LINES:
            break
    return body


def messaging_version_literals(text: str) -> list[tuple[int, str]]:
    """Return lines that tie Messaging to a version written in place.

    A line carrying both a release version and Messaging is one finding; a
    numeric gate whose body mentions Messaging is another. Naming
    ``MESSAGING_FIRST_RELEASE`` without assigning it is the one allowed
    mention, so prose and code may point at the roster.
    """
    lines = text.splitlines()
    findings = []
    for index, line in enumerate(lines):
        allowed = ROSTER_CONSTANT_READ.sub("", line)
        if VERSION_LITERAL.search(allowed) and "messaging" in allowed.lower():
            findings.append((index + 1, line.strip()))
        elif NUMERIC_VERSION_GATE.search(line) and any(
            "messaging" in body.lower()
            for body in gate_body(lines, index)
        ):
            findings.append((index + 1, line.strip()))
    return findings


class MessagingRosterStructureTest(unittest.TestCase):
    def scanned_files(self) -> list[Path]:
        paths = []
        for directory in ("release/scripts", ".github/workflows", ".github/scripts"):
            for path in sorted((ROOT / directory).iterdir()):
                if (
                    path.is_file()
                    and not path.name.startswith("test_")
                    and path.suffix != ".pyc"
                    and path.relative_to(ROOT).as_posix() != MESSAGING_ROSTER
                ):
                    paths.append(path)
        return paths

    def test_no_script_or_workflow_carries_its_own_messaging_version(self) -> None:
        scanned = self.scanned_files()
        self.assertLessEqual(
            {ROOT / relative for relative in MESSAGING_ROSTER_CONSUMERS}, set(scanned)
        )
        findings = []
        for path in scanned:
            try:
                text = path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            findings.extend(
                f"{path.relative_to(ROOT)}:{line}: {content}"
                for line, content in messaging_version_literals(text)
            )
        self.assertEqual([], findings)

    def test_the_scan_catches_hand_written_messaging_gates(self) -> None:
        for sample in (
            "MESSAGING_RELEASE_MINIMUM_VERSION = (0, 35, 0)\n",
            "if parsed >= MESSAGING_CLIENT_MINIMUM_VERSION:\n",
            '    "messaging": (0, 35, 0),\n',
            "if parsed >= (0, 35, 0):\n    groups.append('messaging')\n",
            "if ((version_major > 0 || version_minor >= 35)); then\n"
            "  include_messaging=true\n",
            "  (( release_minor >= 35 )) && products+=(messaging)\n",
            'if [[ "${minor}" -ge 35 ]]; then\n  echo messaging\nfi\n',
            'if version >= "0.35.0":\n    roster.add("messaging")\n',
            "MESSAGING_FIRST_RELEASE = (0, 36, 0)\n",
            "MESSAGING_FIRST_RELEASE: tuple[int, int, int] = (0, 36, 0)\n",
        ):
            with self.subTest(sample=sample):
                self.assertNotEqual([], messaging_version_literals(sample))
        for sample in (
            "if release_roster.messaging_in_release(parsed):\n",
            "first = release_roster.MESSAGING_FIRST_RELEASE\n",
            'messaging_in_release="$(python3 release/scripts/release_roster.py \\\n'
            '  messaging-in-release "${version}")"\n',
        ):
            with self.subTest(sample=sample):
                self.assertEqual([], messaging_version_literals(sample))

    def test_every_messaging_gate_reads_the_roster(self) -> None:
        for relative in MESSAGING_ROSTER_CONSUMERS:
            with self.subTest(path=relative):
                text = (ROOT / relative).read_text(encoding="utf-8")
                self.assertIn("release_roster", text)
                self.assertIn("messaging", text.lower())

    def test_the_roster_cli_selects_messaging_from_v0_38(self) -> None:
        for version, expected in (("0.35.0", "false\n"), ("0.37.99", "false\n"), ("0.38.0", "true\n"), ("v1.0.0", "true\n")):
            with self.subTest(version=version):
                result = subprocess.run(
                    [
                        sys.executable,
                        str(ROOT / MESSAGING_ROSTER),
                        "messaging-in-release",
                        version,
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(0, result.returncode, result.stderr)
                self.assertEqual(expected, result.stdout)
                self.assertEqual("", result.stderr)
        refused = subprocess.run(
            [sys.executable, str(ROOT / MESSAGING_ROSTER), "messaging-in-release", "0.36"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(2, refused.returncode)
        self.assertEqual("", refused.stdout)
        self.assertIn("release version must be X.Y.Z", refused.stderr)

    def test_the_roster_includes_messaging_from_a_named_first_release(self) -> None:
        spec = importlib.util.spec_from_file_location(
            "release_roster_under_test", ROOT / MESSAGING_ROSTER
        )
        assert spec is not None and spec.loader is not None
        roster = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(roster)
        self.assertEqual((0, 38, 0), roster.MESSAGING_FIRST_RELEASE)
        self.assertFalse(roster.messaging_in_release((0, 37, 99)))
        self.assertTrue(roster.messaging_in_release((0, 38, 0)))
        with mock.patch.object(roster, "MESSAGING_FIRST_RELEASE", None):
            self.assertFalse(roster.messaging_in_release((1, 0, 0)))
        with mock.patch.object(roster, "MESSAGING_FIRST_RELEASE", (0, 36, 0)):
            self.assertFalse(roster.messaging_in_release((0, 35, 9)))
            self.assertTrue(roster.messaging_in_release((0, 36, 0)))
            self.assertTrue(roster.messaging_in_release((1, 0, 0)))



BREG_SERVICES_ROSTER = "release/scripts/release_roster.py"
# Every script and workflow that decides whether a release ships the citizen
# MCP gateway and its review page.
BREG_SERVICES_ROSTER_CONSUMERS = (
    "release/scripts/merge-release-binary-shards.py",
    "release/scripts/merge-release-native-platform-shards.py",
    "release/scripts/registry-release",
    "release/scripts/release_candidate.py",
    "release/scripts/build-release-binaries.sh",
    "release/scripts/build-release-native-platform.sh",
    ".github/workflows/release-candidate.yml",
    ".github/workflows/release-rehearsal.yml",
)
# A mention of either service, by binary name or by the shared gate name.
BREG_SERVICES_MENTION = re.compile(
    r"breg[-_](?:mcp|review|services)|registry[-_]mcp|['\"]confirmation['\"]",
    re.IGNORECASE,
)
# A release version written into code: a version tuple, an X.Y.Z comparison,
# a major or minor comparison, or a named minimum or first-release constant.
BREG_SERVICES_VERSION_LITERAL = re.compile(
    r"\(\s*\d+\s*,\s*\d+\s*,\s*\d+\s*\)"
    r"|(?:>=|<=|>|<)\s*[\"']?v?\d+\.\d+\.\d+"
    r"|\b\w*(?:major|minor)\b[}\"'\s]*(?:>=|<=|>|<|==|-ge|-gt|-le|-lt|-eq)\s*\d+"
    r"|\w*_MINIMUM_VERSION\b|\w*_FIRST_RELEASE\b"
)
# A numeric gate: a comparison against a version number written in place.
BREG_SERVICES_NUMERIC_GATE = re.compile(
    r"(?:>=|<=|>|<)\s*\(\s*\d+\s*,"
    r"|(?:>=|<=|>|<)\s*[\"']?v?\d+\.\d+\.\d+"
    r"|\b\w*(?:major|minor)\b[}\"'\s]*(?:>=|<=|>|<|==|-ge|-gt|-le|-lt|-eq)\s*\d+"
)
# A mention of the roster's constant that does not assign it.
BREG_SERVICES_CONSTANT_READ = re.compile(
    r"BREG_SERVICES_FIRST_RELEASE(?!\s*(?::[^=\n]*)?=(?!=))"
)
# How many indented lines after a numeric gate count as its body.
BREG_SERVICES_GATE_BODY_LINES = 3


def breg_services_gate_body(lines: list[str], index: int) -> list[str]:
    """Return the first lines indented under the gate at ``index``."""

    def indentation(line: str) -> int:
        return len(line) - len(line.lstrip())

    body = []
    for line in lines[index + 1 :]:
        if line.strip() and indentation(line) <= indentation(lines[index]):
            break
        body.append(line)
        if len(body) == BREG_SERVICES_GATE_BODY_LINES:
            break
    return body


def breg_services_version_literals(text: str) -> list[tuple[int, str]]:
    """Return lines that tie a citizen service to a version in place.

    A line carrying both a release version and either service is one finding;
    a numeric gate whose body mentions either service is another. Naming
    ``BREG_SERVICES_FIRST_RELEASE`` without assigning it is the one allowed
    mention, so prose and code may point at the roster.
    """
    lines = text.splitlines()
    findings = []
    for index, line in enumerate(lines):
        allowed = BREG_SERVICES_CONSTANT_READ.sub("", line)
        if BREG_SERVICES_VERSION_LITERAL.search(
            allowed
        ) and BREG_SERVICES_MENTION.search(allowed):
            findings.append((index + 1, line.strip()))
        elif BREG_SERVICES_NUMERIC_GATE.search(line) and any(
            BREG_SERVICES_MENTION.search(body)
            for body in breg_services_gate_body(lines, index)
        ):
            findings.append((index + 1, line.strip()))
    return findings


class BregServicesRosterStructureTest(unittest.TestCase):
    def scanned_files(self) -> list[Path]:
        paths = []
        for directory in ("release/scripts", ".github/workflows", ".github/scripts"):
            for path in sorted((ROOT / directory).iterdir()):
                if (
                    path.is_file()
                    and not path.name.startswith("test_")
                    and path.suffix != ".pyc"
                    and path.relative_to(ROOT).as_posix() != BREG_SERVICES_ROSTER
                ):
                    paths.append(path)
        return paths

    def test_no_script_or_workflow_carries_its_own_breg_services_version(
        self,
    ) -> None:
        scanned = self.scanned_files()
        self.assertLessEqual(
            {ROOT / relative for relative in BREG_SERVICES_ROSTER_CONSUMERS},
            set(scanned),
        )
        findings = []
        for path in scanned:
            try:
                text = path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            findings.extend(
                f"{path.relative_to(ROOT)}:{line}: {content}"
                for line, content in breg_services_version_literals(text)
            )
        self.assertEqual([], findings)

    def test_the_scan_catches_hand_written_breg_services_gates(self) -> None:
        for sample in (
            "BREG_SERVICES_RELEASE_MINIMUM_VERSION = (0, 36, 0)\n",
            "if parsed >= BREG_SERVICES_RELEASE_MINIMUM_VERSION:\n",
            '    "breg-mcp": (0, 36, 0),\n',
            "if parsed >= (0, 36, 0):\n    groups.append('breg-review')\n",
            "include_breg_services=0\n"
            "if ((version_major > 0 || version_minor >= 36)); then\n"
            "  include_breg_services=1\n",
            "if (( release_major > 0 || release_minor >= 36 )); then\n"
            "  for breg_service in breg-mcp breg-review; do\n",
            'if version >= "0.36.0":\n    roster.add("breg-mcp")\n',
            'if version >= "0.36.0":\n    roster.add("confirmation")\n',
            "if parsed >= (0, 36, 0):\n    groups.append('registry-mcp')\n",
            "BREG_SERVICES_FIRST_RELEASE = (0, 37, 0)\n",
            "BREG_SERVICES_FIRST_RELEASE: tuple[int, int, int] = (0, 37, 0)\n",
        ):
            with self.subTest(sample=sample):
                self.assertNotEqual([], breg_services_version_literals(sample))
        for sample in (
            "if release_roster.breg_services_in_release(parsed):\n",
            "first = release_roster.BREG_SERVICES_FIRST_RELEASE\n",
            'breg_services_in_release="$(python3 release/scripts/release_roster.py \\\n'
            '  breg-services-in-release "${version}")"\n',
            "if (( release_major > 0 || release_minor >= 36 )); then\n"
            "  for operator_tool in bregctl caseworkctl bookingctl; do\n",
        ):
            with self.subTest(sample=sample):
                self.assertEqual([], breg_services_version_literals(sample))

    def test_every_breg_services_gate_reads_the_roster(self) -> None:
        for relative in BREG_SERVICES_ROSTER_CONSUMERS:
            with self.subTest(path=relative):
                text = (ROOT / relative).read_text(encoding="utf-8")
                self.assertIn("release_roster", text)
                self.assertIn("breg_services_in_release", text)

    def test_the_roster_cli_selects_breg_services_from_v0_38(
        self,
    ) -> None:
        for version, expected in (("0.36.0", "false\n"), ("0.37.99", "false\n"), ("0.38.0", "true\n"), ("v1.0.0", "true\n")):
            with self.subTest(version=version):
                result = subprocess.run(
                    [
                        sys.executable,
                        str(ROOT / BREG_SERVICES_ROSTER),
                        "breg-services-in-release",
                        version,
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(0, result.returncode, result.stderr)
                self.assertEqual(expected, result.stdout)
                self.assertEqual("", result.stderr)
        refused = subprocess.run(
            [
                sys.executable,
                str(ROOT / BREG_SERVICES_ROSTER),
                "breg-services-in-release",
                "0.37",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(2, refused.returncode)
        self.assertEqual("", refused.stdout)
        self.assertIn("release version must be X.Y.Z", refused.stderr)

    def test_the_roster_includes_the_breg_services_from_a_named_first_release(
        self,
    ) -> None:
        spec = importlib.util.spec_from_file_location(
            "release_roster_under_test", ROOT / BREG_SERVICES_ROSTER
        )
        assert spec is not None and spec.loader is not None
        roster = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(roster)
        self.assertEqual((0, 38, 0), roster.BREG_SERVICES_FIRST_RELEASE)
        self.assertFalse(roster.breg_services_in_release((0, 37, 99)))
        self.assertTrue(roster.breg_services_in_release((0, 38, 0)))
        with mock.patch.object(roster, "BREG_SERVICES_FIRST_RELEASE", None):
            self.assertFalse(roster.breg_services_in_release((1, 0, 0)))
        with mock.patch.object(roster, "BREG_SERVICES_FIRST_RELEASE", (0, 37, 0)):
            self.assertFalse(roster.breg_services_in_release((0, 36, 9)))
            self.assertTrue(roster.breg_services_in_release((0, 37, 0)))
            self.assertTrue(roster.breg_services_in_release((1, 0, 0)))


PYTHON_FLOOR = (3, 11)
PYTHON_REQUIRES = ">=3.11"
PYTHON_STABLE_ABI_FEATURE = "abi3-py311"
PYTHON_WHEEL_ABI_TAG = "cp311-abi3"
PYTHON_CLIENT_PACKAGES = (
    "registry-document-generation-client-py",
    "registry-breg-client-py",
    "registry-casework-client-py",
    "registry-discovery-client-py",
    "registry-evidence-client-py",
    "registry-notifications-client-py",
    "registry-booking-client-py",
    "registry-stack-client-py",
)
PYTHON_VERSION_CLASSIFIER = re.compile(
    r"^Programming Language :: Python :: (\d+)\.(\d+)$"
)
PYTHON_WHEEL_ABI_TAG_PATTERN = re.compile(r"cp3\d+-abi3")
PYTHON_STABLE_ABI_FEATURE_PATTERN = re.compile(r"abi3-py3\d+")
PYTHON_WHEEL_WORKFLOWS = ("evidence-dev.yml", "release-candidate.yml")


def load_release_script(name: str):
    spec = importlib.util.spec_from_file_location(
        f"{Path(name).stem.replace('-', '_')}_python_floor_under_test",
        ROOT / "release/scripts" / name,
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    # A dataclass resolves its own module through sys.modules while it is defined.
    with mock.patch.dict(sys.modules, {spec.name: module}):
        spec.loader.exec_module(module)
    return module


class PythonClientFloorStructureTest(unittest.TestCase):
    """Every statement of the minimum Python of the client packages agrees.

    The floor is stated by the package metadata, by the PyO3 stable ABI
    feature the wheels are compiled against, by the wheel tag maturin derives
    from that feature, and by each workflow and release script that names a
    wheel file. A wheel named for one stable ABI and built against another is
    published under a requirement it does not meet, so the statements move
    together or this test fails.
    """

    def test_every_python_client_package_declares_the_floor(self) -> None:
        import tomllib

        self.assertEqual(
            sorted(PYTHON_CLIENT_PACKAGES),
            sorted(
                path.parent.name
                for path in (ROOT / "crates").glob("registry-*-client-py/pyproject.toml")
            ),
        )
        for package in PYTHON_CLIENT_PACKAGES:
            with self.subTest(package=package):
                project = tomllib.loads(
                    (ROOT / "crates" / package / "pyproject.toml").read_text(
                        encoding="utf-8"
                    )
                )["project"]
                self.assertEqual(PYTHON_REQUIRES, project["requires-python"])
                versions = [
                    (int(match.group(1)), int(match.group(2)))
                    for match in map(
                        PYTHON_VERSION_CLASSIFIER.match, project.get("classifiers", [])
                    )
                    if match
                ]
                self.assertEqual([], [v for v in versions if v < PYTHON_FLOOR])

    def test_the_stable_abi_feature_matches_the_floor(self) -> None:
        import tomllib

        workspace = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))
        self.assertEqual(
            [PYTHON_STABLE_ABI_FEATURE],
            workspace["workspace"]["dependencies"]["pyo3"]["features"],
        )

    def test_the_unified_wheel_metadata_declares_the_floor(self) -> None:
        assembler = load_release_script("assemble-registry-client-wheel.py")
        self.assertIn(
            f"\nRequires-Python: {PYTHON_REQUIRES}\n",
            assembler.metadata("0.0.0").decode("utf-8"),
        )

    def test_release_scripts_name_the_floor_wheel_tag(self) -> None:
        import tomllib

        version = tuple(
            int(part)
            for part in tomllib.loads(
                (ROOT / "Cargo.toml").read_text(encoding="utf-8")
            )["workspace"]["package"]["version"].split(".")
        )
        roster = load_release_script("release_roster.py")
        self.assertEqual(PYTHON_WHEEL_ABI_TAG, roster.python_wheel_abi_tag(version))
        packages = load_release_script("assemble-registry-client-packages.py")
        for platform, definition in packages.PLATFORMS.items():
            with self.subTest(platform=platform):
                self.assertTrue(
                    definition["wheel_tag"].startswith(f"{PYTHON_WHEEL_ABI_TAG}-")
                )

    def test_workflows_name_only_the_floor_wheel_tag(self) -> None:
        naming = set()
        for path in sorted(WORKFLOWS.glob("*.yml")):
            text = path.read_text(encoding="utf-8")
            with self.subTest(workflow=path.name):
                tags = set(PYTHON_WHEEL_ABI_TAG_PATTERN.findall(text))
                self.assertLessEqual(tags, {PYTHON_WHEEL_ABI_TAG})
                self.assertLessEqual(
                    set(PYTHON_STABLE_ABI_FEATURE_PATTERN.findall(text)),
                    {PYTHON_STABLE_ABI_FEATURE},
                )
                if tags:
                    naming.add(path.name)
        self.assertEqual(set(PYTHON_WHEEL_WORKFLOWS), naming)

    def test_promotion_takes_the_wheel_tag_from_the_candidate(self) -> None:
        # The workflows that build wheels name the floor tag. Promotion also
        # accepts a candidate of an earlier release, whose wheels keep the tag
        # they were built with, so it copies whichever stable ABI tag the
        # candidate carries and `pypi-state` holds the exact names.
        text = (WORKFLOWS / "release.yml").read_text(encoding="utf-8")
        self.assertIn(
            'cp "extracted/registry_${client}_client-${version}-"cp3*-abi3-"${platform}.whl" dist/',
            text,
        )
        self.assertIn("client_registry.py pypi-state", text)


if __name__ == "__main__":
    unittest.main()
