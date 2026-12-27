#!/usr/bin/env python3
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from itertools import pairwise
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github/workflows/release-rehearsal.yml"
SCRIPT = ROOT / "release/scripts/rehearse-release"
SETUP_GO_ACTION = "actions/setup-go@d8cbb8045d7f43706b9177cceb36c1f91a6644d5"


class ReleaseRehearsalTest(unittest.TestCase):
    def test_signed_evidence_fixture_resolves_one_python_with_alias(self) -> None:
        document = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
        fixture = next(
            step for step in document["jobs"]["canonical-linux"]["steps"]
            if step.get("name") == "Stage signed Evidence fixture"
        )
        script = fixture["run"]
        begin = script.index('python_binary=')
        end = script.index('lab="${GITHUB_WORKSPACE}/prototypes/compact"', begin)
        check = script[begin:end] + '\nprintf "%s\\n" "${python_binary}"\n'
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            binary = root / "cpython-patch/bin/python3.13"
            binary.parent.mkdir(parents=True)
            binary.write_text("interpreter", encoding="utf-8")
            (root / "cpython-minor").symlink_to("cpython-patch", target_is_directory=True)
            result = subprocess.run(
                ["bash", "-euo", "pipefail", "-c", check],
                env={**os.environ, "python_root": str(root)},
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), str(binary.resolve()))
            other = root / "cpython-other/bin/python3.13"
            other.parent.mkdir(parents=True)
            other.write_text("second interpreter", encoding="utf-8")
            result = subprocess.run(
                ["bash", "-euo", "pipefail", "-c", check],
                env={**os.environ, "python_root": str(root)},
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(result.returncode, 0)

    def test_signed_evidence_fixture_accepts_only_the_pinned_postgres_digest(self) -> None:
        document = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
        fixture = next(
            step for step in document["jobs"]["canonical-linux"]["steps"]
            if step.get("name") == "Stage signed Evidence fixture"
        )
        script = fixture["run"]
        begin = script.index('fixture_digest=')
        end = script.index('docker run --rm', begin)
        check = script[begin:end].replace(
            "docker image inspect --format '{{json .RepoDigests}}' \"${fixture_id}\" |",
            'printf "%s\\n" "${REPO_DIGESTS}" |',
        )
        self.assertNotIn("docker image inspect", check)
        digest = "sha256:" + "a" * 64
        fixture_ref = f"docker.io/library/postgres:17.11@{digest}"
        cases = (
            ([f"postgres@{digest}"], True),
            ([f"docker.io/library/postgres@{digest}"], True),
            ([f"other/postgres@{digest}"], False),
            (["postgres@sha256:" + "b" * 64], False),
        )
        for repo_digests, accepted in cases:
            with self.subTest(repo_digests=repo_digests):
                result = subprocess.run(
                    ["bash", "-euo", "pipefail", "-c", check],
                    env={
                        **os.environ,
                        "POSTGRES_FIXTURE": fixture_ref,
                        "REPO_DIGESTS": json.dumps(repo_digests),
                    },
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(result.returncode == 0, accepted, result.stderr)

    def test_discovery_unit_reuses_only_the_canonical_discovery_path(self) -> None:
        text = WORKFLOW.read_text(encoding="utf-8")
        document = yaml.safe_load(text)
        triggers = document.get("on", document.get(True))
        unit_input = triggers["workflow_dispatch"]["inputs"]["unit"]
        self.assertEqual(
            {
                "description": "Release unit to rehearse or collect evidence for",
                "required": True,
                "default": "stack",
                "type": "choice",
                "options": ["stack", "discovery"],
            },
            unit_input,
        )

        validate = document["jobs"]["validate"]
        onboarding = next(
            step
            for step in validate["steps"]
            if step.get("name") == "Check complete release image onboarding"
        )
        self.assertEqual("${{ inputs.unit }}", onboarding["env"]["REHEARSAL_UNIT"])
        self.assertIn('--unit "${REHEARSAL_UNIT}"', onboarding["run"])

        rehearse = document["jobs"]["rehearse"]
        rehearsal = rehearse["steps"][-1]
        self.assertEqual("${{ inputs.unit }}", rehearsal["env"]["REHEARSAL_UNIT"])
        self.assertIn('--unit "${REHEARSAL_UNIT}"', rehearsal["run"])
        for step in rehearse["steps"]:
            if step.get("name") in {
                "Setup Node",
                "Install exact docs dependencies",
            }:
                self.assertEqual("${{ inputs.unit == 'stack' }}", step.get("if"))

        binary_job = document["jobs"]["canonical-linux-binaries"]
        self.assertEqual(
            "${{ inputs.unit == 'discovery' && fromJSON('[\"discovery\"]') || fromJSON('[\"core\",\"breg\",\"casework\",\"scheduling\",\"messaging\"]') }}",
            binary_job["strategy"]["matrix"]["group"],
        )

        canonical = document["jobs"]["canonical-linux"]
        steps = canonical["steps"]
        discovery_download = next(
            step
            for step in steps
            if step.get("name") == "Download canonical Discovery binary shard"
        )
        self.assertEqual("${{ inputs.unit == 'discovery' }}", discovery_download["if"])
        discovery_merge = next(
            step
            for step in steps
            if step.get("name") == "Merge and smoke the Discovery payload"
        )
        self.assertEqual("${{ inputs.unit == 'discovery' }}", discovery_merge["if"])
        self.assertIn("unit_release_pipeline.py merge-shard", discovery_merge["run"])
        self.assertIn("--shard binary-shards/discovery", discovery_merge["run"])
        self.assertIn("--builder-image", discovery_merge["run"])
        discovery_image = next(
            step
            for step in steps
            if step.get("name") == "Build the canonical Discovery image"
        )
        self.assertEqual("${{ inputs.unit == 'discovery' }}", discovery_image["if"])
        self.assertIn("build-release-image.sh", discovery_image["run"])
        self.assertIn('RELEASE_IMAGE_OCI_LAYOUT="${layout}"', discovery_image["run"])
        discovery_stage = next(
            step
            for step in steps
            if step.get("name") == "Stage and smoke the Discovery installer pair"
        )
        self.assertEqual("${{ inputs.unit == 'discovery' }}", discovery_stage["if"])
        self.assertIn("unit_release_pipeline.py stage-payload", discovery_stage["run"])
        self.assertIn("--binaries dist/bin", discovery_stage["run"])
        self.assertEqual(
            "${{ inputs.unit == 'stack' && !inputs.advisory_evidence }}",
            document["jobs"]["node-clients"]["if"],
        )

        script = SCRIPT.read_text(encoding="utf-8")
        self.assertIn("--unit stack|discovery", script)
        self.assertIn('tag="discovery/v${VERSION}"', script)
        self.assertIn("--unit discovery", script)
        discovery_branch = script.split('if [[ "${UNIT}" == discovery ]]; then', 1)[1]
        self.assertNotIn("npm run", discovery_branch.split("else", 1)[0])

    def test_advisory_bootstrap_cannot_qualify_as_normal_rehearsal(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        for directory in ("release/docker", "release/security"):
            shutil.copytree(ROOT / directory, root / directory)
        shutil.copy2(ROOT / "release/units.yaml", root / "release/units.yaml")
        for relative in (
            "release/scripts/release_candidate.py",
            "release/scripts/client_registry.py",
            "release/scripts/release_roster.py",
            "release/scripts/rstack_components.py",
            "release/scripts/release_units.py",
            "release/scripts/build-release-binaries.sh",
            "release/scripts/build-release-image.sh",
            "release/scripts/cleanup-release-candidates.py",
        ):
            destination = root / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / relative, destination)
        baseline = root / "release/security/casework-advisory-baseline.json"
        baseline.unlink(missing_ok=True)
        document = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
        jobs = document["jobs"]
        bootstrap = next(
            step for step in jobs["validate"]["steps"]
            if step.get("name") == "Check complete release image onboarding"
        )
        steps = jobs["rehearse"]["steps"]
        strict = next(
            step for step in steps
            if step.get("name") == "Require reviewed image baselines for release rehearsal"
        )
        self.assertNotIn("if", strict)
        self.assertLess(steps.index(strict), next(
            index for index, step in enumerate(steps)
            if step.get("name") == "Setup Node"
        ))
        # Stale advisory bindings fail here, before a candidate is requested.
        sources = next(
            step for step in steps
            if step.get("name") == "Require advisory baselines bound to this source"
        )
        self.assertNotIn("if", sources)
        self.assertEqual(steps.index(strict) + 1, steps.index(sources))
        self.assertIn("release/scripts/check_advisory_baseline_sources.py", sources["run"])
        self.assertIn('--unit "${REHEARSAL_UNIT}"', sources["run"])
        # Exercise the current post-retirement inventory.
        env = {
            **os.environ,
            "REHEARSAL_UNIT": "stack",
            "REHEARSAL_VERSION": "0.39.0",
        }
        for advisory, code in (("false", 1), ("true", 0), ("invalid", 2)):
            with self.subTest(advisory=advisory):
                result = subprocess.run(
                    ["bash", "-c", bootstrap["run"]], cwd=root,
                    env={**env, "REHEARSAL_ADVISORY_EVIDENCE": advisory},
                    capture_output=True, text=True,
                    check=False,
                )
                self.assertEqual(code, result.returncode, result.stderr)
        result = subprocess.run(
            ["bash", "-c", strict["run"]], cwd=root,
            env={**env, "REHEARSAL_ADVISORY_EVIDENCE": "true"},
            capture_output=True, text=True,
            check=False,
        )
        self.assertNotEqual(0, result.returncode)
        self.assertIn("casework advisory baseline is missing", result.stderr)
        baseline.write_text(
            json.dumps({"version": 4, "service": "casework"}), encoding="utf-8"
        )
        result = subprocess.run(
            ["bash", "-c", strict["run"]], cwd=root, env=env,
            capture_output=True, text=True,
            check=False,
        )
        self.assertEqual(0, result.returncode, result.stderr)

    def test_workflow_is_manual_read_only_and_ubuntu_bounded(self) -> None:
        text = WORKFLOW.read_text(encoding="utf-8")
        document = yaml.safe_load(text)
        trigger = text.split("permissions:", 1)[0]
        self.assertIn("workflow_dispatch:", trigger)
        self.assertNotIn("push:", trigger)
        self.assertNotIn("pull_request:", trigger)
        self.assertNotIn("schedule:", trigger)
        self.assertIn("inputs.request_id", document["run-name"])
        self.assertIn("request_id:", trigger)
        self.assertIn("required: true", trigger)
        triggers = document.get("on", document.get(True))
        advisory_input = triggers["workflow_dispatch"]["inputs"]["advisory_evidence"]
        self.assertEqual(
            {
                "description": "Collect review-only image advisory evidence",
                "required": False,
                "default": False,
                "type": "boolean",
            },
            advisory_input,
        )
        release_id_input = triggers["workflow_dispatch"]["inputs"]["release_id"]
        self.assertEqual(
            {
                "description": (
                    "Prepared release train identity for an ordinary rehearsal; "
                    "omit for advisory evidence"
                ),
                "required": False,
                "default": "",
                "type": "string",
            },
            release_id_input,
        )
        self.assertIn("Collect advisory evidence", document["run-name"])
        self.assertIn("Rehearse", document["run-name"])
        self.assertEqual({"contents": "read"}, document["permissions"])
        self.assertEqual(
            [
                "validate",
                "rehearse",
                "canonical-linux-binaries",
                "canonical-linux",
                "node-clients",
            ],
            list(document["jobs"]),
        )
        validate = document["jobs"]["validate"]
        self.assertEqual("ubuntu-24.04", validate["runs-on"])
        self.assertLessEqual(validate["timeout-minutes"], 5)
        self.assertEqual({"contents": "read"}, validate["permissions"])
        mode = validate["steps"][0]
        self.assertEqual("Validate rehearsal mode and branch", mode["name"])
        self.assertEqual(
            "${{ inputs.release_id }}", mode["env"]["REHEARSAL_RELEASE_ID"]
        )
        self.assertIn(
            "ordinary release rehearsal requires release_id", mode["run"]
        )
        self.assertIn(
            "advisory evidence collection does not accept release_id", mode["run"]
        )
        self.assertNotIn("${{ inputs.", mode["run"])
        onboarding = next(
            step
            for step in validate["steps"]
            if step.get("name") == "Check complete release image onboarding"
        )
        self.assertEqual(
            "${{ inputs.version }}", onboarding["env"]["REHEARSAL_VERSION"]
        )
        self.assertEqual(
            "${{ inputs.advisory_evidence }}",
            onboarding["env"]["REHEARSAL_ADVISORY_EVIDENCE"],
        )
        self.assertIn("check-image-onboarding", onboarding["run"])
        self.assertIn('--version "${REHEARSAL_VERSION}"', onboarding["run"])
        self.assertIn(
            'case "${REHEARSAL_ADVISORY_EVIDENCE}" in', onboarding["run"]
        )
        self.assertEqual(1, onboarding["run"].count("--allow-missing-baseline"))
        self.assertIn("true) onboarding+=(--allow-missing-baseline)", onboarding["run"])
        self.assertIn("false) ;;", onboarding["run"])
        self.assertIn("advisory_evidence must be a typed boolean", onboarding["run"])
        self.assertNotIn("${{ inputs.", onboarding["run"])
        self.assertEqual(text.count("Validate rehearsal mode and branch"), 1)
        for job_name in ("rehearse", "canonical-linux-binaries", "node-clients"):
            self.assertEqual("validate", document["jobs"][job_name]["needs"])
        self.assertEqual(
            ["validate", "canonical-linux-binaries"],
            document["jobs"]["canonical-linux"]["needs"],
        )
        job = document["jobs"]["rehearse"]
        self.assertEqual("${{ !inputs.advisory_evidence }}", job["if"])
        self.assertEqual("ubuntu-24.04", job["runs-on"])
        self.assertEqual(job["timeout-minutes"], 45)
        self.assertFalse(any("upload-artifact@" in str(step) for step in job["steps"]))
        rehearsal = job["steps"][-1]
        self.assertEqual("${{ inputs.version }}", rehearsal["env"]["REHEARSAL_VERSION"])
        self.assertEqual(
            "${{ inputs.release_id }}",
            rehearsal["env"]["REHEARSAL_RELEASE_ID"],
        )
        self.assertNotIn("${{ inputs.", rehearsal["run"])
        self.assertEqual(
            "${{ inputs.unit == 'stack' && !inputs.advisory_evidence }}",
            document["jobs"]["node-clients"]["if"],
        )

        canonical = document["jobs"]["canonical-linux"]
        self.assertNotIn("if", canonical)
        self.assertEqual("ubuntu-24.04", canonical["runs-on"])
        self.assertLessEqual(canonical["timeout-minutes"], 90)
        self.assertEqual(
            {"actions": "read", "contents": "read"}, canonical["permissions"]
        )
        advisory_steps = [
            step
            for step in canonical["steps"]
            if "advisory" in step.get("name", "").lower()
        ]
        self.assertEqual(4, len(advisory_steps))
        advisory_buildx = next(
            step for step in advisory_steps if step.get("id") == "advisory-buildx"
        )
        self.assertEqual(
            "${{ inputs.unit == 'discovery' || inputs.advisory_evidence }}",
            advisory_buildx["if"],
        )
        self.assertTrue(
            all(
                step.get("if")
                == "${{ inputs.unit == 'stack' && inputs.advisory_evidence }}"
                for step in advisory_steps
                if step is not advisory_buildx
            )
        )
        candidate = yaml.safe_load(
            (ROOT / ".github/workflows/release-candidate.yml").read_text(
                encoding="utf-8"
            )
        )
        for pin in (
            "RELEASE_BUILDX_VERSION",
            "RELEASE_BUILDKIT_IMAGE",
            "SYFT_VERSION",
            "SYFT_LINUX_AMD64_SHA256",
            "GRYPE_VERSION",
            "GRYPE_LINUX_AMD64_SHA256",
            "CRANE_VERSION",
            "CRANE_LINUX_AMD64_SHA256",
            "ORAS_VERSION",
            "ORAS_LINUX_AMD64_SHA256",
        ):
            self.assertEqual(candidate["env"][pin], canonical["env"][pin])
        self.assertRegex(
            canonical["env"]["REHEARSAL_REGISTRY_IMAGE"],
            r"^registry:3\.1\.1@sha256:[0-9a-f]{64}$",
        )
        collection = next(
            step
            for step in canonical["steps"]
            if step.get("name") == "Collect exact advisory review evidence"
        )
        fixture = next(
            step
            for step in canonical["steps"]
            if step.get("name") == "Stage signed Evidence fixture"
        )
        self.assertEqual(
            "${{ inputs.unit == 'stack' && inputs.advisory_evidence }}",
            fixture["if"],
        )
        self.assertLess(canonical["steps"].index(fixture), canonical["steps"].index(collection))
        self.assertIn("uv python install --no-bin", fixture["run"])
        self.assertIn("uv export --project", fixture["run"])
        self.assertIn("--require-hashes", fixture["run"])
        self.assertIn("id -u postgres", fixture["run"])
        self.assertIn("dist/bin/${name}-v", fixture["run"])
        self.assertIn("--service-fixture-image", collection["run"])
        self.assertIn("--service-python-root", collection["run"])
        self.assertIn("--service-binaries", collection["run"])
        self.assertIn("collect-rehearsal-advisory-evidence.py", collection["run"])
        self.assertIn("${{ github.sha }}", collection["env"]["REHEARSAL_REVISION"])
        self.assertNotIn("github.token", str(canonical))
        # The digest-pinned BuildKit executor may come from the
        # digest-preserving registrystack mirror of the upstream image. Every
        # other GHCR reference stays banned so the rehearsal cannot read
        # published release artifacts or depend on org-owned packages.
        canonical_without_mirror = re.sub(
            r"ghcr\.io/registrystack/buildkit:"
            r"v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
            r"@sha256:[0-9a-f]{64}",
            "",
            str(canonical),
        )
        self.assertNotIn("ghcr.io", canonical_without_mirror)
        binary_job = document["jobs"]["canonical-linux-binaries"]
        self.assertNotIn("if", binary_job)
        self.assertFalse(binary_job["strategy"]["fail-fast"])
        self.assertIn(
            'fromJSON(\'["core","breg","casework","scheduling","messaging"]\')',
            binary_job["strategy"]["matrix"]["group"],
        )
        self.assertEqual(
            "${{ github.sha }}", binary_job["steps"][0]["with"]["ref"]
        )
        canonical_cache = next(
            step
            for step in binary_job["steps"]
            if step.get("name") == "Restore reusable Cargo cache"
        )
        prefix = canonical_cache["with"]["restore-keys"].strip()
        self.assertEqual(
            canonical_cache["with"]["key"], prefix + "${{ hashFiles('Cargo.lock') }}"
        )
        self.assertNotIn("Cargo.lock", prefix)
        self.assertIn("${{ matrix.group }}", prefix)
        for recipe_input in (
            "'release/docker/Dockerfile.builder'",
            "'release/requirements/ziglang-0.12.1.txt'",
            "'release/glibc-floor.env'",
            "'release/scripts/zig-glibc-compiler'",
            "'release/scripts/zig-glibc-toolchain.sh'",
        ):
            self.assertIn(recipe_input, prefix)
        canonical_build = next(
            step["run"]
            for step in binary_job["steps"]
            if step.get("name") == "Build canonical Linux binary shard"
        )
        self.assertIn("release/scripts/build-release-binaries.sh", canonical_build)
        self.assertIn('--group "${{ matrix.group }}"', canonical_build)
        merge = next(
            step["run"]
            for step in canonical["steps"]
            if step.get("name") == "Merge and smoke the canonical Linux payload"
        )
        self.assertIn('--source-sha "${{ github.sha }}"', merge)
        self.assertIn("--core binary-shards/core", merge)
        self.assertIn("--breg binary-shards/breg", merge)
        self.assertIn("breg-v${REHEARSAL_VERSION}-linux-amd64", merge)
        self.assertIn("bregctl-v${REHEARSAL_VERSION}-linux-amd64", merge)
        self.assertIn("--casework binary-shards/casework", merge)
        self.assertIn("--scheduling binary-shards/scheduling", merge)
        self.assertIn("casework-v${REHEARSAL_VERSION}-linux-amd64", merge)
        self.assertIn("caseworkctl-v${REHEARSAL_VERSION}-linux-amd64", merge)
        self.assertIn(
            "IFS=. read -r release_major release_minor _release_patch", merge
        )
        self.assertIn('<<<"${REHEARSAL_VERSION}"', merge)
        self.assertIn(
            "if (( release_major > 0 || release_minor >= 30 )); then", merge
        )
        self.assertIn(
            "if (( release_major > 0 || release_minor >= 33 )); then", merge
        )
        self.assertIn("dist/image-bin/scheduling --version", merge)
        self.assertIn(
            "if (( release_major > 0 || release_minor >= 36 )); then", merge
        )
        self.assertIn("schedulingctl-v${REHEARSAL_VERSION}-linux-amd64", merge)
        self.assertIn("for operator_tool in bregctl caseworkctl schedulingctl", merge)
        self.assertIn('"dist/image-bin/${operator_tool}" --version', merge)
        self.assertIn("--messaging binary-shards/messaging", merge)
        self.assertIn(
            'messaging_in_release="$(python3 release/scripts/release_roster.py \\\n'
            '  messaging-in-release "${REHEARSAL_VERSION}")"\n'
            'if [[ "${messaging_in_release}" == true ]]; then\n',
            merge,
        )
        self.assertIn("messaging-v${REHEARSAL_VERSION}-linux-amd64", merge)
        self.assertIn("messagingctl-v${REHEARSAL_VERSION}-linux-amd64", merge)
        # The Messaging image's operator tool is checked only inside the
        # hold-out gate, so a release without Messaging never stages it.
        messaging_smoke = merge.split(
            'if [[ "${messaging_in_release}" == true ]]; then\n', 1
        )[1].split("fi", 1)[0]
        self.assertIn("dist/image-bin/messagingctl --version", messaging_smoke)
        coordinator_gate = (
            'coordinator_in_release="$(python3 release/scripts/release_roster.py \\\n'
            '  coordinator-in-release "${REHEARSAL_VERSION}")"\n'
            'if [[ "${coordinator_in_release}" == true ]]; then\n'
        )
        self.assertIn(coordinator_gate, merge)
        coordinator_smoke = merge.split(coordinator_gate, 1)[1].split("\nfi\n", 1)[0]
        for binary in ("coordinator", "coordinatorctl"):
            self.assertIn(f"{binary}-v${{REHEARSAL_VERSION}}-linux-amd64", coordinator_smoke)
            self.assertIn(f"dist/image-bin/{binary} --version", coordinator_smoke)
        breg_services = merge.split(
            'breg_services_in_release="$(python3 release/scripts/release_roster.py \\\n'
            '  breg-services-in-release "${REHEARSAL_VERSION}")"\n'
            'if [[ "${breg_services_in_release}" == true ]]; then\n',
            1,
        )[1]
        self.assertTrue(
            breg_services.startswith("  for breg_service in breg-mcp breg-review; do")
        )
        self.assertIn(
            'dist/bin/${breg_service}-v${REHEARSAL_VERSION}-linux-amd64', merge
        )
        self.assertIn('dist/image-bin/${breg_service}" --version', merge)
        self.assertNotIn("${{ inputs.", merge)
        self.assertIn(
            '--output "${RUNNER_TEMP}/release-render-letter.pdf"', merge
        )
        self.assertNotIn('--out "${RUNNER_TEMP}/release-render-letter.pdf"', merge)
        for forbidden in (
            "npm publish",
            "gh release",
            "git tag",
            "git push",
        ):
            self.assertNotIn(forbidden, str(canonical))

        clients = document["jobs"]["node-clients"]
        self.assertLessEqual(clients["timeout-minutes"], 40)
        self.assertEqual(
            [
                {
                    "runner": "ubuntu-24.04",
                    "asset": "linux-amd64-glibc",
                    "target": "x86_64-unknown-linux-gnu",
                    "napi_platform": "linux-x64-gnu",
                },
                {
                    "runner": "ubuntu-24.04-arm",
                    "asset": "linux-arm64-glibc",
                    "target": "aarch64-unknown-linux-gnu",
                    "napi_platform": "linux-arm64-gnu",
                },
            ],
            clients["strategy"]["matrix"]["include"],
        )
        self.assertEqual("Checkout prepared branch", clients["steps"][0]["name"])
        minimum_node = next(
            step for step in clients["steps"]
            if step.get("name") == "Setup minimum Node runtime"
        )
        build_node = next(
            step for step in clients["steps"] if step.get("name") == "Setup Node"
        )
        self.assertEqual(minimum_node["with"]["node-version"], "24.11.0")
        self.assertFalse(minimum_node["with"]["package-manager-cache"])
        self.assertEqual(build_node["with"]["node-version"], "24.21.0")
        retain_minimum = next(
            step["run"] for step in clients["steps"]
            if step.get("name") == "Retain minimum Node runtime for package smokes"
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
            "Build, package, and smoke Linux Node clients",
        )
        for earlier, later in pairwise(ordered_steps):
            self.assertLess(step_names.index(earlier), step_names.index(later))
        setup_go = next(
            step
            for step in clients["steps"]
            if step.get("name") == "Install Go for the AWS-LC-FIPS source build"
        )
        self.assertEqual(setup_go["uses"], SETUP_GO_ACTION)
        self.assertEqual(
            {"go-version": "1.27.2", "cache": False}, setup_go["with"]
        )
        self.assertFalse(
            any("upload-artifact@" in str(step) for step in clients["steps"])
        )
        install = next(
            step["run"]
            for step in clients["steps"]
            if step.get("name") == "Install exact Zig toolchain"
        )
        self.assertIn("--require-hashes --only-binary=:all:", install)
        self.assertIn("release/requirements/maturin-1.9.6.txt", install)
        self.assertIn('-m ziglang version)" = 0.12.1', install)

        build = next(
            step["run"]
            for step in clients["steps"]
            if step.get("name") == "Build, package, and smoke Linux Node clients"
        )
        self.assertIn("clients=(discovery evidence)", build)
        self.assertNotIn("registry-relay", build)
        self.assertIn('for client in "${clients[@]}"', build)
        self.assertIn('messaging-in-release "${CLIENT_VERSION}"', build)
        self.assertIn("clients+=(messaging)", build)
        self.assertIn('scheduling-client-in-release "${CLIENT_VERSION}"', build)
        self.assertIn("clients+=(scheduling)", build)
        self.assertIn('coordinator-client-in-release "${CLIENT_VERSION}"', build)
        self.assertIn("clients+=(coordinator)", build)
        helper_call = "release/scripts/build-linux-node-client"
        self.assertIn(helper_call, build)
        for argument in (
            '--client "${client}"',
            '--target "${{ matrix.target }}"',
            '--napi-platform "${{ matrix.napi_platform }}"',
            '--zig-python "${RUNNER_TEMP}/maturin/bin/python"',
        ):
            self.assertIn(argument, build)
        self.assertLess(
            build.index('(cd "${client_dir}" && npm ci)'),
            build.index(helper_call),
        )
        self.assertIn("node-root-${client}", build)
        self.assertIn(
            "LICENSE README.md client.js client.d.ts index.js index.d.ts package.json",
            build,
        )
        self.assertIn("-maxdepth 1 -name '*.node'", build)
        self.assertIn(
            "node_modules/@registrystack/${client}-client-${{ matrix.napi_platform }}/${client}-client.${{ matrix.napi_platform }}.node",
            build,
        )
        host_smoke = 'node "smoke-${client}-client-package.js"'
        docker_smoke = "docker run --rm --network none"
        self.assertLess(build.index(host_smoke), build.index(docker_smoke))
        self.assertIn("node smoke-registry-client-package.js", build)
        self.assertIn("node smoke-registry-client-package.mjs", build)
        for script in (
            "smoke-registry-client-package.js",
            "smoke-registry-client-package.mjs",
            '"smoke-${client}-client-package.js"',
        ):
            minimum_smoke = f'"${{MINIMUM_NODE_BIN}}" {script}'
            self.assertIn(minimum_smoke, build)
            container_smoke = re.search(
                r'"\$\{NODE_RUNTIME_SMOKE_IMAGE\}" \\\n\s+node ' + re.escape(script),
                build,
            )
            self.assertIsNotNone(container_smoke)
            self.assertLess(build.index(minimum_smoke), container_smoke.start())
        self.assertIn('"${NODE_RUNTIME_SMOKE_IMAGE}"', build)
        self.assertRegex(
            clients["env"]["NODE_RUNTIME_SMOKE_IMAGE"],
            r"^registry\.access\.redhat\.com/ubi8/nodejs-24-minimal:1-[0-9]+@sha256:[0-9a-f]{64}$",
        )
        candidate = yaml.safe_load(
            (ROOT / ".github/workflows/release-candidate.yml").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(
            clients["env"]["NODE_RUNTIME_SMOKE_IMAGE"],
            candidate["jobs"]["clients"]["env"]["NODE_RUNTIME_SMOKE_IMAGE"],
        )
        for forbidden in (
            "--use-napi-cross",
            "upload-artifact@",
            "npm publish",
            "gh release",
            "git tag",
            "git push",
        ):
            self.assertNotIn(forbidden, str(clients))

    def test_rehearsal_modes_require_exactly_one_identity_shape(self) -> None:
        document = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
        step = document["jobs"]["validate"]["steps"][0]
        common = {
            **os.environ,
            "GITHUB_REF": "refs/heads/review/advisory-evidence",
            "REHEARSAL_UNIT": "stack",
        }
        cases = (
            ("false", "beta-55", "stack", 0),
            ("false", "", "stack", 2),
            ("true", "", "stack", 0),
            ("true", "beta-55", "stack", 2),
            ("true", "", "discovery", 2),
            ("invalid", "", "stack", 2),
        )
        for advisory, release_id, unit, expected in cases:
            with self.subTest(advisory=advisory, release_id=release_id, unit=unit):
                result = subprocess.run(
                    ["bash", "-c", step["run"]],
                    env={
                        **common,
                        "REHEARSAL_ADVISORY_EVIDENCE": advisory,
                        "REHEARSAL_RELEASE_ID": release_id,
                        "REHEARSAL_UNIT": unit,
                    },
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(expected, result.returncode, result.stderr)

    def test_script_exercises_future_tag_source_archive_and_dev_base_in_order(
        self,
    ) -> None:
        text = SCRIPT.read_text(encoding="utf-8")
        ordered = (
            "git ls-remote --exit-code --tags origin",
            "registry-release prepare",
            "registry-release validate-current",
            "registry-release validate-docsets",
            "check-release-source-model.sh",
            "npm run check:archive-lock",
            "npm run build:archive",
            "npm run archive:snapshot",
            "npm run build:dev",
            "npm run check:production:built",
            "npm run check:archives",
            'final_status="$(git status --short)"',
        )
        positions = [text.index(marker) for marker in ordered]
        self.assertEqual(sorted(positions), positions)
        for forbidden in (
            "git tag -a",
            "git push",
            "gh release",
            "release.yml",
            "crane copy",
        ):
            self.assertNotIn(forbidden, text)

    def test_advisory_artifact_docs_renew_from_an_independent_revision(self) -> None:
        operations = (ROOT / "release/OPERATIONS.md").read_text(encoding="utf-8")
        blocks = operations.split("```")
        dispatch = next(
            block for block in blocks if "-f advisory_evidence=true" in block
        )
        preparation = next(
            block for block in blocks if 'gh run download "${rehearsal_run}"' in block
        )
        write = next(
            block
            for block in blocks
            if "renew-advisory-baselines" in block and "--write" in block
        )
        renewal_arguments = (
            'release/scripts/registry-release renew-advisory-baselines',
            '--version "${version}"',
            '--evidence-dir "${artifact_dir}"',
            '--source-revision "${source_revision}"',
        )
        self.assertIn('gh workflow run release-rehearsal.yml', dispatch)
        self.assertIn('--ref "${evidence_branch}"', dispatch)
        self.assertIn('-f version="${version}"', dispatch)
        self.assertIn('-f request_id="${evidence_request_id}"', dispatch)
        self.assertNotIn("release_id", dispatch)
        self.assertIn('gh run view "${rehearsal_run}"', preparation)
        self.assertIn("--json headSha", preparation)
        self.assertNotIn("collection.json", preparation)
        self.assertNotIn("--write", preparation)
        self.assertNotIn("--reviewed-at", preparation)
        self.assertNotIn("--reviewed-at", write)
        self.assertLess(
            preparation.index('source_revision="$('),
            preparation.index("renew-advisory-baselines"),
        )
        for argument in renewal_arguments:
            self.assertIn(argument, preparation)
            self.assertIn(argument, write)
        self.assertIn(
            "python3 -m unittest release/scripts/test_check_advisory_baselines.py",
            write,
        )
        self.assertLess(operations.index(preparation), operations.index(write))

    def test_docs_ci_replaces_root_build_with_dev_base_build(self) -> None:
        package = json.loads(
            (ROOT / "docs/site/package.json").read_text(encoding="utf-8")
        )
        scripts = package["scripts"]
        self.assertIn("DOCS_BASE=/dev/", scripts["build:dev"])
        self.assertIn("--outDir dist/dev", scripts["build:dev"])
        self.assertIn("DOCS_PUBLIC_BASE=/dev/", scripts["check:production:built"])
        self.assertIn("check:links:current", scripts["check:production:built"])
        self.assertEqual(
            "npm run check:source && npm run build:dev && npm run check:production:built",
            scripts["check:production"],
        )
        ci = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        docs_job = ci.split("\n  docs:\n", 1)[1].split("\n  docs-required:\n", 1)[0]
        self.assertIn("run: npm run check:production", docs_job)
        self.assertNotIn("run: npm run check\n", docs_job)


if __name__ == "__main__":
    unittest.main()
