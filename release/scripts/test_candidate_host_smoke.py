"""Contract checks for the release-profile Compose proof."""

from argparse import Namespace
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "release/scripts"))

import candidate_host_inputs as inputs
WORKFLOW = ROOT / ".github/workflows/release-candidate.yml"
RECIPE = ROOT / "deploy/examples/business-registration"
OVERLAY = ROOT / "release/scripts/candidate-host.compose.yaml"
DRIVER = ROOT / "release/scripts/candidate-host-smoke.sh"
DIGEST = "sha256:" + "1" * 64


def candidate_ref(image):
    return f"ghcr.io/registrystack/{image}-candidate@{DIGEST}"


class CandidateHostSmokeTest(unittest.TestCase):
    def test_exact_host_candidates_and_asset_names(self):
        manifest = {
            "release": {"version": "0.52.0"},
            "images": [
                {"name": name, "digest": DIGEST, "candidate_ref": candidate_ref(name)}
                for name in ("breg", "registry-session", "coordinator")
            ],
        }
        paths, refs = inputs.host_inputs(manifest)
        self.assertEqual(set(refs), {"breg", "registry-session"})
        self.assertEqual(refs["registry-session"], candidate_ref("registry-session"))
        self.assertEqual(
            paths,
            {
                "rstack": "rstack-v0.52.0-linux-amd64",
                "breg": "breg-v0.52.0-linux-amd64",
                "bregctl": "bregctl-v0.52.0-linux-amd64",
                "registry-session": "registry-session-v0.52.0-linux-amd64",
                "client.tgz": "registrystack-client-0.52.0.tgz",
            },
        )
        with self.assertRaisesRegex(inputs.CandidateError, "registry-session"):
            inputs.host_inputs({**manifest, "images": manifest["images"][:1]})

    def test_image_selection_refuses_mutable_public_or_placeholder_refs(self):
        manifest = {
            "release": {"version": "0.52.0"},
            "images": [
                {"name": name, "digest": DIGEST, "candidate_ref": candidate_ref(name)}
                for name in ("breg", "registry-session")
            ],
        }
        session = manifest["images"][1]
        for ref in (
            "ghcr.io/registrystack/registry-session-candidate:v0.52.0",
            "ghcr.io/registrystack/registry-session@" + DIGEST,
        ):
            with self.subTest(ref=ref):
                session["candidate_ref"] = ref
                with self.assertRaisesRegex(inputs.CandidateError, "real private digest"):
                    inputs.host_inputs(manifest)
        session["digest"] = "sha256:" + "0" * 64
        session["candidate_ref"] = "ghcr.io/registrystack/registry-session-candidate@" + session["digest"]
        with self.assertRaisesRegex(inputs.CandidateError, "real private digest"):
            inputs.host_inputs(manifest)

    def test_current_run_verification_rejects_external_context_before_gh(self):
        source = "2" * 40
        args = Namespace(source_sha=source, run_id=1, run_attempt=1, current_run=True)
        with mock.patch.dict(os.environ, {}, clear=True), \
             mock.patch.object(inputs.subprocess, "check_output", return_value=source) as output, \
             mock.patch.object(inputs.subprocess, "run"):
            with self.assertRaisesRegex(inputs.CandidateError, "same protected"):
                inputs.verify_and_stage(args)
        output.assert_called_once()

    def test_bundle_digest_is_verified_before_extraction(self):
        source = "2" * 40
        with tempfile.TemporaryDirectory() as work:
            scratch = Path(work)
            args = Namespace(
                source_sha=source, run_id=1, run_attempt=1, current_run=False,
                manifest=scratch / "manifest.json", bundle=scratch / "bundle.tar.gz",
                output=scratch / "output", version="0.52.0", release_id="beta",
            )
            args.manifest.write_text("{}")
            args.bundle.write_bytes(b"other bytes")
            sealed = {"bundle": {"name": args.bundle.name, "sha256": "1" * 64, "size": 12}}
            with (
                mock.patch.object(inputs.subprocess, "check_output", side_effect=[source, "{}"]),
                mock.patch.object(inputs.subprocess, "run") as run,
                mock.patch.object(inputs, "workflow_run_from_json"),
                mock.patch.object(inputs, "validate_candidate_manifest", return_value=sealed),
                mock.patch.object(inputs, "extract_candidate_bundle") as extract,
            ):
                with self.assertRaisesRegex(inputs.CandidateError, "sealed name, digest, or size"):
                    inputs.verify_and_stage(args)
            extract.assert_not_called()
            self.assertFalse(args.output.exists())
            for call in run.call_args_list[1:]:
                self.assertIn("--deny-self-hosted-runners", call.args[0])
                self.assertIn("--signer-digest", call.args[0])
                self.assertIn("--source-digest", call.args[0])
            self.assertEqual(len(run.call_args_list), 3)

    def test_staged_bytes_reject_substitution(self):
        with tempfile.TemporaryDirectory() as work:
            scratch = Path(work)
            asset = scratch / "file"
            asset.write_bytes(b"candidate")
            expected = inputs.sha256_file(asset)
            inputs.require_digest_match(asset, expected)
            asset.write_bytes(b"other")
            with self.assertRaisesRegex(inputs.CandidateError, "sha256 mismatch"):
                inputs.require_digest_match(asset, expected)

    @unittest.skipUnless(shutil.which("docker"), "Compose v2 is required")
    def test_merged_recipe_has_only_digest_images_and_one_read_only_admin_mount(self):
        with tempfile.TemporaryDirectory() as work:
            for area in ("admin", "rehearsal"):
                with self.subTest(area=area):
                    admin_dir = str(Path(work) / "breg" / area)
                    result = subprocess.run(
                        ["docker", "compose", "--env-file", "/dev/null", "--profile", "setup",
                         "--file", str(RECIPE / "compose.yaml"), "--file", str(OVERLAY),
                         "config", "--format", "json"],
                        check=True,
                        capture_output=True,
                        text=True,
                        env={
                            **os.environ,
                            "REFERENCE_CONFIG": work,
                            "REFERENCE_ARTIFACTS": work,
                            "REFERENCE_SESSION_DIGEST": DIGEST,
                            "REFERENCE_HOST": work,
                            "BUSINESS_BUNDLE": work,
                            "BUSINESS_BUNDLE_SHA256": "1" * 64,
                            "CANDIDATE_BREG_IMAGE": candidate_ref("breg"),
                            "CANDIDATE_SESSION_IMAGE": candidate_ref("registry-session"),
                            "CANDIDATE_BREG_ADMIN_DIR": admin_dir,
                        },
                    )
                    services = json.loads(result.stdout)["services"]
                    for name, service in services.items():
                        self.assertRegex(service["image"], r"@sha256:[0-9a-f]{64}$", name)
                        self.assertNotIn("build", service, name)
                    self.assertEqual(services["session"]["image"], candidate_ref("registry-session"))
                    self.assertEqual(services["breg"]["image"], candidate_ref("breg"))
                    self.assertEqual(services["breg-admin"]["image"], candidate_ref("breg"))
                    for name in ("session", "breg", "breg-admin"):
                        self.assertTrue(all("/opt/native" not in v["target"]
                                            for v in services[name]["volumes"]), name)
                    self.assertIn("/opt/native/registry-session",
                                  [v["target"] for v in services["gateway-check"]["volumes"]])
                    for name, source in (
                        ("breg-admin", admin_dir),
                        ("breg", str(Path(work) / "breg" / "runtime")),
                    ):
                        mounts = [v for v in services[name]["volumes"] if v["target"] == "/run/breg"]
                        self.assertEqual(len(mounts), 1)
                        self.assertEqual(mounts[0]["source"], source)
                        self.assertIs(mounts[0]["read_only"], True)

    def test_driver_selects_rehearsal_mount_without_cli_override(self):
        driver = DRIVER.read_text()
        self.assertIn('export CANDIDATE_BREG_ADMIN_DIR="$REFERENCE_CONFIG/breg/admin"', driver)
        self.assertIn('CANDIDATE_BREG_ADMIN_DIR="$REFERENCE_CONFIG/breg/rehearsal"', driver)
        self.assertNotRegex(driver, r'--volume[^\n]*:/run/breg:ro')

    def test_driver_gates_first_smoke_on_bounded_serving_probes(self):
        driver = DRIVER.read_text()
        wait = driver.index("wait_for_serving || refuse")
        self.assertLess(driver.index('cmp "$REFERENCE_CONFIG/gateway/envoy.json"'), wait)
        self.assertLess(wait, driver.index('bash "$recipe/tests/smoke.sh"'))
        self.assertIn("SECONDS + 45", driver)
        self.assertIn("SECONDS < deadline", driver)
        self.assertIn("--max-time 2", driver)
        self.assertIn("timeout --kill-after=1s 4s", driver)
        for endpoint in ("/session/me", "/apply/", "8100/ready", "8200/", "8300/functions/register-business"):
            self.assertIn(endpoint, driver)

    def test_driver_uses_locked_playwright_and_explicit_dependency_opt_in(self):
        driver = DRIVER.read_text()
        self.assertIn('[[ $# == 3 && $3 == --with-deps ]]', driver)
        self.assertIn("chromium_options+=(--with-deps)", driver)
        install = driver.index('npm --prefix "$dependencies" ci --ignore-scripts')
        chromium = driver.index('playwright-core/cli.js" install "${chromium_options[@]}" chromium')
        self.assertLess(install, chromium)

    def test_workflow_is_same_run_and_read_only(self):
        jobs = yaml.safe_load(WORKFLOW.read_text())["jobs"]
        job = jobs["reference-host"]
        self.assertEqual(set(job["needs"]), {"validate", "attest"})
        self.assertEqual(job["permissions"], {
            "actions": "read", "attestations": "read",
            "contents": "read", "packages": "read",
        })
        self.assertNotIn("environment", job)
        self.assertIn("outputs.unit == 'stack'", job["if"])
        self.assertIn("' registry-session '", job["if"])
        steps = job["steps"]
        self.assertEqual(steps[0]["with"]["persist-credentials"], False)
        self.assertEqual(steps[1]["with"]["name"],
                         "registry-stack-release-candidate-${{ github.run_id }}-${{ github.run_attempt }}")
        verify = next(i for i, step in enumerate(steps) if "candidate_host_inputs.py verify" in step.get("run", ""))
        pull = next(i for i, step in enumerate(steps) if "docker login" in step.get("run", ""))
        run = next(i for i, step in enumerate(steps) if "candidate-host-smoke.sh" in step.get("run", ""))
        self.assertLess(verify, pull)
        self.assertLess(pull, run)
        self.assertNotIn("env", steps[run])
        self.assertIn('"${RUNNER_TEMP}/candidate-host-receipt.json" --with-deps',
                      steps[run]["run"])
        self.assertIn("docker logout", steps[pull]["run"])
        self.assertIn("docker pull --platform linux/amd64", steps[pull]["run"])
        self.assertEqual(steps[-1]["with"]["path"], "${{ runner.temp }}/candidate-host-receipt.json")
