"""Contract checks for the release-profile Compose proof."""

from argparse import Namespace
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from unittest import TestCase, mock, skipUnless

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "release/scripts"))

import candidate_host_inputs as inputs
WORKFLOW = ROOT / ".github/workflows/release-candidate.yml"
RECIPE = ROOT / "deploy/examples/business-registration"
OVERLAY = ROOT / "release/scripts/candidate-host.compose.yaml"
DRIVER = ROOT / "release/scripts/candidate-host-smoke.sh"
RUNNER = RECIPE / "tests/run-reference.sh"
CASEWORK_OVERLAY = ROOT / "release/scripts/candidate-host-casework.compose.yaml"
WORKFLOW_OVERLAY = ROOT / "release/scripts/candidate-host-workflow.compose.yaml"
WORKFLOW_RUNNER = RECIPE / "tests/run-reviewed-notice.sh"
WORKFLOW_IMAGES = ("breg", "registry-session", "casework", "coordinator", "messaging")
DIGEST = "sha256:" + "1" * 64


def candidate_ref(image):
    return f"ghcr.io/registrystack/{image}-candidate@{DIGEST}"


class CandidateHostSmokeTest(TestCase):
    def test_exact_host_candidates_and_asset_names(self):
        manifest = {
            "release": {"version": "0.52.0"},
            "images": [
                {"name": name, "digest": DIGEST, "candidate_ref": candidate_ref(name)}
                for name in ("breg", "registry-session", "casework", "coordinator")
            ],
        }
        paths, refs = inputs.host_inputs(manifest, "breg")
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
        casework_paths, casework_refs = inputs.host_inputs(manifest, "casework")
        self.assertEqual(casework_refs, {**refs, "casework": candidate_ref("casework")})
        self.assertEqual(casework_paths, {
            **paths,
            "casework": "casework-v0.52.0-linux-amd64",
            "caseworkctl": "caseworkctl-v0.52.0-linux-amd64",
        })
        self.assertIn("products/casework/examples/standalone-decision/casework.yaml",
                      inputs.SOURCE_PATHS)
        for profile, missing in (("breg", "registry-session"), ("casework", "casework")):
            with self.subTest(profile=profile), self.assertRaisesRegex(inputs.CandidateError, missing):
                inputs.host_inputs({**manifest, "images": [
                    image for image in manifest["images"] if image["name"] != missing
                ]}, profile)
        with self.assertRaisesRegex(inputs.CandidateError, "profile"):
            inputs.host_inputs(manifest, "coordinator")

    def test_workflow_profile_stages_every_product_and_no_browser_client(self):
        manifest = {
            "release": {"version": "0.52.0"},
            "images": [
                {"name": name, "digest": DIGEST, "candidate_ref": candidate_ref(name)}
                for name in WORKFLOW_IMAGES
            ],
        }
        paths, refs = inputs.host_inputs(manifest, "workflow")
        self.assertEqual(refs, {name: candidate_ref(name) for name in WORKFLOW_IMAGES})
        self.assertEqual(paths, {
            name: f"{name}-v0.52.0-linux-amd64"
            for name in ("rstack", "breg", "bregctl", "registry-session", "casework", "caseworkctl",
                         "coordinator", "coordinatorctl", "messaging", "messagingctl")
        })
        for path in ("products/coordinator/examples/reviewed-notice",
                     "products/coordinator/examples/reviewed-notice-service",
                     "release/scripts/candidate-host-workflow.compose.yaml"):
            self.assertIn(path, inputs.SOURCE_PATHS)
        for missing in ("coordinator", "messaging"):
            with self.subTest(missing=missing), self.assertRaisesRegex(inputs.CandidateError, missing):
                inputs.host_inputs({**manifest, "images": [
                    image for image in manifest["images"] if image["name"] != missing
                ]}, "workflow")

    def test_image_selection_refuses_mutable_public_or_placeholder_refs(self):
        for name in ("breg", "registry-session", "casework"):
            for digest, ref in (
                (DIGEST, f"ghcr.io/registrystack/{name}-candidate:v0.52.0"),
                (DIGEST, f"ghcr.io/registrystack/{name}@{DIGEST}"),
                ("sha256:" + "0" * 64, f"ghcr.io/registrystack/{name}-candidate@sha256:" + "0" * 64),
            ):
                with self.subTest(image=name, reference=ref):
                    manifest = {
                        "release": {"version": "0.52.0"},
                        "images": [
                            {"name": image, "digest": DIGEST, "candidate_ref": candidate_ref(image)}
                            if image != name else {"name": name, "digest": digest, "candidate_ref": ref}
                            for image in ("breg", "registry-session", "casework")
                        ],
                    }
                    with self.assertRaisesRegex(inputs.CandidateError, "real private digest"):
                        inputs.host_inputs(manifest, "casework")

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
                output=scratch / "output", version="0.52.0", release_id="beta", profile="casework",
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

    @skipUnless(shutil.which("docker"), "Compose v2 is required")
    def test_merged_recipe_has_only_digest_images_and_one_read_only_admin_mount(self):
        with tempfile.TemporaryDirectory() as work:
            for profile in ("breg", "casework"):
                for area in ("admin", "rehearsal"):
                    with self.subTest(profile=profile, area=area):
                        admin_dir = str(Path(work) / "breg" / area)
                        files = [RECIPE / "compose.yaml"]
                        if profile == "casework":
                            files.append(RECIPE / "casework/compose.yaml")
                        files.append(OVERLAY)
                        if profile == "casework":
                            files.append(CASEWORK_OVERLAY)
                        result = subprocess.run(
                            ["docker", "compose", "--env-file", "/dev/null", "--profile", "setup",
                             *[item for path in files for item in ("--file", str(path))],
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
                                "REFERENCE_HOST_CLIENT": work,
                                "BUSINESS_BUNDLE": work,
                                "BUSINESS_BUNDLE_SHA256": "1" * 64,
                                "CANDIDATE_BREG_IMAGE": candidate_ref("breg"),
                                "CANDIDATE_SESSION_IMAGE": candidate_ref("registry-session"),
                                "CANDIDATE_CASEWORK_IMAGE": candidate_ref("casework"),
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
                        host = [v for v in services["application"]["volumes"] if v["target"] == "/app"]
                        self.assertEqual([(v["source"], v["read_only"]) for v in host], [(work, True)])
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

                        self.assertEqual("casework" in services, profile == "casework")
                        if profile == "casework":
                            for name, tool, mount_area in (
                                ("casework", "casework", "runtime"),
                                ("casework-admin", "caseworkctl", "admin"),
                            ):
                                service = services[name]
                                self.assertEqual(service["image"], candidate_ref("casework"))
                                self.assertEqual(service["entrypoint"], [f"/usr/local/bin/{tool}"])
                                self.assertTrue(all("/opt/native" not in v["target"]
                                                    for v in service["volumes"]), name)
                                mounts = [v for v in service["volumes"] if v["target"] == "/run/casework"]
                                self.assertEqual([(v["source"], v["read_only"]) for v in mounts],
                                                 [(f"{work}/casework/{mount_area}", True)])
                            self.assertEqual([name for name, service in services.items()
                                              if service.get("ports")], ["edge"])
                            for name in ("session", "gateway-check"):
                                mounts = [v for v in services[name]["volumes"]
                                          if v["target"] == "/run/reference/session.yaml"]
                                self.assertEqual([(v["source"], v["read_only"]) for v in mounts],
                                                 [(f"{work}/session.yaml", True)])
                            self.assertEqual(services["casework-seed"]["profiles"], ["setup"])

    @skipUnless(shutil.which("docker"), "Compose v2 is required")
    def test_workflow_model_serves_every_product_from_its_candidate_image(self):
        with tempfile.TemporaryDirectory() as work:
            files = (RECIPE / "compose.yaml", OVERLAY, RECIPE / "casework/compose.yaml", CASEWORK_OVERLAY,
                     RECIPE / "reviewed-notice/compose.yaml", WORKFLOW_OVERLAY)
            result = subprocess.run(
                ["docker", "compose", "--env-file", "/dev/null", "--profile", "setup",
                 *[item for path in files for item in ("--file", str(path))], "config", "--format", "json"],
                check=True, capture_output=True, text=True,
                env={
                    **os.environ,
                    "REFERENCE_CONFIG": work, "REFERENCE_ARTIFACTS": work, "REFERENCE_SESSION_DIGEST": DIGEST,
                    "REFERENCE_HOST": "/nonexistent/unused", "REFERENCE_HOST_CLIENT": "/nonexistent/unused",
                    "BUSINESS_BUNDLE": "/nonexistent/unused", "BUSINESS_BUNDLE_SHA256": "unused",
                    "CANDIDATE_BREG_IMAGE": candidate_ref("breg"),
                    "CANDIDATE_SESSION_IMAGE": candidate_ref("registry-session"),
                    "CANDIDATE_CASEWORK_IMAGE": candidate_ref("casework"),
                    "CANDIDATE_COORDINATOR_IMAGE": candidate_ref("coordinator"),
                    "CANDIDATE_MESSAGING_IMAGE": candidate_ref("messaging"),
                    "CANDIDATE_BREG_ADMIN_DIR": f"{work}/breg/admin",
                },
            )
            services = json.loads(result.stdout)["services"]
            self.assertNotIn("application", services)
            for name, service in services.items():
                self.assertRegex(service["image"], r"@sha256:[0-9a-f]{64}$", name)
                self.assertNotIn("build", service, name)
            self.assertEqual([name for name, service in services.items() if service.get("ports")], ["edge"])
            for product, tool in (("coordinator", "coordinatorctl"), ("messaging", "messagingctl")):
                for name, binary, area in ((product, product, "runtime"), (f"{product}-admin", tool, "admin")):
                    service = services[name]
                    self.assertEqual(service["image"], candidate_ref(product), name)
                    self.assertEqual(service["entrypoint"], [f"/usr/local/bin/{binary}"], name)
                    self.assertTrue(all("/opt/native" not in v["target"] for v in service["volumes"]), name)
                    mounts = [v for v in service["volumes"] if v["target"] == f"/run/{product}"]
                    self.assertEqual([(v["source"], v["read_only"]) for v in mounts],
                                     [(f"{work}/{product}/{area}", True)], name)

    def test_driver_routes_the_workflow_profile_to_its_own_runner(self):
        driver = DRIVER.read_text()
        self.assertIn("tests/run-reviewed-notice.sh\" --candidate \"$@\"", driver)
        self.assertIn(".profile", driver)
        runner = WORKFLOW_RUNNER.read_text()
        self.assertIn('[[ "$(jq -er .profile "$binding")" == workflow ]]', runner)
        self.assertIn('CANDIDATE_BREG_ADMIN_DIR="$REFERENCE_CONFIG/breg/rehearsal"', runner)
        self.assertIn('run+=(--pull never)', runner)
        self.assertIn("image_id \"$name\" \"$ref\"", runner)

    def test_driver_selects_rehearsal_mount_without_cli_override(self):
        driver = RUNNER.read_text()
        self.assertIn('export CANDIDATE_BREG_ADMIN_DIR="$REFERENCE_CONFIG/breg/admin"', driver)
        self.assertIn('CANDIDATE_BREG_ADMIN_DIR="$REFERENCE_CONFIG/breg/rehearsal"', driver)
        self.assertIn('rehearse_command=("${run[@]}")', driver)

    def test_driver_gates_first_smoke_on_bounded_serving_probes(self):
        driver = RUNNER.read_text()
        wait = driver.index("wait_for_serving || refuse")
        self.assertLess(driver.index('cmp "$REFERENCE_CONFIG/gateway/envoy.json"'), wait)
        self.assertLess(wait, driver.index('bash "$recipe/tests/smoke.sh"'))
        self.assertIn("SECONDS + 45", driver)
        self.assertIn("SECONDS < deadline", driver)
        self.assertIn("--max-time 2", driver)
        self.assertIn("timeout --kill-after=1s 4s", driver)
        for endpoint in ("/session/me", "/apply/", "8100/ready", "8200/", "8300/functions/register-business", "8500/ready"):
            self.assertIn(endpoint, driver)

    def test_driver_uses_locked_playwright_and_explicit_dependency_opt_in(self):
        driver = RUNNER.read_text()
        self.assertIn('[[ $# == 4 && $4 == --with-deps ]]', driver)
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
        self.assertEqual(job["strategy"], {
            "fail-fast": False, "matrix": {"profile": ["breg", "casework", "workflow"]},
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
        self.assertEqual(steps[verify]["env"]["REFERENCE_PROFILE"], "${{ matrix.profile }}")
        self.assertIn('--profile "${REFERENCE_PROFILE}"', steps[verify]["run"])
        self.assertIn('--run-id "${GITHUB_RUN_ID}" --run-attempt "${GITHUB_RUN_ATTEMPT}"',
                      steps[verify]["run"])
        self.assertIn("docker logout", steps[pull]["run"])
        self.assertIn("docker pull --platform linux/amd64", steps[pull]["run"])
        self.assertEqual(steps[-1]["with"]["path"], "${{ runner.temp }}/candidate-host-receipt.json")

        self.assertEqual(steps[-1]["with"]["name"],
                         "candidate-host-receipt-${{ github.run_id }}-${{ github.run_attempt }}-${{ matrix.profile }}")

    def test_candidate_uses_the_shared_runner_and_receipt_validator(self):
        self.assertIn('tests/run-reference.sh" --candidate "$@"', DRIVER.read_text())
        driver = RUNNER.read_text()
        self.assertIn('compose_files+=("$recipe/compose.local.yaml")', driver)
        self.assertIn('archive="$REFERENCE_ARTIFACTS/client.tgz"', driver)
        self.assertIn("stagePreviewClient", driver)
        self.assertIn('fixture="$recipe/tests/prepare-inputs.mjs"', driver)
        self.assertIn('bash "$recipe/tests/cleanup-preview.sh"', driver)
        self.assertIn('node "$recipe/tests/receipt.mjs" "$profile"', driver)
        self.assertIn('run+=(--pull never)', driver)
        browser = (RECIPE / "tests/browser.mjs").read_text()
        self.assertIn("'--no-deps', '--pull', 'never', 'casework-seed'", browser)

    def test_candidate_uses_the_export_and_generated_holder_client(self):
        driver = RUNNER.read_text()
        self.assertIn('export REFERENCE_HOST="$REFERENCE_HOST_CLIENT"', driver)
        self.assertNotIn('"$rstack" dev start', driver)
        install = driver.index('npm ci --prefix "$preview"')
        export = driver.index('"$rstack" dev export-preview')
        digest = driver.index('.bundleDigest', export)
        generate = driver.index('build-host-client.mjs" "$preview" "$REFERENCE_HOST_CLIENT"')
        check = driver.index('build-host-client.mjs" --check "$preview" "$REFERENCE_HOST_CLIENT"')
        serve = driver.index('"${up[@]}"', check)
        self.assertEqual([install, export, digest, generate, check, serve],
                         sorted((install, export, digest, generate, check, serve)))
