"""Contract checks for the release-profile Compose proof."""

from argparse import Namespace
from copy import deepcopy
import json
import os
from pathlib import Path
import re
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
SOURCE_RUNNER = RECIPE / "tests/run-reviewed-source.sh"
SOURCE_IMAGES = ("breg", "registry-session", "casework")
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
            inputs.host_inputs(manifest, "unknown")

    def test_coordinator_extends_only_the_breg_stage(self):
        manifest = {
            "release": {"version": "0.53.0"},
            "images": [
                {"name": name, "digest": DIGEST, "candidate_ref": candidate_ref(name)}
                for name in ("breg", "registry-session", "coordinator")
            ],
        }
        paths, refs = inputs.host_inputs(manifest, "breg")
        self.assertEqual(inputs.host_inputs(manifest, "coordinator"), (
            {**paths, "coordinatorctl": "coordinatorctl-v0.53.0-linux-amd64"},
            {**refs, "coordinator": candidate_ref("coordinator")},
        ))
        for missing in ("breg", "registry-session", "coordinator"):
            with self.subTest(missing=missing), self.assertRaisesRegex(inputs.CandidateError, missing):
                inputs.host_inputs({**manifest, "images": [
                    image for image in manifest["images"] if image["name"] != missing
                ]}, "coordinator")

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

    def test_source_profile_stages_breg_casework_and_session_and_no_browser_client(self):
        manifest = {
            "release": {"version": "0.52.0"},
            "images": [
                {"name": name, "digest": DIGEST, "candidate_ref": candidate_ref(name)}
                for name in SOURCE_IMAGES
            ],
        }
        paths, refs = inputs.host_inputs(manifest, "source")
        self.assertEqual(refs, {name: candidate_ref(name) for name in SOURCE_IMAGES})
        self.assertEqual(paths, {
            name: f"{name}-v0.52.0-linux-amd64"
            for name in ("rstack", "breg", "bregctl", "registry-session", "casework", "caseworkctl")
        })
        self.assertIn("products/breg/acceptance/reviewed-evidence-journey", inputs.SOURCE_PATHS)
        with self.assertRaisesRegex(inputs.CandidateError, "casework"):
            inputs.host_inputs({**manifest, "images": [
                image for image in manifest["images"] if image["name"] != "casework"
            ]}, "source")

    def test_staged_source_holds_every_repository_file_the_host_journeys_read(self):
        # The candidate stages only SOURCE_PATHS, so a runner, journey or
        # helper in the recipe that reads a repository file outside the recipe
        # would fail there and not in CI's full checkout. The scan reads the
        # recipe's executable sources (unit tests run from the full checkout)
        # and expands "dir/"{a,b} into each named file. The upgrade rehearsal
        # needs a full checkout and a published release, so only CI runs it.
        rehearsal = "rehearse-upgrade.sh"
        for runner in (RECIPE / "tests").glob("run-*.sh"):
            self.assertNotIn(rehearsal, runner.read_text())
        reference = re.compile(
            r'(?<![A-Za-z0-9_.-])((?:products|release|clients|crates|docs|tools)/[A-Za-z0-9_./-]*[A-Za-z0-9_-])'
            r'(/"?\{([A-Za-z0-9_.,-]+)\})?'
        )
        found = set()
        for path in RECIPE.rglob("*"):
            if (not path.is_file() or path.suffix not in (".sh", ".mjs")
                    or path.name.endswith(".test.mjs") or "node_modules" in path.parts
                    or path.name == rehearsal):
                continue
            for match in reference.finditer(path.read_text()):
                if match.group(3):
                    found.update(f"{match.group(1)}/{name}" for name in match.group(3).split(","))
                elif (ROOT / match.group(1)).exists():
                    found.add(match.group(1))
        for path in ("products/breg/acceptance/reviewed-evidence-journey",
                     "clients/typescript/package-lock.json"):
            self.assertIn(path, found)
        self.assertNotIn("products/casework/contracts/source-pair-routes.json", inputs.SOURCE_PATHS)
        found.update(f"{inputs.RECIPE}/{path}" for path in (
            "reviewed-source/compose.yaml",
            "reviewed-source/prepare-inputs.mjs",
            "reviewed-source/session.yaml",
            "reviewed-source/casework-runtime.yaml",
            "tests/review-door-proof.mjs",
            "tests/door-probe.mjs",
        ))

        def staged(path):
            return any(path == root or path.startswith(root + "/") for root in inputs.SOURCE_PATHS)

        for path in sorted(found):
            with self.subTest(path=path):
                self.assertTrue((ROOT / path).exists())
                # A directory the runners read only named files from, such as
                # the TypeScript client's package files, is staged in part.
                self.assertTrue(staged(path) or (ROOT / path).is_dir() and any(
                    root.startswith(path + "/") for root in inputs.SOURCE_PATHS))

    def test_image_selection_refuses_mutable_public_or_placeholder_refs(self):
        for name in ("breg", "registry-session", "casework", "coordinator"):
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
                            for image in ("breg", "registry-session", "casework", "coordinator")
                        ],
                    }
                    with self.assertRaisesRegex(inputs.CandidateError, "real private digest"):
                        inputs.host_inputs(manifest, "coordinator" if name == "coordinator" else "casework")

    def test_coordinator_tool_requires_amd64_elf_and_the_release_glibc_floor(self):
        with tempfile.TemporaryDirectory() as work:
            tool = Path(work) / "coordinatorctl"
            ident = b"\x7fELF\x02\x01\x01" + bytes(9)
            amd64 = b"\x03\x00\x3e\x00"
            arm64 = b"\x03\x00\xb7\x00"
            with mock.patch.object(inputs.subprocess, "run") as run:
                for header in (ident + arm64, ident[:4] + b"\x01" + ident[5:] + amd64, b"wrong"):
                    tool.write_bytes(header)
                    with self.assertRaisesRegex(inputs.CandidateError, "Linux amd64"):
                        inputs.check_coordinator_tool_abi(tool)
                run.assert_not_called()
                tool.write_bytes(ident + amd64)
                inputs.check_coordinator_tool_abi(tool)
                self.assertEqual(run.call_args.args[0], [
                    str(ROOT / "release/scripts/check-glibc-floor.sh"), str(tool),
                ])
                self.assertTrue(run.call_args.kwargs["check"])
                self.assertIsNotNone(run.call_args.kwargs["timeout"])
                run.side_effect = subprocess.CalledProcessError(1, ["check-glibc-floor.sh"])
                with self.assertRaises(subprocess.CalledProcessError):
                    inputs.check_coordinator_tool_abi(tool)

    def test_coordinator_receipt_is_bounded_and_tied_to_the_sealed_stage(self):
        with tempfile.TemporaryDirectory() as work:
            stage = Path(work)
            tool = stage / "coordinatorctl"
            tool.write_bytes(b"fixture coordinatorctl")
            project = stage / "source" / RECIPE.relative_to(ROOT) / "coordinator/workflow"
            shutil.copytree(RECIPE / "coordinator/workflow", project)
            binding = {
                "profile": "coordinator",
                "release": {"version": "0.53.0", "release_id": "beta",
                            "tag": "v0.53.0", "source_sha": "2" * 40},
                "workflow": {"path": inputs.WORKFLOW_PATH, "revision": "2" * 40,
                             "run_id": 1, "run_attempt": 1},
                "manifest_sha256": "3" * 64,
                "bundle_sha256": "4" * 64,
                "images": {name: candidate_ref(name) for name in ("breg", "registry-session", "coordinator")},
                "assets": {"coordinatorctl": {
                    "asset": "coordinatorctl-v0.53.0-linux-amd64", "sha256": inputs.sha256_file(tool),
                }},
            }
            (stage / "inputs.json").write_text(json.dumps(binding))
            receipt = stage / "receipt.json"
            proof = {
                **binding,
                "package_digest": DIGEST,
                "schema_test_receipt_sha256": "6" * 64,
                "gateway_sha256": "7" * 64,
                "preview_bundle_sha256": "8" * 64,
                "browser": {"noBrowserAuthorizationHeader": True},
                "coordinator": {
                    "workflow_id": "reference-coordinator",
                    "workflow_revision": DIGEST,
                    "run_id": "34d7d1b3-edfb-4b3b-b57d-d9923ad14f6e",
                    "state": "finished",
                },
                "coordinator_runtime": {
                    "workflow": "reference-coordinator",
                    "workflowRevision": DIGEST,
                    "runId": "34d7d1b3-edfb-4b3b-b57d-d9923ad14f6e",
                    "state": "finished",
                    "outcome": "issuer-checked",
                    "output": {
                        "issuer": "https://identity.reference.test:9443",
                        "functionStatus": 200,
                        "functionMessage": "Coordinator admitted by Session.",
                    },
                    "uncertain": False,
                    "restoreReviewRequired": False,
                },
            }
            check_report = {
                **json.loads(
                    (ROOT / "products/coordinator/examples/formats/ctl-report.json").read_text()
                ),
                "workflow": "reference-coordinator",
                "workflowRevision": DIGEST,
            }
            check = self.enterContext(mock.patch.object(
                inputs.subprocess, "check_output", return_value=json.dumps(check_report),
            ))
            receipt.write_text(json.dumps(proof))
            inputs.verify_coordinator_receipt(stage, receipt)
            self.assertEqual(check.call_args.args[0], [
                str(tool), "--format", "json", "check", str(project),
            ])
            self.assertEqual(check.call_args.kwargs["env"], {"LC_ALL": "C"})
            unowned = {"severity": "warning", "code": "coordinator.follow-up.stopped-unowned"}
            check.return_value = json.dumps({
                **check_report, "outcome": "valid-with-warnings", "diagnostics": [unowned],
            })
            inputs.verify_coordinator_receipt(stage, receipt)
            for outcome, diagnostics in (
                ("valid", None),
                ("valid", [unowned]),
                ("valid-with-warnings", []),
                ("valid-with-warnings", ["coordinator.follow-up.stopped-unowned"]),
                ("valid-with-warnings", [{**unowned, "severity": "error"}]),
                ("valid-with-warnings", [unowned, {**unowned, "code": "coordinator.project.unread-directory"}]),
            ):
                with self.subTest(outcome=outcome, diagnostics=diagnostics):
                    check.return_value = json.dumps({
                        **check_report, "outcome": outcome, "diagnostics": diagnostics,
                    })
                    with self.assertRaisesRegex(inputs.CandidateError, "valid reference workflow"):
                        inputs.verify_coordinator_receipt(stage, receipt)
            check.return_value = json.dumps(check_report)
            for path, replacement in (
                (("profile",), "breg"),
                (("release", "source_sha"), "9" * 40),
                (("release", "version"), "0.52.0"),
                (("workflow", "run_attempt"), 2),
                (("workflow", "run_id"), True),
                (("manifest_sha256",), "9" * 64),
                (("bundle_sha256",), "9" * 64),
                (("images", "coordinator"), candidate_ref("casework")),
                (("images", "registry-session"), candidate_ref("casework")),
                (("assets", "coordinatorctl"), {"asset": "coordinatorctl-v0.52.0-linux-amd64"}),
                (("gateway_sha256",), "missing"),
                (("browser", "noBrowserAuthorizationHeader"), False),
                (("coordinator", "workflow_id"), "a" * 65),
                (("coordinator", "workflow_revision"), "mutable"),
                (("coordinator", "run_id"), "not-a-uuid"),
                (("coordinator", "state"), "running"),
                (("coordinator_runtime", "runId"), "51289567-e3f1-4746-abc9-56655cd1dc04"),
                (("coordinator_runtime", "state"), "running"),
                (("coordinator_runtime", "outcome"), "different-outcome"),
                (("coordinator_runtime", "output"), {"issuer": "https://different.example"}),
                # The issuer-only output of a run whose function call was never checked.
                (("coordinator_runtime", "output"), {"issuer": "https://identity.reference.test:9443"}),
                (("coordinator_runtime", "output", "issuer"), "https://different.example"),
                (("coordinator_runtime", "output", "functionStatus"), 403),
                (("coordinator_runtime", "output", "functionStatus"), 400),
                (("coordinator_runtime", "output", "functionStatus"), 200.0),
                (("coordinator_runtime", "output", "functionStatus"), "200"),
                (("coordinator_runtime", "output", "functionMessage"), "A different answer."),
                (("coordinator_runtime", "output", "token"), "extra"),
                (("coordinator_runtime", "uncertain"), 0),
                (("coordinator_runtime", "restoreReviewRequired"), True),
            ):
                with self.subTest(path=path, replacement=replacement):
                    changed = deepcopy(proof)
                    parent = changed
                    for key in path[:-1]:
                        parent = parent[key]
                    parent[path[-1]] = replacement
                    receipt.write_text(json.dumps(changed))
                    with self.assertRaises(inputs.CandidateError):
                        inputs.verify_coordinator_receipt(stage, receipt)
            for summary_key, runtime_key, value in (
                ("workflow_id", "workflow", "other-workflow"),
                ("workflow_revision", "workflowRevision", "sha256:" + "2" * 64),
            ):
                with self.subTest(summary_key=summary_key):
                    changed = deepcopy(proof)
                    changed["coordinator"][summary_key] = value
                    changed["coordinator_runtime"][runtime_key] = value
                    receipt.write_text(json.dumps(changed))
                    with self.assertRaisesRegex(inputs.CandidateError, "expected Coordinator workflow"):
                        inputs.verify_coordinator_receipt(stage, receipt)
            for key in ("issuer", "functionStatus", "functionMessage"):
                with self.subTest(missing=key):
                    changed = deepcopy(proof)
                    del changed["coordinator_runtime"]["output"][key]
                    receipt.write_text(json.dumps(changed))
                    with self.assertRaises(inputs.CandidateError):
                        inputs.verify_coordinator_receipt(stage, receipt)
            for invalid in (
                json.dumps({**proof, "coordinator": {**proof["coordinator"], "output": "extra"}}),
                json.dumps({**proof, "coordinator_runtime": {**proof["coordinator_runtime"], "token": "unexpected"}}),
                json.dumps({**proof, "extra": "extra"}),
                json.dumps(proof)[:-1] + ', "profile": "coordinator"}',
                json.dumps(proof) + " " * (256 * 1024),
            ):
                receipt.write_text(invalid)
                with self.assertRaises(inputs.CandidateError):
                    inputs.verify_coordinator_receipt(stage, receipt)
            receipt.write_text(json.dumps(proof))
            for name, bad_report in (
                ("missing-outcome", {k: v for k, v in check_report.items() if k != "outcome"}),
                ("warnings-outcome", {**check_report, "outcome": "valid-with-warnings"}),
                ("wrong-outcome", {**check_report, "outcome": "invalid"}),
                ("legacy-status-only", {
                    k: v for k, v in {**check_report, "status": "valid"}.items() if k != "outcome"
                }),
                ("legacy-status-with-outcome", {**check_report, "status": "valid"}),
                ("wrong-status", {**check_report, "status": "domain-refusal"}),
                ("missing-status", {k: v for k, v in check_report.items() if k != "status"}),
            ):
                with self.subTest(check_report=name):
                    check.return_value = json.dumps(bad_report)
                    with self.assertRaisesRegex(
                        inputs.CandidateError, "valid reference workflow",
                    ):
                        inputs.verify_coordinator_receipt(stage, receipt)
            check.return_value = json.dumps(check_report)
            tool.write_bytes(b"different binary")
            check.reset_mock()
            with self.assertRaisesRegex(inputs.CandidateError, "sha256 mismatch"):
                inputs.verify_coordinator_receipt(stage, receipt)
            check.assert_not_called()

    def test_coordinator_receipt_expects_the_output_the_proof_requires(self):
        # The verifier and the recipe's proof name one completion: the issuer, and the
        # status and message the workflow records for coordinator-check's answer to the
        # Coordinator. The message may be empty.
        proof = (RECIPE / "coordinator/prove.mjs").read_text()
        issuer = re.search(r"^const issuer = '([^']+)'$", proof, re.M)
        output = re.search(
            r"^const expectedOutput = \{ issuer, functionStatus: (\d+), functionMessage: '([^']*)' \}$", proof, re.M,
        )
        self.assertIsNotNone(issuer)
        self.assertIsNotNone(output)
        self.assertEqual(inputs.COORDINATOR_OUTPUT, {
            "issuer": issuer.group(1),
            "functionStatus": int(output.group(1)),
            "functionMessage": output.group(2),
        })

    def test_candidate_runner_checks_the_staged_coordinator_workflow(self):
        runner = RUNNER.read_text()
        staged = runner.index('yaml="$dependencies/node_modules/yaml/dist/index.js"')
        candidate = runner[staged:runner.index("\nelse\n", staged)]
        check = ('REFERENCE_YAML_MODULE="$yaml" REFERENCE_YAML_REQUIRED=1 '
                 'node --test "$recipe/tests/coordinator.test.mjs"')
        self.assertEqual(runner.count("coordinator.test.mjs"), 1)
        self.assertIn('if [[ "$profile" == coordinator ]]; then\n    ' + check + '\n  fi', candidate)

    def test_reference_runner_packages_coordinator_workflow_positionally(self):
        logical_lines = RUNNER.read_text().replace("\\\n", " ").splitlines()
        invocations = [
            " ".join(line.split())
            for line in logical_lines
            if '"$REFERENCE_ARTIFACTS/coordinatorctl" ' in line
        ]
        self.assertEqual(invocations, [
            '"$REFERENCE_ARTIFACTS/coordinatorctl" --format json package '
            '"$recipe/coordinator/workflow" --output "$REFERENCE_CONFIG/coordinator/package" '
            '>"$scratch/coordinator-package.json"',
        ])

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

    def test_coordinator_stage_checks_the_sealed_tool_before_writing_a_binding(self):
        source = "2" * 40
        with tempfile.TemporaryDirectory() as work:
            scratch = Path(work)
            root = scratch / "bundle"
            root.mkdir()
            manifest_path = scratch / "manifest.json"
            manifest_path.write_text("{}")
            bundle = scratch / "bundle.tar.gz"
            bundle.write_bytes(b"fixture")
            manifest = {
                "release": {"version": "0.53.0", "source_sha": source},
                "workflow": {"run_id": 1, "run_attempt": 1},
                "images": [
                    {"name": name, "digest": DIGEST, "candidate_ref": candidate_ref(name)}
                    for name in ("breg", "registry-session", "coordinator")
                ],
                "bundle": {"name": bundle.name, "sha256": inputs.sha256_file(bundle),
                           "size": bundle.stat().st_size},
                "payloads": [],
            }
            paths, refs = inputs.host_inputs(manifest, "coordinator")
            for name, asset in paths.items():
                (root / asset).write_text(name)
                manifest["payloads"].append({
                    "name": asset, "sha256": inputs.sha256_file(root / asset),
                    "kind": "client-package" if name == "client.tgz" else "binary",
                })
            for valid in (False, True):
                stage = scratch / str(valid)
                args = Namespace(
                    source_sha=source, run_id=1, run_attempt=1, current_run=False,
                    manifest=manifest_path, bundle=bundle, output=stage,
                    version="0.53.0", release_id="beta", profile="coordinator",
                )
                with (
                    mock.patch.object(inputs.subprocess, "check_output", side_effect=[source, "{}"]),
                    mock.patch.object(inputs.subprocess, "run"),
                    mock.patch.object(inputs, "workflow_run_from_json"),
                    mock.patch.object(inputs, "validate_candidate_manifest", return_value=manifest),
                    mock.patch.object(inputs, "extract_candidate_bundle", return_value=root),
                    mock.patch.object(inputs, "check_coordinator_tool_abi") as abi,
                ):
                    if valid:
                        inputs.verify_and_stage(args)
                    else:
                        abi.side_effect = inputs.CandidateError("invalid tool ABI")
                        with self.assertRaisesRegex(inputs.CandidateError, "invalid tool ABI"):
                            inputs.verify_and_stage(args)
                abi.assert_called_once_with(stage / "coordinatorctl")
                self.assertEqual((stage / "inputs.json").exists(), valid)
                if valid:
                    binding = json.loads((stage / "inputs.json").read_text())
                    self.assertEqual(binding["images"], refs)
                    self.assertEqual(binding["assets"]["coordinatorctl"]["asset"], paths["coordinatorctl"])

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
                                "REGISTRY_FUNCTIONS_BUNDLE": work,
                                "REGISTRY_FUNCTIONS_BUNDLE_SHA256": "1" * 64,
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
                    "REFERENCE_HOST": "/nonexistent/unused",
                    "REGISTRY_FUNCTIONS_BUNDLE": "/nonexistent/unused", "REGISTRY_FUNCTIONS_BUNDLE_SHA256": "unused",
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

    def test_driver_routes_the_source_profile_to_its_own_runner(self):
        driver = DRIVER.read_text()
        self.assertIn("tests/run-reviewed-source.sh\" --candidate \"$@\"", driver)
        runner = SOURCE_RUNNER.read_text()
        self.assertIn('[[ "$(jq -er .profile "$binding")" == source ]]', runner)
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
        # The limits only end a failed wait: a ready host passes at once.
        self.assertIn("local deadline=$((SECONDS + 180))", driver)
        self.assertIn("SECONDS < deadline", driver)
        self.assertIn("--max-time 10 ", driver)
        self.assertIn('timeout --kill-after=1s 30s "${compose[@]}" exec -T application', driver)
        self.assertIn('timeout --kill-after=1s 60s "${run[@]}" --no-deps issuer-ready', driver)
        for endpoint in ("/session/me", "/apply/", "8100/ready", "8200/", "/run/registry/functions/host.sock", "/api/functions/register-business",
                         "8130/registry-call-pass", "8500/ready"):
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
            "fail-fast": False, "matrix": {
                "profile": "${{ fromJSON(needs.validate.outputs.reference_host_profiles) }}",
            },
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
        self.assertLess(steps[run]["run"].index('"${stage}/coordinatorctl" --version'),
                        steps[run]["run"].index("candidate-host-smoke.sh"))
        # The runner checks the staged workflow once it has staged the yaml package. The step
        # runs no Coordinator suite of its own, which would skip that check, and nor does the
        # local replay the operations guide gives.
        self.assertNotIn("coordinator.test.mjs", steps[run]["run"])
        operations = (ROOT / "release/OPERATIONS.md").read_text(encoding="utf-8")
        replay = operations[operations.index("### Replay the candidate reference host locally"):]
        replay = replay[:replay.index("\n### ", 1)]
        self.assertNotIn("node --test", replay)
        self.assertIn("runs `coordinator.test.mjs` against the staged `yaml` package", " ".join(replay.split()))
        self.assertLess(steps[run]["run"].index('sha256sum "${stage}/inputs.json"'),
                        steps[run]["run"].index('"${stage}/coordinatorctl" --version'))
        self.assertLess(steps[run]["run"].index(".assets.coordinatorctl.sha256"),
                        steps[run]["run"].index('"${stage}/coordinatorctl" --version'))
        self.assertLess(steps[run]["run"].index("candidate-host-smoke.sh"),
                        steps[run]["run"].index('sha256sum --check --strict --quiet <<<"${input_sha256}"'))
        self.assertLess(steps[run]["run"].index('sha256sum --check --strict --quiet <<<"${input_sha256}"'),
                        steps[run]["run"].index("verify-coordinator-receipt"))
        self.assertEqual(steps[verify]["env"]["REFERENCE_PROFILE"], "${{ matrix.profile }}")
        self.assertIn('--profile "${REFERENCE_PROFILE}"', steps[verify]["run"])
        self.assertIn('--run-id "${GITHUB_RUN_ID}" --run-attempt "${GITHUB_RUN_ATTEMPT}"',
                      steps[verify]["run"])
        self.assertIn("docker logout", steps[pull]["run"])
        self.assertIn("docker pull --platform linux/amd64", steps[pull]["run"])
        self.assertEqual(steps[-1]["with"]["path"], "${{ runner.temp }}/candidate-host-receipt.json")

        self.assertEqual(steps[-1]["with"]["name"],
                         "candidate-host-receipt-${{ github.run_id }}-${{ github.run_attempt }}-${{ matrix.profile }}")

    def test_candidate_profiles_require_an_explicit_boolean_opt_in_and_both_images(self):
        validate = yaml.safe_load(WORKFLOW.read_text())["jobs"]["validate"]
        self.assertEqual(validate["outputs"]["reference_host_profiles"],
                         "${{ steps.request.outputs.reference_host_profiles }}")
        step = next(step for step in validate["steps"] if step.get("id") == "request")
        self.assertEqual(step["env"]["REFERENCE_HOST_COORDINATOR"],
                         "${{ toJSON(github.event.client_payload.coordinator_reference_host) }}")
        script = step["run"]
        selection = script[script.index("reference_host_profiles="):script.index('if [[ ! "${REQUEST_RELEASE_ID}"')]
        for opt_in, unit, images, expected in (
            ("null", "stack", "breg registry-session coordinator", ["breg", "casework", "workflow", "source"]),
            ("false", "stack", "breg registry-session coordinator", ["breg", "casework", "workflow", "source"]),
            ("true", "stack", "breg registry-session coordinator", ["breg", "casework", "workflow", "source", "coordinator"]),
            ("true", "stack", "breg registry-session coordinator-other", None),
            ("true", "stack", "breg coordinator registry-session-other", None),
            ("true", "discovery", "breg registry-session coordinator", None),
            ('"true"', "stack", "breg registry-session coordinator", None),
        ):
            with self.subTest(opt_in=opt_in, unit=unit, images=images):
                result = subprocess.run(
                    ["bash", "-eu", "-c", selection + '\nprintf "%s\\n" "$reference_host_profiles"'],
                    env={"REFERENCE_HOST_COORDINATOR": opt_in, "REQUEST_UNIT": unit,
                         "release_image_names": images},
                    capture_output=True, text=True,
                    check=False,
                )
                if expected is None:
                    self.assertEqual(result.returncode, 1)
                    self.assertEqual(result.stdout, "")
                    self.assertIn("Coordinator reference host", result.stderr)
                else:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(result.stderr, "")
                    self.assertEqual(json.loads(result.stdout), expected)

    def test_candidate_uses_the_shared_runner_and_receipt_validator(self):
        self.assertIn('tests/run-reference.sh" --candidate "$@"', DRIVER.read_text())
        driver = RUNNER.read_text()
        self.assertIn('compose_files+=("$recipe/compose.local.yaml")', driver)
        self.assertIn('archive="$REFERENCE_ARTIFACTS/client.tgz"', driver)
        self.assertIn("stagePreviewClient", driver)
        self.assertIn('fixture="$recipe/tests/prepare-inputs.mjs"', driver)
        self.assertIn('bash "$recipe/tests/cleanup-preview.sh"', driver)
        self.assertIn('node "$recipe/tests/receipt.mjs" "$profile"', driver)
        self.assertIn('coordinator-proof >"$scratch/coordinator-runtime.json"', driver)
        self.assertIn('--slurpfile coordinator_runtime "$scratch/coordinator-runtime.json"', driver)
        self.assertIn('coordinator_runtime:$ARGS.named.coordinator_runtime[0]', driver)
        self.assertIn('run+=(--pull never)', driver)
        browser = (RECIPE / "tests/browser.mjs").read_text()
        self.assertIn("'--no-deps', '--pull', 'never', 'casework-seed'", browser)

    def test_candidate_serves_the_export_from_the_staged_host(self):
        driver = RUNNER.read_text()
        # The staged host includes the recipe's proxy bootstrap and locked dependencies.
        # Every function it serves comes from the exported bundle.
        self.assertIn('export REFERENCE_HOST="$scratch/host"', driver)
        self.assertIn('cp "$recipe/"{package.json,package-lock.json,host.mjs,migrations.mjs,store.mjs,static-types.json,egress-fetch.mjs} '
                      '"$REFERENCE_HOST/"', driver)
        self.assertNotIn('"$rstack" dev start', driver)
        self.assertNotIn("host-client", driver)
        install = driver.index('npm ci --prefix "$preview"')
        export = driver.index('"$rstack" dev export-preview')
        digest = driver.index('.bundleDigest', export)
        checked = driver.index('node /app/host.mjs --digest /run/bundle', digest)
        serve = driver.index('"${up[@]}"', checked)
        self.assertEqual([install, export, digest, checked, serve],
                         sorted((install, export, digest, checked, serve)))
