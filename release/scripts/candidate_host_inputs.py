#!/usr/bin/env python3
"""Authenticate and stage the exact inputs for the candidate reference host."""

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

from release_candidate import (
    CandidateError,
    REPOSITORY,
    WORKFLOW_PATH,
    WORKFLOW_REF,
    extract_candidate_bundle,
    read_json,
    require_digest,
    require_sha,
    require_sha256,
    sha256_file,
    validate_candidate_manifest,
    workflow_run_from_json,
)
from client_registry import web_npm_tarball


ROOT = Path(__file__).resolve().parents[2]
RECIPE = "deploy/examples/business-registration"
PREVIEW = "products/platform/examples/service-previews/business-registration"
LOCK_HELPER = "products/platform/scripts/prepare-service-preview-locks.mjs"
PROFILES = ("breg", "casework", "coordinator", "workflow", "source")
MAX_COORDINATOR_RECEIPT_BYTES = 256 * 1024
# The authenticated completion the machine-door workflow proof requires.
COORDINATOR_OUTPUT = {
    "issuer": "https://identity.reference.test:9443",
    "functionStatus": 200,
    "functionMessage": "Coordinator admitted by Session.",
}
# The reference workflow is a 30-second proof without an office, so no one can
# take over a stopped run. Every other warning still refuses the candidate.
ACCEPTED_WORKFLOW_WARNING = "coordinator.follow-up.stopped-unowned"
RECEIPT_SHA256_FIELDS = {"schema_test_receipt_sha256", "gateway_sha256", "preview_bundle_sha256"}
SOURCE_PATHS = (
    RECIPE,
    PREVIEW,
    LOCK_HELPER,
    "products/casework/examples/standalone-decision/casework.yaml",
    "clients/typescript/package.json",
    "clients/typescript/package-lock.json",
    "release/scripts/candidate-host.compose.yaml",
    "release/scripts/candidate-host-casework.compose.yaml",
    "products/coordinator/examples/reviewed-notice",
    "products/coordinator/examples/reviewed-notice-service",
    "release/scripts/candidate-host-workflow.compose.yaml",
    "products/breg/acceptance/reviewed-evidence-journey",
    "release/scripts/candidate-host-smoke.sh",
)


def host_inputs(manifest, profile):
    if profile not in PROFILES:
        raise CandidateError(f"unsupported candidate host profile: {profile}")
    version = manifest["release"]["version"]
    binaries = ("rstack", "breg", "bregctl", "registry-session")
    image_names = ("breg", "registry-session")
    if profile in ("casework", "workflow", "source"):
        binaries += ("casework", "caseworkctl")
        image_names += ("casework",)
    if profile == "coordinator":
        binaries += ("coordinatorctl",)
        image_names += ("coordinator",)
    if profile == "workflow":
        binaries += ("coordinator", "coordinatorctl", "messaging", "messagingctl")
        image_names += ("coordinator", "messaging")
    paths = {binary: f"{binary}-v{version}-linux-amd64" for binary in binaries}
    # The workflow and source journeys drive no browser, so only the page
    # profiles stage the web client.
    if profile not in ("workflow", "source"):
        web_client = web_npm_tarball(version)
        if web_client is None:
            raise CandidateError("candidate host requires the packaged web client")
        paths["client.tgz"] = web_client
    images = {image["name"]: image for image in manifest["images"]}
    refs = {}
    for name in image_names:
        if name not in images:
            raise CandidateError(f"candidate host requires the {name} candidate image")
        image = images[name]
        digest = require_digest(image["digest"], f"{name} candidate digest")
        ref = f"ghcr.io/registrystack/{name}-candidate@{digest}"
        if digest == "sha256:" + "0" * 64 or image["candidate_ref"] != ref:
            raise CandidateError(f"candidate host requires a real private digest for {name}")
        refs[name] = ref
    return paths, refs


def require_digest_match(path, expected):
    require_sha256(expected, "staged asset SHA-256")
    if sha256_file(path) != expected:
        raise CandidateError(f"candidate host input sha256 mismatch: {path.name}")


def check_coordinator_tool_abi(path):
    with path.open("rb") as binary:
        header = binary.read(20)
    # ELF64, little-endian, current ELF version, and EM_X86_64.
    if header[:7] != b"\x7fELF\x02\x01\x01" or header[18:20] != b"\x3e\x00":
        raise CandidateError("candidate host requires a Linux amd64 coordinatorctl executable")
    subprocess.run(
        [str(ROOT / "release/scripts/check-glibc-floor.sh"), str(path)],
        check=True, timeout=30,
    )


def receipt_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise CandidateError("candidate Coordinator receipt has duplicate fields")
    return result


def expected_coordinator_workflow(stage, binding):
    tool = stage / "coordinatorctl"
    tool_digest = binding.get("assets", {}).get("coordinatorctl", {}).get("sha256")
    require_digest_match(tool, tool_digest)
    # The stage comes from git archive at the authenticated candidate source.
    # Coordinator uses the same checked definition at authoring and at runtime.
    project = stage / "source" / RECIPE / "coordinator/workflow"
    report = json.loads(subprocess.check_output([
        str(tool), "--format", "json", "check", str(project),
    ], text=True, timeout=30, env={"LC_ALL": "C"}), object_pairs_hook=receipt_object)
    diagnostics = report.get("diagnostics") if isinstance(report, dict) else None
    if (
        not isinstance(diagnostics, list)
        or report.get("ok") is not True
        or report.get("command") != "check"
        or report.get("status") != "complete"
        or report.get("outcome") != ("valid-with-warnings" if diagnostics else "valid")
        or not all(
            isinstance(finding, dict)
            and finding.get("severity") == "warning"
            and finding.get("code") == ACCEPTED_WORKFLOW_WARNING
            for finding in diagnostics
        )
        or not isinstance(report.get("workflow"), str)
        or not re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", report["workflow"])
    ):
        raise CandidateError("sealed coordinatorctl did not report a valid reference workflow")
    revision = require_digest(report.get("workflowRevision"), "expected Coordinator workflow revision")
    return report["workflow"], revision


def verify_coordinator_receipt(stage, receipt):
    """Check the bounded, recipe-validated proof before retaining it."""
    binding = read_json(stage / "inputs.json")
    if not isinstance(binding, dict) or binding.get("profile") != "coordinator":
        raise CandidateError("candidate Coordinator receipt requires a verified Coordinator stage")
    if receipt.is_symlink() or not receipt.is_file():
        raise CandidateError("candidate Coordinator receipt must be a regular file")
    with receipt.open("rb") as file:
        data = file.read(MAX_COORDINATOR_RECEIPT_BYTES + 1)
    if not data or len(data) > MAX_COORDINATOR_RECEIPT_BYTES:
        raise CandidateError("candidate Coordinator receipt is empty or exceeds its size bound")
    try:
        proof = json.loads(data, object_pairs_hook=receipt_object)
    except (ValueError, RecursionError) as exc:
        raise CandidateError("candidate Coordinator receipt is invalid JSON") from exc

    fields = binding.keys() | RECEIPT_SHA256_FIELDS | {
        "package_digest", "browser", "coordinator", "coordinator_runtime",
    }
    if not isinstance(proof, dict) or proof.keys() != fields:
        raise CandidateError("candidate Coordinator receipt has unexpected fields")
    # Keep JSON types exact, including the numeric run ID and attempt.
    reported_binding = {key: proof[key] for key in binding}
    if json.dumps(reported_binding, sort_keys=True) != json.dumps(binding, sort_keys=True):
        raise CandidateError("candidate Coordinator receipt differs from the verified stage")
    for field in sorted(RECEIPT_SHA256_FIELDS):
        require_sha256(proof[field], field)
    require_digest(proof["package_digest"], "package_digest")
    browser = proof["browser"]
    if not isinstance(browser, dict) or browser.get("noBrowserAuthorizationHeader") is not True:
        raise CandidateError("candidate Coordinator receipt lacks checked browser evidence")

    result = proof["coordinator"]
    result_fields = {"workflow_id", "workflow_revision", "run_id", "state"}
    if not isinstance(result, dict) or result.keys() != result_fields:
        raise CandidateError("candidate Coordinator receipt has unexpected workflow result fields")
    run_id = result["run_id"]
    if not isinstance(run_id, str) or re.fullmatch(
        r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", run_id
    ) is None:
        raise CandidateError("candidate Coordinator receipt has an invalid run identifier")
    if result["state"] != "finished":
        raise CandidateError("candidate Coordinator receipt requires a finished run")
    workflow_id, workflow_revision = expected_coordinator_workflow(stage, binding)
    if (result["workflow_id"], result["workflow_revision"]) != (workflow_id, workflow_revision):
        raise CandidateError("candidate receipt differs from the expected Coordinator workflow identity or revision")
    runtime = proof["coordinator_runtime"]
    expected_runtime = {
        "workflow": workflow_id,
        "workflowRevision": workflow_revision,
        "runId": run_id,
        "state": "finished",
        "outcome": "issuer-checked",
        "output": COORDINATOR_OUTPUT,
        "uncertain": False,
        "restoreReviewRequired": False,
    }
    # Compare JSON text, not values, so 400.0 or true never passes for 400 or 1.
    if (
        not isinstance(runtime, dict)
        or json.dumps(runtime, sort_keys=True) != json.dumps(expected_runtime, sort_keys=True)
        or runtime["uncertain"] is not False
        or runtime["restoreReviewRequired"] is not False
    ):
        raise CandidateError("candidate Coordinator receipt differs from the expected authenticated runtime completion")


def verify_and_stage(args):
    source = require_sha(args.source_sha, "candidate source SHA")
    git = ["git", "-C", str(ROOT)]
    head = subprocess.check_output([*git, "rev-parse", "HEAD"], text=True).strip()
    if head != source:
        raise CandidateError("candidate host checkout is not the exact candidate source")
    subprocess.run([*git, "diff", "--quiet", "HEAD", "--"], check=True)
    in_progress = args.current_run
    if in_progress and (
        os.environ.get("GITHUB_ACTIONS") != "true"
        or os.environ.get("GITHUB_REPOSITORY") != REPOSITORY
        or os.environ.get("GITHUB_REF") != WORKFLOW_REF
        or os.environ.get("GITHUB_SHA") != source
        or os.environ.get("GITHUB_WORKFLOW_REF") != f"{REPOSITORY}/{WORKFLOW_PATH}@{WORKFLOW_REF}"
        or os.environ.get("GITHUB_RUN_ID") != str(args.run_id)
        or os.environ.get("GITHUB_RUN_ATTEMPT") != str(args.run_attempt)
    ):
        raise CandidateError("in-progress proof requires the same protected candidate workflow run")
    run_json = subprocess.check_output([
        "gh", "api", f"repos/{REPOSITORY}/actions/runs/{args.run_id}/attempts/{args.run_attempt}"
    ], text=True)
    expected = dict(
        expected_source_sha=source,
        expected_workflow_revision=source,
        expected_version=args.version,
        expected_release_id=args.release_id,
        expected_unit="stack",
        expected_run_id=args.run_id,
        expected_run_attempt=args.run_attempt,
        workflow_run_metadata=workflow_run_from_json(json.loads(run_json)),
        allow_current_run_in_progress=in_progress,
    )
    manifest_sha256 = sha256_file(args.manifest)
    bundle_sha256 = sha256_file(args.bundle)
    for subject in (args.manifest, args.bundle):
        subprocess.run([
            "gh", "attestation", "verify", str(subject), "--repo", REPOSITORY,
            "--signer-workflow", f"{REPOSITORY}/{WORKFLOW_PATH}",
            "--signer-digest", source, "--source-ref", WORKFLOW_REF,
            "--source-digest", source, "--deny-self-hosted-runners",
        ], check=True)
    require_digest_match(args.manifest, manifest_sha256)
    require_digest_match(args.bundle, bundle_sha256)
    document = read_json(args.manifest)
    manifest = validate_candidate_manifest(document, **expected)
    bundle_record = manifest["bundle"]
    if (
        args.bundle.name != bundle_record["name"]
        or bundle_sha256 != bundle_record["sha256"]
        or args.bundle.stat().st_size != bundle_record["size"]
    ):
        raise CandidateError("candidate bundle differs from its sealed name, digest, or size")
    paths, images = host_inputs(manifest, args.profile)
    args.output.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory(dir=args.output) as work:
        root = extract_candidate_bundle(args.bundle, Path(work) / "bundle")
        require_digest_match(args.bundle, bundle_sha256)
        validate_candidate_manifest(document, bundle_root=root, **expected)
        records = {record["name"]: record for record in manifest["payloads"]}
        staged = {}
        for name, asset in paths.items():
            expected_kind = "client-package" if name == "client.tgz" else "binary"
            record = records.get(asset)
            if record is None or record["kind"] != expected_kind:
                raise CandidateError(f"candidate host requires sealed asset {asset}")
            destination = args.output / name
            shutil.copyfile(root / asset, destination)
            require_digest_match(destination, record["sha256"])
            destination.chmod(0o400 if name == "client.tgz" else 0o500)
            staged[name] = {"asset": asset, "sha256": record["sha256"]}
        if args.profile == "coordinator":
            check_coordinator_tool_abi(args.output / "coordinatorctl")
        tree = args.output / "source"
        tree.mkdir()
        archive = Path(work) / "source.tar"
        subprocess.run([*git, "archive", "--format=tar", f"--output={archive}",
                        source, *SOURCE_PATHS], check=True)
        subprocess.run(["tar", "-xf", str(archive), "-C", str(tree)], check=True)
    binding = {
        "profile": args.profile,
        "release": manifest["release"],
        "workflow": manifest["workflow"],
        "manifest_sha256": manifest_sha256,
        "bundle_sha256": bundle_sha256,
        "assets": staged,
        "images": images,
    }
    (args.output / "inputs.json").write_text(json.dumps(binding, indent=2) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    verify = commands.add_parser("verify")
    for option in ("manifest", "bundle", "output"):
        verify.add_argument(f"--{option}", type=Path, required=True)
    for option in ("source-sha", "version", "release-id"):
        verify.add_argument(f"--{option}", required=True)
    for option in ("run-id", "run-attempt"):
        verify.add_argument(f"--{option}", type=int, required=True)
    verify.add_argument("--profile", choices=PROFILES, required=True)
    verify.add_argument("--current-run", action="store_true")
    receipt = commands.add_parser("verify-coordinator-receipt")
    receipt.add_argument("--stage", type=Path, required=True)
    receipt.add_argument("--receipt", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.command == "verify":
            verify_and_stage(args)
        else:
            verify_coordinator_receipt(args.stage, args.receipt)
    except (CandidateError, OSError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
        print(f"Candidate host verification failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
