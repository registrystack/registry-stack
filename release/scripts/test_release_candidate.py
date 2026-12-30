#!/usr/bin/env python3
from __future__ import annotations

from unittest.mock import patch as roster_patch

import base64
import copy
import hashlib
import importlib.util
import io
import json
import re
import shutil
import subprocess
import tarfile
import tempfile
import zipfile
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import TestCase, main, mock


SCRIPT = Path(__file__).with_name("release_candidate.py")
ROOT = SCRIPT.parents[2]
SOURCE_SHA = "a" * 40
ARCHIVE_SHA = "b" * 64
IMAGE_DIGEST = "sha256:" + "c" * 64
CONFIG_DIGEST = "sha256:" + "d" * 64
LAYER_DIGEST = "sha256:" + "e" * 64
ATTESTATION_DIGEST = "sha256:" + "f" * 64
def load_module():
    spec = importlib.util.spec_from_file_location("release_candidate", SCRIPT)
    if spec is None or spec.loader is None:
        raise ImportError(f"could not load module spec from {SCRIPT}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def sha256(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def json_bytes(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode() + b"\n"


def security_evidence_members(
    image_names: tuple[str, ...],
) -> dict[str, bytes]:
    refs = {
        name: f"ghcr.io/registrystack/{name}-candidate@{IMAGE_DIGEST}"
        for name in image_names
    }
    members = {
        "grype/grype-db-status.json": json_bytes({"status": "valid"}),
        "advisory-verdict.json": json_bytes(
            {
                "schema_version": "registry-stack.advisory-verdict.v2",
                "verdict": "passed",
                "subjects": sorted(f"{name}-image" for name in image_names),
            }
        ),
    }
    for name, image_ref in refs.items():
        spdx = {"spdxVersion": "SPDX-2.3", "packages": []}
        members[f"image-sbom/{name}.spdx.json"] = json_bytes(spdx)
        members[f"syft/{name}.syft.json"] = json_bytes(
            {
                "artifacts": [],
                "source": {
                    "type": "image",
                    "metadata": {"userInput": image_ref},
                },
            }
        )
        members[f"grype/{name}.grype.json"] = json_bytes(
            {
                "matches": [],
                "source": {
                    "type": "image",
                    "target": {"userInput": image_ref},
                },
                "descriptor": {
                    "db": {
                        "built": "2026-07-29T00:00:00Z",
                        "checksum": "sha256:" + "2" * 64,
                    }
                },
            }
        )
    return members


def security_evidence_tar(
    entries: list[tuple[str, bytes]],
    *,
    link: tuple[str, str] | None = None,
) -> bytes:
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w:gz") as archive:
        directories = ["image-sbom", "syft", "grype"]
        if any(name.startswith("images/") for name, _payload in entries):
            directories.insert(0, "images")
        for directory in directories:
            info = tarfile.TarInfo(directory)
            info.type = tarfile.DIRTYPE
            info.mode = 0o755
            archive.addfile(info)
        for name, payload in entries:
            info = tarfile.TarInfo(name)
            info.size = len(payload)
            info.mode = 0o644
            archive.addfile(info, io.BytesIO(payload))
        if link is not None:
            name, target = link
            info = tarfile.TarInfo(name)
            info.type = tarfile.SYMTYPE
            info.linkname = target
            archive.addfile(info)
    return output.getvalue()




class ReleaseCandidateTest(TestCase):
    def test_v0_44_publishes_every_runtime_and_ctl_on_all_supported_platforms(self):
        actual_boundary = mock.patch.object(self.module.release_roster, "COORDINATOR_FIRST_RELEASE", None)
        actual_boundary.start()
        self.addCleanup(actual_boundary.stop)
        inventory = self.module._release_payload_inventory("0.44.0")
        binaries = (
            "breg", "bregctl", "breg-mcp", "breg-review", "casework", "caseworkctl",
            "evidence", "evidencectl", "evidence-oid4vci", "scheduling", "schedulingctl",
            "messaging", "messagingctl", "discovery", "discoveryctl", "registry-render",
            "registry-manifest", "coordinator", "coordinatorctl",
        )
        for binary in binaries:
            for platform in ("linux-amd64", "linux-arm64", "macos-arm64"):
                suffix = ".tar.gz" if platform == "macos-arm64" and binary != "registry-manifest" else ""
                with self.subTest(binary=binary, platform=platform):
                    self.assertEqual("binary", inventory.get(f"{binary}-v0.44.0-{platform}{suffix}"))
        for installer in ("breg", "casework", "evidencectl", "scheduling", "breg-mcp", "breg-review", "messaging", "discovery", "registry-render", "registry-manifest", "coordinator"):
            self.assertEqual("installer", inventory.get(f"{installer}-v0.44.0-install.sh"))
            self.assertEqual("installer", inventory.get(f"{installer}-install.sh"))
        historical = self.module._release_payload_inventory("0.43.0")
        self.assertNotIn("registry-render-v0.43.0-macos-arm64.tar.gz", historical)
        self.assertFalse(any(name.startswith("coordinator") for name in historical))
        self.assertNotIn("coordinator", self.module._candidate_image_names("0.44.0"))

    def test_v0_46_0_publishes_the_adapter_binaries_and_installer_without_an_image(self):
        inventory = self.module._release_payload_inventory("0.46.0")
        for binary in ("adapter", "adapterctl"):
            for platform in ("linux-amd64", "linux-arm64", "macos-arm64"):
                suffix = ".tar.gz" if platform == "macos-arm64" else ""
                with self.subTest(binary=binary, platform=platform):
                    self.assertEqual("binary", inventory.get(f"{binary}-v0.46.0-{platform}{suffix}"))
        self.assertFalse(any(name.startswith("adapter-job") for name in inventory))
        self.assertEqual("installer", inventory.get("adapter-v0.46.0-install.sh"))
        self.assertEqual("installer", inventory.get("adapter-install.sh"))
        self.assertNotIn("adapter", self.module._candidate_image_names("0.46.0"))
        historical = self.module._release_payload_inventory("0.45.0")
        self.assertFalse(any(name.startswith("adapter") for name in historical))

    def test_v0_46_1_publishes_language_server_for_supported_editor_hosts(self):
        historical = self.module._release_payload_inventory("0.46.0")
        self.assertFalse(
            any(name.startswith("registry-language-server-") for name in historical)
        )
        current = self.module._release_payload_inventory("0.46.1")
        self.assertEqual(
            "binary",
            current.get("registry-language-server-v0.46.1-linux-amd64"),
        )
        self.assertEqual(
            "binary",
            current.get(
                "registry-language-server-v0.46.1-macos-arm64.tar.gz"
            ),
        )
        self.assertNotIn(
            "registry-language-server-v0.46.1-linux-arm64", current
        )

    def setUp(self) -> None:
        self.module = load_module()
        enabled = mock.patch.object(
            self.module.release_roster, "COORDINATOR_FIRST_RELEASE", (0, 42, 0)
        )
        enabled.start()
        self.addCleanup(enabled.stop)
        self.now = datetime(2026, 7, 25, 12, 0, tzinfo=timezone.utc)
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.workflow_run_metadata = {
            "id": 123,
            "run_attempt": 2,
            "event": "repository_dispatch",
            "head_sha": SOURCE_SHA,
            "path": ".github/workflows/release-candidate.yml",
            "status": "completed",
            "conclusion": "success",
            "created_at": (self.now - timedelta(hours=2)).strftime(
                "%Y-%m-%dT%H:%M:%SZ"
            ),
        }

    def tearDown(self) -> None:
        self.temp.cleanup()

    def hold_out(self, first_release: str) -> None:
        """Hold one release_roster product out so a test covers only the other."""
        roster_patch = mock.patch.object(
            self.module.release_roster, first_release, None
        )
        roster_patch.start()
        self.addCleanup(roster_patch.stop)

    def current_onboarding_fixture(self, root: Path) -> None:
        # Simulate completed onboarding only inside a test repository. Production
        # must still reject missing reviews and unbootstrapped candidate packages.
        self.assertTrue(root.is_relative_to(self.root))
        cleanup = root / "release/scripts/cleanup-release-candidates.py"
        names = ("booking", "notifications", "registry-document-generation")
        entries = "".join(f'    "{name}-candidate",\n' for name in names)
        cleanup.write_text(cleanup.read_text().replace(
            "CANDIDATE_PACKAGES = (\n", "CANDIDATE_PACKAGES = (\n" + entries))
        for name in names:
            (root / f"release/security/{name}-advisory-baseline.json").write_text(
                json.dumps({"version": 4, "service": name}))

    def current_onboarding_repository(self) -> Path:
        root = self.root / "current-onboarding"
        for directory in ("release/security", "release/docker", "deploy/examples/business-registration"):
            shutil.copytree(ROOT / directory, root / directory)
        (root / "release/scripts").mkdir()
        for script in ("build-release-binaries.sh", "build-release-image.sh", "cleanup-release-candidates.py"):
            shutil.copy2(ROOT / "release/scripts" / script, root / "release/scripts" / script)
        self.current_onboarding_fixture(root)
        return root

    def onboarding_repository(self) -> Path:
        root = self.root / "onboarding"
        paths = [
            "release/scripts/build-release-binaries.sh",
            "release/scripts/build-release-image.sh",
            "release/scripts/cleanup-release-candidates.py",
        ]
        for image_name in self.module._candidate_image_names("0.39.0"):
            if image_name not in {"messaging", "scheduling", "registry-render"}:
                paths.append(f"release/docker/Dockerfile.{image_name}")
            paths.append(f"release/security/{image_name}-advisory-baseline.json")
        for relative_path in paths:
            source = ROOT / relative_path
            destination = root / relative_path
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, destination)
        # These historical tests exercise roster membership and staging. The
        # retired Dockerfile names belong only to the disposable release tree.
        for name in ("messaging", "scheduling", "registry-render"):
            (root / f"release/docker/Dockerfile.{name}").write_text("FROM scratch\n")
        recipe = root / "release/scripts/build-release-image.sh"
        recipe.write_text(recipe.read_text().replace(
            " | booking | notifications |", " | scheduling | messaging | registry-render |"))
        return root

    def without_candidate_packages(self, root: Path, *names: str) -> None:
        """Model packages whose private candidate identity is not bootstrapped."""
        cleanup = root / "release/scripts/cleanup-release-candidates.py"
        text = cleanup.read_text(encoding="utf-8")
        for name in names:
            entry = f'    "{name}-candidate",\n'
            self.assertIn(entry, text)
            text = text.replace(entry, "")
        cleanup.write_text(text, encoding="utf-8")





    def test_full_github_run_api_response_is_normalized_to_closed_metadata(
        self,
    ) -> None:
        response = {
            **self.workflow_run_metadata,
            "html_url": "https://github.com/registrystack/registry-stack/actions/runs/123",
            "actor": {"login": "release-operator"},
            "repository": {"full_name": "registrystack/registry-stack"},
            "jobs_url": "https://api.github.test/runs/123/jobs",
        }
        self.assertEqual(
            self.workflow_run_metadata,
            self.module.workflow_run_from_json(response),
        )

    def test_slsa_subject_contract_rejects_one_extra_provenance_subject(self) -> None:
        contract = self.root / "subjects.json"
        provenance = self.root / "provenance.intoto.jsonl"
        expected = [
            {"name": "relayctl-v1.2.3-linux-amd64", "sha256": "1" * 64},
            {"name": "SHA256SUMS", "sha256": "2" * 64},
        ]
        contract.write_text(json.dumps(expected), encoding="utf-8")

        def write_provenance(
            subjects: list[dict],
            *,
            github_attestation_bundle: bool = False,
        ) -> None:
            statement = {
                "_type": "https://in-toto.io/Statement/v1",
                "subject": [
                    {"name": item["name"], "digest": {"sha256": item["sha256"]}}
                    for item in subjects
                ],
            }
            envelope = {
                "payloadType": "application/vnd.in-toto+json",
                "payload": base64.b64encode(json.dumps(statement).encode()).decode(),
                "signatures": [{"keyid": "", "sig": "signature"}],
            }
            document = (
                {
                    "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
                    "dsseEnvelope": envelope,
                    "verificationMaterial": {},
                }
                if github_attestation_bundle
                else envelope
            )
            provenance.write_text(json.dumps(document) + "\n", encoding="utf-8")

        write_provenance(expected)
        self.assertEqual(
            {
                ("relayctl-v1.2.3-linux-amd64", "1" * 64),
                ("SHA256SUMS", "2" * 64),
            },
            self.module.validate_slsa_subject_set(provenance, contract),
        )

        write_provenance(expected, github_attestation_bundle=True)
        self.assertEqual(
            {
                ("relayctl-v1.2.3-linux-amd64", "1" * 64),
                ("SHA256SUMS", "2" * 64),
            },
            self.module.validate_slsa_subject_set(provenance, contract),
        )

        provenance.write_text(
            json.dumps({"dsseEnvelope": []}) + "\n",
            encoding="utf-8",
        )
        with self.assertRaisesRegex(
            self.module.CandidateError,
            "not a valid DSSE statement",
        ):
            self.module.validate_slsa_subject_set(provenance, contract)

        write_provenance(
            [
                *expected,
                {"name": "uncontracted", "sha256": "3" * 64},
            ]
        )
        with self.assertRaisesRegex(
            self.module.CandidateError,
            "subject set mismatch",
        ):
            self.module.validate_slsa_subject_set(provenance, contract)

        contract.write_text(
            json.dumps(
                [
                    *expected,
                    {
                        "name": "SHA256SUMS",
                        "sha256": "4" * 64,
                    },
                ]
            ),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(
            self.module.CandidateError,
            "duplicates name",
        ):
            self.module.validate_slsa_subject_set(provenance, contract)

    def test_artifact_archive_hash_and_paths_fail_closed(self) -> None:
        archive = self.root / "artifact.zip"
        destination = self.root / "extracted"
        with zipfile.ZipFile(archive, "w") as bundle:
            bundle.writestr("payload/file.txt", b"candidate")
        archive_sha = self.module.sha256_file(archive)
        self.module.extract_artifact_archive(
            archive,
            destination,
            expected_sha256=archive_sha,
        )
        self.assertEqual(b"candidate", (destination / "payload/file.txt").read_bytes())
        with self.assertRaisesRegex(self.module.CandidateError, "sha256 mismatch"):
            self.module.extract_artifact_archive(
                archive,
                self.root / "bad-hash",
                expected_sha256="9" * 64,
            )

        unsafe = self.root / "unsafe.zip"
        with zipfile.ZipFile(unsafe, "w") as bundle:
            bundle.writestr("../escape", b"no")
        with self.assertRaisesRegex(self.module.CandidateError, "unsafe path"):
            self.module.extract_artifact_archive(
                unsafe,
                self.root / "unsafe-extracted",
                expected_sha256=self.module.sha256_file(unsafe),
            )














    def test_tag_binding_is_closed_and_binds_exact_manifest(self) -> None:
        manifest_sha = "7" * 64
        message = self.module.render_tag_binding(123, 2, manifest_sha)
        self.assertEqual(
            {
                "schema_version": "registry-stack.release-candidate.v2",
                "run_id": 123,
                "run_attempt": 2,
                "manifest_sha256": manifest_sha,
            },
            self.module.parse_tag_binding(message),
        )
        self.assertEqual(
            self.module.parse_tag_binding(message),
            self.module.parse_tag_binding(message + "\n"),
        )
        for tampered in (
            message + "\n\n",
            message + "extra: accepted\n",
            message.replace("run_attempt: 2", "run_attempt: 3"),
            message.replace(
                TAG_LINE := f"manifest_sha256: {manifest_sha}", TAG_LINE.upper()
            ),
        ):
            if "run_attempt: 3" in tampered:
                parsed = self.module.parse_tag_binding(tampered)
                self.assertNotEqual(2, parsed["run_attempt"])
            else:
                with self.assertRaises(self.module.CandidateError):
                    self.module.parse_tag_binding(tampered)

    def replace_security_evidence(
        self,
        candidate: dict,
        bundle_root: Path,
        payload: bytes,
    ) -> Path:
        record = next(
            item
            for item in candidate["payloads"]
            if item["kind"] == "security-evidence"
        )
        path = bundle_root / record["name"]
        path.write_bytes(payload)
        record["size"] = len(payload)
        record["sha256"] = sha256(payload)
        return path

    def make_v2_candidate(self) -> tuple[dict, Path, Path, dict]:
        bundle_root = self.root / "v2-bundle"
        image_names = tuple(sorted(self.module._candidate_image_names("1.2.3")))
        evidence_members = security_evidence_members(image_names)
        evidence_name = "registry-stack-v1.2.3-security-evidence.tar.gz"
        payload_inventory = self.module._release_payload_inventory("1.2.3")
        files = {
            name: f"candidate payload: {name}\n".encode()
            for name in payload_inventory
        }
        files.update(
            {
                f"security/{name}.grype.json": evidence_members[
                    f"grype/{name}.grype.json"
                ]
                for name in image_names
            }
        )
        files.update(
            {
                "security/advisory-verdict.json": evidence_members[
                    "advisory-verdict.json"
                ],
                evidence_name: security_evidence_tar(
                    sorted(evidence_members.items())
                ),
            }
        )
        for name, payload in files.items():
            path = bundle_root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(payload)
        bundle_path = self.root / "registry-stack-v1.2.3-candidate.tar.gz"
        with tarfile.open(bundle_path, "w:gz") as archive:
            for name in sorted(files):
                archive.add(bundle_root / name, arcname=name)
        workflow_revision = SOURCE_SHA
        created = self.now - timedelta(hours=1)
        candidate = {
            "schema_version": "registry-stack.release-candidate.v2",
            "repository": "registrystack/registry-stack",
            "release": {
                "version": "1.2.3",
                "release_id": "beta-20",
                "tag": "v1.2.3",
                "source_sha": SOURCE_SHA,
            },
            "workflow": {
                "path": ".github/workflows/release-candidate.yml",
                "revision": workflow_revision,
                "run_id": 123,
                "run_attempt": 2,
            },
            "validity": {
                "created_at": created.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "expires_at": (created + timedelta(hours=24)).strftime(
                    "%Y-%m-%dT%H:%M:%SZ"
                ),
            },
            "payloads": [
                {
                    "name": name,
                    "kind": kind,
                    "size": len(files[name]),
                    "sha256": sha256(files[name]),
                }
                for name, kind in sorted(payload_inventory.items())
            ],
            "images": [
                {
                    "name": name,
                    "candidate_ref": (
                        f"ghcr.io/registrystack/{name}-candidate@{IMAGE_DIGEST}"
                    ),
                    "digest": IMAGE_DIGEST,
                    "final_ref": f"ghcr.io/registrystack/{name}:v1.2.3",
                }
                for name in image_names
            ],
            "sbom": {
                "name": "registry-stack-v1.2.3.sbom.spdx.json",
                "sha256": sha256(
                    files["registry-stack-v1.2.3.sbom.spdx.json"]
                ),
            },
            "docs": {
                "name": "registry-docs-v1.2.3.tar.gz",
                "sha256": sha256(files["registry-docs-v1.2.3.tar.gz"]),
            },
            "scans": [
                {
                    "image": name,
                    "name": f"security/{name}.grype.json",
                    "sha256": sha256(files[f"security/{name}.grype.json"]),
                    "status": "passed",
                }
                for name in image_names
            ],
            "advisory": {
                "name": "security/advisory-verdict.json",
                "sha256": sha256(files["security/advisory-verdict.json"]),
                "verdict": "passed",
            },
            "bundle": {
                "name": bundle_path.name,
                "size": bundle_path.stat().st_size,
                "sha256": sha256(bundle_path.read_bytes()),
            },
        }
        candidate["components"] = self.module.rstack_components.build_component_manifest(
            "1.2.3", candidate["payloads"]
        )
        run = {
            "id": 123,
            "run_attempt": 2,
            "event": "repository_dispatch",
            "head_sha": workflow_revision,
            "path": ".github/workflows/release-candidate.yml",
            "status": "completed",
            "conclusion": "success",
            "created_at": (self.now - timedelta(hours=2)).strftime(
                "%Y-%m-%dT%H:%M:%SZ"
            ),
        }
        return candidate, bundle_path, bundle_root, run

    def test_public_verification_requires_host_images_and_preserves_digests(self):
        import verify_public_release

        document, _, _, _ = self.make_v2_candidate()
        checksums = {row["name"]: row["sha256"] for row in document["payloads"]}
        checksums["registry-stack-v1.2.3-release-manifest.json"] = "0" * 64
        assets = {row["name"]: {"size": row["size"]} for row in document["payloads"]}
        arguments = {
            "repository": "registrystack/registry-stack",
            "source_sha": SOURCE_SHA,
            "tag": "v1.2.3",
            "checksums": checksums,
            "assets": assets,
        }
        refs = {
            image["final_ref"]: image["digest"]
            for image in verify_public_release.validate_release_manifest(document, **arguments)
        }
        self.assertNotIn("ghcr.io/registrystack/coordinator:v1.2.3", refs)
        for name in ("registry-session", "registry-compact", "registry-service-runtime", "registry-service-tools"):
            with self.subTest(name=name):
                self.assertEqual(IMAGE_DIGEST, refs[f"ghcr.io/registrystack/{name}:v1.2.3"])
                missing = {
                    **document,
                    "images": [image for image in document["images"] if image["name"] != name],
                }
                with self.assertRaisesRegex(
                    verify_public_release.PublicReleaseError, "image inventory must be exactly"
                ):
                    verify_public_release.validate_release_manifest(missing, **arguments)

    def test_v2_candidate_requires_source_to_equal_workflow_revision(self) -> None:
        candidate, bundle_path, bundle_root, run = self.make_v2_candidate()
        validated = self.module.validate_candidate_manifest(
            candidate,
            bundle_path=bundle_path,
            bundle_root=bundle_root,
            expected_source_sha=SOURCE_SHA,
            expected_workflow_revision=SOURCE_SHA,
            now=self.now,
            promotion=True,
            workflow_run_metadata=run,
        )
        self.assertEqual(
            validated["release"]["source_sha"],
            validated["workflow"]["revision"],
        )
        mismatched = copy.deepcopy(candidate)
        mismatched["workflow"]["revision"] = "b" * 40
        with self.assertRaisesRegex(
            self.module.CandidateError,
            "release.source_sha must equal workflow.revision",
        ):
            self.module.validate_candidate_manifest(
                mismatched,
                now=self.now,
            )



    def test_pre_v0_19_candidate_uses_tag_checkout_diagnostic(self) -> None:
        candidate, _, _, _ = self.make_v2_candidate()
        candidate["release"]["version"] = "0.18.0"
        candidate["release"]["tag"] = "v0.18.0"
        with self.assertRaisesRegex(
            self.module.CandidateError,
            "pre-v0.19 candidates.*corresponding release tag",
        ):
            self.module.validate_candidate_manifest(candidate, now=self.now)

    def test_v2_candidate_docs_contract_is_version_aware(self) -> None:
        current, _, _, _ = self.make_v2_candidate()
        self.module.validate_candidate_manifest(current, now=self.now)

        missing_field = copy.deepcopy(current)
        missing_field.pop("docs")
        with self.assertRaisesRegex(
            self.module.CandidateError,
            "manifest has a non-closed schema: missing docs",
        ):
            self.module.validate_candidate_manifest(missing_field, now=self.now)

        missing_payload = copy.deepcopy(current)
        missing_payload["payloads"] = [
            item for item in missing_payload["payloads"] if item["kind"] != "docs"
        ]
        with self.assertRaisesRegex(
            self.module.CandidateError,
            "payloads must contain exactly one docs payload",
        ):
            self.module.validate_candidate_manifest(missing_payload, now=self.now)

        v0_19_0 = copy.deepcopy(current)
        v0_19_0["release"]["version"] = "0.19.0"
        v0_19_0["release"]["tag"] = "v0.19.0"
        v0_19_0.pop("components")
        with self.assertRaisesRegex(
            self.module.CandidateError,
            "manifest has a non-closed schema: unknown docs",
        ):
            self.module.validate_candidate_manifest(v0_19_0, now=self.now)

    def test_v2_candidate_payload_inventory_is_exact_and_excludes_registryctl(
        self,
    ) -> None:
        candidate, _, _, _ = self.make_v2_candidate()
        retired = copy.deepcopy(candidate)
        replaced = next(
            record
            for record in retired["payloads"]
            if record["name"] == "evidence-v1.2.3-linux-amd64"
        )
        retired["payloads"].remove(replaced)
        retired["payloads"].append(
            {
                **replaced,
                "name": "registryctl-v1.2.3-linux-amd64",
            }
        )

        with self.assertRaisesRegex(
            self.module.CandidateError,
            "payload inventory.*missing.*evidence-v1.2.3-linux-amd64.*"
            "unexpected.*registryctl-v1.2.3-linux-amd64",
        ):
            self.module.validate_candidate_manifest(retired, now=self.now)

        docs_payload = copy.deepcopy(candidate)
        docs_payload["release"]["version"] = "0.19.0"
        docs_payload["release"]["tag"] = "v0.19.0"
        docs_payload.pop("components")
        docs_payload.pop("docs")
        docs_payload["payloads"] = [
            item for item in docs_payload["payloads"] if item["kind"] != "docs"
        ]
        docs_payload["payloads"].append(
            {
                "name": "registry-docs-v1.2.3.tar.gz",
                "kind": "docs",
                "size": 1,
                "sha256": "9" * 64,
            }
        )
        with self.assertRaisesRegex(
            self.module.CandidateError,
            "payloads.*kind is unsupported",
        ):
            self.module.validate_candidate_manifest(docs_payload, now=self.now)

    def test_relay_installer_payloads_begin_after_v0_19_0(self) -> None:
        historical = self.module._release_payload_inventory("0.19.0")
        current = self.module._release_payload_inventory("0.19.1")

        self.assertNotIn("relay-v0.19.0-install.sh", historical)
        self.assertNotIn("relay-install.sh", historical)
        self.assertNotIn("registry-docs-v0.19.0.tar.gz", historical)
        self.assertEqual("installer", current["relay-v0.19.1-install.sh"])
        self.assertEqual("installer", current["relay-install.sh"])
        self.assertEqual("docs", current["registry-docs-v0.19.1.tar.gz"])

    def test_relay_client_payloads_begin_after_v0_19_0(self) -> None:
        historical = self.module._release_payload_inventory("0.19.0")
        current = self.module._release_payload_inventory("0.19.1")

        self.assertNotIn(
            "relay-client-node-v0.19.0-linux-amd64-glibc.tgz", historical
        )
        self.assertNotIn(
            "registry_relay_client-0.19.0-cp310-abi3-linux_x86_64.whl",
            historical,
        )
        self.assertEqual(
            "client-package",
            current["relay-client-node-v0.19.1-linux-amd64-glibc.tgz"],
        )
        self.assertEqual(
            "client-package",
            current["registry_relay_client-0.19.1-cp310-abi3-linux_x86_64.whl"],
        )

    def test_client_registry_payloads_begin_with_v0_21_1(self) -> None:
        historical = self.module._release_payload_inventory("0.21.0")
        current = self.module._release_payload_inventory("0.21.1")

        self.assertNotIn("registrystack-relay-client-0.21.0.tgz", historical)
        self.assertIn(
            "registry_relay_client-0.21.0-cp310-abi3-linux_x86_64.whl",
            historical,
        )
        self.assertNotIn(
            "registry_relay_client-0.21.1-cp310-abi3-linux_x86_64.whl",
            current,
        )
        self.assertEqual(
            "client-package",
            current[
                "registry_relay_client-0.21.1-cp310-abi3-manylinux_2_17_x86_64.manylinux2014_x86_64.whl"
            ],
        )
        self.assertEqual(
            "client-package",
            current[
                "registry_evidence_client-0.21.1-cp310-abi3-manylinux_2_17_aarch64.manylinux2014_aarch64.whl"
            ],
        )
        self.assertEqual(
            "client-package",
            current["registrystack-relay-client-0.21.1.tgz"],
        )
        self.assertEqual(
            "client-package",
            current[
                "registrystack-relay-client-linux-x64-gnu-0.21.1.tgz"
            ],
        )
        self.assertEqual(
            "client-package",
            current["registrystack-evidence-client-0.21.1.tgz"],
        )
        self.assertEqual(
            "client-package",
            current[
                "registrystack-evidence-client-linux-x64-gnu-0.21.1.tgz"
            ],
        )

    def test_discovery_client_payloads_begin_with_v0_23_0(self) -> None:
        historical = self.module._release_payload_inventory("0.22.0")
        current = self.module._release_payload_inventory("0.23.0")

        self.assertNotIn(
            "discovery-client-node-v0.22.0-linux-amd64-glibc.tgz", historical
        )
        self.assertNotIn(
            "registry_discovery_client-0.22.0-cp310-abi3-manylinux_2_17_x86_64.manylinux2014_x86_64.whl",
            historical,
        )
        self.assertEqual(
            "client-package",
            current["discovery-client-node-v0.23.0-linux-amd64-glibc.tgz"],
        )
        self.assertEqual(
            "client-package",
            current[
                "registry_discovery_client-0.23.0-cp310-abi3-manylinux_2_17_x86_64.manylinux2014_x86_64.whl"
            ],
        )
        self.assertEqual(
            "client-package",
            current["registrystack-discovery-client-0.23.0.tgz"],
        )
        self.assertEqual(
            "client-package",
            current["registrystack-discovery-client-linux-x64-gnu-0.23.0.tgz"],
        )

    def test_discovery_runtime_payload_begins_with_v0_24_0(self) -> None:
        historical = self.module._release_payload_inventory("0.23.0")
        current = self.module._release_payload_inventory("0.24.0")

        self.assertNotIn("discovery-v0.23.0-linux-amd64", historical)
        self.assertEqual("binary", current["discovery-v0.24.0-linux-amd64"])

    def test_macos_fips_binary_bundles_begin_with_v0_33_0(self) -> None:
        binaries = ("evidence", "evidencectl", "evidence-oid4vci",
                    "breg", "bregctl", "casework", "caseworkctl")
        for version in ("0.32.0", "0.33.0", "1.0.0"):
            inventory = self.module._release_payload_inventory(version)
            for binary in binaries:
                stem = f"{binary}-v{version}-macos-arm64"
                if version == "0.32.0":
                    self.assertEqual("binary", inventory[stem])
                    self.assertNotIn(f"{stem}.tar.gz", inventory)
                else:
                    self.assertNotIn(stem, inventory)
                    self.assertEqual("binary", inventory[f"{stem}.tar.gz"])
                self.assertEqual("binary", inventory[f"{binary}-v{version}-linux-amd64"])

        historical = self.module._release_payload_inventory("0.38.0")
        self.assertEqual(
            "binary", historical["relayctl-v0.38.0-macos-arm64.tar.gz"]
        )
        self.assertNotIn(
            "relayctl-v1.0.0-linux-amd64",
            self.module._release_payload_inventory("1.0.0"),
        )

    def test_breg_payloads_begin_with_v0_26_0(self) -> None:
        historical = self.module._release_payload_inventory("0.25.0")
        current = self.module._release_payload_inventory("0.26.0")

        self.assertNotIn("breg-v0.25.0-linux-amd64", historical)
        for platform in ("linux-amd64", "linux-arm64", "macos-arm64"):
            self.assertEqual(
                "binary",
                current[f"breg-v0.26.0-{platform}"],
            )
            self.assertEqual(
                "binary",
                current[f"bregctl-v0.26.0-{platform}"],
            )
        self.assertEqual(
            "installer", current["breg-v0.26.0-install.sh"]
        )
        self.assertEqual("installer", current["breg-install.sh"])

    def test_unified_client_replaces_individual_packages_after_v0_26_0(self) -> None:
        historical = self.module._release_payload_inventory("0.26.0")
        current = self.module._release_payload_inventory("0.26.1")

        self.assertIn("registrystack-relay-client-0.26.0.tgz", historical)
        self.assertNotIn("registrystack-relay-client-0.26.1.tgz", current)
        self.assertNotIn(
            "registry_relay_client-0.26.1-cp310-abi3-manylinux_2_17_x86_64.manylinux2014_x86_64.whl",
            current,
        )
        self.assertEqual(
            "client-package", current["registrystack-client-0.26.1.tgz"]
        )
        self.assertEqual(
            "client-package",
            current["registrystack-client-linux-x64-gnu-0.26.1.tgz"],
        )
        self.assertEqual(
            "client-package",
            current[
                "registry_stack_client-0.26.1-cp310-abi3-manylinux_2_17_x86_64.manylinux2014_x86_64.whl"
            ],
        )

    def test_unified_wheels_use_the_311_stable_abi_from_v0_41_0(self) -> None:
        historical = self.module._release_payload_inventory("0.40.0")
        current = self.module._release_payload_inventory("0.41.0")
        platform = "manylinux_2_17_x86_64.manylinux2014_x86_64"

        self.assertEqual(
            "client-package",
            historical[f"registry_stack_client-0.40.0-cp310-abi3-{platform}.whl"],
        )
        self.assertNotIn(
            f"registry_stack_client-0.40.0-cp311-abi3-{platform}.whl", historical
        )
        self.assertEqual(
            "client-package",
            current[f"registry_stack_client-0.41.0-cp311-abi3-{platform}.whl"],
        )
        self.assertNotIn(
            f"registry_stack_client-0.41.0-cp310-abi3-{platform}.whl", current
        )

    def test_v2_security_evidence_members_follow_candidate_images(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            current_path = root / "current.tar.gz"
            current_members = security_evidence_members(("relay",))
            current_path.write_bytes(
                security_evidence_tar(sorted(current_members.items()))
            )
            current_refs = {
                "relay": (
                    "ghcr.io/registrystack/relay-candidate@"
                    f"{IMAGE_DIGEST}"
                )
            }
            self.module.validate_security_evidence_archive(
                current_path,
                product_image_refs=current_refs,
                product_scan_sha256={
                    "relay": sha256(
                        current_members["grype/relay.grype.json"]
                    )
                },
                advisory_sha256=sha256(
                    current_members["advisory-verdict.json"]
                ),
            )

    def test_official_runtime_image_roster_begins_at_v0_21(self) -> None:
        for version in ("0.19.0", "0.20.0", "0.20.1"):
            with self.subTest(version=version):
                self.assertEqual(
                    {"relay"},
                    self.module._candidate_image_names(version),
                )
        self.assertEqual(
            {"evidence", "mint", "relay"},
            self.module._candidate_image_names("0.21.0"),
        )

    def test_discovery_runtime_image_joins_the_roster_at_v0_24(self) -> None:
        for version in ("0.21.0", "0.22.0", "0.23.0"):
            with self.subTest(version=version):
                self.assertEqual(
                    {"evidence", "mint", "relay"},
                    self.module._candidate_image_names(version),
                )
        self.assertEqual(
            {"discovery", "evidence", "mint", "relay"},
            self.module._candidate_image_names("0.24.0"),
        )

    def test_breg_image_joins_the_roster_at_v0_26(self) -> None:
        self.assertEqual(
            {"discovery", "evidence", "mint", "relay"},
            self.module._candidate_image_names("0.25.0"),
        )
        self.assertEqual(
            {"discovery", "evidence", "mint", "breg", "relay"},
            self.module._candidate_image_names("0.26.0"),
        )

    def test_casework_joins_only_the_future_v0_30_roster(self) -> None:
        self.assertNotIn("casework", self.module._candidate_image_names("0.29.0"))
        self.assertEqual(
            {"breg", "casework", "discovery", "evidence", "mint", "relay"},
            self.module._candidate_image_names("0.30.0"),
        )
        historical = self.module._release_payload_inventory("0.29.0")
        future = self.module._release_payload_inventory("0.30.0")
        self.assertNotIn("casework-v0.29.0-linux-amd64", historical)
        for platform in ("linux-amd64", "linux-arm64", "macos-arm64"):
            self.assertEqual("binary", future[f"casework-v0.30.0-{platform}"])
            self.assertEqual("binary", future[f"caseworkctl-v0.30.0-{platform}"])
        self.assertEqual("installer", future["casework-v0.30.0-install.sh"])
        self.assertEqual("installer", future["casework-install.sh"])

    def test_third_party_notices_join_only_the_v0_33_roster(self) -> None:
        historical = self.module._release_payload_inventory("0.32.0")
        current = self.module._release_payload_inventory("0.33.0")

        self.assertNotIn("THIRD_PARTY_NOTICES", historical)
        self.assertEqual("notice", current["THIRD_PARTY_NOTICES"])

    def test_scheduling_image_joins_only_the_v0_33_roster(self) -> None:
        self.assertNotIn("scheduling", self.module._candidate_image_names("0.32.0"))
        self.assertEqual(
            {
                "breg",
                "casework",
                "discovery",
                "evidence",
                "relay",
                "scheduling",
            },
            self.module._candidate_image_names("0.33.0"),
        )
        self.assertNotIn(
            "scheduling-v0.33.0-linux-amd64",
            self.module._release_payload_inventory("0.33.0"),
        )

    def test_schedulingctl_joins_only_the_v0_36_roster(self) -> None:
        historical = self.module._release_payload_inventory("0.35.0")
        current = self.module._release_payload_inventory("0.36.0")

        self.assertFalse(
            [name for name in historical if name.startswith("schedulingctl-")]
        )
        self.assertEqual(
            {
                "schedulingctl-v0.36.0-linux-amd64": "binary",
                "schedulingctl-v0.36.0-linux-arm64": "binary",
                "schedulingctl-v0.36.0-macos-arm64.tar.gz": "binary",
            },
            {
                name: kind
                for name, kind in current.items()
                if name.startswith("schedulingctl-")
            },
        )
        self.assertFalse([name for name in current if name.startswith("scheduling-")])
        self.assertEqual(
            {name.replace("0.35.0", "0.36.0"): kind for name, kind in historical.items()},
            {
                name: kind
                for name, kind in current.items()
                if not name.startswith("schedulingctl-")
            },
        )

    def test_scheduling_installer_joins_only_the_v0_42_roster(self) -> None:
        historical = self.module._release_payload_inventory("0.41.0")
        current = self.module._release_payload_inventory("0.42.0")

        self.assertFalse(
            [name for name in historical if name.startswith("scheduling") and name.endswith(".sh")]
        )
        self.assertEqual(
            {
                "scheduling-v0.42.0-install.sh": "installer",
                "scheduling-install.sh": "installer",
            },
            {
                name: kind
                for name, kind in current.items()
                if name.startswith("scheduling") and name.endswith("install.sh")
            },
        )
        # The installer offers only what the release publishes per platform:
        # the runtime on Linux amd64 and schedulingctl on all three.
        self.assertEqual(
            {
                "scheduling-v0.42.0-linux-amd64",
                "schedulingctl-v0.42.0-linux-amd64",
                "schedulingctl-v0.42.0-linux-arm64",
                "schedulingctl-v0.42.0-macos-arm64.tar.gz",
            },
            {
                name
                for name, kind in current.items()
                if kind == "binary" and name.startswith("scheduling")
            },
        )

    def test_render_and_oid4vci_images_join_only_the_v0_38_roster(self) -> None:
        self.hold_out("BREG_SERVICES_FIRST_RELEASE")
        self.hold_out("MESSAGING_FIRST_RELEASE")
        historical_images = self.module._candidate_image_names("0.37.99")
        current_images = self.module._candidate_image_names("0.38.0")
        self.assertNotIn("registry-render", historical_images)
        self.assertNotIn("evidence-oid4vci", historical_images)
        self.assertEqual(
            historical_images | {"registry-render", "evidence-oid4vci"},
            current_images,
        )

        historical_payloads = self.module._release_payload_inventory("0.37.99")
        current_payloads = self.module._release_payload_inventory("0.38.0")
        self.assertNotIn(
            "registry-render-v0.37.99-linux-amd64", historical_payloads
        )
        self.assertNotIn("discoveryctl-v0.37.99-linux-amd64", historical_payloads)
        self.assertNotIn("scheduling-v0.37.99-linux-amd64", historical_payloads)
        self.assertEqual(
            "binary", current_payloads["scheduling-v0.38.0-linux-amd64"]
        )
        self.assertEqual(
            "binary", current_payloads["registry-render-v0.38.0-linux-amd64"]
        )
        self.assertEqual(
            "binary", current_payloads["evidence-oid4vci-v0.38.0-linux-amd64"]
        )
        self.assertEqual(
            "binary", current_payloads["discoveryctl-v0.38.0-linux-amd64"]
        )

        required = self.module._security_evidence_required_files(current_images)
        for image in ("registry-render", "evidence-oid4vci"):
            with self.subTest(image=image):
                self.assertTrue(
                    {
                        f"image-sbom/{image}.spdx.json",
                        f"syft/{image}.syft.json",
                        f"grype/{image}.grype.json",
                    }.issubset(required)
                )

    @roster_patch("release_roster.COORDINATOR_FIRST_RELEASE", (0, 42, 0))
    def test_image_operator_tools_join_only_the_v0_36_images(self) -> None:
        for version in ("0.33.0", "0.35.0", "0.35.9"):
            with self.subTest(version=version):
                self.assertEqual({}, self.module.image_operator_tools(version))
        self.assertEqual(
            {
                "breg": "bregctl",
                "casework": "caseworkctl",
                "scheduling": "schedulingctl",
            },
            self.module.image_operator_tools("0.36.0"),
        )
        self.assertEqual(
            {
                "breg": "bregctl",
                "casework": "caseworkctl",
                "scheduling": "schedulingctl",
            },
            self.module.image_operator_tools("0.37.99"),
        )
        # The Messaging image carries messagingctl only from its first release.
        for version in ("0.38.0", "0.41.99"):
            with self.subTest(version=version):
                self.assertEqual(
                    {
                        "breg": "bregctl",
                        "casework": "caseworkctl",
                        "scheduling": "schedulingctl",
                        "messaging": "messagingctl",
                    },
                    self.module.image_operator_tools(version),
                )
        # The Coordinator image carries coordinatorctl only from its first release.
        for version in ("0.42.0", "0.56.0"):
            with self.subTest(version=version):
                self.assertEqual(
                    {
                        "breg": "bregctl",
                        "casework": "caseworkctl",
                        "scheduling": "schedulingctl",
                        "messaging": "messagingctl",
                        "coordinator": "coordinatorctl",
                    },
                    self.module.image_operator_tools(version),
                )
        # The Document Store image carries documentsctl from v0.57.0.
        for version in ("0.57.0", "1.0.0"):
            with self.subTest(version=version):
                self.assertEqual(
                    {
                        "breg": "bregctl",
                        "casework": "caseworkctl",
                        **({"scheduling": "schedulingctl", "messaging": "messagingctl",
                            "coordinator": "coordinatorctl"} if version == "0.57.0" else
                           {"booking": "bookingctl", "notifications": "notificationsctl"}),
                        "documents": "documentsctl",
                    },
                    self.module.image_operator_tools(version),
                )

    @roster_patch("release_roster.COORDINATOR_FIRST_RELEASE", (0, 42, 0))
    def test_image_operator_tools_cli_emits_image_and_tool_pairs(self) -> None:
        for version, expected in (
            ("0.35.0", ""),
            (
                "0.36.0",
                "breg=bregctl casework=caseworkctl scheduling=schedulingctl\n",
            ),
            (
                "0.37.0",
                "breg=bregctl casework=caseworkctl scheduling=schedulingctl\n",
            ),
            (
                "0.38.0",
                "breg=bregctl casework=caseworkctl messaging=messagingctl "
                "scheduling=schedulingctl\n",
            ),
            (
                "0.42.0",
                "breg=bregctl casework=caseworkctl coordinator=coordinatorctl "
                "messaging=messagingctl scheduling=schedulingctl\n",
            ),
        ):
            with self.subTest(version=version):
                stdout = io.StringIO()
                with redirect_stdout(stdout), redirect_stderr(io.StringIO()):
                    result = self.module.main(
                        ["image-operator-tools", "--version", version]
                    )
                self.assertEqual(0, result)
                self.assertEqual(expected, stdout.getvalue())

    def test_messaging_joins_only_the_rosters_from_its_first_release(self) -> None:
        self.hold_out("BREG_SERVICES_FIRST_RELEASE")
        self.hold_out("RENDER_FIRST_RELEASE")
        self.hold_out("EVIDENCE_OID4VCI_IMAGE_FIRST_RELEASE")
        self.assertEqual(
            self.module._candidate_image_names("0.33.0"),
            self.module._candidate_image_names("0.36.0"),
        )
        self.assertEqual(
            self.module._candidate_image_names("0.37.99") | {"messaging"},
            self.module._candidate_image_names("0.38.0"),
        )
        historical = self.module._release_payload_inventory("0.37.99")
        self.assertFalse(any(name.startswith("messaging") for name in historical))
        current = self.module._release_payload_inventory("0.38.0")
        self.assertEqual(
            {
                "messaging-v0.38.0-linux-amd64": "binary",
                "messagingctl-v0.38.0-linux-amd64": "binary",
            },
            {
                name: kind
                for name, kind in current.items()
                if name.startswith("messaging")
            },
        )

    @roster_patch("release_roster.COORDINATOR_FIRST_RELEASE", (0, 42, 0))
    def test_no_version_ships_messaging_until_the_roster_names_a_first_release(
        self,
    ) -> None:
        self.hold_out("BREG_SERVICES_FIRST_RELEASE")
        with mock.patch.object(
            self.module.release_roster, "MESSAGING_FIRST_RELEASE", None
        ):
            for version in ("0.35.0", "0.36.0", "1.0.0"):
                with self.subTest(version=version):
                    parsed = tuple(int(part) for part in version.split("."))
                    expected_images = set(self.module.SCHEDULING_RUNTIME_IMAGE_NAMES)
                    if not self.module.release_roster.relay_in_release(parsed):
                        expected_images.discard("relay")
                    if self.module.release_roster.render_in_release(parsed):
                        expected_images |= self.module.RENDER_RUNTIME_IMAGE_NAMES
                    if self.module.release_roster.evidence_oid4vci_image_in_release(
                        parsed
                    ):
                        expected_images |= (
                            self.module.EVIDENCE_OID4VCI_RUNTIME_IMAGE_NAMES
                        )
                    if self.module.release_roster.coordinator_in_release(parsed):
                        expected_images |= (
                            self.module.COORDINATOR_RUNTIME_IMAGE_NAMES
                        )
                    if self.module.release_roster.session_image_in_release(parsed):
                        expected_images |= {"registry-session"}
                    if version == "1.0.0":
                        expected_images.update(
                            {"functions-host", "registry-compact", "registry-service-runtime", "registry-service-tools"}
                        )
                    if self.module.release_roster.evidence_oid4vp_in_release(parsed):
                        expected_images |= (
                            self.module.EVIDENCE_OID4VP_RUNTIME_IMAGE_NAMES
                        )
                    if self.module.release_roster.documents_image_in_release(parsed):
                        expected_images |= self.module.DOCUMENTS_RUNTIME_IMAGE_NAMES
                    if version == "1.0.0":
                        expected_images = {self.module.release_roster.PRODUCT_NAMES.get(item, item)
                                           for item in expected_images}
                    self.assertEqual(
                        expected_images,
                        self.module._candidate_image_names(version),
                    )
                    self.assertFalse(
                        any(
                            name.startswith("messaging")
                            for name in self.module._release_payload_inventory(
                                version
                            )
                        )
                    )
                    stdout = io.StringIO()
                    with redirect_stdout(stdout), redirect_stderr(io.StringIO()):
                        result = self.module.main(
                            ["image-names", "--version", version]
                        )
                    self.assertEqual(0, result)
                    self.assertNotIn("messaging", stdout.getvalue().split())
                    self.assertNotIn(
                        "messaging", self.module.image_operator_tools(version)
                    )
                    stdout = io.StringIO()
                    with redirect_stdout(stdout), redirect_stderr(io.StringIO()):
                        result = self.module.main(
                            ["image-operator-tools", "--version", version]
                        )
                    self.assertEqual(0, result)
                    self.assertNotIn("messagingctl", stdout.getvalue())

    @roster_patch("release_roster.COORDINATOR_FIRST_RELEASE", (0, 42, 0))
    def test_coordinator_joins_only_the_rosters_from_its_first_release(self) -> None:
        self.hold_out("SCHEDULING_INSTALLER_FIRST_RELEASE")
        self.assertEqual(
            self.module._candidate_image_names("0.41.99") | {"coordinator"},
            self.module._candidate_image_names("0.42.0"),
        )
        self.assertNotIn("coordinator", self.module._candidate_image_names("0.41.0"))
        self.assertNotIn(
            "coordinator", self.module.image_operator_tools("0.41.0")
        )
        self.assertEqual(
            "coordinatorctl", self.module.image_operator_tools("0.42.0")["coordinator"]
        )
        historical = self.module._release_payload_inventory("0.41.0")
        self.assertFalse(any(name.startswith("coordinator") for name in historical))
        current = self.module._release_payload_inventory("0.42.0")
        self.assertEqual(
            {
                "coordinator-v0.42.0-linux-amd64": "binary",
                "coordinatorctl-v0.42.0-linux-amd64": "binary",
            },
            {
                name: kind
                for name, kind in current.items()
                if name.startswith("coordinator")
            },
        )
        self.assertEqual(
            {name.replace("0.41.0", "0.42.0"): kind for name, kind in historical.items()},
            {
                name: kind
                for name, kind in current.items()
                if not name.startswith("coordinator")
            },
        )
        required = self.module._security_evidence_required_files(
            self.module._candidate_image_names("0.42.0")
        )
        self.assertTrue(
            {
                "image-sbom/coordinator.spdx.json",
                "syft/coordinator.syft.json",
                "grype/coordinator.grype.json",
            }.issubset(required)
        )
        self.assertTrue(
            {
                "image-sbom/coordinator.spdx.json",
                "syft/coordinator.syft.json",
                "grype/coordinator.grype.json",
            }.issubset(self.module.SECURITY_EVIDENCE_REQUIRED_FILES)
        )

    def test_coordinator_image_hold_is_independent_of_binary_distribution(
        self,
    ) -> None:
        with mock.patch.object(
            self.module.release_roster, "COORDINATOR_FIRST_RELEASE", None
        ):
            for version in ("0.42.0", "1.0.0"):
                with self.subTest(version=version):
                    self.assertNotIn(
                        "coordinator", self.module._candidate_image_names(version)
                    )
                    self.assertEqual(
                        self.module.release_roster.coordinator_binaries_in_release(self.module.release_roster.parse_version(version)),
                        any(
                            name.startswith("coordinator")
                            for name in self.module._release_payload_inventory(
                                version
                            )
                        )
                    )
                    self.assertNotIn(
                        "coordinator", self.module.image_operator_tools(version)
                    )
                    stdout = io.StringIO()
                    with redirect_stdout(stdout), redirect_stderr(io.StringIO()):
                        result = self.module.main(
                            ["image-names", "--version", version]
                        )
                    self.assertEqual(0, result)
                    self.assertNotIn("coordinator", stdout.getvalue().split())

    def test_adapter_image_is_absent_from_every_roster_while_held(self) -> None:
        self.assertIsNone(self.module.release_roster.ADAPTER_IMAGE_FIRST_RELEASE)
        held_images = {
            "breg", "breg-mcp", "breg-review", "casework", "discovery", "evidence",
            "evidence-oid4vci", "messaging", "registry-render", "scheduling",
        }
        held_tools = {
            "breg": "bregctl",
            "casework": "caseworkctl",
            "scheduling": "schedulingctl",
            "messaging": "messagingctl",
        }
        with mock.patch.object(
            self.module.release_roster, "COORDINATOR_FIRST_RELEASE", None
        ):
            for version in ("0.48.0", "1.0.0"):
                with self.subTest(version=version):
                    expected_images = held_images | (
                        {
                            "registry-session", "evidence-oid4vp", "functions-host",
                            "documents", "registry-compact", "registry-service-runtime", "registry-service-tools",
                        }
                        if version == "1.0.0"
                        else set()
                    )
                    expected_tools = held_tools | (
                        {"documents": "documentsctl"} if version == "1.0.0" else {}
                    )
                    if version == "1.0.0":
                        rename = self.module.release_roster.PRODUCT_NAMES
                        expected_images -= {"breg-mcp", "breg-review"}
                        expected_images = {rename.get(item, item) for item in expected_images}
                        expected_tools = {rename.get(key, key): rename.get(value, value)
                                          for key, value in expected_tools.items()}
                    self.assertEqual(
                        expected_images, self.module._candidate_image_names(version)
                    )
                    self.assertEqual(
                        expected_tools, self.module.image_operator_tools(version)
                    )
                    stdout = io.StringIO()
                    with redirect_stdout(stdout), redirect_stderr(io.StringIO()):
                        result = self.module.main(
                            ["image-names", "--version", version, "--unit", "stack"]
                        )
                    self.assertEqual(0, result)
                    self.assertEqual(expected_images, set(stdout.getvalue().split()))
                    required = self.module._security_evidence_required_files(
                        self.module._candidate_image_names(version)
                    )
                    self.assertFalse(any("adapter" in name for name in required))

    def test_browser_and_node_client_tarballs_are_distinct_from_v0_49_0(self) -> None:
        previous = self.module._release_payload_inventory("0.48.0")
        current = self.module._release_payload_inventory("0.49.0")
        self.assertEqual("client-package", previous["registrystack-client-0.48.0.tgz"])
        self.assertNotIn("registrystack-client-node-0.48.0.tgz", previous)
        for name in (
            "registrystack-client-0.49.0.tgz",
            "registrystack-client-node-0.49.0.tgz",
            "registrystack-client-node-linux-x64-gnu-0.49.0.tgz",
        ):
            self.assertEqual("client-package", current[name])
        self.assertNotIn("registrystack-client-linux-x64-gnu-0.49.0.tgz", current)
        self.assertNotIn("registrystack-web-client-0.49.0.tgz", current)

    @roster_patch("release_roster.ADAPTER_IMAGE_FIRST_RELEASE", (0, 49, 0))
    def test_adapter_image_joins_the_rosters_from_its_first_release(self) -> None:
        self.hold_out("COORDINATOR_FIRST_RELEASE")
        before = self.module._candidate_image_names("0.48.0")
        self.assertNotIn("adapter", before)
        self.assertEqual(
            before | {"adapter"}, self.module._candidate_image_names("0.49.0")
        )
        self.assertNotIn("adapter", self.module.image_operator_tools("0.48.0"))
        self.assertEqual(
            "adapterctl", self.module.image_operator_tools("0.49.0")["adapter"]
        )
        stdout = io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(io.StringIO()):
            result = self.module.main(
                ["image-names", "--version", "0.49.0", "--unit", "stack"]
            )
        self.assertEqual(0, result)
        self.assertIn("adapter", stdout.getvalue().split())
        evidence = {
            "image-sbom/adapter.spdx.json",
            "syft/adapter.syft.json",
            "grype/adapter.grype.json",
        }
        self.assertTrue(
            evidence.issubset(
                self.module._security_evidence_required_files(
                    self.module._candidate_image_names("0.49.0")
                )
            )
        )
        self.assertTrue(evidence.issubset(self.module.SECURITY_EVIDENCE_REQUIRED_FILES))
        # Adapter image onboarding keeps the existing binary payloads.
        def non_client_payloads(version: str) -> dict[str, str]:
            return {
                name.replace(version, "<version>"): kind
                for name, kind in self.module._release_payload_inventory(version).items()
                if kind != "client-package"
            }

        self.assertEqual(non_client_payloads("0.48.0"), non_client_payloads("0.49.0"))

    @roster_patch("release_roster.ADAPTER_IMAGE_FIRST_RELEASE", (0, 49, 0))
    def test_adapter_onboarding_stays_closed_until_external_setup(self) -> None:
        self.hold_out("COORDINATOR_FIRST_RELEASE")
        root = self.onboarding_repository()
        shutil.copy2(
            ROOT / "release/docker/Dockerfile.adapter",
            root / "release/docker/Dockerfile.adapter",
        )
        with self.assertRaisesRegex(
            self.module.CandidateError, "adapter advisory baseline is missing"
        ):
            self.module.check_image_onboarding(root, "0.49.0")
        with self.assertRaisesRegex(
            self.module.CandidateError,
            "CANDIDATE_PACKAGES must contain adapter-candidate",
        ):
            self.module.check_image_onboarding(
                root, "0.49.0", allow_missing_baseline=True
            )
        cleanup = root / "release/scripts/cleanup-release-candidates.py"
        cleanup.write_text(
            cleanup.read_text(encoding="utf-8").replace(
                '    "messaging-candidate",\n',
                '    "messaging-candidate",\n    "adapter-candidate",\n',
            ),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(
            self.module.CandidateError, "PUBLIC_PACKAGES must contain adapter"
        ):
            self.module.check_image_onboarding(
                root, "0.49.0", allow_missing_baseline=True
            )
        # The canonical recipe stages the runtime and its operator tool.
        for staged in ("adapter", "adapterctl"):
            recipe = root / "release/scripts/build-release-binaries.sh"
            original = recipe.read_text(encoding="utf-8")
            line = f"cp target/release/{staged} dist/image-bin/{staged}"
            self.assertIn(line, original)
            recipe.write_text(
                original.replace(line, f"cp target/release/{staged} dist/image-bin/wrong-{staged}"),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(
                self.module.CandidateError,
                f"canonical binary recipe must stage dist/image-bin/{staged}",
            ):
                self.module.check_image_onboarding(
                    root, "0.49.0", allow_missing_baseline=True
                )
            recipe.write_text(original, encoding="utf-8")

    def test_document_store_joins_the_payload_from_its_first_release_without_an_image(
        self,
    ) -> None:
        roster = self.module.release_roster

        def surface(version: str) -> tuple:
            return (
                self.module._release_payload_inventory(version),
                self.module._release_payload_inventory(version, nightly=True),
                self.module._candidate_image_names(version),
                self.module.image_operator_tools(version),
            )

        with (
            mock.patch.object(roster, "DOCUMENTS_FIRST_RELEASE", None),
            mock.patch.object(roster, "DOCUMENTS_IMAGE_FIRST_RELEASE", None),
        ):
            held = {version: surface(version) for version in ("0.56.0", "0.57.0")}
        added = {
            f"{binary}-v0.57.0-{platform}": "binary"
            for binary in ("documents", "documentsctl")
            for platform in ("linux-amd64", "linux-arm64", "macos-arm64.tar.gz")
        } | {
            "documents-v0.57.0-install.sh": "installer",
            "documents-install.sh": "installer",
        }
        with (
            mock.patch.object(roster, "DOCUMENTS_FIRST_RELEASE", (0, 57, 0)),
            mock.patch.object(roster, "DOCUMENTS_IMAGE_FIRST_RELEASE", None),
        ):
            # An earlier release keeps its candidate roster unchanged.
            self.assertEqual(held["0.56.0"], surface("0.56.0"))
            inventory, nightly, images, tools = surface("0.57.0")
            self.assertEqual(held["0.57.0"][0] | added, inventory)
            self.assertEqual(held["0.57.0"][1] | added, nightly)
            self.assertEqual(held["0.57.0"][2], images)
            self.assertEqual(held["0.57.0"][3], tools)
            with mock.patch.object(roster, "DOCUMENTS_IMAGE_FIRST_RELEASE", (0, 57, 0)):
                self.assertEqual(
                    held["0.57.0"][2] | {"documents"},
                    self.module._candidate_image_names("0.57.0"),
                )
                self.assertEqual(
                    "documentsctl", self.module.image_operator_tools("0.57.0")["documents"]
                )
                self.assertEqual(held["0.56.0"][2], self.module._candidate_image_names("0.56.0"))

    def test_document_store_image_onboarding_requires_its_package_and_baseline(
        self,
    ) -> None:
        # The Dockerfile, the staged binaries, the image recipe and the private
        # candidate package identity are in place; the reviewed advisory
        # baseline is the last onboarding input.
        names = self.module._candidate_image_names("0.63.0")
        self.assertIn("documents", names)
        root = self.root / "onboarding-documents"
        paths = [
            "release/scripts/build-release-binaries.sh",
            "release/scripts/build-release-image.sh",
            "release/scripts/cleanup-release-candidates.py",
        ]
        for image_name in names:
            if image_name == "functions-host":
                paths.extend(
                    f"deploy/examples/business-registration/{filename}"
                    for filename in (
                        "Dockerfile",
                        ".dockerignore",
                        "package.json",
                        "package-lock.json",
                        "host.mjs",
                        "migrations.mjs",
                        "store.mjs",
                        "static-types.json",
                        "egress-fetch.mjs",
                    )
                )
            else:
                paths.append(f"release/docker/Dockerfile.{image_name}")
            if image_name not in {"documents", "booking", "notifications", "registry-document-generation"}:
                paths.append(f"release/security/{image_name}-advisory-baseline.json")
        for relative_path in paths:
            destination = root / relative_path
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / relative_path, destination)
        self.current_onboarding_fixture(root)
        self.assertEqual(
            names,
            self.module.check_image_onboarding(
                root, "0.63.0", allow_missing_baseline=True
            ),
        )
        with self.assertRaisesRegex(
            self.module.CandidateError, "documents advisory baseline is missing"
        ):
            self.module.check_image_onboarding(root, "0.63.0")
        self.without_candidate_packages(root, "documents")
        with self.assertRaisesRegex(
            self.module.CandidateError,
            "CANDIDATE_PACKAGES must contain documents-candidate",
        ):
            self.module.check_image_onboarding(
                root, "0.63.0", allow_missing_baseline=True
            )

    def test_document_store_binaries_and_image_ship_from_v0_57_0(
        self,
    ) -> None:
        # DOCUMENTS_FIRST_RELEASE adds the binaries and installer pair, and
        # DOCUMENTS_IMAGE_FIRST_RELEASE adds the image in the same release.
        self.assertEqual((0, 57, 0), self.module.release_roster.DOCUMENTS_FIRST_RELEASE)
        self.assertEqual(
            (0, 57, 0), self.module.release_roster.DOCUMENTS_IMAGE_FIRST_RELEASE
        )
        for version, released in (("0.44.0", False), ("0.56.0", False), ("0.57.0", True), ("1.0.0", True)):
            with self.subTest(version=version):
                self.assertEqual(
                    {"documents"} if released else set(),
                    {
                        name
                        for name in self.module._candidate_image_names(version)
                        if name.startswith("documents")
                    },
                )
                documents = {
                    name
                    for name in self.module._release_payload_inventory(version)
                    if name.startswith("documents")
                }
                expected = (
                    {
                        f"{binary}-v{version}-{platform}"
                        for binary in ("documents", "documentsctl")
                        for platform in ("linux-amd64", "linux-arm64", "macos-arm64.tar.gz")
                    }
                    | {f"documents-v{version}-install.sh", "documents-install.sh"}
                    if released
                    else set()
                )
                self.assertEqual(expected, documents)
                self.assertEqual(
                    {"documents": "documentsctl"} if released else {},
                    {
                        name: tool
                        for name, tool in self.module.image_operator_tools(version).items()
                        if name.startswith("documents")
                    },
                )

    def test_breg_services_join_only_the_rosters_from_their_first_release(
        self,
    ) -> None:
        self.hold_out("MESSAGING_FIRST_RELEASE")
        for version in ("0.35.0", "0.36.0", "0.37.99"):
            with self.subTest(version=version):
                names = self.module._candidate_image_names(version)
                self.assertNotIn("breg-mcp", names)
                self.assertNotIn("breg-review", names)
                inventory = self.module._release_payload_inventory(version)
                self.assertFalse(
                    any(name.startswith(("breg-mcp-", "breg-review-")) for name in inventory)
                )
        self.assertEqual(
            {
                "breg",
                "breg-mcp",
                "breg-review",
                "casework",
                "discovery",
                "evidence",
                "evidence-oid4vci",
                "relay",
                "registry-render",
                "scheduling",
            },
            self.module._candidate_image_names("0.38.0"),
        )
        inventory = self.module._release_payload_inventory("0.38.0")
        for service in ("breg-mcp", "breg-review"):
            for asset in (
                f"{service}-v0.38.0-linux-amd64",
                f"{service}-v0.38.0-linux-arm64",
                f"{service}-v0.38.0-macos-arm64.tar.gz",
            ):
                with self.subTest(asset=asset):
                    self.assertEqual("binary", inventory[asset])
            self.assertNotIn(f"{service}-v0.38.0-install.sh", inventory)
            self.assertNotIn(f"{service}-v0.38.0-macos-arm64", inventory)

    @roster_patch("release_roster.SESSION_FIRST_RELEASE", (0, 51, 0))
    def test_session_first_release_closes_native_platform_assets(self) -> None:
        old = self.module._release_payload_inventory("0.50.0")
        self.assertFalse(any(name.startswith("registry-session-") for name in old))
        current = self.module._release_payload_inventory("0.51.0")
        self.assertEqual(
            {
                "registry-session-v0.51.0-linux-amd64": "binary",
                "registry-session-v0.51.0-linux-arm64": "binary",
                "registry-session-v0.51.0-macos-arm64.tar.gz": "binary",
            },
            {name: kind for name, kind in current.items() if name.startswith("registry-session-")},
        )

    @roster_patch("release_roster.COORDINATOR_FIRST_RELEASE", (0, 42, 0))
    def test_no_version_ships_the_breg_services_until_the_roster_names_one(
        self,
    ) -> None:
        self.hold_out("MESSAGING_FIRST_RELEASE")
        with mock.patch.object(
            self.module.release_roster, "BREG_SERVICES_FIRST_RELEASE", None
        ):
            for version in ("0.36.0", "0.37.0", "1.0.0"):
                with self.subTest(version=version):
                    parsed = tuple(int(part) for part in version.split("."))
                    expected_images = set(self.module.SCHEDULING_RUNTIME_IMAGE_NAMES)
                    if not self.module.release_roster.relay_in_release(parsed):
                        expected_images.discard("relay")
                    if self.module.release_roster.render_in_release(parsed):
                        expected_images |= self.module.RENDER_RUNTIME_IMAGE_NAMES
                    if self.module.release_roster.evidence_oid4vci_image_in_release(
                        parsed
                    ):
                        expected_images |= (
                            self.module.EVIDENCE_OID4VCI_RUNTIME_IMAGE_NAMES
                        )
                    if self.module.release_roster.coordinator_in_release(parsed):
                        expected_images |= (
                            self.module.COORDINATOR_RUNTIME_IMAGE_NAMES
                        )
                    if self.module.release_roster.session_image_in_release(parsed):
                        expected_images |= {"registry-session"}
                    if version == "1.0.0":
                        expected_images.update(
                            {"functions-host", "registry-compact", "registry-service-runtime", "registry-service-tools"}
                        )
                    if self.module.release_roster.evidence_oid4vp_in_release(parsed):
                        expected_images |= (
                            self.module.EVIDENCE_OID4VP_RUNTIME_IMAGE_NAMES
                        )
                    if self.module.release_roster.documents_image_in_release(parsed):
                        expected_images |= self.module.DOCUMENTS_RUNTIME_IMAGE_NAMES
                    if version == "1.0.0":
                        expected_images = {self.module.release_roster.PRODUCT_NAMES.get(item, item)
                                           for item in expected_images}
                    self.assertEqual(
                        expected_images,
                        self.module._candidate_image_names(version),
                    )
                    self.assertFalse(
                        any(
                            name.startswith(("breg-mcp", "breg-review"))
                            for name in self.module._release_payload_inventory(
                                version
                            )
                        )
                    )
                    stdout = io.StringIO()
                    with redirect_stdout(stdout), redirect_stderr(io.StringIO()):
                        result = self.module.main(
                            ["image-names", "--version", version]
                        )
                    self.assertEqual(0, result)
                    names = stdout.getvalue().split()
                    self.assertNotIn("breg-mcp", names)
                    self.assertNotIn("breg-review", names)
                    # Historical rosters remain parseable, but current source no
                    # longer carries retired product Dockerfiles.

    def test_retirement_preserves_every_v0_30_release(self) -> None:
        for version, expected in (
            ("0.30.0", True),
            ("0.30.1", True),
            ("0.31.0", False),
        ):
            with self.subTest(version=version):
                self.assertEqual(expected, "mint" in self.module._candidate_image_names(version))
                inventory = self.module._release_payload_inventory(version)
                self.assertEqual(expected, f"mint-v{version}-linux-amd64" in inventory)

    @roster_patch("release_roster.COORDINATOR_FIRST_RELEASE", (0, 42, 0))
    def test_image_names_cli_emits_the_version_appropriate_roster(self) -> None:
        cases = (
            ("0.20.2", "relay\n"),
            ("0.21.0", "evidence mint relay\n"),
            ("0.24.0", "discovery evidence mint relay\n"),
            ("0.26.0", "breg discovery evidence mint relay\n"),
            ("0.29.0", "breg discovery evidence mint relay\n"),
            ("0.30.0", "breg casework discovery evidence mint relay\n"),
            ("0.30.1", "breg casework discovery evidence mint relay\n"),
            ("0.31.0", "breg casework discovery evidence relay\n"),
            ("0.32.0", "breg casework discovery evidence relay\n"),
            ("0.33.0", "breg casework discovery evidence relay scheduling\n"),
            ("0.34.0", "breg casework discovery evidence relay scheduling\n"),
            ("0.35.0", "breg casework discovery evidence relay scheduling\n"),
            ("0.36.0", "breg casework discovery evidence relay scheduling\n"),
            (
                "0.37.0",
                "breg casework discovery evidence relay scheduling\n",
            ),
            (
                "0.38.0",
                "breg breg-mcp breg-review casework discovery evidence "
                "evidence-oid4vci messaging registry-render relay scheduling\n",
            ),
            (
                "0.39.0",
                "breg breg-mcp breg-review casework discovery evidence "
                "evidence-oid4vci messaging registry-render scheduling\n",
            ),
            (
                "0.40.0",
                "breg breg-mcp breg-review casework discovery evidence "
                "evidence-oid4vci messaging registry-render scheduling\n",
            ),
            (
                "0.42.0",
                "breg breg-mcp breg-review casework coordinator discovery "
                "evidence evidence-oid4vci messaging registry-render "
                "scheduling\n",
            ),
        )
        for version, expected in cases:
            with self.subTest(version=version):
                stdout = io.StringIO()
                with redirect_stdout(stdout), redirect_stderr(io.StringIO()):
                    result = self.module.main(
                        ["image-names", "--version", version]
                    )
                self.assertEqual(0, result)
                self.assertEqual(expected, stdout.getvalue())

    def test_relay_payloads_end_after_v0_38_0(self) -> None:
        historical = self.module._release_payload_inventory("0.38.0")
        current = self.module._release_payload_inventory("0.39.0")

        self.assertIn("relay-v0.38.0-linux-amd64", historical)
        self.assertIn("relayctl-v0.38.0-linux-amd64", historical)
        self.assertIn("relay-v0.38.0-install.sh", historical)
        self.assertFalse(
            any(
                name.startswith(("relay-", "relayctl-", "registry-relay"))
                or "relay_client" in name
                or "relay-client" in name
                for name in current
            )
        )

    def test_product_images_require_their_own_onboarding(self) -> None:
        for name in ("booking", "notifications", "registry-document-generation"):
            with self.subTest(image=name):
                self.assertIn(name, self.module._candidate_image_names("0.63.0"))
                self.assertIn(name, self.module._supported_release_image_names(
                    ROOT / "release/scripts/build-release-image.sh"))
                self.assertIn(name, self.module._literal_string_roster(
                    ROOT / "release/scripts/cleanup-release-candidates.py", "PUBLIC_PACKAGES"))
                self.assertTrue((ROOT / f"release/docker/Dockerfile.{name}").is_file())
        with self.assertRaisesRegex(self.module.CandidateError, "booking advisory baseline is missing"):
            self.module.check_image_onboarding(ROOT, "0.63.0")
        with self.assertRaisesRegex(self.module.CandidateError, "must contain booking-candidate"):
            self.module.check_image_onboarding(ROOT, "0.63.0", allow_missing_baseline=True)

    def test_image_onboarding_accepts_every_current_version_roster(self) -> None:
        for version in ("0.39.0", "0.63.0"):
            with self.subTest(version=version):
                self.assertEqual(
                    self.module._candidate_image_names(version),
                    self.module.check_image_onboarding(self.onboarding_repository() if version == "0.39.0"
                                                       else self.current_onboarding_repository(), version),
                )

    def test_image_onboarding_after_0_30_0_requires_reviewed_casework_baseline(self) -> None:
        root = self.onboarding_repository()
        (root / "release/security/casework-advisory-baseline.json").unlink()
        with self.assertRaisesRegex(
            self.module.CandidateError,
            "casework advisory baseline is missing",
        ):
            self.module.check_image_onboarding(root, "0.39.0")
        self.assertEqual(
            self.module._candidate_image_names("0.39.0"),
            self.module.check_image_onboarding(
                root, "0.39.0", allow_missing_baseline=True
            ),
        )
        (root / "release/security/casework-advisory-baseline.json").write_text(
            json.dumps({"version": 4, "service": "casework"}), encoding="utf-8"
        )
        self.assertEqual(
            self.module._candidate_image_names("0.39.0"),
            self.module.check_image_onboarding(root, "0.39.0"),
        )

    def test_v0_33_scheduling_onboarding_requires_baseline_and_cleanup_entry(self) -> None:
        root = self.onboarding_repository()
        (root / "release/security/scheduling-advisory-baseline.json").unlink()
        with self.assertRaisesRegex(
            self.module.CandidateError,
            "scheduling advisory baseline is missing",
        ):
            self.module.check_image_onboarding(root, "0.39.0")
        self.assertEqual(
            self.module._candidate_image_names("0.39.0"),
            self.module.check_image_onboarding(
                root, "0.39.0", allow_missing_baseline=True
            ),
        )
        cleanup = root / "release/scripts/cleanup-release-candidates.py"
        cleanup.write_text(
            cleanup.read_text(encoding="utf-8").replace(
                '    "scheduling-candidate",\n', ""
            ),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(
            self.module.CandidateError,
            "CANDIDATE_PACKAGES must contain scheduling-candidate",
        ):
            self.module.check_image_onboarding(
                root, "0.39.0", allow_missing_baseline=True
            )

    def test_v0_36_onboarding_requires_each_operator_tool_staged_in_its_image(
        self,
    ) -> None:
        root = self.onboarding_repository()
        self.assertEqual(
            self.module._candidate_image_names("0.39.0"),
            self.module.check_image_onboarding(
                root, "0.39.0", allow_missing_baseline=True
            ),
        )
        recipe = root / "release/scripts/build-release-binaries.sh"
        original = recipe.read_text(encoding="utf-8")
        for tool in ("bregctl", "caseworkctl", "schedulingctl"):
            with self.subTest(tool=tool):
                recipe.write_text(
                    original.replace(
                        f"cp target/release/{tool} dist/image-bin/{tool}",
                        f"cp target/release/{tool} dist/image-bin/wrong-{tool}",
                    ),
                    encoding="utf-8",
                )
                with self.assertRaisesRegex(
                    self.module.CandidateError,
                    f"canonical binary recipe must stage dist/image-bin/{tool}",
                ):
                    self.module.check_image_onboarding(
                        root, "0.39.0", allow_missing_baseline=True
                    )

    def test_messaging_onboarding_stays_closed_until_external_setup(self) -> None:
        self.hold_out("BREG_SERVICES_FIRST_RELEASE")
        self.hold_out("RENDER_FIRST_RELEASE")
        self.hold_out("EVIDENCE_OID4VCI_IMAGE_FIRST_RELEASE")
        root = self.onboarding_repository()
        self.without_candidate_packages(root, "messaging")
        (root / "release/security/messaging-advisory-baseline.json").unlink()
        shutil.copy2(
            ROOT / "release/security/scheduling-advisory-baseline.json",
            root / "release/security/scheduling-advisory-baseline.json",
        )
        with self.assertRaisesRegex(
            self.module.CandidateError,
            "messaging advisory baseline is missing",
        ):
            self.module.check_image_onboarding(root, "0.39.0")
        with self.assertRaisesRegex(
            self.module.CandidateError,
            "CANDIDATE_PACKAGES must contain messaging-candidate",
        ):
            self.module.check_image_onboarding(
                root, "0.39.0", allow_missing_baseline=True
            )
        cleanup = root / "release/scripts/cleanup-release-candidates.py"
        cleanup.write_text(
            cleanup.read_text(encoding="utf-8").replace(
                '    "scheduling-candidate",\n',
                '    "scheduling-candidate",\n    "messaging-candidate",\n',
            ),
            encoding="utf-8",
        )
        self.assertEqual(
            self.module._candidate_image_names("0.39.0"),
            self.module.check_image_onboarding(
                root, "0.39.0", allow_missing_baseline=True
            ),
        )

    def test_v0_38_new_images_stay_closed_until_external_setup(self) -> None:
        self.hold_out("BREG_SERVICES_FIRST_RELEASE")
        self.hold_out("MESSAGING_FIRST_RELEASE")
        root = self.onboarding_repository()
        self.without_candidate_packages(root, "evidence-oid4vci", "registry-render")
        (root / "release/security/evidence-oid4vci-advisory-baseline.json").unlink()
        for relative_path in (
            "release/security/scheduling-advisory-baseline.json",
            "release/docker/Dockerfile.evidence-oid4vci",
        ):
            shutil.copy2(ROOT / relative_path, root / relative_path)

        with self.assertRaisesRegex(
            self.module.CandidateError,
            "evidence-oid4vci advisory baseline is missing",
        ):
            self.module.check_image_onboarding(root, "0.39.0")
        with self.assertRaisesRegex(
            self.module.CandidateError,
            "CANDIDATE_PACKAGES must contain evidence-oid4vci-candidate",
        ):
            self.module.check_image_onboarding(
                root, "0.39.0", allow_missing_baseline=True
            )

        cleanup = root / "release/scripts/cleanup-release-candidates.py"
        cleanup.write_text(
            cleanup.read_text(encoding="utf-8").replace(
                '    "evidence-candidate",\n',
                '    "evidence-candidate",\n'
                '    "evidence-oid4vci-candidate",\n'
                '    "registry-render-candidate",\n',
            ),
            encoding="utf-8",
        )
        self.assertEqual(
            self.module._candidate_image_names("0.39.0"),
            self.module.check_image_onboarding(
                root, "0.39.0", allow_missing_baseline=True
            ),
        )

    def test_retirement_and_renames_change_exactly_their_images_and_evidence(self):
        before = self.module._candidate_image_names("0.62.0")
        after = self.module._candidate_image_names("0.63.0")
        self.assertIn("coordinator", before)
        removed = {"coordinator", "scheduling", "messaging", "registry-render", "breg-mcp", "breg-review"}
        added = {"booking", "notifications", "registry-document-generation"}
        self.assertEqual(after, before - removed | added)
        files = self.module._security_evidence_required_files
        self.assertEqual(files(before) - files(after), files(removed) - files(set()))
        self.assertEqual(files(after) - files(before), files(added) - files(set()))
        self.assertNotIn("coordinator", self.module.image_operator_tools("0.63.0"))
        for version, count in (("0.62.0", 8), ("0.63.0", 0)):
            inventory = self.module._release_payload_inventory(version)
            self.assertEqual(sum(name.startswith("coordinator") for name in inventory), count)
        # The programs still ship, under their new names and without an image.
        earlier, later = (
            {name.replace(f"v{version}", "TAG") for name in self.module._release_payload_inventory(version)}
            for version in ("0.62.0", "0.63.0")
        )
        for old, new in (("breg-mcp", "registry-mcp"), ("breg-review", "confirmation")):
            shipped = {name for name in earlier if name.startswith(f"{old}-")}
            self.assertTrue(shipped)
            self.assertEqual({name.replace(old, new, 1) for name in shipped},
                             {name for name in later if name.startswith(f"{new}-")})
            self.assertFalse(any(name.startswith(f"{old}-") for name in later))
            self.assertNotIn(new, after)

    def test_breg_services_onboarding_stays_closed_until_external_setup(
        self,
    ) -> None:
        self.hold_out("MESSAGING_FIRST_RELEASE")
        self.hold_out("RENDER_FIRST_RELEASE")
        self.hold_out("EVIDENCE_OID4VCI_IMAGE_FIRST_RELEASE")
        root = self.onboarding_repository()
        self.without_candidate_packages(root, "breg-mcp", "breg-review")
        (root / "release/security/breg-mcp-advisory-baseline.json").unlink()
        for relative_path in (
            "release/security/scheduling-advisory-baseline.json",
            "release/docker/Dockerfile.breg-mcp",
            "release/docker/Dockerfile.breg-review",
        ):
            shutil.copy2(ROOT / relative_path, root / relative_path)
        with self.assertRaisesRegex(
            self.module.CandidateError,
            "breg-mcp advisory baseline is missing",
        ):
            self.module.check_image_onboarding(root, "0.39.0")
        with self.assertRaisesRegex(
            self.module.CandidateError,
            "CANDIDATE_PACKAGES must contain breg-mcp-candidate",
        ):
            self.module.check_image_onboarding(
                root, "0.39.0", allow_missing_baseline=True
            )
        cleanup = root / "release/scripts/cleanup-release-candidates.py"
        cleanup.write_text(
            cleanup.read_text(encoding="utf-8").replace(
                '    "breg-candidate",\n',
                '    "breg-candidate",\n'
                '    "breg-mcp-candidate",\n'
                '    "breg-review-candidate",\n',
            ),
            encoding="utf-8",
        )
        self.assertEqual(
            self.module._candidate_image_names("0.39.0"),
            self.module.check_image_onboarding(
                root, "0.39.0", allow_missing_baseline=True
            ),
        )

    def test_tools_require_independent_review_before_publication(self):
        root = self.current_onboarding_repository()
        with self.assertRaisesRegex(self.module.CandidateError, "registry-service-tools advisory baseline"):
            self.module.check_image_onboarding(root, "0.64.0")
        with self.assertRaisesRegex(self.module.CandidateError, "registry-service-tools-candidate"):
            self.module.check_image_onboarding(root, "0.64.0", allow_missing_baseline=True)

    def test_service_runtime_adds_only_a_numbered_image_and_evidence(self) -> None:
        name = "registry-service-runtime"
        prior = self.module._candidate_image_names("0.60.99")
        self.assertNotIn(name, prior)
        images = self.module._candidate_image_names("0.61.0")
        self.assertEqual(prior | {name, "registry-compact"}, images)
        self.assertNotIn(name, self.module.image_operator_tools("0.61.0"))
        self.assertFalse(
            any(item.startswith(name) for item in self.module._release_payload_inventory("0.61.0"))
        )
        evidence = {
            f"image-sbom/{name}.spdx.json",
            f"syft/{name}.syft.json",
            f"grype/{name}.grype.json",
        }
        self.assertEqual(
            evidence,
            self.module._security_evidence_required_files(images - {"registry-compact"})
            - self.module._security_evidence_required_files(prior),
        )
        self.assertTrue(evidence.issubset(self.module.SECURITY_EVIDENCE_REQUIRED_FILES))
        with mock.patch.object(self.module.release_roster, "SERVICE_RUNTIME_IMAGE_FIRST_RELEASE", None):
            self.assertEqual(
                prior | {"registry-compact"}, self.module._candidate_image_names("0.61.0")
            )

    def test_service_runtime_evidence_permits_only_a_missing_baseline(self) -> None:
        name = "registry-service-runtime"
        root = self.onboarding_repository()
        recipe = f"release/docker/Dockerfile.{name}"
        shutil.copy2(ROOT / recipe, root / recipe)
        with mock.patch.object(self.module, "_candidate_image_names", return_value={name}):
            with self.assertRaisesRegex(
                self.module.CandidateError, f"{name} advisory baseline is missing"
            ):
                self.module.check_image_onboarding(root, "0.61.0")
            self.assertEqual(
                {name}, self.module.check_image_onboarding(root, "0.61.0", allow_missing_baseline=True),
            )
            self.without_candidate_packages(root, name)
            with self.assertRaisesRegex(
                self.module.CandidateError, f"CANDIDATE_PACKAGES must contain {name}-candidate"
            ):
                self.module.check_image_onboarding(root, "0.61.0", allow_missing_baseline=True)

    def test_compact_adds_one_linux_amd64_binary_and_its_image(self) -> None:
        name = "registry-compact"
        asset = f"{name}-v0.61.0-linux-amd64"
        images = self.module._candidate_image_names("0.61.0")
        self.assertIn(name, images)
        self.assertNotIn(name, self.module._candidate_image_names("0.60.99"))
        self.assertNotIn(name, self.module.image_operator_tools("0.61.0"))
        self.assertTrue(
            {
                f"image-sbom/{name}.spdx.json",
                f"syft/{name}.syft.json",
                f"grype/{name}.grype.json",
            }.issubset(
                self.module._security_evidence_required_files(images)
                & self.module.SECURITY_EVIDENCE_REQUIRED_FILES
            )
        )

        def payloads(version: str) -> dict[str, str]:
            return {
                item: kind
                for item, kind in self.module._release_payload_inventory(version).items()
                if item.startswith(name)
            }

        self.assertEqual({}, payloads("0.60.99"))
        self.assertEqual({asset: "binary"}, payloads("0.61.0"))
        with mock.patch.object(self.module.release_roster, "COMPACT_IMAGE_FIRST_RELEASE", None):
            self.assertEqual(images - {name}, self.module._candidate_image_names("0.61.0"))
            self.assertEqual({asset: "binary"}, payloads("0.61.0"))
            # Holding the image takes no baseline, package or recipe with it.
            root = self.current_onboarding_repository()
            self.assertEqual(
                self.module._candidate_image_names("0.63.0"), self.module.check_image_onboarding(root, "0.63.0")
            )
            document = self.module.rstack_components.build_component_manifest(
                "0.61.0",
                [
                    {"name": item, "kind": kind, "size": 1, "sha256": "a" * 64}
                    for item, kind in self.module._release_payload_inventory("0.61.0").items()
                ],
            )
            self.assertIn("compact", document["components"])

    def test_functions_host_is_selected_from_v0561(self) -> None:
        for version in ("0.55.9", "0.56.0"):
            with self.subTest(version=version):
                self.assertNotIn("functions-host", self.module._candidate_image_names(version))
        for version in ("0.56.1", "0.56.2", "0.57.0", "1.0.0"):
            with self.subTest(version=version):
                self.assertIn("functions-host", self.module._candidate_image_names(version))

    def test_verify_md_manifest_jq_filter_matches_candidate_image_names(self) -> None:
        verify = (ROOT / "release/VERIFY.md").read_text(encoding="utf-8")
        match = re.search(
            r"## Verify release identity and image bindings.*?jq -e --arg tag \"\$\{tag\}\" '\n(.*?)\n' \"\$\{manifest\}\"",
            verify,
            re.DOTALL,
        )
        self.assertIsNotNone(match, "missing manifest jq filter in release/VERIFY.md")
        jq_filter = match.group(1)
        sha = "a" * 40
        digest = "sha256:" + "b" * 64
        for version in ("0.56.0", "0.56.1", "0.57.0", "0.58.0", "0.60.99", "0.61.0", "0.62.0", "0.63.0", "1.0.0"):
            tag = f"v{version}"
            names = sorted(self.module._candidate_image_names(version))
            manifest = {
                "schema_version": "registry-stack.release-candidate.v2",
                "repository": "registrystack/registry-stack",
                "release": {"tag": tag, "source_sha": sha},
                "workflow": {
                    "path": ".github/workflows/release-candidate.yml",
                    "revision": sha,
                    "run_id": 1,
                    "run_attempt": 1,
                },
                "images": [
                    {
                        "name": name,
                        "digest": digest,
                        "final_ref": f"ghcr.io/registrystack/{name}:{tag}",
                        "candidate_ref": f"ghcr.io/registrystack/{name}-candidate@{digest}",
                    }
                    for name in names
                ],
                "advisory": {"verdict": "passed"},
            }
            with self.subTest(version=version):
                result = subprocess.run(
                    ["jq", "-e", "--arg", "tag", tag, jq_filter],
                    input=json.dumps(manifest),
                    text=True,
                    capture_output=True,
                    check=False,
                )
                self.assertEqual(
                    0,
                    result.returncode,
                    f"VERIFY.md jq filter rejected {tag} roster {names}: stdout={result.stdout!r} stderr={result.stderr!r}",
                )
                self.assertEqual("true", result.stdout.strip())

    def test_functions_host_onboarding_requires_reference_source(self) -> None:
        root = self.onboarding_repository()
        host = root / "deploy/examples/business-registration"
        host.mkdir(parents=True)
        for name in ("Dockerfile", ".dockerignore", "package.json", "package-lock.json", "host.mjs",
                     "migrations.mjs", "store.mjs", "static-types.json"):
            shutil.copy2(ROOT / "deploy/examples/business-registration" / name, host / name)
        with roster_patch.object(self.module, "_candidate_image_names", return_value={"functions-host"}):
            with self.assertRaisesRegex(self.module.CandidateError, "egress-fetch.mjs is missing"):
                self.module.check_image_onboarding(root, "0.56.1")

    def test_functions_host_onboarding_requires_host_modules(self) -> None:
        # host.mjs imports these sibling modules, so the image cannot start without them.
        root = self.onboarding_repository()
        host = root / "deploy/examples/business-registration"
        host.mkdir(parents=True)
        for name in ("Dockerfile", ".dockerignore", "package.json", "package-lock.json", "host.mjs",
                     "static-types.json", "egress-fetch.mjs"):
            shutil.copy2(ROOT / "deploy/examples/business-registration" / name, host / name)
        with roster_patch.object(self.module, "_candidate_image_names", return_value={"functions-host"}):
            for module in ("migrations.mjs", "store.mjs"):
                with self.assertRaisesRegex(self.module.CandidateError, f"{re.escape(module)} is missing"):
                    self.module.check_image_onboarding(root, "0.56.1", allow_missing_baseline=True)
                shutil.copy2(ROOT / "deploy/examples/business-registration" / module, host / module)
            self.assertEqual(
                {"functions-host"},
                self.module.check_image_onboarding(root, "0.56.1", allow_missing_baseline=True),
            )

    def test_evidence_oid4vp_is_selected_from_v0_56_1(self) -> None:
        for version in ("0.55.9", "0.56.0"):
            with self.subTest(version=version):
                self.assertNotIn(
                    "evidence-oid4vp", self.module._candidate_image_names(version)
                )
                self.assertFalse(
                    any(
                        name.startswith("evidence-oid4vp-")
                        for name in self.module._release_payload_inventory(version)
                    )
                )
        for version in ("0.56.1", "0.56.2", "0.57.0", "1.0.0"):
            with self.subTest(version=version):
                self.assertIn(
                    "evidence-oid4vp", self.module._candidate_image_names(version)
                )
                inventory = self.module._release_payload_inventory(version)
                self.assertEqual(
                    {
                        f"evidence-oid4vp-v{version}-linux-amd64": "binary",
                        f"evidence-oid4vp-v{version}-linux-arm64": "binary",
                        f"evidence-oid4vp-v{version}-macos-arm64.tar.gz": "binary",
                    },
                    {
                        name: kind
                        for name, kind in inventory.items()
                        if name.startswith("evidence-oid4vp-")
                    },
                )

    def test_image_onboarding_rejects_a_noncanonical_version(self) -> None:
        with self.assertRaisesRegex(
            self.module.CandidateError,
            "version must be canonical semantic version text",
        ):
            self.module.check_image_onboarding(ROOT, "0.26")

    def test_image_onboarding_rejects_a_missing_dockerfile(self) -> None:
        root = self.onboarding_repository()
        (root / "release/docker/Dockerfile.breg").unlink()
        with self.assertRaisesRegex(
            self.module.CandidateError,
            "breg release Dockerfile is missing",
        ):
            self.module.check_image_onboarding(
                root,
                "0.39.0",
                allow_missing_baseline=True,
            )

    def test_image_onboarding_rejects_symlinked_release_inputs(self) -> None:
        for relative_path, error in (
            (
                "release/docker/Dockerfile.breg",
                "breg release Dockerfile must not be a symlink",
            ),
            (
                "release/security/breg-advisory-baseline.json",
                "breg advisory baseline must not be a symlink",
            ),
        ):
            with self.subTest(relative_path=relative_path):
                root = self.onboarding_repository()
                path = root / relative_path
                path.unlink()
                path.symlink_to(ROOT / relative_path)
                with self.assertRaisesRegex(self.module.CandidateError, error):
                    self.module.check_image_onboarding(
                        root,
                        "0.39.0",
                        allow_missing_baseline=True,
                    )
                shutil.rmtree(root)

    def test_image_onboarding_rejects_an_unsupported_build_name(self) -> None:
        root = self.onboarding_repository()
        recipe = root / "release/scripts/build-release-image.sh"
        recipe.write_text(
            recipe.read_text(encoding="utf-8").replace(
                " | breg | ", " | ",
            ),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(
            self.module.CandidateError,
            "release image recipe does not recognize breg",
        ):
            self.module.check_image_onboarding(
                root,
                "0.39.0",
                allow_missing_baseline=True,
            )

    def test_image_onboarding_rejects_a_missing_binary_staging_path(self) -> None:
        root = self.onboarding_repository()
        recipe = root / "release/scripts/build-release-binaries.sh"
        recipe.write_text(
            recipe.read_text(encoding="utf-8").replace(
                "cp target/release/breg dist/image-bin/breg",
                "cp target/release/breg dist/image-bin/wrong-breg",
            ),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(
            self.module.CandidateError,
            "canonical binary recipe must stage dist/image-bin/breg",
        ):
            self.module.check_image_onboarding(
                root,
                "0.39.0",
                allow_missing_baseline=True,
            )

    def test_only_an_absent_baseline_has_an_explicit_allowance(self) -> None:
        root = self.onboarding_repository()
        baseline = root / "release/security/breg-advisory-baseline.json"
        baseline.unlink()
        with self.assertRaisesRegex(
            self.module.CandidateError,
            "breg advisory baseline is missing",
        ):
            self.module.check_image_onboarding(root, "0.39.0")
        self.module.check_image_onboarding(
            root,
            "0.39.0",
            allow_missing_baseline=True,
        )
        cleanup = root / "release/scripts/cleanup-release-candidates.py"
        cleanup.write_text(
            cleanup.read_text(encoding="utf-8").replace(
                '    "breg-candidate",\n',
                "    # breg-candidate is not structurally allowlisted\n",
            ),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(
            self.module.CandidateError,
            "CANDIDATE_PACKAGES must contain breg-candidate",
        ):
            self.module.check_image_onboarding(
                root,
                "0.39.0",
                allow_missing_baseline=True,
            )

    def test_image_onboarding_cli_reports_strict_failure_and_bootstrap_success(
        self,
    ) -> None:
        root = self.onboarding_repository()
        (root / "release/security/breg-advisory-baseline.json").unlink()
        stderr = io.StringIO()
        with redirect_stdout(io.StringIO()), redirect_stderr(stderr):
            result = self.module.main(
                [
                    "check-image-onboarding",
                    "--version",
                    "0.39.0",
                    "--root",
                    str(root),
                ]
            )
        self.assertEqual(1, result)
        self.assertIn("breg advisory baseline is missing", stderr.getvalue())
        stdout = io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(io.StringIO()):
            result = self.module.main(
                [
                    "check-image-onboarding",
                    "--version",
                    "0.39.0",
                    "--root",
                    str(root),
                    "--allow-missing-baseline",
                ]
            )
        self.assertEqual(0, result)
        self.assertEqual(
            "checked image onboarding for "
            + " ".join(sorted(self.module._candidate_image_names("0.39.0")))
            + "\n",
            stdout.getvalue(),
        )

    def test_image_onboarding_rejects_a_malformed_baseline(self) -> None:
        root = self.onboarding_repository()
        baseline = root / "release/security/breg-advisory-baseline.json"
        baseline.write_text("not JSON\n", encoding="utf-8")
        with self.assertRaisesRegex(
            self.module.CandidateError,
            "cannot read JSON",
        ):
            self.module.check_image_onboarding(
                root,
                "0.39.0",
                allow_missing_baseline=True,
            )

    def test_image_onboarding_requires_v4_for_the_exact_service(self) -> None:
        for document, error in (
            ({"version": 3, "service": "breg"}, "must be JSON v4"),
            ({"version": 4, "service": "relay"}, "service must equal breg"),
        ):
            with self.subTest(document=document):
                root = self.onboarding_repository()
                baseline = root / "release/security/breg-advisory-baseline.json"
                baseline.write_text(json.dumps(document), encoding="utf-8")
                with self.assertRaisesRegex(self.module.CandidateError, error):
                    self.module.check_image_onboarding(
                        root,
                        "0.39.0",
                        allow_missing_baseline=True,
                    )
                shutil.rmtree(root)

    def test_image_onboarding_requires_structural_cleanup_identities(self) -> None:
        for entry, replacement, error in (
            (
                '    "breg-candidate",\n',
                "    # breg-candidate appears only in a comment\n",
                "CANDIDATE_PACKAGES must contain breg-candidate",
            ),
            (
                '    "breg",\n',
                "    # breg appears only in a comment\n",
                "PUBLIC_PACKAGES must contain breg",
            ),
        ):
            with self.subTest(entry=entry):
                root = self.onboarding_repository()
                cleanup = root / "release/scripts/cleanup-release-candidates.py"
                cleanup.write_text(
                    cleanup.read_text(encoding="utf-8").replace(entry, replacement),
                    encoding="utf-8",
                )
                with self.assertRaisesRegex(self.module.CandidateError, error):
                    self.module.check_image_onboarding(
                        root,
                        "0.39.0",
                        allow_missing_baseline=True,
                    )
                shutil.rmtree(root)

    def test_v2_candidate_allows_only_current_in_progress_run_before_oidc(
        self,
    ) -> None:
        candidate, bundle_path, bundle_root, run = self.make_v2_candidate()
        run["status"] = "in_progress"
        run["conclusion"] = None
        arguments = {
            "bundle_path": bundle_path,
            "bundle_root": bundle_root,
            "expected_source_sha": SOURCE_SHA,
            "expected_workflow_revision": SOURCE_SHA,
            "expected_version": "1.2.3",
            "expected_release_id": "beta-20",
            "expected_run_id": 123,
            "expected_run_attempt": 2,
            "now": self.now,
            "workflow_run_metadata": run,
        }

        with self.assertRaisesRegex(
            self.module.CandidateError,
            "trusted workflow run status mismatch",
        ):
            self.module.validate_candidate_manifest(candidate, **arguments)

        self.module.validate_candidate_manifest(
            candidate,
            allow_current_run_in_progress=True,
            **arguments,
        )

        for field, value in (
            ("status", "queued"),
            ("conclusion", "success"),
        ):
            changed = dict(run)
            changed[field] = value
            with self.subTest(field=field):
                with self.assertRaisesRegex(
                    self.module.CandidateError,
                    f"trusted workflow run {field} mismatch",
                ):
                    self.module.validate_candidate_manifest(
                        candidate,
                        allow_current_run_in_progress=True,
                        **(arguments | {"workflow_run_metadata": changed}),
                    )

        with self.assertRaisesRegex(
            self.module.CandidateError,
            "cannot authorize promotion",
        ):
            self.module.validate_candidate_manifest(
                candidate,
                promotion=True,
                allow_current_run_in_progress=True,
                **arguments,
            )
        with self.assertRaisesRegex(
            self.module.CandidateError,
            "requires trusted workflow-run metadata",
        ):
            self.module.validate_candidate_manifest(
                candidate,
                allow_current_run_in_progress=True,
            )

    def test_v2_schema_and_runtime_require_one_named_security_evidence_payload(
        self,
    ) -> None:
        schema = json.loads(
            (
                SCRIPT.parent.parent
                / "schemas"
                / "release-candidate-v2.schema.json"
            ).read_text(encoding="utf-8")
        )
        payload_schema = schema["properties"]["payloads"]
        self.assertEqual(1, payload_schema["minContains"])
        self.assertEqual(1, payload_schema["maxContains"])
        self.assertEqual(
            "security-evidence",
            payload_schema["contains"]["properties"]["kind"]["const"],
        )
        self.assertNotIn("docs", schema["required"])
        self.assertIn("docs", schema["properties"])
        self.assertIn("components", schema["properties"])
        self.assertIn("components", schema["allOf"][1]["then"]["required"])
        self.assertIn("components", schema["allOf"][1]["else"]["not"]["required"])
        self.assertIn(
            "docs", payload_schema["items"]["properties"]["kind"]["enum"]
        )
        self.assertIn(
            "notice", payload_schema["items"]["properties"]["kind"]["enum"]
        )
        self.assertEqual(
            "^0\\.(?:[0-9]|1[0-8])\\.",
            schema["properties"]["release"]["properties"]["version"]["not"][
                "pattern"
            ],
        )
        version_branch = schema["allOf"][0]
        docs_version_patterns = [
            branch["pattern"]
            for branch in version_branch["if"]["properties"]["release"][
                "properties"
            ]["version"]["anyOf"]
        ]
        self.assertNotIn("^0\\.1[6-8]\\.[0-9]+$", docs_version_patterns)
        self.assertIn("^0\\.19\\.[1-9][0-9]*$", docs_version_patterns)
        self.assertIn(
            "^[1-9][0-9]*\\.[0-9]+\\.[0-9]+$",
            docs_version_patterns,
        )
        self.assertIn("docs", version_branch["then"]["required"])
        self.assertEqual(
            "docs",
            version_branch["then"]["properties"]["payloads"]["contains"][
                "properties"
            ]["kind"]["const"],
        )

        candidate, _, _, _ = self.make_v2_candidate()
        evidence = next(
            item
            for item in candidate["payloads"]
            if item["kind"] == "security-evidence"
        )
        removed = copy.deepcopy(candidate)
        removed["payloads"] = [
            item
            for item in removed["payloads"]
            if item["kind"] != "security-evidence"
        ]
        duplicated = copy.deepcopy(candidate)
        duplicate = copy.deepcopy(evidence)
        duplicate["name"] = "duplicate-security-evidence.tar.gz"
        duplicated["payloads"].append(duplicate)
        wrong_name = copy.deepcopy(candidate)
        next(
            item
            for item in wrong_name["payloads"]
            if item["kind"] == "security-evidence"
        )["name"] = "security-evidence.tar.gz"
        for changed, message in (
            (removed, "exactly one security-evidence"),
            (duplicated, "exactly one security-evidence"),
            (
                wrong_name,
                "security-evidence payload name must be "
                "registry-stack-v1.2.3-security-evidence.tar.gz",
            ),
        ):
            with self.subTest(message=message):
                with self.assertRaisesRegex(self.module.CandidateError, message):
                    self.module.validate_candidate_manifest(
                        changed,
                        now=self.now,
                    )

    def test_v2_security_evidence_archive_requires_every_expected_file(
        self,
    ) -> None:
        candidate, _, bundle_root, _ = self.make_v2_candidate()
        images = tuple(image["name"] for image in candidate["images"])
        members = security_evidence_members(images)
        required = self.module._security_evidence_required_files(images)
        self.assertEqual(required, set(members))
        for missing in sorted(required):
            with self.subTest(missing=missing):
                incomplete = [
                    item
                    for item in sorted(members.items())
                    if item[0] != missing
                ]
                self.replace_security_evidence(
                    candidate,
                    bundle_root,
                    security_evidence_tar(incomplete),
                )
                with self.assertRaisesRegex(
                    self.module.CandidateError,
                    "security evidence archive is incomplete",
                ):
                    self.module.validate_candidate_manifest(
                        candidate,
                        bundle_root=bundle_root,
                        now=self.now,
                    )

    def test_v2_security_evidence_archive_rejects_unsafe_structure(
        self,
    ) -> None:
        candidate, _, bundle_root, _ = self.make_v2_candidate()
        members = sorted(
            security_evidence_members(tuple(image["name"] for image in candidate["images"])).items()
        )
        cases = (
            (
                security_evidence_tar(members + [("../escape", b"escape")]),
                "unsafe path",
            ),
            (
                security_evidence_tar(members + [members[0]]),
                "duplicate path",
            ),
            (
                security_evidence_tar(
                    members,
                    link=("grype/latest", "relay.grype.json"),
                ),
                "non-regular entry",
            ),
            (
                security_evidence_tar(
                    members + [("metadata/unexpected.json", b"{}")]
                ),
                "unexpected top-level structure",
            ),
            (
                security_evidence_tar(
                    members + [("grype/unexpected.json", b"{}")]
                ),
                "unexpected member",
            ),
        )
        for payload, message in cases:
            with self.subTest(message=message):
                self.replace_security_evidence(candidate, bundle_root, payload)
                with self.assertRaisesRegex(self.module.CandidateError, message):
                    self.module.validate_candidate_manifest(
                        candidate,
                        bundle_root=bundle_root,
                        now=self.now,
                    )

    def test_v2_security_evidence_archive_enforces_resource_bounds(self) -> None:
        candidate, _, bundle_root, _ = self.make_v2_candidate()
        for limit, message in (
            ("SECURITY_EVIDENCE_MAX_ARCHIVE_SIZE", "archive size"),
            ("SECURITY_EVIDENCE_MAX_ENTRY_SIZE", "entry .* size bound"),
            ("SECURITY_EVIDENCE_MAX_TOTAL_SIZE", "total size bound"),
            ("SECURITY_EVIDENCE_MAX_MEMBERS", "too many entries"),
        ):
            with self.subTest(limit=limit):
                with (
                    mock.patch.object(self.module, limit, 1),
                    self.assertRaisesRegex(self.module.CandidateError, message),
                ):
                    self.module.validate_candidate_manifest(
                        candidate,
                        bundle_root=bundle_root,
                        now=self.now,
                    )

    def test_v2_security_evidence_archive_rejects_unbound_contents(self) -> None:
        candidate, _, bundle_root, _ = self.make_v2_candidate()
        base = security_evidence_members(
            tuple(image["name"] for image in candidate["images"])
        )

        unbound_syft = dict(base)
        syft = json.loads(unbound_syft["syft/evidence.syft.json"])
        syft["source"]["metadata"]["userInput"] = (
            "ghcr.io/registrystack/evidence-candidate@sha256:"
            + "9" * 64
        )
        unbound_syft["syft/evidence.syft.json"] = json_bytes(syft)

        incomplete_verdict = dict(base)
        verdict = json.loads(incomplete_verdict["advisory-verdict.json"])
        verdict["subjects"].remove("evidence-image")
        incomplete_verdict["advisory-verdict.json"] = json_bytes(verdict)

        substituted_scan = dict(base)
        scan = json.loads(substituted_scan["grype/evidence.grype.json"])
        scan["substituted"] = True
        substituted_scan["grype/evidence.grype.json"] = json_bytes(scan)

        for members, message in (
            (unbound_syft, "evidence.syft.json.*is not bound"),
            (incomplete_verdict, "does not cover every runtime"),
            (substituted_scan, "does not match its scan payload"),
        ):
            with self.subTest(message=message):
                self.replace_security_evidence(
                    candidate,
                    bundle_root,
                    security_evidence_tar(sorted(members.items())),
                )
                with self.assertRaisesRegex(self.module.CandidateError, message):
                    self.module.validate_candidate_manifest(
                        candidate,
                        bundle_root=bundle_root,
                        now=self.now,
                    )

    def test_verify_candidate_cli_accepts_trusted_run_metadata(self) -> None:
        candidate, bundle_path, bundle_root, run = self.make_v2_candidate()
        current = datetime.now(timezone.utc).replace(microsecond=0)
        candidate["validity"] = {
            "created_at": (current - timedelta(hours=1)).strftime(
                "%Y-%m-%dT%H:%M:%SZ"
            ),
            "expires_at": (current + timedelta(hours=23)).strftime(
                "%Y-%m-%dT%H:%M:%SZ"
            ),
        }
        run["created_at"] = (current - timedelta(hours=2)).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
        manifest_path = self.root.parent / "release-candidate-manifest.json"
        metadata_path = self.root.parent / "trusted-run.json"
        manifest_path.write_bytes(self.module.canonical_json(candidate))
        metadata_path.write_text(json.dumps(run), encoding="utf-8")
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            result = self.module.main(
                [
                    "verify-candidate",
                    "--manifest",
                    str(manifest_path),
                    "--bundle",
                    str(bundle_path),
                    "--bundle-root",
                    str(bundle_root),
                    "--source-sha",
                    SOURCE_SHA,
                    "--workflow-revision",
                    SOURCE_SHA,
                    "--version",
                    "1.2.3",
                    "--release-id",
                    "beta-20",
                    "--run-id",
                    "123",
                    "--run-attempt",
                    "2",
                    "--trusted-run-metadata",
                    str(metadata_path),
                ]
            )
        self.assertEqual(0, result)

    def test_v2_candidate_attempt_has_exactly_one_unexpired_artifact(self) -> None:
        artifact = {
            "id": 987,
            "name": "registry-stack-release-candidate-123-2",
            "digest": "sha256:" + "9" * 64,
            "expired": False,
            "workflow_run": {"id": 123},
        }
        self.assertEqual(
            artifact["name"],
            self.module.validate_candidate_artifact_inventory(
                {"artifacts": [artifact]},
                run_id=123,
                run_attempt=2,
            )["name"],
        )
        for changed, message in (
            ({**artifact, "expired": True}, "expired"),
            ({**artifact, "name": artifact["name"] + "-extra"}, "exactly one"),
        ):
            with self.subTest(message=message):
                with self.assertRaisesRegex(self.module.CandidateError, message):
                    self.module.validate_candidate_artifact_inventory(
                        {"artifacts": [changed]},
                        run_id=123,
                        run_attempt=2,
                    )

    def test_v2_candidate_rejects_expiry_open_fields_and_hash_mutation(self) -> None:
        candidate, bundle_path, bundle_root, run = self.make_v2_candidate()
        too_long = copy.deepcopy(candidate)
        too_long["validity"]["expires_at"] = (
            self.now + timedelta(days=7, minutes=1)
        ).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self.assertRaisesRegex(self.module.CandidateError, "7 days"):
            self.module.validate_candidate_manifest(too_long, now=self.now)

        expired = copy.deepcopy(candidate)
        expired["validity"]["expires_at"] = (
            self.now - timedelta(seconds=1)
        ).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self.assertRaisesRegex(self.module.CandidateError, "expired"):
            self.module.validate_candidate_manifest(
                expired,
                now=self.now,
            )

        opened = copy.deepcopy(candidate)
        opened["status"] = "candidate"
        with self.assertRaisesRegex(self.module.CandidateError, "non-closed"):
            self.module.validate_candidate_manifest(opened, now=self.now)

        (bundle_root / candidate["sbom"]["name"]).write_bytes(b"mutated")
        with self.assertRaisesRegex(self.module.CandidateError, "sha256 mismatch"):
            self.module.validate_candidate_manifest(
                candidate,
                bundle_path=bundle_path,
                bundle_root=bundle_root,
                now=self.now,
            )

    def test_v2_candidate_rejects_scan_advisory_image_and_bundle_substitution(
        self,
    ) -> None:
        candidate, bundle_path, bundle_root, _ = self.make_v2_candidate()
        for pointer, replacement, message in (
            (("scans", 0, "status"), "incomplete", "status must be passed"),
            (("advisory", "verdict"), "failed", "verdict must be passed"),
            (
                ("images", 0, "final_ref"),
                "ghcr.io/registrystack/relay:v9.9.9",
                "final_ref",
            ),
            (("bundle", "sha256"), "9" * 64, "bundle sha256 mismatch"),
        ):
            changed = copy.deepcopy(candidate)
            target = changed
            for key in pointer[:-1]:
                target = target[key]
            target[pointer[-1]] = replacement
            with self.subTest(pointer=pointer):
                with self.assertRaisesRegex(self.module.CandidateError, message):
                    self.module.validate_candidate_manifest(
                        changed,
                        bundle_path=bundle_path,
                        bundle_root=bundle_root,
                        now=self.now,
                    )

    def test_canary_requires_exact_revision_success_and_24_hour_recency(self) -> None:
        run = {
            "id": 456,
            "run_attempt": 1,
            "event": "workflow_dispatch",
            "head_sha": "b" * 40,
            "path": ".github/workflows/release-canary.yml",
            "conclusion": "success",
            "completed_at": (self.now - timedelta(hours=23)).strftime(
                "%Y-%m-%dT%H:%M:%SZ"
            ),
        }
        self.module.validate_canary_run(
            run, workflow_revision="b" * 40, now=self.now
        )
        for field, value, message in (
            ("head_sha", "c" * 40, "workflow revision"),
            ("conclusion", "failure", "did not succeed"),
            (
                "completed_at",
                (self.now - timedelta(hours=25)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "older than 24 hours",
            ),
        ):
            changed = dict(run)
            changed[field] = value
            with self.subTest(field=field):
                with self.assertRaisesRegex(self.module.CandidateError, message):
                    self.module.validate_canary_run(
                        changed, workflow_revision="b" * 40, now=self.now
                    )

    def test_canary_selector_emits_the_complete_consumer_schema(self) -> None:
        revision = "b" * 40
        response = {
            "workflow_runs": [
                {
                    "id": 455,
                    "run_attempt": 1,
                    "event": "schedule",
                    "head_sha": revision,
                    "path": ".github/workflows/release-canary.yml",
                    "conclusion": "success",
                    "updated_at": "2026-07-30T01:00:00Z",
                },
                {
                    "id": 456,
                    "run_attempt": 2,
                    "event": "workflow_dispatch",
                    "head_sha": revision,
                    "path": ".github/workflows/release-canary.yml",
                    "conclusion": "success",
                    "updated_at": "2026-07-30T02:00:00Z",
                },
            ]
        }
        selected = self.module.select_canary_run(
            response,
            workflow_revision=revision,
        )
        self.assertEqual(
            selected,
            {
                "id": 456,
                "run_attempt": 2,
                "event": "workflow_dispatch",
                "head_sha": revision,
                "path": ".github/workflows/release-canary.yml",
                "conclusion": "success",
                "completed_at": "2026-07-30T02:00:00Z",
            },
        )
        self.module.validate_canary_run(
            selected,
            workflow_revision=revision,
            now=datetime(2026, 7, 30, 3, tzinfo=timezone.utc),
        )

    def test_canary_selector_rejects_incomplete_or_untrusted_runs(self) -> None:
        revision = "b" * 40
        base = {
            "id": 456,
            "run_attempt": 1,
            "event": "schedule",
            "head_sha": revision,
            "path": ".github/workflows/release-canary.yml",
            "conclusion": "success",
            "updated_at": "2026-07-30T02:00:00Z",
        }
        for field, value in [
            ("id", None),
            ("run_attempt", None),
            ("event", "push"),
            ("path", ".github/workflows/ci.yml"),
            ("conclusion", "failure"),
            ("head_sha", "c" * 40),
        ]:
            changed = dict(base)
            changed[field] = value
            with self.subTest(field=field):
                with self.assertRaises(self.module.CandidateError):
                    self.module.select_canary_run(
                        {"workflow_runs": [changed]},
                        workflow_revision=revision,
                    )

    def test_verify_tag_binding_cli_rechecks_identity_and_expiry_before_public_write(
        self,
    ) -> None:
        candidate, bundle_path, bundle_root, run = self.make_v2_candidate()
        current = datetime.now(timezone.utc).replace(microsecond=0)
        candidate["validity"] = {
            "created_at": (current - timedelta(hours=2)).strftime(
                "%Y-%m-%dT%H:%M:%SZ"
            ),
            "expires_at": (current + timedelta(hours=22)).strftime(
                "%Y-%m-%dT%H:%M:%SZ"
            ),
        }
        run["created_at"] = (current - timedelta(hours=3)).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
        manifest_path = self.root.parent / "release-candidate-manifest.json"
        metadata_path = self.root.parent / "candidate-run.json"
        message_path = self.root.parent / "tag-message.txt"
        metadata_path.write_text(json.dumps(run), encoding="utf-8")

        def invoke(document: dict, *, tag_target: str = SOURCE_SHA) -> int:
            manifest_path.write_bytes(self.module.canonical_json(document))
            message_path.write_text(
                self.module.render_tag_binding(
                    123,
                    2,
                    self.module.sha256_file(manifest_path),
                ),
                encoding="utf-8",
            )
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                return self.module.main(
                    [
                        "verify-tag-binding",
                        "--message",
                        str(message_path),
                        "--manifest",
                        str(manifest_path),
                        "--bundle",
                        str(bundle_path),
                        "--bundle-root",
                        str(bundle_root),
                        "--trusted-run-metadata",
                        str(metadata_path),
                        "--tag-target",
                        tag_target,
                        "--workflow-revision",
                        SOURCE_SHA,
                        "--version",
                        "1.2.3",
                        "--release-id",
                        "beta-20",
                    ]
                )

        self.assertEqual(0, invoke(candidate))
        self.assertEqual(1, invoke(candidate, tag_target="f" * 40))
        expired = copy.deepcopy(candidate)
        expired["validity"] = {
            "created_at": (current - timedelta(hours=24)).strftime(
                "%Y-%m-%dT%H:%M:%SZ"
            ),
            "expires_at": (current - timedelta(seconds=1)).strftime(
                "%Y-%m-%dT%H:%M:%SZ"
            ),
        }
        self.assertEqual(1, invoke(expired))

        manifest_path.write_bytes(self.module.canonical_json(candidate))
        message_path.write_text(
            self.module.render_tag_binding(
                123, 2, self.module.sha256_file(manifest_path)
            ),
            encoding="utf-8",
        )
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            missing_identity = self.module.main(
                [
                    "verify-tag-binding",
                    "--message",
                    str(message_path),
                    "--manifest",
                    str(manifest_path),
                    "--trusted-run-metadata",
                    str(metadata_path),
                ]
            )
        self.assertEqual(1, missing_identity)

    def test_seal_candidate_writes_canonical_bytes_and_refuses_open_draft(self) -> None:
        draft = self.root.parent / "draft.json"
        output = self.root.parent / "sealed.json"
        candidate, _, _, _ = self.make_v2_candidate()
        now = datetime.now(timezone.utc).replace(microsecond=0)
        candidate["validity"] = {
            "created_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "expires_at": (now + timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
        draft.write_text(json.dumps(candidate), encoding="utf-8")
        self.module.write_candidate_manifest(draft, output)
        self.assertEqual(self.module.canonical_json(candidate), output.read_bytes())
        candidate["unknown"] = True
        draft.write_text(json.dumps(candidate), encoding="utf-8")
        with self.assertRaisesRegex(self.module.CandidateError, "non-closed schema"):
            self.module.write_candidate_manifest(draft, output)


if __name__ == "__main__":
    main()
