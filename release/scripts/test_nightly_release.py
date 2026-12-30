"""Nightly identity, complete payload, advisory and immutable recovery tests."""

from __future__ import annotations

from unittest.mock import patch as roster_patch

import contextlib
import datetime as dt
import hashlib
import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS))
import additional_installers  # noqa: E402
import nightly_release as nightly  # noqa: E402
import release_candidate  # noqa: E402

_merge_spec = importlib.util.spec_from_file_location(
    "merge_release_binary_shards", SCRIPTS / "merge-release-binary-shards.py"
)
merge_shards = importlib.util.module_from_spec(_merge_spec)
_merge_spec.loader.exec_module(merge_shards)

SHA = "a" * 40
# Marks a scanner field the report leaves out.
ABSENT = object()
BASE = "0.39.0"
TAG = f"v{BASE}-nightly.20261002.{SHA}"
GNU_MV_FIXTURE = """#!/usr/bin/env python3
import os
import sys

if sys.argv[1:] == ["--version"]:
    print("mv (GNU coreutils) test fixture")
    raise SystemExit(0)
os.replace(sys.argv[-2], sys.argv[-1])
"""


class NightlyTest(unittest.TestCase):
    def test_product_names_change_together_without_rewriting_frozen_nightlies(self):
        tag = f"v0.63.0-nightly.20261228.{SHA}"
        old = nightly.frozen_roster(nightly.V2_10_ROSTER_PROFILE, tag)
        self.assertEqual(old, nightly.validate_v2_roster(old, tag))
        renamed = nightly.frozen_roster(nightly.V2_11_ROSTER_PROFILE, tag)
        self.assertEqual(renamed, nightly.validate_v2_roster(renamed, tag))
        self.assertEqual(
            nightly.historical_image_names("0.63.0"),
            sorted([*renamed["images"], "relay"]),
        )
        current = nightly.current_roster("0.63.0", tag)
        self.assertEqual(current["images"], nightly.image_names("0.63.0"))
        self.assertEqual(current["profile"], "registry-stack.nightly-roster.v2.16")
        self.assertEqual(current["images"], [
            "registry-service-runtime", "registry-service-tools",
        ])
        for binary in ("registry-mcp", "confirmation", "evidence-oid4vci"):
            self.assertIn(f"{binary}-{tag}-linux-amd64", current["payloads"])
        self.assertNotIn(f"evidence-oid4vp-{tag}-linux-amd64", current["payloads"])
        self.assertEqual(current, nightly.validate_v2_roster(current, tag))
        inventory = release_candidate._release_payload_inventory("0.63.0", nightly=True)
        self.assertEqual(current["payloads"], sorted(
            name.replace("v0.63.0", tag) for name, kind in inventory.items()
            if kind in {"binary", "notice"}
        ))
        for legacy, name in (("scheduling", "booking"), ("messaging", "notifications"),
                             ("registry-render", "registry-document-generation")):
            for key in ("images", "installers"):
                self.assertIn(name, renamed[key])
                self.assertIn(legacy, old[key])
                self.assertNotIn(legacy, renamed[key])
                self.assertNotIn(name, old[key])
            self.assertIn(f"{name}-install.sh", inventory)
            self.assertNotIn(f"{legacy}-install.sh", inventory)
        # These two keep their binaries and installers and lose their images.
        # The nightlies recorded before keep the names they were built with.
        recorded = nightly.frozen_roster(nightly.V2_11_ROSTER_PROFILE, tag)
        self.assertEqual(recorded, nightly.validate_v2_roster(recorded, tag))
        for legacy, name in (("breg-mcp", "registry-mcp"), ("breg-review", "confirmation")):
            self.assertIn(legacy, recorded["images"])
            self.assertIn(legacy, recorded["installers"])
            self.assertNotIn(legacy, current["installers"])
            self.assertIn(name, current["installers"])
            self.assertTrue({legacy, name}.isdisjoint(current["images"]))
            self.assertEqual(
                [item.replace(legacy, name, 1) for item in recorded["payloads"] if item.startswith(f"{legacy}-")],
                [item for item in current["payloads"] if item.startswith(f"{name}-")],
            )
            self.assertFalse(any(item.startswith(f"{legacy}-") for item in current["payloads"]))
        with self.assertRaises(nightly.NightlyError):
            nightly.validate_v2_roster({**old, "images": current["images"]}, tag)
        with self.assertRaises(nightly.NightlyError):
            nightly.validate_v2_roster({**current, "images": renamed["images"]}, tag)

    def test_standard_roster_is_not_valid_on_an_earlier_base(self):
        for profile, version in (
            (nightly.V2_12_ROSTER_PROFILE, "0.63.0"),
            (nightly.V2_13_ROSTER_PROFILE, "0.63.0"),
            (nightly.V2_15_ROSTER_PROFILE, "0.63.0"),
            ("registry-stack.nightly-roster.v2.16", "0.62.99"),
        ):
            tag = f"v{version}-nightly.20261228.{SHA}"
            future = nightly.frozen_roster(profile, tag)
            with self.subTest(profile=profile), self.assertRaisesRegex(nightly.NightlyError, "predates"):
                nightly.validate_v2_roster(future, tag)

    def test_numbered_service_runtime_keeps_the_nightly_inventory_frozen(self):
        version = "0.61.0"
        tag = f"v{version}-nightly.20261220.{SHA}"
        self.assertIn("registry-service-runtime", release_candidate._candidate_image_names(version))
        self.assertNotIn("registry-service-runtime", nightly.historical_image_names(version))
        roster = nightly.current_roster(version, tag)
        self.assertEqual(roster["images"], nightly.image_names(version))
        self.assertNotIn("registry-service-runtime", roster["images"])
        self.assertFalse(any(name.startswith("registry-service-runtime") for name in roster["payloads"]))

    def test_numbered_compact_keeps_the_nightly_inventory_frozen(self):
        version = "0.61.0"
        tag = f"v{version}-nightly.20261220.{SHA}"
        self.assertIn("registry-compact", release_candidate._candidate_image_names(version))
        self.assertNotIn("registry-compact", nightly.historical_image_names(version))
        roster = nightly.current_roster(version, tag)
        self.assertEqual(roster["images"], nightly.image_names(version))
        self.assertFalse(any(name.startswith("registry-compact") for name in roster["payloads"]))
        inventory = release_candidate._release_payload_inventory(version, nightly=True)
        self.assertFalse(any(name.startswith("registry-compact") for name in inventory))

    def test_numbered_functions_host_does_not_change_frozen_nightly_images(self):
        for version in ("0.56.1", "0.57.0"):
            with self.subTest(version=version):
                tag = f"v{version}-nightly.20261201.{SHA}"
                self.assertIn("functions-host", release_candidate._candidate_image_names(version))
                self.assertEqual(nightly.current_roster(version, tag)["images"], nightly.image_names(version))

    def test_numbered_session_does_not_change_frozen_nightly_inventory(self):
        version = "0.51.0"
        tag = f"v{version}-nightly.20261201.{SHA}"
        before = nightly.current_roster(version, tag)
        with patch.object(nightly.release_roster, "SESSION_FIRST_RELEASE", (0, 51, 0)):
            self.assertEqual(before, nightly.current_roster(version, tag))
            inventory = release_candidate._release_payload_inventory(version, nightly=True)
        expected = sorted(
            name.replace(f"v{version}", tag)
            for name, kind in inventory.items()
            if kind in {"binary", "notice"}
        )
        self.assertEqual(before["payloads"], expected)

    def test_numbered_evidence_oid4vp_does_not_change_frozen_nightly_inventory(self):
        for version in ("0.56.1", "0.57.0"):
            with self.subTest(version=version):
                tag = f"v{version}-nightly.20261209.{SHA}"
                roster = nightly.current_roster(version, tag)
                self.assertEqual(roster["images"], nightly.image_names(version))
                self.assertNotIn("evidence-oid4vp", roster["images"])
                inventory = release_candidate._release_payload_inventory(
                    version, nightly=True
                )
                expected = sorted(
                    name.replace(f"v{version}", tag)
                    for name, kind in inventory.items()
                    if kind in {"binary", "notice"}
                )
                self.assertEqual(roster["payloads"], expected)
                self.assertFalse(
                    any(
                        name.startswith("evidence-oid4vp-")
                        for name in roster["payloads"]
                    )
                )

    def test_current_platform_roster_preserves_historical_manifest_meaning(self):
        tag = f"v0.44.0-nightly.20261023.{SHA}"
        roster = nightly.current_roster("0.44.0", tag)
        self.assertEqual(nightly.V2_2_ROSTER_PROFILE, roster["profile"])
        self.assertNotIn("coordinator", roster["images"])
        self.assertIn("coordinator", roster["installers"])
        self.assertNotIn("rstack", roster["installers"])
        inventory = release_candidate._release_payload_inventory("0.44.0")
        expected = sorted(name.replace("v0.44.0", tag) for name, kind in inventory.items() if kind in {"binary", "notice"})
        self.assertEqual(expected, roster["payloads"])
        historical = nightly.frozen_roster(nightly.V2_ROSTER_PROFILE, tag)
        self.assertNotIn("rstack", historical["installers"])
        self.assertFalse(any(name.startswith(f"rstack-{tag}-") for name in historical["payloads"]))
        self.assertNotIn(f"registry-render-{tag}-macos-arm64.tar.gz", historical["payloads"])
        self.assertEqual(historical, nightly.validate_v2_roster(historical, tag))

    def test_adapter_binaries_join_the_nightly_roster_with_their_first_release(self):
        tag = f"v0.46.0-nightly.20261104.{SHA}"
        roster = nightly.current_roster("0.46.0", tag)
        self.assertEqual(nightly.V2_4_ROSTER_PROFILE, roster["profile"])
        self.assertIn("adapter", roster["installers"])
        self.assertFalse(any(image.startswith("adapter") for image in roster["images"]))
        inventory = release_candidate._release_payload_inventory("0.46.0")
        expected = sorted(name.replace("v0.46.0", tag) for name, kind in inventory.items() if kind in {"binary", "notice"})
        self.assertEqual(expected, roster["payloads"])
        for binary in ("adapter", "adapterctl"):
            self.assertIn(f"{binary}-{tag}-macos-arm64.tar.gz", roster["payloads"])
        self.assertEqual(roster, nightly.validate_v2_roster(roster, tag))
        before = nightly.current_roster("0.45.0", tag.replace("0.46.0", "0.45.0"))
        self.assertEqual(nightly.V2_2_ROSTER_PROFILE, before["profile"])

    def test_document_store_joins_new_frozen_nightly_profiles_with_its_first_release(self):
        tag = f"v0.57.0-nightly.20261209.{SHA}"
        previous_tag = tag.replace("0.57.0", "0.56.0")
        roster = nightly.release_roster
        with (
            patch.object(roster, "DOCUMENTS_FIRST_RELEASE", None),
            patch.object(roster, "DOCUMENTS_IMAGE_FIRST_RELEASE", None),
        ):
            held = nightly.current_roster("0.57.0", tag)
            held_before = nightly.current_roster("0.56.0", previous_tag)
        self.assertEqual(nightly.V2_6_ROSTER_PROFILE, held["profile"])
        added = sorted(
            f"{binary}-{tag}-{platform}"
            for binary in ("documents", "documentsctl")
            for platform in ("linux-amd64", "linux-arm64", "macos-arm64.tar.gz")
        )
        # A held image never reaches a nightly, even when the numbered
        # release would carry it.
        with (
            patch.object(roster, "DOCUMENTS_FIRST_RELEASE", (0, 57, 0)),
            patch.object(roster, "DOCUMENTS_IMAGE_FIRST_RELEASE", (0, 57, 0)),
        ):
            # An earlier base version keeps its frozen profile.
            self.assertEqual(held_before, nightly.current_roster("0.56.0", previous_tag))
            current = nightly.current_roster("0.57.0", tag)
            self.assertEqual(nightly.V2_8_ROSTER_PROFILE, current["profile"])
            self.assertEqual(sorted([*held["installers"], "documents"]), current["installers"])
            self.assertEqual(held["images"], current["images"])
            self.assertEqual(sorted([*held["payloads"], *added]), current["payloads"])
            self.assertIn("documents", release_candidate._candidate_image_names("0.57.0"))
            self.assertNotIn("documents", nightly.image_names("0.57.0"))
            inventory = release_candidate._release_payload_inventory("0.57.0", nightly=True)
            self.assertEqual(
                added,
                sorted(
                    name.replace("v0.57.0", tag)
                    for name, kind in inventory.items()
                    if kind == "binary" and name.startswith("documents")
                ),
            )
            self.assertEqual(current, nightly.validate_v2_roster(current, tag))
            with (
                patch.object(roster, "COORDINATOR_FIRST_RELEASE", (0, 52, 0)),
                patch.object(roster, "COORDINATOR_NIGHTLY_IMAGE_FIRST_RELEASE", (0, 52, 0)),
            ):
                reviewed = nightly.current_roster("0.57.0", tag)
            self.assertEqual(nightly.V2_9_ROSTER_PROFILE, reviewed["profile"])
            self.assertIn("coordinator", reviewed["images"])
            self.assertEqual(current["payloads"], reviewed["payloads"])
            self.assertEqual(current["installers"], reviewed["installers"])
        # A recorded v2.8 manifest keeps its meaning once the gate moves.
        with patch.object(roster, "DOCUMENTS_FIRST_RELEASE", None):
            self.assertEqual(current, nightly.validate_v2_roster(current, tag))

    def test_language_server_joins_a_new_frozen_nightly_profile(self):
        tag = f"v0.46.1-nightly.20261112.{SHA}"
        roster = nightly.current_roster("0.46.1", tag)
        self.assertEqual(nightly.V2_6_ROSTER_PROFILE, roster["profile"])
        self.assertEqual(
            {
                f"registry-language-server-{tag}-linux-amd64",
                f"registry-language-server-{tag}-macos-arm64.tar.gz",
            },
            {
                name
                for name in roster["payloads"]
                if name.startswith("registry-language-server-")
            },
        )
        self.assertNotIn("registry-language-server", roster["installers"])
        self.assertNotIn("registry-language-server", roster["images"])
        self.assertEqual(roster, nightly.validate_v2_roster(roster, tag))

        previous = nightly.frozen_roster(nightly.V2_4_ROSTER_PROFILE, tag)
        self.assertFalse(
            any(
                name.startswith("registry-language-server-")
                for name in previous["payloads"]
            )
        )
        self.assertEqual(previous, nightly.validate_v2_roster(previous, tag))

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        # The v0.39 synthetic release needs its own installer source. Build
        # it from the shared transactional template, including its ctl-only
        # arm64 toolset, without making the old product installable today.
        source = self.root / "legacy-installer"
        source.mkdir()
        spec = (str(source), "SCHEDULING", ("scheduling", "schedulingctl"))
        template = (nightly.ROOT / "crates/registry-casework/install.sh").read_text()
        with patch.dict(additional_installers.TITLES, scheduling="Scheduling"), \
                patch.dict(additional_installers.release_roster.ADDITIONAL_INSTALLERS, scheduling=spec):
            historical = additional_installers.render("scheduling", template)
        historical = historical.replace('arch_label="arm64"', 'arch_label="arm64"\n\tbinaries=(schedulingctl)')
        (source / "install.sh").write_text(historical)
        self.enterContext(patch.dict(nightly.INSTALLERS,
                                     scheduling=(str(source), "SCHEDULING", ("schedulingctl",))))
        self.plan = self.root / "plan.json"
        self.record = {
            "schema_version": nightly.SCHEMA,
            "tag": TAG,
            "version": TAG[1:],
            "base_version": BASE,
            "source_sha": SHA,
            "created_at": "2026-10-02T00:19:00+00:00",
            "channel_head": None,
            "skip": False,
        }
        self.record["roster"] = nightly.current_roster(BASE, TAG)
        self.plan.write_text(json.dumps(self.record))

    def scan(self, severity=None, age=0):
        return {
            "matches": []
            if severity is None
            else [{"vulnerability": {"severity": severity}}],
            "descriptor": {
                "db": {
                    "built": (
                        dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=age)
                    ).isoformat()
                }
            },
        }

    def exception(self, reviewed=-1, expires=1, **fields):
        """Return a release advisory exception reviewed relative to today.

        The live Evidence baseline supplies the runtime the exception binds to,
        so the nightly reads the format a release reviews. The finding and its
        dates belong to the test.
        """
        checker = nightly.advisory_checker()
        runtime = self.live_baseline()["runtime"]
        today = dt.datetime.now(dt.timezone.utc).date()
        assertion = {
            "kind": "whole_image_fingerprint_equals",
            "reference_image_digest": "sha256:" + "1" * 64,
            "reference_source_revision": "2" * 40,
            "reference_provenance": "local_reproduction",
            "runtime_definition_digest": runtime["definition_digest"],
            "files": [
                {"path": "/usr/local/bin/evidence", "sha256": "sha256:" + "3" * 64}
            ],
        }
        assertion["definition_digest"] = checker.definition_digest(assertion)
        return {
            "vulnerability_id": "CVE-2026-0001",
            "package": "libexample1",
            "installed_version": "1.2-3",
            "severity": "High",
            "status": "accepted_risk",
            "owner": "@maintainers",
            "rationale": "Reviewed for the nightly advisory tests.",
            "reviewed_at": (today + dt.timedelta(days=reviewed)).isoformat(),
            "expires_at": (today + dt.timedelta(days=expires)).isoformat(),
            "invalidation_triggers": sorted(checker.REQUIRED_INVALIDATION_TRIGGERS),
            "runtime_definition_digest": runtime["definition_digest"],
            "component_layer_id": runtime["application_layer_ids"][0],
            "exposure_assertion": assertion,
            **fields,
        }

    def live_baseline(self):
        return json.loads(
            (
                nightly.ROOT / "release/security/evidence-advisory-baseline.json"
            ).read_text()
        )

    def baseline(self, *exceptions, **changes):
        """Write a release baseline holding the given exceptions."""
        baseline = self.live_baseline()
        baseline["exceptions"] = list(exceptions)
        baseline.update(changes)
        path = self.root / "baseline.json"
        path.write_text(json.dumps(baseline))
        return path

    def reviewed_scan(self, exception, copies=1, **changes):
        """Write a scan reporting the excepted finding, with the given changes."""
        finding = {
            "id": exception["vulnerability_id"],
            "package": exception["package"],
            "version": exception["installed_version"],
            "severity": "High",
            "fix": {"versions": [], "state": "not-fixed"},
            **changes,
        }
        match = {
            "vulnerability": {
                "id": finding["id"],
                "severity": finding["severity"],
                "fix": finding["fix"],
            },
            "artifact": {"name": finding["package"], "version": finding["version"]},
        }
        if finding["fix"] is ABSENT:
            del match["vulnerability"]["fix"]
        if "artifact" in finding:
            match["artifact"] = finding["artifact"]
        report = self.scan()
        report["matches"] = [match] * copies
        path = self.root / "scan.json"
        path.write_text(json.dumps(report))
        return path

    def payload(self, base=BASE, tag=TAG):
        # Mirror the directories the workflow's prepare job passes to assemble:
        # the merged canonical Linux bin, the arm64 artifact and merged macOS.
        suffix = "1-1"
        directories = [
            self.root / f"inputs/nightly-canonical-{suffix}/bin",
            self.root / f"inputs/nightly-arm64-{suffix}",
            self.root / "macos/platform",
        ]
        for directory in directories:
            directory.mkdir(parents=True)
        for name, kind in release_candidate._release_payload_inventory(base, nightly=True).items():
            if kind != "binary":
                continue
            directory = (
                directories[2]
                if "macos-arm64" in name
                else directories[1]
                if "linux-arm64" in name
                else directories[0]
            )
            binary = name.split(f"-v{base}-", 1)[0]
            asset = directory / name.replace(f"v{base}", tag)
            version = (
                f"{binary} {nightly.expected_binary_version(binary, tag[1:])}"
            )
            if binary in {"registry-render", "registry-document-generation"}:
                source = (nightly.ROOT / "crates/registry-document-generation/src/lib.rs").read_text()
                typst = re.search(r'pub const TYPST_PIN: &str = "([^"]+)";', source)[1]
                version += f" (typst {typst})"
            asset.write_text(f"#!/bin/sh\nprintf '%s\\n' '{version}'\n")
            asset.chmod(0o755)
        # The canonical shard merge always lists its binaries in SHA256SUMS.
        merge_shards.write_sums(
            directories[0], sorted(path.name for path in directories[0].iterdir())
        )
        images = self.root / "images"
        images.mkdir()
        for name in nightly.image_names(base):
            (images / f"{name}.digest").write_text(
                f"ghcr.io/registrystack/{name}-candidate@sha256:{'1' * 64}\n"
            )
            (images / f"{name}.grype.json").write_text(json.dumps(self.scan()))
            (images / f"{name}.sbom.spdx.json").write_text('{"spdxVersion":"SPDX-2.3"}')
        return directories, images

    def assembled(self):
        directories, images = self.payload()
        output = self.root / "public"
        nightly.assemble(self.plan, directories, images, output)
        return output

    def manifest_for_roster(self, roster=None, tag=TAG):
        manifest = json.loads(json.dumps(self.record))
        manifest.pop("skip")
        manifest.update(
            tag=tag, version=tag[1:], base_version=nightly.identity(tag)[0]
        )
        manifest["roster"] = roster or manifest["roster"]
        manifest["assets"] = [
            {"name": name, "sha256": "0" * 64}
            for name in manifest["roster"]["payloads"]
        ]
        for product in manifest["roster"]["installers"]:
            for name in (f"{product}-{tag}-install.sh", f"{product}-install.sh"):
                manifest["assets"].append({"name": name, "sha256": "0" * 64})
        for image in manifest["roster"]["images"]:
            for suffix in ("grype.json", "sbom.spdx.json"):
                manifest["assets"].append(
                    {"name": f"{image}.{suffix}", "sha256": "0" * 64}
                )
        manifest["images"] = {
            name: f"ghcr.io/registrystack/{name}@sha256:{'1' * 64}"
            for name in manifest["roster"]["images"]
        }
        return manifest

    def test_identity_rejects_invalid_date_source_and_version(self):
        self.assertEqual(nightly.identity(TAG), (BASE, SHA))
        for tag in (
            f"v{BASE}-nightly.20260230.{SHA}",
            TAG.replace(SHA, "a" * 7),
            TAG.replace(BASE, "00.39.0"),
            "nightly",
            TAG + "/file",
        ):
            with self.subTest(tag=tag), self.assertRaises(nightly.NightlyError):
                nightly.identity(tag)

    def test_identity_loads_without_tomllib(self):
        # The native arm64 builder imports this module only to check the
        # nightly identity, and that check must load on an interpreter that
        # has no tomllib.
        script = (
            "import sys\n"
            "sys.modules['tomllib'] = None\n"
            "import nightly_release\n"
            "print(*nightly_release.identity(sys.argv[1]))\n"
        )
        result = subprocess.run(
            [sys.executable, "-c", script, TAG],
            cwd=SCRIPTS,
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), f"{BASE} {SHA}")

    def test_discovery_nightly_uses_its_selected_source_package_version(self):
        source = self.root / "source"
        for crate in ("registry-discovery", "registry-discoveryctl"):
            manifest = source / "crates" / crate / "Cargo.toml"
            manifest.parent.mkdir(parents=True)
            manifest.write_text('[package]\nversion = "1.7.2"\n')

        nightly_version = TAG.removeprefix("v")
        self.assertEqual(
            f"1.7.2-nightly.20261002.{SHA}",
            nightly.expected_binary_version(
                "discovery",
                nightly_version,
                root=source,
            ),
        )
        self.assertEqual(
            f"1.7.2-nightly.20261002.{SHA}",
            nightly.expected_binary_version(
                "discoveryctl",
                nightly_version,
                root=source,
            ),
        )
        self.assertEqual(
            nightly_version,
            nightly.expected_binary_version("breg", nightly_version, root=source),
        )

        with (
            patch.object(nightly, "ROOT", source),
            patch.object(
                sys,
                "argv",
                ["nightly_release.py", "expected-version", "discovery", nightly_version],
            ),
            contextlib.redirect_stdout(output := io.StringIO()),
        ):
            self.assertEqual(
                f"discoveryctl 1.7.2-nightly.20261002.{SHA}",
                nightly.expected_version_line("discoveryctl", nightly_version),
            )
            self.assertEqual(0, nightly.main())
        self.assertEqual(f"1.7.2-nightly.20261002.{SHA}", output.getvalue().strip())

    def test_version_line_includes_typst_only_for_document_generation(self):
        pin = additional_installers.typst_pin()
        for version in ("0.63.0", TAG[1:]):
            for name in ("registry-render", "registry-document-generation"):
                self.assertEqual(
                    nightly.expected_version_line(name, version),
                    f"{name} {version} (typst {pin})",
                )
            self.assertEqual(nightly.expected_version_line("breg", version), f"breg {version}")

    def test_language_server_reports_the_base_version_in_a_nightly(self):
        nightly_version = f"0.46.1-nightly.20261112.{SHA}"
        self.assertEqual(
            "0.46.1",
            nightly.expected_binary_version(
                "registry-language-server", nightly_version
            ),
        )

    def test_old_v1_0_39_manifest_with_relay_remains_readable(self):
        path = self.root / "old-nightly.json"
        manifest = {
            "schema_version": nightly.SCHEMA_V1,
            "tag": TAG,
            "version": TAG[1:],
            "base_version": BASE,
            "source_sha": SHA,
            "assets": [{"name": "relay-old", "sha256": "0" * 64}],
            "images": {
                name: f"ghcr.io/registrystack/{name}@sha256:{'1' * 64}"
                for name in nightly.historical_image_names(BASE)
            },
        }
        self.assertEqual(
            {
                "breg", "breg-mcp", "breg-review", "casework", "discovery",
                "evidence", "evidence-oid4vci", "messaging", "registry-render",
                "relay", "scheduling",
            },
            set(manifest["images"]),
        )
        path.write_text(json.dumps(manifest))
        self.assertEqual(manifest, nightly.read_manifest(path))

    def test_v2_roster_refuses_incomplete_self_declared_closures(self):
        path = self.root / "nightly.json"
        complete = nightly.current_roster(BASE, TAG)
        cases = {
            "missing image": {**complete, "images": complete["images"][:-1]},
            "missing installer": {
                **complete,
                "installers": complete["installers"][:-1],
            },
            "missing payload": {**complete, "payloads": complete["payloads"][:-1]},
            "known subset": {
                **complete,
                "images": ["breg"],
                "installers": ["breg"],
                "payloads": ["THIRD_PARTY_NOTICES"],
            },
        }
        for name, roster in cases.items():
            with self.subTest(name=name):
                path.write_text(json.dumps(self.manifest_for_roster(roster)))
                with self.assertRaisesRegex(nightly.NightlyError, "frozen profile"):
                    nightly.read_manifest(path)

    def test_v2_roster_refuses_retired_or_extra_valid_looking_assets(self):
        path = self.root / "nightly.json"
        complete = nightly.current_roster(BASE, TAG)
        cases = {
            "retired mint image": {
                **complete,
                "images": sorted([*complete["images"], "mint"]),
            },
            "extra platform archive": {
                **complete,
                "payloads": sorted(
                    [*complete["payloads"], f"breg-{TAG}-linux-arm64.tar.gz"]
                ),
            },
        }
        for name, roster in cases.items():
            with self.subTest(name=name):
                path.write_text(json.dumps(self.manifest_for_roster(roster)))
                with self.assertRaisesRegex(nightly.NightlyError, "frozen profile"):
                    nightly.read_manifest(path)

    @roster_patch("release_roster.COORDINATOR_FIRST_RELEASE", (0, 42, 0))
    @roster_patch("release_roster.COORDINATOR_NIGHTLY_IMAGE_FIRST_RELEASE", (0, 42, 0))
    def test_coordinator_joins_the_nightly_roster_under_profile_v2_1(self):
        tag_40 = f"v0.40.0-nightly.20261012.{SHA}"
        tag_41 = f"v0.42.0-nightly.20261012.{SHA}"
        before = nightly.current_roster("0.40.0", tag_40)
        after = nightly.current_roster("0.42.0", tag_41)
        self.assertEqual("registry-stack.nightly-roster.v2.0", before["profile"])
        self.assertEqual("registry-stack.nightly-roster.v2.1", after["profile"])
        self.assertNotIn("coordinator", before["images"])
        self.assertEqual({*before["images"], "coordinator"}, set(after["images"]))
        self.assertEqual(before["installers"], after["installers"])
        self.assertEqual(
            {
                *(name.replace(tag_40, tag_41) for name in before["payloads"]),
                f"coordinator-{tag_41}-linux-amd64",
                f"coordinatorctl-{tag_41}-linux-amd64",
            },
            set(after["payloads"]),
        )
        self.assertEqual(after, nightly.validate_v2_roster(after, tag_41))

    def test_coordinator_image_waits_for_its_nightly_first_release(self):
        base = "0.52.0"
        tag = f"v{base}-nightly.20261202.{SHA}"
        held = nightly.current_roster(base, tag)
        self.assertEqual("registry-stack.nightly-roster.v2.6", held["profile"])
        self.assertNotIn("coordinator", held["images"])
        self.assertNotIn("coordinator", nightly.image_names(base))
        self.assertIn(f"coordinator-{tag}-linux-amd64", held["payloads"])
        with roster_patch.object(
            nightly.release_roster, "COORDINATOR_NIGHTLY_IMAGE_FIRST_RELEASE", (0, 52, 0)
        ):
            reviewed = nightly.current_roster(base, tag)
            reviewed_images = nightly.image_names(base)
        self.assertEqual("registry-stack.nightly-roster.v2.7", reviewed["profile"])
        self.assertIn("coordinator", reviewed["images"])
        self.assertIn("coordinator", reviewed_images)

    def test_nightlies_carry_the_document_store_binaries_from_base_v0_57_0(self):
        # Nightlies follow DOCUMENTS_FIRST_RELEASE for the binaries and
        # installer and never carry the Document Store image.
        self.assertEqual((0, 57, 0), nightly.release_roster.DOCUMENTS_FIRST_RELEASE)
        for base, released in (("0.44.0", False), ("0.56.0", False), ("0.57.0", True), ("1.0.0", True)):
            with self.subTest(base=base):
                tag = f"v{base}-nightly.20261022.{SHA}"
                roster = nightly.current_roster(base, tag)
                self.assertFalse(
                    any(name.startswith("documents") for name in roster["images"])
                )
                self.assertEqual(released, "documents" in roster["installers"])
                self.assertEqual(
                    released, f"documents-{tag}-linux-amd64" in roster["payloads"]
                )
                if released:
                    profile = nightly.V2_8_ROSTER_PROFILE if base == "0.57.0" else nightly.V2_16_ROSTER_PROFILE
                    self.assertEqual(profile, roster["profile"])

    def test_flow_nightly_assembly_keeps_the_previous_profile_verifiable(self):
        previous_tag = f"v0.64.0-nightly.20261229.{SHA}"
        for profile in (nightly.V2_12_ROSTER_PROFILE, nightly.V2_13_ROSTER_PROFILE, nightly.V2_15_ROSTER_PROFILE):
            previous = nightly.frozen_roster(profile, previous_tag)
            self.assertEqual(previous, nightly.validate_v2_roster(previous, previous_tag))
            self.assertIn("booking", previous["images"])
        base = "0.63.0"
        tag = f"v{base}-nightly.20261229.{SHA}"
        earlier = nightly.frozen_roster(nightly.V2_11_ROSTER_PROFILE, tag)
        self.assertEqual(earlier, nightly.validate_v2_roster(earlier, tag))
        self.assertFalse(any(name.startswith("flow-") for name in earlier["payloads"]))
        flow = nightly.frozen_roster(nightly.V2_13_ROSTER_PROFILE, tag)
        self.assertEqual(flow["installers"], earlier["installers"])
        self.assertEqual([p for p in flow["payloads"] if not p.startswith("flow-")], earlier["payloads"])
        roster = nightly.current_roster(base, tag)
        self.assertEqual(roster["profile"], "registry-stack.nightly-roster.v2.16")
        self.assertEqual(roster["images"], nightly.image_names(base))
        # Flow and the renamed services keep the assets that v2.15 records.
        renamed = nightly.frozen_roster(nightly.V2_15_ROSTER_PROFILE, tag)
        self.assertEqual(roster["installers"], renamed["installers"])
        self.assertEqual(roster["payloads"], renamed["payloads"])
        self.plan.write_text(json.dumps(self.record | {
            "tag": tag, "base_version": base, "version": tag[1:], "roster": roster,
        }))
        directories, images = self.payload(base, tag)
        output = self.root / "public"
        nightly.assemble(self.plan, directories, images, output)
        manifest = nightly.read_manifest(output / "nightly.json")
        assets = {asset["name"] for asset in manifest["assets"]}
        for binary in ("flow", "flow-host", "flow-runtime"):
            self.assertNotIn(binary, manifest["images"])
            for suffix in ("linux-amd64", "linux-arm64", "macos-arm64.tar.gz"):
                self.assertIn(f"{binary}-{tag}-{suffix}", assets)
        host = directories[1] / f"flow-host-{tag}-linux-arm64"
        host.unlink()
        with self.assertRaisesRegex(nightly.NightlyError, "binary roster"):
            nightly.assemble(self.plan, directories, images, self.root / "missing")

    def test_retirement_keeps_earlier_nightlies_at_the_same_base_readable(self):
        tag = f"v0.63.0-nightly.20261225.{SHA}"
        earlier = nightly.frozen_roster(nightly.V2_8_ROSTER_PROFILE, tag)
        current = nightly.frozen_roster(nightly.V2_10_ROSTER_PROFILE, tag)
        self.assertEqual(earlier["images"], current["images"])
        self.assertEqual(set(earlier["installers"]), {"coordinator", *current["installers"]})
        self.assertNotIn("coordinator", current["installers"])
        retired = {
            f"{binary}-{tag}-{platform}"
            for binary in ("coordinator", "coordinatorctl")
            for platform in ("linux-amd64", "linux-arm64", "macos-arm64.tar.gz")
        }
        self.assertEqual(set(earlier["payloads"]) - retired, set(current["payloads"]))
        for roster in (earlier, current, nightly.current_roster("0.63.0", tag)):
            manifest = self.manifest_for_roster(roster, tag)
            path = self.root / "nightly.json"
            path.write_text(json.dumps(manifest))
            self.assertEqual(manifest, nightly.read_manifest(path))
        with self.assertRaises(nightly.NightlyError):
            nightly.validate_v2_roster({**earlier, "profile": current["profile"]}, tag)

    @roster_patch("release_roster.COORDINATOR_FIRST_RELEASE", (0, 42, 0))
    @roster_patch("release_roster.COORDINATOR_NIGHTLY_IMAGE_FIRST_RELEASE", (0, 42, 0))
    def test_published_roster_profiles_keep_their_meaning(self):
        path = self.root / "nightly.json"
        tag_41 = f"v0.42.0-nightly.20261012.{SHA}"
        v2_1 = nightly.current_roster("0.42.0", tag_41)
        with patch.object(nightly.release_roster, "COORDINATOR_FIRST_RELEASE", None):
            v2_0 = nightly.current_roster("0.42.0", tag_41)
        self.assertEqual("registry-stack.nightly-roster.v2.0", v2_0["profile"])
        # A v0.42.0 nightly published before Coordinator joined stays readable,
        # and so does a v2.1 one after its first release is withdrawn.
        for name, roster, first_release in (
            ("v2.0 at v0.42.0", v2_0, (0, 42, 0)),
            ("v2.1 without a first release", v2_1, None),
        ):
            with self.subTest(name=name), patch.object(
                nightly.release_roster, "COORDINATOR_FIRST_RELEASE", first_release
            ):
                manifest = self.manifest_for_roster(roster, tag_41)
                path.write_text(json.dumps(manifest))
                self.assertEqual(manifest, nightly.read_manifest(path))
        for name, roster in {
            "v2.1 without coordinator": {**v2_1, "images": v2_0["images"]},
            "v2.1 without coordinatorctl": {
                **v2_1,
                "payloads": [
                    name for name in v2_1["payloads"] if "coordinatorctl" not in name
                ],
            },
            "v2.0 with coordinator": {**v2_0, "images": v2_1["images"]},
        }.items():
            with self.subTest(name=name):
                path.write_text(json.dumps(self.manifest_for_roster(roster, tag_41)))
                with self.assertRaisesRegex(nightly.NightlyError, "frozen profile"):
                    nightly.read_manifest(path)

    @roster_patch("release_roster.COORDINATOR_FIRST_RELEASE", (0, 42, 0))
    @roster_patch("release_roster.COORDINATOR_NIGHTLY_IMAGE_FIRST_RELEASE", (0, 42, 0))
    def test_v0_42_nightly_publishes_coordinator(self):
        base = "0.42.0"
        tag = f"v{base}-nightly.20261012.{SHA}"
        record = {
            **self.record,
            "tag": tag,
            "version": tag[1:],
            "base_version": base,
            "roster": nightly.current_roster(base, tag),
        }
        self.plan.write_text(json.dumps(record))
        directories, images = self.payload(base, tag)
        output = self.root / "public"
        nightly.assemble(self.plan, directories, images, output)
        manifest = nightly.read_manifest(output / "nightly.json")
        self.assertIn("coordinator", manifest["images"])
        names = {asset["name"] for asset in manifest["assets"]}
        for binary in ("coordinator", "coordinatorctl"):
            self.assertIn(f"{binary}-{tag}-linux-amd64", names)

    def test_complete_payload_hashes_and_pins_installers(self):
        output = self.assembled()
        manifest = nightly.read_manifest(output / "nightly.json")
        closure = nightly.require_file_closure(output, manifest)
        self.assertEqual(len(closure), len(manifest["assets"]) + 2)
        self.assertEqual(set(manifest["images"]), set(nightly.image_names(BASE)))
        for product in manifest["roster"]["installers"]:
            self.assertIn(
                f'default_version="{TAG}"',
                (output / f"{product}-{TAG}-install.sh").read_text(),
            )

    def test_missing_platform_binary_cannot_advance_channel(self):
        directories, images = self.payload()
        next(directories[2].iterdir()).unlink()
        with self.assertRaisesRegex(nightly.NightlyError, "roster"):
            nightly.assemble(self.plan, directories, images, self.root / "public")

    def test_artifact_transport_modes_are_restored_for_standalone_binaries(self):
        directories, images = self.payload()
        for directory in directories:
            for asset in directory.iterdir():
                asset.chmod(0o644)
        output = self.root / "public"
        nightly.assemble(self.plan, directories, images, output)
        for name, kind in release_candidate._release_payload_inventory(BASE).items():
            asset = output / name.replace(f"v{BASE}", TAG)
            if kind == "binary" and not name.endswith(".tar.gz"):
                self.assertEqual(asset.stat().st_mode & 0o777, 0o755)

    def test_duplicate_or_unexpected_binary_is_refused(self):
        directories, images = self.payload()
        (directories[0] / "unexpected").write_text("bad")
        with self.assertRaisesRegex(nightly.NightlyError, "unexpected"):
            nightly.assemble(self.plan, directories, images, self.root / "public")

    def test_canonical_shard_checksums_are_not_published(self):
        output = self.assembled()
        manifest = nightly.read_manifest(output / "nightly.json")
        self.assertNotIn("SHA256SUMS", {asset["name"] for asset in manifest["assets"]})
        nightly.require_file_closure(output, manifest)

    def test_binary_changed_after_canonical_merge_is_refused(self):
        directories, images = self.payload()
        (directories[0] / f"breg-{TAG}-linux-amd64").write_text("changed in transit")
        with self.assertRaisesRegex(nightly.NightlyError, "shard checksums"):
            nightly.assemble(self.plan, directories, images, self.root / "public")

    def test_mismatched_hash_fails_before_public_writes(self):
        output = self.assembled()
        (output / f"breg-{TAG}-linux-amd64").write_text("wrong")
        with (
            patch.object(nightly, "api") as api,
            self.assertRaisesRegex(nightly.NightlyError, "checksum"),
        ):
            nightly.publish(output, self.root / "layouts")
        api.assert_not_called()

    def test_smoke_rejects_manifest_cli_with_another_build_identity(self):
        output = self.assembled()
        (output / f"registry-manifest-{TAG}-linux-amd64").write_text(
            "#!/bin/sh\necho 'registry-manifest 0.39.0-dev'\n"
        )
        with self.assertRaisesRegex(nightly.NightlyError, "registry-manifest"):
            nightly.smoke(output)

    def test_nightly_advisory_policy_and_database_age(self):
        report = self.root / "scan.json"
        for severity in (None, "Low", "Medium"):
            report.write_text(json.dumps(self.scan(severity)))
            nightly.check_scan(report)
        for severity, age in (
            ("High", 0),
            ("Critical", 0),
            ("Unknown", 0),
            (None, 4),
            (None, -1),
        ):
            report.write_text(json.dumps(self.scan(severity, age)))
            with (
                self.subTest(severity=severity, age=age),
                self.assertRaises(nightly.NightlyError),
            ):
                nightly.check_scan(report)

    def test_advisory_expiry_reports_all_dates_and_the_advance_window(self):
        today = dt.date(2026, 12, 1)
        paths = []
        for image, exceptions in (
            (
                "breg",
                [
                    self.exception(
                        package="libssl3t64", reviewed_at="2026-11-30",
                        expires_at="2026-12-31",
                    ),
                    self.exception(
                        package="libother", reviewed_at="2026-11-30",
                        expires_at="2027-01-26",
                    ),
                ],
            ),
            (
                "evidence",
                [
                    self.exception(
                        package="libssl3t64", reviewed_at="2026-11-30",
                        expires_at="2026-12-31",
                    ),
                    self.exception(
                        package="libfuture", reviewed_at="2026-12-02",
                        expires_at="2027-01-09",
                    ),
                ],
            ),
        ):
            path = release_candidate.advisory_baseline_path(self.root, image)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(self.baseline(*exceptions, service=image).read_bytes())
            paths.append(path)
        before = [path.read_bytes() for path in paths]
        with (
            patch.object(nightly, "ROOT", self.root),
            patch.object(nightly, "workspace_version", return_value="0.49.0"),
            patch.object(nightly, "image_names", return_value=["breg"]),
        ):
            report = nightly.advisory_expiry_report(today)
            self.assertIn("Earliest active expiry is 2026-12-31.", report)
            self.assertIn(
                "**2026-12-31 (review due in 30 days).** 2 exceptions across 2 images. Package libssl3t64.",
                report,
            )
            self.assertIn(
                "**2027-01-26 (expires in 56 days).** 1 exception across 1 image. Package libother.",
                report,
            )
            self.assertNotIn("libfuture", report)
            self.assertLess(report.index("libssl3t64"), report.index("libother"))
            self.assertIn(
                "2026-12-31 (expires in 31 days)",
                nightly.advisory_expiry_report(today - dt.timedelta(days=1)),
            )
            self.assertIn(
                "2026-12-31 (expires today)",
                nightly.advisory_expiry_report(dt.date(2026, 12, 31)),
            )
            overdue = nightly.advisory_expiry_report(dt.date(2027, 1, 1))
            self.assertIn("2026-12-31 (expired 1 day ago)", overdue)
            self.assertIn("Earliest active expiry is 2027-01-09.", overdue)
            self.assertIn(
                "No active image advisory exceptions.",
                nightly.advisory_expiry_report(dt.date(2027, 1, 27)),
            )
        self.assertEqual(before, [path.read_bytes() for path in paths])

    def test_advisory_expiry_refuses_a_missing_or_mismatched_roster_baseline(self):
        path = release_candidate.advisory_baseline_path(self.root, "breg")
        mismatched = self.baseline(service="evidence").read_bytes()
        with (
            patch.object(nightly, "ROOT", self.root),
            patch.object(nightly, "workspace_version", return_value="0.49.0"),
            patch.object(nightly, "image_names", return_value=["breg"]),
        ):
            with self.assertRaisesRegex(ValueError, "breg advisory baseline is missing"):
                nightly.advisory_expiry_report(dt.date(2026, 12, 1))
            path.parent.mkdir(parents=True)
            path.write_bytes(mismatched)
            with self.assertRaisesRegex(nightly.NightlyError, "breg.*service"):
                nightly.advisory_expiry_report(dt.date(2026, 12, 1))

    def test_advisory_expiry_command_uses_the_explicit_date(self):
        output = io.StringIO()
        with (
            patch.object(sys, "argv", ["nightly_release.py", "advisory-expiry", "--today", "2026-12-01"]),
            patch.object(nightly, "advisory_expiry_report", return_value="expiry report") as report,
            contextlib.redirect_stdout(output),
        ):
            self.assertEqual(nightly.main(), 0)
        report.assert_called_once_with(dt.date(2026, 12, 1))
        self.assertEqual(output.getvalue(), "expiry report\n")
        for arguments in ([], ["--today", "2026-02-30"]):
            with (
                self.subTest(arguments=arguments),
                patch.object(sys, "argv", ["nightly_release.py", "advisory-expiry", *arguments]),
                contextlib.redirect_stderr(io.StringIO()),
                self.assertRaises(SystemExit) as result,
            ):
                nightly.main()
            self.assertEqual(result.exception.code, 2)

    def test_nightly_admits_a_finding_the_release_baseline_reviewed(self):
        exception = self.exception()
        baseline = self.baseline(exception)
        report = self.reviewed_scan(exception)
        nightly.check_scan(report, baseline)
        nightly.check_scan(
            self.reviewed_scan(exception, fix={"versions": [], "state": "wont-fix"}),
            baseline,
        )
        for unreviewed in (None, self.root / "absent-advisory-baseline.json"):
            with (
                self.subTest(baseline=unreviewed),
                self.assertRaisesRegex(
                    nightly.NightlyError,
                    r"scan\.json.*without a current release review: "
                    r"CVE-2026-0001 in libexample1 1\.2-3",
                ),
            ):
                nightly.check_scan(report, unreviewed)
        today_only = self.exception(reviewed=0, expires=0)
        nightly.check_scan(self.reviewed_scan(today_only), self.baseline(today_only))
        lowercase = self.exception(severity="critical")
        nightly.check_scan(
            self.reviewed_scan(lowercase, severity="Critical"), self.baseline(lowercase)
        )

    def test_nightly_refuses_a_finding_the_review_does_not_cover(self):
        exception = self.exception()
        baseline = self.baseline(exception)
        for change in (
            {"id": "CVE-2026-0000"},
            {"package": "another-package"},
            {"version": "1.2-4"},
            {"severity": "Critical"},
            {"fix": {"versions": ["9.9.9"], "state": "fixed"}},
            {"fix": {"versions": [], "state": "fixed"}},
            {"fix": {"versions": ["9.9.9"], "state": "not-fixed"}},
            {"fix": {"versions": [], "state": "unknown"}},
            {"fix": {"versions": None, "state": "not-fixed"}},
            {"fix": {"state": "not-fixed"}},
            {"fix": None},
            {"fix": ABSENT},
        ):
            with (
                self.subTest(change=change),
                self.assertRaisesRegex(
                    nightly.NightlyError, "without a current release review"
                ),
            ):
                nightly.check_scan(self.reviewed_scan(exception, **change), baseline)

    def test_nightly_refuses_a_finding_reported_more_than_once(self):
        exception = self.exception()
        with self.assertRaisesRegex(
            nightly.NightlyError, "CVE-2026-0001 in libexample1 1.2-3 more than once"
        ):
            nightly.check_scan(
                self.reviewed_scan(exception, copies=2), self.baseline(exception)
            )

    def test_nightly_refuses_a_malformed_finding(self):
        exception = self.exception()
        baseline = self.baseline(exception)
        for change in (
            {"id": ["CVE-2026-0001"]},
            {"id": None},
            {"package": None},
            {"version": 3},
            {"artifact": None},
            {"artifact": ["libexample1", "1.2-3"]},
            {"fix": {"versions": [], "state": ["not-fixed"]}},
            {"fix": ["not-fixed"]},
        ):
            with (
                self.subTest(change=change),
                self.assertRaisesRegex(
                    nightly.NightlyError, "without a current release review"
                ),
            ):
                nightly.check_scan(self.reviewed_scan(exception, **change), baseline)

    def test_nightly_refuses_an_expired_or_future_dated_review(self):
        current = self.exception(vulnerability_id="CVE-2026-0002")
        for reviewed, expires in ((-2, -1), (1, 2)):
            exception = self.exception(reviewed=reviewed, expires=expires)
            baseline = self.baseline(exception, current)
            with self.subTest(reviewed=reviewed, expires=expires):
                nightly.check_scan(self.reviewed_scan(current), baseline)
                with self.assertRaisesRegex(
                    nightly.NightlyError, "without a current release review"
                ):
                    nightly.check_scan(self.reviewed_scan(exception), baseline)

    def test_nightly_refuses_a_baseline_the_release_checker_cannot_load(self):
        exception = self.exception()
        report = self.root / "scan.json"
        report.write_text(json.dumps(self.scan()))
        for exceptions, changes, message in (
            ((exception,), {"version": 3}, "unsupported baseline version: 3"),
            ((exception, exception), {}, "duplicate advisory exception identity"),
        ):
            baseline = self.baseline(*exceptions, **changes)
            stderr = io.StringIO()
            with (
                self.subTest(message=message),
                contextlib.redirect_stderr(stderr),
                self.assertRaises(SystemExit),
            ):
                nightly.check_scan(report, baseline)
            self.assertIn(message, stderr.getvalue())

    def test_each_image_is_checked_against_its_own_release_baseline(self):
        directories, images = self.payload()
        with patch.object(nightly, "check_scan") as check_scan:
            nightly.assemble(self.plan, directories, images, self.root / "public")
        self.assertEqual(
            [call.args for call in check_scan.call_args_list],
            [
                (
                    images / f"{name}.grype.json",
                    nightly.ROOT
                    / "release/security"
                    / f"{name}-advisory-baseline.json",
                )
                for name in nightly.image_names(BASE)
            ],
        )
        for name in nightly.image_names(BASE):
            self.assertTrue(
                (
                    nightly.ROOT / "release/security" / f"{name}-advisory-baseline.json"
                ).is_file(),
                name,
            )

    def test_check_scan_command_reads_the_named_baseline(self):
        exception = self.exception()
        baseline = self.baseline(exception)
        report = self.reviewed_scan(exception)
        with patch.object(
            sys, "argv", ["nightly", "check-scan", str(report), "--baseline", str(baseline)]
        ):
            self.assertEqual(nightly.main(), 0)
        stderr = io.StringIO()
        with (
            patch.object(sys, "argv", ["nightly", "check-scan", str(report)]),
            contextlib.redirect_stderr(stderr),
        ):
            self.assertEqual(nightly.main(), 1)
        self.assertIn(exception["vulnerability_id"], stderr.getvalue())

    def test_channel_compare_and_swap_refuses_stale_builder(self):
        record = self.record | {"assets": [], "images": {}}
        with (
            patch.object(
                nightly,
                "channel_metadata",
                return_value=({"source_sha": "b" * 40}, "b" * 40),
            ),
            patch.object(nightly, "api") as api,
        ):
            with self.assertRaisesRegex(nightly.NightlyError, "advanced"):
                nightly.advance_channel(record, json.dumps(record))
            api.assert_not_called()

    def test_channel_retry_is_idempotent(self):
        record = self.record | {"assets": [], "images": {}}
        with (
            patch.object(nightly, "channel_metadata", return_value=(record, "b" * 40)),
            patch.object(nightly, "api") as api,
        ):
            nightly.advance_channel(record, json.dumps(record))
            api.assert_not_called()

    def test_channel_update_is_a_nonforced_commit(self):
        record = self.record | {"channel_head": "b" * 40}
        with (
            patch.object(nightly, "channel_metadata", return_value=({}, "b" * 40)),
            patch.object(
                nightly,
                "api",
                side_effect=[
                    {"tree": {"sha": "c" * 40}},
                    {"sha": "d" * 40},
                    {"sha": "e" * 40},
                ],
            ),
            patch.object(nightly, "run") as run,
        ):
            nightly.advance_channel(record, json.dumps(record))
            self.assertEqual(
                json.loads(run.call_args.kwargs["input"]),
                {"sha": "e" * 40, "force": False},
            )

    def test_refuses_existing_tag_mismatch_before_image_writes(self):
        output = self.assembled()
        environment = {"GITHUB_SHA": SHA, "GITHUB_REF": "refs/heads/main"}
        with (
            patch.dict(os.environ, environment),
            patch.object(nightly, "run", return_value=SHA),
            patch.object(
                nightly,
                "optional_api",
                return_value={"object": {"sha": "b" * 40, "type": "commit"}},
            ),
            patch.object(nightly, "api") as api,
        ):
            with self.assertRaisesRegex(nightly.NightlyError, "tag"):
                nightly.publish(output, self.root / "layouts")
            api.assert_not_called()

    def test_non404_lookup_failure_is_not_absence(self):
        failure = subprocess.CompletedProcess([], 1, "HTTP/2.0 403 Forbidden\n\n{}", "")
        with (
            patch.object(subprocess, "run", return_value=failure),
            self.assertRaises(nightly.NightlyError),
        ):
            nightly.optional_api("repos/example/missing")
        failure.stdout = "HTTP/2.0 404 Not Found\n\n{}"
        with patch.object(subprocess, "run", return_value=failure):
            self.assertIsNone(nightly.optional_api("repos/example/missing"))

    def publication_fixture(
        self, output, existing=None, corrupt=None, fail_upload=False
    ):
        remote = {}
        calls = []
        manifest = nightly.read_manifest(output / "nightly.json")
        if existing:
            remote = {name: (output / name).read_bytes() for name in existing}
        if corrupt:
            remote[corrupt] = b"incompatible public bytes"

        def api(path, payload=None):
            calls.append(("api", path, payload))
            if "/packages/container/" in path:
                return {"name": path.rsplit("/", 1)[1], "visibility": "public"}
            if path.endswith("/releases"):
                return {"draft": True, "assets": []}
            return {}

        def run(*arguments, **kwargs):
            calls.append(arguments)
            if arguments[:3] == ("git", "rev-parse", "HEAD"):
                return SHA
            if arguments[:2] == ("crane", "digest"):
                return "sha256:" + "1" * 64
            if arguments[:3] == ("gh", "release", "upload"):
                if fail_upload:
                    raise subprocess.CalledProcessError(1, arguments)
                path = Path(arguments[4])
                remote[path.name] = path.read_bytes()
            if arguments[:3] == ("gh", "release", "download"):
                directory = Path(arguments[arguments.index("--dir") + 1])
                names = (
                    [arguments[arguments.index("--pattern") + 1]]
                    if "--pattern" in arguments
                    else list(remote)
                )
                for name in names:
                    (directory / name).write_bytes(remote[name])
            return ""

        release = (
            None
            if not existing
            else {
                "tag_name": TAG,
                "draft": True,
                "prerelease": True,
                "assets": [{"name": name} for name in existing],
            }
        )
        return manifest, calls, api, run, release

    def test_clean_publication_advances_channel_only_after_public_verification(self):
        output = self.assembled()
        manifest, calls, api, run, release = self.publication_fixture(output)
        missing_image = subprocess.CompletedProcess([], 1, "", "MANIFEST_UNKNOWN")
        with (
            patch.dict(
                os.environ, {"GITHUB_SHA": SHA, "GITHUB_REF": "refs/heads/main"}
            ),
            patch.object(nightly, "api", side_effect=api),
            patch.object(nightly, "optional_api", side_effect=[None, release]),
            patch.object(nightly, "run", side_effect=run),
            patch.object(subprocess, "run", return_value=missing_image),
            patch.object(nightly, "advance_channel") as advance,
        ):
            nightly.publish(output, self.root / "layouts")
            advance.assert_called_once_with(
                manifest, (output / "nightly.json").read_text()
            )
        uploads = [call for call in calls if call[:3] == ("gh", "release", "upload")]
        self.assertEqual(Path(uploads[0][4]).name, "nightly.json")
        self.assertTrue(
            any(
                call[:3] == ("gh", "release", "edit") and "--latest=false" in call
                for call in calls
            )
        )
        self.assertEqual(calls[-1][:3], ("gh", "release", "download"))
        self.assertEqual(
            sum(call[:2] == ("oras", "cp") for call in calls), len(manifest["images"])
        )
        self.assertFalse(any("--clobber" in call for call in calls))

    def test_matching_partial_draft_uploads_only_missing_assets(self):
        output = self.assembled()
        existing = ["nightly.json", f"breg-{TAG}-linux-amd64"]
        _, calls, api, run, release = self.publication_fixture(
            output, existing=existing
        )
        current_image = subprocess.CompletedProcess([], 0, "sha256:" + "1" * 64, "")
        ref = {"object": {"sha": SHA, "type": "commit"}}
        with (
            patch.dict(
                os.environ, {"GITHUB_SHA": SHA, "GITHUB_REF": "refs/heads/main"}
            ),
            patch.object(nightly, "api", side_effect=api),
            patch.object(nightly, "optional_api", side_effect=[ref, release]),
            patch.object(nightly, "run", side_effect=run),
            patch.object(subprocess, "run", return_value=current_image),
            patch.object(nightly, "advance_channel") as advance,
        ):
            nightly.publish(output, self.root / "layouts")
            advance.assert_called_once()
        uploaded = {
            Path(call[4]).name
            for call in calls
            if call[:3] == ("gh", "release", "upload")
        }
        self.assertFalse(uploaded & set(existing))
        self.assertFalse(any(call[:2] == ("oras", "cp") for call in calls))

    def test_incompatible_partial_publication_never_overwrites_bytes(self):
        output = self.assembled()
        existing = ["nightly.json"]
        _, calls, api, run, release = self.publication_fixture(
            output, existing, corrupt="nightly.json"
        )
        with (
            patch.dict(
                os.environ, {"GITHUB_SHA": SHA, "GITHUB_REF": "refs/heads/main"}
            ),
            patch.object(nightly, "api", side_effect=api),
            patch.object(nightly, "optional_api", side_effect=[None, release]),
            patch.object(nightly, "run", side_effect=run),
            patch.object(nightly, "advance_channel") as advance,
        ):
            with self.assertRaisesRegex(nightly.NightlyError, "fix forward"):
                nightly.publish(output, self.root / "layouts")
            advance.assert_not_called()
        self.assertFalse(
            any(
                call[:2] == ("oras", "cp") or call[:3] == ("gh", "release", "upload")
                for call in calls
            )
        )

    def test_failed_asset_upload_leaves_channel_unchanged(self):
        output = self.assembled()
        _, _, api, run, release = self.publication_fixture(output, fail_upload=True)
        current_image = subprocess.CompletedProcess([], 0, "sha256:" + "1" * 64, "")
        with (
            patch.dict(
                os.environ, {"GITHUB_SHA": SHA, "GITHUB_REF": "refs/heads/main"}
            ),
            patch.object(nightly, "api", side_effect=api),
            patch.object(nightly, "optional_api", side_effect=[None, release]),
            patch.object(nightly, "run", side_effect=run),
            patch.object(subprocess, "run", return_value=current_image),
            patch.object(nightly, "advance_channel") as advance,
        ):
            with self.assertRaises(subprocess.CalledProcessError):
                nightly.publish(output, self.root / "layouts")
            advance.assert_not_called()

    def test_held_nightly_skips_before_destination_checks(self):
        def provisioned(path):
            if path.endswith("/branches/main"):
                return {"commit": {"sha": SHA}}
            name = path.rsplit("/", 1)[-1]
            visibility = "private" if name.endswith("-candidate") else "public"
            return {"name": name, "visibility": visibility}

        for version in ("0.63.0", "0.64.0"):
            for event in ("schedule", "workflow_dispatch"):
                output = self.root / f"{version}-{event}"
                with (
                    self.subTest(version=version, event=event),
                    patch.dict(os.environ, {
                        "GITHUB_SHA": SHA, "GITHUB_REF": "refs/heads/main",
                        "GITHUB_EVENT_NAME": event, "GITHUB_REPOSITORY": nightly.REPOSITORY,
                        "GITHUB_OUTPUT": str(output),
                    }),
                    patch.object(nightly, "workspace_version", return_value=version),
                    patch.object(nightly, "run", return_value=SHA),
                    patch.object(nightly, "api", side_effect=provisioned) as api,
                    patch.object(nightly, "channel_metadata", return_value=(None, None)),
                    patch.object(nightly, "optional_api", return_value=None) as lookup,
                ):
                    nightly.plan(self.plan)
                    self.assertIn("skip=true", output.read_text().splitlines())
                    self.assertIn("arm64_images=false", output.read_text().splitlines())
                    self.assertTrue(json.loads(self.plan.read_text())["skip"])
                    lookup.assert_not_called()
                    self.assertEqual(api.call_count, 1)

    def test_held_nightly_cannot_be_promoted_directly(self):
        renamed = "booking, notifications, registry-document-generation"
        shared = "registry-service-runtime, registry-service-tools"
        for version, profile, held in (
            ("0.63.0", nightly.V2_11_ROSTER_PROFILE, renamed),
            ("0.64.0", nightly.V2_13_ROSTER_PROFILE, renamed + ", " + shared),
            ("0.63.0", nightly.V2_16_ROSTER_PROFILE, shared),
            ("0.64.0", nightly.V2_16_ROSTER_PROFILE, shared),
        ):
            tag = f"v{version}-nightly.20261229.{SHA}"
            record = self.manifest_for_roster(nightly.frozen_roster(profile, tag), tag)
            (self.root / "nightly.json").write_text(json.dumps(record))
            with (
                self.subTest(version=version, profile=profile),
                patch.dict(os.environ, {"GITHUB_SHA": SHA, "GITHUB_REF": "refs/heads/main"}),
                patch.object(nightly, "run", return_value=SHA),
                patch.object(nightly, "require_file_closure", return_value={}),
                patch.object(nightly, "optional_api", side_effect=AssertionError("destination lookup")),
                self.assertRaisesRegex(nightly.NightlyError, f"publication held for {held}$"),
            ):
                nightly.publish(self.root, self.root / "layouts")

    def test_plan_skips_a_successful_source_without_build_destinations(self):
        (self.root / "Cargo.toml").write_text(
            f'[workspace.package]\nversion = "{BASE}"\n'
        )
        environment = {
            "GITHUB_SHA": SHA,
            "GITHUB_REF": "refs/heads/main",
            "GITHUB_EVENT_NAME": "schedule",
            "GITHUB_REPOSITORY": nightly.REPOSITORY,
            "GITHUB_OUTPUT": str(self.root / "outputs"),
        }

        with (
            patch.dict(os.environ, environment),
            patch.object(nightly, "ROOT", self.root),
            patch.object(nightly, "run", return_value=SHA),
            patch.object(nightly, "api", return_value={"commit": {"sha": SHA}}) as api,
            patch.object(
                nightly, "channel_metadata", return_value=(self.record, "b" * 40)
            ),
            patch.object(nightly, "optional_api") as lookup,
        ):
            nightly.plan(self.plan)
            lookup.assert_not_called()
            self.assertEqual(api.call_count, 1)
        self.assertTrue(json.loads(self.plan.read_text())["skip"])
        self.assertIn("arm64_images=true", Path(environment["GITHUB_OUTPUT"]).read_text().splitlines())

    def test_plan_advances_from_a_frozen_v1_head_with_relay(self):
        (self.root / "Cargo.toml").write_text(
            f'[workspace.package]\nversion = "{BASE}"\n'
        )
        old_path = self.root / "old-head.json"
        old_tag = f"v{BASE}-nightly.20261001.{'b' * 40}"
        old_path.write_text(
            json.dumps(
                {
                    "schema_version": nightly.SCHEMA_V1,
                    "tag": old_tag,
                    "version": old_tag[1:],
                    "base_version": BASE,
                    "source_sha": "b" * 40,
                    "assets": [{"name": "relay-old", "sha256": "0" * 64}],
                    "images": {
                        name: f"ghcr.io/registrystack/{name}@sha256:{'1' * 64}"
                        for name in nightly.historical_image_names(BASE)
                    },
                }
            )
        )
        previous = nightly.read_manifest(old_path)
        environment = {
            "GITHUB_SHA": SHA,
            "GITHUB_REF": "refs/heads/main",
            "GITHUB_EVENT_NAME": "schedule",
            "GITHUB_REPOSITORY": nightly.REPOSITORY,
            "GITHUB_OUTPUT": str(self.root / "outputs"),
        }
        def current_api(path, payload=None):
            if path == f"repos/{nightly.REPOSITORY}/branches/main":
                return {"commit": {"sha": SHA}}
            package = path.rsplit("/", 1)[-1]
            return {
                "name": package,
                "visibility": "private" if package.endswith("-candidate") else "public",
            }
        with (
            patch.dict(os.environ, environment),
            patch.object(nightly, "ROOT", self.root),
            patch.object(nightly, "run", return_value=SHA),
            patch.object(nightly, "api", side_effect=current_api),
            patch.object(
                nightly, "channel_metadata", return_value=(previous, "c" * 40)
            ),
            patch.object(nightly, "optional_api", return_value=None),
        ):
            nightly.plan(self.plan)

        planned = json.loads(self.plan.read_text())
        self.assertEqual(nightly.SCHEMA_V2, planned["schema_version"])
        self.assertEqual("c" * 40, planned["channel_head"])
        self.assertFalse(planned["skip"])
        self.assertNotIn("relay", planned["roster"]["images"])
        self.assertNotIn("relay", planned["roster"]["installers"])
        self.assertFalse(
            any("relay" in name for name in planned["roster"]["payloads"])
        )

    def test_source_ref_rejection_precedes_network_calls(self):
        with (
            patch.dict(os.environ, {"GITHUB_REF": "refs/heads/untrusted"}),
            patch.object(nightly, "api") as api,
        ):
            with self.assertRaisesRegex(nightly.NightlyError, "protected main"):
                nightly.plan(self.plan)
            api.assert_not_called()

    def test_assembled_nightly_installs_through_the_real_channel_resolver(self):
        self.assert_channel_installers(self.assembled(), TAG, self.record["roster"])

    def test_current_nightly_installs_all_toolsets_through_the_channel_resolver(self):
        base = "0.63.0"
        tag = f"v{base}-nightly.20261228.{SHA}"
        roster = nightly.current_roster(base, tag)
        self.plan.write_text(json.dumps(self.record | {"tag": tag, "base_version": base, "version": tag[1:], "roster": roster}))
        directories, images = self.payload(base, tag)
        output = self.root / "public"
        nightly.assemble(self.plan, directories, images, output)
        self.assert_channel_installers(output, tag, roster)

    def assert_channel_installers(self, output, tag, roster):
        commands = self.root / "commands"
        commands.mkdir()
        scripts = {
            "uname": '#!/bin/sh\ncase "$1" in -s) echo Linux;; -m) echo x86_64;; *) exit 1;; esac\n',
            "getconf": '#!/bin/sh\necho "glibc 2.34"\n',
            "ldd": '#!/bin/sh\necho "ldd (GNU libc) 2.34"\n',
            # Emulate GNU mv's atomic replacement on macOS as well as Linux.
            "mv": GNU_MV_FIXTURE,
            "curl": """#!/usr/bin/env bash
set -euo pipefail
url=""; destination=""
while [[ "$#" -gt 0 ]]; do
  case "$1" in
    -o) destination="$2"; shift 2;;
    https://*) url="$1"; shift;;
    *) shift;;
  esac
done
case "$url" in
  */nightly-channel/nightly.json) source="$NIGHTLY_FIXTURE/nightly.json";;
  */releases/download/"$NIGHTLY_FIXTURE_TAG"/*) source="$NIGHTLY_FIXTURE/${url##*/}";;
  *) exit 22;;
esac
cp "$source" "$destination"
""",
        }
        for name, script in scripts.items():
            (commands / name).write_text(script)
            (commands / name).chmod(0o755)
        for product in roster["installers"]:
            crate, prefix, binaries = nightly.INSTALLERS[product]
            with self.subTest(product=product):
                destination = self.root / f"installed-{product}"
                environment = os.environ | {
                    "PATH": str(commands) + os.pathsep + os.environ["PATH"],
                    "NIGHTLY_FIXTURE": str(output),
                    "NIGHTLY_FIXTURE_TAG": tag,
                    f"{prefix}_INSTALL_DIR": str(destination),
                }
                environment.pop(f"{prefix}_VERSION", None)
                environment.pop(f"{prefix}_ASSET_DIR", None)
                result = subprocess.run(
                    [
                        "bash",
                        str(nightly.ROOT / "crates" / crate / "install.sh"),
                        "--channel",
                        "nightly",
                    ],
                    env=environment,
                    text=True,
                    capture_output=True,
                    check=False,
                )
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn(f"/blob/{tag}/release/NIGHTLY.md", result.stdout)
                self.assertNotIn(f"/blob/{tag}/release/VERIFY.md", result.stdout)
                for binary in binaries:
                    expected = f"{binary} {nightly.expected_binary_version(binary, tag[1:])}"
                    if binary in {"registry-render", "registry-document-generation"}:
                        source = (nightly.ROOT / "crates/registry-document-generation/src/lib.rs").read_text()
                        pin = re.search(r'pub const TYPST_PIN: &str = "([^"]+)";', source)[1]
                        expected += f" (typst {pin})"
                    self.assertEqual(
                        subprocess.check_output(
                            [str(destination / binary), "--version"], text=True
                        ).strip(),
                        expected,
                    )
        result = subprocess.run([sys.executable, str(SCRIPTS / "nightly_release.py"), "smoke", str(output)], env=os.environ | {"PATH": environment["PATH"]}, capture_output=True, text=True, check=False)
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)

    def test_pinned_installers_follow_the_arm64_platform_rosters(self):
        output = self.assembled()
        names = {path.name for path in output.iterdir()}
        # Each installer installs the toolset its platform publishes, or
        # refuses the platform (None). Scheduling's runtime is Linux amd64
        # only, so arm64 gets schedulingctl alone. Real macOS bundle installs
        # are covered by test_macos_installers.py.
        toolsets = {
            ("Linux", "aarch64", "linux-arm64"): {
                "breg": ("breg", "bregctl"),
                "evidencectl": ("evidence", "evidencectl", "evidence-oid4vci"),
                "casework": ("casework", "caseworkctl"),
                "scheduling": ("schedulingctl",),
            },
        }
        for (os_name, arch, platform), products in toolsets.items():
            commands = self.root / f"commands-{platform}"
            commands.mkdir()
            scripts = {
                "uname": f'#!/bin/sh\ncase "$1" in -s) echo {os_name};; -m) echo {arch};; *) exit 1;; esac\n',
                "getconf": '#!/bin/sh\necho "glibc 2.34"\n',
                "ldd": '#!/bin/sh\necho "ldd (GNU libc) 2.34"\n',
                # Emulate GNU mv's atomic replacement on macOS as well as Linux.
                "mv": GNU_MV_FIXTURE,
            }
            for name, script in scripts.items():
                (commands / name).write_text(script)
                (commands / name).chmod(0o755)
            for product, binaries in products.items():
                prefix = nightly.INSTALLERS[product][1]
                with self.subTest(product=product, platform=platform):
                    destination = self.root / f"installed-{product}-{platform}"
                    environment = os.environ | {
                        "PATH": str(commands) + os.pathsep + os.environ["PATH"],
                        f"{prefix}_ASSET_DIR": str(output),
                        f"{prefix}_INSTALL_DIR": str(destination),
                    }
                    environment.pop(f"{prefix}_VERSION", None)
                    result = subprocess.run(
                        ["bash", str(output / f"{product}-{TAG}-install.sh")],
                        env=environment,
                        text=True,
                        capture_output=True,
                        check=False,
                    )
                    if binaries is None:
                        # A refused platform is rejected before any asset is
                        # read or the install directory is touched.
                        self.assertEqual(result.returncode, 1, result.stderr)
                        self.assertIn("No prebuilt", result.stderr)
                        self.assertFalse(destination.exists())
                        continue
                    self.assertEqual(
                        result.returncode, 0, result.stdout + result.stderr
                    )
                    self.assertEqual(
                        {
                            path.name
                            for path in destination.iterdir()
                            if not path.name.startswith(".")
                        },
                        set(binaries),
                    )
                    for binary in binaries:
                        self.assertIn(f"{binary}-{TAG}-{platform}", names)
                        self.assertEqual(
                            subprocess.check_output(
                                [str(destination / binary), "--version"],
                                text=True,
                            ).strip(),
                            f"{binary} {TAG[1:]}",
                        )

    def test_linux_binary_that_cannot_start_never_replaces_the_installed_toolset(self):
        output = self.assembled()
        commands = self.root / "commands-unstartable"
        commands.mkdir()
        scripts = {
            "uname": '#!/bin/sh\ncase "$1" in -s) echo Linux;; -m) echo x86_64;; *) exit 1;; esac\n',
            "getconf": '#!/bin/sh\necho "glibc 2.34"\n',
            "ldd": '#!/bin/sh\necho "ldd (GNU libc) 2.34"\n',
            # Emulate GNU mv's atomic replacement on macOS as well as Linux.
            "mv": GNU_MV_FIXTURE,
        }
        for name, script in scripts.items():
            (commands / name).write_text(script)
            (commands / name).chmod(0o755)
        # Every binary each installer stages on Linux amd64, the one platform
        # that carries the Scheduling runtime.
        toolsets = {
            "breg": ("breg", "bregctl"),
            "evidencectl": ("evidence", "evidencectl", "evidence-oid4vci"),
            "casework": ("casework", "caseworkctl"),
            "scheduling": ("scheduling", "schedulingctl"),
        }
        self.assertEqual(set(toolsets), set(self.record["roster"]["installers"]))

        def install(product, assets, destination):
            prefix = nightly.INSTALLERS[product][1]
            environment = os.environ | {
                "PATH": str(commands) + os.pathsep + os.environ["PATH"],
                f"{prefix}_ASSET_DIR": str(assets),
                f"{prefix}_INSTALL_DIR": str(destination),
            }
            environment.pop(f"{prefix}_VERSION", None)
            return subprocess.run(
                ["bash", str(output / f"{product}-{TAG}-install.sh")],
                env=environment,
                text=True,
                capture_output=True,
                check=False,
            )

        def installed(destination, binaries):
            return (
                sorted(path.name for path in destination.iterdir()),
                [(destination / binary).resolve() for binary in binaries],
                [
                    subprocess.check_output(
                        [str(destination / binary), "--version"], text=True
                    )
                    for binary in binaries
                ],
            )

        for product, binaries in toolsets.items():
            destination = self.root / f"installed-{product}-unstartable"
            result = install(product, output, destination)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            before = installed(destination, binaries)
            self.assertEqual(
                before[2], [f"{binary} {TAG[1:]}\n" for binary in binaries]
            )
            for failing in binaries:
                with self.subTest(product=product, failing=failing):
                    # The same verified release, except that one binary cannot
                    # start, the way a binary built for a newer GNU libc cannot.
                    assets = self.root / f"unstartable-{product}-{failing}"
                    assets.mkdir()
                    sums = []
                    for binary in binaries:
                        name = f"{binary}-{TAG}-linux-amd64"
                        shutil.copy2(output / name, assets / name)
                        if binary == failing:
                            (assets / name).write_text(
                                "#!/bin/sh\n"
                                "echo \"$0: version 'GLIBC_9.99' not found\" >&2\n"
                                "exit 1\n"
                            )
                        digest = hashlib.sha256((assets / name).read_bytes())
                        sums.append(f"{digest.hexdigest()}  {name}\n")
                    (assets / "SHA256SUMS").write_text("".join(sums))

                    result = install(product, assets, destination)

                    self.assertNotEqual(result.returncode, 0, result.stdout)
                    self.assertIn(
                        f"The staged {failing} {TAG} did not start on this system, "
                        "so this release cannot run here.",
                        result.stderr,
                    )
                    self.assertIn(
                        "need the GNU libc that release was built for", result.stderr
                    )
                    self.assertIn("The installed toolset is unchanged.", result.stderr)
                    self.assertEqual(before, installed(destination, binaries))

    def test_linux_start_check_does_not_read_the_installing_shell_environment(self):
        output = self.assembled()
        commands = self.root / "commands-environment"
        commands.mkdir()
        scripts = {
            "uname": '#!/bin/sh\ncase "$1" in -s) echo Linux;; -m) echo x86_64;; *) exit 1;; esac\n',
            "getconf": '#!/bin/sh\necho "glibc 2.34"\n',
            "ldd": '#!/bin/sh\necho "ldd (GNU libc) 2.34"\n',
            # Emulate GNU mv's atomic replacement on macOS as well as Linux.
            "mv": GNU_MV_FIXTURE,
        }
        for name, script in scripts.items():
            (commands / name).write_text(script)
            (commands / name).chmod(0o755)
        toolsets = {
            "breg": ("breg", "bregctl"),
            "evidencectl": ("evidence", "evidencectl", "evidence-oid4vci"),
            "casework": ("casework", "caseworkctl"),
            "scheduling": ("scheduling", "schedulingctl"),
        }
        self.assertEqual(set(toolsets), set(self.record["roster"]["installers"]))

        for product, binaries in toolsets.items():
            with self.subTest(product=product):
                # A runtime reads its configuration from the environment before
                # it reads its arguments, so one left in the installing shell
                # can make a binary that starts here exit before `--version`.
                assets = self.root / f"environment-{product}"
                assets.mkdir()
                sums = []
                for binary in binaries:
                    name = f"{binary}-{TAG}-linux-amd64"
                    (assets / name).write_text(
                        "#!/bin/sh\n"
                        'if [ -n "${REGISTRY_RUNTIME_SETTING+x}" ]; then\n'
                        '\techo "$0: REGISTRY_RUNTIME_SETTING is not supported" >&2\n'
                        "\texit 2\n"
                        "fi\n"
                        f'echo "{binary} {TAG[1:]}"\n'
                    )
                    digest = hashlib.sha256((assets / name).read_bytes())
                    sums.append(f"{digest.hexdigest()}  {name}\n")
                (assets / "SHA256SUMS").write_text("".join(sums))
                destination = self.root / f"installed-{product}-environment"
                prefix = nightly.INSTALLERS[product][1]
                environment = os.environ | {
                    "PATH": str(commands) + os.pathsep + os.environ["PATH"],
                    f"{prefix}_ASSET_DIR": str(assets),
                    f"{prefix}_INSTALL_DIR": str(destination),
                    "REGISTRY_RUNTIME_SETTING": "left in the installing shell",
                }
                environment.pop(f"{prefix}_VERSION", None)

                result = subprocess.run(
                    ["bash", str(output / f"{product}-{TAG}-install.sh")],
                    env=environment,
                    text=True,
                    capture_output=True,
                    check=False,
                )

                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(
                    sorted(
                        path.name
                        for path in destination.iterdir()
                        if not path.name.startswith(".")
                    ),
                    sorted(binaries),
                )


if __name__ == "__main__":
    unittest.main()
