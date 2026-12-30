#!/usr/bin/env python3
from __future__ import annotations

import hashlib
import importlib.util
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "release/scripts/merge-release-binary-shards.py"
SPEC = importlib.util.spec_from_file_location("merge_release_binary_shards", SCRIPT)
assert SPEC and SPEC.loader
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)

VERSION = "0.39.0"
TAG = f"v{VERSION}"
BUILDER = "rust:fixture@sha256:" + "a" * 64
SOURCE_SHA = "1" * 40
NIGHTLY_TAG = f"v{VERSION}-nightly.20261002.{SOURCE_SHA}"
CORE = [
    f"discovery-{TAG}-linux-amd64",
    f"discoveryctl-{TAG}-linux-amd64",
    f"evidence-{TAG}-linux-amd64",
    f"evidencectl-{TAG}-linux-amd64",
    f"evidence-oid4vci-{TAG}-linux-amd64",
    f"registry-manifest-{TAG}-linux-amd64",
    f"registry-render-{TAG}-linux-amd64",
]
BREG = [
    f"breg-{TAG}-linux-amd64",
    f"bregctl-{TAG}-linux-amd64",
    f"breg-mcp-{TAG}-linux-amd64",
    f"breg-review-{TAG}-linux-amd64",
]
CASEWORK = [
    f"casework-{TAG}-linux-amd64",
    f"caseworkctl-{TAG}-linux-amd64",
]
SCHEDULING = [
    f"scheduling-{TAG}-linux-amd64",
    f"schedulingctl-{TAG}-linux-amd64",
]
MESSAGING = [
    f"messaging-{TAG}-linux-amd64",
    f"messagingctl-{TAG}-linux-amd64",
]
FINAL = [*CORE[:2], *BREG, *CASEWORK, *SCHEDULING, *MESSAGING, *CORE[2:]]
IMAGE_SOURCES = {
    "discovery": CORE[0],
    "breg": BREG[0],
    "bregctl": BREG[1],
    "breg-mcp": BREG[2],
    "breg-review": BREG[3],
    "casework": CASEWORK[0],
    "caseworkctl": CASEWORK[1],
    "scheduling": SCHEDULING[0],
    "schedulingctl": SCHEDULING[1],
    "messaging": MESSAGING[0],
    "messagingctl": MESSAGING[1],
    "evidence": CORE[2],
    "evidence-oid4vci": CORE[4],
    "registry-render": CORE[6],
}


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class MergeReleaseBinaryShardsTest(unittest.TestCase):
    def test_service_runtime_is_a_checked_core_input_only_for_numbered_images(
        self,
    ) -> None:
        version = "0.61.0"
        name = "registry-service-runtime"
        asset = f"{name}-v{version}-linux-amd64"
        nightly = f"v{version}-nightly.20261201.{SOURCE_SHA}"
        for previous, tag in (("0.60.99", None), (version, nightly)):
            shards, images = MODULE.rosters(previous, tag)
            self.assertFalse(any(item.startswith(name) for item in shards["core"]))
            self.assertNotIn(name, dict(images))

        shards, images = MODULE.rosters(version)
        self.assertEqual(1, shards["core"].count(asset))
        self.assertEqual(asset, dict(images)[name])
        inputs = {
            group: self.write_shard(group, assets, version)
            for group, assets in shards.items()
        }
        source = inputs["core"] / "bin" / asset
        expected = source.read_bytes()
        options = dict(
            version=version,
            source_sha=SOURCE_SHA,
            builder_image=BUILDER,
            output=self.output,
            **inputs,
        )
        source.write_bytes(b"changed")
        with self.assertRaisesRegex(
            MODULE.ShardError, f"checksum mismatch for {asset}"
        ):
            MODULE.merge(**options)
        self.assertFalse(self.output.exists())
        source.write_bytes(expected)
        MODULE.merge(**options)
        binary = self.output / "image-bin" / name
        self.assertEqual(expected, binary.read_bytes())
        self.assertEqual(0o755, stat.S_IMODE(binary.stat().st_mode))
        self.assertIn(
            f"{digest(expected)}  {name}\n", (binary.parent / "SHA256SUMS").read_text()
        )
        public = self.output / "bin"
        self.assertFalse(any(path.name.startswith(name) for path in public.iterdir()))
        self.assertNotIn(name, (public / "SHA256SUMS").read_text())

    def test_standard_images_use_the_download_bytes_on_both_channels(self) -> None:
        version = "0.63.0"
        for tag in (None, f"v{version}-nightly.20261201.{SOURCE_SHA}"):
            shards, images = MODULE.rosters(version, tag)
            inputs = {
                group: self.write_shard(group, assets, version, nightly_tag=tag)
                for group, assets in shards.items()
            }
            output = self.root / ("nightly" if tag else "numbered")
            MODULE.merge(version=version, source_sha=SOURCE_SHA, builder_image=BUILDER,
                         output=output, nightly_tag=tag, core=inputs["core"], breg=inputs["breg"],
                         casework=inputs["casework"], scheduling=inputs["booking"],
                         messaging=inputs["notifications"])
            image_bin = output / "image-bin"
            published = output / "bin"
            sums = (image_bin / "SHA256SUMS").read_text()
            self.assertNotIn("registry-service-", (published / "SHA256SUMS").read_text())
            self.assertEqual((image_bin / "registry-service-runtime").read_bytes(),
                             (image_bin / "registry-service-tools").read_bytes())
            for commands in MODULE.release_roster.SERVICE_COMMANDS.values():
                for command in commands:
                    if tag and command == "evidence-oid4vp":
                        source = inputs["core"] / "bin" / dict(images)[command]
                        self.assertFalse((published / source.name).exists())
                        self.assertNotIn(source.name, (published / "SHA256SUMS").read_text())
                    else:
                        source = published / dict(images)[command]
                    expected = source.read_bytes()
                    self.assertEqual((image_bin / command).read_bytes(), expected)
                    self.assertIn(f"{digest(expected)}  {command}\n", sums)

    def test_compact_is_a_numbered_download_and_image_input(self) -> None:
        version = "0.61.0"
        name = "registry-compact"
        asset = f"{name}-v{version}-linux-amd64"
        nightly = f"v{version}-nightly.20261201.{SOURCE_SHA}"
        for previous, tag in (("0.60.99", None), (version, nightly)):
            shards, images = MODULE.rosters(previous, tag)
            self.assertFalse(any(item.startswith(name) for item in shards["core"]))
            self.assertNotIn(name, dict(images))
        with mock.patch.object(MODULE.release_roster, "COMPACT_IMAGE_FIRST_RELEASE", None):
            shards, images = MODULE.rosters(version)
            self.assertIn(asset, shards["core"])
            self.assertNotIn(name, dict(images))

        shards, images = MODULE.rosters(version)
        self.assertEqual(1, shards["core"].count(asset))
        self.assertEqual(asset, dict(images)[name])
        inputs = {
            group: self.write_shard(group, assets, version)
            for group, assets in shards.items()
        }
        expected = (inputs["core"] / "bin" / asset).read_bytes()
        MODULE.merge(
            version=version,
            source_sha=SOURCE_SHA,
            builder_image=BUILDER,
            output=self.output,
            **inputs,
        )
        for directory, staged in (("bin", asset), ("image-bin", name)):
            with self.subTest(directory=directory):
                binary = self.output / directory / staged
                self.assertEqual(expected, binary.read_bytes())
                self.assertIn(
                    f"{digest(expected)}  {staged}\n",
                    (binary.parent / "SHA256SUMS").read_text(),
                )

    def test_session_is_a_numbered_core_binary_and_has_no_image(self) -> None:
        version = "0.51.0"
        nightly_tag = f"v{version}-nightly.20261201.{SOURCE_SHA}"
        with mock.patch.object(MODULE.release_roster, "SESSION_FIRST_RELEASE", (0, 51, 0)):
            past, _ = MODULE.rosters("0.50.0")
            numbered, images = MODULE.rosters(version)
            nightly, _ = MODULE.rosters(version, nightly_tag)
        self.assertNotIn("registry-session-v0.50.0-linux-amd64", past["core"])
        self.assertIn("registry-session-v0.51.0-linux-amd64", numbered["core"])
        self.assertNotIn(f"registry-session-{nightly_tag}-linux-amd64", nightly["core"])
        self.assertNotIn("registry-session", dict(images))

    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.core = self.write_shard("core", CORE)
        self.breg = self.write_shard("breg", BREG)
        self.casework = self.write_shard("casework", CASEWORK)
        self.scheduling = self.write_shard("scheduling", SCHEDULING)
        self.messaging = self.write_shard("messaging", MESSAGING)
        self.output = self.root / "dist"

    def write_shard(
        self,
        name: str,
        assets: list[str],
        version: str = VERSION,
        nightly_tag: str | None = None,
    ) -> Path:
        root = self.root / (nightly_tag or version) / name
        bin_dir = root / "bin"
        bin_dir.mkdir(parents=True)
        sums = []
        for asset in assets:
            contents = f"{name}:{asset}\n".encode()
            (bin_dir / asset).write_bytes(contents)
            sums.append(f"{digest(contents)}  {asset}\n")
        (bin_dir / "SHA256SUMS").write_text("".join(sums), encoding="utf-8")
        (root / "RELEASE_BUILDER_IMAGE").write_text(f"{BUILDER}\n", encoding="utf-8")
        metadata = (
            "registry-stack.release-binary-shard.v1\n"
            f"source_sha={SOURCE_SHA}\n"
            f"version={version}\n"
            f"group={name}\n"
        )
        if nightly_tag is not None:
            metadata = (
                "registry-stack.release-binary-shard.v2\n"
                f"source_sha={SOURCE_SHA}\n"
                f"version={version}\n"
                f"nightly_tag={nightly_tag}\n"
                f"group={name}\n"
            )
        (root / "RELEASE_BINARY_SHARD").write_text(metadata, encoding="utf-8")
        return root

    def merge(self) -> None:
        MODULE.merge(
            version=VERSION,
            source_sha=SOURCE_SHA,
            core=self.core,
            breg=self.breg,
            casework=self.casework,
            scheduling=self.scheduling,
            messaging=self.messaging,
            output=self.output,
            builder_image=BUILDER,
        )

    def test_standard_images_require_both_discovery_commands(self) -> None:
        for tag in (None, f"v0.63.0-nightly.20261201.{SOURCE_SHA}"):
            with self.assertRaisesRegex(MODULE.ShardError, "Discovery"):
                MODULE.rosters("0.63.0", tag, exclude_discovery=True)
            _, images = MODULE.rosters("0.63.0", tag)
            for binary in ("discovery", "discoveryctl"):
                self.assertEqual(dict(images)[binary], f"{binary}-{tag or 'v0.63.0'}-linux-amd64")
        _, images = MODULE.rosters("0.62.99")
        self.assertNotIn("discoveryctl", dict(images))

    def test_distribution_omits_carried_discovery_from_local_build(self) -> None:
        rosters, images = MODULE.rosters(VERSION, exclude_discovery=True)
        self.assertEqual(rosters["core"], CORE[2:])
        self.assertNotIn("discovery", dict(images))
        replacement = self.write_shard("core", CORE[2:], version="0.39.1")
        # The shard identity must still bind the actual distribution version.
        metadata = replacement / "RELEASE_BINARY_SHARD"
        metadata.write_text(metadata.read_text().replace("0.39.1", VERSION))
        MODULE.merge(version=VERSION, source_sha=SOURCE_SHA, core=replacement,
                     breg=self.breg, casework=self.casework, scheduling=self.scheduling,
                     messaging=self.messaging, output=self.output, builder_image=BUILDER,
                     exclude_discovery=True)
        self.assertFalse(any(p.name.startswith(("discovery-", "discoveryctl-"))
                             for p in (self.output / "bin").iterdir()))
        self.assertFalse((self.output / "image-bin/discovery").exists())

    def test_reconstructs_the_exact_full_layout_from_download_binary_bytes(self) -> None:
        self.merge()
        bin_dir = self.output / "bin"
        image_dir = self.output / "image-bin"
        self.assertEqual(
            sorted([*FINAL, "SHA256SUMS"]),
            sorted(path.name for path in bin_dir.iterdir()),
        )
        self.assertEqual(
            sorted(["RELEASE_BUILDER_IMAGE", *IMAGE_SOURCES, "SHA256SUMS"]),
            sorted(path.name for path in image_dir.iterdir()),
        )
        for asset in FINAL:
            source_root = (
                self.breg
                if asset in BREG
                else self.casework
                if asset in CASEWORK
                else self.scheduling
                if asset in SCHEDULING
                else self.messaging
                if asset in MESSAGING
                else self.core
            )
            self.assertEqual((source_root / "bin" / asset).read_bytes(), (bin_dir / asset).read_bytes())
            self.assertEqual(stat.S_IMODE((bin_dir / asset).stat().st_mode), 0o755)
        for image_name, source_name in IMAGE_SOURCES.items():
            source_root = (
                self.breg
                if source_name in BREG
                else self.casework
                if source_name in CASEWORK
                else self.scheduling
                if source_name in SCHEDULING
                else self.messaging
                if source_name in MESSAGING
                else self.core
            )
            self.assertEqual(
                (source_root / "bin" / source_name).read_bytes(),
                (image_dir / image_name).read_bytes(),
            )
            self.assertEqual(stat.S_IMODE((image_dir / image_name).stat().st_mode), 0o755)
        self.assertEqual(
            "".join(
                f"{digest((bin_dir / name).read_bytes())}  {name}\n" for name in FINAL
            ),
            (bin_dir / "SHA256SUMS").read_text(encoding="utf-8"),
        )
        image_order = ["RELEASE_BUILDER_IMAGE", *IMAGE_SOURCES]
        self.assertEqual(
            "".join(
                f"{digest((image_dir / name).read_bytes())}  {name}\n"
                for name in image_order
            ),
            (image_dir / "SHA256SUMS").read_text(encoding="utf-8"),
        )

    def test_merge_selects_current_groups_and_payloads_together(self):
        current, images = MODULE.rosters("0.63.0")
        self.assertEqual(current["booking"], ["booking-v0.63.0-linux-amd64",
                                              "bookingctl-v0.63.0-linux-amd64"])
        self.assertEqual(current["notifications"], ["notifications-v0.63.0-linux-amd64",
                                                    "notificationsctl-v0.63.0-linux-amd64"])
        self.assertIn("registry-document-generation", dict(images))
        self.assertFalse({"messaging", "scheduling", "registry-render"} & set(dict(images)))

    def test_cli_merges_nightly_shards_with_nightly_asset_names(self) -> None:
        rosters, _ = MODULE.rosters(VERSION, NIGHTLY_TAG)
        shards = {
            name: self.write_shard(
                name, assets, nightly_tag=NIGHTLY_TAG
            )
            for name, assets in rosters.items()
        }
        output = self.root / "nightly-dist"
        result = subprocess.run(
            [
                sys.executable,
                str(SCRIPT),
                "--version",
                VERSION,
                "--source-sha",
                SOURCE_SHA,
                "--nightly-tag",
                NIGHTLY_TAG,
                "--core",
                str(shards["core"]),
                "--breg",
                str(shards["breg"]),
                "--casework",
                str(shards["casework"]),
                "--scheduling",
                str(shards["scheduling"]),
                "--messaging",
                str(shards["messaging"]),
                "--output",
                str(output),
                "--builder-image",
                BUILDER,
            ],
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(0, result.returncode, result.stderr)
        names = [path.name for path in (output / "bin").iterdir()]
        self.assertTrue(any(NIGHTLY_TAG in name for name in names))
        release_rosters, _ = MODULE.rosters(VERSION)
        self.assertTrue(
            set(names).isdisjoint(
                asset for assets in release_rosters.values() for asset in assets
            )
        )

    def test_nightly_merge_rejects_a_tag_bound_to_another_source(self) -> None:
        wrong_tag = f"v{VERSION}-nightly.20261002.{'2' * 40}"
        with self.assertRaisesRegex(MODULE.ShardError, "does not match --source-sha"):
            MODULE.merge(
                version=VERSION,
                source_sha=SOURCE_SHA,
                nightly_tag=wrong_tag,
                core=self.core,
                breg=self.breg,
                casework=self.casework,
                scheduling=self.scheduling,
                messaging=self.messaging,
                output=self.root / "wrong-nightly",
                builder_image=BUILDER,
            )

    def test_version_gates_select_the_historical_exact_rosters(self) -> None:
        rosters_023, images_023 = MODULE.rosters("0.23.9")
        self.assertEqual([], rosters_023["breg"])
        self.assertFalse(any(name.startswith("discovery-") for name in rosters_023["core"]))
        self.assertEqual(
            ["evidence", "mint", "relay"], [name for name, _ in images_023]
        )
        rosters_024, images_024 = MODULE.rosters("0.24.0")
        self.assertTrue(rosters_024["core"][0].startswith("discovery-v0.24.0"))
        self.assertEqual([], rosters_024["breg"])
        self.assertEqual(
            ["discovery", "evidence", "mint", "relay"],
            [name for name, _ in images_024],
        )
        rosters_026, images_026 = MODULE.rosters("0.26.0")
        self.assertEqual(2, len(rosters_026["breg"]))
        self.assertEqual(
            ["discovery", "breg", "evidence", "mint", "relay"],
            [name for name, _ in images_026],
        )
        self.assertEqual([], rosters_026["casework"])
        rosters_030, images_030 = MODULE.rosters("0.30.0")
        self.assertEqual(2, len(rosters_030["casework"]))
        self.assertEqual(
            ["discovery", "breg", "casework", "evidence", "mint", "relay"],
            [name for name, _ in images_030],
        )
        rosters_032, images_032 = MODULE.rosters("0.32.0")
        self.assertEqual([], rosters_032["scheduling"])
        self.assertNotIn("scheduling", dict(images_032))
        rosters_033, images_033 = MODULE.rosters("0.33.0")
        self.assertEqual(
            ["scheduling-v0.33.0-linux-amd64"], rosters_033["scheduling"]
        )
        self.assertIn("scheduling", dict(images_033))
        self.assertNotIn("scheduling-v0.33.0-linux-amd64", rosters_033["core"])
        rosters_036, images_036 = MODULE.rosters("0.36.0")
        self.assertEqual([], rosters_036["messaging"])
        self.assertNotIn("messaging", dict(images_036))
        rosters_037, images_037 = MODULE.rosters("0.37.0")
        self.assertEqual([], rosters_037["messaging"])
        self.assertNotIn("messaging", dict(images_037))
        self.assertFalse(
            any(name.startswith("discoveryctl-") for name in rosters_037["core"])
        )
        rosters_038, images_038 = MODULE.rosters("0.38.0")
        self.assertEqual(
            [
                "messaging-v0.38.0-linux-amd64",
                "messagingctl-v0.38.0-linux-amd64",
            ],
            rosters_038["messaging"],
        )
        self.assertIn("discoveryctl-v0.38.0-linux-amd64", rosters_038["core"])
        self.assertEqual(
            [
                "discovery",
                "breg",
                "bregctl",
                "breg-mcp",
                "breg-review",
                "casework",
                "caseworkctl",
                "scheduling",
                "schedulingctl",
                "messaging",
                "messagingctl",
                "evidence",
                "relay",
                "evidence-oid4vci",
                "registry-render",
            ],
            [name for name, _ in images_038],
        )
        rosters_035, images_035 = MODULE.rosters("0.35.0")
        self.assertEqual(
            ["breg-v0.35.0-linux-amd64", "bregctl-v0.35.0-linux-amd64"],
            rosters_035["breg"],
        )
        self.assertNotIn("breg-mcp", dict(images_035))
        self.assertNotIn("breg-review", dict(images_035))
        rosters_036, _ = MODULE.rosters("0.36.0")
        rosters_038, images_038 = MODULE.rosters("0.38.0")
        self.assertEqual(
            ["breg-v0.36.0-linux-amd64", "bregctl-v0.36.0-linux-amd64"],
            rosters_036["breg"],
        )
        self.assertEqual(
            [
                "breg-v0.38.0-linux-amd64",
                "bregctl-v0.38.0-linux-amd64",
                "breg-mcp-v0.38.0-linux-amd64",
                "breg-review-v0.38.0-linux-amd64",
            ],
            rosters_038["breg"],
        )
        self.assertEqual(
            [
                "discovery",
                "breg",
                "bregctl",
                "breg-mcp",
                "breg-review",
                "casework",
                "caseworkctl",
                "scheduling",
                "schedulingctl",
                "messaging",
                "messagingctl",
                "evidence",
                "relay",
                "evidence-oid4vci",
                "registry-render",
            ],
            [name for name, _ in images_038],
        )
        rosters_039, images_039 = MODULE.rosters("0.39.0")
        self.assertFalse(
            any(name.startswith("relay-") for name in rosters_039["core"])
        )
        self.assertFalse(
            any(name.startswith("relayctl-") for name in rosters_039["core"])
        )
        self.assertNotIn("relay", dict(images_039))

    def test_rstack_joins_the_core_shard_only_from_v0_44(self) -> None:
        historical_rosters, _ = MODULE.rosters("0.43.0")
        self.assertFalse(
            any(name.startswith("rstack-") for name in historical_rosters["core"])
        )

        current_rosters, current_images = MODULE.rosters("0.44.0")
        self.assertIn("rstack-v0.44.0-linux-amd64", current_rosters["core"])
        self.assertNotIn("rstack", dict(current_images))

    def test_language_server_joins_the_core_shard_only_from_v0_46_1(self) -> None:
        historical_rosters, _ = MODULE.rosters("0.46.0")
        self.assertNotIn(
            "registry-language-server-v0.46.0-linux-amd64",
            historical_rosters["core"],
        )
        current_rosters, current_images = MODULE.rosters("0.46.1")
        self.assertIn(
            "registry-language-server-v0.46.1-linux-amd64",
            current_rosters["core"],
        )
        self.assertNotIn("registry-language-server", dict(current_images))

        recipe = (
            ROOT / "release/scripts/build-release-binaries.sh"
        ).read_text(encoding="utf-8")
        block = recipe.split(
            'if [[ "${include_language_server}" -eq 1 ]]; then\n', 1
        )[1].split("fi\n", 1)[0]
        self.assertIn(
            "-p registry-language-server --bin registry-language-server",
            block,
        )
        self.assertIn(
            '"registry-language-server ${version}"', block
        )

    @mock.patch.object(MODULE.release_roster, "COORDINATOR_FIRST_RELEASE", (0, 42, 0))
    def test_coordinator_joins_the_core_shard_only_from_v0_42(self) -> None:
        rosters_040, images_040 = MODULE.rosters("0.40.0")
        self.assertFalse(
            any(
                name.startswith("coordinator")
                for names in rosters_040.values()
                for name in names
            )
        )
        self.assertNotIn("coordinator", dict(images_040))
        self.assertNotIn("coordinatorctl", dict(images_040))

        rosters_042, images_042 = MODULE.rosters("0.42.0")
        self.assertEqual(
            [
                "coordinator-v0.42.0-linux-amd64",
                "coordinatorctl-v0.42.0-linux-amd64",
            ],
            [name for name in rosters_042["core"] if name.startswith("coordinator")],
        )
        self.assertEqual(
            [
                ("coordinator", "coordinator-v0.42.0-linux-amd64"),
                ("coordinatorctl", "coordinatorctl-v0.42.0-linux-amd64"),
            ],
            [entry for entry in images_042 if entry[0].startswith("coordinator")],
        )
        with mock.patch.object(
            MODULE.release_roster, "COORDINATOR_FIRST_RELEASE", None
        ):
            rosters_held, images_held = MODULE.rosters("0.42.0")
        self.assertEqual(rosters_040.keys(), rosters_held.keys())
        self.assertFalse(
            any(
                name.startswith("coordinator")
                for names in rosters_held.values()
                for name in names
            )
        )
        self.assertNotIn("coordinator", dict(images_held))

    def test_session_and_coordinator_image_inputs_join_numbered_v0_52(self) -> None:
        host_binaries = {"registry-session", "coordinator", "coordinatorctl"}
        prior_shards, prior_bins = MODULE.rosters("0.51.0")
        self.assertTrue(host_binaries.isdisjoint(dict(prior_bins)))
        self.assertIn("registry-session-v0.51.0-linux-amd64", prior_shards["core"])
        shards, image_bins = MODULE.rosters("0.52.0")
        for binary in host_binaries:
            asset = f"{binary}-v0.52.0-linux-amd64"
            self.assertEqual(1, shards["core"].count(asset))
            self.assertEqual(asset, dict(image_bins)[binary])
        nightly = f"v0.52.0-nightly.20261202.{'a' * 40}"
        nightly_shards, nightly_bins = MODULE.rosters("0.52.0", nightly)
        self.assertNotIn("registry-session", dict(nightly_bins))
        self.assertNotIn(f"registry-session-{nightly}-linux-amd64", nightly_shards["core"])
        # The Coordinator binaries stay in the nightly, but its image inputs wait
        # for the reviewed advisory baseline.
        self.assertIn(f"coordinator-{nightly}-linux-amd64", nightly_shards["core"])
        self.assertNotIn("coordinator", dict(nightly_bins))
        self.assertNotIn("coordinatorctl", dict(nightly_bins))
        with mock.patch.object(
            MODULE.release_roster, "COORDINATOR_NIGHTLY_IMAGE_FIRST_RELEASE", (0, 52, 0)
        ):
            _, reviewed_bins = MODULE.rosters("0.52.0", nightly)
        self.assertEqual(
            f"coordinator-{nightly}-linux-amd64", dict(reviewed_bins)["coordinator"]
        )

    def test_adapter_joins_the_core_shard_from_v0_46_0_without_an_image(self) -> None:
        rosters_045, _ = MODULE.rosters("0.45.0")
        self.assertFalse(
            any(
                name.startswith("adapter")
                for names in rosters_045.values()
                for name in names
            )
        )
        rosters, images = MODULE.rosters("0.46.0")
        self.assertEqual(
            [
                "adapter-v0.46.0-linux-amd64",
                "adapterctl-v0.46.0-linux-amd64",
            ],
            rosters["core"][-2:],
        )
        self.assertFalse(any(name.startswith("adapter") for name, _ in images))

    def test_adapter_image_bins_join_only_from_the_image_first_release(self) -> None:
        with mock.patch.object(
            MODULE.release_roster, "ADAPTER_IMAGE_FIRST_RELEASE", (0, 49, 0)
        ):
            rosters_048, images_048 = MODULE.rosters("0.48.0")
            rosters_049, images_049 = MODULE.rosters("0.49.0")
        self.assertFalse(any(name.startswith("adapter") for name, _ in images_048))
        self.assertEqual(
            [
                ("adapter", "adapter-v0.49.0-linux-amd64"),
                ("adapterctl", "adapterctl-v0.49.0-linux-amd64"),
            ],
            [entry for entry in images_049 if entry[0].startswith("adapter")],
        )
        # The binaries ship on their own gate, so the shard rosters match.
        self.assertEqual(
            {key: [n.replace("0.48.0", "0.49.0") for n in names] for key, names in rosters_048.items()},
            rosters_049,
        )
        _, images_held = MODULE.rosters("0.49.0")
        self.assertEqual(
            [entry for entry in images_049 if not entry[0].startswith("adapter")],
            images_held,
        )

    def test_core_recipe_builds_each_adapter_binary_in_its_own_invocation(self) -> None:
        # Cargo unifies features within one invocation, so each binary keeps
        # its own build to retain its product's feature boundary.
        recipe = (ROOT / "release/scripts/build-release-binaries.sh").read_text(
            encoding="utf-8"
        )
        block = recipe.split('if [[ "${include_adapter}" -eq 1 ]]; then\n', 1)[1]
        block = block.split("\n    fi\n", 1)[0]
        invocations = [
            " ".join(part.split()).replace("\\ ", "")
            for part in block.split("cargo build")[1:]
        ]
        self.assertEqual(2, len(invocations))
        self.assertTrue(
            invocations[0].startswith("--release --locked -p registry-adapter --bin adapter cp ")
        )
        self.assertTrue(
            invocations[1].startswith(
                "--release --locked -p registry-adapterctl --bin adapterctl cp "
            )
        )
        self.assertNotIn("adapter-job", block)
        # Image staging sits behind its own gate, inside the same block.
        self.assertIn('if [[ "${include_adapter_image}" -eq 1 ]]; then', block)
        staging = block.split('if [[ "${include_adapter_image}" -eq 1 ]]; then', 1)[1]
        self.assertIn("cp target/release/adapter dist/image-bin/adapter", staging)
        self.assertIn("cp target/release/adapterctl dist/image-bin/adapterctl", staging)

    def test_document_store_joins_the_core_shard_from_its_first_release(self) -> None:
        roster = MODULE.release_roster
        nightly_tag = f"v0.57.0-nightly.20261209.{SOURCE_SHA}"
        binaries = ["documents-v0.57.0-linux-amd64", "documentsctl-v0.57.0-linux-amd64"]
        with (
            mock.patch.object(roster, "DOCUMENTS_FIRST_RELEASE", None),
            mock.patch.object(roster, "DOCUMENTS_IMAGE_FIRST_RELEASE", None),
        ):
            held = {version: MODULE.rosters(version) for version in ("0.56.0", "0.57.0")}
            held_nightly = MODULE.rosters("0.57.0", nightly_tag)
        with (
            mock.patch.object(roster, "DOCUMENTS_FIRST_RELEASE", (0, 57, 0)),
            mock.patch.object(roster, "DOCUMENTS_IMAGE_FIRST_RELEASE", None),
        ):
            # An earlier release keeps its shard rosters unchanged.
            self.assertEqual(held["0.56.0"], MODULE.rosters("0.56.0"))
            shards, images = MODULE.rosters("0.57.0")
            self.assertEqual(binaries, shards["core"][-2:])
            self.assertEqual(held["0.57.0"][0]["core"], shards["core"][:-2])
            # The image stays held, so no image consumes the binaries.
            self.assertEqual(held["0.57.0"][1], images)
            nightly_shards, nightly_images = MODULE.rosters("0.57.0", nightly_tag)
            self.assertEqual(
                [name.replace("v0.57.0", nightly_tag) for name in binaries],
                nightly_shards["core"][-2:],
            )
            self.assertEqual(held_nightly[1], nightly_images)
            with mock.patch.object(roster, "DOCUMENTS_IMAGE_FIRST_RELEASE", (0, 57, 0)):
                _, images = MODULE.rosters("0.57.0")
                self.assertEqual(
                    held["0.57.0"][1]
                    + [("documents", binaries[0]), ("documentsctl", binaries[1])],
                    images,
                )
                # A nightly never carries the Document Store image.
                self.assertEqual(held_nightly[1], MODULE.rosters("0.57.0", nightly_tag)[1])

    def test_flow_core_builds_and_stages_both_locked_workspaces(self):
        recipe = (ROOT / "release/scripts/build-release-binaries.sh").read_text()
        flat = " ".join(recipe.replace("\\\n", "").split())
        self.assertIn("cargo build --release --locked -p registry-flowctl --bin flow", flat)
        self.assertIn("dist/image-bin/flow check products/flow/examples/quote --deny-warnings", flat)
        self.assertIn(
            "SOURCE_DATE_EPOCH=0 cargo build --release --locked --manifest-path crates/registry-flow/Cargo.toml",
            flat,
        )
        for package in ("registry-flow", "registry-flow-host"):
            self.assertIn(f'-p "{package}@$version"', flat)
        for binary in ("flow", "flow-host", "flow-runtime"):
            self.assertIn(f"cp target/release/{binary} dist/image-bin/{binary}", recipe)

    def test_core_recipe_builds_each_document_store_binary_in_its_own_invocation(
        self,
    ) -> None:
        recipe = (ROOT / "release/scripts/build-release-binaries.sh").read_text(
            encoding="utf-8"
        )
        gate = recipe.split("include_documents_image=0\n", 1)[1].split("\nfi\n", 1)[0]
        self.assertIn("documents-image-in-release", gate)
        self.assertIn('[[ "$standard_services" == true || (-z "$nightly_tag" && "$documents_image_in_release" == true) ]]', gate)
        block = recipe.split('    if [[ "${include_documents}" -eq 1 ]]; then\n', 1)[1]
        block = block.split("\n    fi\n", 1)[0]
        invocations = [
            " ".join(part.split()).replace("\\ ", "")
            for part in block.split("cargo build")[1:]
        ]
        self.assertEqual(2, len(invocations))
        self.assertTrue(
            invocations[0].startswith("--release --locked -p registry-documents --bin documents cp ")
        )
        self.assertTrue(
            invocations[1].startswith(
                "--release --locked -p registry-documentsctl --bin documentsctl cp "
            )
        )
        staging = block.split('if [[ "${include_documents_image}" -eq 1 ]]; then', 1)[1]
        self.assertIn("cp target/release/documents dist/image-bin/documents", staging)
        self.assertIn("cp target/release/documentsctl dist/image-bin/documentsctl", staging)
        assets = recipe.split('  if [[ "${include_documents}" -eq 1 ]]; then\n    bin_assets+=(', 1)[1]
        assets = assets.split("\n  fi\n", 1)[0]
        self.assertIn('"documents-${tag}-linux-amd64"', assets)
        self.assertIn('"documentsctl-${tag}-linux-amd64"', assets)
        self.assertIn("image_bin_binaries+=(documents documentsctl)", assets)

    def test_core_shard_carries_the_document_store_from_v0_57_0(self) -> None:
        # The binaries join the core shard from DOCUMENTS_FIRST_RELEASE, and
        # the image consumes them from DOCUMENTS_IMAGE_FIRST_RELEASE.
        self.assertEqual((0, 57, 0), MODULE.release_roster.DOCUMENTS_FIRST_RELEASE)
        self.assertEqual((0, 57, 0), MODULE.release_roster.DOCUMENTS_IMAGE_FIRST_RELEASE)
        for version, released in (("0.44.0", False), ("0.56.0", False), ("0.57.0", True), ("1.0.0", True)):
            with self.subTest(version=version):
                rosters, images = MODULE.rosters(version)
                names = [name for names in rosters.values() for name in names]
                self.assertEqual(
                    [f"documents-v{version}-linux-amd64", f"documentsctl-v{version}-linux-amd64"]
                    if released
                    else [],
                    [name for name in names if name.startswith("documents")],
                )
                self.assertEqual(
                    [
                        ("documents", f"documents-v{version}-linux-amd64"),
                        ("documentsctl", f"documentsctl-v{version}-linux-amd64"),
                    ]
                    if released
                    else [],
                    [image for image in images if image[0].startswith("documents")],
                )

    def test_no_version_ships_messaging_until_the_roster_names_a_first_release(
        self,
    ) -> None:
        with mock.patch.object(
            MODULE.release_roster, "MESSAGING_FIRST_RELEASE", None
        ):
            for version in ("0.35.0", "0.36.0", "1.0.0"):
                with self.subTest(version=version):
                    rosters, images = MODULE.rosters(version)
                    self.assertEqual([], rosters["notifications" if version == "1.0.0" else "messaging"])
                    self.assertNotIn("messaging", dict(images))
                    self.assertFalse(
                        any(
                            name.startswith("messaging")
                            for names in rosters.values()
                            for name in names
                        )
                    )

    def test_messaging_shard_is_required_from_the_first_release_and_absent_before(
        self,
    ) -> None:
        self.messaging = None
        with self.assertRaisesRegex(
            MODULE.ShardError,
            "messaging shard is required for this release",
        ):
            self.merge()
        self.assertFalse(self.output.exists())

        version = "0.36.0"
        fixture = self.root / f"v{version}"
        fixture.mkdir()
        original_root = self.root
        self.root = fixture
        try:
            historical_rosters, _ = MODULE.rosters(version)
            shards = {
                name: self.write_shard(
                    name,
                    historical_rosters[name],
                    version,
                )
                for name in ("core", "breg", "casework", "scheduling")
            }
        finally:
            self.root = original_root
        output = fixture / "dist"
        MODULE.merge(
            version=version,
            source_sha=SOURCE_SHA,
            messaging=None,
            output=output,
            builder_image=BUILDER,
            **shards,
        )
        self.assertFalse(
            any(path.name.startswith("messaging") for path in (output / "bin").iterdir())
        )
        self.assertFalse((output / "image-bin/messaging").exists())
        self.assertFalse((output / "image-bin/messagingctl").exists())

    def test_historical_versions_do_not_ship_the_breg_services(self) -> None:
        for version in ("0.36.0", "0.37.0", "0.37.99"):
            with self.subTest(version=version):
                rosters, images = MODULE.rosters(version)
                self.assertEqual(
                    [f"breg-v{version}-linux-amd64", f"bregctl-v{version}-linux-amd64"],
                    rosters["breg"],
                )
                self.assertFalse(
                    any(
                        name.startswith(("breg-mcp", "breg-review"))
                        for names in rosters.values()
                        for name in names
                    )
                )
                self.assertNotIn("breg-mcp", dict(images))
                self.assertNotIn("breg-review", dict(images))

    def test_breg_services_merge_from_the_breg_shard_from_the_first_release(
        self,
    ) -> None:
        version = "0.38.0"
        # setUp already wrote this version's shards; keep these apart.
        self.root = self.root / "breg-services"
        rosters, images = MODULE.rosters(version)
        shards = {
            name: self.write_shard(name, assets, version)
            for name, assets in rosters.items()
        }
        output = self.root / "dist-0.38.0"
        MODULE.merge(
            version=version,
            source_sha=SOURCE_SHA,
            core=shards["core"],
            breg=shards["breg"],
            casework=shards["casework"],
            scheduling=shards["scheduling"],
            messaging=shards["messaging"],
            output=output,
            builder_image=BUILDER,
        )
        for service in ("breg-mcp", "breg-review"):
            with self.subTest(service=service):
                asset = f"{service}-v{version}-linux-amd64"
                expected = f"breg:{asset}\n".encode()
                self.assertEqual(expected, (output / "bin" / asset).read_bytes())
                self.assertEqual(
                    expected, (output / "image-bin" / service).read_bytes()
                )
        self.assertEqual(
            ["RELEASE_BUILDER_IMAGE", *(name for name, _ in images)],
            [
                line.split("  ", 1)[1]
                for line in (output / "image-bin" / "SHA256SUMS")
                .read_text(encoding="utf-8")
                .splitlines()
            ],
        )
        (shards["breg"] / "bin" / "breg-review-v0.38.0-linux-amd64").unlink()
        with self.assertRaisesRegex(MODULE.ShardError, "breg"):
            MODULE.merge(
                version=version,
                source_sha=SOURCE_SHA,
                core=shards["core"],
                breg=shards["breg"],
                casework=shards["casework"],
                scheduling=shards["scheduling"],
                messaging=shards["messaging"],
                output=self.root / "dist-0.38.0-incomplete",
                builder_image=BUILDER,
            )

    def test_operator_tools_join_the_rosters_only_from_v0_36_0(self) -> None:
        rosters_035, images_035 = MODULE.rosters("0.35.0")
        self.assertEqual(
            ["scheduling-v0.35.0-linux-amd64"], rosters_035["scheduling"]
        )
        self.assertEqual(
            [
                ("discovery", "discovery-v0.35.0-linux-amd64"),
                ("breg", "breg-v0.35.0-linux-amd64"),
                ("casework", "casework-v0.35.0-linux-amd64"),
                ("scheduling", "scheduling-v0.35.0-linux-amd64"),
                ("evidence", "evidence-v0.35.0-linux-amd64"),
                ("relay", "relay-v0.35.0-linux-amd64"),
            ],
            images_035,
        )
        rosters_036, images_036 = MODULE.rosters("0.36.0")
        self.assertEqual(
            [
                "scheduling-v0.36.0-linux-amd64",
                "schedulingctl-v0.36.0-linux-amd64",
            ],
            rosters_036["scheduling"],
        )
        self.assertEqual(
            [
                ("discovery", "discovery-v0.36.0-linux-amd64"),
                ("breg", "breg-v0.36.0-linux-amd64"),
                ("bregctl", "bregctl-v0.36.0-linux-amd64"),
                ("casework", "casework-v0.36.0-linux-amd64"),
                ("caseworkctl", "caseworkctl-v0.36.0-linux-amd64"),
                ("scheduling", "scheduling-v0.36.0-linux-amd64"),
                ("schedulingctl", "schedulingctl-v0.36.0-linux-amd64"),
                ("evidence", "evidence-v0.36.0-linux-amd64"),
                ("relay", "relay-v0.36.0-linux-amd64"),
            ],
            images_036,
        )

    def test_v0_36_0_publishes_schedulingctl_and_stages_each_operator_tool(
        self,
    ) -> None:
        version = "0.36.0"
        tag = f"v{version}"
        rosters, images = MODULE.rosters(version)
        original_root = self.root
        self.root = original_root / version
        try:
            shards = {
                name: self.write_shard(name, rosters[name], version)
                for name in ("core", "breg", "casework", "scheduling")
            }
        finally:
            self.root = original_root
        output = self.root / "dist-036"
        MODULE.merge(
            version=version,
            source_sha=SOURCE_SHA,
            core=shards["core"],
            breg=shards["breg"],
            casework=shards["casework"],
            scheduling=shards["scheduling"],
            messaging=None,
            output=output,
            builder_image=BUILDER,
        )
        final = [
            f"discovery-{tag}-linux-amd64",
            f"breg-{tag}-linux-amd64",
            f"bregctl-{tag}-linux-amd64",
            f"casework-{tag}-linux-amd64",
            f"caseworkctl-{tag}-linux-amd64",
            f"schedulingctl-{tag}-linux-amd64",
            f"evidence-{tag}-linux-amd64",
            f"evidencectl-{tag}-linux-amd64",
            f"evidence-oid4vci-{tag}-linux-amd64",
            f"registry-manifest-{tag}-linux-amd64",
            f"relay-{tag}-linux-amd64",
            f"relayctl-{tag}-linux-amd64",
        ]
        bin_dir = output / "bin"
        self.assertEqual(
            "".join(
                f"{digest((bin_dir / name).read_bytes())}  {name}\n" for name in final
            ),
            (bin_dir / "SHA256SUMS").read_text(encoding="utf-8"),
        )
        self.assertFalse((bin_dir / f"scheduling-{tag}-linux-amd64").exists())
        image_dir = output / "image-bin"
        image_order = [
            "RELEASE_BUILDER_IMAGE",
            "discovery",
            "breg",
            "bregctl",
            "casework",
            "caseworkctl",
            "scheduling",
            "schedulingctl",
            "evidence",
            "relay",
        ]
        self.assertEqual(
            "".join(
                f"{digest((image_dir / name).read_bytes())}  {name}\n"
                for name in image_order
            ),
            (image_dir / "SHA256SUMS").read_text(encoding="utf-8"),
        )
        for image_name, source_name in images:
            owner = next(
                name for name, assets in rosters.items() if source_name in assets
            )
            self.assertEqual(
                (shards[owner] / "bin" / source_name).read_bytes(),
                (image_dir / image_name).read_bytes(),
            )
            self.assertEqual(
                stat.S_IMODE((image_dir / image_name).stat().st_mode), 0o755
            )

    def test_mint_is_retired_only_from_v0_31_0(self) -> None:
        for version in ("0.30.0", "0.30.1"):
            with self.subTest(version=version):
                rosters, images = MODULE.rosters(version)
                self.assertIn(f"mint-v{version}-linux-amd64", rosters["core"])
                self.assertIn("mint", dict(images))
        retired, retired_images = MODULE.rosters("0.31.0")
        self.assertNotIn("mint-v0.31.0-linux-amd64", retired["core"])
        self.assertNotIn("mint", dict(retired_images))

    def test_rejects_incomplete_or_ambiguous_shards_before_staging_output(self) -> None:
        mutations = {
            "missing": lambda: (self.core / "bin" / CORE[0]).unlink(),
            "unexpected": lambda: (self.core / "bin" / "extra").write_text("extra"),
            "duplicate": lambda: (self.core / "bin" / "SHA256SUMS").write_text(
                (self.core / "bin" / "SHA256SUMS").read_text() +
                f"{digest((self.core / 'bin' / CORE[0]).read_bytes())}  {CORE[0]}\n"
            ),
            "corrupt": lambda: (self.core / "bin" / CORE[0]).write_text("corrupt"),
            "builder": lambda: (self.breg / "RELEASE_BUILDER_IMAGE").write_text(
                "rust:different@sha256:" + "b" * 64 + "\n"
            ),
            "source": lambda: (self.core / "RELEASE_BINARY_SHARD").write_text(
                "registry-stack.release-binary-shard.v1\n"
                f"source_sha={'2' * 40}\nversion={VERSION}\ngroup=core\n"
            ),
        }
        for name, mutate in mutations.items():
            with self.subTest(case=name):
                with tempfile.TemporaryDirectory() as directory:
                    fixture = Path(directory)
                    original_root = self.root
                    self.root = fixture
                    try:
                        self.core = self.write_shard("core", CORE)
                        self.breg = self.write_shard("breg", BREG)
                        self.casework = self.write_shard("casework", CASEWORK)
                        self.scheduling = self.write_shard(
                            "scheduling", SCHEDULING
                        )
                        self.messaging = self.write_shard("messaging", MESSAGING)
                        self.output = fixture / "dist"
                        mutate()
                        with self.assertRaises(MODULE.ShardError):
                            self.merge()
                        self.assertFalse(self.output.exists())
                    finally:
                        self.root = original_root


if __name__ == "__main__":
    unittest.main()
