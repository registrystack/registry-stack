#!/usr/bin/env python3
from __future__ import annotations

import base64
import contextlib
import copy
import hashlib
import importlib.util
import io
import itertools
import json
import shutil
import signal
import socket
import subprocess
import sys
import tarfile
import tempfile
import unittest
import unittest.mock
from datetime import datetime
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "release/scripts/rehearse-upgrade.py"
SPEC = importlib.util.spec_from_file_location("rehearse_upgrade", SCRIPT)
assert SPEC and SPEC.loader
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)

WORKFLOW = ROOT / ".github/workflows/release-upgrade-rehearsal.yml"
API_STABILITY = ROOT / "docs/site/src/content/docs/reference/api-stability.mdx"
Error = MODULE.RehearsalError


def write_tar(path: Path, members: dict[str, bytes]) -> None:
    with tarfile.open(path, "w:gz") as archive:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o755
            archive.addfile(info, io.BytesIO(data))


class StopTest(unittest.TestCase):
    def test_a_stopped_rehearsal_still_ends_what_it_started(self) -> None:
        program = """
import runpy, signal, sys, time
module = runpy.run_path(sys.argv[1])
signal.signal(signal.SIGTERM, module["end_on_sigterm"])
try:
    print("started", flush=True)
    time.sleep(60)
finally:
    print("ending", flush=True)
    time.sleep(0.5)
    print("ended", flush=True)
"""
        with subprocess.Popen([sys.executable, "-c", program, str(SCRIPT)],
                              stdout=subprocess.PIPE, text=True) as process:
            for line in ("started\n", "ending\n"):
                # The second signal arrives while the program ends its servers.
                self.assertEqual(process.stdout.readline(), line)
                process.send_signal(signal.SIGTERM)
            self.assertEqual(process.stdout.read(), "ended\n")
        self.assertEqual(process.returncode, 128 + signal.SIGTERM)


class ReleaseSelectionTest(unittest.TestCase):
    def test_selects_the_release_this_source_succeeds_before_and_after_the_bump(self) -> None:
        published = ["v0.31.0", "v0.32.0", "v0.33.0", "v0.34.0-rc.1", "nightly"]
        self.assertEqual(MODULE.select_from_tag(published, "0.33.0"), "v0.33.0")
        self.assertEqual(MODULE.select_from_tag(published, "0.34.0"), "v0.33.0")
        self.assertEqual(MODULE.select_from_tag([*published, "v0.34.0"], "0.34.0"), "v0.34.0")

    def test_compares_versions_numerically(self) -> None:
        self.assertEqual(MODULE.select_from_tag(["v0.9.0", "v0.10.0"], "0.10.1"), "v0.10.0")

    def test_refuses_when_no_release_precedes_the_source(self) -> None:
        with self.assertRaisesRegex(Error, "no published release"):
            MODULE.select_from_tag(["v0.34.0"], "0.33.0")

    def test_refuses_a_start_before_the_immediate_predecessor(self) -> None:
        for tag in (
            "v0.61.0", "v0.60.0", "v0.59.0", "v0.58.0",
            "v0.57.0", "v0.56.1", "v0.56.0", "v0.55.1", "v0.55.0", "v0.54.0", "v0.53.0", "v0.52.0",
            "v0.51.0", "v0.50.0", "v0.49.0", "v0.48.0", "v0.47.0", "v0.46.0", "v0.45.0", "v0.44.0",
            "v0.43.0", "v0.42.0", "v0.41.0", "v0.40.0", "v0.39.0", "v0.33.0", "v0.1.0",
        ):
            with self.subTest(tag=tag), self.assertRaisesRegex(Error, "immediate predecessor"):
                MODULE.check_forward_path(tag, "0.63.0")
        MODULE.check_forward_path("v0.62.0", "0.62.0")
        MODULE.check_forward_path("v0.62.0", "0.63.0")

    def test_refuses_a_floor_behind_the_release_before_the_workspace_version(self) -> None:
        released = ["0.9.0", "0.37.0", "0.38.0", "0.39.0"]
        with unittest.mock.patch.object(MODULE, "FORWARD_PATH_FLOOR", (0, 38, 0)):
            MODULE.check_floor_is_current(released, "0.39.0")
            MODULE.check_floor_is_current(released[:-1], "0.39.0")
            with self.assertRaisesRegex(Error, "FORWARD_PATH_FLOOR is v0.38.0, but .* is v0.39.0"):
                MODULE.check_floor_is_current(released, "0.40.0")
            with self.assertRaisesRegex(Error, "no released manifest"):
                MODULE.check_floor_is_current(released, "0.9.0")

    def test_a_floor_may_start_the_forward_path_at_the_workspace_version(self) -> None:
        released = ["0.38.0", "0.39.0"]
        with unittest.mock.patch.object(MODULE, "FORWARD_PATH_FLOOR", (0, 40, 0)):
            # Unpublished, published, patched, and succeeded by the next minor
            # line whether or not its publication is recorded yet: the floor
            # stands through all of them without an edit.
            for recorded, version in ((released, "0.40.0"),
                                      ([*released, "0.40.0"], "0.40.0"),
                                      ([*released, "0.40.0"], "0.40.1"),
                                      (released, "0.41.0"),
                                      ([*released, "0.40.0"], "0.41.0")):
                with self.subTest(recorded=recorded, version=version):
                    MODULE.check_floor_is_current(recorded, version)
            with self.assertRaisesRegex(Error, "FORWARD_PATH_FLOOR is v0.40.0, but .* is v0.41.0"):
                MODULE.check_floor_is_current([*released, "0.40.0", "0.41.0"], "0.42.0")

    def test_refuses_a_floor_the_workspace_version_has_not_reached(self) -> None:
        released = ["0.37.0", "0.38.0"]
        with unittest.mock.patch.object(MODULE, "FORWARD_PATH_FLOOR", (0, 40, 0)):
            for version in ("0.39.0", "0.39.4"):
                with self.subTest(version=version), \
                        self.assertRaisesRegex(Error, "newer than workspace version"):
                    MODULE.check_floor_is_current(released, version)

    def test_a_patch_release_keeps_the_floor_of_its_minor_line(self) -> None:
        released = ["0.37.0", "0.38.0", "0.39.0", "0.39.1"]
        with unittest.mock.patch.object(MODULE, "FORWARD_PATH_FLOOR", (0, 38, 0)):
            for version in ("0.39.0", "0.39.1", "0.39.2"):
                with self.subTest(version=version):
                    MODULE.check_floor_is_current(released, version)
            for tag in ("v0.38.0", "v0.39.0", "v0.39.1"):
                with self.subTest(tag=tag):
                    MODULE.check_forward_path(tag, "0.39.2")
            with self.assertRaisesRegex(Error, "is v0.39.1"):
                MODULE.check_floor_is_current(released, "0.40.0")

    def test_reads_the_stack_version_of_every_released_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            manifests = Path(temporary) / "release/manifests"
            manifests.mkdir(parents=True)
            for release, version in (("beta-9", "0.9.0"), ("beta-10", "0.10.0")):
                (manifests / f"registry-stack-{release}.yaml").write_text(
                    f"stack:\n  release: {release}\n  version: {version}\n"
                    f"  source_tag: v{version}\n  status: released\n"
                    f"\nartifacts:\n  version: 9.9.9\n  status: released\n",
                    encoding="utf-8")
            (manifests / "import-map.yaml").write_text("version: 1\n", encoding="utf-8")
            self.assertEqual(sorted(MODULE.released_versions(Path(temporary))),
                             ["0.10.0", "0.9.0"])
            (manifests / "registry-stack-beta-11.yaml").write_text(
                "artifacts:\n  version: 0.11.0\n", encoding="utf-8")
            with self.assertRaisesRegex(Error, "registry-stack-beta-11.yaml"):
                MODULE.released_versions(Path(temporary))

    def test_a_manifest_that_was_never_published_is_not_a_release(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            manifests = Path(temporary) / "release/manifests"
            manifests.mkdir(parents=True)
            for release, version, status in (
                ("beta-50", "0.38.0", "  status: released\n"),
                ("beta-51", "0.39.0", "  status: release-candidate\n"),
                ("beta-52", "0.39.1", "\nartifacts:\n  status: released\n"),
            ):
                (manifests / f"registry-stack-{release}.yaml").write_text(
                    f"stack:\n  release: {release}\n  version: {version}\n"
                    f"  source_tag: v{version}\n{status}", encoding="utf-8")
            released = MODULE.released_versions(Path(temporary))
        self.assertEqual(released, ["0.38.0"])
        with unittest.mock.patch.object(MODULE, "FORWARD_PATH_FLOOR", (0, 38, 0)):
            for version in ("0.39.1", "0.39.2", "0.40.0"):
                with self.subTest(version=version):
                    MODULE.check_floor_is_current(released, version)

    def test_main_refuses_a_stale_floor_before_any_download_or_container(self) -> None:
        stderr = io.StringIO()
        with tempfile.TemporaryDirectory() as temporary, contextlib.redirect_stderr(stderr), \
                unittest.mock.patch.object(MODULE, "FORWARD_PATH_FLOOR", (0, 1, 0)):
            work = Path(temporary) / "work"
            status = MODULE.main([
                "--from-tag", "v0.38.0", "--platform", "linux-amd64",
                "--to-bin-dir", temporary, "--work-dir", str(work),
            ])
            self.assertFalse(work.exists())
        self.assertEqual(status, 1)
        self.assertIn("FORWARD_PATH_FLOOR", stderr.getvalue())

    def test_refuses_to_move_state_backward(self) -> None:
        with self.assertRaisesRegex(Error, "only moves state forward"):
            MODULE.check_forward_path("v0.34.0", "0.33.0")

    def test_refuses_malformed_tags_and_versions(self) -> None:
        for tag in ("0.33.0", "v0.33", "v0.33.0-rc.1", "v01.2.3"):
            with self.subTest(tag=tag), self.assertRaises(Error):
                MODULE.parse_tag(tag)
        with self.assertRaises(Error):
            MODULE.parse_version("0.33.0-dev")

    def test_reads_the_workspace_version(self) -> None:
        MODULE.parse_version(MODULE.workspace_version(ROOT))

    def test_main_refuses_an_earlier_start_before_any_download_or_container(self) -> None:
        stderr = io.StringIO()
        with tempfile.TemporaryDirectory() as temporary, contextlib.redirect_stderr(stderr):
            work = Path(temporary) / "work"
            status = MODULE.main([
                "--from-tag", "v0.37.0", "--platform", "linux-amd64",
                "--to-bin-dir", temporary, "--work-dir", str(work),
            ])
            self.assertFalse(work.exists())
        self.assertEqual(status, 1)
        self.assertIn("immediate predecessor", stderr.getvalue())

    def test_fetch_only_needs_no_binaries_under_test(self) -> None:
        args = MODULE.parse_args(["--fetch-only", "--platform", "linux-amd64",
                                  "--work-dir", "/work"])
        self.assertTrue(args.fetch_only)
        self.assertIsNone(args.to_bin_dir)
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            MODULE.parse_args(["--platform", "linux-amd64", "--work-dir", "/work"])
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            MODULE.parse_args(["--fetch-only", "--from-bin-dir", "/bin", "--platform",
                               "linux-amd64", "--work-dir", "/work"])

    def test_fetch_only_authenticates_the_release_and_starts_nothing(self) -> None:
        def fetch(tag, platform, download, bin_dir, binaries):
            bin_dir.mkdir(mode=0o700)
            for binary in binaries:
                script = bin_dir / binary
                script.write_text(f"#!/bin/sh\necho '{binary} 0.40.0'\n", encoding="utf-8")
                script.chmod(0o755)

        with tempfile.TemporaryDirectory() as temporary, \
                contextlib.redirect_stdout(io.StringIO()), \
                unittest.mock.patch.object(MODULE, "fetch_release", side_effect=fetch) as fetched, \
                unittest.mock.patch.object(MODULE, "Postgres", side_effect=AssertionError("started")), \
                unittest.mock.patch.object(MODULE, "FORWARD_PATH_FLOOR", (0, 40, 0)), \
                unittest.mock.patch.object(MODULE, "workspace_version", return_value="0.41.0"):
            work = Path(temporary) / "work"
            report = Path(temporary) / "report.json"
            status = MODULE.main(["--fetch-only", "--from-tag", "v0.40.0", "--platform",
                                  "linux-amd64", "--product", "evidence", "--work-dir", str(work),
                                  "--report", str(report)])
            self.assertEqual(status, 0)
            self.assertEqual(fetched.call_args.args[4], ("evidence", "evidencectl"))
            self.assertTrue((work / "from-bin" / "evidencectl").is_file())
            document = json.loads(report.read_text(encoding="utf-8"))
        self.assertEqual(document["fromProvenance"], "cosign and SHA256SUMS verified")
        self.assertEqual(document["fromBinDir"], str(work.resolve() / "from-bin"))
        self.assertNotIn("breg", document)


class UnpublishedFloorTest(unittest.TestCase):
    """While no release from the floor onward is published, this source's
    build stands on both sides. The floor and workspace version are fixed here
    so the tests hold after the floor's release is published."""

    def run_main(self, arguments: list[str], published: list[str], version: str = "0.40.0"
                 ) -> tuple[int, str, str, dict[str, Any]]:
        seen: dict[str, Any] = {"sides": [], "legs": []}

        def binaries(side, expected_version, names):
            seen["sides"].append((side.label, side.bin_dir, expected_version))
            return {name: f"{name} {version}-dev" for name in names}

        def leg(work, keys, tls, old, new, report):
            seen["legs"].append((old.bin_dir, new.bin_dir))

        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr), \
                unittest.mock.patch.object(MODULE, "FORWARD_PATH_FLOOR", (0, 40, 0)), \
                unittest.mock.patch.object(MODULE, "workspace_version", return_value=version), \
                unittest.mock.patch.object(MODULE, "released_versions",
                                           return_value=["0.38.0", "0.39.0"]), \
                unittest.mock.patch.object(MODULE, "published_tags", return_value=published), \
                unittest.mock.patch.object(MODULE, "fetch_release") as fetched, \
                unittest.mock.patch.object(MODULE, "check_binaries", side_effect=binaries), \
                unittest.mock.patch.object(MODULE, "Keys"), \
                unittest.mock.patch.object(MODULE, "Postgres"), \
                unittest.mock.patch.object(MODULE, "rehearse_evidence", side_effect=leg):
            status = MODULE.main(arguments)
        seen["fetched"] = fetched.call_args_list
        return status, stdout.getvalue(), stderr.getvalue(), seen

    def test_the_floor_s_release_is_downloaded_once_it_is_published(self) -> None:
        for version in ("0.40.0", "0.40.1", "0.41.0"):
            with self.subTest(version=version), tempfile.TemporaryDirectory() as temporary:
                work = Path(temporary) / "work"
                status, stdout, _stderr, seen = self.run_main(
                    ["--platform", "linux-amd64", "--product", "evidence", "--to-bin-dir",
                     temporary, "--work-dir", str(work)], ["v0.39.0", "v0.40.0"], version)
                self.assertEqual(status, 0)
                (fetched,) = seen["fetched"]
                self.assertEqual(fetched.args[0], "v0.40.0")
                self.assertEqual(seen["sides"][0],
                                 ("from", work.resolve() / "from-bin", "0.40.0"))
                self.assertNotIn("no release from", stdout)

    def test_no_published_predecessor_is_refused(self) -> None:
        for chosen in ([], ["--fetch-only"]):
            with self.subTest(chosen=chosen), tempfile.TemporaryDirectory() as temporary:
                work = Path(temporary) / "work"
                report = Path(temporary) / "report.json"
                bins = [] if chosen else ["--to-bin-dir", temporary]
                status, _stdout, stderr, seen = self.run_main(
                    [*chosen, "--platform", "linux-amd64",
                     "--product", "evidence", *bins, "--work-dir", str(work),
                     "--report", str(report)], ["v0.38.0", "v0.39.0"])
                self.assertEqual(status, 1)
                self.assertIn("no release from v0.40.0 onward is published", stderr)
                self.assertFalse(work.exists())
                if chosen:
                    self.assertFalse(report.exists())
                else:
                    self.assertEqual(json.loads(report.read_text()), {"platform": "linux-amd64", "legs": {}})
                self.assertEqual(seen["fetched"], [])
                self.assertEqual(seen["sides"], [])
                self.assertEqual(seen["legs"], [])

    def test_a_named_or_local_start_before_the_floor_is_still_refused(self) -> None:
        for chosen in (["--from-tag", "v0.39.0"], ["--from-bin-dir", "/previous"]):
            with self.subTest(chosen=chosen), tempfile.TemporaryDirectory() as temporary:
                work = Path(temporary) / "work"
                status, _stdout, stderr, seen = self.run_main(
                    [*chosen, "--platform", "linux-amd64", "--to-bin-dir", temporary,
                     "--work-dir", str(work)], ["v0.39.0"])
                self.assertFalse(work.exists())
                self.assertEqual(status, 1)
                self.assertIn("immediate predecessor", stderr)
                self.assertEqual(seen["sides"], [])


class TriggerTest(unittest.TestCase):
    def test_a_pull_request_that_changes_a_rehearsed_product_starts_the_rehearsal(self) -> None:
        workflow = MODULE.load_yaml(ROOT / ".github/workflows/release-upgrade-rehearsal.yml")
        # A YAML 1.1 reader takes the key `on` for true.
        paths = (workflow.get("on") or workflow[True])["pull_request"]["paths"]
        for product in MODULE.PRODUCTS:
            for crate in (f"registry-{product}", f"registry-{product}ctl"):
                with self.subTest(crate=crate):
                    self.assertTrue((ROOT / "crates" / crate).is_dir())
                    self.assertIn(f"crates/{crate}/**", paths)


class ProductSelectionTest(unittest.TestCase):
    # The tests patch a fixed first release over
    # release_roster.MESSAGING_FIRST_RELEASE, so the Messaging leg is covered
    # without depending on the release that actually first shipped it.
    HYPOTHETICAL_MESSAGING_FIRST_RELEASE = (0, 36, 0)

    def setUp(self) -> None:
        roster_patch = unittest.mock.patch.object(
            MODULE.release_roster,
            "MESSAGING_FIRST_RELEASE",
            self.HYPOTHETICAL_MESSAGING_FIRST_RELEASE,
        )
        roster_patch.start()
        self.addCleanup(roster_patch.stop)

    def test_no_starting_release_holds_messaging_until_the_roster_names_one(self) -> None:
        with unittest.mock.patch.object(
            MODULE.release_roster, "MESSAGING_FIRST_RELEASE", None
        ):
            for tag, current_predecessor in (("v0.35.0", False), ("v0.36.0", False), ("v1.0.0", True)):
                with self.subTest(tag=tag):
                    products, omitted = MODULE.select_products(
                        None, tag, "linux-amd64", True
                    )
                    expected_products = ["evidence"]
                    expected_omissions = {"messaging"}
                    if current_predecessor:
                        expected_products.extend(["breg", "casework", "scheduling"])
                    else:
                        expected_omissions.update(["breg", "casework", "scheduling"])
                        self.assertEqual(omitted["casework"], MODULE.CASEWORK_NO_IN_PLACE_UPGRADE)
                    self.assertEqual(products, expected_products)
                    self.assertEqual(set(omitted), expected_omissions)
                    self.assertIn("messaging has not joined a release yet",
                                  omitted["messaging"])
                    for downloading in (True, False):
                        with self.assertRaisesRegex(
                            Error, "messaging has not joined a release yet"
                        ):
                            MODULE.select_products(
                                ["messaging"], tag, "linux-amd64", downloading
                            )

    def test_a_default_run_omits_a_product_the_starting_release_did_not_ship(self) -> None:
        products, omitted = MODULE.select_products(None, "v0.35.0", "linux-amd64", True)
        self.assertEqual(products, ["evidence"])
        self.assertEqual(set(omitted), {"breg", "casework", "scheduling", "messaging"})
        self.assertEqual(omitted["casework"], MODULE.CASEWORK_NO_IN_PLACE_UPGRADE)
        self.assertIn("first shipped in v0.36.0", omitted["messaging"])

    def test_messaging_joins_the_default_run_from_its_first_release(self) -> None:
        for tag, current_predecessor in (("v0.36.0", False), ("v0.36.2", False), ("v1.0.0", True)):
            with self.subTest(tag=tag):
                products, omitted = MODULE.select_products(None, tag, "linux-amd64", True)
                expected_products = ["evidence", "messaging"]
                expected_omissions = {}
                if current_predecessor:
                    expected_products.extend(["breg", "casework", "scheduling"])
                else:
                    expected_omissions["scheduling"] = MODULE.SCHEDULING_NO_IN_PLACE_UPGRADE
                    expected_omissions["breg"] = MODULE.BREG_NO_IN_PLACE_UPGRADE
                    expected_omissions["casework"] = MODULE.CASEWORK_NO_IN_PLACE_UPGRADE
                self.assertEqual(products, expected_products)
                self.assertEqual(omitted, expected_omissions)

    def test_breg_joins_at_v0_54_0_on_both_asset_platforms(self) -> None:
        for platform in MODULE.PLATFORMS:
            with self.subTest(platform=platform):
                products, omitted = MODULE.select_products(None, "v0.54.0", platform, True)
                self.assertIn("breg", products)
                self.assertNotIn("breg", omitted)
                self.assertEqual(
                    MODULE.select_products(["breg"], "v0.54.0", platform, True),
                    (["breg"], {}),
                )
                with self.assertRaisesRegex(Error, "v0.54.0"):
                    MODULE.select_products(["breg"], "v0.53.0", platform, True)

    def test_casework_joins_the_supported_predecessor_on_both_platforms(self) -> None:
        for platform in MODULE.PLATFORMS:
            with self.subTest(platform=platform):
                products, omitted = MODULE.select_products(None, "v0.54.0", platform, True)
                self.assertIn("casework", products)
                self.assertNotIn("casework", omitted)
                self.assertEqual(MODULE.product_binaries(["casework"]), ("casework", "caseworkctl"))

    def test_casework_and_scheduling_name_the_fresh_baselines_of_0_44_0(self) -> None:
        for product, reason in (("casework", MODULE.CASEWORK_NO_IN_PLACE_UPGRADE),
                                ("scheduling", MODULE.SCHEDULING_NO_IN_PLACE_UPGRADE)):
            with self.subTest(product=product):
                self.assertIn("0.44.0", reason)
                self.assertIn("version 200", reason)
                self.assertIn("fresh database", reason)
                with self.assertRaisesRegex(Error, "version 200"):
                    MODULE.select_products([product], "v0.43.0", "linux-amd64", True)
        self.assertIn("0.43.0", MODULE.BREG_NO_IN_PLACE_UPGRADE)
        self.assertIn("attachment verification", MODULE.BREG_NO_IN_PLACE_UPGRADE)

    def test_scheduling_joins_the_released_predecessor_on_both_platforms(self) -> None:
        for platform in MODULE.PLATFORMS:
            with self.subTest(platform=platform):
                products, omitted = MODULE.select_products(None, "v0.60.0", platform, True)
                self.assertIn("scheduling", products)
                self.assertNotIn("scheduling", omitted)
                self.assertEqual(MODULE.product_binaries(["scheduling"]),
                                 ("scheduling", "schedulingctl"))
                with self.assertRaisesRegex(Error, "Scheduling release rehearsal starts with v0.60.0"):
                    MODULE.select_products(["scheduling"], "v0.59.0", platform, True)

    def test_a_named_unavailable_product_is_refused(self) -> None:
        with self.assertRaisesRegex(Error, "messaging was first shipped in v0.36.0"):
            MODULE.select_products(["messaging"], "v0.35.0", "linux-amd64", True)
        with self.assertRaisesRegex(Error, "fresh database"):
            MODULE.select_products(["casework"], "v0.35.0", "linux-amd64", True)

    def test_messaging_downloads_only_the_platforms_it_publishes(self) -> None:
        products, omitted = MODULE.select_products(None, "v0.36.0", "macos-arm64", True)
        self.assertNotIn("messaging", products)
        self.assertIn("no macos-arm64 asset", omitted["messaging"])
        with self.assertRaisesRegex(Error, "no macos-arm64 asset"):
            MODULE.select_products(["messaging"], "v0.36.0", "macos-arm64", True)
        self.assertEqual(
            MODULE.select_products(["messaging"], "v0.36.0", "macos-arm64", False),
            (["messaging"], {}),
        )

    def test_main_refuses_an_unshipped_product_before_any_download_or_container(self) -> None:
        stderr = io.StringIO()
        with tempfile.TemporaryDirectory() as temporary, contextlib.redirect_stderr(stderr), \
                unittest.mock.patch.object(MODULE, "workspace_version", return_value="0.41.0"), \
                unittest.mock.patch.object(MODULE, "FORWARD_PATH_FLOOR", (0, 40, 0)), \
                unittest.mock.patch.object(MODULE.release_roster, "MESSAGING_FIRST_RELEASE",
                                           (0, 41, 0)):
            work = Path(temporary) / "work"
            status = MODULE.main([
                "--from-tag", "v0.40.0", "--platform", "linux-amd64",
                "--product", "messaging",
                "--to-bin-dir", temporary, "--work-dir", str(work),
            ])
            self.assertFalse(work.exists())
        self.assertEqual(status, 1)
        self.assertIn("messaging was first shipped in v0.41.0, so v0.40.0 holds no",
                      stderr.getvalue())


class ForwardPathFloorTest(unittest.TestCase):
    """v0.62.0 is the predecessor for v0.63.0 development source.

    Once v0.62.0 is published and the workspace moves to v0.63.0, current
    source reads its immediate predecessor's state and the floor moves with it.
    """

    def run_main(
        self,
        arguments: list[str],
        version: str = "0.63.0",
        *,
        from_version: str = "0.62.0",
        released: list[str] | None = None,
        published: list[str] | None = None,
        failing: str | None = None,
    ) -> tuple[int, str, str, dict[str, Any]]:
        seen: dict[str, Any] = {"sides": [], "legs": []}
        released_list = released if released is not None else ["0.60.0", "0.61.0", "0.62.0"]
        published_list = published if published is not None else ["v0.60.0", "v0.61.0", "v0.62.0"]

        def binaries(side, expected_version, names):
            seen["sides"].append((side.label, side.bin_dir, expected_version))
            binary_version = from_version if side.label == "from" else f"{version}-dev"
            return {name: f"{name} {binary_version}" for name in names}

        def leg(product):
            def run(work, keys, *rest):
                seen["legs"].append((product, rest[-3].bin_dir, rest[-2].bin_dir))
                if product == failing:
                    raise MODULE.RehearsalError(f"{product} lost a row")
            return run

        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr), \
                unittest.mock.patch.object(MODULE, "workspace_version", return_value=version), \
                unittest.mock.patch.object(MODULE, "released_versions",
                                           return_value=released_list), \
                unittest.mock.patch.object(MODULE, "published_tags",
                                           return_value=published_list), \
                unittest.mock.patch.object(MODULE, "fetch_release") as fetched, \
                unittest.mock.patch.object(MODULE, "check_binaries", side_effect=binaries), \
                unittest.mock.patch.object(MODULE, "Keys"), \
                unittest.mock.patch.object(MODULE, "Postgres"), \
                unittest.mock.patch.object(MODULE, "rehearse_evidence",
                                           side_effect=leg("evidence")), \
                unittest.mock.patch.object(MODULE, "rehearse_messaging",
                                           side_effect=leg("messaging")), \
                unittest.mock.patch.object(MODULE, "rehearse_breg", create=True,
                                           side_effect=leg("breg")), \
                unittest.mock.patch.object(MODULE, "rehearse_casework", side_effect=leg("casework")), \
                unittest.mock.patch.object(MODULE, "rehearse_scheduling",
                                           side_effect=leg("scheduling")), \
                unittest.mock.patch.object(MODULE, "rehearse_casework_v053_migration",
                                           return_value={"schemaVersionsApplied": [203]}) as migration:
            status = MODULE.main(arguments)
        seen["fetched"] = fetched.call_args_list
        seen["migration"] = migration.call_args_list
        return status, stdout.getvalue(), stderr.getvalue(), seen

    def test_current_source_reads_state_from_v0_62_0(self) -> None:
        self.assertEqual(MODULE.FORWARD_PATH_FLOOR, (0, 62, 0))

    def test_a_default_run_rehearses_every_leg_from_v0_62_0(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            built = Path(temporary).resolve() / "bin"
            built.mkdir()
            report = Path(temporary) / "report.json"
            status, stdout, stderr, seen = self.run_main(
                ["--platform", "linux-amd64", "--to-bin-dir", str(built),
                 "--work-dir", str(Path(temporary) / "work"), "--report", str(report)])
            document = json.loads(report.read_text(encoding="utf-8"))
        self.assertEqual(status, 0, stderr)
        self.assertNotIn("no release from", stdout)
        self.assertEqual(document["from"], "v0.62.0")
        self.assertEqual(document["toWorkspaceVersion"], "0.63.0")
        self.assertEqual(document["fromProvenance"], "cosign and SHA256SUMS verified")
        self.assertEqual(document["omitted"], {})
        self.assertEqual(document["legs"], {
            **dict.fromkeys(MODULE.PRODUCTS, "passed"),
            "breg-answers": "not compared: the predecessor is before v0.63.0"})
        self.assertIn("breg-answers: not compared: the predecessor is before v0.63.0\n", stdout)
        self.assertEqual(document["fromVersions"],
                         {name: f"{name} 0.62.0" for name in MODULE.BINARIES})
        self.assertEqual(document["toVersions"],
                         {name: f"{name} 0.63.0-dev" for name in MODULE.BINARIES})
        self.assertEqual(len(seen["fetched"]), 1)
        self.assertEqual(seen["fetched"][0].args[0], "v0.62.0")
        self.assertEqual(seen["migration"], [])
        self.assertNotIn("caseworkV053Migration", document)
        from_bin = Path(temporary).resolve() / "work/from-bin"
        self.assertEqual(seen["sides"], [("from", from_bin, "0.62.0"), ("to", built, None)])
        self.assertEqual(seen["legs"],
                         [("evidence", from_bin, built), ("messaging", from_bin, built),
                          ("breg", from_bin, built), ("casework", from_bin, built),
                          ("scheduling", from_bin, built)])

    def test_a_failed_leg_is_named_in_the_report_and_later_legs_do_not_run(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            report = root / "report.json"
            status, _, stderr, seen = self.run_main(
                ["--platform", "linux-amd64", "--casework-v053-migration", "--to-bin-dir", str(root / "bin"),
                 "--work-dir", str(root / "work"), "--report", str(report)],
                failing="messaging")
            document = json.loads(report.read_text(encoding="utf-8"))
        self.assertEqual(status, 1)
        self.assertIn("messaging lost a row", stderr)
        self.assertEqual(document["from"], "v0.62.0")
        self.assertEqual(document["fromProvenance"], "cosign and SHA256SUMS verified")
        self.assertEqual(document["legs"], {"evidence": "passed", "messaging": "failed",
                                            "breg": "not run", "breg-answers": "not run",
                                            "casework": "not run",
                                            "scheduling": "not run", "casework-v053-migration": "not run"})
        self.assertEqual([leg[0] for leg in seen["legs"]], ["evidence", "messaging"])

    def test_the_predecessor_is_downloaded_and_named(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            report = root / "report.json"
            status, _, stderr, seen = self.run_main(
                ["--product", "scheduling", "--platform", "linux-amd64",
                 "--to-bin-dir", str(root / "bin"), "--work-dir", str(root / "work"),
                 "--report", str(report)])
            document = json.loads(report.read_text(encoding="utf-8"))
        self.assertEqual(status, 0, stderr)
        self.assertEqual(seen["fetched"][0].args[0], "v0.62.0")
        self.assertEqual(seen["fetched"][0].args[4], ("scheduling", "schedulingctl"))
        self.assertEqual(document["from"], "v0.62.0")
        self.assertEqual(document["fromProvenance"], "cosign and SHA256SUMS verified")
        self.assertEqual(document["legs"], {"scheduling": "passed"})

    def test_optional_casework_migration_does_not_replace_the_predecessor_leg(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            built = root / "bin"
            report = root / "report.json"
            status, _, stderr, seen = self.run_main(
                ["--product", "casework", "--casework-v053-migration", "--platform", "linux-amd64",
                 "--to-bin-dir", str(built), "--work-dir", str(root / "work"), "--report", str(report)])
            document = json.loads(report.read_text(encoding="utf-8"))
        self.assertEqual(status, 0, stderr)
        self.assertEqual(document["from"], "v0.62.0")
        self.assertEqual(seen["legs"], [("casework", root / "work/from-bin", built)])
        self.assertEqual(len(seen["migration"]), 1)
        self.assertEqual(document["caseworkV053Migration"], {"schemaVersionsApplied": [203]})

    def test_fetch_only_downloads_v0_62_0(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            work = Path(temporary) / "work"
            report = Path(temporary) / "report.json"
            status, stdout, _stderr, seen = self.run_main(
                ["--fetch-only", "--platform", "linux-amd64", "--work-dir", str(work),
                 "--report", str(report)])
            self.assertTrue(work.exists())
            document = json.loads(report.read_text(encoding="utf-8"))
        self.assertEqual(status, 0)
        self.assertNotIn("no release from", stdout)
        self.assertEqual(len(seen["fetched"]), 1)
        self.assertEqual(seen["fetched"][0].args[0], "v0.62.0")
        self.assertEqual(seen["fetched"][0].args[4],
                         ("evidence", "evidencectl", "messaging", "messagingctl",
                          "breg", "bregctl", "casework", "caseworkctl",
                          "scheduling", "schedulingctl"))
        self.assertEqual(document["fromVersions"]["breg"], "breg 0.62.0")
        self.assertEqual(document["fromVersions"]["bregctl"], "bregctl 0.62.0")
        self.assertEqual(seen["sides"], [("from", work.resolve() / "from-bin", "0.62.0")])
        self.assertEqual(document["from"], "v0.62.0")
        self.assertEqual(document["platform"], "linux-amd64")
        self.assertEqual(document["fromProvenance"], "cosign and SHA256SUMS verified")

    def test_a_named_v0_61_0_start_is_refused_before_any_state(self) -> None:
        for chosen in (["--from-tag", "v0.61.0"],
                       ["--from-tag", "v0.61.0", "--from-bin-dir", "/previous"],
                       ["--from-tag", "v0.61.0", "--product", "evidence"],
                       ["--from-tag", "v0.61.0", "--product", "messaging"],
                       ["--from-tag", "v0.61.0", "--product", "breg"],
                       ["--from-tag", "v0.61.0", "--product", "scheduling"]):
            with self.subTest(chosen=chosen), tempfile.TemporaryDirectory() as temporary:
                work = Path(temporary) / "work"
                status, _stdout, stderr, seen = self.run_main(
                    [*chosen, "--platform", "linux-amd64", "--to-bin-dir", temporary,
                     "--work-dir", str(work)])
                self.assertEqual(status, 1)
                self.assertFalse(work.exists())
                self.assertIn("refusing v0.61.0", stderr)
                self.assertIn("reads no state written before v0.62.0", stderr)
                self.assertIn("installs on fresh state", stderr)
                self.assertNotIn("one release at a time", stderr)
                self.assertEqual(seen["fetched"], [])
                self.assertEqual(seen["sides"], [])
                self.assertEqual(seen["legs"], [])

    def test_no_eligible_default_legs_is_refused_with_the_omissions(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            report = Path(temporary) / "report.json"
            # No product is omitted for its starting release from the floor
            # onward, so a platform omission stands in for every leg.
            stderr = io.StringIO()
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(stderr), \
                    unittest.mock.patch.object(MODULE, "workspace_version", return_value="0.63.0"), \
                    unittest.mock.patch.object(MODULE, "released_versions",
                                               return_value=["0.60.0", "0.61.0", "0.62.0"]), \
                    unittest.mock.patch.dict(MODULE.PRODUCT_PLATFORMS,
                                             {"evidence": ("linux-amd64",),
                                              "breg": ("linux-amd64",),
                                              "casework": ("linux-amd64",),
                                              "scheduling": ("linux-amd64",)}), \
                    unittest.mock.patch.object(MODULE, "fetch_release", side_effect=AssertionError("download")), \
                    unittest.mock.patch.object(MODULE, "Keys", side_effect=AssertionError("keys")), \
                    unittest.mock.patch.object(MODULE, "Postgres", side_effect=AssertionError("container")):
                status = MODULE.main([
                    "--from-tag", "v0.62.0", "--platform", "macos-arm64",
                    "--to-bin-dir", temporary, "--work-dir", str(Path(temporary) / "work"),
                    "--report", str(report),
                ])
            self.assertEqual(json.loads(report.read_text()), {"platform": "macos-arm64", "legs": {}})
            self.assertFalse((Path(temporary) / "work").exists())
        self.assertEqual(status, 1)
        self.assertIn("no predecessor leg is selected", stderr.getvalue())
        for product in ("evidence", "messaging", "breg", "casework", "scheduling"):
            self.assertIn(f"{product}: ", stderr.getvalue())

    def test_required_provenance_checks_signature_provenance_and_exact_assets(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            tag = "v0.53.0"
            download, installed = root / "download", root / "bin"
            assets = ("breg-v0.53.0-linux-amd64", "bregctl-v0.53.0-linux-amd64")
            signature = f"registry-stack-{tag}-SHA256SUMS.sigstore.json"
            provenance = f"registry-stack-{tag}-SHA256SUMS.intoto.jsonl"
            sums = str(download / "SHA256SUMS")

            def command(args):
                if args[:3] == ["gh", "release", "view"]:
                    return unittest.mock.Mock(stdout=json.dumps({
                        "isDraft": False, "isPrerelease": False, "tagName": tag,
                    }))
                if args[:3] == ["gh", "release", "download"]:
                    (download / "SHA256SUMS").write_text("".join(
                        f"{hashlib.sha256(asset.encode()).hexdigest()}  {asset}\n"
                        for asset in assets), encoding="utf-8")
                    for asset in assets:
                        (download / asset).write_bytes(asset.encode())
                return unittest.mock.Mock()

            with unittest.mock.patch.object(MODULE, "run", side_effect=command) as run:
                MODULE.fetch_release(tag, "linux-amd64", download, installed,
                                     ("breg", "bregctl"), require_provenance=True)
            commands = [call.args[0] for call in run.call_args_list]
            self.assertEqual(commands[1], [
                "gh", "release", "download", tag, "--repo", "registrystack/registry-stack",
                "--dir", str(download), "--clobber",
                "--pattern", "SHA256SUMS", "--pattern", signature,
                "--pattern", provenance, "--pattern", assets[0], "--pattern", assets[1],
            ])
            self.assertEqual(commands[2:], [
                ["cosign", "verify-blob", sums, "--bundle", str(download / signature),
                 "--certificate-identity", "https://github.com/registrystack/registry-stack/"
                 ".github/workflows/release.yml@refs/heads/main", "--certificate-oidc-issuer",
                 "https://token.actions.githubusercontent.com"],
                ["gh", "attestation", "verify", sums, "--bundle", str(download / provenance),
                 "--repo", "registrystack/registry-stack", "--signer-workflow",
                 "registrystack/registry-stack/.github/workflows/release.yml", "--source-ref",
                 "refs/heads/main", "--deny-self-hosted-runners"],
            ])
            for binary, asset in zip(("breg", "bregctl"), assets, strict=True):
                self.assertEqual((installed / binary).read_bytes(), asset.encode())

    def test_a_failed_asset_download_is_repeated_a_bounded_number_of_times(self) -> None:
        for failures, succeeds in ((0, True), (3, True), (4, False)):
            with self.subTest(failures=failures):
                pauses: list[float] = []
                results = [Error("HTTP 500")] * failures + [unittest.mock.Mock()]
                with unittest.mock.patch.object(MODULE, "run", side_effect=results) as run, \
                        contextlib.nullcontext() if succeeds else self.assertRaises(Error):
                    MODULE.download_assets("v0.53.0", Path("/download"), ["SHA256SUMS"], pauses.append)
                attempts = failures + 1 if succeeds else MODULE.DOWNLOAD_ATTEMPTS
                self.assertEqual(run.call_count, attempts)
                self.assertEqual(len(pauses), attempts - 1)

    def fetch_compact_set(self, *, change=None, images=None, signature=True):
        """Run --fetch-only --compact-set against a stand-in release."""
        tag, digest = "v0.61.0", "sha256:" + "a" * 64
        assets = {f"{name}-{tag}-linux-amd64": f"#!/bin/sh\necho '{name} 0.61.0'\n"
                  for name in MODULE.COMPACT_BINARIES}
        assets[f"registry-stack-{tag}-release-manifest.json"] = json.dumps(
            {"images": [{"name": "registry-compact", "digest": digest}] if images is None else images})
        sums = {name: hashlib.sha256(text.encode()).hexdigest() for name, text in assets.items()}
        if change:
            change(assets, sums)

        real_run = MODULE.run

        def command(args, **options):
            if args[-1] == "--version":
                return real_run(args, **options)
            if args[:3] == ["gh", "release", "view"]:
                return unittest.mock.Mock(stdout=json.dumps(
                    {"isDraft": False, "isPrerelease": False, "tagName": tag}))
            if args[:3] == ["gh", "release", "download"]:
                download = Path(args[args.index("--dir") + 1])
                for name, text in assets.items():
                    if name in args:
                        (download / name).write_text(text, encoding="utf-8")
                (download / "SHA256SUMS").write_text(
                    "".join(f"{value}  {name}\n" for name, value in sums.items()), encoding="utf-8")
            elif args[0] == "cosign" and not signature:
                raise Error("cosign refused the signature")
            return unittest.mock.Mock()

        with tempfile.TemporaryDirectory() as temporary, \
                contextlib.redirect_stdout(io.StringIO()), \
                contextlib.redirect_stderr(io.StringIO()) as stderr, \
                unittest.mock.patch.object(MODULE, "run", side_effect=command), \
                unittest.mock.patch.object(MODULE, "FORWARD_PATH_FLOOR", (0, 61, 0)), \
                unittest.mock.patch.object(MODULE, "workspace_version", return_value="0.62.0"):
            work, report = Path(temporary) / "work", Path(temporary) / "report.json"
            status = MODULE.main(["--fetch-only", "--compact-set", "--from-tag", tag, "--platform",
                                  "linux-amd64", "--work-dir", str(work), "--report", str(report)])
            document = json.loads(report.read_text(encoding="utf-8")) if report.exists() else None
            installed = {path.name for path in (work / "from-bin").glob("*")}
        return status, document, installed, stderr.getvalue()

    def test_the_compact_set_names_its_programs_and_the_image_by_digest(self) -> None:
        status, document, installed, stderr = self.fetch_compact_set()
        self.assertEqual(status, 0, stderr)
        self.assertEqual(document["compactImage"],
                         "ghcr.io/registrystack/registry-compact@sha256:" + "a" * 64)
        self.assertEqual(installed, set(MODULE.COMPACT_BINARIES))
        self.assertEqual(set(document["fromVersions"]), set(MODULE.COMPACT_BINARIES))

    def test_the_compact_set_refuses_what_the_signature_does_not_cover(self) -> None:
        manifest = "registry-stack-v0.61.0-release-manifest.json"

        def changed(assets, _sums):
            assets["breg-v0.61.0-linux-amd64"] += "changed"

        def changed_manifest(assets, _sums):
            assets[manifest] += " "

        def unlisted(_assets, sums):
            del sums[manifest]

        for case, reason in (
            ({"signature": False}, "cosign refused"),
            ({"change": changed}, "does not match"),
            ({"change": changed_manifest}, "does not match"),
            ({"change": unlisted}, "does not cover"),
            ({"images": []}, "no single registry-compact image"),
            ({"images": [{"name": "registry-compact", "digest": "latest"}]},
             "no single registry-compact image"),
        ):
            with self.subTest(reason=reason, case=str(case)):
                status, document, _, stderr = self.fetch_compact_set(**case)
                self.assertEqual((status, document), (1, None))
                self.assertIn(reason, stderr)

    def test_the_compact_set_is_only_fetched(self) -> None:
        for extra in (["--to-bin-dir", "/bin"], ["--fetch-only", "--product", "breg"]):
            with self.subTest(extra=extra), contextlib.redirect_stderr(io.StringIO()), \
                    self.assertRaises(SystemExit):
                MODULE.parse_args(["--compact-set", "--platform", "linux-amd64",
                                   "--work-dir", "/work", *extra])

    def test_the_reviewed_notice_rehearsal_starts_from_a_supported_older_release(self) -> None:
        # CI reads this file. Move it with FORWARD_PATH_FLOOR.
        recorded = (MODULE.ROOT / "deploy/examples/business-registration/tests/upgrade-from.txt").read_text()
        start = MODULE.parse_tag(recorded.removesuffix("\n"))
        self.assertGreaterEqual(start, MODULE.FORWARD_PATH_FLOOR)
        self.assertLess(start, MODULE.parse_version(MODULE.workspace_version(MODULE.ROOT)))

    def test_names_one_asset_per_rehearsed_binary(self) -> None:
        linux = MODULE.asset_names("v0.33.0", "linux-amd64")
        self.assertEqual(sorted(linux), sorted(MODULE.BINARIES))
        self.assertEqual(linux["evidencectl"], "evidencectl-v0.33.0-linux-amd64")
        macos = MODULE.asset_names("v0.33.0", "macos-arm64")
        self.assertEqual(macos["evidence"], "evidence-v0.33.0-macos-arm64.tar.gz")
        with self.assertRaises(Error):
            MODULE.asset_names("v0.33.0", "windows-amd64")

    def test_parses_sha256sums_strictly(self) -> None:
        digest = "a" * 64
        self.assertEqual(MODULE.parse_sha256sums(f"{digest}  casework\n"), {"casework": digest})
        for text in (
            f"{digest} casework\n",
            f"{digest}  ../casework\n",
            f"{'A' * 64}  casework\n",
            f"{digest}  casework\n{digest}  casework\n",
        ):
            with self.subTest(text=text), self.assertRaises(Error):
                MODULE.parse_sha256sums(text)

    def test_verifies_each_asset_by_name(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            (directory / "casework").write_bytes(b"casework")
            (directory / "other").write_bytes(b"casework")
            digests = {"casework": hashlib.sha256(b"casework").hexdigest()}
            MODULE.verify_assets_by_name(directory, ["casework"], digests)
            with self.assertRaisesRegex(Error, "does not cover other"):
                MODULE.verify_assets_by_name(directory, ["other"], digests)
            (directory / "casework").write_bytes(b"tampered")
            with self.assertRaisesRegex(Error, "does not match"):
                MODULE.verify_assets_by_name(directory, ["casework"], digests)
            with self.assertRaisesRegex(Error, "was not downloaded"):
                MODULE.verify_assets_by_name(directory, ["absent"], {"absent": "0" * 64})

    def test_installs_a_linux_asset_as_the_plain_binary_name(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            asset = directory / "casework-v0.33.0-linux-amd64"
            asset.write_bytes(b"binary")
            destination = directory / "bin"
            destination.mkdir()
            MODULE.install_asset(asset, "casework", destination)
            self.assertEqual((destination / "casework").read_bytes(), b"binary")
            self.assertTrue((destination / "casework").stat().st_mode & 0o100)

    def test_installs_only_a_closed_macos_bundle(self) -> None:
        stem = "casework-v0.33.0-macos-arm64"
        library = "libaws_lc_fips_0_14_2_crypto.dylib"
        closed = {stem: b"binary", "THIRD_PARTY_NOTICES": b"notices", library: b"fips"}
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            destination = directory / "bin"
            destination.mkdir()
            asset = directory / f"{stem}.tar.gz"
            write_tar(asset, closed)
            MODULE.install_asset(asset, "casework", destination)
            self.assertEqual((destination / "casework").read_bytes(), b"binary")
            self.assertEqual((destination / library).read_bytes(), b"fips")
            self.assertFalse((destination / "THIRD_PARTY_NOTICES").exists())

            refused = {
                "extra member": {**closed, "install.sh": b"#!/bin/sh"},
                "missing notices": {stem: b"binary", library: b"fips"},
                "missing library": {stem: b"binary", "THIRD_PARTY_NOTICES": b"notices"},
                "other executable": {"caseworkctl": b"binary", "THIRD_PARTY_NOTICES": b"n",
                                     library: b"fips"},
                "path traversal": {stem: b"binary", "THIRD_PARTY_NOTICES": b"n",
                                   f"../{library}": b"fips"},
            }
            for label, members in refused.items():
                with self.subTest(label=label):
                    write_tar(asset, members)
                    with self.assertRaisesRegex(Error, "closed macOS native bundle"):
                        MODULE.install_asset(asset, "casework", destination)

            write_tar(asset, {**closed, library: b"different"})
            with self.assertRaisesRegex(Error, "conflicting"):
                MODULE.install_asset(asset, "casework", destination)


class SideTest(unittest.TestCase):
    def test_delegating_tools_find_this_side_s_runtime_not_an_ambient_one(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            bin_dir = Path(temp) / "bin"
            side = MODULE.Side("from", bin_dir, Path(temp) / "ca.pem")
            ambient = {"EVIDENCE_BIN": "/elsewhere/evidence", "PATH": "/usr/bin"}
            with unittest.mock.patch.dict(MODULE.os.environ, ambient, clear=True):
                env = side.env()
            self.assertEqual(env["EVIDENCE_BIN"], str(bin_dir / "evidence"))
            self.assertEqual(env["PATH"].split(MODULE.os.pathsep)[0], str(bin_dir))

    def test_a_side_never_inherits_a_product_s_ambient_configuration(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            side = MODULE.Side("to", Path(temp), Path(temp) / "ca.pem")
            ambient = {prefix + "SETTING": "ambient" for prefix in (
                "BREG_", "CASEWORK_", "MESSAGING_", "SCHEDULING_", "REGISTRY_", "DYLD_")}
            with unittest.mock.patch.dict(MODULE.os.environ, ambient, clear=True):
                env = side.env()
            for name in ambient:
                self.assertNotIn(name, env)

    def test_a_focused_run_needs_only_the_named_products_binaries(self) -> None:
        self.assertEqual(MODULE.product_binaries(["evidence"]), ("evidence", "evidencectl"))
        self.assertEqual(MODULE.product_binaries(["messaging"]), ("messaging", "messagingctl"))
        self.assertEqual(MODULE.product_binaries(["breg"]), ("breg", "bregctl"))
        self.assertEqual(MODULE.product_binaries(["scheduling"]), ("scheduling", "schedulingctl"))
        self.assertEqual(MODULE.product_binaries(list(MODULE.PRODUCTS)), MODULE.BINARIES)
        assets = MODULE.asset_names("v0.33.0", "linux-amd64", ("evidence", "evidencectl"))
        self.assertEqual(sorted(assets), ["evidence", "evidencectl"])
        with tempfile.TemporaryDirectory() as temp:
            bin_dir = Path(temp)
            for binary in ("evidence", "evidencectl"):
                script = bin_dir / binary
                script.write_text(f"#!/bin/sh\necho '{binary} 0.33.0'\n", encoding="utf-8")
                script.chmod(0o755)
            side = MODULE.Side("from", bin_dir, bin_dir / "ca.pem")
            versions = MODULE.check_binaries(side, "0.33.0", ("evidence", "evidencectl"))
            self.assertEqual(sorted(versions), ["evidence", "evidencectl"])
            with self.assertRaisesRegex(Error, "lack messaging"):
                MODULE.check_binaries(side, "0.33.0", MODULE.BINARIES)
            (bin_dir / "evidencectl").write_text("#!/bin/sh\necho 'unexpected output evidencectl 0.33.0'\n")
            with self.assertRaisesRegex(Error, "version"):
                MODULE.check_binaries(side, None, ("evidencectl",))


def load_json(path: Path) -> object:
    return json.loads(path.read_text(encoding="utf-8"))


def dump_json(path: Path, document: object) -> None:
    path.write_text(json.dumps(document), encoding="utf-8")


def breg_change(code: str, kind: str, record_type: str, member: str) -> dict[str, Any]:
    return {"class": "compatible-additive", "code": code,
            "target": {"kind": kind, "recordTypeId": record_type, "memberId": member}}


class BregSuccessorRehearsalTest(unittest.TestCase):
    ORIGINAL_REVISION = "sha256:" + "a1" * 32
    CHANGED_REVISION = "sha256:" + "b2" * 32
    FIRST_SUBMITTED = "2026-12-01T08:00:00.000000Z"
    LATER_SUBMITTED = "2026-12-02T08:00:00.000000Z"
    HOOK_PRIVILEGES_OK = (
        "table|registry_internal.registry_outbox|f\n"
        "table|registry_internal.registry_webhook_deliveries|f\n"
        "table|registry_internal.registry_webhook_delivery_state|f\n"
        "function|registry_internal.prune_terminal_hook_deliveries(integer, integer)|t\n"
    )

    def open_proposal_documents(self) -> dict[str, dict[str, Any]]:
        opened = {
            label: {"id": label, "state": label, "actionRevision": self.ORIGINAL_REVISION,
                    "submissionVersion": 1,
                    "input": {"name": f"Proposal {label}", "email": f"proposal-{label}@example.test",
                              "jurisdiction": MODULE.BREG_PROPOSAL_JURISDICTION}}
            for label in ("draft", "submitted")
        }
        opened["submitted"]["effectDigest"] = "sha256:" + "c" * 64
        return opened

    @contextlib.contextmanager
    def mocked_breg_rehearsal(
        self,
        *,
        workspace_version: str = "0.60.0",
        candidate_version: str = "0.60.0-dev",
        from_version: str = "0.59.0",
        extra_args: tuple[str, ...] = (),
        sql_side_effect: Any = None,
        sql_return_value: str | None = None,
        rows_after: dict[str, int] | None = None,
        audit_after: int = 60,
        final_draft_revision: str | None = None,
        apply_refusal: tuple[int, dict[str, str], dict[str, Any]] | None = None,
        answers: Exception | None = None,
        rebased_first_submission: str | None = None,
    ) -> Iterator[dict[str, Any]]:
        predecessor_digest = "sha256:" + "a" * 64
        successor_digest = "sha256:" + "b" * 64
        carried_digest = "sha256:" + "c" * 64
        blocked_digest = "sha256:" + "d" * 64
        contact_table = "breg_e_contact_67133dce65a54144"
        requires_role_scoped = MODULE.breg_requires_role_scoped_policies(f"bregctl {candidate_version}")
        models: dict[str, Any] = {}
        records: dict[str, dict[str, Any]] = {}
        allocations: list[tuple[str, str, str | None]] = []
        counters: dict[str, int] = {}
        lookups: list[str] = []
        events: list[tuple[Any, ...]] = []
        released_list = ["0.58.0", from_version]
        to_package_count = {"n": 0}
        next_proposal = {"n": 0}
        auto_polls = {"count": 0}

        def binaries(side, expected_version, names):
            version = from_version if side.label == "from" else candidate_version
            if side.label == "from":
                self.assertEqual(expected_version, version)
            return {name: f"{name} {version}" for name in names}

        def write_pkg(output: Path, base_digest: str, changes: list[dict[str, Any]]) -> None:
            dump_json(output / "package.json", {"manifest": {"migrationPlan": {
                "fromPackageDigest": base_digest, "changes": changes,
                "statements": [{}] * len(changes),
            }}})
            inv = output / "inventories"
            inv.mkdir(parents=True, exist_ok=True)
            dump_json(inv / "physical-names.json", {"entities": {"contact": {"table": contact_table}}})

        def bregctl_json(side, binary, command, *args):
            self.assertEqual(binary, "bregctl")
            events.append(("cli_json", side.label, command))
            if command == "package":
                model = MODULE.load_yaml(Path(args[0]) / "registry.yaml")
                output = Path(args[args.index("--output") + 1]) / "package"
                output.mkdir(parents=True)
                if side.label == "from":
                    models["from"] = model
                    return {"packageDigest": predecessor_digest}
                to_package_count["n"] += 1
                if to_package_count["n"] == 1:
                    models["to"] = model
                    # A predecessor before v0.61.0 lacks the compiler's row-boundary index.
                    changes = ([breg_change("index-added", "index", "contact", "row-boundary:jurisdiction")]
                               if MODULE.parse_version(from_version) < (0, 61, 0)
                               <= MODULE.parse_version(candidate_version.removesuffix("-dev")) else [])
                    write_pkg(output, predecessor_digest, changes)
                    return {"packageDigest": successor_digest}
                if to_package_count["n"] == 2:
                    write_pkg(output, successor_digest,
                              [breg_change("action-changed", "action", "register-contact", "register-contact")])
                    return {"packageDigest": carried_digest}
                write_pkg(output, carried_digest,
                          [breg_change("field-added-optional", "field", "contact", "notes")])
                return {"packageDigest": blocked_digest}
            if command == "plan":
                target_digest = args[args.index("--expected-digest") + 1]
                active = {
                    successor_digest: predecessor_digest,
                    carried_digest: successor_digest,
                    blocked_digest: carried_digest,
                }.get(target_digest, predecessor_digest)
                plan = {"activePackageDigest": active, "packageDigest": target_digest,
                        "activation": "successor", "pending": True}
                # The carried package blocks nothing, so its plan names no command.
                if target_digest != carried_digest:
                    plan["applyCommand"] = "bregctl apply --package '/a b' --accept-blocked 2"
                return plan
            if command == "provision":
                self.assertIn("--print-sql", args)
                return self.PRINTED_PROVISION
            self.assertEqual(command, "status")
            return {"activePackageDigest": successor_digest, "maintenanceStatus": "ready"}

        def bregctl(side, binary, command, *args, **kwargs):
            self.assertEqual(binary, "bregctl")
            events.append(("cli", side.label, command))
            if side.label == "to" and command == "apply":
                digest = args[args.index("--expected-digest") + 1]
                self.assertEqual(args[-2:], ("--expected-digest", digest) if digest == carried_digest
                                 else ("--accept-blocked", "2"))
                if digest == carried_digest:
                    for proposal in proposals.values():
                        if proposal.get("state") == "submitted":
                            proposal["actionRevision"] = self.CHANGED_REVISION
                elif digest == blocked_digest:
                    for proposal in proposals.values():
                        if proposal.get("state") == "submitted":
                            proposal["blockedReason"] = "package-changed"
            if command == "plan":
                return self.missing_roles_refusal()
            stderr_text = ""
            if side.label == "to" and command == "test" and "--baseline-package" in args:
                stderr_text = "advisory: migration.rehearsal.baseline-fingerprint-drift\n"
            return MODULE.subprocess.CompletedProcess([binary, command], 0, stdout="", stderr=stderr_text)

        def serve(side, name, _args, _log, ready_url):
            events.append(("service_start", side.label, name, ready_url.endswith("/ready")))
            handle = unittest.mock.Mock()
            handle.stop.side_effect = lambda: events.append(("service_stop", side.label, name))
            return handle

        opened = self.open_proposal_documents()
        proposals = {}
        proposal_calls = []
        # BReg from v0.61.0 blocks a submission an earlier release froze.
        retired = (MODULE.parse_version(from_version) < (0, 61, 0)
                   <= MODULE.parse_version(candidate_version.removesuffix("-dev")))

        def http(method, url, *, headers, body=None):
            if url.endswith(f"/v1/actions/{MODULE.BREG_AUTO_PROPOSAL_ACTION}/proposals"):
                pid = "auto-1"
                proposals[pid] = {
                    "id": pid, "state": "draft", "actionRevision": self.ORIGINAL_REVISION,
                    "submissionVersion": 0, "input": body["input"],
                }
                return 201, {}, dict(proposals[pid])
            if url.endswith(f"/v1/actions/{MODULE.BREG_PROPOSAL_ACTION}/proposals"):
                next_proposal["n"] += 1
                pid = f"prop-{next_proposal['n']}"
                proposals[pid] = {
                    "id": pid, "state": "draft", "actionRevision": self.ORIGINAL_REVISION,
                    "submissionVersion": 0, "input": body["input"],
                }
                return 201, {}, dict(proposals[pid])
            if "/v1/proposals/" in url:
                if not proposals:
                    fields = models["to"]["recordTypes"]["contact"]["fields"]
                    changed = any(field["id"] == "notes" for field in fields)
                    events.append(("proposals", "finish", changed))
                    proposals.update({label: dict(document) for label, document in opened.items()})
                    if changed:
                        proposals["draft"]["actionRevision"] = self.CHANGED_REVISION
                    if changed or retired:
                        proposals["submitted"].update(blockedReason="package-changed",
                                                      firstSubmittedAt=self.FIRST_SUBMITTED)
                path = url.split("/v1/proposals/")[1]
                identifier, _, operation = path.partition("/")
                if identifier in ("draft", "submitted"):
                    proposal_calls.append((method, path))
                current = proposals[identifier]
                if method == "GET":
                    if identifier == "auto-1" and current["state"] == "submitted":
                        auto_polls["count"] += 1
                        current.update(state="applied", application={
                            "submissionVersion": 1, "effectDigest": current["effectDigest"],
                            "resultLinks": [{"recordType": "contact", "recordId": "auto-contact-1"}],
                        })
                    return 200, {"etag": "current"}, dict(current)
                self.assertEqual(method, "POST")
                self.assertEqual(headers["If-Match"], "current")
                if operation == "edit":
                    self.assertNotEqual(body["input"], current["input"])
                    current["input"] = body["input"]
                elif operation == "rebase":
                    self.assertEqual(body, {"input": current["input"]})
                    del current["blockedReason"]
                    current.update(state="draft", submissionVersion=2)
                    if rebased_first_submission is not None:
                        current["firstSubmittedAt"] = rebased_first_submission
                elif operation == "apply" and retired and identifier == "submitted" and "blockedReason" in current:
                    return apply_refusal or (410, {}, {"code": "proposal.evaluation-contract-retired"})
                elif operation == "apply":
                    if "blockedReason" in current:
                        return 412, {}, {"code": "precondition.failed"}
                    links = [{"recordType": "contact", "recordId": (
                        "applied-contact" if identifier == "submitted" else f"applied-{identifier}")}]
                    current.update(state="applied", application={**body, "resultLinks": links})
                else:
                    current["state"] = {"submit": "submitted", "cancel": "cancelled"}[operation]
                    if operation == "submit":
                        current.setdefault("firstSubmittedAt", self.LATER_SUBMITTED)
                        current["effectDigest"] = "sha256:" + "e" * 64
                        if identifier not in ("draft", "submitted"):
                            current["submissionVersion"] = 1
                            current["submittedActionRevision"] = current["actionRevision"]
                    if operation == "submit" and final_draft_revision is not None:
                        current["actionRevision"] = final_draft_revision
                return 200, {}, dict(current)
            if url.endswith("/v1/records/contacts/applied-contact"):
                self.assertEqual(method, "GET")
                proposal_calls.append((method, "applied-contact"))
                return 200, {}, {"data": {"domainData": opened["submitted"]["input"]}}
            if "/v1/records/contacts/applied-prop-" in url or url.endswith("/v1/records/contacts/auto-contact-1"):
                self.assertEqual(method, "GET")
                return 200, {}, {"data": {"domainData": opened["submitted"]["input"]}}
            if method == "GET":
                identifier = urlsplit(url).path.rsplit("/", 1)[-1]
                lookups.append(identifier)
                record = records[identifier]
                self.assertEqual(headers["Authorization"], f"Bearer {record['domainData']['jurisdiction']}")
                events.append(("http", "GET", identifier))
                return 200, {}, {"data": record}
            self.assertEqual(method, "POST")
            domain = {**body["data"], "code": "REF-FIXTURE1"}
            jurisdiction = domain["jurisdiction"]
            self.assertEqual(headers["Authorization"], f"Bearer {jurisdiction}")
            if any(field["id"] == "number" for field in models["from"]["recordTypes"]["contact"]["fields"]):
                counters[jurisdiction] = counters.get(jurisdiction, 0) + 1
                domain["number"] = f"SEQ-{counters[jurisdiction]:04d}"
            key = headers["Idempotency-Key"]
            self.assertNotIn(key, {allocation[0] for allocation in allocations})
            allocations.append((key, jurisdiction, domain.get("number")))
            identifier = f"contact-{len(records) + 1}"
            record = {"recordId": identifier, "revisionId": "rev-1", "domainData": domain}
            records[identifier] = record
            events.append(("http", "POST", jurisdiction, domain.get("number")))
            return 201, {}, {"data": record}

        def sql(database, statements):
            events.append(("postgres.sql", database))
            if requires_role_scoped and "SET LOCAL ROLE breg_runtime" in statements:
                return "0\n"
            if isinstance(sql_side_effect, Exception):
                raise sql_side_effect
            if sql_side_effect is not None:
                return sql_side_effect(database, statements)
            return self.HOOK_PRIVILEGES_OK if sql_return_value is None else sql_return_value

        def open_proposals(origin, headers):
            self.assertEqual(headers["Authorization"], f"Bearer {MODULE.BREG_PROPOSAL_JURISDICTION}")
            events.append(("proposals", "open"))
            return opened

        row_snapshots = iter(({"public.contact": 3}, rows_after or {"public.contact": 3}))

        def row_counts(database):
            events.append(("postgres.row_counts", database))
            return next(row_snapshots)

        audit_counts = iter((5, audit_after))

        def audit_records(directory, name):
            self.assertEqual(name, "breg_rehearsal-audit.jsonl")
            events.append(("audit", name))
            return next(audit_counts)

        patch = unittest.mock.patch.object
        stdout, stderr = io.StringIO(), io.StringIO()
        with tempfile.TemporaryDirectory() as temporary, \
                contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr), \
                patch(MODULE, "workspace_version", return_value=workspace_version), \
                patch(MODULE, "FORWARD_PATH_FLOOR", MODULE.parse_version(from_version)), \
                patch(MODULE, "released_versions", return_value=released_list), \
                patch(MODULE, "published_tags", return_value=[f"v{item}" for item in released_list]), \
                patch(MODULE, "fetch_release") as fetch, patch(MODULE, "check_binaries", side_effect=binaries), \
                patch(MODULE, "Keys") as keys, patch(MODULE, "Postgres") as postgres, \
                patch(MODULE, "Service", side_effect=serve), patch(MODULE, "http", side_effect=http), \
                patch(MODULE, "open_breg_proposals", side_effect=open_proposals), \
                patch(MODULE, "audit_record_count", side_effect=audit_records), \
                patch(MODULE, "rehearse_breg_answers", side_effect=answers,
                      return_value={"directory": {"differences": []}}), \
                patch(MODULE.Side, "run", autospec=True, side_effect=bregctl) as cli, \
                patch(MODULE.Side, "run_json", autospec=True, side_effect=bregctl_json):
            root = Path(temporary).resolve()
            work = root / "work"
            report = root / "report.json"
            keys.return_value.ed25519_jwk.return_value = {}
            keys.return_value.mint.side_effect = lambda _alg, _kid, claims, **_: claims["jurisdiction"]
            postgres.return_value.ca_file.read_bytes.return_value = b"fixture CA"
            postgres.return_value.admin_url.return_value = "synthetic admin URL"
            postgres.return_value.url.return_value = "synthetic database URL"
            postgres.return_value.sql.side_effect = sql
            postgres.return_value.row_counts.side_effect = row_counts
            status = MODULE.main([
                "--product", "breg", *extra_args, "--platform", "linux-amd64",
                "--to-bin-dir", str(root / "bin"), "--work-dir", str(work), "--report", str(report),
            ])
            yield {
                "status": status, "stdout": stdout.getvalue(), "stderr": stderr.getvalue(),
                "document": MODULE.load_yaml(report), "work": work,
                "fetch": fetch, "cli": cli, "postgres": postgres.return_value,
                "proposal_calls": proposal_calls,
                "models": models, "lookups": lookups, "allocations": allocations, "events": events,
                "predecessor_digest": predecessor_digest, "successor_digest": successor_digest,
            }

    def test_release_only_upgrade_requires_zero_sql_only_for_the_verified_pair(self) -> None:
        check = MODULE.check_breg_release_only_plan
        check("bregctl 0.54.0", "bregctl 0.55.0-dev", [], 0)
        with self.assertRaisesRegex(Error, "v0.54.0 to v0.55.0.*migration statements"):
            check("bregctl 0.54.0", "bregctl 0.55.0-dev", [], 1)
        check("bregctl 0.54.0", "bregctl 0.55.1-dev", [], 1)
        check("bregctl 0.55.1", "bregctl 0.56.0-dev", [], 1)
        with self.assertRaisesRegex(Error, "changed the registry model"):
            check("bregctl 0.55.1", "bregctl 0.56.0-dev", [breg_change("field-added-optional", "field", "contact", "notes")], 0)

    def test_release_only_upgrade_to_0_61_adds_only_the_row_boundary_indexes(self) -> None:
        check = MODULE.check_breg_release_only_plan
        row_boundary = breg_change("index-added", "index", "contact", "row-boundary:jurisdiction")
        check("bregctl 0.60.0", "bregctl 0.61.0-dev", [row_boundary], 3)
        check("bregctl 0.59.0", "bregctl 0.61.0", [row_boundary], 3)
        refusals = {
            "authored index": [row_boundary, breg_change("index-added", "index", "contact", "email-index")],
            "other change": [row_boundary, breg_change("field-added-optional", "field", "contact", "notes")],
            "other index change": [breg_change("index-changed", "index", "contact", "row-boundary:jurisdiction")],
        }
        for name, changes in refusals.items():
            with self.subTest(refused=name), self.assertRaisesRegex(Error, "changed the registry model.*contact"):
                check("bregctl 0.60.0", "bregctl 0.61.0-dev", changes, 3)
        with self.assertRaisesRegex(Error, "missing.*contact row-boundary:jurisdiction"):
            check("bregctl 0.60.0", "bregctl 0.61.0-dev", [], 0)
        for previous, candidate in (("bregctl 0.61.0", "bregctl 0.61.1-dev"),
                                    ("bregctl 0.61.0", "bregctl 0.62.0-dev")):
            with self.subTest(previous=previous), self.assertRaisesRegex(Error, "changed the registry model"):
                check(previous, candidate, [row_boundary], 3)

    def test_v055_bridge_copies_and_converts_only_candidate_authored_source(self) -> None:
        script = ROOT / "products/breg/scripts/test-released-predecessors.py"
        spec = importlib.util.spec_from_file_location("breg_released_predecessors", script)
        bridge = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(bridge)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            predecessor = bridge.fixture(root / "predecessor")
            original = (predecessor / "registry.yaml").read_bytes()
            copied = bridge.candidate_fixture(predecessor, root / "candidate")
            current = MODULE.load_yaml(copied / "registry.yaml")
            self.assertEqual(current["project"]["label"], "Retained fixture")
            self.assertEqual(current["recordTypes"]["entry"]["label"], "Entry")
            self.assertNotIn("display", current["project"])
            self.assertEqual((predecessor / "registry.yaml").read_bytes(), original)

    def test_different_releases_use_the_existing_registry_model(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            project = Path(temporary)
            manifest = project / "registry.yaml"
            source = b"recordTypes:\n  contact:\n    fields: []\n"
            manifest.write_bytes(source)

            release_only = MODULE.prepare_breg_successor(project, "bregctl 0.54.0", "bregctl 0.55.0-dev")

            self.assertTrue(release_only)
            self.assertEqual(manifest.read_bytes(), source)

    def test_same_release_adds_a_field_with_a_write_condition(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            project = Path(temporary)
            manifest = project / "registry.yaml"
            manifest.write_text("recordTypes:\n  contact:\n    fields: []\n")

            release_only = MODULE.prepare_breg_successor(project, "bregctl 0.55.0", "bregctl 0.55.0-dev")

            self.assertFalse(release_only)
            fields = MODULE.load_yaml(manifest)["recordTypes"]["contact"]["fields"]
            self.assertEqual([field["id"] for field in fields], ["notes"])
            self.assertEqual(fields[0].get("allowedWhen"),
                             {"field": "number", "equals": "SEQ-0001"})

    def test_hook_retention_privilege_check_applies_from_v060_including_dev(self) -> None:
        requires = MODULE.breg_requires_hook_retention_privileges
        for candidate in ("bregctl 0.60.0", "bregctl 0.60.0-dev", "bregctl 0.60.1", "bregctl 0.60.1-dev",
                          "bregctl 0.61.0", "bregctl 0.61.0-dev", "bregctl 1.0.0", "bregctl 1.0.0-dev"):
            with self.subTest(expected=True, candidate=candidate):
                self.assertTrue(requires(candidate))
        for candidate in ("bregctl 0.55.1", "bregctl 0.56.0-dev", "bregctl 0.59.0",
                          "bregctl 0.59.1-dev", "bregctl 0.59.9"):
            with self.subTest(expected=False, candidate=candidate):
                self.assertFalse(requires(candidate))
        for candidate in ("", "   ", "bregctl", "bregctl unparsable", "bregctl 0.60.0-rc.1"):
            with self.subTest(invalid=candidate), self.assertRaises(Error):
                requires(candidate)

    def test_hook_privilege_query_covers_all_three_tables_and_prune_function(self) -> None:
        self.assertEqual(MODULE.BREG_RUNTIME_ROLE, "breg_runtime")
        self.assertEqual(MODULE.BREG_HOOK_TABLES, (
            "registry_internal.registry_outbox",
            "registry_internal.registry_webhook_deliveries",
            "registry_internal.registry_webhook_delivery_state",
        ))
        self.assertEqual(
            MODULE.BREG_HOOK_RETENTION_FUNCTION,
            "registry_internal.prune_terminal_hook_deliveries(integer, integer)",
        )
        query = MODULE.breg_hook_privilege_query()
        for table in MODULE.BREG_HOOK_TABLES:
            self.assertIn(f"has_table_privilege('breg_runtime', '{table}', 'DELETE')", query)
        self.assertIn(
            f"has_function_privilege('breg_runtime', '{MODULE.BREG_HOOK_RETENTION_FUNCTION}', 'EXECUTE')",
            query,
        )

    def test_hook_privilege_check_accepts_expected_and_refuses_unexpected_without_leaking_data(self) -> None:
        check = MODULE.check_breg_hook_privileges
        fn = MODULE.BREG_HOOK_RETENTION_FUNCTION
        check(self.HOOK_PRIVILEGES_OK)
        # Order of rows returned by PostgreSQL does not matter when all four exact checks match.
        check("\n".join(reversed(self.HOOK_PRIVILEGES_OK.splitlines())) + "\n")

        for table in MODULE.BREG_HOOK_TABLES:
            with self.subTest(held_delete=table):
                bad = self.HOOK_PRIVILEGES_OK.replace(f"table|{table}|f", f"table|{table}|t")
                with self.assertRaises(Error) as context:
                    check(bad)
                self.assertIn(f"breg_runtime still holds DELETE on {table}", str(context.exception))

        with self.subTest(missing_execute=True):
            bad = self.HOOK_PRIVILEGES_OK.replace(f"function|{fn}|t", f"function|{fn}|f")
            with self.assertRaises(Error) as context:
                check(bad)
            self.assertIn(f"breg_runtime lacks EXECUTE on {fn}", str(context.exception))

        with self.subTest(combined_failures=True):
            bad = self.HOOK_PRIVILEGES_OK.replace(
                "table|registry_internal.registry_outbox|f",
                "table|registry_internal.registry_outbox|t",
            ).replace(f"function|{fn}|t", f"function|{fn}|f")
            with self.assertRaises(Error) as context:
                check(bad)
            self.assertIn("registry_internal.registry_outbox", str(context.exception))
            self.assertIn(fn, str(context.exception))

        lines = self.HOOK_PRIVILEGES_OK.splitlines()
        for index, omitted in enumerate(lines):
            target = omitted.split("|")[1]
            with self.subTest(missing=target):
                with self.assertRaises(Error) as context:
                    check("\n".join(lines[:index] + lines[index + 1:]) + "\n")
                self.assertIn("missing", str(context.exception))
                self.assertIn(target, str(context.exception))

        marker = "UNEXPECTED_VALUE"
        for label, payload, pattern in (
            ("empty", "", "no rows"),
            ("non-text", None, "non-text"),
            ("malformed-row", f"{marker}\n", "malformed row"),
            ("trailing-blank-line", self.HOOK_PRIVILEGES_OK + "\n", "malformed row"),
            ("unexpected-entry", f"table|{marker}|f\n", "unexpected entry"),
            ("unexpected-boolean", f"table|registry_internal.registry_outbox|{marker}\n", "unexpected boolean"),
            ("null-boolean", "table|registry_internal.registry_outbox|\n", "unexpected boolean"),
            ("duplicate-row", self.HOOK_PRIVILEGES_OK + lines[0] + "\n", "duplicate entry"),
        ):
            with self.subTest(case=label):
                with self.assertRaisesRegex(Error, pattern) as context:
                    check(payload)  # type: ignore[arg-type]
                self.assertNotIn(marker, str(context.exception))

    def test_v060_rehearsal_verifies_hook_privileges_after_apply_and_before_start(self) -> None:
        expected_events = [
            ("cli", "from", "provision"), ("cli", "from", "test"), ("cli_json", "from", "package"),
            ("cli", "from", "provision"), ("cli", "from", "apply"),
            ("service_start", "from", "breg", True), ("http", "POST", "zone-a", "SEQ-0001"),
            ("http", "GET", "contact-1"), ("proposals", "open"), ("service_stop", "from", "breg"),
            ("postgres.row_counts", "breg_rehearsal"), ("audit", "breg_rehearsal-audit.jsonl"),
            ("cli", "to", "provision"), ("cli", "to", "test"), ("cli_json", "to", "package"),
            ("cli", "to", "verify"), ("cli_json", "to", "plan"), ("cli", "to", "apply"),
            ("postgres.row_counts", "breg_rehearsal"), ("postgres.sql", "breg_rehearsal"),
            ("service_start", "to", "breg", True), ("cli_json", "to", "status"),
            ("http", "GET", "contact-1"), ("http", "POST", "zone-b", "SEQ-0001"),
            ("http", "POST", "zone-a", "SEQ-0002"), ("http", "POST", "zone-b", "SEQ-0002"),
            ("proposals", "finish", False), ("service_stop", "to", "breg"),
            ("audit", "breg_rehearsal-audit.jsonl"),
        ]
        for workspace_version, candidate_version in (
            ("0.60.0", "0.60.0-dev"), ("0.60.0", "0.60.0"), ("0.60.1", "0.60.1-dev"),
        ):
            with self.subTest(workspace_version=workspace_version, candidate_version=candidate_version), \
                    self.mocked_breg_rehearsal(
                        workspace_version=workspace_version, candidate_version=candidate_version,
                    ) as run:
                self.assertEqual(run["status"], 0, run["stderr"])
                run["postgres"].sql.assert_called_once_with("breg_rehearsal", MODULE.breg_hook_privilege_query())
                self.assertEqual(run["events"], expected_events)
                breg = run["document"]["breg"]
                self.assertTrue(breg["hookRetentionPrivilegesVerified"])
                self.assertTrue(breg["successorVerified"])
                self.assertTrue(breg["releaseOnly"])
                self.assertEqual(breg["recordsRetained"], 1)
                self.assertEqual(breg["scopedSequenceAllocations"], 3)
                self.assertEqual(breg["openProposalsRetained"], 1 if workspace_version == "0.61.0" else 2)
                if workspace_version == "0.61.0":
                    self.assertEqual(breg["openProposalsBlocked"], 1)
                    self.assertEqual(len(run["proposal_calls"]), 20)
                    self.assertEqual(breg["retiredProposalsRefused"], 1)
                    self.assertEqual(breg["retiredProposalsRebased"], 1)
                else:
                    self.assertEqual(len(run["proposal_calls"]), 12)
                    self.assertNotIn("retiredProposalsRefused", breg)
                self.assertIn(("GET", "applied-contact"), run["proposal_calls"])
                self.assertEqual(breg["proposalsAppliedAfterUpgrade"], 1)
                self.assertEqual(breg["draftProposalsSubmittedAfterUpgrade"], 1)
                self.assertIs(breg["proposalActionRevisionChanged"], False)
                self.assertEqual(breg["modelChanges"], 1 if workspace_version == "0.61.0" else 0)

    def test_rehearsal_requires_the_refusal_of_a_retired_submission(self) -> None:
        for label, refusal, pattern in (
            ("applied", (200, {}, {"state": "applied"}), "BReg retired Proposal apply returned 200, expected"),
            ("other problem", (410, {}, {"code": "proposal.gone"}),
             "refused the retired submission with 'proposal.gone'"),
        ):
            with self.subTest(label), self.mocked_breg_rehearsal(
                    workspace_version="0.61.0", candidate_version="0.61.0-dev",
                    apply_refusal=refusal) as run:
                self.assertEqual(run["status"], 1)
                self.assertIn(pattern, run["stderr"])
                self.assertNotIn(("POST", "submitted/rebase"), run["proposal_calls"])
                self.assertNotIn("breg", run["document"])

    def test_rehearsal_requires_a_rebased_submission_to_keep_its_first_submission_time(self) -> None:
        with self.mocked_breg_rehearsal(workspace_version="0.61.0", candidate_version="0.61.0-dev",
                                        rebased_first_submission=self.LATER_SUBMITTED) as run:
            self.assertEqual(run["status"], 1)
            self.assertIn("lost the first submission time", run["stderr"])
            self.assertNotIn("breg", run["document"])

    def test_rehearsal_refuses_an_activation_that_drops_rows_before_the_candidate_serves(self) -> None:
        with self.mocked_breg_rehearsal(rows_after={"public.contact": 2}) as run:
            self.assertEqual(run["status"], 1)
            self.assertIn("BReg activation dropped rows: public.contact dropped from 3 to 2 rows",
                          run["stderr"])
            self.assertNotIn(("service_start", "to", "breg", True), run["events"])
            self.assertNotIn("breg", run["document"])

    def test_rehearsal_refuses_an_audit_stream_the_candidate_did_not_continue(self) -> None:
        with self.mocked_breg_rehearsal(audit_after=6) as run:
            self.assertEqual(run["status"], 1)
            self.assertIn("the BReg audit stream held 5 records before the upgrade and 6 after it",
                          run["stderr"])
            self.assertIn("upgraded binaries write at least 32", run["stderr"])
            self.assertNotIn("breg", run["document"])

    def test_proposal_action_is_held_for_a_manual_apply_by_the_editor(self) -> None:
        model = MODULE.load_yaml(MODULE.BREG_EXAMPLE / "registry.yaml")
        MODULE.prepare_breg_proposal_action(model)
        MODULE.prepare_breg_proposal_action(model)
        proposal = model["actions"]["register-contact"]["execution"]["proposal"]
        self.assertEqual(proposal["application"], {"mode": "manual"})
        self.assertEqual(proposal["review"], {"type": "none"})
        [grant] = model["accessProfiles"]["directory-editor"]["permissions"]["proposals"]
        self.assertEqual(grant["operations"], ["get", "list", "edit", "submit", "cancel", "apply", "rebase"])
        model["accessProfiles"]["directory-editor"]["permissions"]["proposals"] = []
        with self.assertRaisesRegex(Error, "one editor rule"):
            MODULE.prepare_breg_proposal_action(model)

    def test_open_proposal_must_keep_its_state_submission_and_stay_unblocked(self) -> None:
        failures = MODULE.breg_proposal_retention_failures
        before = {"id": "p", "state": "submitted", "submissionVersion": 1,
                  "effectDigest": "sha256:" + "c" * 64, "applicationStatus": {"state": "pending"}}
        self.assertEqual(failures("submitted", before, dict(before)), [])
        draft = {"id": "d", "state": "draft", "submissionVersion": 0}
        self.assertEqual(failures("draft", draft, {**draft, "actionRevision": self.CHANGED_REVISION}), [])
        for label, after, pattern in (
                ("state", {**before, "state": "cancelled"}, "state changed"),
                ("version", {**before, "submissionVersion": 2}, "submissionVersion changed"),
                ("digest", {**before, "effectDigest": "sha256:" + "d" * 64}, "effectDigest changed"),
                ("blocked", {**before, "blockedReason": "package-changed"}, "blocked: package-changed"),
                ("application", {**before, "applicationStatus": {"state": "blocked"}},
                 "application is blocked")):
            with self.subTest(label):
                [failure] = failures("submitted", before, after)
                self.assertRegex(failure, pattern)

    def test_same_compiler_rejects_lost_proposal_state_before_recovery(self) -> None:
        opened = self.open_proposal_documents()
        draft, submitted = opened["draft"], opened["submitted"]
        carried = {**draft, "actionRevision": self.CHANGED_REVISION}
        blocked = {**submitted, "blockedReason": "package-changed"}
        for label, after_draft, after_submission, pattern in (
            ("draft blocked", {**carried, "blockedReason": "package-changed"}, blocked, "draft Proposal is blocked"),
            ("unchanged revision", draft, blocked, "actionRevision"),
            ("missing revision", {**carried, "actionRevision": None}, blocked, "actionRevision"),
            ("lost input", {**carried, "input": {}}, blocked, "input"),
            ("no block", carried, submitted, "not blocked"),
            ("version", carried, {**blocked, "submissionVersion": 2}, "submissionVersion"),
            ("digest", carried, {**blocked, "effectDigest": "sha256:" + "d" * 64}, "effectDigest"),
        ):
            reads = [(after_draft, "etag"), (after_submission, "etag")]
            with self.subTest(label), unittest.mock.patch.object(MODULE, "breg_proposal", side_effect=reads), \
                    unittest.mock.patch.object(MODULE, "breg_proposal_transition") as transition:
                with self.assertRaisesRegex(Error, pattern):
                    MODULE.finish_breg_proposals("http://fixture", {}, opened, action_changed=True,
                                                 submission_retired=False)
                transition.assert_not_called()

    def test_a_retired_submission_the_upgrade_left_unblocked_stops_the_rehearsal(self) -> None:
        opened = self.open_proposal_documents()
        reads = [(opened["draft"], "etag"), (opened["submitted"], "etag")]
        with unittest.mock.patch.object(MODULE, "breg_proposal", side_effect=reads), \
                unittest.mock.patch.object(MODULE, "breg_proposal_transition") as transition:
            with self.assertRaisesRegex(Error, "submitted Proposal is not blocked by the package change"):
                MODULE.finish_breg_proposals("http://fixture", {}, opened, action_changed=False,
                                             submission_retired=True)
            transition.assert_not_called()

    def test_invalid_action_revisions_stop_recovery_before_any_write(self) -> None:
        for location, invalid in (
            ("draft", "sha256:" + "A" * 64),
            ("submitted", "sha256:" + "f" * 63),
            ("submitted", 42),
            ("submitted", self.CHANGED_REVISION),
            ("carried", "new"),
            ("carried", "sha256:" + "f" * 64 + "\n"),
            ("carried", 42),
            ("frozen", "sha256:" + "g" * 64),
        ):
            opened = self.open_proposal_documents()
            draft, submitted = opened["draft"], opened["submitted"]
            carried = {**draft, "actionRevision": self.CHANGED_REVISION}
            frozen = {**submitted, "blockedReason": "package-changed"}
            documents = {**opened, "carried": carried, "frozen": frozen}
            documents[location]["actionRevision"] = invalid
            reads = [(carried, "etag"), (frozen, "etag")]
            with self.subTest(location=location, invalid=invalid), \
                    unittest.mock.patch.object(MODULE, "breg_proposal", side_effect=reads), \
                    unittest.mock.patch.object(MODULE, "breg_proposal_transition") as transition:
                with self.assertRaisesRegex(Error, "actionRevision"):
                    MODULE.finish_breg_proposals("http://fixture", {}, opened, action_changed=True,
                                                 submission_retired=False)
                transition.assert_not_called()

    def test_same_compiler_rejects_a_draft_submitted_under_the_predecessor_revision(self) -> None:
        with self.mocked_breg_rehearsal(workspace_version="0.61.0", from_version="0.61.0",
                                        candidate_version="0.61.0-dev",
                                        final_draft_revision=self.ORIGINAL_REVISION) as run:
            self.assertEqual(run["status"], 1)
            self.assertIn("retained actionRevision", run["stderr"])
            self.assertNotIn("breg", run["document"])

    def test_v060_to_v061_rebases_the_blocked_submission_and_edits_the_draft(self) -> None:
        with self.mocked_breg_rehearsal(workspace_version="0.61.0", from_version="0.60.0",
                                        candidate_version="0.61.0-dev", audit_after=53) as run:
            self.assertEqual(run["status"], 0, run["stderr"])
            breg = run["document"]["breg"]
            self.assertTrue(breg["releaseOnly"])
            self.assertEqual(run["models"]["from"], run["models"]["to"])
            self.assertEqual(breg["modelChanges"], 1)
            self.assertEqual(breg["openProposalsRetained"], 1)
            self.assertEqual(breg["openProposalsBlocked"], 1)
            self.assertEqual(breg["retiredProposalsRefused"], 1)
            self.assertEqual(breg["retiredProposalsRebased"], 1)
            self.assertEqual(breg["proposalsAppliedAfterUpgrade"], 1)
            self.assertEqual(breg["draftProposalsSubmittedAfterUpgrade"], 1)
            self.assertEqual(len(run["proposal_calls"]), 20)
            self.assertEqual([path for method, path in run["proposal_calls"] if method == "POST"],
                             ["submitted/apply", "submitted/rebase", "submitted/submit", "submitted/apply",
                              "draft/edit", "draft/submit"])

    def test_same_compiler_carries_the_draft_and_cancels_only_the_blocked_submission(self) -> None:
        versions = {"from_version": "0.63.0", "candidate_version": "0.63.0-dev", "workspace_version": "0.63.0"}
        # Five predecessor records plus two audit entries for each of 15 requests.
        with self.mocked_breg_rehearsal(**versions, audit_after=37) as run:
            self.assertEqual(run["status"], 0, run["stderr"])
            breg = run["document"]["breg"]
            self.assertFalse(breg["releaseOnly"])
            self.assertIn(("proposals", "finish", True), run["events"])
            self.assertEqual(breg["openProposalsRetained"], 1)
            self.assertEqual(breg["openProposalsBlocked"], 1)
            self.assertEqual(breg["blockedProposalsCancelled"], 1)
            self.assertEqual(breg["draftProposalsSubmittedAfterUpgrade"], 1)
            self.assertTrue(breg["proposalActionRevisionChanged"])
            self.assertEqual(len(run["proposal_calls"]), 11)
            self.assertNotIn("proposalsAppliedAfterUpgrade", breg)
            self.assertEqual([path for method, path in run["proposal_calls"] if method == "POST"],
                             ["submitted/cancel", "draft/edit", "draft/submit"])
        with self.mocked_breg_rehearsal(**versions, audit_after=36) as run:
            self.assertEqual(run["status"], 1)
            self.assertIn("upgraded binaries write at least 32", run["stderr"])
            self.assertNotIn("breg", run["document"])

    def test_incompatible_submission_must_stay_blocked(self) -> None:
        failures = MODULE.breg_proposal_retention_failures
        before = {"id": "p", "state": "submitted", "submissionVersion": 1}
        blocked = {**before, "blockedReason": "package-changed"}
        self.assertEqual(failures("submitted", before, blocked, expect_package_block=True), [])
        self.assertEqual(failures("submitted", before, before, expect_package_block=True),
                         ["submitted Proposal is not blocked by the package change"])
        self.assertEqual(failures("submitted", before, {**blocked, "state": "applied"},
                                  expect_package_block=True),
                         ["submitted Proposal state changed from 'submitted' to 'applied'"])

    def test_applied_proposal_must_use_the_predecessor_submission(self) -> None:
        check = MODULE.check_breg_applied_proposal
        digest = "sha256:" + "c" * 64
        before = {"state": "submitted", "submissionVersion": 1, "effectDigest": digest}
        link = {"recordType": "contact", "recordId": "contact-9", "revision": 1}
        applied = {"state": "applied", "application": {
            "applicationId": "a", "submissionVersion": 1, "effectDigest": digest, "resultLinks": [link]}}
        self.assertEqual(check(before, applied), "contact-9")
        application = applied["application"]
        for label, after, pattern in (
                ("not applied", {**applied, "state": "submitted"}, "expected applied"),
                ("no receipt", {"state": "applied"}, "expected applied"),
                ("version", {**applied, "application": {**application, "submissionVersion": 2}},
                 "submissionVersion 2"),
                ("digest", {**applied, "application": {**application, "effectDigest": "sha256:" + "d" * 64}},
                 "effectDigest"),
                ("no record", {**applied, "application": {**application, "resultLinks": []}},
                 "exactly one created contact")):
            with self.subTest(label), self.assertRaisesRegex(Error, pattern):
                check(before, after)

    def test_v060_rehearsal_fails_visibly_before_start_when_hook_privilege_check_fails(self) -> None:
        marker = "UNEXPECTED_VALUE"
        fn = MODULE.BREG_HOOK_RETENTION_FUNCTION
        cases = [
            (table, self.HOOK_PRIVILEGES_OK.replace(f"table|{table}|f", f"table|{table}|t"),
             None, f"breg_runtime still holds DELETE on {table}")
            for table in MODULE.BREG_HOOK_TABLES
        ] + [
            ("missing-execute", self.HOOK_PRIVILEGES_OK.replace(f"function|{fn}|t", f"function|{fn}|f"),
             None, f"breg_runtime lacks EXECUTE on {fn}"),
            ("missing-row", "\n".join(self.HOOK_PRIVILEGES_OK.splitlines()[:3]) + "\n",
             None, f"missing function privilege check result for {fn}"),
            ("unexpected-value", f"table|registry_internal.registry_outbox|{marker}\n",
             None, "unexpected boolean"),
            ("sql-error", None, Error("docker exec psql exited 1: function does not exist"),
             "function does not exist"),
        ]
        for label, sql_output, sql_error, expected_message in cases:
            with self.subTest(case=label), self.mocked_breg_rehearsal(
                sql_return_value=sql_output, sql_side_effect=sql_error,
            ) as run:
                self.assertEqual(run["status"], 1)
                self.assertIn(expected_message, run["stderr"])
                self.assertNotIn(marker, run["stderr"])
                self.assertNotIn("breg", run["document"])
                self.assertIn(("cli", "to", "apply"), run["events"])
                self.assertIn(("postgres.sql", "breg_rehearsal"), run["events"])
                self.assertNotIn(("service_start", "to", "breg", True), run["events"])
                run["postgres"].sql.assert_called_once_with("breg_rehearsal", MODULE.breg_hook_privilege_query())
                run["postgres"].remove.assert_called_once()

    PRINTED_PROVISION = {"statements": [
        {"step": "role.runtime", "sql": "CREATE ROLE login"},
        {"step": "role.policy", "sql": "CREATE ROLE a"},
        {"step": "role.policy-grant", "sql": "GRANT a"},
        {"step": "schema.owned", "sql": "CREATE SCHEMA s"},
    ]}

    @staticmethod
    def missing_roles_refusal(code="apply.database.prerequisite-missing",
                              message="a required policy role is missing (role `r`)", returncode=2):
        return MODULE.subprocess.CompletedProcess(
            ["bregctl", "plan"], returncode, stderr="",
            stdout=json.dumps({"diagnostics": [{"code": code, "message": message}]}))

    def test_missing_policy_roles_must_be_refused_by_name(self) -> None:
        new = unittest.mock.Mock()
        new.run.return_value = self.missing_roles_refusal()
        MODULE.check_breg_missing_roles_refused(new, ["--package", "p"])
        new.run.assert_called_once_with("bregctl", "plan", "--package", "p", "--format", "json", check=False)
        for other in (self.missing_roles_refusal(returncode=0),
                      self.missing_roles_refusal(code="apply.migration.failed"),
                      self.missing_roles_refusal(message="administrator-installed PostGIS is required")):
            new.run.return_value = other
            with self.assertRaisesRegex(MODULE.RehearsalError, "without its policy roles"):
                MODULE.check_breg_missing_roles_refused(new, [])

    def test_administrator_runs_only_the_printed_policy_role_statements(self) -> None:
        self.assertEqual(MODULE.breg_policy_role_statements(self.PRINTED_PROVISION),
                         "CREATE ROLE a;\nGRANT a;")
        with self.assertRaisesRegex(MODULE.RehearsalError, "no policy role statements"):
            MODULE.breg_policy_role_statements({"statements": self.PRINTED_PROVISION["statements"][:1]})

    def test_role_scoped_first_release_and_release_only_plan_checks(self) -> None:
        self.assertEqual(MODULE.BREG_ROLE_SCOPED_FIRST_RELEASE, (0, 61, 0))
        self.assertFalse(MODULE.breg_requires_role_scoped_policies("bregctl 0.60.0-dev"))
        self.assertTrue(MODULE.breg_requires_role_scoped_policies("bregctl 0.61.0-dev"))
        self.assertTrue(MODULE.breg_requires_role_scoped_policies("bregctl 0.61.0"))
        self.assertTrue(MODULE.breg_crosses_to_role_scoped("bregctl 0.60.0", "bregctl 0.61.0-dev"))
        self.assertFalse(MODULE.breg_crosses_to_role_scoped("bregctl 0.61.0", "bregctl 0.61.1-dev"))
        self.assertFalse(MODULE.breg_crosses_to_role_scoped("bregctl 0.59.0", "bregctl 0.60.0-dev"))
        check = MODULE.check_breg_release_only_plan
        # Within role-scoped releases, a release-only successor permits DDL statements
        # while still refusing any unexpected model change.
        check("bregctl 0.61.0", "bregctl 0.62.0-dev", [], 12)
        with self.assertRaisesRegex(Error, "changed the registry model"):
            check("bregctl 0.61.0", "bregctl 0.62.0-dev",
                  [breg_change("field-added-optional", "field", "contact", "notes")], 12)
        # Crossing from v0.60.0 into role-scoped v0.61.0+ requires the exact row-boundary index.
        row_boundary = breg_change("index-added", "index", "contact", "row-boundary:jurisdiction")
        check("bregctl 0.60.0", "bregctl 0.61.0-dev", [row_boundary], 15)

    def test_role_isolation_query_and_check_refuse_visible_rows_and_bad_identifiers(self) -> None:
        query = MODULE.breg_role_isolation_query("breg_e_contact_67133dce65a54144")
        self.assertIn("SET LOCAL ROLE breg_runtime", query)
        self.assertIn('registry_data."breg_e_contact_67133dce65a54144"', query)
        self.assertNotIn("SET ROLE breg_runtime", query)
        with self.assertRaisesRegex(Error, "invalid.*table identifier"):
            MODULE.breg_role_isolation_query("contact; DROP TABLE x")
        MODULE.check_breg_role_isolation("0\n")
        MODULE.check_breg_role_isolation("0")
        for bad in ("", "1\n", "42\n", "unexpected\n"):
            with self.subTest(bad=bad), self.assertRaisesRegex(Error, "zero rows|role isolation"):
                MODULE.check_breg_role_isolation(bad)

    def test_prepare_breg_auto_carried_and_blocked_project_helpers(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source"
            shutil.copytree(MODULE.BREG_EXAMPLE, source)
            model = MODULE.load_yaml(source / "registry.yaml")
            MODULE.prepare_breg_proposal_action(model)
            MODULE.prepare_breg_auto_proposal_action(model)
            MODULE.prepare_breg_auto_proposal_action(model)
            self.assertEqual(model["actions"]["register-contact"]["execution"]["proposal"]["application"],
                             {"mode": "manual"})
            auto_action = model["actions"][MODULE.BREG_AUTO_PROPOSAL_ACTION]
            self.assertEqual(auto_action["execution"]["proposal"]["application"], {"mode": "automatic"})
            self.assertEqual(auto_action["execution"]["proposal"]["review"], {"type": "none"})
            editor_actions = {g["action"] for g in model["accessProfiles"]["directory-editor"]["permissions"]["actions"]}
            editor_proposals = {g["action"] for g in model["accessProfiles"]["directory-editor"]["permissions"]["proposals"]}
            self.assertIn(MODULE.BREG_AUTO_PROPOSAL_ACTION, editor_actions)
            self.assertIn(MODULE.BREG_AUTO_PROPOSAL_ACTION, editor_proposals)
            MODULE.dump_yaml(source / "registry.yaml", model)

            carried = root / "carried"
            MODULE.prepare_breg_carried_action_project(source, carried)
            carried_model = MODULE.load_yaml(carried / "registry.yaml")
            carried_inputs = [i["id"] for i in carried_model["actions"]["register-contact"]["inputs"]]
            self.assertIn("note", carried_inputs)
            carried_note = next(i for i in carried_model["actions"]["register-contact"]["inputs"] if i["id"] == "note")
            self.assertFalse(carried_note["required"])
            self.assertEqual(carried_model["recordTypes"]["contact"]["fields"],
                             model["recordTypes"]["contact"]["fields"])

            # Between identical releases the successor already carries the added field.
            self.assertFalse(MODULE.prepare_breg_successor(carried, "bregctl 0.61.0", "bregctl 0.61.0-dev"))
            carried_model = MODULE.load_yaml(carried / "registry.yaml")
            blocked = root / "blocked"
            MODULE.prepare_breg_blocked_action_project(carried, blocked)
            blocked_model = MODULE.load_yaml(blocked / "registry.yaml")
            added = [field for field in blocked_model["recordTypes"]["contact"]["fields"]
                     if field not in carried_model["recordTypes"]["contact"]["fields"]]
            self.assertEqual([field["id"] for field in added], ["remarks"])
            self.assertEqual(added[0].get("allowedWhen"),
                             {"field": "number", "equals": "SEQ-0001"})

    def test_predecessor_policy_roles_follow_the_predecessor_release(self) -> None:
        for from_version, role_scoped in (("0.60.0", False), ("0.61.0", True)):
            with self.subTest(from_version=from_version), self.mocked_breg_rehearsal(
                    workspace_version="0.61.0", candidate_version="0.61.0-dev",
                    from_version=from_version) as run:
                work = run["work"] / "breg"
                provisions = [call.args[3:] for call in run["cli"].call_args_list
                              if call.args[0].label == "from" and call.args[2] == "provision"]
                self.assertEqual(len(provisions), 2, run["stderr"])
                schema_test, live = provisions
                self.assertEqual(str(work / "predecessor-project") in schema_test, role_scoped)
                self.assertEqual(live[-2:] == ("--package", str(work / "baseline" / "package")), role_scoped)

    def test_candidate_serves_the_untouched_predecessor_package_before_a_successor_exists(self) -> None:
        self.assertEqual(MODULE.BREG_UNTOUCHED_PACKAGE_FIRST_PREDECESSOR, (0, 63, 0))
        for from_version, candidate, serves in (
                ("0.60.0", "0.61.0", False), ("0.62.0", "0.63.0", False), ("0.63.0", "0.64.0", True)):
            with self.subTest(from_version=from_version), self.mocked_breg_rehearsal(
                    workspace_version=candidate, candidate_version=f"{candidate}-dev",
                    from_version=from_version) as run:
                self.assertEqual(run["status"], 0, run["stderr"])
                breg = run["document"]["breg"]
                events = run["events"]
                doctor = ("cli", "to", "doctor")
                self.assertEqual(breg.get("untouchedPackageServed", False), serves)
                self.assertEqual("untouchedPackageSeconds" in breg, serves)
                skipped = None if serves else "the predecessor is before v0.63.0"
                self.assertEqual(breg.get("untouchedPackageSkipped"), skipped)
                self.assertEqual(
                    f"breg: candidate not started on the untouched predecessor package: {skipped}\n"
                    in run["stdout"], not serves)
                self.assertEqual(doctor in events, serves)
                if serves:
                    start = events.index(("service_start", "to", "breg", True))
                    self.assertEqual(events[start + 1:start + 4],
                                     [("http", "GET", "contact-1"), ("service_stop", "to", "breg"), doctor])
                    self.assertLess(start, events.index(("cli_json", "to", "package")))
                    checked = [call.args for call in run["cli"].call_args_list
                               if call.args[2] == "doctor"]
                    self.assertEqual(
                        [args[3:] for args in checked],
                        [("--runtime-config", str(run["work"] / "breg" / "runtime-from.yaml"))])

    def test_the_answers_are_compared_from_the_floor_on_between_two_releases(self) -> None:
        for from_version, candidate, expected in (
                ("0.62.0", "0.63.0", "not compared: the predecessor is before v0.63.0"),
                ("0.63.0", "0.63.0", "not compared: both sides are v0.63.0"),
                ("0.63.0", "0.63.1", "passed"), ("0.63.0", "0.64.0", "passed")):
            with self.subTest(from_version=from_version, candidate=candidate), self.mocked_breg_rehearsal(
                    workspace_version=candidate, candidate_version=f"{candidate}-dev",
                    from_version=from_version) as run:
                self.assertEqual(run["status"], 0, run["stderr"])
                self.assertEqual(run["document"]["legs"], {"breg": "passed", "breg-answers": expected})
                self.assertIn(f"breg-answers: {expected}\n", run["stdout"])
                self.assertEqual("answers" in run["document"]["breg"], expected == "passed")

    def test_other_answers_fail_the_comparison_and_not_the_upgrade_before_it(self) -> None:
        with self.mocked_breg_rehearsal(
                workspace_version="0.64.0", candidate_version="0.64.0-dev", from_version="0.63.0",
                answers=Error("other answers")) as run:
            self.assertEqual(run["status"], 1)
            self.assertEqual(run["document"]["legs"], {"breg": "passed", "breg-answers": "failed"})

    def test_v061_role_scoped_rehearsal_provisions_before_apply_and_covers_all_proposal_modes(self) -> None:
        contact_table = "breg_e_contact_67133dce65a54144"
        predecessor_digest = "sha256:" + "a" * 64
        successor_digest = "sha256:" + "b" * 64
        carried_digest = "sha256:" + "c" * 64
        blocked_digest = "sha256:" + "d" * 64
        row_boundary = breg_change("index-added", "index", "contact", "row-boundary:jurisdiction")
        events: list[tuple[Any, ...]] = []
        cli_calls: list[tuple[str, str, tuple[str, ...]]] = []
        proposals: dict[str, dict[str, Any]] = {}
        auto_polls = {"count": 0}
        models: dict[str, Any] = {}
        records: dict[str, dict[str, Any]] = {}
        counters: dict[str, int] = {}
        next_proposal = {"n": 0}

        def binaries(side, expected_version, names):
            version = "0.60.0" if side.label == "from" else "0.61.0-dev"
            return {name: f"{name} {version}" for name in names}

        def write_pkg(output: Path, from_digest: str, digest: str, changes: list[dict[str, Any]]):
            output.mkdir(parents=True, exist_ok=True)
            dump_json(output / "package.json", {"manifest": {"migrationPlan": {
                "fromPackageDigest": from_digest, "changes": changes,
                "statements": [{}] * max(1, len(changes)),
            }}})
            inv = output / "inventories"
            inv.mkdir(parents=True, exist_ok=True)
            dump_json(inv / "physical-names.json", {"entities": {"contact": {"table": contact_table}}})
            return {"packageDigest": digest}

        package_seq = {"n": 0}

        def bregctl_json(side, binary, command, *args):
            events.append(("cli_json", side.label, command))
            if command == "package":
                package_seq["n"] += 1
                output = Path(args[args.index("--output") + 1]) / "package"
                model = MODULE.load_yaml(Path(args[0]) / "registry.yaml")
                if package_seq["n"] == 1:
                    models["from"] = model
                    return write_pkg(output, predecessor_digest, predecessor_digest, [])
                if package_seq["n"] == 2:
                    models["to"] = model
                    return write_pkg(output, predecessor_digest, successor_digest, [row_boundary])
                if package_seq["n"] == 3:
                    return write_pkg(output, successor_digest, carried_digest,
                                     [breg_change("action-changed", "action", "register-contact", "register-contact")])
                return write_pkg(output, carried_digest, blocked_digest,
                                 [breg_change("field-added-optional", "field", "contact", "notes")])
            if command == "plan":
                target_digest = args[args.index("--expected-digest") + 1]
                active = {
                    successor_digest: predecessor_digest,
                    carried_digest: successor_digest,
                    blocked_digest: carried_digest,
                }[target_digest]
                return {"activePackageDigest": active, "packageDigest": target_digest,
                        "activation": "successor", "pending": True}
            if command == "provision":
                self.assertIn("--print-sql", args)
                return self.PRINTED_PROVISION
            # status
            return {"activePackageDigest": successor_digest, "maintenanceStatus": "ready"}

        def bregctl(side, binary, command, *args, **kwargs):
            cli_calls.append((side.label, command, args))
            events.append(("cli", side.label, command, "--package" in args))
            if command == "plan":
                return self.missing_roles_refusal()
            return MODULE.subprocess.CompletedProcess([binary, command], 0, stdout="", stderr="")

        def serve(side, name, _args, _log, ready_url):
            events.append(("service_start", side.label, name))
            handle = unittest.mock.Mock()
            handle.stop.side_effect = lambda: events.append(("service_stop", side.label, name))
            return handle

        def http(method, url, *, headers, body=None):
            if url.endswith(f"/v1/actions/{MODULE.BREG_AUTO_PROPOSAL_ACTION}/proposals"):
                pid = "auto-1"
                proposals[pid] = {
                    "id": pid, "state": "draft", "actionRevision": self.ORIGINAL_REVISION,
                    "submissionVersion": 0, "input": body["input"],
                }
                return 201, {}, dict(proposals[pid])
            if url.endswith(f"/v1/actions/{MODULE.BREG_PROPOSAL_ACTION}/proposals"):
                next_proposal["n"] += 1
                pid = f"prop-{next_proposal['n']}"
                proposals[pid] = {
                    "id": pid, "state": "draft", "actionRevision": self.ORIGINAL_REVISION,
                    "submissionVersion": 0, "input": body["input"],
                }
                return 201, {}, dict(proposals[pid])
            if "/v1/proposals/" in url:
                path = url.split("/v1/proposals/")[1]
                pid, _, op = path.partition("/")
                current = proposals[pid]
                if method == "GET":
                    if pid == "auto-1" and current["state"] == "submitted":
                        auto_polls["count"] += 1
                        current.update(state="applied", application={
                            "submissionVersion": 1, "effectDigest": current["effectDigest"],
                            "resultLinks": [{"recordType": "contact", "recordId": "auto-contact-1"}],
                        })
                    return 200, {"etag": "current"}, dict(current)
                if op == "edit":
                    current["input"] = body["input"]
                elif op == "rebase":
                    del current["blockedReason"]
                    current.update(state="draft", input=body["input"])
                elif op == "submit":
                    current.update(state="submitted", submissionVersion=current["submissionVersion"] + 1,
                                   effectDigest="sha256:" + "c" * 64,
                                   submittedActionRevision=current["actionRevision"])
                elif op == "apply" and pid == "submitted" and "blockedReason" in current:
                    # Only the predecessor froze this one.
                    return 410, {}, {"code": "proposal.evaluation-contract-retired"}
                elif op == "apply":
                    if "blockedReason" in current:
                        return 412, {}, {"code": "precondition.failed"}
                    current.update(state="applied", application={
                        **body, "resultLinks": [{"recordType": "contact", "recordId": f"applied-{pid}"}],
                    })
                elif op == "cancel":
                    current["state"] = "cancelled"
                return 200, {}, dict(current)
            if "/v1/records/contacts/applied-" in url or url.endswith("/v1/records/contacts/auto-contact-1"):
                return 200, {}, {"data": {"domainData": {
                    "name": "Proposal submitted", "email": "proposal-submitted@example.test",
                    "jurisdiction": MODULE.BREG_PROPOSAL_JURISDICTION,
                }}}
            if method == "GET":
                rid = urlsplit(url).path.rsplit("/", 1)[-1]
                return 200, {}, {"data": records[rid]}
            domain = {**body["data"], "code": "REF-FIXTURE1"}
            j = domain["jurisdiction"]
            counters[j] = counters.get(j, 0) + 1
            domain["number"] = f"SEQ-{counters[j]:04d}"
            rid = f"contact-{len(records) + 1}"
            rec = {"recordId": rid, "revisionId": "rev-1", "domainData": domain}
            records[rid] = rec
            return 201, {}, {"data": rec}

        def sql(database, statements):
            if statements == "CREATE ROLE a;\nGRANT a;":
                events.append(("administrator creates the policy roles", database))
                return ""
            events.append(("postgres.sql", database, "SET LOCAL ROLE" in statements))
            if "SET LOCAL ROLE breg_runtime" in statements:
                return "0\n"
            return self.HOOK_PRIVILEGES_OK

        opened = self.open_proposal_documents()
        proposals.update({k: dict(v) for k, v in opened.items()})
        # The activation blocks the submission the predecessor froze.
        proposals["submitted"].update(submittedActionRevision=self.ORIGINAL_REVISION,
                                      blockedReason="package-changed",
                                      firstSubmittedAt=self.FIRST_SUBMITTED)

        # Intercept activation of carried/blocked successors to update proposal states as BReg would.
        orig_bregctl = bregctl

        def bregctl_with_transitions(side, binary, command, *args, **kwargs):
            result = orig_bregctl(side, binary, command, *args, **kwargs)
            if side.label == "to" and command == "apply":
                digest = args[args.index("--expected-digest") + 1]
                if digest == carried_digest:
                    for p in proposals.values():
                        if p.get("state") == "submitted":
                            p["actionRevision"] = self.CHANGED_REVISION
                elif digest == blocked_digest:
                    for p in proposals.values():
                        if p.get("state") == "submitted":
                            p["blockedReason"] = "package-changed"
            return result

        row_snapshots = iter(({"public.contact": 3}, {"public.contact": 3}))
        audit_counts = iter((5, 200))
        patch = unittest.mock.patch.object
        stderr = io.StringIO()
        with tempfile.TemporaryDirectory() as temporary, \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(stderr), \
                patch(MODULE, "workspace_version", return_value="0.61.0"), \
                patch(MODULE, "FORWARD_PATH_FLOOR", MODULE.parse_version("0.60.0")), \
                patch(MODULE, "released_versions", return_value=["0.60.0"]), \
                patch(MODULE, "published_tags", return_value=["v0.60.0"]), \
                patch(MODULE, "fetch_release"), patch(MODULE, "check_binaries", side_effect=binaries), \
                patch(MODULE, "Keys") as keys, patch(MODULE, "Postgres") as postgres, \
                patch(MODULE, "Service", side_effect=serve), patch(MODULE, "http", side_effect=http), \
                patch(MODULE, "open_breg_proposals", return_value=opened), \
                patch(MODULE, "audit_record_count", side_effect=lambda *_: next(audit_counts)), \
                patch(MODULE.Side, "run", autospec=True, side_effect=bregctl_with_transitions), \
                patch(MODULE.Side, "run_json", autospec=True, side_effect=bregctl_json):
            root = Path(temporary).resolve()
            report = root / "report.json"
            keys.return_value.ed25519_jwk.return_value = {}
            keys.return_value.mint.side_effect = lambda _alg, _kid, claims, **_: claims["jurisdiction"]
            postgres.return_value.ca_file.read_bytes.return_value = b"fixture CA"
            postgres.return_value.admin_url.return_value = "synthetic admin URL"
            postgres.return_value.url.return_value = "synthetic database URL"
            postgres.return_value.sql.side_effect = sql
            postgres.return_value.row_counts.side_effect = lambda _: next(row_snapshots)
            status = MODULE.main([
                "--product", "breg", "--platform", "linux-amd64",
                "--to-bin-dir", str(root / "bin"), "--work-dir", str(root / "work"), "--report", str(report),
            ])
            self.assertEqual(status, 0, stderr.getvalue())
            # 1. plan refuses the database without its roles, then the administrator runs the
            # printed statements before the predecessor check and the successor apply.
            refused_plan = events.index(("cli", "to", "plan", True))
            printed = events.index(("cli_json", "to", "provision"), refused_plan)
            created_roles = events.index(
                ("administrator creates the policy roles", "breg_rehearsal"), printed)
            successor_apply = events.index(("cli", "to", "apply", True))
            self.assertLess(created_roles, successor_apply)
            # 2. old breg still serves the legacy activation after candidate provision and before apply.
            predecessor_after_provision = events.index(("service_start", "from", "breg"), created_roles)
            self.assertLess(predecessor_after_provision, successor_apply)
            # 3. Both hook privilege and role isolation SQL checks ran after apply.
            self.assertTrue(any(e[0] == "postgres.sql" and e[2] is False for e in events), events)
            self.assertTrue(any(e[0] == "postgres.sql" and e[2] is True for e in events), events)
            # 4. Report captures all role-scoped checks.
            breg = MODULE.load_yaml(report)["breg"]
            self.assertTrue(breg["roleScopedPoliciesVerified"])
            self.assertTrue(breg["roleIsolationVerified"])
            self.assertTrue(breg["predecessorServedAfterProvision"])
            self.assertTrue(breg["automaticProposalApplied"])
            self.assertTrue(breg["carriedProposalApplied"])
            self.assertTrue(breg["blockedProposalApplyRefused"])
            # The later successors take the other documented path, `provision` as administrator.
            self.assertIn(("cli", "to", "provision", True), events[successor_apply:])
            # 5. The submission v0.60.0 froze is blocked, and Rebase brings it to Apply.
            self.assertEqual(breg["retiredProposalsRefused"], 1)
            self.assertEqual(breg["retiredProposalsRebased"], 1)
            self.assertEqual(breg["proposalsAppliedAfterUpgrade"], 1)



class BregAnswersTest(unittest.TestCase):
    """What the comparison of BReg's answers reports, and what it accepts by name."""

    ANSWERS = MODULE.breg_answers
    KNOWN = "00000000-0000-4000-8000-00000000000a"
    TABLE = "registry_data.breg_e_contact_1"
    REVISIONS = "registry_internal.registry_revisions"

    def recorded(self, point: str) -> list[dict[str, Any]]:
        """A list read, a refused read and an Action, as one point answers them."""
        digit = {"A": "1", "B": "2", "C": "3"}[point]
        made, event = (f"{digit * 8}-0000-4000-8000-{kind * 12}" for kind in ("1", "2"))
        activation = {"A": "a", "B": "a", "C": "c"}[point]
        package, revision = f"{activation * 8}-0000-4000-8000-000000000000", "sha256:" + activation * 64
        written = f"2026-01-0{digit}T00:00:00.000001+00:00"

        def answer(status: int, body: dict[str, Any], **headers: str) -> dict[str, Any]:
            return {"status": status, "body": body, "headers": {
                "traceparent": f"00-{digit * 32}-{digit * 16}-01", "cache-control": "no-store", **headers}}

        return copy.deepcopy([
            {"id": "clerk-lists", "profile": "clerk", "call": {"url": "/v1/records/contacts"}, "answer": answer(200, {
                "items": [{"recordId": self.KNOWN, "revisionId": "1",
                           "domainData": {"name": "Ada", "born": "1990-01-01T00:00:00Z"}},
                          {"recordId": self.KNOWN[:-1] + "b", "revisionId": "1",
                           "domainData": {"name": "Bo", "born": "1991-01-01T00:00:00Z"}}]})},
            {"id": "guest-reads", "profile": "guest", "call": {"url": f"/v1/records/contacts/{self.KNOWN}"},
             "answer": answer(403, {"status": 403, "code": "access.denied", "traceId": digit * 32})},
            {"id": "clerk-changes", "profile": "clerk", "call": {"url": "/v1/actions/change", "body": {}},
             "answer": answer(200, {"applicationId": made, "results": {"contact": {"recordId": made}}},
                              etag=f'"breg-hmac-sha256:{digit * 64}"'),
             "stored": {
                 self.TABLE: [{"record_id": made, "breg_f_contact_code_1": f"REF-{digit * 8}",
                               "breg_f_contact_note_1": "confidential", "updated_at": written,
                               "active_package_revision": package}],
                 self.REVISIONS: [{"record_id": made, "operation_id": "change", "created_at": written,
                                   "snapshot": {"note": "confidential"}, "package_revision": package}],
                 "registry_internal.registry_idempotency": [
                     {"idempotency_key": "clerk-changes", "response_body": {"applicationId": made}}]},
             "lost": {},
             "sent": [{"event_id": event, "event_type": "contact.patched", "payload": {
                 "id": event, "time": written, "data": {
                     "recordId": made, "packageRevision": revision, "values": {"note": "confidential"}}}}]},
        ])

    def compare(self, after: list[dict[str, Any]], point: str = "B") -> Any:
        return self.ANSWERS.compare(
            self.recorded("A"), after, point, {self.KNOWN, self.KNOWN[:-1] + "b"})

    def assert_reported(self, change: Any, expected: str, point: str = "B") -> None:
        after = self.recorded(point)
        change(after)
        self.assertEqual([str(difference) for difference in self.compare(after, point).differences], [expected])

    def test_two_points_that_only_differ_by_name_are_equal(self) -> None:
        for point in ("B", "C"):
            with self.subTest(point):
                compared = self.compare(self.recorded(point), point)
                self.assertEqual(compared.differences, [])
                self.assertEqual(compared.expected["trace of the request"], 4)
                self.assertEqual(compared.expected["random part of a generated code"], 1)
                self.assertEqual(compared.expected["revision of the activation"], 3 if point == "C" else 0)

    def test_reports_every_change_of_an_answer(self) -> None:
        def items(after: list[dict[str, Any]]) -> list[dict[str, Any]]:
            return after[0]["answer"]["body"]["items"]

        def refuse(after: list[dict[str, Any]]) -> None:
            after[0]["answer"]["status"] = 403

        cases = {
            "field value": (lambda after: items(after)[1]["domainData"].update(name="Bob"),
                            "clerk-lists as clerk: /answer/body/items/1/domainData/name has another value"),
            "type": (lambda after: items(after)[1].update(revisionId=1),
                     "clerk-lists as clerk: /answer/body/items/1/revisionId has another value"),
            "new member": (lambda after: items(after)[0].update(kind="person"),
                           "clerk-lists as clerk: /answer/body/items/0/kind is new"),
            "new header": (lambda after: after[0]["answer"]["headers"].update(age="1"),
                           "clerk-lists as clerk: /answer/headers/age is new"),
            "missing member": (lambda after: items(after)[0].pop("revisionId"),
                               "clerk-lists as clerk: /answer/body/items/0/revisionId is missing"),
            "status": (refuse, "clerk-lists as clerk: /answer/status was 200, is 403"),
            "missing row": (lambda after: items(after).pop(),
                            "clerk-lists as clerk: /answer/body/items has 1 entries, had 2"),
            "refusal code": (lambda after: after[1]["answer"]["body"].update(code="record.not_found"),
                             "guest-reads as guest: /answer/body/code was access.denied, is record.not_found"),
        }
        for name, (change, expected) in cases.items():
            for point in ("B", "C"):
                with self.subTest(name, point=point):
                    self.assert_reported(change, expected, point)

    def test_reports_an_action_that_stores_another_value(self) -> None:
        self.assert_reported(
            lambda after: after[2]["stored"][self.TABLE][0].update(breg_f_contact_note_1="other"),
            f"clerk-changes as clerk: /stored/{self.TABLE}/0/breg_f_contact_note_1 has another value")

    def test_reports_an_action_that_only_sends_another_event(self) -> None:
        self.assert_reported(
            lambda after: after[2]["sent"][0]["payload"]["data"]["values"].update(note="other"),
            "clerk-changes as clerk: /sent/0/payload/data/values/note has another value")
        self.assert_reported(lambda after: after[2]["sent"].clear(),
                             "clerk-changes as clerk: /sent has 0 entries, had 1")

    def test_reports_an_action_that_only_writes_another_history_entry(self) -> None:
        self.assert_reported(
            lambda after: after[2]["stored"][self.REVISIONS][0]["snapshot"].update(note="other"),
            f"clerk-changes as clerk: /stored/{self.REVISIONS}/0/snapshot/note has another value")
        self.assert_reported(
            lambda after: after[2]["stored"].pop(self.REVISIONS),
            f"clerk-changes as clerk: /stored/{self.REVISIONS} is missing")

    def test_reports_a_row_that_is_gone_at_one_point_only(self) -> None:
        gone = {self.TABLE: [f'["{self.KNOWN}"]']}
        self.assert_reported(lambda after: after[2].update(lost=gone),
                             f"clerk-changes as clerk: /lost/{self.TABLE} is new")
        # A request that removes a row at both points, and one that removes one more.
        before, after = self.recorded("A"), self.recorded("B")
        for recorded in (before, after):
            recorded[2]["lost"] = copy.deepcopy(gone)
        shared = {self.KNOWN, self.KNOWN[:-1] + "b"}
        self.assertEqual(self.ANSWERS.compare(before, after, "B", shared).differences, [])
        after[2]["lost"][self.TABLE].append(f'["{self.KNOWN[:-1]}b"]')
        self.assertEqual([str(difference) for difference in self.ANSWERS.compare(before, after, "B", shared).differences],
                         [f"clerk-changes as clerk: /lost/{self.TABLE} has 2 entries, had 1"])

    def test_accepts_a_named_difference_only_at_its_place_form_and_point(self) -> None:
        # A time is expected in `updated_at`, not in a field of the project.
        self.assert_reported(
            lambda after: after[0]["answer"]["body"]["items"][0]["domainData"].update(born="1990-01-02T00:00:00Z"),
            "clerk-lists as clerk: /answer/body/items/0/domainData/born has another value")
        self.assert_reported(
            lambda after: after[2]["stored"][self.TABLE][0].update(updated_at="yesterday"),
            f"clerk-changes as clerk: /stored/{self.TABLE}/0/updated_at has another value")
        self.assert_reported(
            lambda after: after[2]["stored"][self.TABLE][0].update(breg_f_contact_code_1="REF-22"),
            f"clerk-changes as clerk: /stored/{self.TABLE}/0/breg_f_contact_code_1 has another value")
        # Serving the untouched package gives no other activation.
        self.assert_reported(
            lambda after: after[2]["stored"][self.TABLE][0].update(
                active_package_revision="cccccccc-0000-4000-8000-000000000000"),
            f"clerk-changes as clerk: /stored/{self.TABLE}/0/active_package_revision has another value")
        # A version may differ only where the request shows what its point wrote.
        after = self.recorded("B")
        before = self.recorded("A")
        for digit, recorded in (("1", before), ("2", after)):
            recorded[0]["answer"]["headers"]["etag"] = f'"breg-hmac-sha256:{digit * 64}"'
        compared = self.ANSWERS.compare(before, after, "B", {self.KNOWN, self.KNOWN[:-1] + "b"})
        self.assertEqual([difference.member for difference in compared.differences], ["/answer/headers/etag"])
        # A request can name what its point wrote without the answer repeating it.
        for digit, recorded in (("1", before), ("2", after)):
            recorded[0]["call"]["body"] = {"input": {"contactId": f"{digit * 8}-0000-4000-8000-{'1' * 12}"}}
        compared = self.ANSWERS.compare(before, after, "B", {self.KNOWN, self.KNOWN[:-1] + "b"})
        self.assertEqual(compared.differences, [])

    def test_an_identifier_stands_wherever_its_counterpart_stands(self) -> None:
        # Another Record than the one the request changed.
        other = "99999999-0000-4000-8000-000000000000"
        self.assert_reported(
            lambda after: after[2]["sent"][0]["payload"]["data"].update(recordId=other),
            "clerk-changes as clerk: /sent/0/payload/data/recordId has another value")
        # A Record that both points already had.
        self.assert_reported(
            lambda after: after[0]["answer"]["body"]["items"][0].update(recordId=other),
            "clerk-lists as clerk: /answer/body/items/0/recordId has another value")

    def test_a_reference_field_names_the_counterpart_of_the_same_record(self) -> None:
        def referring(point: str, target: str | None = None) -> list[dict[str, Any]]:
            recorded = self.recorded(point)
            row = recorded[2]["stored"][self.TABLE][0]
            row["breg_f_contact_parent_1"] = target or row["record_id"]
            return recorded

        shared = {self.KNOWN, self.KNOWN[:-1] + "b"}
        place = f"/stored/{self.TABLE}/0/breg_f_contact_parent_1"
        for target, reported in ((None, []), (self.KNOWN, [place])):
            with self.subTest(target=target):
                compared = self.ANSWERS.compare(referring("A"), referring("B", target), "B", shared)
                self.assertEqual([difference.member for difference in compared.differences], reported)

    def test_accepts_the_earlier_register_revisions_of_an_action_only_after_the_rebuild(self) -> None:
        def actions(point: str, **members: Any) -> list[dict[str, Any]]:
            recorded = self.recorded(point)
            recorded[0]["answer"]["body"] = {"actions": [{"id": "change", **members}]}
            return recorded

        earlier = [{"registryRevision": "sha256:" + "a" * 64, "revision": "sha256:" + "b" * 64}]
        shared = {self.KNOWN}
        for point, value, reported in (
                ("C", earlier, []), ("B", earlier, ["/answer/body/actions/0/continuesFrom"]),
                ("C", [{**earlier[0], "actor": "x"}], ["/answer/body/actions/0/continuesFrom"])):
            with self.subTest(point, value=value):
                compared = self.ANSWERS.compare(actions("A"), actions(point, continuesFrom=value), point, shared)
                self.assertEqual([difference.member for difference in compared.differences], reported)

    def test_a_report_repeats_no_value(self) -> None:
        after = self.recorded("B")
        after[2]["stored"][self.TABLE][0]["breg_f_contact_note_1"] = "other-confidential"
        after[2]["sent"][0]["payload"]["data"]["values"]["note"] = "other-confidential"
        after[0]["answer"]["body"]["items"][0]["domainData"] = "other-confidential"
        after[1]["answer"]["body"][self.KNOWN] = "other-confidential"
        reported = "\n".join(map(str, self.compare(after).differences))
        self.assertEqual(len(reported.splitlines()), 4)
        self.assertNotIn("confidential", reported)
        self.assertNotIn(self.KNOWN, reported)

    def conversation(self, answers: list[tuple[int, dict[str, str], Any]],
                     export: Any = None) -> tuple[Any, list[dict[str, Any]]]:
        """A conversation with a program that gives these answers, and the calls it got."""
        calls: list[dict[str, Any]] = []

        def http(method: str, url: str, **members: Any) -> tuple[int, dict[str, str], Any]:
            calls.append({"method": method, "url": url, **members})
            return answers.pop(0)

        database = unittest.mock.Mock(changed=unittest.mock.Mock(side_effect=lambda: ({}, {}, [])))
        receiver = unittest.mock.Mock(complete=unittest.mock.Mock(side_effect=lambda captured: captured))
        return self.ANSWERS.Conversation(
            "http://breg", http, lambda caller: "token-of-" + caller["principal"], {"clerk": {}},
            database, receiver, unittest.mock.Mock(), export), calls

    def test_a_wrong_outcome_fails_without_the_answer_or_the_token(self) -> None:
        send = {"profile": "clerk", "method": "GET", "path": "/v1/records/contacts/1"}
        for outcome, status, body, expected in (
                ("refused", 200, {"note": "confidential"},
                 "clerk-reads as clerk: expected refused, got status 200"),
                ("allowed", 403, {"code": "access.denied", "detail": "confidential"},
                 "clerk-reads as clerk: expected allowed, got status 403 access.denied"),
                ("refused", 500, {"detail": "confidential"},
                 "clerk-reads as clerk: the refusal with status 500 has no code")):
            with self.subTest(outcome, status=status):
                conversation, _ = self.conversation([(status, {}, body)])
                with self.assertRaises(self.ANSWERS.AnswersError) as raised:
                    conversation.send({"id": "clerk-reads", "outcome": outcome, "send": send})
                self.assertEqual(str(raised.exception), expected)

    def test_a_write_from_before_the_upgrade_is_repeated_as_it_was(self) -> None:
        etag = '"breg-hmac-sha256:' + "1" * 64 + '"'
        conversation, calls = self.conversation([
            (200, {"etag": etag}, {}), (200, {}, {"id": "first"}), (200, {}, {"id": "first"})])
        request = {"id": "clerk-submits", "outcome": "allowed", "send": {
            "seed": True, "profile": "clerk", "method": "POST", "path": "/v1/proposals/1/submit",
            "ifMatch": "/v1/proposals/1", "body": {}, "keep": {"proposal": "/id"}}}
        recorded = conversation.send(request)
        self.assertEqual(recorded["call"], {
            "url": "http://breg/v1/proposals/1/submit?accessProfile=clerk", "body": {}})
        conversation.send(request)
        read, first, again = calls
        self.assertEqual(read["method"], "GET")
        self.assertEqual(first, again)
        self.assertEqual(first["headers"]["Idempotency-Key"], "clerk-submits")
        self.assertEqual(first["headers"]["If-Match"], etag)
        self.assertEqual(conversation.kept, {"proposal": "first"})

    def test_names_the_access_profile_unless_the_request_asks_for_the_default_one(self) -> None:
        send = {"profile": "clerk", "method": "GET", "path": "/v1/records/contacts"}
        for members, url in (
                ({}, "/v1/records/contacts?accessProfile=clerk"),
                ({"query": {"$top": "1"}}, "/v1/records/contacts?accessProfile=clerk&%24top=1"),
                ({"defaultProfile": True}, "/v1/records/contacts"),
                ({"defaultProfile": True, "query": {"$top": "1"}}, "/v1/records/contacts?%24top=1")):
            with self.subTest(url):
                conversation, calls = self.conversation([(200, {}, {})])
                conversation.send({"id": "clerk-lists", "outcome": "allowed", "send": {**send, **members}})
                self.assertEqual(calls[0]["url"], "http://breg" + url)
                self.assertEqual(calls[0]["headers"], {"Authorization": "Bearer token-of-synthetic-clerk"})

    def test_an_export_runs_the_command_of_the_operator_instead_of_the_call(self) -> None:
        send = {"profile": "clerk", "method": "GET", "path": "/v1/records/contacts",
                "export": {"recordType": "contact", "fields": ["name"]}}
        refusal = (403, {}, {"code": "data.export.binding.refused"})
        export = unittest.mock.Mock(return_value=refusal)
        conversation, calls = self.conversation([], export)
        recorded = conversation.send({"id": "clerk-exports", "outcome": "refused", "send": send})
        export.assert_called_once_with(send, "token-of-synthetic-clerk")
        self.assertEqual(calls, [])
        self.assertEqual(recorded["answer"], {"status": 403, "headers": {}, "body": refusal[2]})
        conversation, _ = self.conversation([], lambda *_: (200, {}, {"items": ["confidential"]}))
        with self.assertRaisesRegex(
                self.ANSWERS.AnswersError, "^clerk-exports as clerk: expected refused, got status 200$"):
            conversation.send({"id": "clerk-exports", "outcome": "refused", "send": send})

    def test_an_export_answers_with_its_records_or_with_the_code_of_its_refusal(self) -> None:
        send = {"profile": "clerk", "export": {"recordType": "contact", "fields": ["name", "code"]}}
        refusal = json.dumps({"diagnostics": [{"code": "data.export.binding.refused", "message": "refused"}]})
        side = unittest.mock.Mock(path=lambda name: f"/release/{name}", env=lambda: {})

        def run(command: list[str], **members: Any) -> subprocess.CompletedProcess[str]:
            commands.append(command)
            named = dict(itertools.pairwise(command))
            self.assertEqual(Path(named["--access-token-file"]).read_text(encoding="utf-8"), "secret-token")
            self.assertNotIn("secret-token", command)
            if not status:
                Path(named["--output"]).write_text('{"recordId": "1"}\n{"recordId": "2"}\n', encoding="utf-8")
            return subprocess.CompletedProcess(command, status, refusal if status else "{}", "")

        for status, expected in ((1, (403, {}, {"code": "data.export.binding.refused"})),
                                 (0, (200, {}, {"items": [{"recordId": "1"}, {"recordId": "2"}]}))):
            commands: list[list[str]] = []
            with (self.subTest(status=status), tempfile.TemporaryDirectory() as directory,
                  unittest.mock.patch.object(MODULE, "run", side_effect=run)):
                answers = object.__new__(MODULE.BregAnswers)
                answers.files = unittest.mock.Mock(work=Path(directory), origin="http://127.0.0.1:1")
                self.assertEqual(answers.export(side, Path("/package"), send, "secret-token"), expected)
                self.assertEqual(list(Path(directory).iterdir()), [])
                self.assertEqual(commands[0][:3], ["/release/bregctl", "data", "export"])
                self.assertEqual([value for name, value in itertools.pairwise(commands[0]) if name == "--field"],
                                 ["name", "code"])

    def test_what_a_request_withholds_stands_nowhere_in_its_answer_or_event(self) -> None:
        def problems(change: Any = lambda recorded: None, **members: str) -> list[str]:
            withheld = {"missing": "note", "shownBy": "clerk-reads", "entries": [], **members}
            requests = [{"id": "clerk-reads", "send": {"profile": "clerk"}},
                        {"id": "guest-changes", "send": {"profile": "guest"}, "withholds": [withheld]}]
            recorded = [
                {"answer": {"body": {"data": {"name": "Ada", "note": "confidential"}}}},
                {"answer": {"body": {"items": [{"name": "Ada", "kind": "noted"}]}},
                 "sent": [{"event_type": "note", "payload": {"data": {"values": {"name": "Ada"}}}}]}]
            change(recorded)
            return self.ANSWERS.withheld_problems(requests, recorded)

        def answer(recorded: list[dict[str, Any]]) -> dict[str, Any]:
            return recorded[1]["answer"]["body"]["items"][0]

        def values(recorded: list[dict[str, Any]]) -> dict[str, Any]:
            return recorded[1]["sent"][0]["payload"]["data"]["values"]

        event = {"in": "event"}
        cases = {
            "withheld": ({}, None, []),
            "a member": ({}, lambda recorded: answer(recorded).update(details={"note": None}),
                         ["guest-changes as guest: note stands in the answer"]),
            "a whole text": ({}, lambda recorded: answer(recorded).update(kinds=["note"]),
                             ["guest-changes as guest: note stands in the answer"]),
            "only the event": ({}, lambda recorded: values(recorded).update(note="x"), []),
            "withheld from the event": (event, None, []),
            "in the event": (event, lambda recorded: values(recorded).update(note="x"),
                             ["guest-changes as guest: note stands in an event"]),
            "no event": (event, lambda recorded: recorded[1]["sent"].clear(),
                         ["guest-changes as guest: withholds note from an event and causes none"]),
            "a misspelt name": ({"missing": "notes"}, None,
                                ["guest-changes as guest: clerk-reads does not show notes"]),
            "shown by an event": ({}, lambda recorded: recorded[0].update(
                answer={"body": {}}, sent=[{"payload": {"note": "x"}}]), []),
        }
        for name, (members, change, expected) in cases.items():
            with self.subTest(name):
                self.assertEqual(problems(change or (lambda recorded: None), **members), expected)

    def test_asks_again_when_midnight_passes_between_the_points(self) -> None:
        # Kiritimati is 14 hours ahead: its midnight is 10:00 in UTC.
        times = {
            "same day": (["2026-03-01T09:00:00", "2026-03-01T09:59:59"], ["2026-03-01"], False),
            "local midnight": (["2026-03-01T09:59:59", "2026-03-01T10:00:00", "2026-03-01T10:00:01",
                                "2026-03-01T10:01:00"], ["2026-03-01", "2026-03-02"], True),
            "midnight in UTC": (["2026-03-01T23:59:59", "2026-03-02T00:00:00", "2026-03-02T00:00:01",
                                 "2026-03-02T00:01:00"], ["2026-03-02", "2026-03-02"], False),
        }
        for name, (clock, asked, ahead) in times.items():
            with self.subTest(name):
                moments = iter(datetime.fromisoformat(f"{moment}+00:00") for moment in clock)
                days = []
                answer, day = self.ANSWERS.within_one_day(
                    "Pacific/Kiritimati", lambda day: days.append(day) or len(days), lambda: next(moments))
                self.assertEqual([day.kept()["today"] for day in days], asked)
                self.assertEqual((answer, day), (len(asked), days[-1]))
                self.assertEqual(day.report()["differsFromUtc"], ahead)
        self.assertEqual(day.kept(), {"yesterday": "2026-03-01", "today": "2026-03-02", "tomorrow": "2026-03-03"})

    def test_refuses_a_request_file_it_cannot_send(self) -> None:
        send = {"profile": "clerk", "method": "GET", "path": "/v1/registry"}
        good = {"id": "clerk-reads", "outcome": "allowed", "send": send, "exercises": []}
        for requests, expected in (
                ([good, good], "the id is used twice"),
                ([{**good, "outcome": "maybe"}], "the outcome must be allowed or refused"),
                ([{**good, "send": {**send, "path": ""}}], "send has no path"),
                ([{**good, "send": {**send, "boddy": {}}}], "unknown members boddy"),
                ([{**good, "outcome": "refused", "send": {**send, "seed": True}}], "a seed request must be allowed"),
                ([{**good, "outcome": "refused", "withholds": []}, {**good, "id": "x", "withholds": [
                    {"missing": "note", "shownBy": "clerk-reads", "entries": []}]}],
                 "x: withholds note, and clerk-reads is no other allowed request"),
                ([{**good, "withholds": [{"missing": "note", "shownBy": "clerk-reads", "entries": []}]}],
                 "withholds note, and clerk-reads is no other allowed request")):
            with self.subTest(expected), self.assertRaisesRegex(self.ANSWERS.AnswersError, expected):
                self.ANSWERS.check_requests({"projects": [{"id": "x", "path": "x", "requests": requests}]})
        with self.assertRaisesRegex(self.ANSWERS.AnswersError, "no earlier request kept a value named ada"):
            self.ANSWERS.resolve("/v1/records/contacts/{ada}", {})

    def test_every_profile_of_a_rehearsed_project_has_an_allowed_and_a_refused_request(self) -> None:
        projects = self.ANSWERS.check_requests(MODULE.load_yaml(MODULE.BREG_REQUESTS))
        self.assertTrue(projects)
        for project in projects:
            model = MODULE.load_yaml(ROOT / project["path"] / "registry.yaml")
            for profile in model["accessProfiles"]:
                with self.subTest(project["id"], profile=profile):
                    self.assertEqual({request["outcome"] for request in project["requests"]
                                      if request["send"]["profile"] == profile}, {"allowed", "refused"})

    def test_derives_every_read_route_for_every_profile(self) -> None:
        access = {"clerk": {"operations": ["get", "list"], "readableFields": ["full-name"]},
                  "guest": {"operations": ["get"], "readableFields": []}}
        model = {"actionInventory": {"routes": [
            {"id": "change", "method": "POST", "path": "/v1/actions/change"}]}, "recordTypes": {
            "contact": {"accessProfiles": access, "storedFields": [
                {"id": "full-name", "apiName": "fullName"}, {"id": "note", "apiName": "note"}]}}}
        routes = [
            {"id": "contact.get", "method": "GET", "operation": "get", "recordType": "contact",
             "path": "/v1/records/contacts/{record_id}"},
            {"id": "contact.list", "method": "GET", "operation": "list", "recordType": "contact",
             "path": "/v1/records/contacts"},
            {"id": "contact.get.many", "method": "POST", "operation": "get", "recordType": "contact",
             "path": "/v1/records/contacts:get"}]
        requests = [{"id": name, "outcome": "allowed", "send": {
            "profile": name, "method": "GET", "path": "/v1/registry", "claims": {"zone": name}}} for name in access]
        derived = self.ANSWERS.derived_requests(
            model, routes, {"contact": [self.KNOWN]}, [], requests,
            lambda _request: {"items": [{"domainData": {"fullName": "O'Hara"}}]})
        for profile in access:
            asked = {request["id"]: request["send"] for request in derived if request["send"]["profile"] == profile}
            for name in ("registry metadata", "contact schema", "contact.get", "contact.list",
                         "contact.get with only note", "contact.get with Actions", "contact.get.many", "change without content"):
                with self.subTest(profile, name=name):
                    self.assertEqual(asked[f"derived {name}"]["claims"], {"zone": profile})
            self.assertEqual(asked["derived contact.get.many"]["body"]["ids"][0], self.KNOWN)
        clerk = {request["id"]: request["send"].get("query") for request in derived
                 if request["send"]["profile"] == "clerk"}
        self.assertEqual(clerk["derived contact.list by fullName"], {"$filter": "fullName eq 'O''Hara'"})
        self.assertEqual(clerk["derived contact.list in the order of fullName"], {"$orderby": "fullName"})
        # A package without Actions has no inventory of them.
        del model["actionInventory"]
        without = self.ANSWERS.derived_requests(
            model, routes, {"contact": [self.KNOWN]}, [], requests, lambda _request: {"items": []})
        self.assertNotIn("derived change without content", [request["id"] for request in without])
        # A profile that may only search gets no list to take its values from.
        refused = self.ANSWERS.derived_requests(
            model, routes, {"contact": [self.KNOWN]}, [], requests, lambda _request: {"code": "query.filter-required"})
        self.assertIn("derived contact.list by fullName", [request["id"] for request in refused])

    def test_rows_of_one_shape_stand_in_the_order_of_their_writes(self) -> None:
        def row(digit: str, second: int) -> dict[str, str]:
            return {"event_id": f"{digit * 8}-0000-4000-8000-{digit * 12}",
                    "created_at": f"2026-01-01T00:00:0{second}.5+00:00"}

        first, second = row("9", 1), row("1", 2)
        for order in ((first, second), (second, first)):
            answers = iter(["registry_internal.registry_webhook_deliveries|event_id\n", "1|0\n", "{}", json.dumps({
                "transaction": "2", "events": None, "held": {},
                "rows": [["registry_internal.registry_webhook_deliveries", written] for written in order]})])
            stored, _lost, events = self.ANSWERS.Database(lambda _statement, given=answers: next(given)).changed()
            self.assertEqual(stored, {"registry_internal.registry_webhook_deliveries": [first, second]})
            self.assertEqual(events, [])

    def test_names_the_rows_that_are_gone_since_the_last_look(self) -> None:
        contacts, names, steps = "registry_data.contact", "registry_data.name", "registry_internal.steps"
        held = [{contacts: ['["a"]', '["b"]'], names: ['["a", 1]']}, {contacts: ['["b"]', '["c"]'], names: ['["a", 1]']},
                {contacts: ['["b"]', '["c"]']}]
        answers = iter([f"{contacts}|record_id\n{names}|record_id, position\n{steps}|\n", "1|0\n", json.dumps(held[0]),
                        *(json.dumps({"transaction": "2", "events": None, "rows": None, "held": now}) for now in held[1:])])
        asked = []

        def sql(statement: str) -> str:
            asked.append(statement)
            return next(answers)

        database = self.ANSWERS.Database(sql)
        self.assertEqual(database.changed(), ({}, {contacts: ['["a"]']}, []))
        # A table that is gone lost every row.
        self.assertEqual(database.changed(), ({}, {names: ['["a", 1]']}, []))
        for statement in asked[2:]:
            self.assertIn(f"json_agg(json_build_array(record_id, position)::text), '[]') FROM {names} t)", statement)
            # Without a primary key, the whole row is its name.
            self.assertIn(f"json_agg(json_build_array(t)::text), '[]') FROM {steps} t)", statement)

    def test_reports_what_provision_changes_in_the_roles(self) -> None:
        before = {"attributes": {"breg": {"login": True}, "gone": {}}, "memberships": {}}
        after = {"attributes": {"breg": {"login": False}}, "memberships": {"breg in owner by postgres": {}}}
        self.assertEqual(self.ANSWERS.role_changes(before, before), [])
        self.assertEqual(self.ANSWERS.role_changes(before, after), [
            'attributes: breg was {"login": true}, is {"login": false}', "attributes: gone is gone",
            "memberships: breg in owner by postgres is new: {}"])

    def test_every_point_starts_from_the_same_database(self) -> None:
        postgres = object.__new__(MODULE.Postgres)
        with unittest.mock.patch.object(MODULE.Postgres, "sql", side_effect=["", "4711|breg_owner\n", "", ""]) as sql:
            postgres.keep_database("breg")
            postgres.rewind_database("breg")
        self.assertEqual([call.args[1] for call in sql.call_args_list if "SELECT" not in call.args[1]], [
            "CREATE DATABASE breg_kept TEMPLATE breg;", "DROP DATABASE breg;",
            "CREATE DATABASE breg TEMPLATE breg_kept OWNER breg_owner OID 4711;"])

    def test_the_old_the_untouched_and_the_rebuilt_package_get_the_same_requests(self) -> None:
        old, new = unittest.mock.Mock(name="old"), unittest.mock.Mock(name="new")
        requests = [{"id": "read", "send": {"profile": "clerk"}}]
        served: list[tuple[Any, str, str]] = []

        class Point:
            def __init__(self, point: str) -> None:
                self.point, self.first_calls, self.kept = point, {}, {}
                self.database = unittest.mock.Mock(held={})

            def send(self, request: dict[str, Any]) -> str:
                return f"{self.point} answers {request['id']}"

        @contextlib.contextmanager
        def serving(side: Any, runtime: str, point: str) -> Any:
            served.append((side, runtime, point))
            yield Point(point)

        def compare(before: list[Any], after: list[Any], point: str, _shared: Any) -> Any:
            self.assertEqual(before[1:], ["A answers read"])
            self.assertEqual(after[1:], [f"{point} answers read"])
            return unittest.mock.Mock(differences=[f"seen at {point}"], expected={})

        with tempfile.TemporaryDirectory() as directory:
            package = Path(directory) / "package"
            (package / "inventories").mkdir(parents=True)
            dump_json(package / "effective-model.json", {})
            dump_json(package / "inventories/routes.json", {"routes": []})
            dump_json(package / "inventories/physical-names.json", {"entities": {}})
            answers = object.__new__(MODULE.BregAnswers)
            vars(answers).update(
                project={"id": "directory", "requests": requests}, model={"project": {}}, database="breg",
                files=unittest.mock.Mock(work=Path(directory)), postgres=unittest.mock.MagicMock(),
                authority=unittest.mock.Mock(), provision=unittest.mock.Mock(), serving=serving,
                build=lambda _side, name, _baseline=None: (package, f"{name} digest"),
                runtime=lambda name, *_: name, activate=unittest.mock.Mock(return_value=[]))
            with (unittest.mock.patch.object(self.ANSWERS, "Database"),
                  unittest.mock.patch.object(self.ANSWERS, "gone", return_value={}),
                  unittest.mock.patch.object(self.ANSWERS, "derived_requests", return_value=[]),
                  unittest.mock.patch.object(self.ANSWERS, "withheld_problems", return_value=[]),
                  unittest.mock.patch.object(self.ANSWERS, "compare", side_effect=compare)):
                report = answers.compare(old, new)
        self.assertEqual(served, [
            (old, "runtime-from", "seed"), (old, "runtime-from", "A"),
            (new, "runtime-from", "B"), (new, "runtime-to", "C")])
        answers.activate.assert_called_once_with(new, "runtime-from", package, "to digest")
        self.assertEqual(report["differences"], ["point B: seen at B", "point C: seen at C"])

    def test_the_rehearsal_fails_on_any_difference(self) -> None:
        project = {"id": "directory", "path": "x", "requests": []}
        compared = {"differences": ["point B: clerk-lists as clerk: /answer/status was 200, is 403"]}
        with (tempfile.TemporaryDirectory() as directory,
              unittest.mock.patch.object(MODULE, "load_yaml", return_value={"projects": [project]}),
              unittest.mock.patch.object(MODULE, "BregAnswers") as answers):
            answers.return_value.compare.return_value = compared
            with self.assertRaisesRegex(Error, "directory: point B: clerk-lists as clerk: /answer/status was 200"):
                MODULE.rehearse_breg_answers(Path(directory) / "work", None, None, None, None)


class CaseworkUpgradeTest(unittest.TestCase):
    DIGEST = "sha256:" + "a" * 64

    @staticmethod
    def audit_entry(event, **fields):
        record = {"event": f"casework.{event}", "reviewRequestPseudonym": "request", **fields}
        return json.dumps({"phase": "response", "record": record}) + "\n"

    def test_refuses_a_changed_request_even_when_result_and_task_are_retained(self) -> None:
        old, new = unittest.mock.Mock(), unittest.mock.Mock()
        old.run_json.side_effect = [
            {"packageDigest": self.DIGEST},
            {"activation": {"active": {"packageDigest": self.DIGEST}, "roleMode": "split"}},
        ]
        keys = unittest.mock.Mock()
        keys.rsa_jwk.return_value = {}
        keys.mint.return_value = "synthetic-token"
        postgres = unittest.mock.Mock()
        postgres.ca_file.read_bytes.return_value = b"test CA"
        postgres.url.return_value = postgres.admin_url.return_value = "synthetic database URL"
        postgres.row_counts.return_value = {"public.review_requests": 1}
        project = {"trustedProducers": {"requester": {"issuer": "https://example.test",
                                                      "subject": "requester"}}}
        request = {"requestId": "request-1", "lifecycle": "reviewing", "requesterReference": "original"}
        task = {"taskId": "task-1", "requestId": "request-1", "revision": 1, "state": "open"}
        review_requests = "/v1/review-requests"
        request_path = f"{review_requests}/{request['requestId']}"
        responses = {
            ("POST", "/v1/directory/bootstrap"): (200, {}, {}),
            ("POST", review_requests): (201, {}, {"requestId": request["requestId"]}),
            ("GET", request_path + "/result"): (202, {}, None),
            ("GET", "/v1/review-tasks"): (200, {}, {"items": [task]}),
            ("GET", f"/v1/review-tasks/{task['taskId']}"): (200, {}, task),
        }
        running = None
        request_reads = []

        def serve(side, *_args):
            nonlocal running
            running = side
            return unittest.mock.Mock()

        def http(method, url, **_kwargs):
            route = (method, urlsplit(url).path)
            if route == ("GET", request_path):
                request_reads.append(running)
                current = request if running is old else {**request, "requesterReference": "changed"}
                return 200, {}, current
            return responses[route]

        patch = unittest.mock.patch.object
        with tempfile.TemporaryDirectory() as temporary, \
                patch(MODULE, "load_yaml", return_value=project), \
                patch(MODULE, "advance_casework_schema", return_value={}), \
                patch(MODULE, "Service", side_effect=serve), \
                patch(MODULE, "http", side_effect=http), \
                self.assertRaisesRegex(Error, "retained Review request"):
            (Path(temporary) / "casework-audit.jsonl").write_text(self.audit_entry("request-created"))
            MODULE.rehearse_casework(Path(temporary), keys, postgres, old, new, {})
        self.assertEqual(request_reads, [old, new])

    def rehearse_current(self, *, change_prefix=False, unfinished=False, result_change=None):
        active = {"activationId": "before", "packageDigest": self.DIGEST}
        before = {"active": active, "history": [active], "schemaVersion": 203,
                  "roleMode": "split"}
        plan = {"active": active, "candidatePackageDigest": self.DIGEST,
                "schemaVersion": 203, "supportedSchemaVersion": 203,
                "pendingSchemaVersions": [], "planKind": "successor",
                "databaseIdCheck": "matches", "runtimeRoleMode": "split",
                "refusals": [{"code": "casework.activation.already-active"}]}
        old, new = unittest.mock.Mock(), unittest.mock.Mock()
        old.run_json.side_effect = [{"packageDigest": self.DIGEST}, {"activation": before}]
        new.run_json.side_effect = [{"plan": plan}, {"activation": before}]
        keys = unittest.mock.Mock()
        keys.rsa_jwk.return_value = {}
        keys.mint.return_value = "synthetic-token"
        postgres = unittest.mock.Mock()
        postgres.ca_file.read_bytes.return_value = b"test CA"
        postgres.url.return_value = postgres.admin_url.return_value = "synthetic database URL"
        postgres.row_counts.return_value = {"public.review_requests": 1}
        project = {"trustedProducers": {"requester": {"issuer": "https://example.test",
                                                      "subject": "requester"}}}
        binding = {"requestId": "request-1", "policy": {"id": "decision"},
                   "subject": {"id": "batch"}, "submissionDigest": self.DIGEST}
        request = {**binding, "lifecycle": "reviewing"}
        task = {"taskId": "task-1", "requestId": "request-1", "revision": 1, "state": "open"}
        request_path = f"/v1/review-requests/{request['requestId']}"
        task_path = f"/v1/review-tasks/{task['taskId']}"
        result = {**binding, "status": "answered", "outcome": "confirmed", **(result_change or {})}
        responses = {
            ("POST", "/v1/directory/bootstrap"): (200, {}, {}),
            ("POST", "/v1/review-requests"): (201, {}, {"requestId": request["requestId"]}),
            ("GET", request_path): (200, {}, request),
            ("GET", request_path + "/result"): (202, {}, None),
            ("GET", "/v1/review-tasks"): (200, {}, {"items": [task]}),
            ("GET", task_path): (200, {}, task),
        }
        running = None
        calls = []

        def serve(side, *_args):
            nonlocal running
            running = side
            return unittest.mock.Mock()

        def http(method, url, *, headers, body):
            route = (method, urlsplit(url).path)
            if running is new:
                calls.append(route[1])
            if route == ("POST", task_path + "/claim"):
                self.assertIs(running, new)
                self.assertEqual(headers["If-Match"], '"1"')
                self.assertTrue(headers["Idempotency-Key"])
                if change_prefix:
                    audit.write_text(self.audit_entry("request-created", changed=True))
                with audit.open("a") as stream:
                    stream.write(self.audit_entry("task-claimed", reviewTaskPseudonym="task"))
                return 200, {}, {**task, "revision": 3, "state": {"held": {"holder": {}}}}
            if route == ("POST", task_path + "/decisions"):
                self.assertIs(running, new)
                self.assertEqual(headers["If-Match"], '"3"')
                self.assertTrue(headers["Idempotency-Key"])
                self.assertEqual(body, {"decision": {"type": "answer", "outcome": "confirmed"}})
                with audit.open("a") as stream:
                    stream.write(self.audit_entry("review-decided", reviewTaskPseudonym="task",
                                                  **({"outcome": "unfinished"} if unfinished else {})))
                responses[("GET", request_path + "/result")] = (200, {}, result)
                return 204, {}, None
            return responses[route]

        report: dict[str, Any] = {}
        patch = unittest.mock.patch.object
        with tempfile.TemporaryDirectory() as temporary, \
                patch(MODULE, "load_yaml", return_value=project), \
                patch(MODULE, "Service", side_effect=serve), \
                patch(MODULE, "http", side_effect=http):
            audit = Path(temporary) / "casework-audit.jsonl"
            audit.write_text(self.audit_entry("request-created"))
            MODULE.rehearse_casework(Path(temporary), keys, postgres, old, new, report)
        return new, calls, report

    def test_a_current_predecessor_plans_without_apply_and_keeps_the_review(self) -> None:
        new, calls, report = self.rehearse_current()
        self.assertEqual([call.args[3] for call in new.run_json.call_args_list], ["plan", "status"])
        new.run.assert_not_called()
        request = "/v1/review-requests/request-1"
        task = "/v1/review-tasks/task-1"
        self.assertEqual(calls, [request, request + "/result", task,
                                 task + "/claim", task + "/decisions", request + "/result"])
        self.assertEqual(report["casework"], {
            "predecessorSchemaVersion": 203, "schemaVersion": 203, "schemaVersionsApplied": [],
            "activePackageDigest": self.DIGEST, "activationCount": 1,
            "reviewRequestsRetained": 1, "tables": 1, "reviewsCompleted": 1,
            "auditRecordsBefore": 1, "auditRecordsAfter": 3,
        })

    def test_refuses_a_rewritten_audit_or_unfinished_decision(self) -> None:
        for change in ({"change_prefix": True}, {"unfinished": True}):
            with self.subTest(change=change), self.assertRaisesRegex(Error, "Casework audit"):
                self.rehearse_current(**change)

    def test_refuses_reordered_or_unrelated_audit_events(self) -> None:
        before = self.audit_entry("request-created")
        claim = self.audit_entry("task-claimed", reviewTaskPseudonym="task")
        decision = self.audit_entry("review-decided", reviewTaskPseudonym="task")
        other = self.audit_entry("review-decided", reviewTaskPseudonym="other")
        for suffix in (decision + claim, claim + other):
            with self.subTest(suffix=suffix), self.assertRaisesRegex(Error, "Casework audit"):
                MODULE.check_casework_audit(before.encode(), (before + suffix).encode())

    def test_refuses_an_unrelated_or_wrong_result(self) -> None:
        for change in ({"requestId": "other"}, {"submissionDigest": "other"},
                       {"status": "cancelled"}, {"outcome": "rejected"}):
            with self.subTest(change=change), self.assertRaisesRegex(Error, "Casework result"):
                self.rehearse_current(result_change=change)

    def test_the_v053_fixture_requires_checksum_provenance(self) -> None:
        candidate = MODULE.Side("to", Path("/private/bin"), Path("/private/ca.pem"))
        postgres = unittest.mock.Mock()
        postgres.ca_file = Path("/private/ca.pem")

        def leg(_work, _keys, _postgres, _old, _new, fixture, *, require_203):
            self.assertTrue(require_203)
            fixture["casework"] = {"schemaVersionsApplied": [203]}

        patch = unittest.mock.patch.object
        with tempfile.TemporaryDirectory() as temporary, \
                patch(MODULE, "fetch_release") as fetch, \
                patch(MODULE, "check_binaries", return_value={"casework": "casework 0.53.0"}), \
                patch(MODULE, "rehearse_casework", side_effect=leg):
            work = Path(temporary) / "fixture"
            result = MODULE.rehearse_casework_v053_migration(
                work, "linux-amd64", unittest.mock.Mock(), postgres, candidate)
        fetch.assert_called_once_with("v0.53.0", "linux-amd64", work / "download", work / "bin",
                                      ("casework", "caseworkctl"), require_provenance=True)
        self.assertEqual(result["fromProvenance"],
                         "cosign, checksum provenance, and SHA256SUMS verified")
        self.assertEqual(result["schemaVersionsApplied"], [203])

    def test_applies_migration_203_to_the_same_active_package(self) -> None:
        original = {"activationId": "before", "packageDigest": self.DIGEST}
        successor = {"activationId": "after", "packageDigest": self.DIGEST,
                     "predecessorPackageDigest": self.DIGEST}
        before = {"active": original, "history": [original], "schemaVersion": 202}
        plan = {"active": original, "candidatePackageDigest": self.DIGEST,
                "schemaVersion": 202, "supportedSchemaVersion": 203,
                "pendingSchemaVersions": [203], "planKind": "successor",
                "databaseIdCheck": "matches", "runtimeRoleMode": "split", "refusals": []}
        apply = {"activation": successor, "schemaVersionsApplied": [203]}
        status = {"active": successor, "history": [original, successor],
                  "schemaVersion": 203, "roleMode": "split"}
        new = unittest.mock.Mock()
        new.run_json.side_effect = [{"plan": plan}, apply, {"activation": status}]

        updated = MODULE.advance_casework_schema(new, [], before, require_203=True)

        self.assertEqual(updated["schemaVersionsApplied"], [203])
        self.assertEqual(updated["activePackageDigest"], self.DIGEST)
        self.assertEqual([call.args[3] for call in new.run_json.call_args_list],
                         ["plan", "apply", "status"])

    def test_does_not_count_an_already_current_fixture_as_migration_203(self) -> None:
        active = {"activationId": "before", "packageDigest": self.DIGEST}
        before = {"active": active, "history": [active], "schemaVersion": 203}
        plan = {"active": active, "candidatePackageDigest": self.DIGEST,
                "schemaVersion": 203, "supportedSchemaVersion": 203,
                "pendingSchemaVersions": [], "planKind": "successor",
                "databaseIdCheck": "matches", "runtimeRoleMode": "split",
                "refusals": [{"code": "casework.activation.already-active"}]}
        new = unittest.mock.Mock()
        new.run_json.return_value = {"plan": plan}

        with self.assertRaisesRegex(Error, "migration 203"):
            MODULE.advance_casework_schema(new, [], before, require_203=True)
        self.assertEqual(new.run_json.call_count, 1)


class SchedulingUpgradeTest(unittest.TestCase):
    PREDECESSOR = "sha256:" + "a" * 64
    SUCCESSOR = "sha256:" + "b" * 64
    POLICY = "sha256:" + "c" * 64
    COUNTS = {"locations": 2, "pools": 2, "members": 3, "exceptions": 1, "windows": 0}
    # The keyed starter supply as `schedulingctl init` writes it, closure date moved.
    KEYED_SUPPLY = {
        "apiVersion": "id.registrystack.org/formats/scheduling/records/v1alpha1",
        "kind": "SchedulingRecords",
        "locations": {"bangkok-counter": {"timezone": "Asia/Bangkok"},
                      "new-york-hall": {"timezone": "America/New_York"}},
        "pools": {"update-stations": {"members": {"station-1": {"available": True},
                                                  "station-2": {"available": True}}},
                  "hall-stations": {"members": {"hall-station-1": {"available": True}}}},
        "exceptions": {"hall-prep": {"location": "new-york-hall", "kind": "closure",
                                     "date": "2027-11-07", "startTime": "00:15",
                                     "endTime": "00:45"}},
    }

    def rehearse(self, *, pending: list[int] | None = None, after_view: Any = None,
                 plan_change: dict[str, Any] | None = None,
                 lost_table: bool = False, impacts: int = 0,
                 bad_restore: bool = False, changed_supply: bool = False,
                 conversion_impacts: int = 0, missing_policy: bool = False) -> dict[str, Any]:
        pending = [] if pending is None else pending
        first = {"activationId": "first", "packageDigest": self.PREDECESSOR}
        second = {"activationId": "second", "packageDigest": self.SUCCESSOR,
                  "predecessorPackageDigest": self.PREDECESSOR}
        before = {"activePackage": first, "history": [first], "schemaVersion": 201,
                  "pendingSchemaVersions": [], "roleMode": "split"}
        plan = {"activePackage": first, "candidatePackageDigest": self.SUCCESSOR,
                "databaseIdCheck": "match", "schemaVersion": 201,
                "pendingSchemaVersions": pending, "changesPending": True, "refusals": [],
                **(plan_change or {})}
        after = {"activePackage": second, "history": [first, second],
                 "schemaVersion": 201 + len(pending), "pendingSchemaVersions": [],
                 "roleMode": "split"}
        effects = {"policyDigest": None if missing_policy else self.POLICY, "policyRevision": 1,
                   "policyRevisionAdvanced": False}
        calls: list[tuple[str, tuple[str, ...]]] = []

        def ctl(label):
            def respond(binary, *args, **_kwargs):
                self.assertEqual(binary, "schedulingctl")
                args = args[2:] if args[:2] == ("--format", "json") else args
                calls.append((label, args))
                command = args[0] if args[0] != "records" else "records " + args[1]
                if command == "init":
                    project = Path(args[1])
                    project.mkdir()
                    MODULE.dump_yaml(project / "scheduling.yaml", policy)
                    supply = copy.deepcopy(self.KEYED_SUPPLY)
                    if changed_supply:
                        supply["locations"]["new-york-hall"]["timezone"] = "UTC"
                    MODULE.dump_yaml(project / "records.yaml", supply)
                if command == "package":
                    if label == "to":
                        self.assertEqual(args[-2:], ("--revision", "upgrade-rehearsal"))
                    return {"packageDigest": self.PREDECESSOR if label == "from" else self.SUCCESSOR}
                if command == "plan":
                    return plan
                if command == "apply":
                    if label == "from":
                        return {"packageDigest": self.PREDECESSOR, "effects": effects}
                    return {"packageDigest": self.SUCCESSOR,
                            "predecessorPackageDigest": self.PREDECESSOR, "roleMode": "split",
                            "schemaVersionsApplied": pending, "effects": effects}
                if command == "records apply":
                    if str(work / "runtime-restored.yaml") in args:
                        total = conversion_impacts
                    else:
                        total = impacts if label == "to" else 0
                    return {"applied": dict(self.COUNTS), "resourceImpacts": {
                        "total": total, "items": [{"claimId": "claim"}] * total}}
                if command == "status":
                    return before if label == "from" else after
                return unittest.mock.Mock()
            return respond

        old, new = unittest.mock.Mock(), unittest.mock.Mock()
        old.run.side_effect = old.run_json.side_effect = ctl("from")
        new.run.side_effect = new.run_json.side_effect = ctl("to")
        keys = unittest.mock.Mock()
        keys.rsa_jwk.return_value = {}
        keys.mint.side_effect = lambda _alg, _kid, claims, **_: json.dumps(claims)
        postgres = unittest.mock.Mock()
        postgres.ca_file.read_bytes.return_value = b"test CA"
        postgres.url.side_effect = lambda role, password, database: database
        postgres.admin_url.return_value = "synthetic database URL"
        counts = [{"public.claims": 1, "public.facts": 3},
                  {"public.facts": 3} if lost_table else {"public.claims": 1, "public.facts": 3}]
        source, restored = "scheduling_rehearsal", "scheduling_restored"
        postgres.row_counts.side_effect = [
            counts[0], {} if bad_restore else counts[0], counts[1], counts[0]]
        policy = {"offerings": {"registry-update-30": {"service": "registry-update",
                                                       "location": "bangkok-counter"}}}
        slot = {"kind": "slot", "start": "2027-01-04T02:00:00Z",
                "end": "2027-01-04T02:30:00Z", "free": 2}
        appointment = {"appointmentId": "appointment-1", "offering": "registry-update-30",
                       "start": slot["start"], "end": slot["end"], "units": 1, "revision": 1,
                       "state": "confirmed", "policyRevision": 1,
                       "createdAt": "2027-01-01T00:00:00Z", "externalReferences": []}
        running = None
        booked = False
        requests: list[tuple[Any, str, str, dict[str, Any]]] = []

        def serve(side, name, args, _log, ready_url):
            nonlocal running
            self.assertEqual(name, "scheduling")
            self.assertEqual(args[-1], "serve")
            self.assertTrue(ready_url.endswith("/ready"))
            running = side
            return unittest.mock.Mock()

        def http(method, url, *, headers, body=None):
            nonlocal booked
            parts = urlsplit(url)
            claims = json.loads(headers["Authorization"].removeprefix("Bearer "))
            requests.append((running, method, parts.path, claims))
            if parts.path == "/v1/scheduling":
                return 200, {}, {"schedulingId": "s", "policyRevision": 1,
                                 "policyDigest": self.POLICY}
            if parts.path == "/v1/availability":
                self.assertIn("offering=registry-update-30", parts.query)
                items = [{**slot, "free": 1 if booked else 2}]
                if running is new and after_view is not None:
                    items = after_view
                return 200, {}, {"items": items, "nextCursor": None}
            if (method, parts.path) == ("POST", "/v1/appointments"):
                self.assertEqual(headers["Idempotency-Key"], "upgrade-rehearsal-appointment")
                admission = body["admission"]
                self.assertEqual((admission["offering"], admission["start"],
                                  admission["policyRevision"], admission["duplicateKey"]),
                                 ("registry-update-30", slot["start"], 1, claims["sub"]))
                booked = True
                return 201, {}, appointment
            self.assertEqual((method, parts.path), ("GET", "/v1/appointments/appointment-1"))
            return 200, {}, {**appointment, "links": {"self": "presentation only"}}

        report: dict[str, Any] = {}
        patch = unittest.mock.patch.object
        with tempfile.TemporaryDirectory() as temporary, \
                patch(MODULE, "Service", side_effect=serve), \
                patch(MODULE, "http", side_effect=http):
            work = Path(temporary) / "scheduling"
            MODULE.rehearse_scheduling(work, keys, postgres, old, new, report)
            postgres.restore_database.assert_called_once_with(source, restored)
            self.assertEqual([call.args[0] for call in postgres.row_counts.call_args_list],
                             [source, restored, restored, source])
            runtime_from = MODULE.load_yaml(work / "runtime-from.yaml")
            runtime_to = MODULE.load_yaml(work / "runtime-to.yaml")
            for runtime, database in [(runtime_from, source), (runtime_to, restored),
                                      (MODULE.load_yaml(work / "runtime-restored.yaml"), restored)]:
                for key in ("runtimeUrlRef", "migrationUrlRef"):
                    ref = runtime["database"][key].removeprefix("secret:file/")
                    self.assertEqual((work / "secrets" / ref).read_text(), database)
            self.assertEqual(MODULE.load_yaml(work / "project/records.yaml"), self.KEYED_SUPPLY)
        return {"calls": calls, "requests": requests, "report": report, "work": work,
                "runtimes": (runtime_from, runtime_to)}

    def test_the_predecessor_books_and_the_candidate_applies_the_same_policy(self) -> None:
        run = self.rehearse()
        commands = [(label, args[0] if args[0] != "records" else "records apply")
                    for label, args in run["calls"]]
        self.assertEqual(commands, [
            ("from", "init"), ("from", "package"), ("from", "provision"), ("from", "apply"),
            ("from", "records apply"), ("from", "status"),
            ("from", "provision"), ("to", "check"), ("to", "test"),
            ("from", "records apply"),
            ("to", "package"), ("to", "plan"), ("to", "apply"), ("to", "records apply"),
            ("to", "status"),
        ])
        work = run["work"]
        by_command = {(label, args[0]): args for label, args in run["calls"]}
        self.assertEqual(by_command[("from", "init")][-2:], ("--template", "standalone-exact-time"))
        self.assertIn(str(work / "runtime-from.yaml"), by_command[("from", "apply")])
        supplies = [args for _, args in run["calls"] if args[0] == "records"]
        for args, runtime in zip(supplies, ("from", "restored", "to"), strict=True):
            self.assertIn(str(work / f"runtime-{runtime}.yaml"), args)
            self.assertEqual(args[-1], str(work / "project/records.yaml"))
        for command in ("plan", "apply", "status"):
            self.assertIn(str(work / "runtime-to.yaml"), by_command[("to", command)])
        runtime_from, runtime_to = run["runtimes"]
        self.assertEqual(runtime_from["package"],
                         {"root": str(work / "package"), "expectedDigest": self.PREDECESSOR})
        self.assertEqual(runtime_to["package"],
                         {"root": str(work / "successor-package"), "expectedDigest": self.SUCCESSOR})
        self.assertEqual(runtime_from["listener"], runtime_to["listener"])
        self.assertEqual(runtime_from["taskGrantStatus"], "unchecked-final-fifteen-minutes")

        served = [(side, method, path) for side, method, path, _ in run["requests"]]
        retained = [("GET", "/v1/scheduling"), ("GET", "/v1/appointments/appointment-1"),
                    ("GET", "/v1/availability")]
        olds = [(method, path) for side, method, path in served if side is not served[-1][0]]
        news = [(method, path) for side, method, path in served if side is served[-1][0]]
        self.assertEqual(olds, [("GET", "/v1/scheduling"), ("GET", "/v1/availability"),
                                ("POST", "/v1/appointments"), *retained])
        self.assertEqual(news, retained)
        booking = next(claims for _, method, _, claims in run["requests"] if method == "POST")
        self.assertEqual(booking["scope"], "scheduling:commit")
        self.assertEqual(booking["registry_grant_bounds"], {"type": "scheduling", "permissions": [
            {"service": "registry-update", "location": "bangkok-counter",
             "actions": ["appointment.create"]}]})
        self.assertLessEqual(booking["registry_grant_exp"] - MODULE.time.time(), 15 * 60)
        reads = [claims for _, method, _, claims in run["requests"] if method == "GET"]
        self.assertTrue(all(claims["scope"] == "scheduling:read" for claims in reads))
        self.assertTrue(all("registry_grant_id" not in claims for claims in reads))
        self.assertEqual(run["report"]["scheduling"], {
            "predecessorPackageDigest": self.PREDECESSOR, "activePackageDigest": self.SUCCESSOR,
            "policyDigest": self.POLICY, "predecessorSchemaVersion": 201, "schemaVersion": 201,
            "schemaVersionsApplied": [], "activationCount": 2, "appointmentsRetained": 1,
            "availabilityItems": 1, "tables": 2, "restoredTables": 2,
            "supplySource": "v0.55.1", "convertedSupply": self.COUNTS,
        })

    def test_conversion_requires_the_pinned_list_fixture(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = Path(temporary) / "records.yaml"
            fixture.write_bytes(MODULE.SCHEDULING_LIST_RECORDS.read_bytes() + b"\n")
            with unittest.mock.patch.object(MODULE, "SCHEDULING_LIST_RECORDS", fixture), \
                    self.assertRaisesRegex(Error, "differs from the tagged records"):
                MODULE.convert_scheduling_supply(fixture)

    def test_incomplete_restore_fails_before_upgrade(self) -> None:
        with self.assertRaisesRegex(Error, "restored table counts"):
            self.rehearse(bad_restore=True)

    def test_conversion_must_match_the_predecessor_and_have_no_impacts(self) -> None:
        with self.assertRaisesRegex(Error, "converted supply differs"):
            self.rehearse(changed_supply=True)
        with self.assertRaisesRegex(Error, "converted supply.*impact"):
            self.rehearse(conversion_impacts=1)

    def test_missing_policy_digest_on_both_sides_is_not_evidence(self) -> None:
        with self.assertRaisesRegex(Error, "policy digest"):
            self.rehearse(missing_policy=True)

    def test_pending_migrations_are_applied_and_reported(self) -> None:
        run = self.rehearse(pending=[202])
        self.assertEqual(run["report"]["scheduling"]["schemaVersionsApplied"], [202])
        self.assertEqual(run["report"]["scheduling"]["schemaVersion"], 202)

    def test_a_changed_availability_view_fails_the_leg(self) -> None:
        with self.assertRaisesRegex(Error, "Scheduling did not serve the retained appointment"):
            self.rehearse(after_view=[])

    def test_a_plan_that_is_not_a_successor_of_the_retained_package_fails_the_leg(self) -> None:
        for change in ({"refusals": [{"code": "schedulingctl.activation.package-already-active"}]},
                       {"changesPending": False},
                       {"databaseIdCheck": "mismatch"},
                       {"activePackage": None}):
            with self.subTest(change=change), \
                    self.assertRaisesRegex(Error, "Scheduling plan did not name"):
                self.rehearse(plan_change=change)

    def test_reapplied_records_that_impact_a_commitment_fail_the_leg(self) -> None:
        with self.assertRaisesRegex(Error, "reapply the same supply records without impact"):
            self.rehearse(impacts=1)

    def test_a_lost_table_fails_the_leg(self) -> None:
        with self.assertRaisesRegex(Error, "public.claims disappeared"):
            self.rehearse(lost_table=True)


class MessagingUpgradeTest(unittest.TestCase):
    ACTIVATED = "sha256:" + "a" * 64
    OTHER = "sha256:" + "c" * 64

    def messaging(self, root: Path) -> object:
        messaging = MODULE.Messaging.__new__(MODULE.Messaging)
        messaging.runtime = root / "runtime.yaml"
        return messaging

    def plan(self, change: str, pending: list[int], active: str | None = ACTIVATED,
             package: str | None = ACTIVATED) -> dict[str, Any]:
        return {"packageDigest": package, "activeDigest": active, "change": change,
                "pendingSchemaVersions": pending}

    def upgrade(self, activated: str | None, *plans: dict[str, Any],
                rebuilt: str | None = None) -> tuple[list[str], Any, list[str]]:
        with tempfile.TemporaryDirectory() as directory:
            messaging = self.messaging(Path(directory))
            side = unittest.mock.Mock()
            side.run_json.side_effect = list(plans)
            result = messaging.upgrade(side, activated, rebuilt)
            runtime = ["--runtime-config", str(messaging.runtime)]
        plan = unittest.mock.call("messagingctl", "--format", "json", "plan", *runtime)
        self.assertEqual(side.run_json.call_args_list, [plan] * len(plans))
        return result, side, runtime

    def test_pending_schema_versions_are_applied_over_the_previous_activation(self) -> None:
        result, side, runtime = self.upgrade(
            self.ACTIVATED, self.plan("none", [3]), self.plan("none", []))
        self.assertEqual(result, [])
        self.assertEqual(side.run.call_args_list, [
            unittest.mock.call("messagingctl", "check", *runtime),
            unittest.mock.call("messagingctl", "apply", *runtime)])

    def test_an_applied_version_that_empties_nothing_names_no_table(self) -> None:
        result, side, _runtime = self.upgrade(
            self.ACTIVATED, self.plan("none", [4]), self.plan("none", []))
        self.assertEqual(result, [])
        self.assertEqual(side.run.call_count, 2)

    def test_an_upgrade_with_nothing_pending_only_checks_and_plans(self) -> None:
        result, side, runtime = self.upgrade(self.ACTIVATED, self.plan("none", []))
        self.assertEqual(result, [])
        side.run.assert_called_once_with("messagingctl", "check", *runtime)

    def test_a_lost_activation_is_a_difference_and_is_never_applied_over(self) -> None:
        cases = (
            (self.ACTIVATED, self.plan("activate", [3], None)),
            (self.ACTIVATED, self.plan("activate", [3], self.OTHER)),
            (self.ACTIVATED, self.plan("activate", [3], package=self.OTHER)),
            (self.ACTIVATED, self.plan("activate", [3], self.OTHER, self.OTHER)),
            (self.ACTIVATED, self.plan("activate", [3], None, None)),
            (None, self.plan("activate", [3], None, None)),
            (None, self.plan("none", [3])),
        )
        for activated, planned in cases:
            with self.subTest(activated=activated, planned=planned):
                differences, side, runtime = self.upgrade(activated, planned)
                self.assertTrue(differences)
                side.run.assert_called_once_with("messagingctl", "check", *runtime)

    def test_the_plan_after_the_apply_is_the_one_compared(self) -> None:
        differences = self.upgrade(
            self.ACTIVATED, self.plan("none", [3]), self.plan("activate", []))[0]
        self.assertEqual(differences, ["the package ledger still names a change to apply"])

    REBUILT = "sha256:" + "d" * 64

    def test_a_rebuilt_package_is_applied_over_the_previous_activation(self) -> None:
        for pending in ([], [3]):
            with self.subTest(pending=pending):
                result, side, runtime = self.upgrade(
                    self.ACTIVATED,
                    self.plan("activate", pending, package=self.REBUILT),
                    self.plan("none", [], self.REBUILT, self.REBUILT),
                    rebuilt=self.REBUILT)
                self.assertEqual(result, [])
                self.assertEqual(side.run.call_args_list, [
                    unittest.mock.call("messagingctl", "check", *runtime),
                    unittest.mock.call("messagingctl", "apply", *runtime)])

    def test_a_rebuilt_package_is_never_applied_over_a_lost_activation(self) -> None:
        cases = (
            (self.ACTIVATED, self.plan("activate", [3], self.OTHER, self.REBUILT)),
            (self.ACTIVATED, self.plan("activate", [3], None, self.REBUILT)),
            # The runtime file still names the package the previous release built.
            (self.ACTIVATED, self.plan("none", [3])),
            (None, self.plan("activate", [3], None, self.REBUILT)),
        )
        for activated, planned in cases:
            with self.subTest(activated=activated, planned=planned):
                differences, side, runtime = self.upgrade(activated, planned,
                                                          rebuilt=self.REBUILT)
                self.assertTrue(differences)
                side.run.assert_called_once_with("messagingctl", "check", *runtime)

    def test_the_settled_plan_must_name_the_rebuilt_package_as_active(self) -> None:
        differences = self.upgrade(
            self.ACTIVATED, self.plan("activate", [], package=self.REBUILT),
            self.plan("activate", [], package=self.REBUILT), rebuilt=self.REBUILT)[0]
        self.assertEqual(differences, [
            "the ledger activeDigest is not the package rebuilt for this release",
            "the package ledger still names a change to apply"])

    # The keyed collections of the v0.46.0 starter project, as that release
    # wrote them.
    LIST_FORM = {
        "project": {"id": "starter", "version": "1"},
        "providers": [{"id": "mail-relay", "type": "smtp"},
                      {"id": "sms-gateway", "type": "http", "idempotentSubmit": True}],
        "senderProfiles": [{"id": "transactional", "channel": "email",
                            "provider": "mail-relay", "sender": "notices@example.org"}],
        "templates": [{"id": "appointment-reminder", "version": "1"}],
        "accessProfiles": [{"id": "operations", "actsAs": "operator",
                            "requesterClients": ["operations-console"]}],
    }
    MAP_FORM = {
        "project": {"id": "starter", "version": "1"},
        "providers": {"mail-relay": {"type": "smtp"},
                      "sms-gateway": {"type": "http", "idempotentSubmit": True}},
        "senderProfiles": {"transactional": {"channel": "email", "provider": "mail-relay",
                                             "sender": "notices@example.org"}},
        "templates": [{"id": "appointment-reminder", "version": "1"}],
        "accessProfiles": {"operations": {"actsAs": "operator",
                                          "requesterClients": ["operations-console"]}},
    }

    def test_the_rewrite_keys_each_collection_by_id_and_keeps_templates_a_list(self) -> None:
        project = json.loads(json.dumps(self.LIST_FORM))
        self.assertTrue(MODULE.messaging_collections_as_maps(project))
        self.assertEqual(project, self.MAP_FORM)

    def test_a_project_in_map_form_is_left_as_written(self) -> None:
        project = json.loads(json.dumps(self.MAP_FORM))
        self.assertFalse(MODULE.messaging_collections_as_maps(project))
        self.assertEqual(project, self.MAP_FORM)

    def test_the_rewrite_refuses_an_entry_it_cannot_key(self) -> None:
        for entries, named in (
                ([{"type": "smtp"}], r"providers\[0\] has no id"),
                ([{"id": 7, "type": "smtp"}], r"providers\[0\] has no id"),
                (["mail-relay"], r"providers\[0\] has no id"),
                ([{"id": "mail-relay"}, {"id": "mail-relay"}], "writes 'mail-relay' twice")):
            with self.subTest(entries=entries):
                with self.assertRaisesRegex(Error, named):
                    MODULE.messaging_collections_as_maps({"providers": entries})

    def rewrite(self, project: dict[str, Any], built: dict[str, Any],
                release: tuple[int, int, int] | None = None
                ) -> tuple[str | None, Any, Any, dict[str, Any], dict[str, Any]]:
        """Run rewrite_in_map_form over `project` with a faked side whose
        package report is `built`. Returns its result, the side, the
        Messaging object, and the project and runtime documents it left."""
        with tempfile.TemporaryDirectory() as directory, \
                unittest.mock.patch.object(MODULE, "dump_yaml", dump_json), \
                unittest.mock.patch.object(MODULE, "load_yaml", load_json):
            root = Path(directory)
            messaging = self.messaging(root)
            messaging.work, messaging.project = root, root / "project"
            messaging.package = root / "package"
            messaging.project.mkdir()
            dump_json(messaging.project / "messaging.yaml", project)
            dump_json(messaging.runtime, {"package": {"root": str(messaging.package)},
                                          "identity": {"databaseId": "rehearsal"}})
            side = unittest.mock.Mock(release=release)
            side.run_json.return_value = built
            self.printed = io.StringIO()
            try:
                with contextlib.redirect_stdout(self.printed):
                    result = messaging.rewrite_in_map_form(side)
            finally:
                self.root = root
                self.left = (load_json(messaging.project / "messaging.yaml"),
                             load_json(messaging.runtime))
        return result, side, messaging, *self.left

    def test_the_rewrite_rebuilds_the_package_and_points_the_runtime_at_it(self) -> None:
        result, side, messaging, project, runtime = self.rewrite(
            self.LIST_FORM, {"ok": True, "projectDigest": self.REBUILT})
        rebuilt = self.root / "package-map-form"
        self.assertEqual(result, self.REBUILT)
        self.assertEqual(project, self.MAP_FORM)
        self.assertEqual(runtime, {"package": {"root": str(rebuilt)},
                                   "identity": {"databaseId": "rehearsal"}})
        self.assertEqual(messaging.package, rebuilt)
        self.assertEqual(side.run.call_args_list, [
            unittest.mock.call("messagingctl", "check", str(self.root / "project")),
            unittest.mock.call("messagingctl", "check", "--package", str(rebuilt))])
        side.run_json.assert_called_once_with(
            "messagingctl", "--format", "json", "package", str(self.root / "project"),
            "--output", str(rebuilt))
        self.assertEqual(self.printed.getvalue(),
                         "messaging: rewrote providers, senderProfiles, accessProfiles "
                         "in map form and rebuilt the package\n")

    def test_a_project_in_map_form_keeps_the_package_the_previous_release_built(self) -> None:
        result, side, messaging, project, runtime = self.rewrite(self.MAP_FORM, {})
        self.assertIsNone(result)
        self.assertEqual(project, self.MAP_FORM)
        self.assertEqual(runtime["package"], {"root": str(self.root / "package")})
        self.assertEqual(messaging.package, self.root / "package")
        side.run.assert_not_called()
        side.run_json.assert_not_called()
        self.assertEqual(self.printed.getvalue(), "")

    def test_a_package_report_without_a_digest_is_refused(self) -> None:
        for built in ({"ok": True}, {"ok": True, "projectDigest": None}):
            with self.subTest(built=built):
                with self.assertRaisesRegex(Error, "projectDigest"):
                    self.rewrite(self.LIST_FORM, built)

    def test_the_runtime_reads_scopes_from_the_claim_the_sender_token_carries(self) -> None:
        # One runtime file serves both sides, so it names the scope claim
        # rather than relying on a default that differs between releases.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            messaging = self.messaging(root)
            messaging.project, messaging.package = root / "project", root / "package"
            messaging.secrets, messaging.audit, messaging.port = root, root, 1
            with unittest.mock.patch.object(MODULE, "dump_yaml") as dump:
                messaging.author(unittest.mock.Mock(release=None))
        document = dump.call_args.args[1]
        claim = document["authentication"]["oidc"]["issuers"]["main"]["scopeClaim"]
        self.assertEqual(MODULE.MESSAGING_SENDER[claim], "messaging:send")

    def test_each_side_reads_the_issuer_in_the_shape_its_release_defines(self) -> None:
        # Fixed releases, so a threshold set to the wrong release fails here.
        for release, as_set in (
            ((0, 48, 0), False),
            ((0, 49, 0), True),
            (None, True),
        ):
            with self.subTest(release=release):
                self.assertEqual(MODULE.messaging_uses_issuer_set(release), as_set)

    def test_the_upgrade_moves_the_issuer_into_the_set_the_old_side_wrote_flat(self) -> None:
        earlier = (0, 48, 0)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            messaging = self.messaging(root)
            messaging.project, messaging.package = root / "project", root / "package"
            messaging.secrets, messaging.audit, messaging.port = root, root, 1
            with unittest.mock.patch.object(MODULE, "dump_yaml", dump_json), \
                    unittest.mock.patch.object(MODULE, "load_yaml", load_json):
                messaging.author(unittest.mock.Mock(release=earlier))
                written = dict(load_json(messaging.runtime)["authentication"]["oidc"])
                messaging.move_issuer_into_set(unittest.mock.Mock(release=None))
                upgraded = dict(load_json(messaging.runtime)["authentication"]["oidc"])
                # The move is idempotent: a file already in the set stays.
                messaging.move_issuer_into_set(unittest.mock.Mock(release=None))
                again = dict(load_json(messaging.runtime)["authentication"]["oidc"])
        self.assertNotIn("issuers", written)
        self.assertEqual(upgraded, {"issuers": {"main": written}})
        self.assertEqual(again, upgraded)

    def test_each_side_reads_the_database_ca_bundle_under_its_own_key(self) -> None:
        # Fixed releases, so a threshold set to the wrong release fails here.
        for release, key in (
            ((0, 46, 1), "trustedRootCertificateRef"),
            ((0, 47, 0), "caBundleRef"),
            ((0, 48, 0), "caBundleRef"),
            (None, "caBundleRef"),
        ):
            with self.subTest(release=release):
                self.assertEqual(MODULE.database_ca_bundle_key(release), key)

    def test_the_upgrade_renames_the_database_ca_bundle_key_the_old_side_wrote(self) -> None:
        earlier = (0, 46, 1)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            messaging = self.messaging(root)
            messaging.project, messaging.package = root / "project", root / "package"
            messaging.secrets, messaging.audit, messaging.port = root, root, 1
            with unittest.mock.patch.object(MODULE, "dump_yaml", dump_json), \
                    unittest.mock.patch.object(MODULE, "load_yaml", load_json):
                messaging.author(unittest.mock.Mock(release=earlier))
                written = dict(load_json(messaging.runtime)["database"])
                messaging.rename_database_ca_bundle(unittest.mock.Mock(release=None))
                upgraded = dict(load_json(messaging.runtime)["database"])
        reference = "secret:file/postgres-ca.pem"
        self.assertEqual(written.pop("trustedRootCertificateRef"), reference)
        self.assertEqual(upgraded.pop("caBundleRef"), reference)
        self.assertEqual(written, upgraded)

    def test_each_side_checks_an_editable_messaging_project_with_its_release_grammar(self) -> None:
        project = Path("/tmp/messaging-project")
        for release, expected in (
            ((0, 59, 0), ("--project", str(project))),
            ((0, 60, 0), (str(project),)),
            (None, (str(project),)),
        ):
            with self.subTest(release=release):
                self.assertEqual(
                    MODULE.messaging_check_project_args(release, project),
                    expected,
                )

    def test_author_preserves_project_flag_on_previous_release_and_uses_positional_on_current(self) -> None:
        cases = (
            ((0, 59, 0), ("--project",)),
            ((0, 60, 0), ()),
            (None, ()),
        )
        for release, project_prefix in cases:
            with self.subTest(release=release), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                messaging = self.messaging(root)
                messaging.project, messaging.package = root / "project", root / "package"
                messaging.secrets, messaging.audit, messaging.port = root, root, 1
                side = unittest.mock.Mock(release=release)
                with unittest.mock.patch.object(MODULE, "dump_yaml"):
                    messaging.author(side)
                self.assertEqual(side.run.call_args_list, [
                    unittest.mock.call("messagingctl", "init", str(messaging.project)),
                    unittest.mock.call("messagingctl", "check", *project_prefix, str(messaging.project)),
                    unittest.mock.call("messagingctl", "package", str(messaging.project),
                                       "--output", str(messaging.package)),
                    unittest.mock.call("messagingctl", "check", "--package", str(messaging.package)),
                ])

    def test_rewrite_preserves_project_flag_when_run_with_previous_release_side(self) -> None:
        _result, side, _messaging, _project, _runtime = self.rewrite(
            self.LIST_FORM, {"ok": True, "projectDigest": self.REBUILT}, release=(0, 59, 0))
        rebuilt = self.root / "package-map-form"
        self.assertEqual(side.run.call_args_list, [
            unittest.mock.call("messagingctl", "check", "--project", str(self.root / "project")),
            unittest.mock.call("messagingctl", "check", "--package", str(rebuilt)),
        ])


# JSON is YAML, so the runtime document round-trips without PyYAML.




@unittest.mock.patch.object(MODULE, "dump_yaml", dump_json)
@unittest.mock.patch.object(MODULE, "load_yaml", load_json)
class EvidenceRetentionTest(unittest.TestCase):
    def test_snapshot_detects_equal_count_rewrite_and_sealed_segment_changes(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            authority = root / "authority"
            authority.mkdir()
            state = authority / "authority-state.json"
            state.write_bytes(b"committed")
            audit = root / "evidence.jsonl"
            audit.write_bytes(b"one\ntwo\n")
            sealed = audit.with_name(audit.name + ".00000002")
            sealed.write_bytes(b"sealed\n")
            activation = root / "evidence.activation.jsonl"
            activation.write_bytes(b"applied\n")
            activation_sealed = root / "evidence.activation.jsonl.00000002"
            activation_sealed.write_bytes(b"activation request\n")
            before = MODULE.evidence_snapshot(authority, audit)
            for path, changed in ((state, b"modified"), (audit, b"two\none\n"),
                                  (sealed, b"seal\n"), (activation, b"other\n"),
                                  (activation_sealed, b"changed\n")):
                original = path.read_bytes()
                path.write_bytes(changed)
                self.assertNotEqual(before, MODULE.evidence_snapshot(authority, audit))
                path.write_bytes(original)
            replacement = root / "replacement"
            replacement.write_bytes(sealed.read_bytes())
            replacement.replace(sealed)
            self.assertNotEqual(before, MODULE.evidence_snapshot(authority, audit))
            before = MODULE.evidence_snapshot(authority, audit)
            audit.with_name(audit.name + ".00000010").write_bytes(b"extra\n")
            self.assertNotEqual(before, MODULE.evidence_snapshot(authority, audit))
            for missing in (sealed, activation_sealed):
                original = missing.read_bytes()
                baseline = MODULE.evidence_snapshot(authority, audit)
                missing.unlink()
                self.assertNotEqual(baseline, MODULE.evidence_snapshot(authority, audit))
                missing.write_bytes(original)
            for missing in (audit, activation):
                original = missing.read_bytes()
                missing.unlink()
                with self.assertRaises(Error):
                    MODULE.evidence_snapshot(authority, audit)
                missing.write_bytes(original)

    def test_snapshot_requires_committed_state_and_a_nonempty_stream(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            audit = root / "evidence.jsonl"
            with self.assertRaises(Error):
                MODULE.evidence_snapshot(root, audit)
            (root / "authority-state.json").write_bytes(b"committed")
            audit.touch()
            with self.assertRaises(Error):
                MODULE.evidence_snapshot(root, audit)


class EvidencePackageTest(unittest.TestCase):
    def test_authoring_reuses_the_target_public_key_directory(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            evidence = MODULE.Evidence.__new__(MODULE.Evidence)
            evidence.project = root / "project"
            evidence.target = root / "target"
            evidence.candidate = root / "candidate"
            evidence.issuer = "https://issuer.example.test"
            evidence.signing_jwk = {"kid": "synthetic-transit"}
            public_keys = evidence.target / "public-keys"
            public_keys.mkdir(parents=True)
            existing = public_keys / "existing.jwk.json"
            existing.write_text("existing public key")
            dump_json(evidence.target / "target.yaml", {})
            dump_json(evidence.target / "authority.yaml", {"accessProfiles": {}})
            evidence.deployment_target = lambda document: document
            evidence.package = unittest.mock.Mock()
            side = unittest.mock.Mock(release=None)
            with unittest.mock.patch.object(MODULE, "evidence_production_target",
                                            return_value={"authority": "authority.yaml"}):
                evidence.author(side)
            self.assertEqual(existing.read_text(), "existing public key")
            self.assertEqual(load_json(public_keys / "synthetic-transit.jwk.json"),
                             evidence.signing_jwk)
            evidence.package.assert_called_once_with(side, evidence.candidate)

    ALREADY_ACTIVE = "target authority revision is already active"
    REVISION = "sha256:" + "a" * 64
    DIGEST = "sha256:" + "b" * 64
    PACKAGE = "sha256:" + "c" * 64
    RUNTIME_ALPHA = "id.registrystack.org/formats/evidence/runtime/v1alpha1"
    RUNTIME_STABLE = "id.registrystack.org/formats/evidence/runtime/v1"
    CURRENT_PROJECT = {"kind": "EvidenceProject", "project": {"id": "local-evidence",
                       "version": "1"},
                       "functions": {"derive-record-status": {"source": "functions/derive.rhai"}},
                       "sources": {"record-status": {"connection": "starter-source"}}}

    def deployment(self) -> Any:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        evidence = MODULE.Evidence.__new__(MODULE.Evidence)
        evidence.work = Path(directory.name).resolve()
        for name in ("target", "project", "audit"):
            setattr(evidence, name, (evidence.work / name))
            getattr(evidence, name).mkdir()
        evidence.runtime = evidence.work / "runtime.yaml"
        evidence.installed = evidence.work / "installed"
        evidence.candidate = evidence.work / "candidate"
        return evidence

    def packaged_side(self, evidence: Any, *, failure: str | None = None,
                      preseed: str | None = None, sequence: int = 1,
                      api_version: str = RUNTIME_STABLE) -> Any:
        side = unittest.mock.Mock()

        def run(binary: str, *args: str) -> Any:
            if binary == "evidencectl":
                candidate = evidence.candidate
                (candidate / "bundle").mkdir(parents=True)
                authority = evidence.target / ".generated/authority"
                if preseed == "alias":
                    authority.parent.mkdir()
                    authority.symlink_to(evidence.target, target_is_directory=True)
                if preseed == "state":
                    authority.mkdir(parents=True)
                    (authority / "authority-state.json").write_bytes(b"preseeded")
                if preseed == "audit":
                    (evidence.audit / "evidence.jsonl.00000001").touch()
                dump_json(candidate / "runtime.yaml", {
                    "apiVersion": api_version,
                    "kind": "EvidenceRuntimeConfig",
                    "package": {"root": str(evidence.installed / "bundle"),
                                "expectedDigest": self.PACKAGE},
                    "sourceExtracts": {"record-status": {
                        "path": str(evidence.work / "record-status.sqlite")}},
                    "authority": {"root": str(authority)},
                    "audit": {"path": str(evidence.audit / "evidence.jsonl"), "retentionDays": 90}})
                (candidate / "compiled-authority.yaml").write_text("complete authority")
                return unittest.mock.Mock(stdout="")
            if args[:2] == ("authority", "history"):
                row = f"1 {self.REVISION} {self.DIGEST} {self.PACKAGE}\n"
                return unittest.mock.Mock(stdout=row)
            if failure:
                raise Error(failure)
            line = f"ACTIVATED {self.REVISION} {self.DIGEST} sequence={sequence}\n"
            return unittest.mock.Mock(stdout=line)

        side.run.side_effect = run
        return side

    def test_existing_install_is_refused_and_left_intact(self) -> None:
        evidence = self.deployment()
        evidence.installed.mkdir()
        previous = evidence.installed / "old-bundle"
        previous.write_bytes(b"old")
        side = self.packaged_side(evidence)
        with self.assertRaisesRegex(Error, "already installed"):
            evidence.package(side, evidence.candidate)
        side.run.assert_not_called()
        self.assertEqual(previous.read_bytes(), b"old")

    def test_fresh_install_refuses_aliases_and_preexisting_state_or_audit(self) -> None:
        for preseed in ("alias", "state", "audit"):
            with self.subTest(preseed=preseed):
                evidence = self.deployment()
                side = self.packaged_side(evidence, preseed=preseed)
                with self.assertRaises(Error):
                    evidence.package(side, evidence.candidate)
                self.assertEqual(side.run.call_count, 1)
                self.assertFalse(evidence.runtime.exists())

    def test_any_activation_failure_or_wrong_sequence_refuses_the_upgrade(self) -> None:
        for failure in (self.ALREADY_ACTIVE, "applied but unaudited", "wrong package", None):
            with self.subTest(failure=failure):
                evidence = self.deployment()
                side = self.packaged_side(evidence, failure=failure, sequence=2)
                with self.assertRaises(Error):
                    evidence.package(side, evidence.candidate)
                self.assertEqual(side.run.call_count, 2)

    def test_fresh_install_acknowledges_activation_and_reads_history(self) -> None:
        evidence = self.deployment()
        side = self.packaged_side(evidence)
        evidence.package(side, evidence.candidate)
        self.assertEqual(MODULE.evidence_history(side, evidence.runtime, evidence.activation),
                         (self.REVISION, self.DIGEST, self.PACKAGE))
        package, activate, history = side.run.call_args_list
        self.assertEqual(package.args[:2], ("evidencectl", "package"))
        self.assertEqual(activate.args[:3], ("evidence", "authority", "activate"))
        self.assertEqual(history.args[:3], ("evidence", "authority", "history"))
        self.assertEqual(evidence.runtime.stat().st_mode & 0o222, 0)
        row = f"1 {self.REVISION} {self.DIGEST} {self.PACKAGE}\n"
        for output in (row * 2, row.replace("1 ", "2 ", 1),
                       row.replace(self.DIGEST, self.PACKAGE),
                       row.replace(self.PACKAGE, "unlabelled")):
            with self.subTest(output=output):
                side.run.side_effect = None
                side.run.return_value.stdout = output
                with self.assertRaisesRegex(Error, "history"):
                    MODULE.evidence_history(side, evidence.runtime, evidence.activation)

    def test_the_upgrade_moves_a_previous_release_project_to_the_current_shape(self) -> None:
        earlier = {"kind": "EvidenceProject", "id": "local-evidence",
                   "functions": [{"id": "derive-record-status",
                                  "source": "functions/derive.rhai"}],
                   "sources": {"record-status": {"connection": "starter-source"}}}
        evidence = self.deployment()
        dump_json(evidence.project / "evidence.yaml", earlier)
        evidence.move_project_to_current_shape()
        self.assertEqual(MODULE.load_yaml(evidence.project / "evidence.yaml"),
                         self.CURRENT_PROJECT)

    def test_the_upgrade_leaves_a_current_project_as_written(self) -> None:
        evidence = self.deployment()
        path = evidence.project / "evidence.yaml"
        dump_json(path, self.CURRENT_PROJECT)
        before = path.read_bytes()
        evidence.move_project_to_current_shape()
        self.assertEqual(path.read_bytes(), before)

    def test_a_previous_release_function_list_entry_without_an_id_is_refused(self) -> None:
        evidence = self.deployment()
        earlier = {"kind": "EvidenceProject", "id": "local-evidence",
                   "functions": [{"source": "functions/derive.rhai"}]}
        dump_json(evidence.project / "evidence.yaml", earlier)
        with self.assertRaisesRegex(Error, "Function entry 1 .* has no `id`"):
            evidence.move_project_to_current_shape()

    def authored(self, evidence: Any, legacy: bool) -> tuple[dict, dict, dict]:
        issuer = {"issuer": "https://127.0.0.1:9443", "audience": "urn:fixture:audience",
                  "algorithms": ["RS256"], "jwksSource": {"type": "uri"},
                  "maximumTokenLifetimeSeconds": 300, "tlsTrustProfile": "rehearsal"}
        oidc = {"requiredScopes": ["evidence:request"], "principalClaim": "sub"}
        if legacy:
            oidc.update(issuer, tokenTypes=["at+jwt"])
        else:
            oidc["issuers"] = {"primary": {**issuer, "actorKind": "service",
                                          "accessTokenType": "at+jwt"}}
        target = {"authentication": {"oidc": oidc}, "listener": {"bind": "127.0.0.1:1"},
                  "package": {"root": str(evidence.installed / "bundle")},
                  "audit": {"path": str(evidence.audit / "evidence.jsonl"), "retentionDays": 90},
                  "authority": "authority.yaml", "connections": {"source": {}},
                  "secretProviders": {"file": {"root": str(evidence.project / ".generated/secrets")}}}
        profile = "selectorProfile" if legacy else "lookup"
        authority = {"accessProfiles": {"service": {"grants": [
            {"subjects": [{"role": "subject", profile: "record-reference"}]}]}}}
        project = {**self.CURRENT_PROJECT, ("selectorProfiles" if legacy else "lookups"): {
            "record-reference": {}}}
        if not legacy:
            project["derivations"] = project.pop("functions")
        reference = "function" if legacy else "derivation"
        project["assertionDefinitions"] = {"record-status": {"derive": {
            reference: "derive-record-status", "parameters": {"mode": "read"}}}}
        dump_json(evidence.target / "target.yaml", target)
        dump_json(evidence.target / "authority.yaml", authority)
        dump_json(evidence.project / "evidence.yaml", project)
        for path in (evidence.project, evidence.target):
            (path / ".generated").mkdir()
            (path / ".generated/excluded").touch()
        return project, target, authority

    def test_stage_copies_authoring_migrates_legacy_and_leaves_current_shape_alone(self) -> None:
        for legacy in (True, False):
            with self.subTest(legacy=legacy):
                evidence = self.deployment()
                project, target, authority = self.authored(evidence, legacy)
                current = evidence.stage_upgrade()
                migrated_project = MODULE.load_yaml(current.project / "evidence.yaml")
                self.assertEqual(migrated_project["lookups"], {"record-reference": {}})
                self.assertNotIn("selectorProfiles", migrated_project)
                self.assertEqual(migrated_project["derivations"], {
                    "derive-record-status": {"source": "functions/derive.rhai"}})
                self.assertNotIn("functions", migrated_project)
                self.assertEqual(migrated_project["assertionDefinitions"], {
                    "record-status": {"derive": {"derivation": "derive-record-status",
                                                "parameters": {"mode": "read"}}}})
                migrated_target = MODULE.load_yaml(current.target / "target.yaml")
                oidc = migrated_target["authentication"]["oidc"]
                self.assertEqual(oidc["requiredScopes"], ["evidence:request"])
                self.assertEqual(oidc["principalClaim"], "sub")
                self.assertNotIn("issuer", oidc)
                issuer = oidc["issuers"]["primary"]
                self.assertEqual(issuer["actorKind"], "service")
                self.assertEqual(issuer["accessTokenType"], "at+jwt")
                self.assertEqual(issuer["tlsTrustProfile"], "rehearsal")
                self.assertEqual(migrated_target["secretProviders"], target["secretProviders"])
                self.assertEqual(migrated_target["connections"], target["connections"])
                self.assertNotEqual(migrated_target["audit"], target["audit"])
                self.assertNotEqual(migrated_target["package"], target["package"])
                self.assertFalse((current.project / ".generated").exists())
                self.assertFalse((current.target / ".generated").exists())
                grant, = current.authority["accessProfiles"]["service"]["grants"]
                self.assertEqual(grant["subjects"], [{"role": "subject", "lookup": "record-reference"}])
                self.assertEqual(load_json(evidence.project / "evidence.yaml"), project)
                self.assertEqual(load_json(evidence.target / "target.yaml"), target)
                self.assertEqual(load_json(evidence.target / "authority.yaml"), authority)
                if not legacy:
                    self.assertEqual((current.project / "evidence.yaml").read_bytes(),
                                     (evidence.project / "evidence.yaml").read_bytes())
                    self.assertEqual((current.target / "authority.yaml").read_bytes(),
                                     (evidence.target / "authority.yaml").read_bytes())

    def test_dual_migration_keys_are_refused(self) -> None:
        for section in ("project", "derivation-map", "derivation-reference", "target", "authority"):
            with self.subTest(section=section):
                evidence = self.deployment()
                project, target, authority = self.authored(evidence, True)
                if section == "project":
                    project["lookups"] = {}
                    dump_json(evidence.project / "evidence.yaml", project)
                if section == "derivation-map":
                    project["derivations"] = {}
                    dump_json(evidence.project / "evidence.yaml", project)
                if section == "derivation-reference":
                    derive = project["assertionDefinitions"]["record-status"]["derive"]
                    derive["derivation"] = "ambiguous"
                    dump_json(evidence.project / "evidence.yaml", project)
                if section == "target":
                    target["authentication"]["oidc"]["issuers"] = {}
                    dump_json(evidence.target / "target.yaml", target)
                if section == "authority":
                    subject = authority["accessProfiles"]["service"]["grants"][0]["subjects"][0]
                    subject["lookup"] = "ambiguous"
                    dump_json(evidence.target / "authority.yaml", authority)
                with self.assertRaisesRegex(Error, "both|mixes"):
                    evidence.stage_upgrade()


    def test_the_leg_separates_preservation_and_fresh_use_in_both_provenance_modes(self) -> None:
        for release in ((0, 48, 0), None):
            with self.subTest(release=release):
                evidence = self.deployment()
                self.authored(evidence, legacy=release is not None)
                events = []
                evidence.transit = unittest.mock.Mock()
                evidence.transit.historical_key_version_requests.return_value = contextlib.nullcontext()
                evidence.stop = unittest.mock.Mock()
                old = self.packaged_side(evidence)
                old.release = release
                new = unittest.mock.Mock(release=None)
                report = {"fromProvenance": "cosign and SHA256SUMS verified" if release
                          else "this source's build, no published predecessor"}

                deployments = {}

                def write_pair(path: Path, label: str, activation: bool) -> None:
                    entries = EvidenceUseTest.audit_entries(label)
                    pair = entries[:2] if activation else entries[2:]
                    if release and label == "old":
                        for entry in pair:
                            entry.pop("posture")
                        if not activation:
                            for entry in pair:
                                entry["record"]["subjects"] = [
                                    {"role": "subject", "selectorProfile": "record-reference"}]
                    if label == "old":
                        sealed = path.with_name(path.name + ".00000002")
                        sealed.write_text(json.dumps(pair.pop(0)) + "\n")
                    path.write_text("".join(json.dumps(entry) + "\n" for entry in pair))

                def seed_old(side: Any) -> None:
                    evidence.package(side, evidence.candidate)
                    authority, _, audit = evidence.runtime_paths(MODULE.load_yaml(evidence.runtime))
                    authority.mkdir(parents=True)
                    (authority / "authority-state.json").write_bytes(b"retained")
                    write_pair(audit.with_name("evidence.activation.jsonl"), "old", True)
                    deployments["old"] = evidence
                    events.append("author old")

                install = MODULE.Evidence.package

                def package_current(deployment: Any, side: Any, candidate: Path) -> None:
                    self.assertNotEqual(deployment.runtime, evidence.runtime)
                    self.assertNotEqual(deployment.installed, evidence.installed)
                    self.assertNotEqual(deployment.audit, evidence.audit)
                    side.run.side_effect = self.packaged_side(deployment).run.side_effect
                    install(deployment, side, candidate)
                    _, _, audit = deployment.runtime_paths(MODULE.load_yaml(deployment.runtime))
                    write_pair(audit.with_name("evidence.activation.jsonl"), "current", True)
                    self.assertTrue(audit.is_relative_to(evidence.work / "current"))
                    deployments["current"] = deployment
                    events.append("activate current")

                def signed_use(side: Any, nonce: str, *, runtime: Path,
                               current: bool) -> tuple[str, str]:
                    self.assertEqual(current, side is new or release is None)
                    label = "current" if side is new else "old"
                    events.append(f"use {label}")
                    deployment = deployments[label]
                    self.assertEqual(runtime, deployment.runtime)
                    _, _, audit = deployment.runtime_paths(MODULE.load_yaml(runtime))
                    write_pair(audit, label, False)
                    return label, "verified-key"

                stage_upgrade = evidence.stage_upgrade

                def stage() -> Any:
                    deployment = stage_upgrade()
                    deployment.package = lambda *args: package_current(deployment, *args)
                    return deployment

                evidence.author = seed_old
                evidence.signed_use = signed_use
                evidence.stage_upgrade = stage
                with unittest.mock.patch.object(MODULE, "Evidence", return_value=evidence):
                    MODULE.rehearse_evidence(evidence.work, None, None, old, new, report)
                self.assertEqual(events, ["author old", "use old", "activate current", "use current"])
                self.assertEqual(report["evidence"]["retainedPredecessor"]["auditFileCounts"],
                                 {"service": 2, "activation": 2})
                self.assertEqual(report["evidence"]["freshCurrent"]["auditFileCounts"],
                                 {"service": 1, "activation": 1})
                self.assertEqual(report["evidence"]["scope"],
                                 "v0.48.0 transition" if release else "current-source only")
                self.assertTrue(report["evidence"]["retainedPredecessor"]["authorityAndAuditBytesEqual"])
                self.assertTrue(report["evidence"]["freshCurrent"]["signedAssertionVerified"])
                self.assertEqual(evidence.transit.historical_key_version_requests.call_count,
                                 int(release is not None))

    def test_the_successor_uses_a_stable_config_for_the_retained_deployment(self) -> None:
        invalid_version = "registry.registrystack.org/evidence-runtime/v1alpha1"
        for release, api_version, replace_audit, expected_error in (
            ((0, 49, 0), self.RUNTIME_ALPHA, False, None),
            ((0, 52, 0), self.RUNTIME_ALPHA, False, None),
            ((0, 52, 0), self.RUNTIME_ALPHA, True, "retained Evidence state or audit changed"),
            ((0, 52, 0), invalid_version, False, "unexpected apiVersion"),
            ((0, 53, 0), self.RUNTIME_STABLE, False, None),
        ):
            with self.subTest(release=release, api_version=api_version, replace_audit=replace_audit):
                evidence = self.deployment()
                evidence.transit = unittest.mock.Mock()
                evidence.stage_upgrade = unittest.mock.Mock()
                evidence.stop = unittest.mock.Mock()
                old = self.packaged_side(evidence, api_version=api_version)
                old.release = release
                new = self.packaged_side(evidence)
                report = {}
                predecessor_runtime = b""
                successor_runtime = None

                def author(side: Any) -> None:
                    nonlocal predecessor_runtime
                    self.assertIs(side, old)
                    evidence.package(side, evidence.candidate)
                    predecessor_runtime = evidence.runtime.read_bytes()
                    authority, _, audit = evidence.runtime_paths(MODULE.load_yaml(evidence.runtime))
                    authority.mkdir(parents=True)
                    (authority / "authority-state.json").write_bytes(b"retained")
                    activation = EvidenceUseTest.audit_entries("old")[:2]
                    MODULE.evidence_activation_audit(audit).write_text(
                        "".join(json.dumps(entry) + "\n" for entry in activation))

                nonces = []

                def signed_use(side: Any, nonce: str, *, runtime: Path,
                               current: bool) -> tuple[str, str]:
                    nonlocal successor_runtime
                    self.assertTrue(current)
                    nonces.append(nonce)
                    document = MODULE.load_yaml(runtime)
                    self.assertEqual(document["apiVersion"],
                                     api_version if side is old else self.RUNTIME_STABLE)
                    if side is old:
                        self.assertEqual(runtime, evidence.runtime)
                    else:
                        successor_runtime = runtime
                        self.assertEqual(runtime.name, "runtime.yaml")
                        self.assertNotEqual(runtime, evidence.runtime)
                        self.assertEqual(runtime.parent, evidence.work / "successor-runtime")
                        self.assertEqual(runtime.parent.stat().st_mode & 0o777, 0o700)
                        self.assertEqual(runtime.stat().st_mode & 0o777, 0o444)
                        predecessor = MODULE.load_yaml(evidence.runtime)
                        self.assertEqual(evidence.runtime_paths(document),
                                         evidence.runtime_paths(predecessor))
                        self.assertEqual(document, {**predecessor, "apiVersion": self.RUNTIME_STABLE})
                    _, _, audit = evidence.runtime_paths(document)
                    label = "old" if side is old else "current"
                    pair = EvidenceUseTest.audit_entries(label)[2:]
                    if side is new:
                        for entry in pair:
                            entry["eventId"] += "-current"
                            entry["correlation"] = "request-current"
                            entry["record"]["operation"] = "request-current"
                    with audit.open("w" if side is old or replace_audit else "a") as stream:
                        for entry in pair:
                            stream.write(json.dumps(entry) + "\n")
                    return label, "verified-key"

                evidence.author = author
                evidence.signed_use = signed_use
                with unittest.mock.patch.object(MODULE, "Evidence", return_value=evidence):
                    if expected_error:
                        with self.assertRaisesRegex(Error, expected_error):
                            MODULE.rehearse_evidence(evidence.work, None, None, old, new, report)
                    else:
                        MODULE.rehearse_evidence(evidence.work, None, None, old, new, report)
                self.assertEqual(len(set(nonces)), 1 if api_version == invalid_version else 2)
                self.assertEqual(evidence.runtime.read_bytes(), predecessor_runtime)
                old.run.assert_called_with("evidence", "authority", "history",
                                           "--runtime-config", str(evidence.runtime))
                evidence.stage_upgrade.assert_not_called()
                evidence.transit.historical_key_version_requests.assert_not_called()
                if expected_error:
                    new.run.assert_not_called()
                    self.assertNotIn("evidence", report)
                else:
                    new.run.assert_called_once_with("evidence", "authority", "history",
                                                    "--runtime-config", str(successor_runtime))
                    self.assertEqual(report["evidence"]["scope"], "in-place")
                    self.assertTrue(report["evidence"]["continuedCurrent"]["signedAssertionVerified"])


class EvidenceUseTest(unittest.TestCase):
    HISTORY = EvidencePackageTest.REVISION, EvidencePackageTest.DIGEST, EvidencePackageTest.PACKAGE

    @classmethod
    def audit_entries(cls, evidence_id: str = "signed") -> list[dict[str, Any]]:
        revision, digest, package = cls.HISTORY
        activation = {"event": "evidence.authority-activation", "activationId": "activation"}
        use = {"operation": "request", "authorityRevision": revision, "bundleRevision": package,
               "subjects": [{"role": "subject", "lookup": "record-reference"}],
               "assuranceProfile": "production", "requirement": MODULE.EVIDENCE_REQUIREMENT,
               "purpose": MODULE.EVIDENCE_PURPOSE, "responseProtection": "signed"}
        records = [
            {**activation, "authorityRevision": revision, "authorityDigest": digest,
             "packageDigest": package},
            {**activation, "outcome": "applied", "activationSequence": 1},
            {**use, "phase": "access-attempt", "decision": "authorized"},
            {**use, "phase": "disclosure-release", "decision": "released",
             "evidenceId": evidence_id, "signingKeyId": "verified-key"},
        ]
        return [{"eventId": str(index), "time": "2026-11-30T00:00:00Z", "posture": "production",
                 "schema": "evidence-activation-audit/v1" if index < 2 else "registry.evidence.audit/v3",
                 "correlation": "activation" if index < 2 else "request",
                 "phase": "response" if index % 2 else "request", "record": record}
                for index, record in enumerate(records)]

    def test_audit_requires_both_ordered_pairs_with_matching_identity_and_production_posture(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            audit = Path(directory) / "evidence.jsonl"

            activation = audit.with_name("evidence.activation.jsonl")

            def publish(entries: list[dict[str, Any]]) -> None:
                for active, pair in ((activation, entries[:2]), (audit, entries[2:])):
                    for path, segment in ((active.with_name(active.name + ".00000002"), pair[:1]),
                                          (active.with_name(active.name + ".00000010"), pair[1:]),
                                          (active, [])):
                        path.write_text("".join(json.dumps(entry) + "\n" for entry in segment))

            entries = self.audit_entries()
            publish(entries)
            MODULE.verify_evidence_audit(audit, self.HISTORY, "signed", "verified-key", current=True)
            for index, field, value in ((0, "authorityDigest", "wrong"),
                                        (0, "packageDigest", "wrong"),
                                        (1, "activationId", "wrong"),
                                        (1, "outcome", "refused"),
                                        (1, "activationSequence", 2),
                                        (2, "operation", "wrong"),
                                        (3, "authorityRevision", "wrong"),
                                        (3, "bundleRevision", "wrong"),
                                        (3, "evidenceId", "wrong"),
                                        (2, "responseProtection", "unsigned"),
                                        (3, "responseProtection", "unsigned"),
                                        (3, "signingKeyId", "different"),
                                        (3, "signingKeyId", None)):
                with self.subTest(index=index, field=field):
                    entries = self.audit_entries()
                    if value is None:
                        del entries[index]["record"][field]
                    else:
                        entries[index]["record"][field] = value
                    publish(entries)
                    with self.assertRaisesRegex(Error, "correlated"):
                        MODULE.verify_evidence_audit(audit, self.HISTORY, "signed", "verified-key", current=True)
            for field, value in (("schema", "registry.evidence.audit/v2"),
                                 ("posture", "development"), ("eventId", "2"),
                                 ("correlation", "wrong")):
                with self.subTest(field=field):
                    entries = self.audit_entries()
                    entries[3][field] = value
                    publish(entries)
                    with self.assertRaises(Error):
                        MODULE.verify_evidence_audit(audit, self.HISTORY, "signed", "verified-key", current=True)
            entries = self.audit_entries()
            for entry in entries:
                entry.pop("posture")
            for entry in entries[2:]:
                entry["record"]["subjects"] = [{"role": "subject", "selectorProfile": "record-reference"}]
            publish(entries)
            MODULE.verify_evidence_audit(audit, self.HISTORY, "signed", "verified-key", current=False)
            with self.assertRaises(Error):
                MODULE.verify_evidence_audit(audit, self.HISTORY, "signed", "verified-key", current=True)
            original = self.audit_entries()
            for missing in (activation, audit):
                publish(original)
                missing.unlink()
                with self.subTest(missing=missing.name), self.assertRaises(Error):
                    MODULE.verify_evidence_audit(audit, self.HISTORY, "signed", "verified-key",
                                                 current=True)
            for entries in (original[:-1], original[1:], original[2:] + original[:2],
                            original[:2][::-1] + original[2:], original[:2] + original[2:][::-1]):
                publish(entries)
                with self.assertRaises(Error):
                    MODULE.verify_evidence_audit(audit, self.HISTORY, "signed", "verified-key", current=True)

    def test_known_public_jwks_requires_http_success_and_exact_key(self) -> None:
        expected = {"kid": "expected"}
        MODULE.verify_evidence_jwks(200, {"keys": [expected]}, expected)
        for status, keys in ((401, [expected]), (200, [{"kid": "wrong"}]), (200, [])):
            with self.subTest(status=status, keys=keys), self.assertRaisesRegex(Error, "JWKS"):
                MODULE.verify_evidence_jwks(status, {"keys": keys}, expected)

    def test_signed_fixture_verifies_with_openssl_and_refuses_bad_nonce_or_signature(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            private = root / "private.pem"
            public = root / "public.pem"
            MODULE.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout",
                        "-out", str(private)])
            MODULE.run(["openssl", "ec", "-in", str(private), "-pubout", "-out", str(public)])
            kid = MODULE.ec_public_jwk(private)["kid"]
            header = {"alg": "ES256", "kid": kid, "typ": "evidence+jws",
                      "cty": "application/evidence+json"}
            payload = {"id": "signed", "requestNonce": "fresh", "audience": "audience",
                       "assuranceProfile": "production", "subjectBinding": "audience-scoped",
                       "supportsRequirement": MODULE.EVIDENCE_REQUIREMENT, "purpose": MODULE.EVIDENCE_PURPOSE,
                       "subjects": [{"role": "subject"}], "supportedValues": [
                           {"providesValueFor": "urn:example:concept:record-status:v1", "value": True}]}
            protected, encoded = (MODULE.b64url(json.dumps(value).encode()) for value in (header, payload))
            signature = MODULE.subprocess.run(
                ["openssl", "dgst", "-sha256", "-sign", str(private)],
                input=f"{protected}.{encoded}".encode(), check=True, capture_output=True).stdout
            raw = MODULE.ecdsa_der_to_raw(signature)
            body = {"protected": protected, "payload": encoded, "signature": MODULE.b64url(raw)}
            self.assertEqual(MODULE.verify_evidence_jws(body, "fresh", "audience", public, kid, root),
                             "signed")
            with self.assertRaisesRegex(Error, "signed fixture"):
                MODULE.verify_evidence_jws(body, "wrong", "audience", public, kid, root)
            with self.assertRaisesRegex(Error, "signed fixture"):
                MODULE.verify_evidence_jws(body, "fresh", "audience", public, "different-key", root)
            body["signature"] = MODULE.b64url(bytes([raw[0] ^ 1]) + raw[1:])
            with self.assertRaisesRegex(Error, "signed fixture"):
                MODULE.verify_evidence_jws(body, "fresh", "audience", public, kid, root)

    def test_current_serving_checks_dependencies_before_requesting_and_stops_on_failure(self) -> None:
        evidence = MODULE.Evidence.__new__(MODULE.Evidence)
        evidence.work = Path("/test")
        evidence.runtime = evidence.work / "runtime.yaml"
        successor_runtime = evidence.work / "successor-runtime" / "runtime.yaml"
        evidence.port = 1234
        evidence.request = unittest.mock.Mock(return_value=(403, {}, {"private": "ignored"}))
        order = unittest.mock.Mock()
        with unittest.mock.patch.object(MODULE, "Service", order.service):
            with self.assertRaisesRegex(Error, "HTTP 403"):
                evidence.signed_use(order.side, "fresh", runtime=successor_runtime, current=True)
        self.assertEqual(order.mock_calls, [
            unittest.mock.call.side.run("evidence", "check", "--runtime-config", str(successor_runtime),
                                        "--require-runtime-dependencies"),
            unittest.mock.call.service(order.side, "evidence", ["serve", "--runtime-config",
                                      str(successor_runtime)], Path("/test/evidence.log"),
                                      "http://127.0.0.1:1234/ready"),
            unittest.mock.call.service().stop(),
        ])


class EvidenceGrammarTest(unittest.TestCase):
    def test_tls_trust_input_is_immutable_before_packaging(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            work = root / "evidence"
            work.mkdir()
            (work / "transit-signing.pem").write_text("synthetic placeholder")
            ca_file = root / "ca.pem"
            ca_file.write_text("synthetic certificate placeholder")
            ca_file.chmod(0o644)
            with unittest.mock.patch.object(MODULE, "JwksServer"), \
                    unittest.mock.patch.object(MODULE, "TransitServer"), \
                    unittest.mock.patch.object(MODULE, "run"), \
                    unittest.mock.patch.object(MODULE, "ec_public_jwk"):
                MODULE.Evidence(work, unittest.mock.Mock(), root)
            self.assertEqual(ca_file.stat().st_mode & 0o222, 0)

    def test_project_authoring_uses_the_current_init_command(self) -> None:
        evidence = MODULE.Evidence.__new__(MODULE.Evidence)
        evidence.project = Path("/srv/project")
        side = unittest.mock.Mock()
        side.run.side_effect = Error("stop after project creation")
        with self.assertRaisesRegex(Error, "stop after project creation"):
            evidence.author(side)
        side.run.assert_called_once_with(
            "evidencectl", "init", "--transport", "sqlite-extract", "--profile", "local",
            "/srv/project")

    def test_target_authoring_matches_the_side_release_grammar(self) -> None:
        historical = (
            "evidencectl", "target", "new", "--local", "--project",
            "/srv/project", "/srv/target",
        )
        current = (
            "evidencectl", "target", "new", "/srv/target", "/srv/project",
            "--local",
        )
        cases = (
            ((0, 48, 0), historical),
            ((0, 59, 0), historical),
            ((0, 60, 0), current),
            (None, current),
        )
        for release, expected_target_new in cases:
            with self.subTest(release=release):
                evidence = MODULE.Evidence.__new__(MODULE.Evidence)
                evidence.project = Path("/srv/project")
                evidence.target = Path("/srv/target")
                side = MODULE.Side("from", Path("/srv/bin"), Path("/srv/ca.pem"), release)
                with unittest.mock.patch.object(
                    side,
                    "run",
                    side_effect=[None, Error("stop after target creation")],
                ) as run:
                    with self.assertRaisesRegex(Error, "stop after target creation"):
                        evidence.author(side)
                self.assertEqual(run.call_args_list, [
                    unittest.mock.call(
                        "evidencectl", "init", "--transport", "sqlite-extract", "--profile",
                        "local", "/srv/project",
                    ),
                    unittest.mock.call(*expected_target_new),
                ])

    def test_the_runtime_file_is_named_the_way_each_binary_reads_it(self) -> None:
        runtime = Path("/srv/runtime.yaml")
        self.assertEqual(MODULE.evidence_arguments(runtime, "check"),
                         ["check", "--runtime-config", "/srv/runtime.yaml"])

    def test_a_normalized_local_target_becomes_a_production_target(self) -> None:
        local = {
            "apiVersion": "id.registrystack.org/formats/evidence/target/v1alpha1",
            "kind": "EvidenceTarget", "id": "local", "project": "local-evidence",
            "authority": "authority.yaml", "assuranceProfile": "local",
            "service": {"providerId": "urn:example:provider:local-evidence",
                        "publicOrigin": "http://127.0.0.1:8080"},
            "signer": {"type": "local-jwk", "publicJwkFile": ".generated/secrets/key.json"},
            "authentication": {"oidc": {"issuer": "http://127.0.0.1:8081", "algorithms": ["ES256"]}},
        }
        production = MODULE.evidence_production_target(
            local, "https://127.0.0.1:9443", "public-keys/transit.jwk.json")
        self.assertEqual(production["kind"], "EvidenceTarget")
        self.assertEqual(production["authority"], "authority.yaml")
        self.assertEqual(production["assuranceProfile"], "production")
        self.assertEqual(production["service"]["publicOrigin"], MODULE.EVIDENCE_PUBLIC_ORIGIN)
        self.assertEqual(production["responseFormats"], ["signed-jws"])
        self.assertEqual(production["signer"], {"type": "transit", "algorithm": "ES256",
                         "publicJwkFile": "public-keys/transit.jwk.json"})
        self.assertEqual(production["authentication"]["oidc"]["algorithms"], ["RS256"])
        self.assertEqual(production["authentication"]["oidc"]["jwksSource"], {
            "type": "uri", "uri": "https://127.0.0.1:9443/oauth2/jwks"})
        self.assertEqual(local["assuranceProfile"], "local")

    def deployment_evidence(self, root: Path) -> Any:
        evidence = MODULE.Evidence.__new__(MODULE.Evidence)
        evidence.work = root
        evidence.project = root / "project"
        evidence.installed = root / "installed"
        evidence.audit = root / "audit"
        evidence.port = 8443
        evidence.ca_file = root / "ca.pem"
        evidence.transit = unittest.mock.Mock(socket_path=root / "transit.sock")
        evidence.project.mkdir()
        (root / "record-status.sqlite").write_text("")
        return evidence

    @staticmethod
    def blank_target() -> dict[str, Any]:
        return {"signer": {}, "package": {}, "listener": {}, "audit": {},
                "secretProviders": {"file": {}}, "authentication": {"oidc": {}},
                "connections": {}}

    def test_the_deployment_target_binds_the_source_connections_the_project_declares(self) -> None:
        # `evidencectl target new --local` writes no connections, while the
        # project's sources name the connection `evidencectl init` bound in
        # local-target.yaml; Evidence refuses a source whose connection the
        # deployment target does not declare.
        with tempfile.TemporaryDirectory() as directory:
            evidence = self.deployment_evidence(Path(directory))
            dump_json(evidence.project / "local-target.yaml",
                      {"connections": {"starter-source": {"endpoints": {}}}})
            target = evidence.deployment_target(self.blank_target())
            self.assertEqual(target["connections"], {"starter-source": {"endpoints": {}}})

    def test_a_project_without_declared_connections_leaves_the_target_unchanged(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            evidence = self.deployment_evidence(Path(directory))
            target = evidence.deployment_target(self.blank_target())
            self.assertEqual(target["connections"], {})

    @unittest.mock.patch.object(MODULE, "http", return_value=(200, {}, {"answer": True}))
    def test_request_uses_the_normalized_selector_and_declared_audience(self, request) -> None:
        evidence = MODULE.Evidence.__new__(MODULE.Evidence)
        evidence.keys = unittest.mock.Mock()
        evidence.keys.mint.return_value = "synthetic-token"
        evidence.issuer = "https://issuer.example.test"
        evidence.port = 8080
        evidence.target_document = {"authentication": {"oidc": {
            "audience": "urn:example:audience:local-evidence", "requiredScopes": ["evidence:request"],
            "requesterTagsClaim": "evidence_tags", "evidenceAudienceClaim": "evidence_audience"}}}
        evidence.authority = {"accessProfiles": {"local-service-1": {"requesterTags": ["local-service"]}}}
        self.assertEqual(evidence.request("fresh-nonce"), (200, {}, {"answer": True}))
        claims = evidence.keys.mint.call_args.args[2]
        self.assertEqual(claims["evidence_audience"], "urn:example:audience:local-evidence")
        self.assertEqual(claims["evidence_tags"], ["local-service"])
        self.assertEqual(request.call_args.kwargs["body"]["subjects"], [{"role": "subject",
                         "selector": {"profile": "record-reference", "values": {"record-reference": "REC-0001"}}}])


class TransitStubTest(unittest.TestCase):
    def test_a_der_signature_becomes_the_fixed_width_jws_form(self) -> None:
        der = bytes([0x30, 0x45, 0x02, 0x21, 0x00]) + b"\x81" * 32 + bytes([0x02, 0x20]) + b"\x02" * 32
        self.assertEqual(MODULE.ecdsa_der_to_raw(der), b"\x81" * 32 + b"\x02" * 32)
        short = bytes([0x30, 0x24, 0x02, 0x1f]) + b"\x03" * 31 + bytes([0x02, 0x01, 0x04])
        self.assertEqual(MODULE.ecdsa_der_to_raw(short),
                         b"\x00" + b"\x03" * 31 + b"\x00" * 31 + b"\x04")
        with self.assertRaises(Error):
            MODULE.ecdsa_der_to_raw(b"\x31\x00")

    def test_the_stub_signs_a_prehashed_digest_the_public_key_verifies(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            key = Path(directory) / "transit.pem"
            MODULE.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout",
                        "-out", str(key)])
            jwk = MODULE.ec_public_jwk(key)
            self.assertEqual(sorted(jwk), ["alg", "crv", "kid", "kty", "x", "y"])
            transit = MODULE.TransitServer(key)
            try:
                metadata = transit_call(transit.socket_path, "GET",
                                        "/v1/transit/keys/evidence-signing", None)
                self.assertEqual(metadata["data"]["latest_version"], 1)
                public_pem = metadata["data"]["keys"]["1"]["public_key"]
                digest = hashlib.sha256(b"rehearsal").digest()
                signed = transit_call(transit.socket_path, "POST",
                                      "/v1/transit/sign/evidence-signing/sha2-256",
                                      {"input": base64.b64encode(digest).decode(),
                                       "key_version": "1", "prehashed": True,
                                       "marshaling_algorithm": "jws"})
                refused = transit_call(transit.socket_path, "POST",
                                       "/v1/transit/sign/evidence-signing/sha2-256",
                                       {"input": base64.b64encode(digest).decode(),
                                        "key_version": "1", "prehashed": False,
                                        "marshaling_algorithm": "jws"})
            finally:
                transit.stop()
            self.assertIn("errors", refused)
            self.assertFalse(transit.socket_path.exists())
            prefix, raw = signed["data"]["signature"].rsplit(":", 1)
            self.assertEqual(prefix, "vault:v1")
            raw_bytes = base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))
            self.assertEqual(len(raw_bytes), 64)
            public = Path(directory) / "public.pem"
            public.write_text(public_pem)
            signature = Path(directory) / "signature.der"
            signature.write_bytes(raw_to_der(raw_bytes))
            message = Path(directory) / "digest"
            message.write_bytes(digest)
            MODULE.run(["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(public),
                        "-in", str(message), "-sigfile", str(signature)])

    def test_numeric_key_version_is_limited_to_the_historical_from_phase(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            key = Path(directory) / "transit.pem"
            MODULE.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout",
                        "-out", str(key)])
            transit = MODULE.TransitServer(key)
            digest = base64.b64encode(hashlib.sha256(b"rehearsal").digest()).decode()

            def sign(key_version: Any) -> Any:
                return transit_call(
                    transit.socket_path,
                    "POST",
                    "/v1/transit/sign/evidence-signing/sha2-256",
                    {"input": digest, "key_version": key_version, "prehashed": True,
                     "marshaling_algorithm": "jws"},
                )

            try:
                self.assertIn("errors", sign(1))
                self.assertIn("signature", sign("1")["data"])
                with transit.historical_key_version_requests():
                    self.assertIn("signature", sign(1)["data"])
                    self.assertIn("signature", sign("1")["data"])
                    for invalid in (True, 1.0, 2, "2", None, ["1"]):
                        with self.subTest(invalid=invalid):
                            self.assertIn("errors", sign(invalid))
                self.assertIn("errors", sign(1))
                self.assertIn("signature", sign("1")["data"])
            finally:
                transit.stop()


def transit_call(socket_path: Path, method: str, path: str, body: Any) -> Any:
    data = json.dumps(body).encode() if body is not None else b""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.connect(str(socket_path))
        client.sendall(f"{method} {path} HTTP/1.1\r\nHost: transit\r\n"
                       f"Content-Length: {len(data)}\r\nConnection: close\r\n\r\n".encode()
                       + data)
        response = b""
        while chunk := client.recv(65536):
            response += chunk
    return json.loads(response.split(b"\r\n\r\n", 1)[1])


def raw_to_der(raw: bytes) -> bytes:
    def integer(value: bytes) -> bytes:
        value = value.lstrip(b"\0") or b"\0"
        if value[0] & 0x80:
            value = b"\0" + value
        return bytes([0x02, len(value)]) + value
    body = integer(raw[:32]) + integer(raw[32:])
    return bytes([0x30, len(body)]) + body


class PostgresContainerTest(unittest.TestCase):
    def test_a_container_goes_together_with_its_anonymous_volume(self) -> None:
        def answer(command: list[str], **_options: Any) -> Any:
            return MODULE.subprocess.CompletedProcess(command, 0, "127.0.0.1:5433\n", "")

        with (unittest.mock.patch.object(MODULE.Postgres, "_make_certificates"),
              unittest.mock.patch.object(MODULE, "run", side_effect=answer) as run):
            MODULE.Postgres("rehearsal", Path("/tls")).remove()
        removals = [call.args[0] for call in run.call_args_list if call.args[0][1] == "rm"]
        # One before the start, for a container an earlier run left, and one at the end.
        self.assertEqual(removals, [["docker", "rm", "--force", "--volumes", "rehearsal"]] * 2)


class StateComparisonTest(unittest.TestCase):
    def test_a_table_that_lost_rows_or_vanished_is_a_loss(self) -> None:
        before = {"public.a": 3, "public.b": 2, "public.c": 0}
        after = {"public.a": 3, "public.b": 1, "public.d": 5}
        self.assertEqual(MODULE.row_count_losses(before, after), [
            "public.b dropped from 2 to 1 rows",
            "public.c disappeared (held 0 rows)",
        ])



    def test_growth_and_new_tables_are_not_losses(self) -> None:
        self.assertEqual(MODULE.row_count_losses({"a": 1}, {"a": 4, "b": 0}), [])

    def test_an_emptied_table_is_a_loss(self) -> None:
        before = {"public.a": 3, "public.b": 2}
        after = {"public.a": 3, "public.b": 0}
        self.assertEqual(MODULE.row_count_losses(before, after),
                         ["public.b dropped from 2 to 0 rows"])

    def test_names_every_view_served_differently(self) -> None:
        before = {"records/1": {"etag": "1"}, "records/2": {"etag": "2"}}
        after = {"records/1": {"etag": "changed"}, "records/3": {"etag": "3"}}
        self.assertEqual(MODULE.view_differences(before, after), [
            "records/1 changed across the upgrade",
            "records/2 is no longer served",
            "records/3 was not captured before the upgrade",
        ])
        self.assertEqual(MODULE.view_differences(before, dict(before)), [])


class AuditUpgradeTest(unittest.TestCase):
    def test_counts_every_segment_of_one_stream(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            audit = Path(temporary)
            for name in ("evidence.jsonl", "evidence.jsonl.00000001"):
                (audit / name).write_text('{"old":true}\n')
            (audit / "other.jsonl").write_text('{"other":true}\n')
            self.assertEqual(MODULE.audit_record_count(audit, "evidence.jsonl"), 2)

    def test_a_stream_must_keep_the_previous_records_and_gain_the_new_ones(self) -> None:
        self.assertEqual(MODULE.audit_stream_losses("Evidence", 2, 4, 2), [])
        self.assertEqual(MODULE.audit_stream_losses("Evidence", 2, 5, 2), [])
        for before, after in ((0, 2), (2, 3), (2, 2), (2, 0)):
            with self.subTest(before=before, after=after):
                self.assertEqual(len(MODULE.audit_stream_losses("Evidence", before, after, 2)), 1)

    def test_the_stream_requires_valid_current_and_retained_envelopes(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            path = root / "evidence.jsonl"
            schemas = {
                "registry.evidence.audit/v2",
                "registry.evidence.audit/v3",
            }
            for value in (
                {"old": True},
                {"schema": "registry.evidence.audit/v3", "phase": "response"},
            ):
                path.write_text(json.dumps(value) + "\n")
                with self.assertRaises(Error):
                    MODULE.audit_record_count(root, "evidence.jsonl", schemas=schemas)
            entries = [
                {"schema": schema, "phase": "response",
                 "eventId": f"event-{index}", "time": "2026-09-25T00:00:00Z",
                 "correlation": f"operation-{index}", "record": {}}
                for index, schema in enumerate(sorted(schemas), start=1)
            ]
            path.write_text("".join(json.dumps(entry) + "\n" for entry in entries))
            self.assertEqual(
                MODULE.audit_record_count(root, "evidence.jsonl", schemas=schemas),
                2,
            )
            unknown = dict(entries[0], schema="registry.evidence.audit/v4")
            path.write_text(json.dumps(unknown) + "\n")
            with self.assertRaises(Error):
                MODULE.audit_record_count(root, "evidence.jsonl", schemas=schemas)


class MessagingAssertionsTest(unittest.TestCase):
    ACTIVE = "sha256:" + "a" * 64
    OTHER = "sha256:" + "b" * 64

    # pg_get_constraintdef renders the leased arm with each term parenthesized.
    LEASED_ARM_0100 = ("CHECK ((((state = 'leased'::text) AND (attempt > 0) "
                       "AND (lease_expires_at > attempt_started_at))))")
    LEASED_ARM_0101 = ("CHECK ((((state = 'leased'::text) AND (attempt > 0) "
                       "AND (lease_expires_at IS NOT NULL) "
                       "AND (lease_expires_at > attempt_started_at))))")

    def test_the_upgraded_dispatch_shape_refuses_a_lease_without_expiry(self) -> None:
        self.assertEqual(MODULE.dispatch_shape_differences(self.LEASED_ARM_0101), [])
        differences = MODULE.dispatch_shape_differences(self.LEASED_ARM_0100)
        self.assertEqual(len(differences), 1)
        self.assertIn("messaging_dispatch_jobs_shape", differences[0])
        self.assertIn("lease_expires_at", differences[0])
        self.assertEqual(len(MODULE.dispatch_shape_differences(None)), 1)

    def plan(self, **members: str | None) -> dict[str, str | None]:
        return {"activeDigest": self.ACTIVE, "packageDigest": self.ACTIVE, "change": "none",
                **members}

    def test_the_plan_must_name_the_previous_activation_with_nothing_to_change(self) -> None:
        self.assertEqual(MODULE.ledger_digest_differences(self.ACTIVE, self.plan()), [])
        for planned, named in (
                (self.plan(activeDigest=self.OTHER), "activeDigest"),
                (self.plan(activeDigest=None), "activeDigest"),
                (self.plan(packageDigest=self.OTHER), "packageDigest"),
                (self.plan(packageDigest=None), "packageDigest"),
                (self.plan(change="activate"), "change to apply"),
                ({}, "activeDigest")):
            with self.subTest(planned=planned):
                differences = MODULE.ledger_digest_differences(self.ACTIVE, planned)
                self.assertTrue(differences)
                self.assertIn(named, differences[0])

    def test_a_ledger_that_named_no_package_before_the_upgrade_is_a_difference(self) -> None:
        for activated in (None, ""):
            for rebuilt in (None, self.OTHER):
                with self.subTest(activated=activated, rebuilt=rebuilt):
                    (difference,) = MODULE.ledger_digest_differences(
                        activated, self.plan(), rebuilt)
                    self.assertIn("previous release", difference)

    def test_a_rebuilt_package_must_be_the_one_the_plan_names(self) -> None:
        rebuilt = self.plan(activeDigest=self.OTHER, packageDigest=self.OTHER)
        self.assertEqual(MODULE.ledger_digest_differences(self.ACTIVE, rebuilt, self.OTHER), [])
        for planned, named in ((self.plan(), ("activeDigest", "packageDigest")),
                               (self.plan(packageDigest=self.OTHER), ("activeDigest",)),
                               (self.plan(activeDigest=self.OTHER), ("packageDigest",))):
            with self.subTest(planned=planned):
                differences = MODULE.ledger_digest_differences(
                    self.ACTIVE, planned, self.OTHER)
                self.assertEqual(differences, [
                    f"the ledger {member} is not the package rebuilt for this release"
                    for member in named])

    def test_counts_one_event_across_every_segment_of_the_stream(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            audit = Path(temporary)
            erased = json.dumps({"record": {"event": "messaging.retention.erased"}})
            other = json.dumps({"record": {"event": "messaging.retention.requested"}})
            (audit / "messaging.ndjson").write_text(erased + "\n" + other + "\n")
            (audit / "messaging.ndjson.1").write_text(erased + "\n")
            (audit / "elsewhere.ndjson").write_text(erased + "\n")
            self.assertEqual(MODULE.audit_event_count(
                audit, "messaging.ndjson", "messaging.retention.erased"), 2)
            self.assertEqual(MODULE.audit_event_count(
                audit, "messaging.ndjson", "messaging.retention.requested"), 1)
            self.assertEqual(MODULE.audit_event_count(audit, "messaging.ndjson", "absent"), 0)

    def test_an_entry_without_a_record_event_is_not_counted(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            audit = Path(temporary)
            (audit / "messaging.ndjson").write_text(
                '{"record": {}}\n{"event": "messaging.retention.erased"}\n')
            self.assertEqual(MODULE.audit_event_count(
                audit, "messaging.ndjson", "messaging.retention.erased"), 0)

    def test_the_erase_must_add_its_requested_and_erased_records(self) -> None:
        self.assertEqual(MODULE.retention_audit_losses(0, 0, 1, 1), [])
        self.assertEqual(MODULE.retention_audit_losses(2, 2, 3, 3), [])
        self.assertEqual(len(MODULE.retention_audit_losses(0, 0, 1, 0)), 1)
        self.assertEqual(len(MODULE.retention_audit_losses(0, 0, 0, 1)), 1)
        self.assertEqual(len(MODULE.retention_audit_losses(2, 2, 2, 2)), 2)

    def rehearse(self, *, erase_events: int = 1,
                 ledger_differences: tuple[str, ...] = (),
                 changed_view: bool = False,
                 dispatch_shape: str | None = None,
                 rebuilt: str | None = None) -> tuple[dict, Any, Any]:
        """Run rehearse_messaging with every process and database faked. The
        erase command writes `erase_events` requested and erased records, and
        the map form rewrite rebuilds the package as `rebuilt`, or leaves it
        when that is None."""
        old, new = unittest.mock.Mock(), unittest.mock.Mock()
        old.run_json.return_value = {"active": {"packageDigest": self.ACTIVE}}
        messaging = unittest.mock.Mock()
        messaging.rewrite_in_map_form.return_value = rebuilt
        messaging.submit.return_value = {"id": "m"}
        messaging.views.return_value = {}
        if changed_view:
            messaging.views.side_effect = [{"message/private-id": {}}, {}]
        runtime_stream, operator_stream = MODULE.MESSAGING_AUDIT, MODULE.MESSAGING_OPERATOR_AUDIT
        written = {"events": 0, runtime_stream: 9, operator_stream: 2}

        def upgrade(*_arguments):
            written[runtime_stream] += MODULE.MESSAGING_UPGRADED_AUDIT_RECORDS[runtime_stream]
            return list(ledger_differences)

        messaging.upgrade.side_effect = upgrade

        def erase(*arguments, **_):
            if "erase-expired" in arguments:
                written["events"] += erase_events
                written[operator_stream] += 2 * erase_events

        new.run.side_effect = erase
        postgres = unittest.mock.Mock()
        postgres.row_counts.return_value = {"public.messages": 3}
        postgres.sql.return_value = (self.LEASED_ARM_0101 if dispatch_shape is None
                                     else dispatch_shape) + "\n"
        report: dict[str, Any] = {}
        with tempfile.TemporaryDirectory() as directory, \
                unittest.mock.patch.object(MODULE, "Messaging", return_value=messaging), \
                unittest.mock.patch.object(MODULE, "Service"), \
                unittest.mock.patch.object(
                    MODULE, "audit_record_count",
                    side_effect=lambda _directory, name, **_k: written[name]), \
                unittest.mock.patch.object(
                    MODULE, "audit_event_count",
                    side_effect=lambda *_a, **_k: written["events"]) as events:
            try:
                MODULE.rehearse_messaging(Path(directory), unittest.mock.Mock(), postgres,
                                          old, new, report)
            finally:
                self.report = report
                self.event_streams = {call.args[1] for call in events.call_args_list}
        return report, new, messaging

    def test_the_leg_erases_expired_data_with_the_new_release_and_expects_its_records(
            self) -> None:
        report, new, _messaging = self.rehearse()
        self.assertEqual(report["messaging"]["viewDifferences"], 0)
        self.assertEqual(report["messaging"]["rowLosses"], 0)
        erase = [call.args for call in new.run.call_args_list
                 if "erase-expired" in call.args]
        self.assertEqual(len(erase), 1)
        self.assertIn("--apply", erase[0])
        self.assertEqual(erase[0][:3], ("messagingctl", "retention", "erase-expired"))
        # `messagingctl` writes the erase records, so the operator stream holds them.
        self.assertEqual(self.event_streams, {MODULE.MESSAGING_OPERATOR_AUDIT})

    def test_failure_report_does_not_include_message_ids_or_diagnostics(self) -> None:
        with self.assertRaises(Error):
            self.rehearse(changed_view=True, ledger_differences=("private-diagnostic",))
        self.assertNotIn("private-", json.dumps(self.report))
        self.assertEqual(self.report["messaging"]["viewDifferences"], 2)

    def test_the_leg_fails_when_the_erase_leaves_no_audit_record(self) -> None:
        with self.assertRaisesRegex(MODULE.RehearsalError, "retention.erased"):
            self.rehearse(erase_events=0)

    def test_the_leg_upgrades_from_the_digest_the_old_release_activated(self) -> None:
        report, new, messaging = self.rehearse()
        messaging.upgrade.assert_called_once_with(new, self.ACTIVE, None)
        self.assertIs(report["messaging"]["packageRebuilt"], False)

    def test_the_leg_rewrites_the_project_in_map_form_before_the_upgrade(self) -> None:
        report, new, messaging = self.rehearse(rebuilt=self.OTHER)
        messaging.rewrite_in_map_form.assert_called_once_with(new)
        messaging.upgrade.assert_called_once_with(new, self.ACTIVE, self.OTHER)
        steps = [name for name, _args, _kwargs in messaging.mock_calls]
        self.assertLess(steps.index("rewrite_in_map_form"), steps.index("upgrade"))
        self.assertIs(report["messaging"]["packageRebuilt"], True)

    def test_the_leg_fails_on_a_ledger_difference_the_upgrade_names(self) -> None:
        with self.assertRaisesRegex(MODULE.RehearsalError, "names another predecessor"):
            self.rehearse(ledger_differences=("the ledger names another predecessor",))

    def test_the_leg_fails_when_the_upgrade_keeps_the_version_100_dispatch_shape(
            self) -> None:
        with self.assertRaisesRegex(MODULE.RehearsalError, "without a lease_expires_at"):
            self.rehearse(dispatch_shape=self.LEASED_ARM_0100)

    def test_each_stream_is_held_to_the_records_the_upgrade_writes_to_it(self) -> None:
        self.assertEqual(MODULE.MESSAGING_UPGRADED_AUDIT_RECORDS,
                         {"messaging.ndjson": 7, "messaging.messagingctl.ndjson": 2})
        report, _new, _messaging = self.rehearse()
        self.assertEqual(report["messaging"]["auditRecordsBefore"],
                         {"messaging.ndjson": 9, "messaging.messagingctl.ndjson": 2})
        self.assertEqual(report["messaging"]["auditRecordsAfter"],
                         {"messaging.ndjson": 16, "messaging.messagingctl.ndjson": 4})


class GateWiringTest(unittest.TestCase):
    def test_workflow_rehearses_from_verified_release_assets(self) -> None:
        workflow = WORKFLOW.read_text(encoding="utf-8")
        for required in ("workflow_dispatch:", "pull_request:", "release/manifests/**",
                         "release/scripts/rehearse-upgrade.py",
                         "sigstore/cosign-installer@", "--platform linux-amd64",
                         "--casework-v053-migration", "--features registry-breg/runtime",
                         "-p registry-messaging -p registry-messagingctl",
                         "-p registry-breg -p registry-bregctl",
                         "-p registry-casework -p registry-caseworkctl",
                         "-p registry-scheduling -p registry-schedulingctl"):
            self.assertTrue(required in workflow, f"workflow lacks {required!r}")
        for refused in ("--from-bin-dir", "--breg-v055-bridge", "--require-predecessor",
                        "contents: write",
                        "id-token: write"):
            self.assertFalse(refused in workflow, f"workflow carries {refused!r}")

    def test_forward_path_floor_is_current_for_the_workspace(self) -> None:
        MODULE.check_floor_is_current(MODULE.released_versions(ROOT),
                                      MODULE.workspace_version(ROOT))

    def test_api_stability_states_the_promise_and_its_rehearsal(self) -> None:
        page = API_STABILITY.read_text(encoding="utf-8")
        floor = "v{}.{}.{}".format(*MODULE.FORWARD_PATH_FLOOR)
        for required in ("immediate predecessor", "rehearse-upgrade.py", floor):
            self.assertTrue(required in page, f"api-stability page lacks {required!r}")


class ReleasedBregPredecessorsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        script = ROOT / "products/breg/scripts/test-released-predecessors.py"
        spec = importlib.util.spec_from_file_location("released_breg_predecessors", script)
        assert spec and spec.loader
        cls.rehearsal = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.rehearsal)

    def test_fixture_carries_random_and_scoped_sequence_generators(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            project = self.rehearsal.fixture(Path(directory))
            registry = MODULE.load_yaml(project / "registry.yaml")
            journey = MODULE.load_yaml(project / "tests/journeys.yaml")["journeys"][0]["steps"][0]
        fields = {field["id"]: field for field in registry["recordTypes"]["entry"]["fields"]}
        self.assertEqual(fields["code"]["generate"], {"type": "random", "prefix": "REF-", "length": 8})
        self.assertEqual(
            fields["number"]["generate"],
            {"type": "sequence", "prefix": "SEQ-", "minimumDigits": 4, "scope": ["jurisdiction"]},
        )
        self.assertTrue(fields["jurisdiction"]["required"])
        self.assertIn("jurisdiction", journey["request"]["data"])
        self.assertEqual(journey["expect"]["fields"]["number"], "SEQ-0001")

    def test_native_records_use_the_requested_scope_and_distinct_receipt_keys(self) -> None:
        requests = []

        def respond(request, *, timeout):
            requests.append(request)
            response = io.StringIO('{"data": {}}')
            response.status = 201 if request.get_method() == "POST" else 200
            return response

        with unittest.mock.patch.object(self.rehearsal.urllib.request, "urlopen", side_effect=respond):
            self.rehearsal.native_record(1234, "fixture", jurisdiction="south", idempotency_key="south-first")
            self.rehearsal.native_record(1234, "fixture", jurisdiction="north", idempotency_key="north-second")
            self.rehearsal.native_record(1234, "fixture", "record")
        for request, jurisdiction, key in zip(
            requests[:2], ("south", "north"), ("south-first", "north-second"), strict=True
        ):
            self.assertEqual(request.get_method(), "POST")
            self.assertEqual(json.loads(request.data)["data"]["jurisdiction"], jurisdiction)
            self.assertEqual(request.get_header("Idempotency-key"), key)
        self.assertEqual(requests[2].get_method(), "GET")
        self.assertTrue(requests[2].full_url.endswith("/entries/record"))
        self.assertIsNone(requests[2].get_header("Idempotency-key"))


if __name__ == "__main__":
    unittest.main()
