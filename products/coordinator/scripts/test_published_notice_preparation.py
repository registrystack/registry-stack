# SPDX-License-Identifier: Apache-2.0
"""Exercise the reviewed-notice tutorial's published preparation block."""

import hashlib
import io
import json
import re
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path


REPO = Path(__file__).resolve().parents[3]
PAGE = REPO / "docs/site/src/content/docs/tutorials/review-an-application-and-send-a-notice.mdx"
VERSION = "0.53.0"
TOOLS = ("rstack", "breg", "bregctl", "casework", "caseworkctl", "coordinator", "coordinatorctl")
FIPS_LIBRARY = "libaws_lc_fips_0_14_2_crypto.dylib"
FIPS_BYTES = b"synthetic FIPS library"


class PublishedNoticePreparationTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.checkout = Path(scratch.name).resolve()
        (self.checkout / "release").symlink_to(REPO / "release", target_is_directory=True)
        self.work = self.checkout / "tutorial-work"
        self.work.mkdir()
        self.assets = self.checkout / "assets"
        self.assets.mkdir()
        block = re.search(r"<<'PY'\n(.*?)\nPY\n", PAGE.read_text(), re.DOTALL)
        self.assertIsNotNone(block, "The tutorial's published preparation Python block is missing")
        self.preparation = block.group(1)

    def write_assets(self, target, wheel_suffix, *, missing_fips=None):
        for tool in TOOLS:
            stem = f"{tool}-v{VERSION}-{target}"
            if target == "linux-amd64":
                (self.assets / stem).write_bytes(tool.encode())
                continue
            members = [(stem, tool.encode(), 0o755)]
            if tool not in ("rstack", missing_fips):
                members.append((FIPS_LIBRARY, FIPS_BYTES, 0o755))
            members.append(("THIRD_PARTY_NOTICES", b"synthetic notices", 0o644))
            with tarfile.open(self.assets / f"{stem}.tar.gz", "w:gz") as archive:
                for name, payload, mode in members:
                    member = tarfile.TarInfo(name)
                    member.mode = mode
                    member.size = len(payload)
                    archive.addfile(member, io.BytesIO(payload))
        wheel = self.assets / f"registry_stack_client-{VERSION}-cp311-abi3-{wheel_suffix}.whl"
        wheel.write_bytes(b"synthetic wheel")
        (self.assets / "SHA256SUMS").write_text("".join(
            f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n"
            for path in sorted(self.assets.iterdir())
            if path.name != "SHA256SUMS"
        ))
        return wheel

    def prepare(self, system, machine):
        simulate_host = """\
import platform
import sys

system, machine = sys.argv[1:3]
platform.system = lambda: system
platform.machine = lambda: machine
sys.argv = ["-", *sys.argv[3:]]
exec(compile(sys.stdin.read(), "<published preparation>", "exec"))
"""
        return subprocess.run(
            [sys.executable, "-IB", "-c", simulate_host, system, machine, VERSION, str(self.assets)],
            cwd=self.checkout,
            input=self.preparation,
            capture_output=True,
            text=True,
            env={"LC_ALL": "C"},
            timeout=10,
        )

    def assert_prepared(self, result, wheel, *, macos):
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        report = json.loads(result.stdout)
        self.assertEqual(Path(report["clientWheel"]), wheel)
        output = Path(report["tools"])
        self.assertTrue(output.is_relative_to(self.work))
        self.assertEqual(stat.S_IMODE(output.parent.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o700)
        expected = {tool: tool.encode() for tool in TOOLS}
        if macos:
            expected[FIPS_LIBRARY] = FIPS_BYTES
        self.assertEqual({path.name: path.read_bytes() for path in output.iterdir()}, expected)
        for tool in TOOLS:
            self.assertEqual(stat.S_IMODE((output / tool).stat().st_mode), 0o755)
        return output

    def test_darwin_prepares_all_seven_tools_twice_in_one_checkout(self):
        wheel = self.write_assets("macos-arm64", "macosx_11_0_arm64")

        first = self.assert_prepared(self.prepare("Darwin", "arm64"), wheel, macos=True)
        second = self.assert_prepared(self.prepare("Darwin", "arm64"), wheel, macos=True)

        self.assertNotEqual(first, second)
        self.assertEqual((first / "rstack").read_bytes(), b"rstack")
        self.assertEqual((first / FIPS_LIBRARY).read_bytes(), FIPS_BYTES)

    def test_darwin_requires_fips_for_each_of_the_other_six_tools_and_can_retry(self):
        for tool in TOOLS[1:]:
            with self.subTest(tool=tool):
                self.write_assets("macos-arm64", "macosx_11_0_arm64", missing_fips=tool)
                result = self.prepare("Darwin", "arm64")
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(f"{tool}-v{VERSION}-macos-arm64.tar.gz", result.stderr)
                self.assertIn("is missing a required FIPS dylib", result.stderr)
                self.assertEqual(result.stdout, "")

        wheel = self.write_assets("macos-arm64", "macosx_11_0_arm64")
        self.assert_prepared(self.prepare("Darwin", "arm64"), wheel, macos=True)

    def test_linux_checks_all_hashes_before_preparing_raw_binaries(self):
        wheel = self.write_assets("linux-amd64", "manylinux_2_17_x86_64.manylinux2014_x86_64")
        wheel.write_bytes(b"wheel bytes that do not match SHA256SUMS")

        result = self.prepare("Linux", "x86_64")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stderr, f"Checksum mismatch: {wheel.name}\n")
        self.assertEqual(result.stdout, "")
        self.assertEqual(list(self.work.iterdir()), [])

        wheel.write_bytes(b"synthetic wheel")
        self.assert_prepared(self.prepare("Linux", "x86_64"), wheel, macos=False)


if __name__ == "__main__":
    unittest.main()
