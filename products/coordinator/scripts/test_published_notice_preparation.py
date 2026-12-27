# SPDX-License-Identifier: Apache-2.0
"""Exercise the reviewed-notice tutorial's published preparation block."""

import hashlib
import io
import json
import os
import re
import shlex
import shutil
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
FIPS_BYTES = {tool: f"synthetic signed FIPS library for {tool}\n".encode() for tool in TOOLS[1:]}
DIGEST = "sha256:" + "a" * 64


def executable(tool, *, bundled):
    script = f'#!/bin/sh\nprintf "%s\\n" {tool} "$@"\n'
    if bundled:
        script += f'IFS= read -r library < "${{0%/*}}/{FIPS_LIBRARY}" || exit 1\n'
        script += 'printf "%s\\n" "$library"\n'
    return script.encode()


class PublishedNoticePreparationTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.checkout = Path(scratch.name).resolve() / "reader's checkout"
        self.checkout.mkdir()
        (self.checkout / "release").symlink_to(REPO / "release", target_is_directory=True)
        self.work = self.checkout / "tutorial-work"
        self.work.mkdir()
        self.assets = self.checkout / "verified assets"
        self.assets.mkdir()
        self.manifest = self.assets / f"registry-stack-v{VERSION}-release-manifest.json"
        self.manifest.write_text(json.dumps({
            "release": {"version": VERSION},
            "images": [{"name": "messaging", "digest": DIGEST}],
        }))
        block = re.search(
            r'^```sh test-skip="published archive preparation uses downloaded release assets"\n'
            r"(.*?)\n^```$", PAGE.read_text(), re.DOTALL | re.MULTILINE,
        )
        self.assertIsNotNone(block, "The tutorial's published preparation fence is missing")
        self.preparation = block.group(1)

    def write_assets(self, target, wheel_suffix, *, missing_fips=None):
        for tool in TOOLS:
            stem = f"{tool}-v{VERSION}-{target}"
            if target == "linux-amd64":
                (self.assets / stem).write_bytes(executable(tool, bundled=False))
                continue
            members = [(stem, executable(tool, bundled=tool != "rstack"), 0o755)]
            if tool not in ("rstack", missing_fips):
                members.append((FIPS_LIBRARY, FIPS_BYTES[tool], 0o755))
            members.append(("THIRD_PARTY_NOTICES", b"synthetic notices", 0o644))
            with tarfile.open(self.assets / f"{stem}.tar.gz", "w:gz") as archive:
                for name, payload, mode in members:
                    member = tarfile.TarInfo(name)
                    member.mode = mode
                    member.size = len(payload)
                    archive.addfile(member, io.BytesIO(payload))
        wheel = self.assets / f"registry_stack_client-{VERSION}-cp311-abi3-{wheel_suffix}.whl"
        wheel.write_bytes(b"synthetic wheel")
        self.write_checksums()
        return wheel

    def write_checksums(self):
        (self.assets / "SHA256SUMS").write_text("".join(
            f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n"
            for path in sorted(self.assets.iterdir())
            if path.name != "SHA256SUMS"
        ))

    def prepare(self, system, machine, *, previous=False):
        simulate_host = """\
import platform
import sys

system, machine = sys.argv[1:3]
platform.system = lambda: system
platform.machine = lambda: machine
sys.argv = sys.argv[3:]
exec(compile(sys.stdin.read(), "<published preparation>", "exec"))
"""
        bash = shutil.which("bash")
        mkdir = shutil.which("mkdir")
        jq = shutil.which("jq")
        self.assertTrue(bash and mkdir and jq, "The preparation fence needs bash, mkdir, and jq")
        env = {
            "LC_ALL": "C",
            "PATH": os.pathsep.join(str(Path(path).parent) for path in (mkdir, jq)),
            "REGISTRY_STACK_VERSION": VERSION,
            "REGISTRY_STACK_ASSETS": str(self.assets),
        }
        if previous:
            env.update(
                COORDINATOR_TUTORIAL_BIN_DIR="/previous/native-tools",
                REGISTRY_STACK_CLIENT="/previous/client.whl",
                MESSAGING_IMAGE="previous-image",
            )
        python_flags = "-IB" + "O" * sys.flags.optimize
        shell = f"""\
python3() {{
  {shlex.quote(sys.executable)} {python_flags} -c {shlex.quote(simulate_host)} {shlex.quote(system)} {shlex.quote(machine)} "$@"
}}
{self.preparation}
status=$?
printf '%s\\0' "${{COORDINATOR_TUTORIAL_BIN_DIR-<unset>}}" \\
  "${{REGISTRY_STACK_CLIENT-<unset>}}" "${{MESSAGING_IMAGE-<unset>}}"
exit "$status"
"""
        return subprocess.run(
            [bash, "--noprofile", "--norc", "+e", "-s"],
            cwd=self.checkout,
            input=shell,
            capture_output=True,
            text=True,
            env=env,
            timeout=10,
            check=False,
        )

    def assert_prepared(self, result, wheel, *, macos):
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        tools, client, image, end = result.stdout.split("\0")
        self.assertEqual(end, "")
        self.assertEqual(Path(client), wheel)
        self.assertEqual(image, f"ghcr.io/registrystack/messaging@{DIGEST}")
        output = Path(tools)
        self.assertTrue(output.is_relative_to(self.work))
        self.assertEqual(stat.S_IMODE(output.parent.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o700)
        expected = set(TOOLS)
        if macos:
            expected.add(".bundles")
            bundles = output / ".bundles"
            self.assertEqual(stat.S_IMODE(bundles.stat().st_mode), 0o700)
            self.assertEqual({path.name for path in bundles.iterdir()}, set(TOOLS[1:]))
        self.assertEqual({path.name for path in output.iterdir()}, expected)
        for tool in TOOLS:
            command = output / tool
            bundled = macos and tool != "rstack"
            expected_output = f"{tool}\nargument with spaces\n".encode()
            if bundled:
                bundle = bundles / tool
                binary = bundle / tool
                self.assertEqual(stat.S_IMODE(bundle.stat().st_mode), 0o700)
                self.assertEqual({path.name for path in bundle.iterdir()}, {tool, FIPS_LIBRARY, "THIRD_PARTY_NOTICES"})
                self.assertEqual(binary.read_bytes(), executable(tool, bundled=True))
                self.assertEqual((bundle / FIPS_LIBRARY).read_bytes(), FIPS_BYTES[tool])
                self.assertEqual(command.read_text(), f'#!/bin/sh\nexec {shlex.quote(str(binary))} "$@"\n')
                self.assertEqual(stat.S_IMODE(command.stat().st_mode), 0o700)
                expected_output += FIPS_BYTES[tool]
            else:
                self.assertEqual(command.read_bytes(), executable(tool, bundled=False))
                self.assertEqual(stat.S_IMODE(command.stat().st_mode), 0o755)
            invocation = subprocess.run([command, "argument with spaces"], capture_output=True,
                                        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}, timeout=10, check=False)
            self.assertEqual(invocation.returncode, 0, invocation.stderr)
            self.assertEqual(invocation.stderr, b"")
            self.assertEqual(invocation.stdout, expected_output)
        return output

    def assert_preparation_failed(self, result):
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "<unset>\0<unset>\0<unset>\0")

    def test_darwin_prepares_all_seven_tools_twice_in_one_checkout(self):
        wheel = self.write_assets("macos-arm64", "macosx_11_0_arm64")

        first = self.assert_prepared(self.prepare("Darwin", "arm64"), wheel, macos=True)
        second = self.assert_prepared(self.prepare("Darwin", "arm64"), wheel, macos=True)

        self.assertNotEqual(first, second)
        self.assertEqual((first / ".bundles/coordinator" / FIPS_LIBRARY).read_bytes(), FIPS_BYTES["coordinator"])

    def test_darwin_requires_fips_for_each_of_the_other_six_tools_and_can_retry(self):
        for tool in TOOLS[1:]:
            with self.subTest(tool=tool):
                self.write_assets("macos-arm64", "macosx_11_0_arm64", missing_fips=tool)
                result = self.prepare("Darwin", "arm64")
                self.assertIn(f"{tool}-v{VERSION}-macos-arm64.tar.gz", result.stderr)
                self.assertIn("is missing a required FIPS dylib", result.stderr)
                self.assert_preparation_failed(result)

        wheel = self.write_assets("macos-arm64", "macosx_11_0_arm64")
        self.assert_prepared(self.prepare("Darwin", "arm64"), wheel, macos=True)

    def test_linux_checks_all_hashes_before_preparing_raw_binaries(self):
        wheel = self.write_assets("linux-amd64", "manylinux_2_17_x86_64.manylinux2014_x86_64")
        wheel.write_bytes(b"wheel bytes that do not match SHA256SUMS")

        result = self.prepare("Linux", "x86_64", previous=True)
        self.assertEqual(result.stderr, f"Checksum mismatch: {wheel.name}\n")
        self.assert_preparation_failed(result)
        self.assertEqual(list(self.work.iterdir()), [])

        wheel.write_bytes(b"synthetic wheel")
        self.assert_prepared(self.prepare("Linux", "x86_64"), wheel, macos=False)

    def test_setup_failure_stops_before_python_and_leaves_no_paths(self):
        self.write_assets("linux-amd64", "manylinux_2_17_x86_64.manylinux2014_x86_64")
        self.work.rmdir()
        self.work.touch()

        result = self.prepare("Linux", "x86_64", previous=True)
        self.assert_preparation_failed(result)
        self.assertIn("mkdir:", result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_manifest_checksum_failure_leaves_no_paths_and_can_retry(self):
        wheel = self.write_assets("macos-arm64", "macosx_11_0_arm64")
        valid_manifest = self.manifest.read_text()
        checksums = self.assets / "SHA256SUMS"
        inventory = checksums.read_text()
        without_manifest = "".join(
            line for line in inventory.splitlines(keepends=True)
            if line.split(maxsplit=1)[1].strip() != self.manifest.name
        )
        for case, manifest, supplied_inventory in (
            ("missing entry", valid_manifest, without_manifest),
            ("changed bytes", valid_manifest + "\n", inventory),
        ):
            with self.subTest(case=case):
                self.manifest.write_text(manifest)
                checksums.write_text(supplied_inventory)
                previous_attempts = set(self.work.iterdir())
                result = self.prepare("Darwin", "arm64", previous=True)
                self.assertEqual(result.stderr, "Release manifest checksum is missing or does not match SHA256SUMS.\n")
                self.assert_preparation_failed(result)
                self.assertEqual(set(self.work.iterdir()), previous_attempts)
                self.assertEqual(checksums.read_text(), supplied_inventory)

                self.manifest.write_text(valid_manifest)
                checksums.write_text(inventory)
                self.assert_prepared(self.prepare("Darwin", "arm64"), wheel, macos=True)

    def test_invalid_manifest_metadata_leaves_no_paths_and_can_retry(self):
        wheel = self.write_assets("macos-arm64", "macosx_11_0_arm64")
        valid_manifest = self.manifest.read_text()
        payload = json.loads(valid_manifest)
        messaging = payload["images"][0]
        manifests = {
            "empty file": "",
            "malformed JSON": "{",
            "multiple documents": f"{valid_manifest}\n{valid_manifest}",
            "wrong version": json.dumps({**payload, "release": {"version": "0.0.0"}}),
            "missing image": json.dumps({**payload, "images": []}),
            "duplicate image": json.dumps({**payload, "images": [messaging, messaging]}),
            "missing digest": json.dumps({**payload, "images": [{"name": "messaging"}]}),
            "invalid digest": json.dumps({**payload, "images": [{**messaging, "digest": "latest"}]}),
        }
        for case, manifest in manifests.items():
            with self.subTest(case=case):
                self.manifest.write_text(manifest)
                self.write_checksums()
                previous_attempts = set(self.work.iterdir())
                result = self.prepare("Darwin", "arm64", previous=True)
                self.assertEqual(
                    result.stderr,
                    "Use the verified release manifest with one Messaging image digest for this version.\n",
                )
                self.assert_preparation_failed(result)
                self.assertEqual(set(self.work.iterdir()), previous_attempts)

                self.manifest.write_text(valid_manifest)
                self.write_checksums()
                self.assert_prepared(self.prepare("Darwin", "arm64"), wheel, macos=True)


if __name__ == "__main__":
    unittest.main()
