#!/usr/bin/env python3
"""Tests for the check that a built rstack refuses a changed release.

The published release, its installer and the built rstack are stand-ins. The
script runs from a copy of its folder, beside invented release lists.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().with_name("check-candidate-rstack.sh")
BASE = "https://github.com/registrystack/registry-stack/releases/download/v0.60.0/"
PLATFORMS = {
    ("Linux", "x86_64"): "linux-amd64",
    ("Linux", "aarch64"): "linux-arm64",
    ("Darwin", "arm64"): "macos-arm64.tar.gz",
}

INSTALLER = """#!/usr/bin/env bash
printf '%s\\n' "$*" >>"${FIXTURE}/installer.log"
"""

CURL = """#!/usr/bin/env bash
set -euo pipefail
printf '%s\\n' "$*" >>"${FIXTURE}/curl.log"
while [[ "$#" -gt 0 ]]; do
	case "$1" in
	--output) output="$2"; shift ;;
	https://*) url="$1" ;;
	esac
	shift
done
cp "${FIXTURE}/published/${url#"${BASE}"}" "${output}"
"""

# Accepts the list of the fixtures, and refuses every other one as rstack does.
RSTACK = """#!/usr/bin/env bash
set -euo pipefail
printf '%s\\n' "$*" >>"${FIXTURE}/rstack.log"
while [[ "$#" -gt 0 ]]; do
	case "$1" in
	--asset-dir) directory="$2" ;;
	esac
	shift
done
if cmp -s "${directory}/SHA256SUMS" "${LISTS}/v0.61.0/SHA256SUMS"; then
	ACCEPT
else
	REFUSE
fi
"""
ACCEPT = "printf 'Publisher: checked, signed on 2026-12-24\\n'"
REFUSE = "printf 'rstack: rstack cannot confirm who published v0.61.0.\\n' >&2; exit 3"


class CheckCandidateRstackTest(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.published = self.root / "published"
        self.lists = self.root / "crates/registry-rstack/tests/fixtures/publisher"
        for directory in (
            self.published,
            self.root / "bin",
            self.root / "tmp",
            self.root / "release/scripts",
            self.lists / "v0.60.0",
            self.lists / "v0.61.0",
        ):
            directory.mkdir(parents=True)
        self.script = self.root / "release/scripts" / SCRIPT.name
        shutil.copy(SCRIPT, self.script)
        self.executable(self.root / "bin/curl", CURL)
        (self.published / "rstack-v0.60.0-install.sh").write_text(INSTALLER)
        for platform in PLATFORMS.values():
            (self.published / f"rstack-v0.60.0-{platform}").write_text(platform)
        (self.lists / "v0.60.0/SHA256SUMS").write_text(
            "".join(
                f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n"
                for path in sorted(self.published.iterdir())
            )
        )
        for release in ("v0.60.0", "v0.61.0"):
            (self.lists / release / f"registry-stack-{release}-release-manifest.json").touch()
        (self.lists / "v0.61.0/registry-stack-v0.61.0-SHA256SUMS.sigstore.json").touch()
        self.write_list("5")
        self.platform("Linux", "x86_64")

    def executable(self, path: Path, text: str) -> None:
        path.write_text(text, encoding="utf-8")
        path.chmod(0o755)

    def write_list(self, first: str) -> None:
        text = f"{first}{'a' * 63}  THIRD_PARTY_NOTICES\n{'b' * 64}  other\n"
        (self.lists / "v0.61.0/SHA256SUMS").write_text(text, encoding="utf-8")

    def platform(self, system: str, machine: str) -> None:
        self.executable(
            self.root / "bin/uname",
            f'#!/usr/bin/env bash\n[[ "$1" == -s ]] && echo {system} || echo {machine}\n',
        )

    def log(self, name: str) -> list[str]:
        path = self.root / f"{name}.log"
        return path.read_text(encoding="utf-8").splitlines() if path.exists() else []

    def run_script(
        self, accept: str = ACCEPT, refuse: str = REFUSE
    ) -> subprocess.CompletedProcess[str]:
        program = self.root / "rstack"
        self.executable(
            program, RSTACK.replace("ACCEPT", accept).replace("REFUSE", refuse)
        )
        return subprocess.run(
            ["bash", str(self.script), str(program)],
            env={
                **os.environ,
                "PATH": f"{self.root / 'bin'}:{os.environ['PATH']}",
                "TMPDIR": str(self.root / "tmp"),
                "FIXTURE": str(self.root),
                "LISTS": str(self.lists),
                "BASE": BASE,
            },
            capture_output=True,
            text=True,
            check=False,
        )

    def test_a_program_that_checks_passes_on_every_platform(self) -> None:
        for system, machine in PLATFORMS:
            for first in ("5", "0"):
                with self.subTest(system=system, first=first):
                    self.platform(system, machine)
                    self.write_list(first)
                    result = self.run_script()
                    self.assertEqual(0, result.returncode, result.stdout + result.stderr)
                    self.assertIn("refuses a changed v0.61.0", result.stdout)
                    self.assertEqual([], list((self.root / "tmp").iterdir()))
        for arguments in self.log("rstack"):
            self.assertTrue(
                arguments.endswith("update --dry-run --release v0.61.0"), arguments
            )

    def test_a_program_that_does_not_check_fails(self) -> None:
        for accept, refuse in (
            # It says nothing about the publisher.
            ("true", REFUSE),
            # It accepts the changed list.
            (ACCEPT, ACCEPT),
            # It stops for another reason.
            (ACCEPT, "echo 'rstack: release asset checksum mismatch' >&2; exit 3"),
            (ACCEPT, f"{REFUSE[:-1]}101"),
            # It refuses everything.
            (REFUSE, REFUSE),
        ):
            with self.subTest(accept=accept, refuse=refuse):
                result = self.run_script(accept, refuse)
                self.assertEqual(1, result.returncode, result.stdout + result.stderr)

    def test_a_network_error_is_tried_again(self) -> None:
        # The check runs after a long build, so a short failure must not end it.
        self.run_script()
        downloads = self.log("curl")
        self.assertEqual(2, len(downloads))
        for arguments in downloads:
            self.assertIn("--retry 5 --retry-all-errors ", arguments)

    def test_a_changed_published_file_is_not_started(self) -> None:
        for name in ("rstack-v0.60.0-install.sh", "rstack-v0.60.0-linux-amd64"):
            with self.subTest(name=name):
                good = (self.published / name).read_bytes()
                (self.published / name).write_bytes(good + b"#")
                self.assertNotEqual(0, self.run_script().returncode)
                (self.published / name).write_bytes(good)
                self.assertEqual([], self.log("installer"))
                self.assertEqual([], self.log("rstack"))


if __name__ == "__main__":
    unittest.main()
