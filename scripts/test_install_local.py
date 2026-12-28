# SPDX-License-Identifier: Apache-2.0
"""Exercise the source installer's selection and safe linking logic."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


class InstallLocalTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="local install ")
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        scripts = self.root / "scripts"
        scripts.mkdir()
        self.installer = scripts / "install-local.sh"
        shutil.copy(Path(__file__).with_name(self.installer.name), self.installer)
        self.bin = self.root / "installed"
        self.trace = self.root / "trace.jsonl"
        # Capture Cargo invocations without building or changing the checkout.
        cargo = self.root / "cargo"
        cargo.write_text("#!" + sys.executable + "\n" + """
import json, os, sys
from pathlib import Path
with Path("trace.jsonl").open("a") as out:
    print(json.dumps(sys.argv[1:]), file=out)
binary = sys.argv[sys.argv.index("--bin") + 1]
if binary == os.getenv("FAIL_BUILD"):
    sys.exit(33)
p = Path("target/debug") / binary
p.parent.mkdir(parents=True, exist_ok=True)
p.touch()
p.chmod(0o755)
""")
        cargo.chmod(0o755)

    def install(self, component, fail=""):
        return subprocess.run(
            [str(self.installer), "--only", component, "--profile", "dev",
             "--install-dir", str(self.bin)],
            env={**os.environ, "PATH": f"{self.root}{os.pathsep}{os.environ['PATH']}",
                 "FAIL_BUILD": fail},
            capture_output=True, text=True, check=False,
        )

    def calls(self):
        return [json.loads(line) for line in self.trace.read_text().splitlines()]

    def test_checker_links_only_the_offline_binary(self):
        result = self.install("flow-checker")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(self.calls()), 1)
        self.assertIn("--locked", self.calls()[0])
        self.assertIn("registry-flowctl", self.calls()[0])
        self.assertEqual((self.bin / "flow").resolve(), self.root / "target/debug/flow")
        self.assertFalse((self.bin / "flow-runtime").exists())
        self.assertFalse((self.bin / "flow-host").exists())

    def test_flow_builds_both_locked_workspaces_before_linking(self):
        failed = self.install("flow", fail="flow-runtime")
        self.assertEqual(failed.returncode, 33, failed.stderr)
        self.assertFalse((self.bin / "flow").is_symlink())
        result = self.install("flow")
        self.assertEqual(result.returncode, 0, result.stderr)
        checker, runtime, host = self.calls()[-3:]
        self.assertIn("--locked", checker)
        self.assertIn("--locked", runtime)
        self.assertIn("crates/registry-flow/Cargo.toml", runtime)
        self.assertIn("--locked", host)
        self.assertIn("crates/registry-flow/Cargo.toml", host)
        self.assertIn("registry-flow-host", host)
        self.assertEqual(sorted(p.name for p in self.bin.iterdir()), ["flow", "flow-host", "flow-runtime"])
        self.assertTrue(all(p.is_symlink() and p.exists() for p in self.bin.iterdir()))

    def test_failed_host_build_leaves_no_broken_installation(self):
        failed = self.install("flow", fail="flow-host")
        self.assertEqual(failed.returncode, 33, failed.stderr)
        self.assertFalse(self.bin.exists())

    def test_refuses_unknown_components_and_existing_installations(self):
        self.assertEqual(self.install("unknown").returncode, 2)
        self.assertFalse(self.trace.exists())
        self.bin.mkdir()
        existing = self.bin / "flow-runtime"
        existing.write_text("existing executable")
        failed = self.install("flow")
        self.assertNotEqual(failed.returncode, 0)
        self.assertEqual(existing.read_text(), "existing executable")
        self.assertFalse((self.bin / "flow").is_symlink())
