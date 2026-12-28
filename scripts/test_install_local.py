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
        for helper in ("cargo_runtime_library_path.py", "build_flow_local.py"):
            shutil.copy(Path(__file__).with_name(helper), scripts)
        self.build = self.root / "products/flow/integration/build.sh"
        self.build.parent.mkdir(parents=True)
        shutil.copy(Path(__file__).resolve().parents[1] / "products/flow/integration/build.sh", self.build)
        self.bin = self.root / "installed"
        self.trace = self.root / "trace.jsonl"
        # Capture Cargo invocations without building or changing the checkout.
        cargo = self.root / "cargo"
        cargo.write_text("#!" + sys.executable + "\n" + """
import json, os, sys
from pathlib import Path
with Path("trace.jsonl").open("a") as out:
    print(json.dumps(sys.argv[1:]), file=out)
target = sys.argv[sys.argv.index("--target-dir")+1] if "--target-dir" in sys.argv else os.getenv("CARGO_TARGET_DIR","target")
bins = [sys.argv[sys.argv.index("--bin")+1]] if "--bin" in sys.argv else ["flow", "rstack"]
for binary in bins:
    if binary == os.getenv("FAIL_BUILD"):
        sys.exit(33)
    p = Path(target) / "debug" / binary
    p.parent.mkdir(parents=True, exist_ok=True)
    if not p.exists():
        if Path(binary).exists():
            os.link(binary, p)
        else:
            p.touch()
        p.chmod(0o755)
    print(json.dumps(dict(reason="compiler-artifact",target={"kind":["bin"]},executable=str(p.absolute()))))
if bins != ["flow"]:
    version = "2" if "rstack" in bins else "6"
    out = Path("native " + version).absolute()
    name = "aws_lc_fips_0_14_" + version + "_crypto"
    print(json.dumps(dict(reason="build-script-executed",package_id="aws-lc-fips-sys@0.14."+version,
                          linked_libs=["dylib="+name],out_dir=str(out))))
""")
        cargo.chmod(0o755)
        self.env = {**os.environ, "PATH": f"{self.root}{os.pathsep}{os.environ['PATH']}"}
        self.env.pop("CARGO_TARGET_DIR", None)
        # This fixture exercises the default location as well as an overridden target.
        self.default_target = self.root / "target"
        self.uname = self.root / "uname"
        self.uname.write_text("#!/bin/sh\necho Linux\n")
        self.uname.chmod(0o755)

    def install(self, component, fail=""):
        return subprocess.run(
            [str(self.installer), "--only", component, "--profile", "dev",
             "--install-dir", str(self.bin)],
            env={**self.env, "FAIL_BUILD": fail},
            capture_output=True, text=True, check=False,
        )

    def calls(self):
        return [json.loads(line) for line in self.trace.read_text().splitlines()]

    def test_explicit_cargo_target_is_used_for_both_workspaces_and_links(self):
        target = self.root / "custom target"
        self.env["CARGO_TARGET_DIR"] = str(target)
        for component in ("flow-checker", "flow"):
            result = self.install(component)
            self.assertEqual(result.returncode, 0, result.stderr)
            for link in self.bin.iterdir():
                self.assertEqual(link.readlink(), target / "debug" / link.name)

    @unittest.skipUnless(sys.platform == "darwin", "requires the macOS linker and loader")
    def test_mac_tools_run_outside_cargo_with_each_workspaces_library(self):
        self.uname.write_text("#!/bin/sh\necho Darwin\n")
        subprocess.run(["cc", "-o", self.root / "flow", "-x", "c", "-"],
                       input="int main(void) {return 0;}", text=True, check=True)
        for version, binaries in [("2", ["rstack"]), ("6", ["flow-host", "flow-runtime"])]:
            artifacts = self.root / f"native {version}/build/artifacts"
            artifacts.mkdir(parents=True)
            library = artifacts / f"libaws_lc_fips_0_14_{version}_crypto.dylib"
            subprocess.run(["cc", "-dynamiclib", "-install_name", "@rpath/" + library.name,
                            "-o", library, "-x", "c", "-"], text=True, check=True,
                           input=f"int version(void) {{return {version};}}")
            for binary in binaries:
                subprocess.run(["cc", "-o", self.root / binary, library, "-x", "c", "-"],
                               text=True, check=True,
                               input=f"int version(void); int main(void) {{return version() != {version};}}")
        originals = {self.root / name: (self.root / name).read_bytes()
                     for name in ("flow", "flow-host", "flow-runtime", "rstack")}
        for _ in range(2):
            install = self.install("flow")
            self.assertEqual(install.returncode, 0, install.stderr)
            build = subprocess.run([self.build], env=self.env, capture_output=True, text=True, check=False)
            self.assertEqual(build.returncode, 0, build.stderr)
            for path, content in originals.items():
                self.assertEqual(path.read_bytes(), content)
            self.assertTrue((self.bin / "flow").samefile(self.root / "flow"))
            for tool in (self.bin / "flow-runtime", self.bin / "flow-host", self.default_target / "debug" / "rstack"):
                result = subprocess.run([tool], env={}, capture_output=True, text=True, check=False)
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_checker_links_only_the_offline_binary(self):
        result = self.install("flow-checker")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(self.calls()), 1)
        self.assertIn("--locked", self.calls()[0])
        self.assertIn("registry-flowctl", self.calls()[0])
        args = self.calls()[0]
        target = Path(args[args.index("--target-dir") + 1])
        self.assertEqual(target, self.default_target)
        self.assertEqual((self.bin / "flow").resolve(), target / "debug" / "flow")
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
