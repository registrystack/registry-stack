#!/usr/bin/env python3
from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
COMPILER = ROOT / "release/scripts/zig-glibc-compiler"
BINARY_RECIPE = ROOT / "release/scripts/build-release-binaries.sh"


def product_glibc_floor() -> str:
    """The release floor the product binaries are built to, read from its home."""
    text = (ROOT / "release/glibc-floor.env").read_text(encoding="utf-8")
    match = re.search(r"^REGISTRY_GLIBC_FLOOR=([0-9]+\.[0-9]+)$", text, re.MULTILINE)
    assert match, "release/glibc-floor.env declares REGISTRY_GLIBC_FLOOR"
    return match.group(1)


class ZigGlibcCompilerTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.log = self.root / "zig.jsonl"
        self.python = self.root / "python"
        self.python.write_text(
            "#!/usr/bin/env python3\n"
            "import json, os, sys\n"
            "with open(os.environ['ZIG_LOG'], 'a', encoding='utf-8') as log:\n"
            "    log.write(json.dumps(sys.argv[1:]) + '\\n')\n",
            encoding="utf-8",
        )
        self.python.chmod(0o755)
        self.cc = self.root / "zig-cc"
        self.cxx = self.root / "zig-cxx"
        self.cc.symlink_to(COMPILER)
        self.cxx.symlink_to(COMPILER)
        self.env = {
            **os.environ,
            "REGISTRY_ZIG_PYTHON": str(self.python),
            "REGISTRY_ZIG_TARGET": "aarch64-linux-gnu.2.17",
            "ZIG_LOG": str(self.log),
        }

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def run_wrapper(
        self, wrapper: Path, *arguments: str, env: dict[str, str] | None = None
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [str(wrapper), *arguments],
            env=env or self.env,
            capture_output=True,
            text=True,
            check=False,
        )

    def logged_calls(self) -> list[list[str]]:
        return [json.loads(line) for line in self.log.read_text().splitlines()]

    def test_dispatches_both_drivers_and_strips_incoming_targets(self) -> None:
        cc = self.run_wrapper(
            self.cc,
            "--target=aarch64-unknown-linux-gnu",
            "--target",
            "ignored-one",
            "-target",
            "ignored-two",
            "-O3",
            "source file.c",
            "-o",
            "output file.o",
        )
        cxx = self.run_wrapper(self.cxx, "-std=c++17", "source.cc")
        self.assertEqual(cc.returncode, 0, cc.stderr)
        self.assertEqual(cxx.returncode, 0, cxx.stderr)
        self.assertEqual(
            self.logged_calls(),
            [
                [
                    "-m",
                    "ziglang",
                    "cc",
                    "-target",
                    "aarch64-linux-gnu.2.17",
                    "-O3",
                    "source file.c",
                    "-o",
                    "output file.o",
                ],
                [
                    "-m",
                    "ziglang",
                    "c++",
                    "-target",
                    "aarch64-linux-gnu.2.17",
                    "-std=c++17",
                    "source.cc",
                ],
            ],
        )

    def test_strips_cmake_linker_version_probe_for_zig_abi_detection(self) -> None:
        result = self.run_wrapper(
            self.cc,
            "-v",
            "-Wl,-v",
            "probe.o",
            "-o",
            "probe",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            self.logged_calls(),
            [
                [
                    "-m",
                    "ziglang",
                    "cc",
                    "-target",
                    "aarch64-linux-gnu.2.17",
                    "-v",
                    "probe.o",
                    "-o",
                    "probe",
                ]
            ],
        )

    def test_approves_the_product_release_floor_on_both_architectures(self) -> None:
        """The product binaries are built to the floor release/glibc-floor.env holds."""
        floor = product_glibc_floor()
        for architecture in ("x86_64", "aarch64"):
            with self.subTest(architecture=architecture):
                target = f"{architecture}-linux-gnu.{floor}"
                result = self.run_wrapper(
                    self.cc,
                    "source.c",
                    env={**self.env, "REGISTRY_ZIG_TARGET": target},
                )
                self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            [call[:5] for call in self.logged_calls()],
            [
                ["-m", "ziglang", "cc", "-target", f"x86_64-linux-gnu.{floor}"],
                ["-m", "ziglang", "cc", "-target", f"aarch64-linux-gnu.{floor}"],
            ],
        )

    def test_approves_targets_without_a_pipeline(self) -> None:
        """cc-rs runs the wrapper hundreds of times in parallel. Under pipefail a
        pipeline into grep -q fails whenever grep matches and exits before bash's
        line-buffered printf has written every candidate (SIGPIPE), which rejects
        an approved target in about one compile per hundred under CPU contention.
        The approval check is a plain comparison, never a pipeline."""
        text = COMPILER.read_text(encoding="utf-8")
        self.assertIsNone(
            re.search(r"\|\s*grep\b", text), "target approval pipes into grep"
        )

    def test_splits_assembly_and_dependency_generation_for_aws_lc_fips(self) -> None:
        result = self.run_wrapper(
            self.cc,
            "-Iinclude",
            "-S",
            "-MD",
            "-MT",
            "bcm.c.o",
            "-MF",
            "bcm.c.o.d",
            "-o",
            "bcm.c.o",
            "-c",
            "bcm.c",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        prefix = [
            "-m",
            "ziglang",
            "cc",
            "-target",
            "aarch64-linux-gnu.2.17",
        ]
        self.assertEqual(
            self.logged_calls(),
            [
                [
                    *prefix,
                    "-Iinclude",
                    "-MD",
                    "-MT",
                    "bcm.c.o",
                    "-MF",
                    "bcm.c.o.d",
                    "bcm.c",
                    "-E",
                ],
                [*prefix, "-Iinclude", "-o", "bcm.c.o", "bcm.c", "-S"],
            ],
        )

    def test_rejects_unapproved_or_ambiguous_configuration(self) -> None:
        cases = (
            (COMPILER, (), self.env, "must be invoked"),
            (
                self.cc,
                (),
                {**self.env, "REGISTRY_ZIG_TARGET": "aarch64-linux-gnu.2.28"},
                "must name an approved target",
            ),
            (
                self.cc,
                (),
                {**self.env, "REGISTRY_ZIG_PYTHON": "python3"},
                "absolute executable",
            ),
            (self.cc, ("--target",), self.env, "requires a target argument"),
            (self.cc, ("-target=override",), self.env, "unsupported target selector"),
        )
        for wrapper, arguments, env, message in cases:
            with self.subTest(message=message):
                result = self.run_wrapper(wrapper, *arguments, env=env)
                self.assertEqual(result.returncode, 2)
                self.assertIn(message, result.stderr)


class CanonicalCompilerIdentityTest(unittest.TestCase):
    """Exercise the recipe's real setup and build calls without compiling Rust."""

    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.addCleanup(self.temporary.cleanup)
        for relative in (
            "rust-toolchain.toml",
            "Cargo.lock",
            "release/scripts/build-release-binaries.sh",
            "release/scripts/merge-release-binary-shards.py",
            "release/scripts/release_roster.py",
            "release/scripts/zig-glibc-toolchain.sh",
            "release/docker/Dockerfile.builder",
            "release/requirements/ziglang-0.12.1.txt",
            "release/glibc-floor.env",
        ):
            destination = self.root / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / relative, destination)
        self.scripts = self.root / "release/scripts"
        # Stand in for Zig itself; the wrapper's real dispatch and argument
        # validation have their own tests above. Include a fixture identity so
        # independent test processes do not claim each other's /tmp directory.
        compiler = self.scripts / "zig-glibc-compiler"
        compiler.write_text(
            "#!/usr/bin/env python3\n"
            f"# fixture {self.root.name}\n"
            "import json, os, sys\n"
            "print(json.dumps([os.path.basename(sys.argv[0]), "
            "os.environ['REGISTRY_ZIG_TARGET'], *sys.argv[1:]]))\n",
            encoding="utf-8",
        )
        compiler.chmod(0o755)
        gate = self.scripts / "check-glibc-floor.sh"
        gate.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        gate.chmod(0o755)
        self.fake_bin = self.root / "fake-bin"
        self.fake_bin.mkdir()
        flow_command = """#!/usr/bin/env python3
import json, sys
with open("flow.jsonl", "a") as log:
    log.write(json.dumps(sys.argv) + "\\n")
if sys.argv[1:] == ["--version"]:
    print("{binary} {version}")
elif "{binary}" != "flow" or sys.argv[1:] != ["check", "products/flow/examples/quote", "--deny-warnings"]:
    sys.exit(2)
"""
        cargo = self.fake_bin / "cargo"
        cargo.write_text(
            "#!/usr/bin/env python3\n"
            "import json, os, pathlib, subprocess, sys\n"
            "names = ['HOST_CC', 'HOST_CXX', 'TARGET_CC', 'TARGET_CXX', "
            "'REGISTRY_ZIG_PYTHON', 'REGISTRY_ZIG_TARGET', 'RUSTFLAGS', "
            "'ZIG_GLOBAL_CACHE_DIR', 'ZIG_LOCAL_CACHE_DIR']\n"
            "names += [name for name in os.environ if "
            "name.startswith(('CC_', 'CXX_', 'CARGO_TARGET_'))]\n"
            "record = {'args': sys.argv[1:], "
            "'env': {name: os.environ[name] for name in names}}\n"
            "record['drivers'] = [json.loads(subprocess.check_output("
            "[os.environ[name], '-c', 'probe.c'], text=True)) "
            "for name in ('HOST_CC', 'HOST_CXX')]\n"
            "with open(os.environ['CARGO_LOG'], 'a') as log:\n"
            "    log.write(json.dumps(record) + '\\n')\n"
            "if os.environ.get('FAIL_CARGO'):\n"
            "    sys.exit(7)\n"
            "target = pathlib.Path('target/release')\n"
            "target.mkdir(parents=True, exist_ok=True)\n"
            "version = os.environ['RELEASE_TAG'].removeprefix('v')\n"
            "base = version.split('-nightly.', 1)[0]\n"
            "for package, binary in [('registry-flowctl', 'flow'), "
            "(f'registry-flow-host@{base}', 'flow-host'), (f'registry-flow@{base}', 'flow-runtime')]:\n"
            "    if package in sys.argv:\n"
            "        path = target / binary\n"
            f"        path.write_text({flow_command!r}.format(binary=binary, version=version))\n"
            "        path.chmod(0o755)\n"
            "for binary in ('registry-manifest', 'rstack', 'relay', 'relayctl', 'evidence', "
            "'evidencectl', 'evidence-oid4vci', 'discovery', 'discoveryctl', 'breg', 'bregctl', "
            "'breg-mcp', 'breg-review', 'registry-mcp', 'confirmation', 'casework', 'caseworkctl', 'scheduling', 'schedulingctl', 'messaging', "
            "'booking', 'bookingctl', 'notifications', 'notificationsctl', 'registry-document-generation', "
            "'messagingctl', 'registry-render', 'coordinator', 'coordinatorctl', "
            "'adapter', 'adapterctl', 'documents', 'documentsctl', 'evidence-oid4vp', "
            "'registry-language-server', 'registry-session', 'registry-service-runtime', 'registry-compact'):\n"
            "    path = target / binary\n"
            "    if binary in ('registry-manifest', 'rstack', 'registry-language-server', 'registry-session', 'registry-service-runtime', 'registry-compact', 'evidence-oid4vp'):\n"
            "        version = (os.environ.get('FAKE_MANIFEST_VERSION') if binary == 'registry-manifest' else None) or os.environ.get('REGISTRY_NIGHTLY_TAG') or os.environ['REGISTRY_RELEASE_TAG']\n"
            "        if binary == 'registry-language-server':\n"
            "            version = version.removeprefix('v').split('-nightly.', 1)[0]\n"
            "        path.write_text('#!/bin/sh\\nprintf \\\'%s\\\\n\\\' \\\'' + binary + ' ' + version.removeprefix('v') + '\\\'\\n')\n"
            "        path.chmod(0o755)\n"
            "    else:\n"
            "        path.write_text('fixture binary\\n')\n",
            encoding="utf-8",
        )
        cargo.chmod(0o755)
        rustc = self.fake_bin / "rustc"
        rustc.write_text(
            "#!/bin/bash\nset -eu\n"
            '[[ "$*" == *"linker=$CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER "* ]]\n'
            '[[ "$*" == *"release/docker/service-entrypoint.rs -o dist/image-bin/registry-service-runtime" ]]\n'
            'printf \'#!/bin/sh\\necho "${0##*/} %s"\\n\' "${RELEASE_TAG#v}" > "${!#}"\n'
            'chmod +x "${!#}"\n'
        )
        rustc.chmod(0o755)
        docker = self.fake_bin / "docker"
        docker.write_text(
            "#!/usr/bin/env python3\n"
            "import json, os, pathlib, sys\n"
            "sys.path.insert(0, str(pathlib.Path(os.environ['FIXTURE_ROOT']) / 'release/scripts'))\n"
            "import release_roster\n"
            "args = sys.argv[1:]\n"
            "with open(os.environ['DOCKER_LOG'], 'a') as log:\n"
            "    log.write(json.dumps(args) + '\\n')\n"
            "if args[0] != 'run':\n"
            "    sys.exit(0)\n"
            "version = args[-1]\n"
            "group = args[-2] if args[-3] == '--group' else 'all'\n"
            "nightly_tag = next((arg.split('=', 1)[1] for arg in args "
            "if arg.startswith('REGISTRY_NIGHTLY_TAG=')), None)\n"
            "tag = nightly_tag or ('v' + version)\n"
            "root = pathlib.Path(os.environ['FIXTURE_ROOT'])\n"
            "bin_dir = root / 'dist/bin'\n"
            "image_dir = root / 'dist/image-bin'\n"
            "parsed = tuple(int(part) for part in version.split('.'))\n"
            "core = ['evidence', 'evidencectl', 'evidence-oid4vci', "
            "'registry-manifest']\n"
            "if parsed >= (0, 24, 0):\n"
            "    core.insert(0, 'discovery')\n"
            "if release_roster.discoveryctl_in_release(parsed):\n"
            "    core.append('discoveryctl')\n"
            "if release_roster.render_in_release(parsed):\n"
            "    core.append('registry-render')\n"
            "if release_roster.coordinator_binaries_in_release(parsed):\n"
            "    core += ['coordinator', 'coordinatorctl']\n"
            "if release_roster.rstack_in_release(parsed):\n"
            "    core.append('rstack')\n"
            "if release_roster.language_server_in_release(parsed):\n"
            "    core.append('registry-language-server')\n"
            "breg = ['breg', 'bregctl'] if parsed >= (0, 26, 0) else []\n"
            "if release_roster.breg_services_in_release(parsed):\n"
            "    breg += ['breg-mcp', 'breg-review']\n"
            "selected = (core if group in ('all', 'core') else []) + "
            "(breg if group in ('all', 'breg') else []) + "
            "(['casework', 'caseworkctl'] if parsed >= (0, 30, 0) and group in ('all', 'casework') else []) + "
            "(['scheduling'] if parsed >= (0, 33, 0) and group in ('all', 'scheduling') else []) + "
            "(['schedulingctl'] if parsed >= (0, 36, 0) and group in ('all', 'scheduling') else []) + "
            "(['messaging', 'messagingctl'] if release_roster.messaging_in_release(parsed) and group in ('all', 'messaging') else [])\n"
            "for name in selected:\n"
            "    if name != 'scheduling' or group == 'scheduling' or release_roster.scheduling_binary_in_release(parsed):\n"
            "        (bin_dir / f'{name}-{tag}-linux-amd64').write_text(name + '\\n')\n"
            "images = ['discovery', 'breg', 'casework', 'scheduling', 'messaging', 'evidence']\n"
            "if release_roster.breg_services_in_release(parsed):\n"
            "    images += ['breg-mcp', 'breg-review']\n"
            "if release_roster.evidence_oid4vci_image_in_release(parsed):\n"
            "    images.append('evidence-oid4vci')\n"
            "if release_roster.render_in_release(parsed):\n"
            "    images.append('registry-render')\n"
            "if release_roster.coordinator_in_release(parsed):\n"
            "    images += ['coordinator', 'coordinatorctl']\n"
            "if parsed >= (0, 36, 0):\n"
            "    images += ['bregctl', 'caseworkctl', 'schedulingctl', 'messagingctl']\n"
            "for name in images:\n"
            "    if name in selected:\n"
            "        (image_dir / name).write_text(name + '\\n')\n"
            "if group == 'service-runtime':\n"
            "    (image_dir / 'registry-service-runtime').write_bytes(b'candidate')\n",
            encoding="utf-8",
        )
        docker.chmod(0o755)
        uname = self.fake_bin / "uname"
        uname.write_text('#!/bin/sh\nprintf "%s\\n" "$FIXTURE_MACHINE"\n')
        uname.chmod(0o755)
        self.log = self.root / "cargo.jsonl"
        self.docker_log = self.root / "docker.jsonl"
        self.env = {
            **os.environ,
            "PATH": f"{self.fake_bin}:{os.environ.get('PATH', '')}",
            "CARGO_LOG": str(self.log),
            "DOCKER_LOG": str(self.docker_log),
            "FIXTURE_ROOT": str(self.root),
            "FIXTURE_MACHINE": "x86_64",
            "RELEASE_RUSTFLAGS": "--remap-path-prefix=/workspace=/source",
        }
        for relative in ("dist/bin", "dist/image-bin"):
            (self.root / relative).mkdir(parents=True)

    def move_copied_coordinator_first_release(self, version: tuple[int, int, int]) -> None:
        # Change only the copied test recipe's roster, including its child processes.
        roster = self.scripts / "release_roster.py"
        source = roster.read_text()
        current = "COORDINATOR_FIRST_RELEASE: tuple[int, int, int] | None = (0, 52, 0)"
        self.assertIn(current, source, "the copied roster no longer has the patched literal")
        roster.write_text(source.replace(
            current,
            f"COORDINATOR_FIRST_RELEASE: tuple[int, int, int] | None = {version!r}",
        ))

    def run_payload(
        self,
        *,
        version: str = "0.27.0",
        group: str = "all",
        nightly_tag: str | None = None,
        env: dict[str, str] | None = None,
    ) -> tuple[subprocess.CompletedProcess[str], list[dict]]:
        # Load the actual functions, stopping before Docker's outer entry
        # point. This keeps the fixture unprivileged and runs every real Cargo
        # invocation and staging copy. Cargo, the compiler, and the final
        # glibc gate use fixtures; glibc enforcement has its own tests.
        recipe = (self.scripts / BINARY_RECIPE.name).read_text(encoding="utf-8")
        definitions = recipe.split("\n# The outer invocation prepares", 1)[0]
        probe = self.scripts / "probe-build.sh"
        identity_setup = (
            'export REGISTRY_NIGHTLY_TAG="$tag"\nunset REGISTRY_RELEASE_TAG\n'
            if nightly_tag
            else 'export REGISTRY_RELEASE_TAG="$tag"\nunset REGISTRY_NIGHTLY_TAG\n'
        )
        probe.write_text(
            definitions + '\nexport RELEASE_TAG="$tag"\n' + identity_setup + "build_payload\n"
        )
        self.log.unlink(missing_ok=True)
        for relative in ("dist/bin", "dist/image-bin"):
            directory = self.root / relative
            shutil.rmtree(directory)
            directory.mkdir()
        arguments = ["bash", str(probe)]
        if nightly_tag:
            arguments.extend(["--nightly-tag", nightly_tag])
        if group != "all":
            arguments.extend(["--group", group])
        arguments.append(version)
        result = subprocess.run(
            arguments,
            cwd=self.root,
            env=env or self.env,
            capture_output=True,
            text=True,
            check=False,
        )
        calls = (
            [json.loads(line) for line in self.log.read_text().splitlines()]
            if self.log.exists()
            else []
        )
        return result, calls

    def successful_paths(
        self, *, version: str = "0.27.0", env: dict[str, str] | None = None
    ) -> dict[str, str]:
        result, calls = self.run_payload(version=version, env=env)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(calls), 5)
        paths = calls[0]["env"]
        for call in calls:
            self.assertEqual(call["env"], paths)
            self.assertEqual(call["args"][:3], ["build", "--release", "--locked"])
            self.assertEqual(
                call["drivers"],
                [
                    [driver, paths["REGISTRY_ZIG_TARGET"], "-c", "probe.c"]
                    for driver in ("zig-cc", "zig-cxx")
                ],
            )
        wrapper = Path(paths["HOST_CC"]).parent
        self.assertEqual(wrapper.parent, Path("/tmp"))
        self.assertFalse(wrapper.exists(), "the recipe cleans only its owned directory")
        for variable in ("ZIG_GLOBAL_CACHE_DIR", "ZIG_LOCAL_CACHE_DIR"):
            self.assertEqual(Path(paths[variable]).parent, wrapper)
        self.assertEqual(paths["RUSTFLAGS"], self.env["RELEASE_RUSTFLAGS"])
        self.assertEqual(paths["REGISTRY_ZIG_PYTHON"], "/usr/bin/python3")
        return paths

    def test_standard_runtime_and_tools_use_one_image_only_selector(self) -> None:
        for nightly in (None, f"v0.63.0-nightly.20261201.{'1' * 40}"):
            for group in ("all", "core"):
                tag = nightly or "v0.63.0"
                flow_log = self.root / "flow.jsonl"
                flow_log.unlink(missing_ok=True)
                result, calls = self.run_payload(version="0.63.0", group=group, nightly_tag=nightly)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertFalse(any("registry-service-runtime" in call["args"] for call in calls))
                staged = self.root / "dist/image-bin"
                self.assertEqual((staged / "registry-service-runtime").read_bytes(),
                                 (staged / "registry-service-tools").read_bytes())
                for name in ("documents", "documentsctl", "evidence", "evidencectl",
                             "discovery", "discoveryctl", "registry-document-generation",
                             "evidence-oid4vci", "evidence-oid4vp"):
                    self.assertTrue((staged / name).is_file(), name)
                expected = [
                    ["dist/image-bin/flow", "check", "products/flow/examples/quote", "--deny-warnings"]
                ]
                for binary in ("flow", "flow-host", "flow-runtime"):
                    asset = Path(f"dist/bin/{binary}-{tag}-linux-amd64")
                    self.assertEqual(
                        (staged / binary).read_bytes(), (self.root / asset).read_bytes()
                    )
                    expected.append([str(asset), "--version"])
                self.assertCountEqual(
                    [json.loads(line) for line in flow_log.read_text().splitlines()], expected
                )
                selectors = list((self.root / "dist/bin").glob("registry-service-*"))
                self.assertEqual(len(selectors), int(group == "core"))
        result, _ = self.run_payload(version="0.63.0", group="service-runtime")
        self.assertEqual(result.returncode, 2)
        self.assertIn("require all product binaries", result.stderr)

    def test_standard_service_build_cannot_exclude_discovery(self) -> None:
        result = subprocess.run(
            ["bash", str(self.scripts / BINARY_RECIPE.name), "--exclude-unit", "discovery", "0.63.0"],
            cwd=self.root, env=self.env, capture_output=True, text=True, check=False,
        )
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("standard images require Discovery", result.stderr)

    def test_numbered_service_runtime_build_only_stages_an_image_input(self) -> None:
        name = "registry-service-runtime"
        version = "0.61.0"
        for group in ("core", "all"):
            with self.subTest(group=group):
                result, calls = self.run_payload(version=version, group=group)
                self.assertEqual(0, result.returncode, result.stderr)
                self.assertEqual(
                    [["build", "--release", "--locked", "-p", name, "--bin", name]],
                    [call["args"] for call in calls if name in call["args"]],
                )
                binaries, images = self.staged()
                self.assertIn(name, images)
                self.assertEqual(
                    [f"{name}-v{version}-linux-amd64"] if group == "core" else [],
                    [asset for asset in binaries if asset.startswith(name)],
                )
                result, calls = self.run_payload(
                    version=version,
                    group=group,
                    nightly_tag=f"v{version}-nightly.20261201.{'1' * 40}",
                )
                self.assertEqual(0, result.returncode, result.stderr)
                self.assertFalse(any(name in call["args"] for call in calls))
                self.assertNotIn(name, self.staged()[1])

    def test_numbered_compact_build_stages_a_download_and_an_image_input(self) -> None:
        name = "registry-compact"
        version = "0.61.0"
        for group in ("core", "all"):
            with self.subTest(group=group):
                result, calls = self.run_payload(version=version, group=group)
                self.assertEqual(0, result.returncode, result.stderr)
                self.assertEqual(
                    [["build", "--release", "--locked", "-p", name, "--bin", name]],
                    [call["args"] for call in calls if name in call["args"]],
                )
                binaries, images = self.staged()
                self.assertIn(name, images)
                self.assertIn(f"{name}-v{version}-linux-amd64", binaries)
                for previous, tag in (
                    ("0.60.99", None),
                    (version, f"v{version}-nightly.20261201.{'1' * 40}"),
                ):
                    result, calls = self.run_payload(version=previous, group=group, nightly_tag=tag)
                    self.assertEqual(0, result.returncode, result.stderr)
                    self.assertFalse(any(name in call["args"] for call in calls))
                    binaries, images = self.staged()
                    self.assertNotIn(name, images)
                    self.assertFalse(any(asset.startswith(name) for asset in binaries))

    def test_a_held_compact_image_keeps_the_numbered_download(self) -> None:
        name = "registry-compact"
        roster = self.scripts / "release_roster.py"
        source = roster.read_text(encoding="utf-8")
        entry = '\nif __name__ == "__main__":'
        self.assertIn(entry, source)
        body, tail = source.split(entry, 1)
        roster.write_text(
            body + "\nCOMPACT_IMAGE_FIRST_RELEASE = None\n" + entry + tail,
            encoding="utf-8",
        )
        for group in ("core", "all"):
            with self.subTest(group=group):
                result, _ = self.run_payload(version="0.61.0", group=group)
                self.assertEqual(0, result.returncode, result.stderr)
                binaries, images = self.staged()
                self.assertIn(f"{name}-v0.61.0-linux-amd64", binaries)
                self.assertNotIn(name, images)

    def test_service_runtime_stages_only_the_opt_in_image_binary(self) -> None:
        name = "registry-service-runtime"
        result, calls = self.run_payload(version="0.60.0", group="service-runtime")
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual(
            [["build", "--release", "--locked", "-p", name, "--bin", name]],
            [call["args"] for call in calls],
        )
        self.assertEqual([], list((self.root / "dist/bin").iterdir()))
        self.assertEqual([name], [path.name for path in (self.root / "dist/image-bin").iterdir()])
        result, calls = self.run_payload(
            version="0.60.0", group="service-runtime",
            nightly_tag=f"v0.60.0-nightly.20261020.{'1' * 40}",
        )
        self.assertEqual(2, result.returncode)
        self.assertIn("service-runtime", result.stderr)
        self.assertEqual([], calls)

    def test_local_candidate_checks_the_revision_and_preserves_existing_staging(self) -> None:
        source = "a" * 40
        git = self.fake_bin / "git"
        git.write_text(f"#!/bin/sh\nprintf '%s\\n' '{source}'\n")
        git.chmod(0o755)
        recipe = self.scripts / BINARY_RECIPE.name

        def build(revision: str) -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                ["bash", str(recipe), "--group", "service-runtime", "0.60.0"],
                cwd=self.root,
                env={**self.env, "RELEASE_SOURCE_SHA": revision},
                capture_output=True,
                text=True,
                check=False,
            )

        mismatch = build("b" * 40)
        self.assertEqual(2, mismatch.returncode)
        self.assertIn("RELEASE_SOURCE_SHA", mismatch.stderr)
        occupied = build(source)
        self.assertNotEqual(0, occupied.returncode)
        self.assertIn("dist", occupied.stderr)
        self.assertFalse(self.docker_log.exists())
        (self.root / "dist").rename(self.root / "previous-dist")
        result = build(source)
        self.assertEqual(0, result.returncode, result.stderr)
        run = json.loads(self.docker_log.read_text().splitlines()[-1])
        self.assertIn("REGISTRY_RELEASE_TAG=v0.60.0", run)
        self.assertIn(f"RELEASE_SOURCE_COMMIT={source}", run)
        self.assertFalse((self.root / "dist/RELEASE_BINARY_SHARD").exists())
        image = self.root / "dist/image-bin"
        self.assertEqual(
            {"RELEASE_BUILDER_IMAGE", "registry-service-runtime", "SHA256SUMS"},
            {path.name for path in image.iterdir()},
        )
        self.assertIn(
            f"{hashlib.sha256(b'candidate').hexdigest()}  registry-service-runtime\n",
            (image / "SHA256SUMS").read_text(),
        )

    def test_full_and_group_builds_keep_the_exact_cargo_partition(self) -> None:
        expected = [
            ["build", "--release", "--locked", "-p", "registry-manifest-cli"],
            [
                "build",
                "--release",
                "--locked",
                "-p",
                "registry-evidence",
                "-p",
                "registry-evidencectl",
                "-p",
                "registry-evidence-oid4vci",
            ],
            [
                "build",
                "--release",
                "--locked",
                "-p",
                "registry-discovery",
                "--bin",
                "discovery",
            ],
            [
                "build",
                "--release",
                "--locked",
                "-p",
                "registry-breg",
                "--bin",
                "breg",
                "--features",
                "runtime",
            ],
            ["build", "--release", "--locked", "-p", "registry-bregctl"],
        ]
        for group, calls_expected in (
            ("all", expected),
            ("core", expected[:3]),
            ("breg", expected[3:]),
        ):
            with self.subTest(group=group):
                result, calls = self.run_payload(group=group)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(calls_expected, [call["args"] for call in calls])
        self.assertNotIn("tooling", str(expected))

    def test_manifest_version_smoke_rejects_the_wrong_build_identity(self) -> None:
        result, calls = self.run_payload(
            group="core",
            env={**self.env, "FAKE_MANIFEST_VERSION": "v0.0.0"},
        )
        self.assertNotEqual(0, result.returncode)
        self.assertEqual(
            [["build", "--release", "--locked", "-p", "registry-manifest-cli"]],
            [call["args"] for call in calls],
        )

    def test_manifest_version_smoke_accepts_the_full_nightly_identity(self) -> None:
        version = "0.38.0"
        nightly_tag = f"v{version}-nightly.20261002.{'1' * 40}"
        result, _ = self.run_payload(
            version=version,
            group="core",
            nightly_tag=nightly_tag,
        )
        self.assertEqual(0, result.returncode, result.stderr)

    def test_group_builds_keep_the_release_version_gates(self) -> None:
        result, core = self.run_payload(version="0.23.9", group="core")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(2, len(core))
        self.assertFalse(any("registry-discovery" in call["args"] for call in core))
        result, breg = self.run_payload(version="0.25.9", group="breg")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual([], breg)

    def test_core_stages_render_and_oid4vci_image_only_from_v0_38(self) -> None:
        result, historical_calls = self.run_payload(version="0.37.99", group="core")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(
            any("registry-render" in call["args"] for call in historical_calls)
        )
        historical_bin, historical_images = self.staged()
        self.assertFalse(any(name.startswith("registry-render-") for name in historical_bin))
        self.assertNotIn("registry-render", historical_images)
        self.assertNotIn("evidence-oid4vci", historical_images)

        result, current_calls = self.run_payload(version="0.38.0", group="core")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(
            [
                "build",
                "--release",
                "--locked",
                "-p",
                "registry-render",
                "--bin",
                "registry-render",
            ],
            [call["args"] for call in current_calls],
        )
        current_bin, current_images = self.staged()
        self.assertIn("registry-render-v0.38.0-linux-amd64", current_bin)
        self.assertIn("discoveryctl-v0.38.0-linux-amd64", current_bin)
        self.assertIn("registry-render", current_images)
        self.assertIn("evidence-oid4vci", current_images)

    def test_core_stages_and_launches_language_server_from_v0_46_1(self) -> None:
        result, historical_calls = self.run_payload(
            version="0.46.0", group="core"
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(
            any(
                "registry-language-server" in call["args"]
                for call in historical_calls
            )
        )

        result, current_calls = self.run_payload(
            version="0.46.1", group="core"
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(
            [
                "build",
                "--release",
                "--locked",
                "-p",
                "registry-language-server",
                "--bin",
                "registry-language-server",
            ],
            [call["args"] for call in current_calls],
        )
        current_bin, current_images = self.staged()
        self.assertIn(
            "registry-language-server-v0.46.1-linux-amd64", current_bin
        )
        self.assertNotIn("registry-language-server", current_images)

    def test_nightly_core_stages_language_server_with_its_cargo_version(self) -> None:
        nightly_tag = f"v0.46.1-nightly.20261112.{'1' * 40}"
        result, _ = self.run_payload(
            version="0.46.1", group="core", nightly_tag=nightly_tag
        )
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertTrue(
            (
                self.root
                / f"dist/bin/registry-language-server-{nightly_tag}-linux-amd64"
            ).is_file()
        )

    def test_numbered_session_image_reuses_the_standalone_binary(self) -> None:
        for version in ("0.51.0", "0.52.0"):
            with self.subTest(version=version):
                result, calls = self.run_payload(version=version, group="core")
                self.assertEqual(0, result.returncode, result.stderr)
                self.assertEqual(
                    1, sum("registry-session" in call["args"] for call in calls)
                )
                asset = self.root / f"dist/bin/registry-session-v{version}-linux-amd64"
                image = self.root / "dist/image-bin/registry-session"
                self.assertTrue(asset.is_file())
                if version == "0.52.0":
                    self.assertEqual(asset.read_bytes(), image.read_bytes())
                else:
                    self.assertFalse(image.exists())

    def test_nightly_core_holds_the_coordinator_image_inputs(self) -> None:
        nightly_tag = f"v0.52.0-nightly.20261202.{'1' * 40}"
        result, _ = self.run_payload(version="0.52.0", group="core", nightly_tag=nightly_tag)
        self.assertEqual(0, result.returncode, result.stderr)
        binaries, images = self.staged()
        self.assertIn(f"coordinator-{nightly_tag}-linux-amd64", binaries)
        self.assertNotIn("coordinator", images)
        self.assertNotIn("coordinatorctl", images)

    def test_core_stages_coordinator_only_from_its_first_release(self) -> None:
        self.move_copied_coordinator_first_release((0, 42, 0))
        result, historical_calls = self.run_payload(version="0.40.0", group="core")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(
            any("registry-coordinator" in call["args"] for call in historical_calls)
        )
        historical_bin, historical_images = self.staged()
        self.assertFalse(
            any(name.startswith("coordinator") for name in historical_bin)
        )
        self.assertNotIn("coordinator", historical_images)
        self.assertNotIn("coordinatorctl", historical_images)

        result, current_calls = self.run_payload(version="0.42.0", group="core")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(
            [
                "build",
                "--release",
                "--locked",
                "-p",
                "registry-coordinator",
                "--bin",
                "coordinator",
                "--bin",
                "coordinatorctl",
            ],
            [call["args"] for call in current_calls],
        )
        current_bin, current_images = self.staged()
        self.assertIn("coordinator-v0.42.0-linux-amd64", current_bin)
        self.assertIn("coordinatorctl-v0.42.0-linux-amd64", current_bin)
        self.assertIn("coordinator", current_images)
        self.assertIn("coordinatorctl", current_images)

    def test_casework_group_builds_both_exact_binary_targets_from_v0_30(self) -> None:
        result, calls = self.run_payload(version="0.30.0", group="casework")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            [
                [
                    "build",
                    "--release",
                    "--locked",
                    "-p",
                    "registry-casework",
                    "--bin",
                    "casework",
                ],
                [
                    "build",
                    "--release",
                    "--locked",
                    "-p",
                    "registry-caseworkctl",
                    "--bin",
                    "caseworkctl",
                ],
            ],
            [call["args"] for call in calls],
        )

    def staged(self) -> tuple[list[str], list[str]]:
        return (
            sorted(path.name for path in (self.root / "dist/bin").iterdir()),
            sorted(path.name for path in (self.root / "dist/image-bin").iterdir()),
        )

    def test_scheduling_group_builds_schedulingctl_only_from_v0_36(self) -> None:
        runtime = [
            "build",
            "--release",
            "--locked",
            "-p",
            "registry-scheduling",
            "--bin",
            "scheduling",
        ]
        tool = [
            "build",
            "--release",
            "--locked",
            "-p",
            "registry-schedulingctl",
            "--bin",
            "schedulingctl",
        ]
        result, calls = self.run_payload(version="0.35.0", group="scheduling")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual([runtime], [call["args"] for call in calls])
        self.assertEqual(
            (["scheduling-v0.35.0-linux-amd64"], ["scheduling"]), self.staged()
        )
        result, calls = self.run_payload(version="0.36.0", group="scheduling")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual([runtime, tool], [call["args"] for call in calls])
        self.assertEqual(
            (
                [
                    "scheduling-v0.36.0-linux-amd64",
                    "schedulingctl-v0.36.0-linux-amd64",
                ],
                ["scheduling", "schedulingctl"],
            ),
            self.staged(),
        )

    def test_each_image_stages_its_operator_tool_only_from_v0_36(self) -> None:
        for group, runtime, tool in (
            ("breg", "breg", "bregctl"),
            ("casework", "casework", "caseworkctl"),
            ("scheduling", "scheduling", "schedulingctl"),
        ):
            for version, image_bin in (
                ("0.35.0", [runtime]),
                ("0.36.0", sorted([runtime, tool])),
            ):
                with self.subTest(group=group, version=version):
                    result, _ = self.run_payload(version=version, group=group)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(image_bin, self.staged()[1])
                    for name in image_bin:
                        self.assertEqual(
                            "fixture binary\n",
                            (self.root / "dist/image-bin" / name).read_text(),
                        )

    def test_current_release_uses_the_new_product_groups(self):
        for group in ("booking", "notifications"):
            with self.subTest(group=group):
                result, calls = self.run_payload(version="0.63.0", group=group)
                self.assertEqual(0, result.returncode, result.stderr)
                tools = [group, group + "ctl"]
                self.assertEqual([call["args"][-4:] for call in calls],
                                 [["-p", "registry-" + tool, "--bin", tool] for tool in tools])
                self.assertEqual(self.staged(), ([f"{tool}-v0.63.0-linux-amd64" for tool in tools], tools))
        for group in ("scheduling", "messaging"):
            result, calls = self.run_payload(version="0.63.0", group=group)
            self.assertNotEqual(0, result.returncode)
            self.assertEqual([], calls)

    def test_historical_versions_do_not_build_messaging(self) -> None:
        for version in ("0.35.0", "0.36.0", "0.37.99"):
            for group in ("messaging", "all"):
                with self.subTest(version=version, group=group):
                    result, calls = self.run_payload(version=version, group=group)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertFalse(
                        any("registry-messaging" in call["args"] for call in calls)
                    )
                    self.assertFalse(
                        any(
                            path.name.startswith("messaging")
                            for relative in ("dist/bin", "dist/image-bin")
                            for path in (self.root / relative).iterdir()
                        )
                    )

    def test_messaging_group_builds_both_exact_binary_targets_from_its_first_release(
        self,
    ) -> None:
        result, calls = self.run_payload(version="0.37.99", group="messaging")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual([], calls)
        self.assertEqual([], list((self.root / "dist/bin").iterdir()))
        result, calls = self.run_payload(version="0.38.0", group="messaging")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            [
                [
                    "build",
                    "--release",
                    "--locked",
                    "-p",
                    "registry-messaging",
                    "--bin",
                    "messaging",
                ],
                [
                    "build",
                    "--release",
                    "--locked",
                    "-p",
                    "registry-messagingctl",
                    "--bin",
                    "messagingctl",
                ],
            ],
            [call["args"] for call in calls],
        )
        self.assertEqual(
            ["messaging-v0.38.0-linux-amd64", "messagingctl-v0.38.0-linux-amd64"],
            sorted(path.name for path in (self.root / "dist/bin").iterdir()),
        )
        self.assertEqual(
            ["messaging", "messagingctl"],
            sorted(path.name for path in (self.root / "dist/image-bin").iterdir()),
        )

    def test_outer_builder_dispatches_each_group_with_canonical_container_paths(
        self,
    ) -> None:
        for group in ("all", "core", "breg"):
            with self.subTest(group=group):
                self.docker_log.unlink(missing_ok=True)
                arguments = ["bash", str(self.scripts / BINARY_RECIPE.name)]
                if group != "all":
                    arguments.extend(["--group", group])
                arguments.append("0.27.0")
                result = subprocess.run(
                    arguments,
                    cwd=self.root,
                    env={
                        **self.env,
                        "RELEASE_CARGO_HOME": str(self.root / ".cargo-home"),
                        "RELEASE_TARGET_DIR": str(self.root / "target"),
                        "RELEASE_SOURCE_SHA": "1" * 40,
                    },
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                calls = [
                    json.loads(line) for line in self.docker_log.read_text().splitlines()
                ]
                self.assertEqual(["build", "run"], [call[0] for call in calls])
                run = calls[1]
                self.assertIn(f"{self.root}:/workspace", run)
                self.assertIn(f"{self.root / '.cargo-home'}:/workspace/.cargo-home", run)
                self.assertIn(f"{self.root / 'target'}:/workspace/target", run)
                self.assertIn("CARGO_HOME=/workspace/.cargo-home", run)
                self.assertIn("CARGO_TARGET_DIR=/workspace/target", run)
                self.assertIn("GIT_CEILING_DIRECTORIES=/workspace", run)
                self.assertIn(f"RELEASE_SOURCE_COMMIT={'1' * 40}", run)
                self.assertEqual(
                    [
                        "/workspace/release/scripts/build-release-binaries.sh",
                        "--group",
                        group,
                        "0.27.0",
                    ],
                    run[-4:],
                )
                if group == "all":
                    self.assertFalse((self.root / "dist/RELEASE_BINARY_SHARD").exists())
                else:
                    self.assertIn(
                        f"group={group}\n",
                        (self.root / "dist/RELEASE_BINARY_SHARD").read_text(),
                    )

    def test_nightly_builder_dispatches_every_linux_group_with_full_identity(
        self,
    ) -> None:
        version = "0.38.0"
        source_sha = "1" * 40
        nightly_tag = f"v{version}-nightly.20261002.{source_sha}"
        for group in ("core", "breg", "casework", "scheduling", "messaging"):
            with self.subTest(group=group):
                self.docker_log.unlink(missing_ok=True)
                result = subprocess.run(
                    [
                        "bash",
                        str(self.scripts / BINARY_RECIPE.name),
                        "--nightly-tag",
                        nightly_tag,
                        "--group",
                        group,
                        version,
                    ],
                    cwd=self.root,
                    env={
                        **self.env,
                        "RELEASE_CARGO_HOME": str(self.root / f".nightly-cargo-{group}"),
                        "RELEASE_TARGET_DIR": str(self.root / f"nightly-target-{group}"),
                        "RELEASE_SOURCE_SHA": source_sha,
                    },
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(0, result.returncode, result.stderr)
                run = [
                    json.loads(line)
                    for line in self.docker_log.read_text().splitlines()
                ][1]
                self.assertIn(f"REGISTRY_NIGHTLY_TAG={nightly_tag}", run)
                self.assertFalse(
                    any(arg.startswith("REGISTRY_RELEASE_TAG=") for arg in run)
                )
                self.assertEqual(
                    [
                        "/workspace/release/scripts/build-release-binaries.sh",
                        "--nightly-tag",
                        nightly_tag,
                        "--group",
                        group,
                        version,
                    ],
                    run[-6:],
                )
                metadata = (self.root / "dist/RELEASE_BINARY_SHARD").read_text()
                self.assertTrue(
                    metadata.startswith("registry-stack.release-binary-shard.v2\n")
                )
                self.assertIn(f"nightly_tag={nightly_tag}\n", metadata)
                self.assertTrue(
                    all(
                        nightly_tag in path.name
                        for path in (self.root / "dist/bin").iterdir()
                        if path.name != "SHA256SUMS"
                    )
                )

    def test_pre_breg_empty_producer_merges_with_the_core_shard(self) -> None:
        source_sha = "1" * 40
        shard_root = self.root / "downloaded"
        for group in ("core", "breg"):
            result = subprocess.run(
                [
                    "bash",
                    str(self.scripts / BINARY_RECIPE.name),
                    "--group",
                    group,
                    "0.25.0",
                ],
                cwd=self.root,
                env={
                    **self.env,
                    "RELEASE_CARGO_HOME": str(self.root / f".cargo-home-{group}"),
                    "RELEASE_TARGET_DIR": str(self.root / f"target-{group}"),
                    "RELEASE_SOURCE_SHA": source_sha,
                },
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            destination = shard_root / group
            destination.mkdir(parents=True)
            shutil.copytree(self.root / "dist/bin", destination / "bin")
            for marker in ("RELEASE_BINARY_SHARD", "RELEASE_BUILDER_IMAGE"):
                shutil.copy2(self.root / "dist" / marker, destination / marker)
        self.assertEqual(
            "", (shard_root / "breg/bin/SHA256SUMS").read_text(encoding="utf-8")
        )
        # Historical recovery retains the bytes produced by the old builder.
        sums = shard_root / "core/bin/SHA256SUMS"
        lines = sums.read_text().splitlines(keepends=True)
        for binary in ("mint", "relay", "relayctl"):
            legacy_bin = shard_root / "core/bin" / f"{binary}-v0.25.0-linux-amd64"
            legacy_bin.write_bytes(f"historical {binary} fixture\n".encode())
            legacy_bin.chmod(0o755)
            line = f"{hashlib.sha256(legacy_bin.read_bytes()).hexdigest()}  {legacy_bin.name}\n"
            if binary == "mint":
                lines.insert(3, line)
            else:
                lines.append(line)
        sums.write_text("".join(lines))
        output = self.root / "merged"
        result = subprocess.run(
            [
                str(self.scripts / "merge-release-binary-shards.py"),
                "--version",
                "0.25.0",
                "--source-sha",
                source_sha,
                "--core",
                str(shard_root / "core"),
                "--breg",
                str(shard_root / "breg"),
                "--output",
                str(output),
                "--builder-image",
                "rust:1.95-trixie@sha256:"
                "f49565f188ee00bc2a18dd418183f2c5f23ef7d6e691890517ed341a598f67c3",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(any(path.name.startswith("breg-") for path in (output / "bin").iterdir()))

    def test_merged_groups_are_byte_mode_and_inventory_equivalent_to_all(self) -> None:
        groups_with_messaging = ("core", "breg", "casework", "scheduling", "messaging")
        for version, groups in (("0.39.0", groups_with_messaging),):
            with self.subTest(version=version):
                self.assert_merged_groups_equivalent_to_all(version, groups)
        self.assertTrue(
            (self.root / "merge-0.39.0/merged-groups/image-bin/messaging").is_file()
        )

    def test_v0_44_coordinator_binaries_do_not_stage_held_image_inputs(self) -> None:
        result, _ = self.run_payload(version="0.44.0", group="core")
        self.assertEqual(0, result.returncode, result.stderr)
        binaries, images = self.staged()
        self.assertIn("coordinator-v0.44.0-linux-amd64", binaries)
        self.assertNotIn("coordinator", images)
        self.assertNotIn("coordinatorctl", images)
        self.assert_merged_groups_equivalent_to_all(
            "0.44.0", ("core", "breg", "casework", "scheduling", "messaging")
        )
        merged = self.root / "merge-0.44.0/merged-groups"
        sums = (merged / "bin/SHA256SUMS").read_text()
        for binary in ("coordinator", "coordinatorctl"):
            self.assertIn(f"{binary}-v0.44.0-linux-amd64", sums)
            self.assertFalse((merged / "image-bin" / binary).exists())

    def test_v0_42_merged_groups_stage_coordinator_in_the_core_shard(self) -> None:
        self.move_copied_coordinator_first_release((0, 42, 0))
        self.assert_merged_groups_equivalent_to_all(
            "0.42.0", ("core", "breg", "casework", "scheduling", "messaging")
        )
        merged = self.root / "merge-0.42.0/merged-groups"
        sums = (merged / "bin/SHA256SUMS").read_text()
        self.assertIn("coordinator-v0.42.0-linux-amd64", sums)
        self.assertIn("coordinatorctl-v0.42.0-linux-amd64", sums)
        self.assertEqual(
            ["registry-render", "coordinator", "coordinatorctl"],
            [
                line.split("  ", 1)[1]
                for line in (merged / "image-bin/SHA256SUMS").read_text().splitlines()
            ][-3:],
        )

    def test_v0_36_merged_groups_with_operator_tools_are_equivalent_to_all(
        self,
    ) -> None:
        self.assert_merged_groups_equivalent_to_all(
            "0.39.0", ("core", "breg", "casework", "scheduling", "messaging")
        )
        merged = self.root / "merge-0.39.0/merged-groups"
        self.assertIn(
            "schedulingctl-v0.39.0-linux-amd64",
            (merged / "bin/SHA256SUMS").read_text(),
        )
        self.assertEqual(
            [
                "RELEASE_BUILDER_IMAGE",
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
                "evidence-oid4vci",
                "registry-render",
            ],
            [
                line.split("  ", 1)[1]
                for line in (merged / "image-bin/SHA256SUMS").read_text().splitlines()
            ],
        )

    def assert_merged_groups_equivalent_to_all(
        self, version: str, groups: tuple[str, ...]
    ) -> None:
        source_sha = "1" * 40
        work = self.root / f"merge-{version}"

        def build(group: str) -> subprocess.CompletedProcess[str]:
            arguments = ["bash", str(self.scripts / BINARY_RECIPE.name)]
            if group != "all":
                arguments.extend(["--group", group])
            arguments.append(version)
            return subprocess.run(
                arguments,
                cwd=self.root,
                env={
                    **self.env,
                    "RELEASE_CARGO_HOME": str(work / f"cargo-{group}"),
                    "RELEASE_TARGET_DIR": str(work / f"target-{group}"),
                    "RELEASE_SOURCE_SHA": source_sha,
                },
                capture_output=True,
                text=True,
                check=False,
            )

        result = build("all")
        self.assertEqual(result.returncode, 0, result.stderr)
        expected = work / "expected"
        shutil.copytree(self.root / "dist/bin", expected / "bin")
        shutil.copytree(self.root / "dist/image-bin", expected / "image-bin")

        shards = work / "shards"
        for group in groups:
            result = build(group)
            self.assertEqual(result.returncode, 0, result.stderr)
            destination = shards / group
            destination.mkdir(parents=True)
            shutil.copytree(self.root / "dist/bin", destination / "bin")
            for marker in ("RELEASE_BINARY_SHARD", "RELEASE_BUILDER_IMAGE"):
                shutil.copy2(self.root / "dist" / marker, destination / marker)

        output = work / "merged-groups"
        shard_arguments = [
            argument
            for group in groups
            for argument in (f"--{group}", str(shards / group))
        ]
        result = subprocess.run(
            [
                str(self.scripts / "merge-release-binary-shards.py"),
                "--version",
                version,
                "--source-sha",
                source_sha,
                *shard_arguments,
                "--output",
                str(output),
                "--builder-image",
                "rust:1.95-trixie@sha256:"
                "f49565f188ee00bc2a18dd418183f2c5f23ef7d6e691890517ed341a598f67c3",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        expected_paths = sorted(
            path.relative_to(expected) for path in expected.rglob("*") if path.is_file()
        )
        actual_paths = sorted(
            path.relative_to(output) for path in output.rglob("*") if path.is_file()
        )
        self.assertEqual(expected_paths, actual_paths)
        for relative in expected_paths:
            with self.subTest(path=str(relative)):
                expected_path = expected / relative
                actual_path = output / relative
                self.assertEqual(expected_path.read_bytes(), actual_path.read_bytes())
                self.assertEqual(
                    stat.S_IMODE(expected_path.stat().st_mode),
                    stat.S_IMODE(actual_path.stat().st_mode),
                )

    def test_identical_recipe_and_lock_update_keep_compiler_paths(self) -> None:
        first = self.successful_paths()
        self.assertEqual(first, self.successful_paths())
        (self.root / "Cargo.lock").write_text("# another release's lockfile\n")
        self.assertEqual(first, self.successful_paths(version="0.28.0"))
        for variable in (
            "TARGET_CC",
            "CC_x86_64_unknown_linux_gnu",
            "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER",
        ):
            self.assertEqual(first[variable], first["HOST_CC"])
        for variable in ("TARGET_CXX", "CXX_x86_64_unknown_linux_gnu"):
            self.assertEqual(first[variable], first["HOST_CXX"])

    def test_changed_compiler_recipe_and_floor_change_compiler_paths(self) -> None:
        first = self.successful_paths()
        for relative in (
            "rust-toolchain.toml",
            "release/scripts/build-release-binaries.sh",
            "release/docker/Dockerfile.builder",
            "release/requirements/ziglang-0.12.1.txt",
            "release/scripts/zig-glibc-compiler",
            "release/scripts/zig-glibc-toolchain.sh",
            "release/glibc-floor.env",
        ):
            with self.subTest(input=relative):
                path = self.root / relative
                original = path.read_text()
                path.write_text(original + "\n# changed compiler input\n")
                try:
                    self.assertNotEqual(
                        first["HOST_CC"], self.successful_paths()["HOST_CC"]
                    )
                finally:
                    path.write_text(original)
        floor = self.root / "release/glibc-floor.env"
        floor.write_text("REGISTRY_GLIBC_FLOOR=2.36\n")
        changed = self.successful_paths()
        self.assertNotEqual(first["HOST_CC"], changed["HOST_CC"])
        self.assertEqual(changed["REGISTRY_ZIG_TARGET"], "x86_64-linux-gnu.2.36")
        arm = self.successful_paths(env={**self.env, "FIXTURE_MACHINE": "aarch64"})
        self.assertNotEqual(changed["HOST_CC"], arm["HOST_CC"])

    def test_occupied_directory_and_symlink_fail_without_cleanup_or_build(self) -> None:
        wrapper = Path(self.successful_paths()["HOST_CC"]).parent
        for symlink in (False, True):
            with self.subTest(symlink=symlink):
                if symlink:
                    wrapper.symlink_to(self.root, target_is_directory=True)
                else:
                    wrapper.mkdir()
                    (wrapper / "sentinel").write_text("keep")
                try:
                    result, calls = self.run_payload()
                    self.assertEqual(result.returncode, 2, result.stderr)
                    self.assertIn(
                        "cannot create canonical compiler directory", result.stderr
                    )
                    self.assertEqual(calls, [])
                    self.assertTrue(wrapper.exists())
                    if symlink:
                        self.assertEqual(wrapper.readlink(), self.root)
                    else:
                        self.assertEqual((wrapper / "sentinel").read_text(), "keep")
                finally:
                    if symlink:
                        wrapper.unlink()
                    else:
                        shutil.rmtree(wrapper)

    def test_failed_cargo_still_cleans_owned_directory(self) -> None:
        result, calls = self.run_payload(env={**self.env, "FAIL_CARGO": "1"})
        self.assertEqual(result.returncode, 7, result.stderr)
        self.assertEqual(len(calls), 1)
        self.assertFalse(Path(calls[0]["env"]["HOST_CC"]).parent.exists())


class SourceCheckoutIndependenceTest(unittest.TestCase):
    """A release binary must be a function of the source, not of the checkout.

    Several vendored build scripts run ``git rev-parse HEAD`` and bake the
    answer into the crate they build. The canonical builder mounts the
    repository at ``/workspace`` with ``CARGO_HOME`` inside it, so unless
    repository discovery stops at that mount point those build scripts resolve
    this repository: every commit then produces different release bytes, and an
    image fingerprint recorded in one commit can never match the candidate
    built from the next one.
    """

    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.addCleanup(self.temporary.cleanup)
        self.scripts = self.root / "release/scripts"
        self.scripts.mkdir(parents=True)
        shutil.copy2(BINARY_RECIPE, self.scripts / BINARY_RECIPE.name)
        shutil.copy2(ROOT / "release/scripts/release_roster.py", self.scripts)
        self.recipe = (self.scripts / BINARY_RECIPE.name).read_text(encoding="utf-8")

    def staged(self, name: str, content: bytes) -> Path:
        path = self.root / name
        path.write_bytes(content)
        return path

    def run_check(
        self,
        *binaries: Path,
        commit: str | None,
        nightly_tag: str | None = None,
    ) -> subprocess.CompletedProcess[str]:
        # Load the recipe's definitions, stopping before Docker's outer entry
        # point, and call the staged-payload check the way build_payload does.
        definitions = self.recipe.split("\n# The outer invocation prepares", 1)[0]
        probe = self.scripts / "probe-source-commit.sh"
        arguments = " ".join(shlex.quote(str(path)) for path in binaries)
        probe.write_text(f"{definitions}\ncheck_source_commit_absent {arguments}\n")
        environment = {name: value for name, value in os.environ.items()}
        environment.pop("RELEASE_SOURCE_COMMIT", None)
        environment.pop("REGISTRY_NIGHTLY_TAG", None)
        environment.pop("REGISTRY_RELEASE_TAG", None)
        if commit is not None:
            environment["RELEASE_SOURCE_COMMIT"] = commit
        invocation = ["bash", str(probe)]
        if nightly_tag is not None:
            environment["REGISTRY_NIGHTLY_TAG"] = nightly_tag
            invocation.extend(["--nightly-tag", nightly_tag])
        invocation.append("0.33.0")
        return subprocess.run(
            invocation,
            cwd=self.root,
            env=environment,
            capture_output=True,
            text=True,
            check=False,
        )

    def test_clean_payload_passes_and_names_the_commit_it_was_checked_against(
        self,
    ) -> None:
        commit = "4" * 40
        result = self.run_check(
            self.staged("breg", b"\x7fELF fixture payload\n"), commit=commit
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(
            f"no staged binary embeds the source commit {commit}", result.stdout
        )

    def test_embedded_commit_fails_the_build_and_names_only_the_binary(self) -> None:
        commit = "4" * 40
        clean = self.staged("relay", b"\x7fELF fixture payload\n")
        tainted = self.staged(
            "breg", b"\x7fELF " + commit.encode("ascii") + b" payload\n"
        )
        result = self.run_check(clean, tainted, commit=commit)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn(f"{tainted} embeds the source commit {commit}", result.stderr)
        self.assertNotIn(f"{clean} embeds", result.stderr)
        self.assertIn("source commit check failed for 1 of 2 binaries", result.stderr)

    def test_validated_nightly_identity_may_embed_its_full_source_commit(self) -> None:
        commit = "4" * 40
        nightly_tag = f"v0.33.0-nightly.20261002.{commit}"
        binary = self.staged(
            "breg",
            b"\x7fELF registry-stack " + nightly_tag.encode("ascii") + b" payload\n",
        )
        result = self.run_check(
            binary,
            commit=commit,
            nightly_tag=nightly_tag,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(
            f"nightly tag {nightly_tag} intentionally embeds source commit {commit}",
            result.stdout,
        )

    def test_unknown_commit_reports_that_the_payload_was_not_checked(self) -> None:
        result = self.run_check(
            self.staged("breg", b"\x7fELF fixture payload\n"), commit=None
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(
            "source commit unknown, so staged binaries were not checked", result.stderr
        )

    def test_canonical_container_contract_requires_the_discovery_ceiling(self) -> None:
        # The outer invocation sets the ceiling; this holds the inner half, so
        # a payload can never be built in a container that left it out.
        guard = self.recipe.split(
            'if [[ "${RELEASE_BUILDER_READY:-0}" -eq 1 ]]; then', 1
        )[1].split("build_payload", 1)[0]
        self.assertIn('"${GIT_CEILING_DIRECTORIES:-}" != "/workspace"', guard)


class StagedVersionCheckTest(unittest.TestCase):
    """A staged binary that reports the wrong version names itself and both values."""

    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.addCleanup(self.temporary.cleanup)
        self.scripts = self.root / "release/scripts"
        self.scripts.mkdir(parents=True)
        shutil.copy2(BINARY_RECIPE, self.scripts / BINARY_RECIPE.name)
        shutil.copy2(ROOT / "release/scripts/release_roster.py", self.scripts)
        self.recipe = (self.scripts / BINARY_RECIPE.name).read_text(encoding="utf-8")

    def run_check(self, reported: str, expected: str) -> subprocess.CompletedProcess[str]:
        executable = self.root / "rstack-v0.44.0-linux-amd64"
        executable.write_text(f"#!/bin/sh\nprintf '%s\\n' {shlex.quote(reported)}\n")
        executable.chmod(0o755)
        # Load the recipe's definitions, stopping before Docker's outer entry
        # point, and call the version check the way build_payload does.
        definitions = self.recipe.split("\n# The outer invocation prepares", 1)[0]
        probe = self.scripts / "probe-version.sh"
        probe.write_text(
            f"{definitions}\n"
            f"check_version {shlex.quote(str(executable))} {shlex.quote(expected)}\n"
        )
        return subprocess.run(
            ["bash", str(probe), "0.44.0"],
            cwd=self.root,
            capture_output=True,
            text=True,
            check=False,
        )

    def test_matching_version_passes(self) -> None:
        result = self.run_check("rstack 0.44.0", "rstack 0.44.0")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual("", result.stderr)

    def test_wrong_version_names_the_binary_and_both_values(self) -> None:
        result = self.run_check("rstack 0.44.0", "rstack 0.44.0-nightly.20261024")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(
            'rstack-v0.44.0-linux-amd64 reports "rstack 0.44.0"; '
            'the release identity expects "rstack 0.44.0-nightly.20261024"\n',
            result.stderr,
        )


if __name__ == "__main__":
    unittest.main()
