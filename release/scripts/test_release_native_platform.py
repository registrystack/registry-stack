#!/usr/bin/env python3
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import stat
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
BUILDER = ROOT / "release/scripts/build-release-native-platform.sh"
MERGER = ROOT / "release/scripts/merge-release-native-platform-shards.py"
SPEC = importlib.util.spec_from_file_location("merge_release_native_shards", MERGER)
assert SPEC and SPEC.loader
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)

VERSION = "0.31.0"
ARCHIVE_VERSION = "0.33.0"
OPERATOR_TOOL_VERSION = "0.36.0"
# A hypothetical earlier boundary tests that the native inclusion path reads
# the shared release roster rather than hard-coding the first release.
HYPOTHETICAL_BREG_SERVICES_FIRST_RELEASE = (0, 37, 0)
SOURCE_SHA = subprocess.run(
    ["git", "rev-parse", "HEAD"],
    cwd=ROOT,
    check=True,
    capture_output=True,
    text=True,
).stdout.strip()
TARGET = "aarch64-apple-darwin"
CORE_ARGS = [
    "build",
    "--release",
    "--locked",
    "-p",
    "registry-evidence",
    "-p",
    "registry-evidencectl",
    "-p",
    "registry-evidence-oid4vci",
    "--target",
    TARGET,
]
BREG_ARGS = [
    "build",
    "--release",
    "--locked",
    "-p",
    "registry-breg",
    "--bin",
    "breg",
    "--features",
    "runtime",
    "--target",
    TARGET,
]
BREGCTL_ARGS = [
    "build",
    "--release",
    "--locked",
    "-p",
    "registry-bregctl",
    "--target",
    TARGET,
]
BREG_MCP_ARGS = [
    "build",
    "--release",
    "--locked",
    "-p",
    "registry-breg-mcp",
    "--bin",
    "breg-mcp",
    "--target",
    TARGET,
]
BREG_REVIEW_ARGS = [
    "build",
    "--release",
    "--locked",
    "-p",
    "registry-breg-review",
    "--bin",
    "breg-review",
    "--target",
    TARGET,
]
CASEWORK_RUNTIME_ARGS = [
    "build",
    "--release",
    "--locked",
    "-p",
    "registry-casework",
    "--bin",
    "casework",
    "--target",
    TARGET,
]
CASEWORKCTL_ARGS = [
    "build",
    "--release",
    "--locked",
    "-p",
    "registry-caseworkctl",
    "--bin",
    "caseworkctl",
    "--target",
    TARGET,
]
SCHEDULINGCTL_ARGS = [
    "build",
    "--release",
    "--locked",
    "-p",
    "registry-schedulingctl",
    "--bin",
    "schedulingctl",
    "--target",
    TARGET,
]


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class ReleaseNativePlatformTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.fake_cargo = self.root / "fake-cargo"
        self.fake_cargo.write_text(
            """#!/usr/bin/env python3
import json
import os
import sys
from pathlib import Path

args = sys.argv[1:]
version = os.environ["FAKE_VERSION"]
release_tag = os.environ.get("REGISTRY_RELEASE_TAG")
nightly_tag = os.environ.get("REGISTRY_NIGHTLY_TAG")
if nightly_tag:
    expected_prefix = f"v{version}-nightly."
    if release_tag or not nightly_tag.startswith(expected_prefix):
        raise SystemExit(43)
elif release_tag != f"v{version}":
    raise SystemExit(43)
major, minor, patch = (int(part) for part in version.split("."))
archive_release = major > 0 or minor >= 33
if archive_release and os.environ.get("AWS_LC_FIPS_SYS_STATIC") != "0":
    raise SystemExit(44)
if archive_release and os.environ.get("MACOSX_DEPLOYMENT_TARGET") != "11.0":
    raise SystemExit(46)
if not archive_release and os.environ.get("AWS_LC_FIPS_SYS_STATIC") != "1":
    raise SystemExit(45)
identity_version = nightly_tag.removeprefix("v") if nightly_tag else version
binary_version = os.environ.get("FAKE_BINARY_VERSION", identity_version)
log = Path(os.environ["FAKE_CARGO_LOG"])
calls = []
if log.exists():
    calls = [json.loads(line) for line in log.read_text().splitlines()]
with log.open("a") as handle:
    handle.write(json.dumps(args) + "\\n")
if os.environ.get("FAKE_CARGO_FAIL_CALL") == str(len(calls) + 1):
    raise SystemExit(42)
target = args[args.index("--target") + 1]
target_dir = args[args.index("--target-dir") + 1] if "--target-dir" in args else os.environ["CARGO_TARGET_DIR"]
output = Path(target_dir) / target / "release"
output.mkdir(parents=True, exist_ok=True)
if archive_release:
    # The two lockfiles can produce different libraries with the same install name.
    workspace = "flow" if "--manifest-path" in args else "root"
    build_dir = Path(os.environ.get("CARGO_BUILD_BUILD_DIR", target_dir)) / target / "release"
    artifacts = build_dir / f"build/aws-lc-fips-sys-{workspace}/out/build/artifacts"
    artifacts.mkdir(parents=True, exist_ok=True)
    (artifacts / "libaws_lc_fips_0_14_2_crypto.dylib").write_text(workspace)
packages = [args[index + 1] for index, value in enumerate(args) if value == "-p"]
binaries = {
    "registry-relayctl": "relayctl",
    "registry-evidence": "evidence",
    "registry-evidencectl": "evidencectl",
    "registry-evidence-oid4vci": "evidence-oid4vci",
    "registry-breg": "breg",
    "registry-bregctl": "bregctl",
    "registry-breg-mcp": "breg-mcp",
    "registry-breg-review": "breg-review",
    "registry-mcp": "registry-mcp",
    "registry-confirmation": "confirmation",
    "registry-casework": "casework",
    "registry-caseworkctl": "caseworkctl",
    "registry-schedulingctl": "schedulingctl",
    "registry-language-server": "registry-language-server",
}
for package in packages:
    name = args[args.index("--bin") + 1] if "--bin" in args else binaries[package]
    reported_version = version if name == "registry-language-server" else binary_version
    suffix = " (typst " + os.environ["FAKE_TYPST_PIN"] + ")" if name in ("registry-render", "registry-document-generation") else ""
    body = f'''#!/usr/bin/env bash
if [[ "${{1:-}}" == --version ]]; then
  printf '%s\\n' "{name}" >>"$FAKE_BINARY_SMOKE_LOG"
  printf '%s\\n' "{name} {reported_version}{suffix}"
fi
'''
    path = output / name
    path.write_text(body)
    path.chmod(0o755)
""",
            encoding="utf-8",
        )
        self.fake_cargo.chmod(0o755)
        self.fake_otool = self.root / "otool"
        self.fake_otool.write_text(
            """#!/usr/bin/env python3
import os
import sys
from pathlib import Path

path = Path(sys.argv[-1])
if sys.argv[1] == "-l":
    print("Load command 0")
    print("      cmd LC_BUILD_VERSION")
    print("  cmdsize 32")
    print(" platform 1")
    print("    minos 11.0")
    print("      sdk 26.5")
    raise SystemExit(0)
print(f"{path}:")
state = path.with_name(path.name + ".fips-load")
if path.suffix == ".dylib":
    print(
        f"\t@rpath/{path.name} "
        "(compatibility version 0.0.0, current version 0.0.0)"
    )
elif state.exists():
    print(
        f"\t{state.read_text().strip()} "
        "(compatibility version 0.0.0, current version 0.0.0)"
    )
elif any(
    path.name == binary or path.name.startswith(binary + "-v")
    for binary in os.environ.get("FAKE_OTOOL_FIPS_BINARIES", "").split(",")
    if binary
):
    print(
        "\t@rpath/libaws_lc_fips_0_14_2_crypto.dylib "
        "(compatibility version 0.0.0, current version 0.0.0)"
    )
else:
    print(
        "\t/usr/lib/libSystem.B.dylib "
        "(compatibility version 1.0.0, current version 1356.0.0)"
        )
""",
            encoding="utf-8",
        )
        self.fake_otool.chmod(0o755)
        self.fake_install_name_tool = self.root / "install_name_tool"
        self.fake_install_name_tool.write_text(
            """#!/usr/bin/env python3
import sys
from pathlib import Path

if sys.argv[1] != "-change":
    raise SystemExit(2)
old, new, filename = sys.argv[2:]
path = Path(filename)
if path.suffix != ".dylib":
    path.with_name(path.name + ".fips-load").write_text(new + "\\n")
""",
            encoding="utf-8",
        )
        self.fake_install_name_tool.chmod(0o755)
        self.fake_codesign = self.root / "codesign"
        self.fake_codesign.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        self.fake_codesign.chmod(0o755)

    def roster_shim(
        self, stem: str, first_releases: dict[str, tuple[int, int, int]]
    ) -> Path:
        """Run the real roster with fixture gates and pass through other commands."""
        shim_dir = self.root / f"{stem}-roster-shim"
        shim_dir.mkdir()
        shim = shim_dir / "python3"
        shim.write_text(
            f"""#!{sys.executable}
import importlib.util
import os
import sys

args = sys.argv[1:]
if (
    len(args) >= 2
    and args[0].endswith("/release_roster.py")
):
    spec = importlib.util.spec_from_file_location("release_roster", args[0])
    roster = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(roster)
    for constant, first_release in {first_releases!r}.items():
        setattr(roster, constant, first_release)
    sys.exit(roster.main(args[1:]))
os.execv({sys.executable!r}, [{sys.executable!r}, *args])
""",
            encoding="utf-8",
        )
        shim.chmod(0o755)
        return shim_dir

    def build(
        self,
        group: str,
        *,
        version: str = VERSION,
        purpose: str = "review_only",
        name: str | None = None,
        fail_call: int | None = None,
        binary_version: str | None = None,
        include_casework: bool = False,
        fips_shared: bool = False,
        missing_fips_binary: str | None = None,
        nightly_tag: str | None = None,
        breg_services_first_release: tuple[int, int, int] | None = None,
        session_first_release: tuple[int, int, int] | None = None,
        exclude_discovery: bool = False,
    ) -> tuple[subprocess.CompletedProcess[str], Path, list[list[str]]]:
        stem = name or group
        output = self.root / stem
        log = self.root / f"{stem}.jsonl"
        target = self.root / f"{stem}-target"
        environment = os.environ.copy()
        environment.update(
            {
                "CARGO": str(self.fake_cargo),
                "CARGO_TARGET_DIR": str(target),
                "CARGO_BUILD_BUILD_DIR": str(target),
                "FAKE_CARGO_LOG": str(log),
                "FAKE_BINARY_SMOKE_LOG": str(self.root / f"{stem}-smoke.log"),
                "FAKE_VERSION": version,
                "FAKE_TYPST_PIN": re.search(r'pub const TYPST_PIN: &str = "([^"]+)"', (ROOT / "crates/registry-document-generation/src/lib.rs").read_text()).group(1),
                "PATH": f"{self.root}{os.pathsep}{environment['PATH']}",
            }
        )
        if fail_call is not None:
            environment["FAKE_CARGO_FAIL_CALL"] = str(fail_call)
        if binary_version is not None:
            environment["FAKE_BINARY_VERSION"] = binary_version
        first_releases = {
            name: value for name, value in (
                ("BREG_SERVICES_FIRST_RELEASE", breg_services_first_release),
                ("SESSION_FIRST_RELEASE", session_first_release),
            ) if value is not None
        }
        if first_releases:
            shim_dir = self.roster_shim(stem, first_releases)
            environment["PATH"] = f"{shim_dir}{os.pathsep}{environment['PATH']}"
        parsed = tuple(int(part) for part in version.split("."))
        if fips_shared or parsed >= (0, 33, 0):
            fips_binaries = [
                "evidence",
                "evidencectl",
                "evidence-oid4vci",
                "breg",
                "bregctl",
                "breg-mcp",
                "breg-review",
                "registry-mcp",
                "confirmation",
                "casework",
                "caseworkctl",
                "booking",
                "bookingctl",
                "notifications",
                "notificationsctl",
                "registry-document-generation",
                "scheduling",
                "schedulingctl",
                "messaging",
                "messagingctl",
                "discoveryctl",
                "registry-render",
                "coordinator",
                "coordinatorctl",
                "registry-session",
                "adapter",
                "adapterctl",
                "documents",
                "documentsctl",
                "evidence-oid4vp",
                "flow-host",
                "flow-runtime",
            ]
            if parsed >= (0, 63, 0):
                fips_binaries.append("registry-language-server")
            if missing_fips_binary is not None:
                fips_binaries.remove(missing_fips_binary)
            environment["FAKE_OTOOL_FIPS_BINARIES"] = ",".join(fips_binaries)
        result = subprocess.run(
            [
                "bash",
                str(BUILDER),
                *(["--include-casework"] if include_casework else []),
                *(["--nightly-tag", nightly_tag] if nightly_tag else []),
                *(
                    ["--exclude-unit", "discovery"]
                    if exclude_discovery
                    else []
                ),
                "--group",
                group,
                "--purpose",
                purpose,
                "--source-sha",
                SOURCE_SHA,
                "--version",
                version,
                "--output",
                str(output),
            ],
            env=environment,
            text=True,
            capture_output=True,
            check=False,
        )
        calls = []
        if log.exists():
            calls = [json.loads(line) for line in log.read_text().splitlines()]
        return result, output, calls

    def retained_builder_roster(
        self, version: str, *groups: str, nightly_tag: str | None = None
    ) -> list[str]:
        rosters = MODULE.rosters(version, nightly_tag)
        return [
            asset
            for group in groups
            for asset in rosters[group]
            if not asset.startswith("relayctl-")
        ]

    def add_historical_relay_fixture(
        self, core: Path, version: str, nightly_tag: str | None = None
    ) -> str:
        roster = MODULE.rosters(version, nightly_tag)["core"]
        relayctl = next(name for name in roster if name.startswith("relayctl-"))
        path = core / "platform" / relayctl
        path.write_bytes(f"immutable historical {relayctl} fixture\n".encode())
        path.chmod(0o644 if relayctl.endswith(".tar.gz") else 0o755)
        (core / "SHA256SUMS").write_text(
            "".join(f"{digest(core / 'platform' / name)}  {name}\n" for name in roster)
        )
        return relayctl

    def test_v0_46_0_core_bundles_the_adapter_binaries(self):
        result, output, calls = self.build("core", version="0.46.0")
        self.assertEqual(0, result.returncode, result.stderr)
        for crate, binary in (
            ("registry-adapter", "adapter"),
            ("registry-adapterctl", "adapterctl"),
        ):
            self.assertIn(
                ["build", "--release", "--locked", "-p", crate, "--bin", binary, "--target", TARGET],
                calls,
            )
            self.assertTrue((output / "platform" / f"{binary}-v0.46.0-macos-arm64.tar.gz").is_file(), binary)
        self.assertEqual(
            MODULE.rosters("0.46.0")["core"],
            [line.split("  ", 1)[1] for line in (output / "SHA256SUMS").read_text().splitlines()],
        )

    def test_v0_46_1_core_bundles_and_launches_the_language_server(self):
        result, output, calls = self.build("core", version="0.46.1")
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn(
            [
                "build",
                "--release",
                "--locked",
                "-p",
                "registry-language-server",
                "--bin",
                "registry-language-server",
                "--target",
                TARGET,
            ],
            calls,
        )
        archive = (
            output
            / "platform/registry-language-server-v0.46.1-macos-arm64.tar.gz"
        )
        self.assertTrue(archive.is_file())
        with tarfile.open(archive, "r:gz") as package:
            self.assertEqual(
                [
                    "registry-language-server-v0.46.1-macos-arm64",
                    "THIRD_PARTY_NOTICES",
                ],
                package.getnames(),
            )
        self.assertIn(
            "registry-language-server-v0.46.1-macos-arm64.tar.gz",
            MODULE.rosters("0.46.1")["core"],
        )

    def test_language_server_includes_the_compiler_runtime(self) -> None:
        result, output, _ = self.build("language-server", version="0.63.0")
        self.assertEqual(0, result.returncode, result.stderr)
        name = "registry-language-server-v0.63.0-macos-arm64"
        with tarfile.open(output / "platform" / f"{name}.tar.gz", "r:gz") as package:
            self.assertCountEqual(
                [name, "THIRD_PARTY_NOTICES", "libaws_lc_fips_0_14_2_crypto.dylib"],
                package.getnames(),
            )

    def test_language_server_requires_the_compiler_runtime(self) -> None:
        result, output, _ = self.build(
            "language-server",
            version="0.63.0",
            missing_fips_binary="registry-language-server",
        )
        self.assertNotEqual(0, result.returncode)
        self.assertIn("macOS consumer has no AWS-LC FIPS dylib", result.stderr)
        self.assertFalse(output.exists())

    def test_documented_bundle_check_keeps_earlier_failures(self) -> None:
        guide = (ROOT / "release/VERIFY.md").read_text(encoding="utf-8")
        section = guide.split("## Verify macOS native bundles", 1)[1]
        check = section.split("```", 2)[1].partition("\n")[2]

        def verify(tag: str, binary: str, with_library: bool) -> subprocess.CompletedProcess[str]:
            # The valid rstack archive sorts after the archive under test.
            directory = self.root / f"{binary}-{tag}"
            directory.mkdir(exist_ok=True)
            for name in (binary, "rstack"):
                stem = f"{name}-{tag}-macos-arm64"
                with tarfile.open(directory / f"{stem}.tar.gz", "w:gz") as bundle:
                    for member in (stem, "THIRD_PARTY_NOTICES"):
                        bundle.addfile(tarfile.TarInfo(member))
                    if name == binary and with_library:
                        bundle.addfile(tarfile.TarInfo("libaws_lc_fips_0_14_2_crypto.dylib"))
            return subprocess.run(
                ["bash", "-c", check],
                cwd=directory,
                env={**os.environ, "tag": tag, "LC_ALL": "C"},
                check=False,
                capture_output=True,
                text=True,
            )

        for tag, binary, required in (
            ("v0.62.0", "registry-language-server", False),
            ("v0.63.0", "registry-language-server", True),
            ("v0.64.0", "flow", False),
            ("v0.64.0", "flow-host", True),
            ("v0.64.0", "flow-runtime", True),
        ):
            with self.subTest(tag=tag, binary=binary):
                result = verify(tag, binary, required)
                self.assertEqual(result.returncode, 0, result.stderr)
                rejected = verify(tag, binary, not required)
                self.assertNotEqual(rejected.returncode, 0)
                self.assertIn(f"{binary}-{tag}-macos-arm64.tar.gz", rejected.stderr)

    def test_language_server_group_builds_only_the_standalone_artifact(self):
        result, output, calls = self.build("language-server", version="0.46.1")
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual(
            [
                [
                    "build",
                    "--release",
                    "--locked",
                    "-p",
                    "registry-language-server",
                    "--bin",
                    "registry-language-server",
                    "--target",
                    TARGET,
                ]
            ],
            calls,
        )
        self.assertEqual(
            ["registry-language-server-v0.46.1-macos-arm64.tar.gz"],
            [
                line.split("  ", 1)[1]
                for line in (output / "SHA256SUMS").read_text().splitlines()
            ],
        )

    def test_nightly_language_server_keeps_its_cargo_version(self):
        nightly_tag = f"v0.46.1-nightly.20261112.{SOURCE_SHA}"
        result, output, _ = self.build(
            "core", version="0.46.1", nightly_tag=nightly_tag
        )
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertTrue(
            (
                output
                / f"platform/registry-language-server-{nightly_tag}-macos-arm64.tar.gz"
            ).is_file()
        )

    def test_numbered_candidate_builds_the_full_core_roster_without_nightly(self):
        version = "0.51.0"
        result, output, _ = self.build(
            "core", version=version, purpose="candidate_input"
        )
        self.assertEqual(0, result.returncode, result.stderr)
        MODULE.validate_shard(
            "core",
            output,
            MODULE.rosters(version)["core"],
            purpose="candidate_input",
            version=version,
            source_sha=SOURCE_SHA,
            nightly_tag=None,
        )

    def test_session_numbered_archive_is_built_and_nightly_archive_is_omitted(self):
        version = "0.51.0"
        first_release = (0, 51, 0)
        numbered_tag = f"v{version}"
        nightly_tag = f"{numbered_tag}-nightly.20261201.{SOURCE_SHA}"
        asset = f"registry-session-{numbered_tag}-macos-arm64.tar.gz"
        with mock.patch.object(MODULE.release_roster, "SESSION_FIRST_RELEASE", first_release):
            result, output, _ = self.build(
                "core", name="session-numbered", version=version, session_first_release=first_release,
            )
            self.assertEqual(0, result.returncode, result.stderr)
            self.assertIn(asset, MODULE.rosters(version)["core"])
            with tarfile.open(output / "platform" / asset, "r:gz") as package:
                self.assertEqual(
                    [asset.removesuffix(".tar.gz"), "libaws_lc_fips_0_14_2_crypto.dylib", "THIRD_PARTY_NOTICES"],
                    package.getnames(),
                )
            result, output, calls = self.build(
                "core", name="session-nightly", version=version, nightly_tag=nightly_tag,
                session_first_release=first_release,
            )
            self.assertEqual(0, result.returncode, result.stderr)
            self.assertFalse(any("registry-session" in call for call in calls))
            paths = [path.name for path in (output / "platform").iterdir()]
            self.assertCountEqual(paths, MODULE.rosters(version, nightly_tag)["core"])

    def test_flow_release_profile_matches_the_platform(self):
        platform = tomllib.loads((ROOT / "Cargo.toml").read_text())["profile"]["release"]
        flow = tomllib.loads((ROOT / "crates/registry-flow/Cargo.toml").read_text())
        self.assertEqual(flow.get("profile", {}).get("release"), platform)

    def test_flow_and_language_server_use_libraries_from_separate_workspaces(self):
        tag = f"v0.64.0-nightly.20261229.{SOURCE_SHA}"
        result, output, calls = self.build("core", version="0.64.0", nightly_tag=tag)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertCountEqual(
            [path.name for path in (output / "platform").iterdir()],
            MODULE.rosters("0.64.0", tag)["core"],
        )
        for binary in ("flow", "flow-runtime", "flow-host", "registry-language-server"):
            call, = [args for args in calls if binary in args]
            self.assertIn("--locked", call)
            flow_workspace = binary in ("flow-runtime", "flow-host")
            self.assertEqual("--manifest-path" in call, flow_workspace)
            asset = f"{binary}-{tag}-macos-arm64"
            with tarfile.open(output / "platform" / (asset + ".tar.gz")) as archive:
                libraries = [] if binary == "flow" else ["libaws_lc_fips_0_14_2_crypto.dylib"]
                self.assertEqual(archive.getnames(), [asset, *libraries, "THIRD_PARTY_NOTICES"])
                for library in libraries:
                    self.assertEqual(
                        archive.extractfile(library).read(),
                        b"flow" if flow_workspace else b"root",
                    )

    def test_v0_44_core_bundles_and_launches_every_additional_native_binary(self):
        result, output, calls = self.build("core", version="0.44.0")
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn(
            [
                "build",
                "--release",
                "--locked",
                "-p",
                "registry-rstack",
                "--bin",
                "rstack",
                "--target",
                TARGET,
            ],
            calls,
        )
        in_v0_44 = set(MODULE.release_roster.additional_platform_builds((0, 44, 0)))
        for crate, binary in MODULE.release_roster.ADDITIONAL_PLATFORM_BUILDS:
            if binary == "scheduling" or (crate, binary) not in in_v0_44:
                self.assertNotIn(["build", "--release", "--locked", "-p", crate, "--bin", binary, "--target", TARGET], calls)
                continue
            self.assertIn(["build", "--release", "--locked", "-p", crate, "--bin", binary, "--target", TARGET], calls)
            suffix = "" if binary == "registry-manifest" else ".tar.gz"
            archive = output / "platform" / f"{binary}-v0.44.0-macos-arm64{suffix}"
            self.assertTrue(archive.is_file(), binary)
        expected = MODULE.rosters("0.44.0")["core"]
        self.assertEqual(
            expected,
            [
                line.split("  ", 1)[1]
                for line in (output / "SHA256SUMS").read_text().splitlines()
            ],
        )
        validated = MODULE.validate_shard(
            "core",
            output,
            expected,
            purpose="review_only",
            version="0.44.0",
            source_sha=SOURCE_SHA,
            nightly_tag=None,
        )
        self.assertEqual(expected, list(validated))
        self.assertIn("rstack-v0.44.0-macos-arm64.tar.gz", validated)
        self.assertFalse(
            any(name.startswith("rstack-") for name in MODULE.rosters("0.43.0")["core"])
        )
        for binary in ("rstack", "discovery"):
            archive = output / "platform" / f"{binary}-v0.44.0-macos-arm64.tar.gz"
            with tarfile.open(archive, "r:gz") as package:
                self.assertEqual(
                    [
                        f"{binary}-v0.44.0-macos-arm64",
                        "THIRD_PARTY_NOTICES",
                    ],
                    package.getnames(),
                )
        with tarfile.open(
            output / "platform/evidence-v0.44.0-macos-arm64.tar.gz", "r:gz"
        ) as package:
            self.assertEqual(
                [
                    "evidence-v0.44.0-macos-arm64",
                    "libaws_lc_fips_0_14_2_crypto.dylib",
                    "THIRD_PARTY_NOTICES",
                ],
                package.getnames(),
            )

    def test_booking_shard_stages_the_current_mac_toolset(self):
        result, output, calls = self.build("booking", version="0.63.0")
        self.assertEqual(0, result.returncode, result.stderr)
        expected = {"booking-v0.63.0-macos-arm64.tar.gz", "bookingctl-v0.63.0-macos-arm64.tar.gz"}
        self.assertEqual(expected, set(MODULE.rosters("0.63.0")["booking"]))
        self.assertEqual(expected, {item.name for item in (output / "platform").iterdir()})
        self.assertEqual([call[call.index("--bin") + 1] for call in calls], ["booking", "bookingctl"])

    def test_v0_44_scheduling_shard_contains_both_installer_payloads(self):
        result, output, calls = self.build("scheduling", version="0.44.0")
        self.assertEqual(0, result.returncode, result.stderr)
        for binary in ("scheduling", "schedulingctl"):
            self.assertIn(["build", "--release", "--locked", "-p", f"registry-{binary}", "--bin", binary, "--target", TARGET], calls)
        expected = {f"{binary}-v0.44.0-macos-arm64.tar.gz" for binary in ("scheduling", "schedulingctl")}
        self.assertEqual(expected, set(MODULE.rosters("0.44.0")["scheduling"]))
        self.assertEqual(expected, {path.name for path in (output / "platform").iterdir()})

    def test_nightly_groups_merge_with_full_identity_and_review_only_metadata(
        self,
    ) -> None:
        version = OPERATOR_TOOL_VERSION
        nightly_tag = f"v{version}-nightly.20261002.{SOURCE_SHA}"
        shards = {}
        for group in ("core", "breg", "bregctl", "casework", "scheduling"):
            result, shard, _ = self.build(
                group,
                version=version,
                nightly_tag=nightly_tag,
                name=f"nightly-{group}",
            )
            self.assertEqual(0, result.returncode, result.stderr)
            metadata = (shard / "RELEASE_NATIVE_PLATFORM_SHARD").read_text()
            self.assertTrue(
                metadata.startswith("registry-stack.release-native-platform-shard.v3\n")
            )
            self.assertIn(f"nightly_tag={nightly_tag}\n", metadata)
            shards[group] = shard
        self.add_historical_relay_fixture(shards["core"], version, nightly_tag)

        output = self.root / "nightly-merged"
        result = subprocess.run(
            [
                sys.executable,
                str(MERGER),
                "--version",
                version,
                "--source-sha",
                SOURCE_SHA,
                "--nightly-tag",
                nightly_tag,
                "--purpose",
                "review_only",
                "--core",
                str(shards["core"]),
                "--breg",
                str(shards["breg"]),
                "--bregctl",
                str(shards["bregctl"]),
                "--casework",
                str(shards["casework"]),
                "--scheduling",
                str(shards["scheduling"]),
                "--output",
                str(output),
            ],
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(0, result.returncode, result.stderr)
        names = [path.name for path in (output / "platform").iterdir()]
        self.assertTrue(all(nightly_tag in name for name in names))

    def test_nightly_native_build_rejects_candidate_input(self) -> None:
        nightly_tag = f"v{VERSION}-nightly.20261002.{SOURCE_SHA}"
        result, output, calls = self.build(
            "core",
            purpose="candidate_input",
            nightly_tag=nightly_tag,
            name="nightly-candidate",
        )
        self.assertEqual([], calls)
        self.assertNotEqual(0, result.returncode)
        self.assertIn("review_only", result.stderr)
        self.assertFalse(output.exists())

    def test_stack_carry_forward_omits_discovery_from_merged_platform(self) -> None:
        shards = {}
        for group in ("core", "breg", "bregctl", "casework", "scheduling"):
            result, shard, _ = self.build(
                group,
                version="0.44.0",
                name=f"carry-forward-{group}",
                exclude_discovery=True,
            )
            self.assertEqual(0, result.returncode, result.stderr)
            shards[group] = shard
        full_result, full_core, _ = self.build(
            "core", version="0.44.0", name="carry-forward-unfiltered-core"
        )
        self.assertEqual(0, full_result.returncode, full_result.stderr)
        refused = self.root / "carry-forward-refused"
        with self.assertRaisesRegex(MODULE.ShardError, "inventory mismatch"):
            MODULE.merge(
                version="0.44.0",
                source_sha=SOURCE_SHA,
                purpose="review_only",
                core=full_core,
                breg=shards["breg"],
                bregctl=shards["bregctl"],
                casework=shards["casework"],
                scheduling=shards["scheduling"],
                output=refused,
                exclude_discovery=True,
            )
        self.assertFalse(refused.exists())
        output = self.root / "carry-forward-merged"
        MODULE.merge(
            version="0.44.0",
            source_sha=SOURCE_SHA,
            purpose="review_only",
            core=shards["core"],
            breg=shards["breg"],
            bregctl=shards["bregctl"],
            casework=shards["casework"],
            scheduling=shards["scheduling"],
            output=output,
            exclude_discovery=True,
        )
        names = {path.name for path in (output / "platform").iterdir()}
        self.assertFalse(any(name.startswith("discovery-") for name in names))
        self.assertFalse(any(name.startswith("discoveryctl-") for name in names))
        calls = [
            json.loads(line)
            for line in (self.root / "carry-forward-core.jsonl")
            .read_text()
            .splitlines()
        ]
        self.assertFalse(any("registry-discovery" in call for call in calls))

    def test_all_mode_preserves_the_exact_ordered_cargo_invocations(self) -> None:
        result, output, calls = self.build("all")
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual([CORE_ARGS, BREG_ARGS, BREGCTL_ARGS, CASEWORK_RUNTIME_ARGS, CASEWORKCTL_ARGS], calls)
        self.assertEqual(
            self.retained_builder_roster(
                VERSION, "core", "breg", "bregctl", "casework"
            ),
            [line.split("  ", 1)[1] for line in (output / "SHA256SUMS").read_text().splitlines()],
        )

    def test_groups_partition_the_exact_calls_without_feature_union(self) -> None:
        core_result, _, core_calls = self.build("core")
        breg_result, _, breg_calls = self.build("breg")
        bregctl_result, _, bregctl_calls = self.build("bregctl")
        self.assertEqual(0, core_result.returncode, core_result.stderr)
        self.assertEqual(0, breg_result.returncode, breg_result.stderr)
        self.assertEqual(0, bregctl_result.returncode, bregctl_result.stderr)
        self.assertEqual([CORE_ARGS], core_calls)
        self.assertEqual([BREG_ARGS], breg_calls)
        self.assertEqual([BREGCTL_ARGS], bregctl_calls)
        self.assertNotIn("tooling", BREG_ARGS)
        self.assertNotIn("--features", BREGCTL_ARGS)

    def test_explicit_casework_group_builds_the_local_pre_release_candidate(self) -> None:
        result, output, calls = self.build(
            "casework", include_casework=True, name="local-casework"
        )
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual([CASEWORK_RUNTIME_ARGS, CASEWORKCTL_ARGS], calls)
        self.assertEqual(
            [
                f"casework-v{VERSION}-macos-arm64",
                f"caseworkctl-v{VERSION}-macos-arm64",
            ],
            [
                line.split("  ", 1)[1]
                for line in (output / "SHA256SUMS").read_text().splitlines()
            ],
        )

    def test_merged_groups_match_all_mode_bytes_modes_and_roster(self) -> None:
        all_result, all_output, _ = self.build("all")
        core_result, core, _ = self.build("core")
        breg_result, breg, _ = self.build("breg")
        bregctl_result, bregctl, _ = self.build("bregctl")
        casework_result, casework, _ = self.build("casework")
        for result in (all_result, core_result, breg_result, bregctl_result, casework_result):
            self.assertEqual(0, result.returncode, result.stderr)
        relayctl = self.add_historical_relay_fixture(core, VERSION)
        merged = self.root / "merged"
        MODULE.merge(
            version=VERSION,
            source_sha=SOURCE_SHA,
            purpose="review_only",
            core=core,
            breg=breg,
            bregctl=bregctl,
            casework=casework,
            output=merged,
        )
        expected = sorted(path.name for path in (all_output / "platform").iterdir())
        self.assertEqual(
            sorted([*expected, relayctl]),
            sorted(path.name for path in (merged / "platform").iterdir()),
        )
        for name in expected:
            whole = all_output / "platform" / name
            combined = merged / "platform" / name
            self.assertEqual(whole.read_bytes(), combined.read_bytes())
            self.assertEqual(stat.S_IMODE(combined.stat().st_mode), 0o755)

    def test_mint_is_retired_only_from_v0_31_0(self) -> None:
        for version in ("0.30.0", "0.30.1"):
            with self.subTest(version=version):
                self.assertIn(
                    f"mint-v{version}-macos-arm64",
                    MODULE.rosters(version)["core"],
                )
        self.assertNotIn(
            "mint-v0.31.0-macos-arm64",
            MODULE.rosters("0.31.0")["core"],
        )

    def test_relayctl_is_retired_only_from_v0_39_0(self) -> None:
        self.assertIn(
            "relayctl-v0.38.0-macos-arm64.tar.gz",
            MODULE.rosters("0.38.0")["core"],
        )
        self.assertNotIn(
            "relayctl-v0.39.0-macos-arm64.tar.gz",
            MODULE.rosters("0.39.0")["core"],
        )

    def test_pre_breg_version_produces_and_merges_an_exact_empty_shard(self) -> None:
        version = "0.25.0"
        core_result, core, _ = self.build("core", version=version, name="old-core")
        breg_result, breg, breg_calls = self.build(
            "breg", version=version, name="old-breg"
        )
        bregctl_result, bregctl, bregctl_calls = self.build(
            "bregctl", version=version, name="old-bregctl"
        )
        casework_result, casework, casework_calls = self.build(
            "casework", version=version, name="old-casework"
        )
        self.assertEqual(0, core_result.returncode, core_result.stderr)
        self.assertEqual(0, breg_result.returncode, breg_result.stderr)
        self.assertEqual(0, bregctl_result.returncode, bregctl_result.stderr)
        self.assertEqual(0, casework_result.returncode, casework_result.stderr)
        self.assertEqual([], breg_calls)
        self.assertEqual([], bregctl_calls)
        self.assertEqual([], casework_calls)
        self.assertEqual([], list((breg / "platform").iterdir()))
        self.assertEqual([], list((bregctl / "platform").iterdir()))
        self.assertEqual([], list((casework / "platform").iterdir()))
        self.assertEqual("", (breg / "SHA256SUMS").read_text())
        self.assertEqual("", (bregctl / "SHA256SUMS").read_text())
        self.assertEqual("", (casework / "SHA256SUMS").read_text())
        # Historical recovery still requires bytes built by the old release
        # source. Current builders omit them; supply immutable fixture bytes so
        # this tests the historical merger rather than rebuilding retired code.
        for name in (
            f"mint-v{version}-macos-arm64",
            f"relayctl-v{version}-macos-arm64",
        ):
            legacy = core / "platform" / name
            legacy.write_bytes(f"historical {name} fixture\n".encode())
            legacy.chmod(0o755)
        (core / "SHA256SUMS").write_text("".join(
            f"{digest(core / 'platform' / name)}  {name}\n"
            for name in MODULE.rosters(version)["core"]
        ))
        # Artifact upload/download does not retain empty directories.
        (breg / "platform").rmdir()
        (bregctl / "platform").rmdir()
        (casework / "platform").rmdir()
        merged = self.root / "old-merged"
        MODULE.merge(
            version=version,
            source_sha=SOURCE_SHA,
            purpose="review_only",
            core=core,
            breg=breg,
            bregctl=bregctl,
            casework=casework,
            output=merged,
        )
        self.assertEqual(
            sorted(MODULE.rosters(version)["core"]),
            sorted(path.name for path in (merged / "platform").iterdir()),
        )

    def test_scheduling_group_builds_schedulingctl_only_from_v0_36_0(self) -> None:
        old_result, old, old_calls = self.build(
            "scheduling", version="0.35.0", name="old-scheduling"
        )
        self.assertEqual(0, old_result.returncode, old_result.stderr)
        self.assertEqual([], old_calls)
        self.assertEqual([], MODULE.rosters("0.35.0")["scheduling"])
        self.assertEqual([], list((old / "platform").iterdir()))
        self.assertEqual("", (old / "SHA256SUMS").read_text())
        old_all, old_all_output, old_all_calls = self.build(
            "all", version="0.35.0", name="old-all"
        )
        self.assertEqual(0, old_all.returncode, old_all.stderr)
        self.assertNotIn(SCHEDULINGCTL_ARGS, old_all_calls)

        result, output, calls = self.build(
            "scheduling", version=OPERATOR_TOOL_VERSION, name="new-scheduling"
        )
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual([SCHEDULINGCTL_ARGS], calls)
        self.assertEqual(
            [f"schedulingctl-v{OPERATOR_TOOL_VERSION}-macos-arm64.tar.gz"],
            MODULE.rosters(OPERATOR_TOOL_VERSION)["scheduling"],
        )
        self.assertEqual(
            MODULE.rosters(OPERATOR_TOOL_VERSION)["scheduling"],
            [
                line.split("  ", 1)[1]
                for line in (output / "SHA256SUMS").read_text().splitlines()
            ],
        )
        self.assertEqual(
            "schedulingctl\n", (self.root / "new-scheduling-smoke.log").read_text()
        )

    def test_v0_36_merged_groups_match_all_mode_with_schedulingctl(self) -> None:
        all_result, all_output, all_calls = self.build(
            "all", version=OPERATOR_TOOL_VERSION, name="tools-all"
        )
        self.assertEqual(0, all_result.returncode, all_result.stderr)
        self.assertEqual(
            [
                CORE_ARGS,
                BREG_ARGS,
                BREGCTL_ARGS,
                CASEWORK_RUNTIME_ARGS,
                CASEWORKCTL_ARGS,
                SCHEDULINGCTL_ARGS,
            ],
            all_calls,
        )
        expected = self.retained_builder_roster(
            OPERATOR_TOOL_VERSION,
            "core",
            "breg",
            "bregctl",
            "casework",
            "scheduling",
        )
        self.assertEqual(
            expected,
            [
                line.split("  ", 1)[1]
                for line in (all_output / "SHA256SUMS").read_text().splitlines()
            ],
        )
        shards = {}
        for group in ("core", "breg", "bregctl", "casework", "scheduling"):
            result, shard, _ = self.build(
                group, version=OPERATOR_TOOL_VERSION, name=f"tools-{group}"
            )
            self.assertEqual(0, result.returncode, result.stderr)
            shards[group] = shard
        relayctl = self.add_historical_relay_fixture(
            shards["core"], OPERATOR_TOOL_VERSION
        )
        without_scheduling = self.root / "tools-merged-without-scheduling"
        with self.assertRaisesRegex(
            MODULE.ShardError, "scheduling shard is required from version 0.36.0"
        ):
            MODULE.merge(
                version=OPERATOR_TOOL_VERSION,
                source_sha=SOURCE_SHA,
                purpose="review_only",
                core=shards["core"],
                breg=shards["breg"],
                bregctl=shards["bregctl"],
                casework=shards["casework"],
                output=without_scheduling,
            )
        self.assertFalse(without_scheduling.exists())
        merged = self.root / "tools-merged"
        MODULE.merge(
            version=OPERATOR_TOOL_VERSION,
            source_sha=SOURCE_SHA,
            purpose="review_only",
            core=shards["core"],
            breg=shards["breg"],
            bregctl=shards["bregctl"],
            casework=shards["casework"],
            scheduling=shards["scheduling"],
            output=merged,
        )
        self.assertEqual(
            sorted([*expected, relayctl]),
            sorted(path.name for path in (merged / "platform").iterdir()),
        )
        for name in expected:
            self.assertEqual(
                (all_output / "platform" / name).read_bytes(),
                (merged / "platform" / name).read_bytes(),
            )
            self.assertEqual(
                0o644, stat.S_IMODE((merged / "platform" / name).stat().st_mode)
            )

    def test_build_failure_or_bad_version_smoke_exposes_no_shard(self) -> None:
        failed, failed_output, calls = self.build(
            "bregctl", fail_call=1, name="failed"
        )
        self.assertEqual(42, failed.returncode)
        self.assertEqual([BREGCTL_ARGS], calls)
        self.assertFalse(failed_output.exists())

        # Cargo succeeds and writes binaries, then the real version smoke rejects them.
        wrong, wrong_output, wrong_calls = self.build(
            "core",
            version=VERSION,
            binary_version="0.27.1",
            name="wrong-version",
        )
        self.assertNotEqual(0, wrong.returncode)
        self.assertIn(
            f'evidence-v{VERSION}-macos-arm64 reports "evidence 0.27.1"; '
            f'the release identity expects "evidence {VERSION}"',
            wrong.stderr,
        )
        self.assertEqual([CORE_ARGS], wrong_calls)
        self.assertEqual(
            "evidence\n", (self.root / "wrong-version-smoke.log").read_text()
        )
        self.assertFalse(wrong_output.exists())

    def test_shared_fips_dependency_exposes_no_shard(self) -> None:
        result, output, calls = self.build(
            "breg", name="shared-fips", fips_shared=True
        )
        self.assertNotEqual(0, result.returncode)
        self.assertEqual([BREG_ARGS], calls)
        self.assertIn("unpackaged AWS-LC-FIPS dylib", result.stderr)
        self.assertFalse(output.exists())

    def test_current_crypto_binary_without_fips_load_exposes_no_shard(self) -> None:
        result, output, calls = self.build(
            "core",
            version="0.44.0",
            name="missing-evidence-fips",
            missing_fips_binary="evidence",
        )
        self.assertNotEqual(0, result.returncode)
        self.assertIn(CORE_ARGS, calls)
        self.assertIn("macOS consumer has no AWS-LC FIPS dylib", result.stderr)
        self.assertFalse(output.exists())

    def test_v0_33_packages_each_binary_with_its_fips_runtime(self) -> None:
        first, output, calls = self.build(
            "all", version=ARCHIVE_VERSION, name="archive-all"
        )
        self.assertEqual(0, first.returncode, first.stderr)
        self.assertEqual(
            [CORE_ARGS, BREG_ARGS, BREGCTL_ARGS, CASEWORK_RUNTIME_ARGS, CASEWORKCTL_ARGS],
            calls,
        )
        expected = self.retained_builder_roster(
            ARCHIVE_VERSION, "core", "breg", "bregctl", "casework"
        )
        self.assertEqual(
            expected,
            [
                line.split("  ", 1)[1]
                for line in (output / "SHA256SUMS").read_text().splitlines()
            ],
        )
        self.assertTrue(all(name.endswith(".tar.gz") for name in expected))
        self.assertTrue(
            (output / "RELEASE_NATIVE_PLATFORM_SHARD")
            .read_text()
            .startswith("registry-stack.release-native-platform-shard.v2\n")
        )
        asset = expected[0]
        executable = asset.removesuffix(".tar.gz")
        with tarfile.open(output / "platform" / asset, "r:gz") as package:
            self.assertEqual(
                [
                    executable,
                    "libaws_lc_fips_0_14_2_crypto.dylib",
                    "THIRD_PARTY_NOTICES",
                ],
                package.getnames(),
            )

        second, repeated, _ = self.build(
            "all", version=ARCHIVE_VERSION, name="archive-repeat"
        )
        self.assertEqual(0, second.returncode, second.stderr)
        for name in expected:
            self.assertEqual(
                (output / "platform" / name).read_bytes(),
                (repeated / "platform" / name).read_bytes(),
            )

        shards = {}
        for group in ("core", "breg", "bregctl", "casework"):
            result, shard, _ = self.build(
                group, version=ARCHIVE_VERSION, name=f"archive-{group}"
            )
            self.assertEqual(0, result.returncode, result.stderr)
            shards[group] = shard
        relayctl = self.add_historical_relay_fixture(shards["core"], ARCHIVE_VERSION)
        merged = self.root / "archive-merged"
        MODULE.merge(
            version=ARCHIVE_VERSION,
            source_sha=SOURCE_SHA,
            purpose="review_only",
            core=shards["core"],
            breg=shards["breg"],
            bregctl=shards["bregctl"],
            casework=shards["casework"],
            output=merged,
        )
        self.assertEqual(
            sorted([*expected, relayctl]),
            sorted(path.name for path in (merged / "platform").iterdir()),
        )
        for name in expected:
            self.assertEqual(0o644, stat.S_IMODE((merged / "platform" / name).stat().st_mode))

    def test_historical_versions_do_not_build_the_breg_services(
        self,
    ) -> None:
        for version in ("0.35.0", "0.36.0", "0.37.0"):
            with self.subTest(version=version):
                result, output, calls = self.build(
                    "bregctl", version=version, name=f"services-held-{version}"
                )
                self.assertEqual(0, result.returncode, result.stderr)
                self.assertEqual([BREGCTL_ARGS], calls)
                self.assertEqual(
                    [f"bregctl-v{version}-macos-arm64.tar.gz"],
                    sorted(path.name for path in (output / "platform").iterdir()),
                )
                self.assertEqual(
                    [f"bregctl-v{version}-macos-arm64.tar.gz"],
                    MODULE.rosters(version)["bregctl"],
                )

    def test_breg_services_join_the_bregctl_shard_from_the_first_release(
        self,
    ) -> None:
        first_release = HYPOTHETICAL_BREG_SERVICES_FIRST_RELEASE
        roster_patch = mock.patch.object(
            MODULE.release_roster, "BREG_SERVICES_FIRST_RELEASE", first_release
        )
        roster_patch.start()
        self.addCleanup(roster_patch.stop)
        before, before_output, before_calls = self.build(
            "bregctl",
            version="0.36.0",
            name="services-before",
            breg_services_first_release=first_release,
        )
        self.assertEqual(0, before.returncode, before.stderr)
        self.assertEqual([BREGCTL_ARGS], before_calls)
        self.assertEqual(
            ["bregctl-v0.36.0-macos-arm64.tar.gz"],
            sorted(path.name for path in (before_output / "platform").iterdir()),
        )

        version = "0.37.0"
        expected = [
            "bregctl-v0.37.0-macos-arm64.tar.gz",
            "breg-mcp-v0.37.0-macos-arm64.tar.gz",
            "breg-review-v0.37.0-macos-arm64.tar.gz",
        ]
        self.assertEqual(expected, MODULE.rosters(version)["bregctl"])
        self.assertEqual(
            ["breg-v0.37.0-macos-arm64.tar.gz"], MODULE.rosters(version)["breg"]
        )
        shards = {}
        for group in ("core", "breg", "bregctl", "casework", "scheduling"):
            result, shard, calls = self.build(
                group,
                version=version,
                name=f"services-{group}",
                breg_services_first_release=first_release,
            )
            self.assertEqual(0, result.returncode, result.stderr)
            shards[group] = shard
            if group == "bregctl":
                self.assertEqual(
                    [BREGCTL_ARGS, BREG_MCP_ARGS, BREG_REVIEW_ARGS], calls
                )
                self.assertEqual(
                    expected,
                    [
                        line.split("  ", 1)[1]
                        for line in (shard / "SHA256SUMS").read_text().splitlines()
                    ],
                )
                self.assertEqual(
                    ["bregctl", "breg-mcp", "breg-review"],
                    (self.root / "services-bregctl-smoke.log")
                    .read_text()
                    .splitlines(),
                )
        self.add_historical_relay_fixture(shards["core"], version)
        merged = self.root / "services-merged"
        MODULE.merge(
            version=version,
            source_sha=SOURCE_SHA,
            purpose="review_only",
            core=shards["core"],
            breg=shards["breg"],
            bregctl=shards["bregctl"],
            casework=shards["casework"],
            scheduling=shards["scheduling"],
            output=merged,
        )
        merged_names = {path.name for path in (merged / "platform").iterdir()}
        self.assertLessEqual(set(expected), merged_names)

        failed, failed_output, failed_calls = self.build(
            "bregctl",
            version=version,
            name="services-wrong-version",
            binary_version="0.0.0",
            breg_services_first_release=first_release,
        )
        self.assertNotEqual(0, failed.returncode)
        self.assertEqual([BREGCTL_ARGS], failed_calls)
        self.assertFalse(failed_output.exists())

    def test_breg_services_build_under_their_new_names_from_v0_63_0(self) -> None:
        result, output, calls = self.build("bregctl", version="0.63.0")
        self.assertEqual(0, result.returncode, result.stderr)
        expected = [
            "bregctl-v0.63.0-macos-arm64.tar.gz",
            "registry-mcp-v0.63.0-macos-arm64.tar.gz",
            "confirmation-v0.63.0-macos-arm64.tar.gz",
        ]
        self.assertEqual(expected, MODULE.rosters("0.63.0")["bregctl"])
        self.assertEqual(set(expected), {path.name for path in (output / "platform").iterdir()})
        self.assertEqual(
            ["registry-bregctl", "registry-mcp", "registry-confirmation"],
            [call[call.index("-p") + 1] for call in calls],
        )

    def test_merge_rejects_invalid_inputs_before_exposing_output(self) -> None:
        mutations = {
            "missing": lambda root: next((root / "platform").iterdir()).unlink(),
            "unexpected": lambda root: (root / "platform" / "extra").write_text("x"),
            "unexpected-root": lambda root: (root / "extra").write_text("x"),
            "duplicate-checksum": lambda root: (root / "SHA256SUMS").write_text(
                (root / "SHA256SUMS").read_text()
                + (root / "SHA256SUMS").read_text().splitlines(keepends=True)[0]
            ),
            "corrupt": lambda root: next((root / "platform").iterdir()).write_text("bad"),
            "nonregular": lambda root: self._replace_with_symlink(
                next((root / "platform").iterdir())
            ),
            "source": lambda root: (root / "RELEASE_NATIVE_PLATFORM_SHARD").write_text(
                (root / "RELEASE_NATIVE_PLATFORM_SHARD")
                .read_text()
                .replace(SOURCE_SHA, "2" * 40)
            ),
            "version": lambda root: (root / "RELEASE_NATIVE_PLATFORM_SHARD").write_text(
                (root / "RELEASE_NATIVE_PLATFORM_SHARD")
                .read_text()
                .replace(f"version={VERSION}", "version=0.28.0")
            ),
            "purpose": lambda root: (root / "RELEASE_NATIVE_PLATFORM_SHARD").write_text(
                (root / "RELEASE_NATIVE_PLATFORM_SHARD")
                .read_text()
                .replace("purpose=review_only", "purpose=candidate_input")
            ),
            "target": lambda root: (root / "RELEASE_NATIVE_PLATFORM_SHARD").write_text(
                (root / "RELEASE_NATIVE_PLATFORM_SHARD")
                .read_text()
                .replace(TARGET, "x86_64-apple-darwin")
            ),
            "builder": lambda root: (root / "RELEASE_NATIVE_PLATFORM_SHARD").write_text(
                (root / "RELEASE_NATIVE_PLATFORM_SHARD")
                .read_text()
                .replace("rust_toolchain=1.95.0", "rust_toolchain=1.94.0")
            ),
            "group": lambda root: (root / "RELEASE_NATIVE_PLATFORM_SHARD").write_text(
                (root / "RELEASE_NATIVE_PLATFORM_SHARD")
                .read_text()
                .replace("group=core", "group=breg")
            ),
        }
        for name, mutate in mutations.items():
            with self.subTest(case=name):
                core_result, core, _ = self.build("core", name=f"{name}-core")
                breg_result, breg, _ = self.build("breg", name=f"{name}-breg")
                bregctl_result, bregctl, _ = self.build(
                    "bregctl", name=f"{name}-bregctl"
                )
                casework_result, casework, _ = self.build(
                    "casework", name=f"{name}-casework"
                )
                self.assertEqual(0, core_result.returncode, core_result.stderr)
                self.assertEqual(0, breg_result.returncode, breg_result.stderr)
                self.assertEqual(0, bregctl_result.returncode, bregctl_result.stderr)
                self.assertEqual(0, casework_result.returncode, casework_result.stderr)
                mutate(core)
                output = self.root / f"{name}-merged"
                with self.assertRaises(MODULE.ShardError):
                    MODULE.merge(
                        version=VERSION,
                        source_sha=SOURCE_SHA,
                        purpose="review_only",
                        core=core,
                        breg=breg,
                        bregctl=bregctl,
                        casework=casework,
                        output=output,
                    )
                self.assertFalse(output.exists())

    @staticmethod
    def _replace_with_symlink(path: Path) -> None:
        path.unlink()
        path.symlink_to("missing")

    def test_rejects_invalid_cli_bindings(self) -> None:
        for arguments in (
            ["--group", "other"],
            ["--purpose", "publishable"],
            ["--source-sha", "abc"],
            ["--source-sha", "1" * 40],
            ["--version", "01.2.3"],
        ):
            with self.subTest(arguments=arguments):
                base = {
                    "--group": "core",
                    "--purpose": "review_only",
                    "--source-sha": SOURCE_SHA,
                    "--version": VERSION,
                }
                base[arguments[0]] = arguments[1]
                command = ["bash", str(BUILDER)]
                for key, value in base.items():
                    command.extend((key, value))
                command.extend(("--output", str(self.root / "invalid")))
                result = subprocess.run(command, text=True, capture_output=True, check=False)
                self.assertEqual(2, result.returncode)
                self.assertFalse((self.root / "invalid").exists())


if __name__ == "__main__":
    unittest.main()
