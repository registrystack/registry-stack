#!/usr/bin/env python3
from __future__ import annotations

from unittest.mock import patch as roster_patch

import argparse
import hashlib
import importlib.util
import io
import json
import subprocess
import sys
import tarfile
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from unittest import TestCase, main, mock


ROOT = Path(__file__).resolve().parents[2]
HELPER = ROOT / "release/scripts/collect-rehearsal-advisory-evidence.py"
SPEC = importlib.util.spec_from_file_location("collect_rehearsal_evidence", HELPER)
assert SPEC is not None and SPEC.loader is not None
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)

import release_candidate  # noqa: E402


class FakeCommands:
    digest = "sha256:" + "a" * 64
    revision = "b" * 40
    source = "https://github.com/registrystack/registry-stack"
    version = "0.39.0"
    roster = ("breg", "discovery", "evidence")

    def __init__(
        self,
        fail_tool: str | None = None,
        fail_prefix: tuple[str, ...] | None = None,
        wrong_source: bool = False,
        wrong_grype_layers: bool = False,
        grype_db: dict | None = None,
        relative_entrypoint: bool = False,
        omit_executable: bool = False,
        operator_tools: dict[str, str] | None = None,
        omit_operator_tool: bool = False,
        failure_stderr: str = "synthetic failure\nextra container output",
        probe_stdout: str = (
            "Signed Evidence, access and release audit, denials and clean "
            "shutdown verified.\n"
        ),
    ):
        self.calls: list[tuple[list[str], dict]] = []
        self.service_commands: dict[str, tuple[str, ...]] = {}
        self.operator_tools = operator_tools or {}
        self.omit_operator_tool = omit_operator_tool
        self.relative_entrypoint = relative_entrypoint
        self.omit_executable = omit_executable
        self.fail_tool = fail_tool
        self.fail_prefix = fail_prefix
        self.failure_stderr = failure_stderr
        self.probe_stdout = probe_stdout
        self.wrong_source = wrong_source
        self.wrong_grype_layers = wrong_grype_layers
        self.grype_db = (
            grype_db
            if grype_db is not None
            else {
                "built": datetime.now(timezone.utc).isoformat(),
                "checksum": "sha256:" + "f" * 64,
            }
        )

    def image_target(self, image_ref: str) -> dict:
        return {
            "userInput": image_ref,
            "repoDigests": [image_ref.removeprefix("docker:")],
            "architecture": "amd64",
            "os": "linux",
            "layers": [{"digest": "sha256:" + "c" * 64}],
        }

    @staticmethod
    def image_name(digest_ref: str) -> str:
        return digest_ref.split("/", 1)[1].split("@", 1)[0]

    def write_rootfs(self, path: Path, name: str) -> None:
        with tarfile.open(path, mode="w") as archive:
            for directory in ("usr", "usr/local", "usr/local/bin"):
                info = tarfile.TarInfo(directory)
                info.type = tarfile.DIRTYPE
                info.mode = 0o755
                archive.addfile(info)
            if self.omit_executable:
                return
            executables = [name]
            executables.extend(self.service_commands.get(name, ()))
            if name in self.operator_tools and not self.omit_operator_tool:
                executables.append(self.operator_tools[name])
            for executable in executables:
                content = f"{executable} executable".encode()
                info = tarfile.TarInfo(f"usr/local/bin/{executable}")
                info.size = len(content)
                info.mode = 0o755
                archive.addfile(info, io.BytesIO(content))

    def __call__(
        self,
        command,
        *,
        env=None,
        stdout_path=None,
        check=True,
    ):
        command = list(command)
        details = {"env": env, "stdout_path": stdout_path, "check": check}
        self.calls.append((command, details))
        executable = Path(command[0]).name
        if (
            self.fail_tool == executable
            or (
                self.fail_prefix is not None
                and command[: len(self.fail_prefix)] == list(self.fail_prefix)
            )
        ):
            if check:
                raise subprocess.CalledProcessError(17, command, stderr="synthetic failure")
            return subprocess.CompletedProcess(
                command, 17, stdout="", stderr=self.failure_stderr
            )

        stdout = ""
        if command[:3] == ["git", "rev-parse", "HEAD"]:
            stdout = self.revision + "\n"
        elif len(command) > 2 and "release_candidate.py" in command[1]:
            if command[2] == "image-names":
                stdout = " ".join(self.roster) + "\n"
            elif command[2] == "image-operator-tools" and self.operator_tools:
                stdout = (
                    " ".join(
                        f"{image}={tool}"
                        for image, tool in sorted(self.operator_tools.items())
                    )
                    + "\n"
                )
        elif command[:2] == ["docker", "port"]:
            stdout = "127.0.0.1:49152\n"
        elif command[:3] == ["crane", "digest", "--insecure"]:
            stdout = self.digest + "\n"
        elif command[:3] == ["docker", "image", "inspect"]:
            stdout = (
                "sha256:" + "d" * 64 + "\n"
                if "{{.Id}}" in command
                else json.dumps([command[-1]]) + "\n"
            )
        elif any(Path(part).name == "production_image.py" for part in command):
            stdout = self.probe_stdout
        elif executable == "build-release-image.sh":
            metadata = Path(command[-1])
            metadata.parent.mkdir(parents=True, exist_ok=True)
            metadata.write_text(
                json.dumps({"containerimage.digest": self.digest}), encoding="utf-8"
            )
        elif command[:3] == ["crane", "config", "--insecure"]:
            config = {
                "architecture": "amd64",
                "os": "linux",
                "rootfs": {"type": "layers", "diff_ids": ["sha256:" + "c" * 64]},
                "config": {
                    "Entrypoint": [
                        ("" if self.relative_entrypoint else "/")
                        + f"usr/local/bin/{self.image_name(command[-1])}"
                    ],
                    "User": "65532",
                    "Labels": {
                        "org.opencontainers.image.source": (
                            "https://github.com/wrong/repository"
                            if self.wrong_source
                            else self.source
                        ),
                        "org.opencontainers.image.revision": self.revision,
                        "org.opencontainers.image.version": self.version,
                        "org.registrystack.runtime.uid": "65532",
                        "org.registrystack.runtime.gid": "65532",
                    },
                },
            }
            Path(stdout_path).write_text(json.dumps(config), encoding="utf-8")
        elif executable == "syft":
            target = self.image_target(command[1])
            path = Path(
                next(
                    value for value in command if value.startswith("syft-json=")
                ).split("=", 1)[1]
            )
            path.write_text(
                json.dumps(
                    {
                        "descriptor": {"name": "syft", "version": "1.45.1"},
                        "schema": {"version": "16.1.3"},
                        "source": {"type": "image", "metadata": target},
                        "artifacts": [],
                        "files": [],
                    }
                ),
                encoding="utf-8",
            )
        elif (
            executable == "grype"
            and len(command) > 1
            and command[1].startswith("docker:")
        ):
            target = self.image_target(command[1])
            if self.wrong_grype_layers:
                target["layers"] = [{"digest": "sha256:" + "e" * 64}]
            Path(stdout_path).write_text(
                json.dumps(
                    {
                        "descriptor": {
                            "name": "grype",
                            "version": "0.114.0",
                            "db": self.grype_db,
                        },
                        "source": {"type": "image", "target": target},
                        "matches": [],
                    }
                ),
                encoding="utf-8",
            )
        elif command[:4] == ["grype", "db", "status", "-o"]:
            Path(stdout_path).write_text(json.dumps({"built": "now"}), encoding="utf-8")
        elif command[:3] == ["crane", "export", "--insecure"]:
            self.write_rootfs(Path(command[-1]), self.image_name(command[-2]))
        elif executable == "tar":
            directory = Path(
                next(
                    value for value in command if value.startswith("--directory=")
                ).split("=", 1)[1]
            )
            (directory / "app").write_text("synthetic rootfs", encoding="utf-8")

        if stdout_path is not None and not Path(stdout_path).exists():
            Path(stdout_path).write_text(stdout or "{}", encoding="utf-8")
            stdout = ""
        return subprocess.CompletedProcess(command, 0, stdout=stdout, stderr="")


class CollectRehearsalAdvisoryEvidenceTest(TestCase):
    def setUp(self) -> None:
        self.analyzed: list[dict] = []
        binutils = mock.patch.object(MODULE.image_exposure, "require_binutils")
        analyze = mock.patch.object(
            MODULE.image_exposure, "analyze_executable", side_effect=self.analyze
        )
        binutils.start()
        analyze.start()
        self.addCleanup(binutils.stop)
        self.addCleanup(analyze.stop)

    def analyze(self, path: Path, *, image: str, executable: str) -> dict:
        report = {
            "content": path.read_text(encoding="utf-8"),
            "executable": executable,
            "image": image,
        }
        self.analyzed.append({**report, "path": path})
        return report

    def arguments(self, output: Path) -> argparse.Namespace:
        return argparse.Namespace(
            version=FakeCommands.version,
            source=FakeCommands.source,
            revision=FakeCommands.revision,
            output=output,
            registry_image="registry:3.1.1@" + FakeCommands.digest,
            buildx_builder="rehearsal-builder",
        )

    def test_rejects_invalid_duplicate_or_unsupported_rosters(self) -> None:
        for roster in ("", "evidence evidence", "evidence surprise"):
            with self.subTest(roster=roster):
                with self.assertRaises(MODULE.EvidenceError):
                    MODULE.parse_roster(roster)

    def test_retired_mint_is_not_an_admitted_rehearsal_image(self) -> None:
        with self.assertRaises(MODULE.EvidenceError):
            MODULE.parse_roster("evidence mint\n")

    def test_retired_relay_is_not_an_admitted_rehearsal_image(self) -> None:
        with self.assertRaises(MODULE.EvidenceError):
            MODULE.parse_roster("evidence relay\n")

    def test_renamed_products_are_never_standalone_rehearsal_images(self) -> None:
        for name in ("booking", "notifications", "registry-document-generation"):
            with self.subTest(name=name), self.assertRaises(MODULE.EvidenceError):
                MODULE.parse_roster(name)

    def test_v0_39_roster_excludes_relay(self) -> None:
        result = subprocess.run(
            [
                "python3",
                str(ROOT / "release/scripts/release_candidate.py"),
                "image-names",
                "--version",
                "0.39.0",
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        self.assertEqual(
            MODULE.parse_roster(result.stdout),
            (
                "breg",
                "breg-mcp",
                "breg-review",
                "casework",
                "discovery",
                "evidence",
                "evidence-oid4vci",
                "messaging",
                "registry-render",
                "scheduling",
            ),
        )

    def test_operator_tools_are_parsed_against_the_image_roster(self) -> None:
        roster = ("breg", "casework", "evidence")
        self.assertEqual({}, MODULE.parse_operator_tools("", roster))
        self.assertEqual(
            {"breg": "bregctl", "casework": "caseworkctl"},
            MODULE.parse_operator_tools("breg=bregctl casework=caseworkctl\n", roster),
        )
        for output in (
            "breg",
            "breg=",
            "=bregctl",
            "breg=bregctl breg=bregctl",
            "relay=relayctl",
            "breg=../bregctl",
            "breg=breg",
        ):
            with self.subTest(output=output):
                with self.assertRaises(MODULE.EvidenceError):
                    MODULE.parse_operator_tools(output, roster)

    @roster_patch("release_roster.COORDINATOR_FIRST_RELEASE", (0, 42, 0))
    def test_operator_tools_are_owned_by_the_release_roster(self) -> None:
        # Child-process checks use the same hypothetical enabled roster as this test.
        candidate = ROOT / "release/scripts/release_candidate.py"
        fixture_command = [
            "python3", "-c",
            "import runpy,sys; "
            f"sys.path.insert(0, {str(ROOT / 'release/scripts')!r}); "
            "import release_roster; release_roster.COORDINATOR_FIRST_RELEASE=(0,42,0); "
            f"runpy.run_path({str(candidate)!r}, run_name='__main__')",
        ]
        tools = {
            "breg": "bregctl",
            "casework": "caseworkctl",
            "messaging": "messagingctl",
            "scheduling": "schedulingctl",
        }
        for version, expected in (
            ("0.39.0", tools),
            ("0.40.0", tools),
            ("0.42.0", tools | {"coordinator": "coordinatorctl"}),
            ("0.56.0", tools | {"coordinator": "coordinatorctl"}),
            (
                "0.57.0",
                tools
                | {"coordinator": "coordinatorctl", "documents": "documentsctl"},
            ),
            ("0.62.0", tools | {"coordinator": "coordinatorctl", "documents": "documentsctl"}),
            ("0.63.0", {}),
            ("1.0.0", {}),
        ):
            with self.subTest(version=version):
                results = [
                    subprocess.run(
                        [
                            *fixture_command,
                            command,
                            "--version",
                            version,
                        ],
                        check=True,
                        capture_output=True,
                        text=True,
                    ).stdout
                    for command in ("image-names", "image-operator-tools")
                ]
                roster = MODULE.parse_roster(results[0])
                self.assertEqual(
                    expected, MODULE.parse_operator_tools(results[1], roster)
                )
                # Historical evidence remains readable after retirement.
                self.assertLessEqual(set(roster), MODULE.IMAGE_NAMES)
        current = subprocess.run(
            [
                *fixture_command,
                "image-names",
                "--version",
                "1.0.0",
            ],
            check=True,
            capture_output=True,
            text=True,
        ).stdout
        # Holding the shared process image needs no change to the collector.
        with roster_patch("release_roster.COMPACT_IMAGE_FIRST_RELEASE", None):
            held = release_candidate._candidate_image_names("0.61.0")
        self.assertNotIn("registry-compact", held)
        self.assertEqual(held, set(MODULE.parse_roster("\n".join(held))))
        historical = {
            "breg", "casework", "coordinator", "discovery", "documents",
            "evidence", "messaging", "scheduling", "registry-render",
            "breg-mcp", "breg-review", "evidence-oid4vci", "evidence-oid4vp",
        }
        self.assertEqual(MODULE.IMAGE_NAMES - historical, set(MODULE.parse_roster(current)))

    def test_each_operator_tool_gets_its_own_exposure_report(self) -> None:
        tools = {"breg": "bregctl"}
        fake = FakeCommands(operator_tools=tools)
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "evidence"
            with mock.patch.object(MODULE, "run_command", side_effect=fake):
                MODULE.collect(self.arguments(output))

            self.assertEqual(
                sorted(path.name for path in (output / "exposure").iterdir()),
                sorted(
                    [f"{name}.json" for name in fake.roster] + ["breg.bregctl.json"]
                ),
            )
            self.assertEqual(
                {
                    "content": "bregctl executable",
                    "executable": "/usr/local/bin/bregctl",
                    "image": "breg",
                },
                json.loads((output / "exposure/breg.bregctl.json").read_text()),
            )
            self.assertEqual(
                {
                    "content": "breg executable",
                    "executable": "/usr/local/bin/breg",
                    "image": "breg",
                },
                json.loads((output / "exposure/breg.json").read_text()),
            )
            self.assertEqual(
                [(entry["image"], entry["executable"]) for entry in self.analyzed],
                [
                    ("breg", "/usr/local/bin/breg"),
                    ("breg", "/usr/local/bin/bregctl"),
                    ("discovery", "/usr/local/bin/discovery"),
                    ("evidence", "/usr/local/bin/evidence"),
                ],
            )
            manifest = json.loads((output / "collection.json").read_text())
            self.assertNotIn("exposure", manifest)

    def test_missing_operator_tool_never_seals_collection(self) -> None:
        fake = FakeCommands(operator_tools={"breg": "bregctl"}, omit_operator_tool=True)
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "evidence"
            with mock.patch.object(MODULE, "run_command", side_effect=fake):
                with self.assertRaisesRegex(
                    MODULE.EvidenceError,
                    "ELF exposure report for breg operator tool bregctl failed: "
                    ".*does not exist",
                ):
                    MODULE.collect(self.arguments(output))
            self.assertFalse((output / "collection.json").exists())
            self.assertEqual(
                [path.name for path in (output / "exposure").iterdir()],
                ["breg.json"],
            )

    def test_the_breg_citizen_services_are_supported_once_they_join(
        self,
    ) -> None:
        self.assertEqual(
            MODULE.parse_roster(
                "breg breg-mcp breg-review casework discovery evidence scheduling\n"
            ),
            (
                "breg",
                "breg-mcp",
                "breg-review",
                "casework",
                "discovery",
                "evidence",
                "scheduling",
            ),
        )

    def service_runtime_fixture(
        self, root: Path
    ) -> tuple[FakeCommands, argparse.Namespace, str, Path]:
        name = "registry-service-runtime"
        fake = FakeCommands()
        fake.roster = (name,)
        fake.version = "0.61.0"
        args = self.arguments(root / "evidence")
        args.version = fake.version
        staged = root / "dist/image-bin"
        staged.mkdir(parents=True)
        binary = staged / name
        binary.write_bytes(b"staged runtime")
        binary.chmod(0o755)
        digest = hashlib.sha256(binary.read_bytes()).hexdigest()
        sums = staged / "SHA256SUMS"
        sums.write_text(f"{digest}  {name}\n", encoding="utf-8")
        args.service_fixture_image = "sha256:" + "e" * 64
        args.service_python_root = root / "python"
        args.service_binaries = root / "service-binaries"
        python = args.service_python_root / "cpython-test/bin/python3.13"
        python.parent.mkdir(parents=True)
        python.write_text("fixture", encoding="utf-8")
        return fake, args, digest, sums

    def standard_service_fixture(self, root: Path) -> tuple[FakeCommands, argparse.Namespace]:
        fake, args, _, sums = self.service_runtime_fixture(root)
        fake.version = args.version = "0.63.0"
        fake.roster = tuple(sorted(release_candidate._candidate_image_names(fake.version)))
        fake.service_commands = MODULE.release_roster.SERVICE_COMMANDS.copy()
        tools = sums.parent / "registry-service-tools"
        tools.write_bytes(b"staged tools")
        tools.chmod(0o755)
        with sums.open("a") as stream:
            stream.write(f"{hashlib.sha256(tools.read_bytes()).hexdigest()}  {tools.name}\n")
        return fake, args

    def test_standard_images_verify_and_report_every_command(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            fake, args = self.standard_service_fixture(root)
            with (
                mock.patch.object(MODULE, "ROOT", root),
                mock.patch.object(MODULE, "run_command", side_effect=fake),
            ):
                MODULE.collect(args)
            verified = [
                cmd for cmd, _ in fake.calls if "verify-service-runtime-image.py" in cmd[1]
            ]
            self.assertEqual(
                [cmd[cmd.index("--name") + 1] for cmd in verified],
                ["registry-service-runtime", "registry-service-tools"],
            )
            runtime, tools = verified
            self.assertIn("--ready", runtime)
            self.assertEqual(runtime[runtime.index("--rstack") + 1], str(root / "dist/bin/rstack-v0.63.0-linux-amd64"))
            self.assertIn("--postgres-bin-dir", runtime)
            self.assertNotIn("--ready", tools)
            for command in verified:
                self.assertIn("--smoke", command)
                self.assertEqual(command[command.index("--version") + 1], "0.63.0")
                self.assertEqual(command[command.index("--checksums") + 1], str(root / "dist/image-bin/SHA256SUMS"))
            expected = {f"{name}.json" for name in fake.roster}
            for image, commands in fake.service_commands.items():
                for command in commands:
                    report = f"{image}.{command}.json"
                    expected.add(report)
                    contents = json.loads((args.output / "exposure" / report).read_text())
                    self.assertEqual(contents["image"], image)
                    self.assertEqual(contents["executable"], f"/usr/local/bin/{command}")
            self.assertEqual(expected, {p.name for p in (args.output / "exposure").iterdir()})

    def test_standard_images_refuse_an_incomplete_or_mixed_roster_before_building(self) -> None:
        for change in ("missing tools", "individual image"):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                fake, args = self.standard_service_fixture(root)
                if change == "missing tools":
                    fake.roster = tuple(n for n in fake.roster if n != "registry-service-tools")
                else:
                    fake.roster += ("discovery",)
                with (
                    mock.patch.object(MODULE, "ROOT", root),
                    mock.patch.object(MODULE, "run_command", side_effect=fake),
                    self.assertRaisesRegex(MODULE.EvidenceError, "roster"),
                ):
                    MODULE.collect(args)
                self.assertFalse(args.output.exists())

    def test_missing_shared_tool_never_seals_collection(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            fake, args = self.standard_service_fixture(root)
            name = "registry-service-tools"
            fake.service_commands[name] = tuple(
                cmd for cmd in fake.service_commands[name] if cmd != "discoveryctl"
            )
            with (
                mock.patch.object(MODULE, "ROOT", root),
                mock.patch.object(MODULE, "run_command", side_effect=fake),
                self.assertRaisesRegex(MODULE.EvidenceError, f"{name} command discoveryctl failed"),
            ):
                MODULE.collect(args)
            self.assertFalse((args.output / "collection.json").exists())

    def test_service_runtime_proves_signed_response_from_verified_local_image(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            fake, args, _, _ = self.service_runtime_fixture(root)
            with (
                mock.patch.object(MODULE, "ROOT", root),
                mock.patch.object(MODULE, "run_command", side_effect=fake),
            ):
                MODULE.collect(args)
            commands = [command for command, _ in fake.calls]
            config = next(
                command for command in commands
                if command[:3] == ["crane", "config", "--insecure"]
            )
            local_id = next(
                command for command in commands
                if command[:3] == ["docker", "image", "inspect"]
                and "{{.Id}}" in command
            )
            probe = next(
                command for command in commands
                if any(Path(part).name == "production_image.py" for part in command)
            )
            self.assertLess(commands.index(config), commands.index(local_id))
            self.assertLess(commands.index(local_id), commands.index(probe))
            self.assertIn("--image", probe)
            self.assertEqual("sha256:" + "d" * 64, probe[probe.index("--image") + 1])
            self.assertEqual(args.service_fixture_image, probe[probe.index("--fixture-image") + 1])
            self.assertNotIn("--reviewed-notice-receipt", probe)
            probe_details = fake.calls[commands.index(probe)][1]
            self.assertEqual(
                str(args.service_python_root / "lib"), probe_details["env"]["PYTHONPATH"]
            )
            receipt = json.loads(
                (args.output / "service-runtime/signed-evidence.json").read_text()
            )
            self.assertEqual(receipt["image_digest"], fake.digest)
            self.assertEqual(receipt["image_id"], "sha256:" + "d" * 64)
            self.assertEqual(receipt["revision"], fake.revision)
            self.assertEqual(receipt["signed_evidence_status"], 200)
            self.assertEqual(receipt["signed_evidence_content_type"], "application/jose+json")

    def test_service_runtime_accepts_one_interpreter_with_a_directory_alias(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            fake, args, _, _ = self.service_runtime_fixture(root)
            (args.service_python_root / "cpython-minor-alias").symlink_to(
                "cpython-test", target_is_directory=True
            )
            with (
                mock.patch.object(MODULE, "ROOT", root),
                mock.patch.object(MODULE, "run_command", side_effect=fake),
            ):
                MODULE.collect(args)
            self.assertTrue((args.output / "service-runtime/signed-evidence.json").is_file())

    def test_service_runtime_refuses_two_distinct_interpreters(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            fake, args, _, _ = self.service_runtime_fixture(root)
            other = args.service_python_root / "cpython-other/bin/python3.13"
            other.parent.mkdir(parents=True)
            other.write_text("other interpreter", encoding="utf-8")
            with (
                mock.patch.object(MODULE, "ROOT", root),
                mock.patch.object(MODULE, "run_command", side_effect=fake),
                self.assertRaisesRegex(MODULE.EvidenceError, "one portable Python 3.13"),
            ):
                MODULE.collect(args)
            self.assertFalse((args.output / "service-runtime/signed-evidence.json").exists())

    def test_service_runtime_probe_failure_cleans_exact_image_without_receipt(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            fake, args, _, _ = self.service_runtime_fixture(root)
            fake.fail_tool = "python3.13"
            with (
                mock.patch.object(MODULE, "ROOT", root),
                mock.patch.object(MODULE, "run_command", side_effect=fake),
                self.assertRaisesRegex(MODULE.EvidenceError, "signed Evidence image exercise failed"),
            ):
                MODULE.collect(args)
            self.assertFalse((args.output / "service-runtime/signed-evidence.json").exists())
            self.assertFalse((args.output / "collection.json").exists())
            self.assertTrue(
                any(command[:3] == ["docker", "image", "rm"] for command, _ in fake.calls)
            )

    def test_service_runtime_probe_failure_names_known_stage_without_raw_output(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            fake, args, _, _ = self.service_runtime_fixture(root)
            fake.fail_tool = "python3.13"
            fake.failure_stderr = (
                "private subprocess detail\n"
                "Traceback (most recent call last):\n"
                "RuntimeError: fixture failed during signed Evidence answers\n"
            )
            with (
                mock.patch.object(MODULE, "ROOT", root),
                mock.patch.object(MODULE, "run_command", side_effect=fake),
                self.assertRaises(MODULE.EvidenceError) as raised,
            ):
                MODULE.collect(args)
            self.assertIn("signed Evidence answers", str(raised.exception))
            self.assertNotIn("private subprocess detail", str(raised.exception))
            self.assertFalse((args.output / "service-runtime/signed-evidence.json").exists())

    def test_service_runtime_probe_failure_keeps_unknown_output_private(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            fake, args, _, _ = self.service_runtime_fixture(root)
            fake.fail_tool = "python3.13"
            fake.failure_stderr = "private subprocess detail\n"
            with (
                mock.patch.object(MODULE, "ROOT", root),
                mock.patch.object(MODULE, "run_command", side_effect=fake),
                self.assertRaises(MODULE.EvidenceError) as raised,
            ):
                MODULE.collect(args)
            self.assertIn("probe exit 17", str(raised.exception))
            self.assertNotIn("private subprocess detail", str(raised.exception))

    def test_service_runtime_refuses_missing_completion_marker_without_output(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            fake, args, _, _ = self.service_runtime_fixture(root)
            fake.probe_stdout = "private unexpected output\n"
            with (
                mock.patch.object(MODULE, "ROOT", root),
                mock.patch.object(MODULE, "run_command", side_effect=fake),
                self.assertRaises(MODULE.EvidenceError) as raised,
            ):
                MODULE.collect(args)
            self.assertIn("completion marker mismatch", str(raised.exception))
            self.assertNotIn("private unexpected output", str(raised.exception))

    def test_service_runtime_refuses_extra_output_after_completion_marker(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            fake, args, _, _ = self.service_runtime_fixture(root)
            fake.probe_stdout += "private extra output\n"
            with (
                mock.patch.object(MODULE, "ROOT", root),
                mock.patch.object(MODULE, "run_command", side_effect=fake),
                self.assertRaises(MODULE.EvidenceError) as raised,
            ):
                MODULE.collect(args)
            self.assertIn("completion marker mismatch", str(raised.exception))
            self.assertNotIn("private extra output", str(raised.exception))
            self.assertFalse((args.output / "service-runtime/signed-evidence.json").exists())

    def test_service_runtime_reports_last_known_traceback_stage(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            fake, args, _, _ = self.service_runtime_fixture(root)
            fake.fail_tool = "python3.13"
            fake.failure_stderr = (
                "RuntimeError: fixture failed during Evidence package preparation\n"
                "RuntimeError: Evidence failed to drain\n"
            )
            with (
                mock.patch.object(MODULE, "ROOT", root),
                mock.patch.object(MODULE, "run_command", side_effect=fake),
                self.assertRaises(MODULE.EvidenceError) as raised,
            ):
                MODULE.collect(args)
            self.assertIn("Evidence drain", str(raised.exception))
            self.assertNotIn("fixture preparation", str(raised.exception))

    def test_service_runtime_refuses_live_probe_before_oci_identity_validation(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            fake, args, _, _ = self.service_runtime_fixture(root)
            fake.wrong_source = True
            with (
                mock.patch.object(MODULE, "ROOT", root),
                mock.patch.object(MODULE, "run_command", side_effect=fake),
                self.assertRaisesRegex(MODULE.EvidenceError, "org.opencontainers.image.source"),
            ):
                MODULE.collect(args)
            self.assertFalse(
                any(
                    any(Path(part).name == "production_image.py" for part in command)
                    for command, _ in fake.calls
                )
            )
            self.assertFalse((args.output / "service-runtime/signed-evidence.json").exists())

    def test_service_runtime_verifies_staged_bytes_before_registry_copy(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            fake, args, digest, _ = self.service_runtime_fixture(root)
            with (
                mock.patch.object(MODULE, "ROOT", root),
                mock.patch.object(MODULE, "run_command", side_effect=fake),
            ):
                MODULE.collect(args)
            commands = [command for command, _ in fake.calls]
            build, details = next(
                call for call in fake.calls if Path(call[0][0]).name == "build-release-image.sh"
            )
            verify = next(
                command for command in commands
                if "verify-service-runtime-image.py" in command[1]
            )
            self.assertEqual(
                details["env"]["RELEASE_IMAGE_OCI_LAYOUT"], verify[verify.index("--layout") + 1]
            )
            self.assertEqual(build[-1], verify[verify.index("--metadata") + 1])
            self.assertEqual(digest, verify[verify.index("--binary-sha256") + 1])
            self.assertEqual(fake.revision, verify[verify.index("--revision") + 1])
            self.assertEqual(fake.version, verify[verify.index("--version") + 1])
            self.assertIn("--smoke", verify)
            transfer = next(command for command in commands if command[:2] == ["oras", "cp"])
            self.assertLess(commands.index(build), commands.index(verify))
            self.assertLess(commands.index(verify), commands.index(transfer))
            self.assertTrue((args.output / "exposure/registry-service-runtime.json").is_file())

    def test_verifier_diagnostic_limits_output_and_names_uncaught_errors(self) -> None:
        traceback = "Traceback (most recent call last):\n  internal path\nRuntimeError: container output\n"
        self.assertEqual(MODULE.verifier_diagnostic(traceback), "RuntimeError")
        self.assertEqual(
            MODULE.verifier_diagnostic(traceback + "some_output\n"),
            "unexpected verifier exception",
        )
        self.assertEqual(MODULE.verifier_diagnostic("x" * 500 + "\nprivate"), "x" * 400)
        self.assertEqual(MODULE.verifier_diagnostic(" \n"), "no diagnostic")

    def test_service_runtime_verification_failure_stops_before_registry_copy(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            fake, args, _, _ = self.service_runtime_fixture(root)
            fake.fail_prefix = (sys.executable, str(root / "release/scripts/verify-service-runtime-image.py"))
            with (
                mock.patch.object(MODULE, "ROOT", root),
                mock.patch.object(MODULE, "run_command", side_effect=fake),
                mock.patch.object(MODULE, "parse_args", return_value=args),
                mock.patch.object(sys, "stderr", new_callable=io.StringIO) as diagnostic,
            ):
                self.assertEqual(MODULE.main([]), 1)
            self.assertIn("registry-service-runtime verifier exited 17: synthetic failure", diagnostic.getvalue())
            self.assertNotIn("extra container output", diagnostic.getvalue())
            self.assertFalse(any(cmd[0] == "oras" for cmd, _ in fake.calls))
            self.assertFalse((args.output / "collection.json").exists())

    def test_service_runtime_rejects_missing_wrong_or_duplicate_staged_checksum(self) -> None:
        for condition in ("missing", "wrong", "duplicate"):
            with self.subTest(condition=condition), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                fake, args, digest, sums = self.service_runtime_fixture(root)
                line = sums.read_text(encoding="utf-8")
                sums.write_text(
                    {"missing": "", "wrong": line.replace(digest, "0" * 64), "duplicate": line * 2}[condition],
                    encoding="utf-8",
                )
                with (
                    mock.patch.object(MODULE, "ROOT", root),
                    mock.patch.object(MODULE, "run_command", side_effect=fake),
                    self.assertRaisesRegex(MODULE.EvidenceError, "registry-service-runtime.*checksum"),
                ):
                    MODULE.collect(args)
                self.assertFalse(any(cmd[0] == "oras" for cmd, _ in fake.calls))
                self.assertFalse((args.output / "collection.json").exists())

    def test_collects_every_owned_image_with_exact_daemon_context(self) -> None:
        fake = FakeCommands()
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "evidence"
            with mock.patch.object(MODULE, "run_command", side_effect=fake):
                MODULE.collect(self.arguments(output))

            manifest = json.loads((output / "collection.json").read_text())
            self.assertEqual(
                [image["name"] for image in manifest["images"]], list(fake.roster)
            )
            self.assertFalse(manifest["publication_eligible"])
            self.assertFalse(manifest["advisory_accepted"])
            self.assertEqual(fake.revision, manifest["revision"])
            self.assertEqual(
                sorted(path.name for path in (output / "rootfs").glob("*.tar")),
                [f"{name}.tar" for name in sorted(fake.roster)],
            )
            builds = [
                (command, details)
                for command, details in fake.calls
                if Path(command[0]).name == "build-release-image.sh"
            ]
            self.assertEqual([command[1] for command, _ in builds], list(fake.roster))
            for command, details in builds:
                self.assertEqual(fake.source, command[3])
                self.assertEqual(fake.revision, command[4])
                self.assertEqual(fake.version, command[5])
                self.assertEqual(
                    "rehearsal-builder", details["env"]["RELEASE_BUILDX_BUILDER"]
                )
                self.assertTrue(
                    details["env"]["RELEASE_IMAGE_OCI_LAYOUT"].endswith(".oci")
                )
            syft_calls = [
                (command, details)
                for command, details in fake.calls
                if command[0] == "syft"
            ]
            syft = [command for command, _ in syft_calls]
            grype = [
                command
                for command, _ in fake.calls
                if command[0] == "grype" and command[1].startswith("docker:")
            ]
            self.assertEqual(len(syft), len(fake.roster))
            self.assertEqual(len(grype), len(fake.roster))
            self.assertTrue(
                all(
                    command[1].startswith("docker:127.0.0.1:")
                    for command in syft + grype
                )
            )
            self.assertTrue(
                all(command[1].endswith("@" + fake.digest) for command in syft + grype)
            )
            for _command, details in syft_calls:
                self.assertEqual(details["env"]["SYFT_FILE_METADATA_SELECTION"], "all")
                self.assertEqual(details["env"]["SYFT_FILE_METADATA_DIGESTS"], "sha256")
            self.assertEqual(
                sorted(path.name for path in (output / "exposure").iterdir()),
                [f"{name}.json" for name in sorted(fake.roster)],
            )
            for name in fake.roster:
                report_path = output / f"exposure/{name}.json"
                expected = {
                    "content": f"{name} executable",
                    "executable": f"/usr/local/bin/{name}",
                    "image": name,
                }
                self.assertEqual(json.loads(report_path.read_text()), expected)
                self.assertEqual(
                    report_path.read_text(),
                    json.dumps(expected, indent=2, sort_keys=True) + "\n",
                )
            self.assertEqual(
                [entry["image"] for entry in self.analyzed], list(fake.roster)
            )
            for entry in self.analyzed:
                self.assertFalse(entry["path"].exists())
                self.assertNotEqual(entry["path"].parent, output)
            self.assertNotIn("exposure", manifest)

    def test_missing_binutils_fails_before_local_resources(self) -> None:
        fake = FakeCommands()
        failure = MODULE.image_exposure.ExposureError(
            "ELF exposure analysis requires binutils; missing: objdump, readelf"
        )
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "evidence"
            with mock.patch.object(
                MODULE.image_exposure, "require_binutils", side_effect=failure
            ):
                with mock.patch.object(MODULE, "run_command", side_effect=fake):
                    with self.assertRaisesRegex(
                        MODULE.EvidenceError, "binutils; missing: objdump, readelf"
                    ):
                        MODULE.collect(self.arguments(output))
            self.assertFalse(output.exists())
        self.assertEqual(fake.calls, [])

    def test_relative_entrypoint_never_seals_collection(self) -> None:
        fake = FakeCommands(relative_entrypoint=True)
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "evidence"
            with mock.patch.object(MODULE, "run_command", side_effect=fake):
                with self.assertRaisesRegex(
                    MODULE.EvidenceError, "absolute Entrypoint"
                ):
                    MODULE.collect(self.arguments(output))
            self.assertFalse((output / "collection.json").exists())
            self.assertEqual(list((output / "exposure").iterdir()), [])
        self.assertTrue(
            any(command[:3] == ["docker", "rm", "--force"] for command, _ in fake.calls)
        )
        self.assertEqual(self.analyzed, [])

    def test_entrypoint_config_shapes_are_refused(self) -> None:
        for entrypoint in (None, [], "/usr/local/bin/relay", [7], ["/usr/\0bin"]):
            with self.subTest(entrypoint=entrypoint):
                with tempfile.TemporaryDirectory() as temporary:
                    path = Path(temporary) / "config.json"
                    config = {} if entrypoint is None else {"Entrypoint": entrypoint}
                    path.write_text(json.dumps({"config": config}), encoding="utf-8")
                    with self.assertRaisesRegex(
                        MODULE.EvidenceError, "absolute Entrypoint"
                    ):
                        MODULE.entrypoint_executable(path)

    def test_missing_entrypoint_member_never_seals_collection(self) -> None:
        fake = FakeCommands(omit_executable=True)
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "evidence"
            with mock.patch.object(MODULE, "run_command", side_effect=fake):
                with self.assertRaisesRegex(
                    MODULE.EvidenceError,
                    "ELF exposure report for breg failed: .*does not exist",
                ):
                    MODULE.collect(self.arguments(output))
            self.assertFalse((output / "collection.json").exists())
            self.assertEqual(list((output / "exposure").iterdir()), [])
        self.assertEqual(self.analyzed, [])

    def test_exposure_analysis_failure_never_seals_collection(self) -> None:
        fake = FakeCommands()
        failure = MODULE.image_exposure.ExposureError(
            "objdump failed with exit status 1: synthetic failure"
        )
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "evidence"
            with mock.patch.object(
                MODULE.image_exposure, "analyze_executable", side_effect=failure
            ):
                with mock.patch.object(MODULE, "run_command", side_effect=fake):
                    with self.assertRaisesRegex(
                        MODULE.EvidenceError,
                        "ELF exposure report for breg failed: objdump failed",
                    ):
                        MODULE.collect(self.arguments(output))
            self.assertFalse((output / "collection.json").exists())
            self.assertEqual(list((output / "exposure").iterdir()), [])
            self.assertEqual(list((output / "rootfs").iterdir()), [output / "rootfs/breg.tar"])
        self.assertTrue(
            any(command[:3] == ["docker", "image", "rm"] for command, _ in fake.calls)
        )

    def test_current_database_status_checksum_and_age_boundary(self) -> None:
        built = datetime(2026, 9, 6, tzinfo=timezone.utc)
        descriptor = {
            "db": {
                "status": {
                    "built": built.isoformat(),
                    "from": "https://example.invalid/db?checksum=sha256%3A" + "A" * 64,
                }
            }
        }
        with mock.patch.object(
            MODULE.time, "time", return_value=built.timestamp() + 259200
        ):
            MODULE.validate_grype_database(descriptor)
        for age in (-1, 259201):
            with self.subTest(age=age):
                with mock.patch.object(
                    MODULE.time, "time", return_value=built.timestamp() + age
                ):
                    with self.assertRaisesRegex(MODULE.EvidenceError, "database"):
                        MODULE.validate_grype_database(descriptor)

    def test_invalid_grype_database_never_seals_collection(self) -> None:
        fresh = datetime.now(timezone.utc).isoformat()
        checksum = "sha256:" + "f" * 64
        for database in (
            {},
            {"built": fresh},
            {"built": fresh, "checksum": ""},
            {"built": "2020-01-01T00:00:00Z", "checksum": checksum},
            {"built": "2999-01-01T00:00:00Z", "checksum": checksum},
            {"built": "not-a-date", "checksum": checksum},
        ):
            with self.subTest(database=database):
                fake = FakeCommands(grype_db=database)
                with tempfile.TemporaryDirectory() as temporary:
                    output = Path(temporary) / "evidence"
                    with mock.patch.object(MODULE, "run_command", side_effect=fake):
                        with self.assertRaisesRegex(MODULE.EvidenceError, "database"):
                            MODULE.collect(self.arguments(output))
                    self.assertFalse((output / "collection.json").exists())

    def test_command_failure_propagates_and_cleans_local_resources(self) -> None:
        fake = FakeCommands(fail_tool="syft")
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "evidence"
            with mock.patch.object(MODULE, "run_command", side_effect=fake):
                with self.assertRaises(subprocess.CalledProcessError):
                    MODULE.collect(self.arguments(output))
        calls = [command for command, _ in fake.calls]
        self.assertTrue(
            any(command[:3] == ["docker", "image", "rm"] for command in calls)
        )
        self.assertTrue(
            any(command[:3] == ["docker", "rm", "--force"] for command in calls)
        )
        builds = [
            command
            for command in calls
            if Path(command[0]).name == "build-release-image.sh"
        ]
        self.assertEqual([command[1] for command in builds], ["breg"])

    def test_checked_out_source_mismatch_fails_before_local_resources(self) -> None:
        fake = FakeCommands()
        fake.revision = "d" * 40
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "evidence"
            with mock.patch.object(MODULE, "run_command", side_effect=fake):
                with self.assertRaisesRegex(MODULE.EvidenceError, "checked-out source"):
                    MODULE.collect(self.arguments(output))
        self.assertFalse(
            any(command[:2] == ["docker", "run"] for command, _ in fake.calls)
        )

    def test_post_pull_inspection_failure_removes_the_pulled_digest(self) -> None:
        fake = FakeCommands(fail_prefix=("docker", "image", "inspect"))
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "evidence"
            with mock.patch.object(MODULE, "run_command", side_effect=fake):
                with self.assertRaises(subprocess.CalledProcessError):
                    MODULE.collect(self.arguments(output))
        calls = [command for command, _ in fake.calls]
        pull = next(command for command in calls if command[:2] == ["docker", "pull"])
        self.assertIn(
            ["docker", "image", "rm", "--force", pull[-1]],
            calls,
        )

    def test_authoritative_config_identity_mismatch_fails_closed(self) -> None:
        fake = FakeCommands(wrong_source=True)
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "evidence"
            with mock.patch.object(MODULE, "run_command", side_effect=fake):
                with self.assertRaisesRegex(MODULE.EvidenceError, "image.source"):
                    MODULE.collect(self.arguments(output))
        self.assertTrue(
            any(command[:3] == ["docker", "rm", "--force"] for command, _ in fake.calls)
        )

    def test_scanner_image_identity_mismatch_fails_closed(self) -> None:
        fake = FakeCommands(wrong_grype_layers=True)
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "evidence"
            with mock.patch.object(MODULE, "run_command", side_effect=fake):
                with self.assertRaisesRegex(
                    MODULE.EvidenceError, "different image layers"
                ):
                    MODULE.collect(self.arguments(output))


if __name__ == "__main__":
    main()
