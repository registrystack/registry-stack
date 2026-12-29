#!/usr/bin/env python3
"""Prove grouped PostgreSQL lanes preserve the owned test/feature inventory."""

from __future__ import annotations

from collections import Counter
import importlib.util
import itertools
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import yaml

sys.dont_write_bytecode = True
SCRIPT_DIR = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("breg_postgres_inventory", SCRIPT_DIR / "validate_product.py")
assert SPEC is not None and SPEC.loader is not None
VALIDATOR = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(VALIDATOR)
RUNNER = SCRIPT_DIR / "test-postgres.sh"
ACTION_EXAMPLES_RUNNER = SCRIPT_DIR / "test-immediate-action-examples.sh"


class PostgresRunnerTests(unittest.TestCase):
    def run_lane(self, *arguments: str, database: bool = True, fail: bool = False, fail_build: bool = False, fail_on: str | None = None, preexisting_python: bool = False, cargo_target_dir: bool = True, runner: Path = RUNNER, shell: Path | None = None):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            log = root / "cargo.jsonl"
            cargo = root / "cargo"
            cargo.write_text(
                "#!/usr/bin/env python3\n"
                "import json, os, sys\n"
                "with open(os.environ['BREG_RUNNER_TEST_LOG'], 'a') as log:\n"
                "    log.write(json.dumps(sys.argv[1:]) + '\\n')\n"
                "sys.exit(17 if os.environ.get('BREG_RUNNER_TEST_FAIL') == '1' else 0)\n",
                encoding="utf-8",
            )
            cargo.write_text(cargo.read_text().replace(
                "sys.exit(17 if", "if sys.argv[1] == 'build':\n"
                "    if os.environ.get('BREG_RUNNER_TEST_FAIL_BUILD') == '1': sys.exit(19)\n"
                "    for target in reversed([value for flag, value in zip(sys.argv, sys.argv[1:]) if flag == '--bin']):\n"
                "        executable = os.environ[f'BREG_RUNNER_TEST_{target.upper()}_BINARY']\n"
                "        print(json.dumps({'reason': 'compiler-artifact', 'target': {'name': target}, 'executable': executable}))\n"
                "if '--test' in sys.argv and (\n"
                "    'postgres_record_timer_operator' in sys.argv\n"
                "    or 'production_hook_replays_through_configured_bregctl' in sys.argv\n"
                "    or 'history_erase_previews_then_applies_through_configured_bregctl' in sys.argv\n"
                "    or 'proposal_retention_erase_previews_then_applies_through_configured_bregctl' in sys.argv\n"
                "    or 'evidence_retention_previews_then_applies_through_configured_bregctl' in sys.argv\n"
                "    or 'idempotency_retention_previews_then_applies_through_configured_bregctl' in sys.argv\n"
                "    or 'postgres_external_projection' in sys.argv\n"
                "):\n"
                "    assert os.environ.get('BREG_TEST_BREGCTL_BINARY') == os.environ['BREG_RUNNER_TEST_BREGCTL_BINARY']\n"
                "if '--test' in sys.argv and 'postgres_action_evidence' in sys.argv:\n"
                "    assert os.environ.get('BREG_TEST_EVIDENCE_BINARY') == os.environ['BREG_RUNNER_TEST_EVIDENCE_BINARY']\n"
                "    assert os.environ.get('BREG_TEST_EVIDENCECTL_BINARY') == os.environ['BREG_RUNNER_TEST_EVIDENCECTL_BINARY']\n"
                "    assert os.environ.get('BREG_TEST_PYTHON_BINARY') == os.environ['BREG_RUNNER_TEST_PYTHON_BINARY']\n"
                "if os.environ.get('BREG_RUNNER_TEST_FAIL_ON') and os.environ['BREG_RUNNER_TEST_FAIL_ON'] in sys.argv:\n"
                "    sys.exit(17)\n"
                "sys.exit(17 if"
            ))
            cargo.chmod(0o755)
            evidence = root / "configured target with spaces" / "debug" / "evidence"
            evidence.parent.mkdir(parents=True)
            evidence.write_text("#!/bin/sh\nexit 0\n")
            evidence.chmod(0o755)
            evidencectl = root / "configured target with spaces" / "debug" / "evidencectl"
            evidencectl.write_text("#!/bin/sh\nexit 0\n")
            evidencectl.chmod(0o755)
            bregctl = root / "configured target with spaces" / "debug" / "bregctl"
            bregctl.write_text("#!/bin/sh\nexit 0\n")
            bregctl.chmod(0o755)
            target = root / ("target with spaces" if cargo_target_dir else "target")
            python_binary = target / "breg-test-python" / "bin" / "python"
            if preexisting_python:
                python_binary.parent.mkdir(parents=True)
                python_binary.write_text(
                    "#!/usr/bin/env python3\n"
                    "import json, os, sys\n"
                    "if sys.argv[1:2] != ['-c']:\n"
                    "    with open(os.environ['BREG_RUNNER_TEST_LOG'], 'a') as log:\n"
                    "        log.write(json.dumps(['python', *sys.argv[1:]]) + '\\n')\n"
                )
                python_binary.chmod(0o755)
            uv = root / "uv"
            uv.write_text(
                "#!/usr/bin/env python3\n"
                "from pathlib import Path\n"
                "import os, sys\n"
                "if os.environ.get('BREG_RUNNER_TEST_FORBID_UV') == '1': raise SystemExit(23)\n"
                "expected = Path(os.environ['BREG_RUNNER_TEST_PYTHON_BINARY'])\n"
                "if sys.argv[1] == 'venv':\n"
                "    assert sys.argv[2] == '--clear'\n"
                "    assert Path(sys.argv[3]) == expected.parents[1]\n"
                "    python = Path(sys.argv[3]) / 'bin' / 'python'\n"
                "    python.parent.mkdir(parents=True)\n"
                "    python.write_text(\"#!/usr/bin/env python3\\nimport json, os, sys\\nif sys.argv[1:2] != ['-c']:\\n    with open(os.environ['BREG_RUNNER_TEST_LOG'], 'a') as log:\\n        log.write(json.dumps(['python', *sys.argv[1:]]) + '\\\\n')\\n\")\n"
                "    python.chmod(0o755)\n"
                "else:\n"
                "    assert sys.argv[1:3] == ['pip', 'install']\n"
                "    assert sys.argv[3] == '--python'\n"
                "    assert Path(sys.argv[4]) == expected\n"
                "    assert sys.argv[5] == 'PyYAML==6.0.2'\n"
            )
            uv.chmod(0o755)
            environment = os.environ.copy()
            environment.update(
                PATH=f"{root}{os.pathsep}{environment['PATH']}",
                BREG_RUNNER_TEST_LOG=str(log),
                CARGO_TARGET_DIR=str(root / "target with spaces"),
                BREG_RUNNER_TEST_EVIDENCE_BINARY=str(evidence),
                BREG_RUNNER_TEST_EVIDENCECTL_BINARY=str(evidencectl),
                BREG_RUNNER_TEST_PYTHON_BINARY=str(python_binary),
                BREG_RUNNER_TEST_FORBID_UV="1" if preexisting_python else "0",
                BREG_RUNNER_TEST_BREGCTL_BINARY=str(bregctl),
                BREG_RUNNER_TEST_FAIL="1" if fail else "0",
                BREG_RUNNER_TEST_FAIL_BUILD="1" if fail_build else "0",
                BREG_RUNNER_TEST_FAIL_ON=fail_on or "",
            )
            if not cargo_target_dir:
                environment.pop("CARGO_TARGET_DIR")
            environment.pop("BREG_TEST_DATABASE_URL", None)
            environment.pop("BREG_TEST_BREGCTL_BINARY", None)
            if database:
                environment["BREG_TEST_DATABASE_URL"] = "postgresql://fixture.invalid/test"
            result = subprocess.run(
                [*([str(shell)] if shell else []), str(runner), *arguments], env=environment,
                cwd=None if cargo_target_dir else root,
                capture_output=True, text=True, check=False,
            )
            calls = [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []
        return result, calls

    def load_ci_changes(self):
        spec = importlib.util.spec_from_file_location(
            "ci_changes", SCRIPT_DIR.parents[2] / ".github/scripts/ci_changes.py"
        )
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
        return module

    def shard_lanes(self, count=None):
        count = count or self.load_ci_changes().BREG_POSTGRES_SHARDS
        return [f"postgres:{index}/{count}" for index in range(1, count + 1)]

    def inventory(self, calls):
        commands = []
        for call in calls:
            if call[0] == "python":
                self.assertEqual(
                    [
                        "python",
                        "products/breg/acceptance/farmer-landholding-evidence/evidence/tests/test-provider-pack.py",
                    ],
                    call,
                )
                continue
            if call[0] == "build":
                self.assertIn(call, (
                    ["build", "--locked", "-p", "registry-bregctl", "--bin", "bregctl", "--features", "registry-breg/postgres-test", "--message-format=json"],
                    ["build", "--locked", "-p", "registry-evidence", "-p", "registry-evidencectl",
                     "--bin", "evidence", "--bin", "evidencectl", "--message-format=json"],
                ))
                continue
            command = " ".join(["cargo", *call])
            if command in VALIDATOR.POSTGRES_FILTERED_COMMANDS:
                commands.append(command)
                continue
            self.assertEqual(["test", "--locked", "-p"], call[:3])
            self.assertIn(call[3], VALIDATOR.POSTGRES_TEST_PACKAGES)
            self.assertEqual("--features", call[4])
            targets = call[6:]
            if targets[-2:] in (["--", "--test-threads=1"], ["--", "--test-threads=2"]):
                targets = targets[:-2]
            self.assertTrue(targets)
            self.assertEqual(0, len(targets) % 2)
            self.assertTrue(all(flag == "--test" for flag in targets[::2]))
            commands.extend(" ".join(["cargo", *call[:6], "--test", target]) for target in targets[1::2])
        return Counter(commands)

    def test_record_timer_storage_target_runs_serially(self):
        result, calls = self.run_lane("--lane", "postgres")
        self.assertEqual(0, result.returncode, result.stderr)
        timer_calls = [
            call for call in calls
            if call[0] == "test" and "postgres_record_timers" in call
        ]
        self.assertEqual(1, len(timer_calls))
        self.assertEqual(
            ["--test", "postgres_record_timers", "--", "--test-threads=1"],
            timer_calls[0][6:],
        )

    def test_native_record_timer_targets_run_with_two_threads_in_their_shard(self):
        native = ("postgres_record_timer_native", "postgres_record_timer_metrics")
        result, calls = self.run_lane("--lane", "postgres")
        self.assertEqual(0, result.returncode, result.stderr)
        timer_calls = [
            call for call in calls
            if call[0] == "test" and any(target in call for target in native)
        ]
        self.assertEqual(
            [[
                "--test", "postgres_record_timer_native",
                "--test", "postgres_record_timer_metrics",
                "--", "--test-threads=2",
            ]],
            [call[6:] for call in timer_calls],
        )
        ci_changes = self.load_ci_changes()
        selected = Counter()
        for lane in (
            lane for lane in ci_changes.BREG_CONTRACTS_LANES if lane.startswith("postgres:")
        ):
            result, calls = self.run_lane("--lane", lane)
            self.assertEqual(0, result.returncode, result.stderr)
            for call in calls:
                for target in native:
                    if call[0] == "test" and target in call:
                        self.assertEqual(["--", "--test-threads=2"], call[-2:])
                        selected[target] += 1
        self.assertEqual(Counter(dict.fromkeys(native, 1)), selected)

    def test_default_and_partition_preserve_every_owned_target_and_feature_set(self):
        default_result, default = self.run_lane()
        explicit_result, explicit = self.run_lane("--lane", "all")
        ordinary_result, ordinary = self.run_lane("--lane", "postgres")
        server_result, server = self.run_lane("--lane", "runtime")
        for result in (default_result, explicit_result, ordinary_result, server_result):
            self.assertEqual(0, result.returncode, result.stderr)
        expected = Counter(VALIDATOR.POSTGRES_TEST_COMMANDS)
        self.assertEqual(expected, self.inventory(default))
        self.assertEqual(default, explicit)
        self.assertEqual(expected, self.inventory(ordinary) + self.inventory(server))
        self.assertFalse(self.inventory(ordinary) & self.inventory(server))
        self.assertEqual([shlex.split(
            "test --locked -p registry-breg --features runtime,tooling,schema "
            "--test http_auth --test http_read_only --test runtime_config "
            "--test startup_http --test startup_ordering --test check_matches_startup "
            "--test fixture_tooling"
        )], server)

    def test_each_lane_builds_the_crate_with_one_feature_set(self):
        # registry-breg takes minutes to build again for each feature set.
        for lane in (*self.shard_lanes(), "postgres", "runtime"):
            with self.subTest(lane=lane):
                result, calls = self.run_lane("--lane", lane)
                self.assertEqual(0, result.returncode, result.stderr)
                features = {
                    call[call.index("--features") + 1] for call in calls
                    if call[0] == "test" and call[3] == "registry-breg"
                }
                self.assertEqual(
                    {"runtime,tooling,schema" if lane == "runtime" else "postgres-test,tooling"},
                    features,
                )

    def test_real_operator_evidence_compiler_and_python_precede_proofs_and_are_absent_from_runtime_lane(self):
        result, calls = self.run_lane("--lane", "postgres")
        self.assertEqual(0, result.returncode, result.stderr)
        builds = [index for index, call in enumerate(calls) if call[0] == "build"]
        self.assertEqual(2, len(builds))
        operator = next(index for index, call in enumerate(calls) if "postgres_record_timer_operator" in call)
        webhook_replay = next(
            index
            for index, call in enumerate(calls)
            if "production_hook_replays_through_configured_bregctl" in call
        )
        history_erasure = next(
            index
            for index, call in enumerate(calls)
            if "history_erase_previews_then_applies_through_configured_bregctl" in call
        )
        proposal_retention = next(
            index
            for index, call in enumerate(calls)
            if "proposal_retention_erase_previews_then_applies_through_configured_bregctl" in call
        )
        external_projection = next(
            index
            for index, call in enumerate(calls)
            if "postgres_external_projection" in call
        )
        proof = next(index for index, call in enumerate(calls) if "postgres_action_evidence" in call)
        fixture_regression = next(index for index, call in enumerate(calls) if call[0] == "python")
        self.assertLess(builds[0], operator)
        self.assertLess(builds[0], webhook_replay)
        self.assertLess(builds[0], history_erasure)
        self.assertLess(builds[0], proposal_retention)
        self.assertLess(builds[0], external_projection)
        self.assertLess(builds[0], proof)
        self.assertLess(builds[1], proof)
        self.assertLess(builds[1], fixture_regression)
        self.assertLess(fixture_regression, proof)
        self.assertIn("postgres_action_evidence_targets", calls[proof])
        self.assertIn("postgres_action_evidence_retention", calls[proof])
        result, calls = self.run_lane("--lane", "runtime")
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertFalse(any(call[0] == "build" for call in calls))

    def assert_configured_bregctl_proof_runs_once_on_shard_one_and_propagates_failure(
        self, expected_call: list[str], fail_on: str
    ) -> None:
        first, *others = self.shard_lanes()
        for arguments in ((), ("--lane", "all"), ("--lane", "postgres"), ("--lane", first)):
            with self.subTest(selected=arguments):
                result, calls = self.run_lane(*arguments)
                self.assertEqual(0, result.returncode, result.stderr)
                self.assertEqual(1, calls.count(expected_call))
        for lane in (*others, "runtime"):
            with self.subTest(skipped=lane):
                result, calls = self.run_lane("--lane", lane)
                self.assertEqual(0, result.returncode, result.stderr)
                self.assertNotIn(expected_call, calls)
        for lane in ("postgres", first):
            with self.subTest(failed=lane):
                result, calls = self.run_lane("--lane", lane, fail_on=fail_on)
                self.assertEqual(17, result.returncode)
                self.assertEqual(expected_call, calls[-1])
                self.assertFalse(any("postgres_action_evidence" in call for call in calls))

    def test_configured_bregctl_history_erasure_proof_runs_once_on_shard_one_and_propagates_failure(self):
        self.assert_configured_bregctl_proof_runs_once_on_shard_one_and_propagates_failure(
            shlex.split(
                "test --locked -p registry-breg --features postgres-test,tooling "
                "--test postgres_history_erasure -- --ignored --exact "
                "history_erase_previews_then_applies_through_configured_bregctl"
            ),
            "history_erase_previews_then_applies_through_configured_bregctl",
        )

    def test_configured_bregctl_proposal_retention_proof_runs_once_on_shard_one_and_propagates_failure(self):
        self.assert_configured_bregctl_proof_runs_once_on_shard_one_and_propagates_failure(
            shlex.split(
                "test --locked -p registry-breg --features postgres-test,tooling "
                "--test postgres_native_retention -- --ignored --exact "
                "proposal_retention_erase_previews_then_applies_through_configured_bregctl"
            ),
            "proposal_retention_erase_previews_then_applies_through_configured_bregctl",
        )

    def test_configured_bregctl_external_projection_proof_runs_once_on_shard_one_and_propagates_failure(self):
        self.assert_configured_bregctl_proof_runs_once_on_shard_one_and_propagates_failure(
            shlex.split(
                "test --locked -p registry-breg --features postgres-test,tooling "
                "--test postgres_external_projection"
            ),
            "postgres_external_projection",
        )

    def test_valid_python_environment_is_reused_without_uv_reprovision(self):
        result, calls = self.run_lane("--lane", "postgres", preexisting_python=True)
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual(1, sum(call[0] == "python" for call in calls))

    def test_python_interpreter_path_is_absolute_without_a_configured_target_dir(self):
        # cargo runs the proof from the crate directory, so a relative
        # interpreter path under the default target dir would not resolve.
        result, calls = self.run_lane("--lane", "postgres", cargo_target_dir=False)
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertTrue(any("postgres_action_evidence" in call for call in calls))

    def test_sharded_lanes_partition_every_owned_target_exactly_once(self):
        ci_changes = self.load_ci_changes()
        selected = [
            lane for lane in ci_changes.BREG_CONTRACTS_LANES if lane.startswith("postgres:")
        ]
        self.assertEqual(self.shard_lanes(), selected)
        full_result, full_calls = self.run_lane("--lane", "postgres")
        self.assertEqual(0, full_result.returncode, full_result.stderr)
        expected = self.inventory(full_calls)
        # The runner balances any shard count, so a change of the count keeps
        # the inventory whole.
        for count in sorted({2, 3, 5, ci_changes.BREG_POSTGRES_SHARDS, 11}):
            lanes = self.shard_lanes(count)
            union = Counter()
            for index, lane in enumerate(lanes, start=1):
                with self.subTest(lane=lane):
                    result, calls = self.run_lane("--lane", lane)
                    self.assertEqual(0, result.returncode, result.stderr)
                    inventory = self.inventory(calls)
                    self.assertTrue(inventory)
                    self.assertFalse(inventory & union)
                    union += inventory
                    # The real bregctl build and the proofs that drive it stay
                    # on the first shard, the library tests on the second, and
                    # the real Evidence build and its proof on the last.
                    builds = [call for call in calls if call[0] == "build"]
                    self.assertEqual(
                        [index == 1, index == count],
                        [any(name in call for call in builds) for name in ("registry-bregctl", "registry-evidencectl")],
                    )
                    for command in VALIDATOR.POSTGRES_FILTERED_COMMANDS:
                        owner = 2 if command.endswith("--lib postgres_posture_") else 1
                        self.assertEqual(int(index == owner), inventory[command], command)
                    for target, owner in (
                        ("postgres_record_timer_operator", 1),
                        ("postgres_external_projection", 1),
                        ("postgres_action_evidence", count),
                        ("postgres_action_evidence_targets", count),
                        ("postgres_action_evidence_retention", count),
                    ):
                        command = (
                            "cargo test --locked -p registry-breg "
                            f"--features postgres-test,tooling --test {target}"
                        )
                        self.assertEqual(int(index == owner), inventory[command], command)
            self.assertEqual(expected, union)

    def test_shards_balance_the_measured_seconds_of_their_targets(self):
        source = RUNNER.read_text(encoding="utf-8")
        listed = re.search(r"^postgres_targets=\(\n(.*?)^\)$", source, re.MULTILINE | re.DOTALL).group(1)
        seconds = {
            name: int(value) for name, value in (entry.strip().split(":") for entry in listed.splitlines())
        }
        setting = {
            name: int(value) for name, value in re.findall(r"^(\w+_seconds)=([0-9]+)$", source, re.MULTILINE)
        }
        lanes = self.shard_lanes()
        loads = []
        for index, lane in enumerate(lanes, start=1):
            result, calls = self.run_lane("--lane", lane)
            self.assertEqual(0, result.returncode, result.stderr)
            targets = {
                target for call in calls if "--ignored" not in call and call[0] == "test"
                for flag, target in itertools.pairwise(call) if flag == "--test" and target in seconds
            }
            load = sum(seconds[target] + setting["program_seconds"] for target in targets)
            load += setting["first_shard_seconds"] if index == 1 else 0
            load += setting["second_shard_seconds"] if index == 2 else 0
            load += setting["last_shard_seconds"] if index == len(lanes) else 0
            loads.append(load)
        # The longest target is the floor of any split.
        self.assertLessEqual(max(loads), max(480, 1.15 * sum(loads) / len(loads)), loads)

    def test_a_database_target_without_measured_seconds_is_refused(self):
        source = RUNNER.read_text(encoding="utf-8")
        changed = source.replace("  postgres_mutation:8\n", "  postgres_mutation\n")
        self.assertNotEqual(source, changed)
        with tempfile.TemporaryDirectory() as directory:
            runner = Path(directory) / "test-postgres.sh"
            runner.write_text(changed, encoding="utf-8")
            runner.chmod(0o755)
            for lane in ("postgres", "postgres:1/3"):
                with self.subTest(lane=lane):
                    result, calls = self.run_lane("--lane", lane, runner=runner)
                    self.assertEqual(2, result.returncode)
                    self.assertIn("postgres_mutation needs its measured seconds", result.stderr)
                    self.assertEqual([], calls)

    def test_the_breg_rust_job_runs_the_server_targets_with_their_features(self):
        result, calls = self.run_lane("--lane", "runtime")
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual(1, len(calls))
        features = calls[0][calls[0].index("--features") + 1].split(",")
        ci_changes = self.load_ci_changes()
        part = ci_changes.RUST_TEST_PARTS["breg"]
        self.assertIn("registry-breg", part.packages)
        self.assertEqual(((), ()), (part.only, part.skip))
        self.assertLessEqual({f"registry-breg/{feature}" for feature in features}, set(part.features))
        # No lane repeats them.
        for lane in ci_changes.BREG_CONTRACTS_LANES:
            self.assertNotEqual("runtime", lane)

    def test_the_tls_proof_and_the_postgresql_18_steps_share_one_build(self):
        workflow = yaml.safe_load((SCRIPT_DIR.parents[2] / ".github/workflows/ci.yml").read_text())
        commands = "\n".join((
            *(step.get("run", "") for step in workflow["jobs"]["breg-postgres-18"]["steps"]),
            ACTION_EXAMPLES_RUNNER.read_text(encoding="utf-8"),
            (SCRIPT_DIR / "test-postgres-tls.sh").read_text(encoding="utf-8"),
        ))
        features = re.findall(r"cargo test --locked -p registry-breg --features (\S+)", commands)
        self.assertEqual(5, len(features))
        self.assertEqual({"postgres-test,tooling,postgres-tls-test"}, set(features))
        # postgres-test only adds to the code that opens and checks a
        # connection. A branch that it takes out would leave the proof testing
        # something other than the shipped engine.
        for module in ("config", "cancellation"):
            source = (SCRIPT_DIR.parents[2] / f"crates/registry-breg/src/postgres/{module}.rs").read_text(encoding="utf-8")
            self.assertNotRegex(source, r'not\((?:any\(|all\()?[^\n]*feature = "postgres-test"')

    def test_ci_feature_gate_models_the_real_postgres_shards(self):
        with patch.object(sys, "path", [str(SCRIPT_DIR.parents[2] / ".github/scripts"), *sys.path]):
            import check_breg_gated_tests as gate

        table = gate.feature_table(SCRIPT_DIR.parents[2] / "crates/registry-breg")
        modeled, _ = gate.source_invocations(RUNNER.read_text(), "runner", table)
        actual = []
        for lane in (*self.shard_lanes(), "runtime"):
            result, calls = self.run_lane("--lane", lane)
            self.assertEqual(0, result.returncode, result.stderr)
            for call in calls:
                if call[:4] == ["test", "--locked", "-p", "registry-breg"]:
                    invocation = gate.read_invocation(shlex.join(["cargo", *call]), "runner", table)
                    if invocation is not None:
                        actual.append(invocation)

        def selections(invocations):
            return Counter((target, call.features) for call in invocations for target in call.tests or ())

        self.assertEqual(selections(actual), selections(modeled))

    def test_runner_runs_under_the_bash_3_macos_ships(self):
        # A stock macOS `/usr/bin/env bash` finds bash 3.2, so the documented
        # local gate keeps to constructs it runs.
        source = RUNNER.read_text(encoding="utf-8")
        for construct in ("mapfile", "readarray", "declare -A", "local -A"):
            self.assertFalse(construct in source, f"test-postgres.sh uses {construct}, which bash 3.2 lacks")
        stock_bash = Path("/bin/bash")
        version = subprocess.run(
            [str(stock_bash), "-c", 'printf %s "${BASH_VERSINFO[0]}"'],
            capture_output=True, text=True, check=False,
        ).stdout if stock_bash.exists() else ""
        if version != "3":
            self.skipTest("/bin/bash is not bash 3, so there is no stock macOS shell to run")
        for lane in ("all", *self.shard_lanes(), "runtime"):
            with self.subTest(lane=lane):
                stock, stock_calls = self.run_lane("--lane", lane, shell=stock_bash)
                current, current_calls = self.run_lane("--lane", lane)
                self.assertEqual(0, stock.returncode, stock.stderr)
                self.assertEqual(0, current.returncode, current.stderr)
                self.assertEqual(current_calls, stock_calls)

    def test_bregctl_build_failure_stops_before_the_operator_proof(self):
        result, calls = self.run_lane("--lane", "postgres", fail_build=True)
        self.assertNotEqual(0, result.returncode)
        self.assertIn("registry-bregctl", calls[-1])
        self.assertFalse(any("postgres_record_timer_operator" in call for call in calls))

    def test_evidence_build_failure_prevents_proof_even_after_both_artifacts_are_reported(self):
        result, calls = self.run_lane("--lane", "postgres", fail_on="registry-evidencectl")
        self.assertEqual(17, result.returncode, result.stderr)
        self.assertIn("registry-evidence", calls[-1])
        self.assertIn("registry-evidencectl", calls[-1])
        self.assertFalse(any("postgres_action_evidence" in call for call in calls))

    def test_invalid_selection_refuses_before_cargo(self):
        for arguments in (
            ("--lane",), ("--lane", ""), ("--lane", "unknown"), ("postgres",),
            ("--lane", "postgres", "extra"), ("--lane", "postgres", "--lane", "all"),
            ("--lane", "postgres:"), ("--lane", "postgres:1"), ("--lane", "postgres:1/1"),
            ("--lane", "postgres:0/3"), ("--lane", "postgres:4/3"), ("--lane", "postgres:2/1"),
            ("--lane", "postgres:1/x"), ("--lane", "postgres:x/3"), ("--lane", "postgres:/3"),
            ("--lane", "postgres:1/0"), ("--lane", "all:1/3"), ("--lane", "runtime:1/3"),
            ("--lane", "immediate-actions"),
        ):
            with self.subTest(arguments=arguments):
                result, calls = self.run_lane(*arguments)
                self.assertEqual(2, result.returncode)
                self.assertIn("Usage:", result.stderr)
                self.assertEqual([], calls)

    def test_each_lane_requires_database_and_propagates_cargo_failure(self):
        for lane in ("all", "postgres", *self.shard_lanes()[1:], "runtime"):
            with self.subTest(lane=lane):
                result, calls = self.run_lane("--lane", lane, database=False)
                self.assertEqual(2, result.returncode)
                self.assertIn("BREG_TEST_DATABASE_URL must be set", result.stderr)
                self.assertEqual([], calls)
                result, calls = self.run_lane("--lane", lane, fail=True)
                self.assertEqual(17, result.returncode)
                self.assertEqual(1, len(calls))

    def test_immediate_action_examples_run_the_native_atomicity_and_recovery_proof(self):
        result, calls = self.run_lane(runner=ACTION_EXAMPLES_RUNNER)
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual([shlex.split(
            "test --locked -p registry-breg --features postgres-test,tooling,postgres-tls-test "
            "--test postgres_refactor "
            "facility_action_is_atomic_checks_references_and_recovers_exactly_once "
            "-- --exact --test-threads=1"
        )], calls)

    def test_immediate_action_examples_require_database_and_propagate_failures(self):
        result, calls = self.run_lane(runner=ACTION_EXAMPLES_RUNNER, database=False)
        self.assertEqual(2, result.returncode)
        self.assertIn("BREG_TEST_DATABASE_URL must be set", result.stderr)
        self.assertEqual([], calls)
        result, calls = self.run_lane(runner=ACTION_EXAMPLES_RUNNER, fail=True)
        self.assertEqual(17, result.returncode)
        self.assertEqual(1, len(calls))
        result, calls = self.run_lane("--mode", "immediate-actions", runner=ACTION_EXAMPLES_RUNNER)
        self.assertEqual(2, result.returncode)
        self.assertIn("Usage:", result.stderr)
        self.assertEqual([], calls)

    def test_python_environment_probe_matches_the_installed_pin(self):
        source = RUNNER.read_text(encoding="utf-8")
        installed = re.findall(r"PyYAML==([0-9.]+)", source)
        probed = re.findall(r'yaml\.__version__ == "([0-9.]+)"', source)
        self.assertEqual(1, len(installed))
        self.assertEqual([installed[0]] * 2, probed)

    def test_inventory_validator_rejects_lost_duplicate_filtered_or_wrong_feature_targets(self):
        source = RUNNER.read_text(encoding="utf-8")
        runtime_command = (
            "cargo test --locked -p registry-breg --features runtime,tooling,schema "
            '"${runtime_flags[@]}"'
        )
        for index, changed in enumerate((
            source.replace("  postgres_mutation:8\n", "  postgres_mutation\n"),
            source.replace("  postgres_mutation:8\n", ""),
            source.replace("  http_auth\n", "  missing_http_auth\n"),
            source.replace("  http_auth\n", "  http_auth\n  http_auth\n"),
            source.replace("  http_auth\n", '  "http_auth\n'),
            source.replace("  http_auth\n", "  http_auth selected_test\n"),
            source.replace("runtime_targets=(\n  http_auth", "postgres_targets=(\n  http_auth"),
            source + "\n cargo test --locked -p registry-breg --features schema --test stray_target\n",
            source + "\nFOO=1 cargo test --locked -p registry-breg --features schema --test stray_target\n",
            source + "\ncommand cargo test --locked -p registry-breg --features schema --test stray_target\n",
            source + "\nuv run --with PyYAML==6.0.2 cargo test --locked -p registry-breg"
            " --features postgres-test,tooling --test stray_target\n",
            source + "\ncargo test --locked -p registry-breg --features schema --test=stray_target\n",
            source.replace("      --test postgres_action_evidence_targets \\\n", ""),
            source.replace(f"  {runtime_command}\n", ""),
            source.replace("--features runtime,tooling,schema", "--features postgres-test,tooling"),
            source.replace(f"  {runtime_command}\n", f"  {runtime_command}\n" * 2),
            source.replace('    run_postgres_targets "${selected_targets[@]}"\n', ""),
            source.replace("${postgres_targets[@]}", "${runtime_targets[@]}"),
            source.replace("      posture_tests::\n", "      posture_tests::other_posture -- --exact\n"),
            source.replace(
                "    cargo test --locked -p registry-breg --features postgres-test,tooling \\\n"
                "      --test postgres_history_erasure -- --ignored --exact history_erase_previews_then_applies_through_configured_bregctl\n",
                "",
            ),
            source.replace(
                "history_erase_previews_then_applies_through_configured_bregctl",
                "other_history_erasure_proof",
            ),
            source.replace(
                "    cargo test --locked -p registry-breg --features postgres-test,tooling \\\n"
                "      --test postgres_native_retention -- --ignored --exact proposal_retention_erase_previews_then_applies_through_configured_bregctl\n",
                "",
            ),
            source.replace(
                "proposal_retention_erase_previews_then_applies_through_configured_bregctl",
                "other_proposal_retention_proof",
            ),
            source.replace(
                "    cargo test --locked -p registry-breg --features postgres-test,tooling \\\n"
                "      --test postgres_external_projection\n",
                "",
            ),
            source.replace(
                "postgres_external_projection",
                "other_external_projection_proof",
            ),
            source.replace(' -- --test-threads=2\n', '\n'),
        )):
            with self.subTest(mutation=index), tempfile.TemporaryDirectory() as directory:
                self.assertNotEqual(source, changed)
                candidate = Path(directory) / "runner.sh"
                candidate.write_text(changed, encoding="utf-8")
                candidate.chmod(0o755)
                with patch.object(VALIDATOR, "POSTGRES_ENTRYPOINT", candidate):
                    errors = []
                    VALIDATOR.validate_postgres_entrypoint(errors)
                self.assertTrue(errors)

    def test_ci_keeps_all_lanes_and_tls_adopter_order(self):
        workflow = yaml.safe_load((SCRIPT_DIR.parents[2] / ".github/workflows/ci.yml").read_text())
        job = workflow["jobs"]["breg-contracts"]
        # The classifier owns the review lanes and adds the PostgreSQL shards
        # in the merge queue and nightly sweep.
        self.assertEqual("${{ fromJSON(needs.changes.outputs.breg_contracts_lanes) }}", job["strategy"]["matrix"]["lane"])
        ci_changes = self.load_ci_changes()
        # The PostgreSQL lane runs as parallel shard lanes; the shard count is
        # pinned here so a change is a reviewed decision, not silent drift.
        self.assertEqual(7, ci_changes.BREG_POSTGRES_SHARDS)
        self.assertEqual(
            (
                "contracts",
                "contracts-journeys",
                "provisioning",
                *self.shard_lanes(7),
            ),
            ci_changes.BREG_CONTRACTS_LANES,
        )
        self.assertEqual(30, job["timeout-minutes"])
        self.assertFalse(job["strategy"]["fail-fast"])
        self.assertIn("postgres", job["services"])
        # Each single-copy proof is pinned to exactly one shard, which counts
        # its measured time: the citizen and staff journeys on the first, the
        # worker and S3 runs on the second.
        steps = {step["name"]: step for step in job["steps"]}
        first, second = self.shard_lanes()[:2]
        for name, lane in (
            ("Public bregctl schema-test lifecycles", "contracts"),
            ("Native citizen gateway and review authority journey", first),
            ("Native delegated staff MCP authority journey", first),
            ("Base Registry Engine PostgreSQL worker and startup tests", second),
            ("Base Registry Engine real S3 attachment storage", second),
        ):
            self.assertEqual(f"matrix.lane == '{lane}'", steps[name]["if"])
        runs = {step["run"]: step for step in job["steps"] if "run" in step}
        # The validator lane keeps the static contract checks; the adopter
        # journeys and their TLS-only database run in their own parallel lane.
        lane_commands = (
            ("contracts", (
                "uv run --no-project --with PyYAML==6.0.2 products/breg/scripts/check-contracts.sh",
                "products/breg/scripts/check-client-contract.sh",
                "products/breg/scripts/check-mcp-gateway-boundary.sh",
                "products/breg/scripts/check-service-dependencies.sh",
            )),
            ("contracts-journeys", (
                "products/breg/scripts/test-statistics-workflow.sh",
                "products/breg/scripts/test-adopter-workflow.sh",
                "products/breg/scripts/test-promotion.sh",
                "products/breg/scripts/test-backup-restore.sh",
                "products/breg/quickstart/run.sh --smoke",
                "products/breg/quickstart/run.sh --spatial --smoke",
            )),
        )
        for lane, commands in lane_commands:
            for command in commands:
                self.assertEqual(f"matrix.lane == '{lane}'", runs[command]["if"])
        order = [step.get("name") for step in job["steps"]]
        # Both lanes that need a TLS server get one before their journeys.
        serve = "Serve PostgreSQL over TLS for the bregctl lifecycles and adopter journeys"
        self.assertEqual(
            "matrix.lane == 'contracts' || matrix.lane == 'contracts-journeys'", steps[serve]["if"]
        )
        self.assertEqual(
            "BREG_TEST_TLS_SETUP_ONLY=1 products/breg/scripts/test-postgres-tls.sh", steps[serve]["run"]
        )
        self.assertLess(order.index(serve), order.index("Public bregctl schema-test lifecycles"))
        # The statistics journey builds rstack, bregctl and breg, and the
        # journeys after it reuse that build.
        statistics = runs["products/breg/scripts/test-statistics-workflow.sh"]
        self.assertLess(order.index(serve), job["steps"].index(statistics))
        builder = (SCRIPT_DIR / "test-statistics-workflow.sh").read_text(encoding="utf-8")
        for package in ("registry-rstack", "registry-bregctl", "registry-breg"):
            self.assertRegex(builder, rf"-p {package}(?=\s)")
        for script in ("test-adopter-workflow.sh", "test-promotion.sh", "test-backup-restore.sh"):
            with self.subTest(script=script):
                step = runs[f"products/breg/scripts/{script}"]
                self.assertEqual("1", step["env"]["BREG_SKIP_BUILD"])
                self.assertLess(job["steps"].index(statistics), job["steps"].index(step))
                self.assertIn("BREG_SKIP_BUILD", (SCRIPT_DIR / script).read_text(encoding="utf-8"))
        # The PostgreSQL 18 job runs this harness against its own plain server.
        examples = "bash products/breg/scripts/test-immediate-action-examples.sh"
        self.assertFalse(any("test-immediate-action-examples.sh" in run for run in runs))
        portability = [
            step for step in workflow["jobs"]["breg-postgres-18"]["steps"]
            if "test-immediate-action-examples.sh" in step.get("run", "")
        ]
        self.assertEqual([examples.removeprefix("bash ")], [step["run"].removeprefix("bash ") for step in portability])
        self.assertIn("BREG_TEST_DATABASE_URL", portability[0]["env"])
        uv = next(step for step in job["steps"] if step.get("name") == "Install uv")
        self.assertNotIn("if", uv)
        postgres = runs['products/breg/scripts/test-postgres.sh --lane "$BREG_POSTGRES_LANE"']
        self.assertEqual("startsWith(matrix.lane, 'postgres:')", postgres["if"])
        self.assertEqual("${{ matrix.lane }}", postgres["env"]["BREG_POSTGRES_LANE"])
        # The step hands the runner exactly the lanes it accepts; a lane added
        # to the classifier cannot reach the runner by matching a negation.
        selected = {
            lane for lane in ci_changes.BREG_CONTRACTS_LANES
            if lane.startswith("postgres:")
        }
        accepted = {
            lane for lane in ci_changes.BREG_CONTRACTS_LANES
            if self.run_lane("--lane", lane)[0].returncode == 0
        }
        self.assertEqual(selected, accepted)

    def test_ci_contracts_lane_prepares_docs_dependencies_before_check_contracts(self):
        workflow = yaml.safe_load((SCRIPT_DIR.parents[2] / ".github/workflows/ci.yml").read_text())
        job = workflow["jobs"]["breg-contracts"]
        steps = job["steps"]
        docs_setup_node = next(
            step for step in workflow["jobs"]["docs"]["steps"]
            if step.get("uses", "").startswith("actions/setup-node@")
        )
        setup_node_steps = [
            step for step in steps if step.get("uses", "").startswith("actions/setup-node@")
        ]
        self.assertEqual(1, len(setup_node_steps))
        setup_node = setup_node_steps[0]
        self.assertEqual("matrix.lane == 'contracts'", setup_node.get("if"))
        self.assertEqual(docs_setup_node["uses"], setup_node["uses"])
        self.assertEqual(
            {
                "node-version": docs_setup_node["with"]["node-version"],
                "cache": "npm",
                "cache-dependency-path": "docs/site/package-lock.json",
            },
            setup_node["with"],
        )
        install_docs_steps = [
            step for step in steps if "npm ci" in step.get("run", "")
        ]
        self.assertEqual(1, len(install_docs_steps))
        install_docs = install_docs_steps[0]
        self.assertEqual("matrix.lane == 'contracts'", install_docs.get("if"))
        self.assertEqual("docs/site", install_docs.get("working-directory"))
        self.assertEqual("npm ci --ignore-scripts", install_docs["run"].strip())
        check_contracts = next(
            step for step in steps
            if step.get("run") == "uv run --no-project --with PyYAML==6.0.2 products/breg/scripts/check-contracts.sh"
        )
        self.assertEqual("matrix.lane == 'contracts'", check_contracts.get("if"))
        self.assertLess(steps.index(setup_node), steps.index(install_docs))
        self.assertLess(steps.index(install_docs), steps.index(check_contracts))

    def test_ci_has_a_focused_postgresql_18_portability_lane(self):
        workflow = yaml.safe_load((SCRIPT_DIR.parents[2] / ".github/workflows/ci.yml").read_text())
        job = workflow["jobs"]["breg-postgres-18"]
        self.assertEqual("needs.changes.outputs.breg_postgres_18 == 'true'", job["if"])
        # GitHub pulls service images before any step, so before the login below.
        self.assertNotIn("services", job)
        steps = {step["name"]: step for step in job["steps"]}
        trusted_event = (
            "github.event_name != 'pull_request' && "
            "(github.event_name != 'workflow_dispatch' || github.ref == 'refs/heads/main')"
        )
        credential_check = steps["Check optional Docker Hub credentials"]
        self.assertEqual(trusted_event, credential_check["if"])
        for username, token, expected_code, expected_output in (
            ("", "", 0, "configured=false"),
            ("canary", "", 1, ""),
            ("", "canary", 1, ""),
            ("canary", "canary", 0, "configured=true"),
        ):
            with self.subTest(username=bool(username), token=bool(token)), tempfile.TemporaryDirectory() as directory:
                output = Path(directory) / "output"
                environment = os.environ.copy()
                environment.update(
                    DOCKERHUB_USERNAME=username,
                    DOCKERHUB_READ_TOKEN=token,
                    GITHUB_OUTPUT=str(output),
                )
                result = subprocess.run(
                    ["bash", "-c", credential_check["run"]],
                    env=environment,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(expected_code, result.returncode, result.stderr)
                actual_output = output.read_text(encoding="utf-8").strip() if output.exists() else ""
                self.assertEqual(expected_output, actual_output)
        login = steps["Log in to Docker Hub for the PostgreSQL 18 image"]
        self.assertEqual(
            f"{trusted_event} && steps.dockerhub.outputs.configured == 'true'",
            login["if"],
        )
        self.assertEqual(
            "docker/login-action@8aa5831fb8d48d8f76594c7ddde61ae58019f550",
            login["uses"],
        )
        start = steps["Start PostgreSQL 18"]
        self.assertEqual("postgres", start["id"])
        command = start["run"]
        for required in (
            "docker.io/library/postgres:18.4@sha256:a02db8cac496f15b094798a38254f14d6e00741f709360e5e00bb6668ea31636",
            "--label org.registrystack.ci.postgres-service=true",
            "--publish 127.0.0.1::5432",
            "printf 'container_id=%s\\n' \"${container_id}\" >> \"${GITHUB_OUTPUT}\"",
            "for _ in $(seq 1 30)",
            "sleep 2",
            "docker port \"${container_id}\" 5432/tcp",
            "printf 'port=%s\\n' \"${port}\" >> \"${GITHUB_OUTPUT}\"",
        ):
            self.assertIn(required, command)
        verify = steps["Verify cross-major schema fingerprint and collation"]
        self.assertEqual(
            "postgresql://breg:breg_test@localhost:${{ steps.postgres.outputs.port }}/breg",
            verify["env"]["BREG_TEST_DATABASE_URL"],
        )
        self.assertIn("schema_fingerprint_rehearsal", verify["run"])
        self.assertIn("-- --test-threads=1", verify["run"])
        # The TLS proof turns its server TLS-only, so it has one of its own, on
        # the release that the breg-contracts lanes use.
        tls_start = steps["Start PostgreSQL 17 for the TLS proof"]
        self.assertEqual("postgres-tls", tls_start["id"])
        self.assertIn(workflow["jobs"]["breg-contracts"]["services"]["postgres"]["image"], tls_start["run"])
        self.assertIn("--label org.registrystack.ci.postgres-service=true", tls_start["run"])
        self.assertIn("--publish 127.0.0.1::5432", tls_start["run"])
        proof = steps["Base Registry Engine PostgreSQL TLS proof"]
        self.assertNotIn("if", proof)
        self.assertEqual(
            "${{ steps.postgres-tls.outputs.container_id }}",
            proof["env"]["BREG_TEST_TLS_POSTGRES_CONTAINER_ID"],
        )
        self.assertEqual("products/breg/scripts/test-postgres-tls.sh", proof["run"].splitlines()[-1])
        self.assertNotIn("SETUP_ONLY", proof["run"])
        for name, server in (("Stop PostgreSQL 18", "postgres"), ("Stop PostgreSQL 17", "postgres-tls")):
            cleanup = steps[name]
            self.assertEqual(f"always() && steps.{server}.outputs.container_id != ''", cleanup["if"])
            self.assertEqual(f"${{{{ steps.{server}.outputs.container_id }}}}", cleanup["env"]["CONTAINER_ID"])
            self.assertIn("org.registrystack.ci.postgres-service", cleanup["run"])
            self.assertIn('docker rm --force "${CONTAINER_ID}"', cleanup["run"])


if __name__ == "__main__":
    unittest.main()
