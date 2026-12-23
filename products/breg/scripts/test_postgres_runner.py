#!/usr/bin/env python3
"""Prove grouped PostgreSQL lanes preserve the owned test/feature inventory."""

from __future__ import annotations

from collections import Counter
import importlib.util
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
    def run_lane(self, *arguments: str, database: bool = True, fail: bool = False, fail_build: bool = False, fail_on: str | None = None, preexisting_python: bool = False, cargo_target_dir: bool = True, runtime_separate: str | None = None, runner: Path = RUNNER, shell: Path | None = None):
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
            environment.pop("BREG_RUNTIME_TARGETS_RUN_SEPARATELY", None)
            if runtime_separate is not None:
                environment["BREG_RUNTIME_TARGETS_RUN_SEPARATELY"] = runtime_separate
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

    def inventory(self, calls, *, lane=None):
        commands = []
        for call in calls:
            if lane in ("postgres:1/4", "postgres:2/4") and call[:4] == ["test", "--locked", "-p", "registry-breg"]:
                self.assertIn(call[5], ("runtime,tooling", "postgres-test,tooling"))
                # Compare with the unsharded inventory after checking the
                # only permitted difference on these two shards.
                call = [*call[:5], call[5] + ",schema", *call[6:]]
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
        action_result, actions = self.run_lane("--lane", "immediate-actions")
        for result in (default_result, explicit_result, ordinary_result, action_result):
            self.assertEqual(0, result.returncode, result.stderr)
        expected = Counter(VALIDATOR.POSTGRES_TEST_COMMANDS)
        self.assertEqual(expected, self.inventory(default))
        self.assertEqual(default, explicit)
        self.assertEqual(expected, self.inventory(ordinary) + self.inventory(actions))
        self.assertFalse(self.inventory(ordinary) & self.inventory(actions))
        self.assertEqual(17, len(ordinary))
        self.assertEqual(18, len(default))
        self.assertEqual([shlex.split(
            "test --locked -p registry-breg --features postgres-test,tooling,schema --test postgres_immediate_actions"
        )], actions)

    def test_real_operator_evidence_compiler_and_python_precede_proofs_and_are_absent_from_action_lane(self):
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
        result, calls = self.run_lane("--lane", "immediate-actions")
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertFalse(any(call[0] == "build" for call in calls))

    def assert_configured_bregctl_proof_runs_once_on_shard_one_and_propagates_failure(
        self, expected_call: list[str], fail_on: str
    ) -> None:
        shard_call = expected_call.copy()
        shard_call[5] = "postgres-test,tooling"
        for arguments in ((), ("--lane", "all"), ("--lane", "postgres"), ("--lane", "postgres:1/4")):
            with self.subTest(selected=arguments):
                result, calls = self.run_lane(*arguments)
                self.assertEqual(0, result.returncode, result.stderr)
                expected = shard_call if arguments == ("--lane", "postgres:1/4") else expected_call
                self.assertEqual(1, calls.count(expected))
        for lane in ("postgres:2/4", "postgres:3/4", "postgres:4/4", "immediate-actions"):
            with self.subTest(skipped=lane):
                result, calls = self.run_lane("--lane", lane)
                self.assertEqual(0, result.returncode, result.stderr)
                self.assertNotIn(expected_call, calls)
                self.assertNotIn(shard_call, calls)
        for lane in ("postgres", "postgres:1/4"):
            with self.subTest(failed=lane):
                result, calls = self.run_lane("--lane", lane, fail_on=fail_on)
                self.assertEqual(17, result.returncode)
                expected = shard_call if lane == "postgres:1/4" else expected_call
                self.assertEqual(expected, calls[-1])
                self.assertFalse(any("postgres_action_evidence" in call for call in calls))

    def test_configured_bregctl_history_erasure_proof_runs_once_on_shard_one_and_propagates_failure(self):
        self.assert_configured_bregctl_proof_runs_once_on_shard_one_and_propagates_failure(
            shlex.split(
                "test --locked -p registry-breg --features postgres-test,tooling,schema "
                "--test postgres_history_erasure -- --ignored --exact "
                "history_erase_previews_then_applies_through_configured_bregctl"
            ),
            "history_erase_previews_then_applies_through_configured_bregctl",
        )

    def test_configured_bregctl_proposal_retention_proof_runs_once_on_shard_one_and_propagates_failure(self):
        self.assert_configured_bregctl_proof_runs_once_on_shard_one_and_propagates_failure(
            shlex.split(
                "test --locked -p registry-breg --features postgres-test,tooling,schema "
                "--test postgres_native_retention -- --ignored --exact "
                "proposal_retention_erase_previews_then_applies_through_configured_bregctl"
            ),
            "proposal_retention_erase_previews_then_applies_through_configured_bregctl",
        )

    def test_configured_bregctl_external_projection_proof_runs_once_on_shard_one_and_propagates_failure(self):
        self.assert_configured_bregctl_proof_runs_once_on_shard_one_and_propagates_failure(
            shlex.split(
                "test --locked -p registry-breg --features postgres-test,tooling,schema "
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
        shard_lanes = [
            lane for lane in ci_changes.BREG_CONTRACTS_LANES if lane.startswith("postgres:")
        ] + [f"postgres:{ci_changes.BREG_POSTGRES_SHARDS}/{ci_changes.BREG_POSTGRES_SHARDS}"]
        self.assertEqual(ci_changes.BREG_POSTGRES_SHARDS, len(shard_lanes))
        full_result, full_calls = self.run_lane("--lane", "postgres")
        self.assertEqual(0, full_result.returncode, full_result.stderr)
        expected = self.inventory(full_calls)
        union = Counter()
        inventories = []
        for lane in shard_lanes:
            result, calls = self.run_lane("--lane", lane)
            self.assertEqual(0, result.returncode, result.stderr)
            inventory = self.inventory(calls, lane=lane)
            self.assertTrue(inventory)
            inventories.append(inventory)
            union += inventory
            # Build the runtime without schema once, alongside the native MCP journeys.
            runtime_calls = [call for call in calls if "runtime,tooling" in call]
            self.assertEqual(int(lane == "postgres:2/4"), len(runtime_calls), lane)
            # The real bregctl and Evidence builds, operator journey, filtered
            # commands, and three-target Evidence proof stay on the first
            # shard; the others neither build nor run them.
            builds = [call for call in calls if call[0] == "build"]
            evidence = Counter(
                command for command in inventory
                if "postgres_action_evidence" in command and command not in VALIDATOR.POSTGRES_FILTERED_COMMANDS
            )
            # Shard three shares its library build with the posture tests.
            for command in VALIDATOR.POSTGRES_FILTERED_COMMANDS:
                owner = shard_lanes[2 if command.endswith("--lib postgres_posture_") else 0]
                self.assertEqual(int(lane == owner), inventory[command], command)
            if lane == shard_lanes[0]:
                self.assertEqual(2, len(builds))
                self.assertEqual(3, sum(evidence.values()))
                self.assertTrue(any("postgres_record_timer_operator" in command for command in inventory))
                self.assertTrue(any("postgres_external_projection" in command for command in inventory))
            else:
                self.assertEqual([], builds)
                self.assertFalse(evidence)
                self.assertFalse(any("postgres_record_timer_operator" in command for command in inventory))
                self.assertFalse(any("postgres_external_projection" in command for command in inventory))
        self.assertEqual(expected, union)
        for index, inventory in enumerate(inventories):
            for other in inventories[index + 1:]:
                self.assertFalse(inventory & other)

    def test_server_targets_run_here_unless_the_breg_test_job_owns_them(self):
        default_result, default = self.run_lane("--lane", "postgres:2/4")
        self.assertEqual(0, default_result.returncode, default_result.stderr)
        server = [call for call in default if "runtime,tooling" in call]
        self.assertEqual(1, len(server))
        for value, expected in (("false", default), ("", default), ("true", [c for c in default if c not in server])):
            with self.subTest(value=value):
                result, calls = self.run_lane("--lane", "postgres:2/4", runtime_separate=value)
                self.assertEqual(0, result.returncode, result.stderr)
                self.assertEqual(expected, calls)

    def test_ci_feature_gate_models_the_real_postgres_shards(self):
        with patch.object(sys, "path", [str(SCRIPT_DIR.parents[2] / ".github/scripts"), *sys.path]):
            import check_breg_gated_tests as gate

        table = gate.feature_table(SCRIPT_DIR.parents[2] / "crates/registry-breg")
        modeled, _ = gate.source_invocations(RUNNER.read_text(), "runner", table)
        actual = []
        for lane in ("postgres:1/4", "postgres:2/4", "postgres:3/4", "postgres:4/4", "immediate-actions"):
            result, calls = self.run_lane("--lane", lane)
            self.assertEqual(0, result.returncode, result.stderr)
            for call in calls:
                if call[:4] == ["test", "--locked", "-p", "registry-breg"]:
                    invocation = gate.read_invocation(shlex.join(["cargo", *call]), "runner", table)
                    if invocation is not None:
                        actual.append(invocation)

        def selections(invocations):
            return Counter((target, call.features) for call in invocations for target in call.tests)

        self.assertEqual(selections(actual), selections(modeled))

    def test_long_postgres_harnesses_share_the_work_across_matching_feature_sets(self):
        result, calls = self.run_lane("--lane", "postgres:4/4")
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual([shlex.split(
            "test --locked -p registry-breg --features postgres-test,tooling,schema "
            "--test postgres_membership_access --test postgres_hook_changes "
            "--test postgres_proposal_messages --test postgres_disclosure"
        )], calls)
        second, calls = self.run_lane("--lane", "postgres:2/4")
        self.assertEqual(0, second.returncode, second.stderr)
        self.assertEqual(1, sum("postgres_package" in call for call in calls))
        self.assertEqual(1, sum("postgres_proposal_carry_ledger" in call for call in calls))
        third, calls = self.run_lane("--lane", "postgres:3/4")
        self.assertEqual(0, third.returncode, third.stderr)
        self.assertEqual(1, sum("postgres_proposal_review_delivery" in call for call in calls))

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
        for lane in ("all", "postgres:1/4", "postgres:3/4", "postgres:4/4", "immediate-actions"):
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
            ("--lane", "postgres:1/0"), ("--lane", "all:1/3"), ("--lane", "immediate-actions:1/3"),
        ):
            with self.subTest(arguments=arguments):
                result, calls = self.run_lane(*arguments)
                self.assertEqual(2, result.returncode)
                self.assertIn("Usage:", result.stderr)
                self.assertEqual([], calls)

    def test_each_lane_requires_database_and_propagates_cargo_failure(self):
        for lane in ("all", "postgres", "postgres:2/4", "postgres:4/4", "immediate-actions"):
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
            "test --locked -p registry-breg --features postgres-test,tooling,schema "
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
        for index, changed in enumerate((
            source.replace("schema_feature=,schema", "schema_feature="),
            source.replace("  http_auth\n", "  missing_http_auth\n"),
            source.replace("  http_auth\n", "  http_auth\n  http_auth\n"),
            source.replace("  http_auth\n", '  "http_auth\n'),
            source.replace("  http_auth\n", "  http_auth selected_test\n"),
            source.replace("runtime_targets=(\n  http_auth", "postgres_targets=(\n  http_auth"),
            source + "\n cargo test --locked -p registry-breg --features schema --test stray_target\n",
            source + "\nFOO=1 cargo test --locked -p registry-breg --features schema --test stray_target\n",
            source + "\ncommand cargo test --locked -p registry-breg --features schema --test stray_target\n",
            source + "\nuv run --with PyYAML==6.0.2 cargo test --locked -p registry-breg"
            " --features postgres-test,tooling,schema --test stray_target\n",
            source + "\ncargo test --locked -p registry-breg --features schema --test=stray_target\n",
            source.replace("      --test postgres_action_evidence_targets \\\n", ""),
            source.replace('  run_sharded_targets "runtime,tooling$schema_feature" "${runtime_targets[@]}"\n', ""),
            source.replace(
                'run_sharded_targets "runtime,tooling$schema_feature" "${runtime_targets[@]}"',
                'run_sharded_targets "postgres-test,tooling$schema_feature" "${runtime_targets[@]}"',
            ),
            source.replace(
                '  run_sharded_targets "runtime,tooling$schema_feature" "${runtime_targets[@]}"\n',
                '  run_sharded_targets "runtime,tooling$schema_feature" "${runtime_targets[@]}"\n' * 2,
            ),
            source.replace("      posture_tests::\n", "      posture_tests::other_posture -- --exact\n"),
            source.replace(
                "    cargo test --locked -p registry-breg --features \"postgres-test,tooling$schema_feature\" \\\n"
                "      --test postgres_history_erasure -- --ignored --exact history_erase_previews_then_applies_through_configured_bregctl\n",
                "",
            ),
            source.replace(
                "history_erase_previews_then_applies_through_configured_bregctl",
                "other_history_erasure_proof",
            ),
            source.replace(
                "    cargo test --locked -p registry-breg --features \"postgres-test,tooling$schema_feature\" \\\n"
                "      --test postgres_native_retention -- --ignored --exact proposal_retention_erase_previews_then_applies_through_configured_bregctl\n",
                "",
            ),
            source.replace(
                "proposal_retention_erase_previews_then_applies_through_configured_bregctl",
                "other_proposal_retention_proof",
            ),
            source.replace(
                "    cargo test --locked -p registry-breg --features \"postgres-test,tooling$schema_feature\" \\\n"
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
        self.assertEqual(4, ci_changes.BREG_POSTGRES_SHARDS)
        self.assertEqual(
            (
                "contracts",
                "schema-clients",
                "contracts-journeys",
                "provisioning",
                "postgres:1/4",
                "postgres:2/4",
                "postgres:3/4",
                "immediate-actions",
            ),
            ci_changes.BREG_CONTRACTS_LANES,
        )
        self.assertEqual(
            "${{ (matrix.lane == 'contracts' || matrix.lane == 'schema-clients') && 30 || 55 }}",
            job["timeout-minutes"],
        )
        self.assertFalse(job["strategy"]["fail-fast"])
        self.assertIn("postgres", job["services"])
        # Each single-copy proof is pinned to exactly one shard, balancing
        # measured wall time: evidence build on the first, the citizen journey
        # on the second, worker and S3 runs on the third.
        steps = {step["name"]: step for step in job["steps"]}
        for name, condition in (
            ("Base Registry Engine schema-gated tests", "matrix.lane == 'schema-clients'"),
            ("Native citizen gateway and review authority journey", "matrix.lane == 'postgres:2/4'"),
            ("Native delegated staff MCP authority journey", "matrix.lane == 'postgres:2/4'"),
            ("Base Registry Engine PostgreSQL worker and startup tests", "matrix.lane == 'postgres:3/4'"),
            ("Base Registry Engine real S3 attachment storage", "matrix.lane == 'postgres:3/4'"),
        ):
            self.assertEqual(condition, steps[name]["if"])
        runs = {step["run"]: step for step in job["steps"] if "run" in step}
        # The validator lane keeps the static contract checks; the adopter
        # journeys and their TLS-only database run in their own parallel lane.
        lane_commands = (
            ("contracts", (
                "uv run --no-project --with PyYAML==6.0.2 products/breg/scripts/check-contracts.sh",
            )),
            ("schema-clients", (
                "products/breg/scripts/check-client-contract.sh",
                "products/breg/scripts/check-mcp-gateway-boundary.sh",
                "products/breg/scripts/check-service-dependencies.sh",
            )),
            ("contracts-journeys", (
                "products/breg/scripts/test-postgres-tls.sh",
                "products/breg/scripts/test-adopter-workflow.sh",
                "products/breg/quickstart/run.sh --smoke",
                "products/breg/quickstart/run.sh --spatial --smoke",
                "products/breg/scripts/test-immediate-action-examples.sh",
            )),
        )
        for lane, commands in lane_commands:
            for command in commands:
                self.assertEqual(f"matrix.lane == '{lane}'", runs[command]["if"])
        self.assertLess(
            list(runs).index("products/breg/scripts/test-postgres-tls.sh"),
            list(runs).index("products/breg/scripts/test-adopter-workflow.sh"),
        )
        # The native Action harness uses a plain administrator connection. The
        # TLS proof changes this shared service to TLS-only for adopter checks.
        self.assertLess(
            list(runs).index("products/breg/scripts/test-immediate-action-examples.sh"),
            list(runs).index("products/breg/scripts/test-postgres-tls.sh"),
        )
        uv = next(step for step in job["steps"] if step.get("name") == "Install uv")
        self.assertEqual("matrix.lane != 'immediate-actions'", uv["if"])
        postgres = runs['products/breg/scripts/test-postgres.sh --lane "$BREG_POSTGRES_LANE"']
        self.assertEqual(
            "startsWith(matrix.lane, 'postgres:') || matrix.lane == 'immediate-actions'", postgres["if"]
        )
        self.assertEqual("${{ matrix.lane }}", postgres["env"]["BREG_POSTGRES_LANE"])
        final_shard = f"postgres:{ci_changes.BREG_POSTGRES_SHARDS}/{ci_changes.BREG_POSTGRES_SHARDS}"
        long_journeys = runs[f"products/breg/scripts/test-postgres.sh --lane {final_shard}"]
        self.assertEqual("matrix.lane == 'immediate-actions'", long_journeys["if"])
        self.assertLess(job["steps"].index(postgres), job["steps"].index(long_journeys))
        # The step hands the runner exactly the lanes it accepts; a lane added
        # to the classifier cannot reach the runner by matching a negation.
        selected = {
            lane for lane in ci_changes.BREG_CONTRACTS_LANES
            if lane.startswith("postgres:") or lane == "immediate-actions"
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
        self.assertEqual("needs.changes.outputs.breg_contracts == 'true'", job["if"])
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
        cleanup = steps["Stop PostgreSQL 18"]
        self.assertEqual("always() && steps.postgres.outputs.container_id != ''", cleanup["if"])
        self.assertEqual("${{ steps.postgres.outputs.container_id }}", cleanup["env"]["CONTAINER_ID"])
        self.assertIn("org.registrystack.ci.postgres-service", cleanup["run"])
        self.assertIn('docker rm --force "${CONTAINER_ID}"', cleanup["run"])


if __name__ == "__main__":
    unittest.main()
