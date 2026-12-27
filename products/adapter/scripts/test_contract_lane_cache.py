#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check Adapter contract partitioning and the scope of optional CI cleanup."""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest

HELPER = Path(__file__).with_name("contract-lane-cache.sh")

class ContractLaneCacheTests(unittest.TestCase):
    def lane_commands(self, lane, expected_status=0):
        # Record the script's actual commands through the handoff to the
        # schema and example checks, without building or cleaning any target.
        shim = r"""
            python3() { printf 'python3 %s\n' "$*"; }
            node() { printf 'node %s\n' "$*"; }
            cargo() {
              printf 'cargo %s\n' "$*"
              if [[ "$1" == run ]]; then exit 0; fi
            }
            source "$1"
        """
        with tempfile.TemporaryDirectory(prefix="adapter-contracts-") as target:
            env = dict(os.environ, CARGO_TARGET_DIR=target, ADAPTER_CONTRACTS_CLEAN_BETWEEN_LANES="1")
            env.pop("ADAPTER_CONTRACTS_LANE", None)
            if lane is not None:
                env["ADAPTER_CONTRACTS_LANE"] = lane
            result = subprocess.run(
                ["bash", "-c", shim, "bash", str(HELPER.with_name("check-contracts.sh"))],
                env=env, capture_output=True, text=True,
                check=False,
            )
            self.assertEqual(result.returncode, expected_status, result.stderr)
            if expected_status:
                self.assertIn("ADAPTER_CONTRACTS_LANE", result.stderr)
            return result.stdout.replace(target, "TARGET").splitlines()

    def test_ci_lanes_partition_the_local_contract_checks(self):
        local = self.lane_commands(None)
        self.assertEqual(self.lane_commands("all"), local)
        contracts = self.lane_commands("contracts")
        ingestion = self.lane_commands("ingestion")
        connectors = self.lane_commands("connectors")
        self.assertCountEqual(contracts + ingestion + connectors, local)
        self.assertIn("cargo fmt --all --check", contracts)
        self.assertIn("registry-adapterctl -- schemas --check", contracts[-1])
        self.assertEqual(sum(cmd.startswith("cargo test ") for cmd in ingestion), 4)
        self.assertTrue(any("--features breg " in cmd for cmd in connectors))

    def test_contracts_lane_checks_transform_features_and_offline_cli(self):
        commands = self.lane_commands("contracts")
        check = "cargo check --locked -p registry-adapter-transform --no-default-features"
        self.assertIn(check, commands)
        self.assertIn(f"{check} --features schema", commands)
        self.assertIn("cargo test --locked -p registry-adapter-transform --example approved_snapshot", commands)
        for action in ("clippy", "test"):
            packages = set()
            for line in commands:
                if line.startswith(f"cargo {action} ") and "--example" not in line:
                    args = shlex.split(line)
                    packages.update(args[i + 1] for i, arg in enumerate(args) if arg == "-p")
            self.assertIn("registry-adapter-transform", packages)
            self.assertIn("registry-transform", packages)

    def test_unknown_lane_fails_before_running_any_check(self):
        for lane in ("", "misspelled"):
            with self.subTest(lane=lane):
                self.assertEqual(self.lane_commands(lane, expected_status=2), [])

    def test_file_to_coordinator_targets_share_one_build(self):
        targets = {"posture", "job_file_host"}
        commands = []
        for line in self.lane_commands("connectors"):
            if line.startswith("cargo test "):
                args = shlex.split(line)
                if targets.intersection(args):
                    commands.append(args)
        self.assertEqual(len(commands), 1, commands)
        args = commands[0]
        self.assertIn("--locked", args)
        self.assertEqual(args[args.index("-p") + 1], "registry-adapter-job")
        features = args[args.index("--features") + 1].split(",")
        self.assertCountEqual(features, ["job-file", "signed-coordinator-event"])
        self.assertCountEqual([args[i + 1] for i, arg in enumerate(args) if arg == "--test"], targets)

    def run_helper(self, enabled, target):
        with tempfile.TemporaryDirectory(prefix="adapter-lane-cache-") as directory:
            root = Path(directory)
            cargo = root / "cargo"
            cargo.write_text('#!/usr/bin/env bash\nset -euo pipefail\nprintf "%s\\n" "$@" > "$CARGO_LOG"\n')
            cargo.chmod(0o700)
            log = root / "cargo.log"
            env = dict(os.environ, PATH=f"{root}:{os.environ['PATH']}", CARGO_LOG=str(log), CARGO_SHIM=str(cargo))
            env.pop("ADAPTER_CONTRACTS_CLEAN_BETWEEN_LANES", None)
            env.pop("CARGO_TARGET_DIR", None)
            if enabled is not None:
                env["ADAPTER_CONTRACTS_CLEAN_BETWEEN_LANES"] = enabled
            if target is not None:
                env["CARGO_TARGET_DIR"] = target
            result = subprocess.run(["bash", "-c", 'cargo() { "$CARGO_SHIM" "$@"; }; source "$1"; clear_completed_adapter_lane', "bash", str(HELPER)], env=env, capture_output=True, text=True, check=False)
            return result, log.read_text().splitlines() if log.exists() else []

    def test_local_default_never_cleans_a_shared_developer_target(self):
        result, calls = self.run_helper(None, "/private/tmp/owned-target")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(calls, [])

    def test_opted_in_lane_cleans_only_its_named_packages_and_target(self):
        result, args = self.run_helper("1", "/private/tmp/owned target")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(args[:3], ["clean", "--target-dir", "/private/tmp/owned target"])
        expected = {
            "registry-adapter",
            "registry-adapter-core",
            "registry-adapter-engine",
            "registry-adapter-transform",
            "registry-transform",
            "registry-adapterctl",
            "registry-adapter-job",
            "registry-adapter-connectors",
        }
        self.assertEqual(args[3::2], ["-p"] * len(expected))
        self.assertEqual(set(args[4::2]), expected)

    def test_missing_target_fails_before_any_cargo_call(self):
        result, calls = self.run_helper("1", None)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("CARGO_TARGET_DIR", result.stderr)
        self.assertEqual(calls, [])

    def test_contracts_propagate_sqlite_extract_failure(self):
        shim = r"""
            python3() { :; }
            node() { :; }
            cargo() {
                if [[ "$1" == run ]]; then exit 0; fi
                if [[ "$1" == test && " $* " == *" --test sqlite_extract "* ]]; then
                    printf '%s\n' "$@"
                    return 19
                fi
            }
            source "$1"
        """
        with tempfile.TemporaryDirectory(prefix="adapter-contracts-") as target:
            env = dict(os.environ, CARGO_TARGET_DIR=target, ADAPTER_CONTRACTS_LANE="contracts")
            result = subprocess.run(
                ["bash", "-c", shim, "bash", str(HELPER.with_name("check-contracts.sh"))],
                env=env, capture_output=True, text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 19, result.stderr)
            args = result.stdout.splitlines()
            self.assertEqual(args[args.index("-p") + 1], "registry-adapter-engine")
            self.assertIn("sqlite-extract", args[args.index("--features") + 1].split(","))

if __name__ == "__main__":
    unittest.main()
