#!/usr/bin/env python3

from __future__ import annotations

import copy
import importlib.util
import os
import subprocess
import sys
import tomllib
import unittest
import unittest.mock as mock
from pathlib import Path


sys.dont_write_bytecode = True
SCRIPT_PATH = Path(__file__).with_name("validate_product.py")
SPEC = importlib.util.spec_from_file_location("breg_validate_product", SCRIPT_PATH)
assert SPEC is not None and SPEC.loader is not None
VALIDATOR = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = VALIDATOR
SPEC.loader.exec_module(VALIDATOR)


class BRegProductCatalogTests(unittest.TestCase):
    def test_tracked_product_catalog_is_internally_complete(self) -> None:
        self.assertEqual([], VALIDATOR.validate_all())

    def test_inventory_lists_no_definition_of_done_document(self) -> None:
        inventory = VALIDATOR.load_yaml(VALIDATOR.CONTRACTS / "artifact-inventory.yaml")
        paths = {item["path"] for item in inventory["artifacts"]}
        self.assertNotIn("DEFINITION-OF-DONE.md", paths)
        self.assertIn("contracts/definition-of-done.yaml", paths)

    def test_inventory_lists_only_machine_consumed_artifacts(self) -> None:
        inventory = VALIDATOR.load_yaml(VALIDATOR.CONTRACTS / "artifact-inventory.yaml")
        prose = [
            item["path"]
            for item in inventory["artifacts"]
            if item["path"].endswith(".md")
        ]
        self.assertEqual([], prose)
        self.assertNotIn(
            "contracts/implementation-schedule.yaml",
            {item["path"] for item in inventory["artifacts"]},
        )

    def test_every_pre_w5_security_invariant_is_enforced_with_an_executable_negative(
        self,
    ) -> None:
        matrix = VALIDATOR.load_yaml(
            VALIDATOR.CONTRACTS / "security-invariant-matrix.yaml"
        )
        pre_w5 = [
            invariant
            for invariant in matrix["invariants"]
            if invariant["targetWave"] != "W5"
        ]
        self.assertTrue(pre_w5)
        for invariant in pre_w5:
            with self.subTest(invariant=invariant["id"]):
                self.assertEqual("enforced", invariant["state"])
                self.assertIn("negativeTest", invariant)
                self.assertIn("path", invariant["negativeTest"])
                self.assertIn("name", invariant["negativeTest"])

    def test_security_range_and_negative_ids_are_closed(self) -> None:
        matrix = VALIDATOR.load_yaml(
            VALIDATOR.CONTRACTS / "security-invariant-matrix.yaml"
        )
        self.assertEqual(
            list(VALIDATOR.SECURITY_INVARIANT_IDS),
            [invariant["id"] for invariant in matrix["invariants"]],
        )
        extension_rows = matrix["invariants"][24:]
        self.assertEqual(
            [
                identifier.replace("BREG-SEC-", "BREG-NEG-")
                for identifier in VALIDATOR.SECURITY_INVARIANT_IDS[24:]
            ],
            [invariant["negativeId"] for invariant in extension_rows],
        )
        for invariant in extension_rows:
            with self.subTest(invariant=invariant["id"]):
                planned = invariant["id"] == "BREG-SEC-256"
                self.assertEqual("planned" if planned else "enforced", invariant["state"])
                self.assertEqual(not planned, "negativeTest" in invariant)
                self.assertTrue(invariant["threat"])
                self.assertTrue(invariant["enforcementPoint"])
                self.assertTrue(invariant["refusal"])

    def test_w0_crate_boundary_includes_clients_and_opt_in_runtime(self) -> None:
        root = tomllib.loads(
            (VALIDATOR.REPOSITORY_ROOT / "Cargo.toml").read_text(encoding="utf-8")
        )
        members = root["workspace"]["members"]
        self.assertEqual(
            [
                "crates/registry-breg-client",
                "crates/registry-breg-mcp",
                "crates/registry-breg-review",
                "crates/registry-breg-client-node",
                "crates/registry-breg-client-py",
                "crates/registry-breg",
                "crates/registry-bregctl",
            ],
            [member for member in members if member.startswith("crates/registry-breg")],
        )

        breg = tomllib.loads(
            (VALIDATOR.REPOSITORY_ROOT / "crates/registry-breg/Cargo.toml").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(["wasm"], breg["features"]["default"])
        self.assertEqual(
            {
                "dep:async-trait",
                "dep:axum",
                "dep:base64",
                "dep:clap",
                "dep:deadpool-postgres",
                "dep:getrandom",
                "dep:hex",
                "dep:hmac",
                "dep:ipnet",
                "dep:jsonwebtoken",
                "dep:reqwest",
                "dep:registry-adapter-core",
                "dep:registry-adapter-engine",
                "dep:registry-platform-audit",
                "dep:registry-platform-authcommon",
                "dep:registry-platform-buildinfo",
                "dep:registry-platform-crypto",
                "registry-platform-crypto/transit",
                "registry-platform-crypto/xchacha-seal",
                "dep:registry-platform-dispatch",
                "registry-platform-hooks/postgres",
                "dep:registry-platform-httpsec",
                "dep:registry-platform-httputil",
                "dep:registry-platform-metrics",
                "dep:registry-platform-objectstore",
                "dep:registry-platform-oidc",
                "dep:registry-platform-postgres",
                "dep:registry-review-client",
                "dep:rustls",
                "dep:rustix",
                "dep:tokio",
                "dep:tokio-postgres",
                "dep:tokio-postgres-rustls",
                "dep:tracing",
                "dep:tracing-subscriber",
                "dep:zeroize",
            },
            set(breg["features"]["runtime"]),
        )
        self.assertEqual(["runtime"], breg["bin"][0]["required-features"])
        for dependency in (
            "axum",
            "base64",
            "clap",
            "deadpool-postgres",
            "getrandom",
            "reqwest",
            "hex",
            "hmac",
            "ipnet",
            "jsonwebtoken",
            "registry-platform-audit",
            "registry-platform-authcommon",
            "registry-platform-buildinfo",
            "registry-platform-crypto",
            "registry-platform-dispatch",
            "registry-platform-httpsec",
            "registry-platform-httputil",
            "registry-platform-metrics",
            "registry-platform-objectstore",
            "registry-platform-oidc",
            "registry-platform-postgres",
            "registry-review-client",
            "rustls",
            "rustix",
            "tokio",
            "tokio-postgres",
            "tokio-postgres-rustls",
            "tracing",
            "tracing-subscriber",
            "zeroize",
        ):
            self.assertTrue(breg["dependencies"][dependency]["optional"])
        # The compiler refuses an environment expression in an authored
        # project or module through the shared configuration crate, so that
        # crate is part of the default compiler surface. It carries no async
        # runtime, network, or database dependency.
        self.assertEqual(
            {"workspace": True},
            breg["dependencies"]["registry-platform-config"],
        )

        ctl = tomllib.loads(
            (
                VALIDATOR.REPOSITORY_ROOT / "crates/registry-bregctl/Cargo.toml"
            ).read_text(encoding="utf-8")
        )
        self.assertEqual(
            ["runtime", "tooling"],
            ctl["dependencies"]["registry-breg"]["features"],
        )

    def test_postgres_entrypoint_refuses_to_silently_skip_without_database_url(
        self,
    ) -> None:
        script = VALIDATOR.POSTGRES_ENTRYPOINT
        self.assertTrue(os.access(script, os.X_OK))
        environment = os.environ.copy()
        environment.pop("BREG_TEST_DATABASE_URL", None)
        result = subprocess.run(
            [str(script)],
            cwd=VALIDATOR.REPOSITORY_ROOT,
            env=environment,
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(2, result.returncode)
        self.assertIn("BREG_TEST_DATABASE_URL must be set", result.stderr)
        self.assertNotIn("cargo test", result.stdout + result.stderr)

    def test_postgres_entrypoint_keeps_its_exact_owned_command(self) -> None:
        errors: list[str] = []
        VALIDATOR.validate_postgres_entrypoint(errors)
        self.assertEqual([], errors)

    def test_record_timer_targets_and_operator_binary_are_owned_by_gate(self) -> None:
        commands = set(VALIDATOR.POSTGRES_TEST_COMMANDS)
        prefix = (
            "cargo test --locked -p registry-breg "
            "--features postgres-test,tooling,schema --test "
        )
        for target in (
            "postgres_record_timers",
            "postgres_record_timer_native",
            "postgres_record_timer_operator",
            "postgres_record_timer_metrics",
            "postgres_record_timer_retention",
            "postgres_record_timer_clock",
        ):
            self.assertIn(prefix + target, commands)

        runner = VALIDATOR.POSTGRES_ENTRYPOINT.read_text(encoding="utf-8")
        self.assertIn(
            "cargo build --locked -p registry-bregctl --bin bregctl "
            "--features registry-breg/postgres-test",
            runner,
        )
        self.assertIn('export BREG_TEST_BREGCTL_BINARY="$bregctl_binary"', runner)
        self.assertIn("--test postgres_record_timer_operator", runner)

    def test_configured_bregctl_history_erasure_proof_is_owned_by_gate(self) -> None:
        normal_command = (
            "cargo test --locked -p registry-breg --features postgres-test,tooling,schema "
            "--test postgres_history_erasure"
        )
        configured_command = (
            "cargo test --locked -p registry-breg --features postgres-test,tooling,schema "
            "--test postgres_history_erasure -- --ignored --exact "
            "history_erase_previews_then_applies_through_configured_bregctl"
        )
        webhook_command = (
            "cargo test --locked -p registry-breg --features postgres-test,tooling,schema "
            "--test postgres_webhook_delivery -- --ignored --exact "
            "production_hook_replays_through_configured_bregctl"
        )
        self.assertIn(normal_command, VALIDATOR.POSTGRES_TEST_COMMANDS)
        self.assertIn(configured_command, VALIDATOR.POSTGRES_FILTERED_COMMANDS)
        self.assertIn(configured_command, VALIDATOR.POSTGRES_TEST_COMMANDS)
        self.assertIn(webhook_command, VALIDATOR.POSTGRES_FILTERED_COMMANDS)

        runner = VALIDATOR.POSTGRES_ENTRYPOINT.read_text(encoding="utf-8")
        export_marker = 'export BREG_TEST_BREGCTL_BINARY="$bregctl_binary"'
        proof_fragment = (
            "--test postgres_history_erasure -- --ignored --exact "
            "history_erase_previews_then_applies_through_configured_bregctl"
        )
        self.assertIn(export_marker, runner)
        self.assertIn(proof_fragment, runner)
        self.assertLess(runner.index(export_marker), runner.index(proof_fragment))

    def test_configured_bregctl_proposal_retention_proof_is_owned_by_gate(self) -> None:
        normal_command = (
            "cargo test --locked -p registry-breg --features postgres-test,tooling,schema "
            "--test postgres_native_retention"
        )
        configured_command = (
            "cargo test --locked -p registry-breg --features postgres-test,tooling,schema "
            "--test postgres_native_retention -- --ignored --exact "
            "proposal_retention_erase_previews_then_applies_through_configured_bregctl"
        )
        self.assertIn(normal_command, VALIDATOR.POSTGRES_TEST_COMMANDS)
        self.assertIn(configured_command, VALIDATOR.POSTGRES_FILTERED_COMMANDS)
        self.assertIn(configured_command, VALIDATOR.POSTGRES_TEST_COMMANDS)

        runner = VALIDATOR.POSTGRES_ENTRYPOINT.read_text(encoding="utf-8")
        export_marker = 'export BREG_TEST_BREGCTL_BINARY="$bregctl_binary"'
        proof_fragment = (
            "--test postgres_native_retention -- --ignored --exact "
            "proposal_retention_erase_previews_then_applies_through_configured_bregctl"
        )
        self.assertIn(export_marker, runner)
        self.assertIn(proof_fragment, runner)
        self.assertLess(runner.index(export_marker), runner.index(proof_fragment))

    def test_configured_bregctl_external_projection_proof_is_owned_by_gate(self) -> None:
        external_projection_command = (
            "cargo test --locked -p registry-breg --features postgres-test,tooling,schema "
            "--test postgres_external_projection"
        )
        self.assertNotIn(
            external_projection_command, VALIDATOR.POSTGRES_FILTERED_COMMANDS
        )
        self.assertIn(external_projection_command, VALIDATOR.POSTGRES_TEST_COMMANDS)

        runner = VALIDATOR.POSTGRES_ENTRYPOINT.read_text(encoding="utf-8")
        export_marker = 'export BREG_TEST_BREGCTL_BINARY="$bregctl_binary"'
        proof_fragment = "--test postgres_external_projection"
        self.assertIn(export_marker, runner)
        self.assertIn(proof_fragment, runner)
        self.assertLess(runner.index(export_marker), runner.index(proof_fragment))

    def test_native_proposal_targets_replace_retired_request_targets(self) -> None:
        commands = list(VALIDATOR.POSTGRES_TEST_COMMANDS)
        for target in ("postgres_refactor", "postgres_proposal", "postgres_proposal_security", "postgres_proposal_s3", "postgres_record_attachments", "postgres_native_retention", "postgres_facility_proposal", "postgres_action_task_grants", "postgres_generated_console"):
            self.assertIn("cargo test --locked -p registry-breg --features postgres-test,tooling,schema --test " + target, commands)
        self.assertFalse(any("--test postgres_request_" in command or "--test postgres_change_requests" in command or "--test postgres_rhai_planner" in command for command in commands))

    def test_generated_identifier_postgres_targets_are_owned_by_gate(self) -> None:
        commands = set(VALIDATOR.POSTGRES_TEST_COMMANDS)
        for target in (
            "postgres_generated_identifiers",
            "postgres_generated_identifier_batch_import",
            "postgres_generated_identifier_migration",
            "postgres_immediate_action_generated_identifiers",
            "postgres_proposal_generated_identifiers",
        ):
            self.assertIn(
                "cargo test --locked -p registry-breg "
                "--features postgres-test,tooling,schema --test " + target,
                commands,
            )

    def test_mandate_checks_postgres_target_is_owned_by_gate(self) -> None:
        self.assertIn(
            "cargo test --locked -p registry-breg "
            "--features postgres-test,tooling,schema --test mandate_checks",
            set(VALIDATOR.POSTGRES_TEST_COMMANDS),
        )

    def test_postgres_constraint_races_follow_partial_unique_in_the_owned_gate(
        self,
    ) -> None:
        commands = list(VALIDATOR.POSTGRES_TEST_COMMANDS)
        partial_unique = (
            "cargo test --locked -p registry-breg --features postgres-test,tooling,schema "
            "--test postgres_partial_unique"
        )
        constraint_races = (
            "cargo test --locked -p registry-breg --features postgres-test,tooling,schema "
            "--test postgres_constraint_races"
        )
        self.assertEqual(
            commands.index(partial_unique) + 1,
            commands.index(constraint_races),
        )

    def test_postgres_connection_diagnostics_follow_kernel_in_the_owned_gate(
        self,
    ) -> None:
        commands = list(VALIDATOR.POSTGRES_TEST_COMMANDS)
        kernel = (
            "cargo test --locked -p registry-breg --features postgres-test,tooling,schema "
            "--test postgres_kernel"
        )
        diagnostics = (
            "cargo test --locked -p registry-breg --features postgres-test,tooling,schema "
            "--test postgres_connection_diagnostics"
        )
        self.assertEqual(commands.index(kernel) + 1, commands.index(diagnostics))

    def test_postgres_migration_requires_tooling_and_follows_package_in_the_owned_gate(
        self,
    ) -> None:
        commands = list(VALIDATOR.POSTGRES_TEST_COMMANDS)
        package = "cargo test --locked -p registry-breg --features postgres-test,tooling,schema --test postgres_package"
        migration = (
            "cargo test --locked -p registry-breg --features postgres-test,tooling,schema "
            "--test postgres_migration"
        )
        self.assertEqual(commands.index(package) + 1, commands.index(migration))

    def test_postgres_webhook_outbox_follows_mutation_in_the_owned_gate(self) -> None:
        commands = list(VALIDATOR.POSTGRES_TEST_COMMANDS)
        immediate_activation = (
            "cargo test --locked -p registry-breg --features postgres-test,tooling,schema "
            "--test postgres_immediate_action_activation"
        )
        webhook_outbox = (
            "cargo test --locked -p registry-breg --features postgres-test,tooling,schema "
            "--test postgres_webhook_outbox"
        )
        self.assertEqual(
            commands.index(immediate_activation) + 1, commands.index(webhook_outbox)
        )

    def test_postgres_immediate_action_examples_are_registered_after_core_action_gate(
        self,
    ) -> None:
        commands = list(VALIDATOR.POSTGRES_TEST_COMMANDS)
        mutation = "cargo test --locked -p registry-breg --features postgres-test,tooling,schema --test postgres_mutation"
        mutation_logical_names = (
            "cargo test --locked -p registry-breg --features postgres-test,tooling,schema "
            "--test postgres_mutation_logical_names"
        )
        immediate_actions = (
            "cargo test --locked -p registry-breg --features postgres-test,tooling,schema "
            "--test postgres_immediate_actions"
        )
        immediate_examples = (
            "cargo test --locked -p registry-breg --features postgres-test,tooling,schema "
            "--test postgres_immediate_action_examples"
        )
        immediate_activation = (
            "cargo test --locked -p registry-breg --features postgres-test,tooling,schema "
            "--test postgres_immediate_action_activation"
        )
        webhook_outbox = (
            "cargo test --locked -p registry-breg --features postgres-test,tooling,schema "
            "--test postgres_webhook_outbox"
        )
        self.assertEqual(
            commands.index(mutation) + 1, commands.index(mutation_logical_names)
        )
        self.assertEqual(
            commands.index(mutation_logical_names) + 1,
            commands.index(immediate_actions),
        )
        self.assertEqual(
            commands.index(immediate_actions) + 1, commands.index(immediate_examples)
        )
        self.assertEqual(
            commands.index(immediate_examples) + 1, commands.index(immediate_activation)
        )
        self.assertEqual(
            commands.index(immediate_activation) + 1, commands.index(webhook_outbox)
        )

    def test_postgres_webhook_delivery_follows_atomic_capture_in_the_owned_gate(
        self,
    ) -> None:
        commands = list(VALIDATOR.POSTGRES_TEST_COMMANDS)
        webhook_outbox = (
            "cargo test --locked -p registry-breg --features postgres-test,tooling,schema "
            "--test postgres_webhook_outbox"
        )
        webhook_delivery = (
            "cargo test --locked -p registry-breg --features postgres-test,tooling,schema "
            "--test postgres_webhook_delivery"
        )
        self.assertEqual(
            commands.index(webhook_outbox) + 1, commands.index(webhook_delivery)
        )

    def test_postgres_data_journeys_follow_batch_in_the_owned_gate(self) -> None:
        commands = list(VALIDATOR.POSTGRES_TEST_COMMANDS)
        batch = "cargo test --locked -p registry-breg --features postgres-test,tooling,schema --test postgres_batch"
        facility = (
            "cargo test --locked -p registry-breg --features postgres-test,tooling,schema "
            "--test postgres_data_facility"
        )
        export = (
            "cargo test --locked -p registry-breg --features postgres-test,tooling,schema "
            "--test postgres_data_export"
        )
        self.assertEqual(commands.index(batch) + 1, commands.index(facility))
        self.assertEqual(commands.index(facility) + 1, commands.index(export))

    def test_postgres_tls_entrypoint_refuses_to_silently_skip_without_container_id(
        self,
    ) -> None:
        script = VALIDATOR.POSTGRES_TLS_ENTRYPOINT
        self.assertTrue(os.access(script, os.X_OK))
        environment = os.environ.copy()
        environment.pop("BREG_TEST_TLS_POSTGRES_CONTAINER_ID", None)
        result = subprocess.run(
            [str(script)],
            cwd=VALIDATOR.REPOSITORY_ROOT,
            env=environment,
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(2, result.returncode)
        self.assertIn("BREG_TEST_TLS_POSTGRES_CONTAINER_ID must be set", result.stderr)
        self.assertNotIn("docker", result.stdout + result.stderr)

    def test_postgres_tls_entrypoint_keeps_its_exact_owned_command_and_ci_invocation(
        self,
    ) -> None:
        errors: list[str] = []
        VALIDATOR.validate_postgres_tls_entrypoint(errors)
        self.assertEqual([], errors)

    def test_planned_invariant_cannot_claim_an_executable_test(self) -> None:
        original = VALIDATOR.load_yaml

        def load_with_test(path: Path):
            value = copy.deepcopy(original(path))
            if path.name == "security-invariant-matrix.yaml":
                row = value["invariants"][0]
                row["state"] = "planned"
            return value

        errors: list[str] = []
        with mock.patch.object(VALIDATOR, "load_yaml", side_effect=load_with_test):
            VALIDATOR.validate_security({"W0", "W1", "W2", "W3", "W4", "W5"}, errors)
        self.assertTrue(
            any("unknown keys negativeTest" in error for error in errors), errors
        )

    def test_planned_invariant_requires_real_refusal(self) -> None:
        original = VALIDATOR.load_yaml

        def load_without_refusal(path: Path):
            value = copy.deepcopy(original(path))
            if path.name == "security-invariant-matrix.yaml":
                value["invariants"][0].pop("refusal")
            return value

        errors: list[str] = []
        with mock.patch.object(
            VALIDATOR, "load_yaml", side_effect=load_without_refusal
        ):
            VALIDATOR.validate_security({"W0", "W1", "W2", "W3", "W4", "W5"}, errors)
        self.assertTrue(
            any("missing keys refusal" in error for error in errors), errors
        )

    def test_duplicate_security_identifier_is_rejected(self) -> None:
        original = VALIDATOR.load_yaml

        def load_with_duplicate(path: Path):
            value = copy.deepcopy(original(path))
            if path.name == "security-invariant-matrix.yaml":
                value["invariants"][1]["id"] = "BREG-SEC-01"
            return value

        errors: list[str] = []
        with mock.patch.object(VALIDATOR, "load_yaml", side_effect=load_with_duplicate):
            VALIDATOR.validate_security({"W0", "W1", "W2", "W3", "W4", "W5"}, errors)
        self.assertTrue(
            any("duplicate identifier" in error for error in errors), errors
        )

    def test_closed_security_range_rejects_a_missing_final_invariant(self) -> None:
        original = VALIDATOR.load_yaml

        def load_without_final_invariant(path: Path):
            value = copy.deepcopy(original(path))
            if path.name == "security-invariant-matrix.yaml":
                value["invariants"] = value["invariants"][:-1]
            elif path.name == "security-test-traceability.yaml":
                value["traceability"] = value["traceability"][:-1]
            return value

        errors: list[str] = []
        with mock.patch.object(
            VALIDATOR, "load_yaml", side_effect=load_without_final_invariant
        ):
            VALIDATOR.validate_security({"W0", "W1", "W2", "W3", "W4", "W5"}, errors)
        self.assertIn(
            "security matrix: must contain the complete closed product invariant identifiers",
            errors,
        )

    def test_enforced_invariant_must_bind_one_resolving_test(self) -> None:
        original = VALIDATOR.load_yaml

        def load_enforced_without_test(path: Path):
            value = copy.deepcopy(original(path))
            if path.name == "security-invariant-matrix.yaml":
                row = next(
                    row for row in value["invariants"] if row["state"] == "enforced"
                )
                row.pop("negativeTest")
            return value

        errors: list[str] = []
        with mock.patch.object(
            VALIDATOR, "load_yaml", side_effect=load_enforced_without_test
        ):
            VALIDATOR.validate_security({"W0", "W1", "W2", "W3", "W4", "W5"}, errors)
        self.assertTrue(
            any("missing keys negativeTest" in error for error in errors), errors
        )

    def test_helper_named_like_a_test_is_not_an_executable_test(self) -> None:
        def test_nested_helper() -> None:
            return None

        self.assertTrue(callable(test_nested_helper))
        errors: list[str] = []
        VALIDATOR.executable_test_resolves(
            {
                "path": "products/breg/scripts/test_validate_product.py",
                "name": "test_nested_helper",
            },
            "negative test",
            errors,
        )
        self.assertTrue(any("does not resolve" in error for error in errors), errors)

    def test_unresolved_acceptance_reference_is_rejected(self) -> None:
        original = VALIDATOR.load_yaml

        def load_unknown_journey(path: Path):
            value = copy.deepcopy(original(path))
            if path.name == "definition-of-done.yaml":
                value["requirements"][0]["journeys"] = ["BREG-J99"]
            return value

        with mock.patch.object(
            VALIDATOR, "load_yaml", side_effect=load_unknown_journey
        ):
            errors = VALIDATOR.validate_all()
        self.assertTrue(
            any("references unknown journey" in error for error in errors), errors
        )

    def test_definition_of_done_cannot_omit_a_v1_requirement(self) -> None:
        original = VALIDATOR.load_yaml

        def load_without_requirement(path: Path):
            value = copy.deepcopy(original(path))
            if path.name == "definition-of-done.yaml":
                value["requirements"] = [
                    row for row in value["requirements"] if row["id"] != "BREG-V1-44"
                ]
            return value

        errors: list[str] = []
        with mock.patch.object(
            VALIDATOR, "load_yaml", side_effect=load_without_requirement
        ):
            VALIDATOR.validate_definition_of_done(errors)
        self.assertIn(
            "definition of done: must contain BREG-V1-01 through BREG-V1-44 exactly once in order",
            errors,
        )

    def test_definition_of_done_rejects_a_duplicate_v1_requirement(self) -> None:
        original = VALIDATOR.load_yaml

        def load_with_duplicate_requirement(path: Path):
            value = copy.deepcopy(original(path))
            if path.name == "definition-of-done.yaml":
                row = next(
                    row for row in value["requirements"] if row["id"] == "BREG-V1-01"
                )
                index = value["requirements"].index(row)
                value["requirements"].insert(index + 1, copy.deepcopy(row))
            return value

        errors: list[str] = []
        with mock.patch.object(
            VALIDATOR, "load_yaml", side_effect=load_with_duplicate_requirement
        ):
            VALIDATOR.validate_definition_of_done(errors)
        self.assertTrue(
            any("duplicate identifier BREG-V1-01" in error for error in errors), errors
        )

    def test_definition_of_done_rejects_a_nonexistent_evidence_test(self) -> None:
        original = VALIDATOR.load_yaml

        def load_with_nonexistent_test(path: Path):
            value = copy.deepcopy(original(path))
            if path.name == "definition-of-done.yaml":
                row = next(
                    row for row in value["requirements"] if row["id"] == "BREG-V1-01"
                )
                row["evidence"][0]["name"] = "test_that_does_not_exist"
            return value

        errors: list[str] = []
        with mock.patch.object(
            VALIDATOR, "load_yaml", side_effect=load_with_nonexistent_test
        ):
            VALIDATOR.validate_definition_of_done(errors)
        self.assertTrue(
            any("exact executable test does not resolve" in error for error in errors),
            errors,
        )

    def test_enforced_requirement_cannot_retain_a_partial_gap(self) -> None:
        original = VALIDATOR.load_yaml

        def load_with_stale_gap(path: Path):
            value = copy.deepcopy(original(path))
            if path.name == "definition-of-done.yaml":
                row = next(
                    row for row in value["requirements"] if row["state"] == "enforced"
                )
                row["gap"] = "stale gap"
            return value

        errors: list[str] = []
        with mock.patch.object(VALIDATOR, "load_yaml", side_effect=load_with_stale_gap):
            VALIDATOR.validate_definition_of_done(errors)
        self.assertTrue(any("unknown keys gap" in error for error in errors), errors)

    def test_acceptance_matrix_cannot_omit_a_required_journey(self) -> None:
        original = VALIDATOR.load_yaml

        def load_without_journey(path: Path):
            value = copy.deepcopy(original(path))
            if path.name == "acceptance-scenario-matrix.yaml":
                value["scenarios"].pop()
            return value

        errors: list[str] = []
        with mock.patch.object(
            VALIDATOR, "load_yaml", side_effect=load_without_journey
        ):
            VALIDATOR.validate_acceptance(errors)
        self.assertIn(
            "acceptance matrix: must contain BREG-J01 through BREG-J24 exactly once in order",
            errors,
        )

    def test_contract_state_vocabulary_is_closed(self) -> None:
        original = VALIDATOR.load_yaml

        def load_with_unknown_state(path: Path):
            value = copy.deepcopy(original(path))
            if path.name == "acceptance-scenario-matrix.yaml":
                value["scenarios"][0]["state"] = "complete"
            return value

        errors: list[str] = []
        with mock.patch.object(
            VALIDATOR, "load_yaml", side_effect=load_with_unknown_state
        ):
            VALIDATOR.validate_acceptance(errors)
        self.assertTrue(
            any("expected enforced, partial, or planned" in error for error in errors),
            errors,
        )

    def test_shell_evidence_name_must_match_the_executable_filename(self) -> None:
        errors: list[str] = []
        VALIDATOR.executable_test_resolves(
            {
                "path": "products/breg/scripts/check-source-neutrality.sh",
                "name": "different-script.sh",
            },
            "shell evidence",
            errors,
        )
        self.assertTrue(
            any("exact executable test does not resolve" in error for error in errors),
            errors,
        )

    def test_asset_fixture_cannot_gain_a_business_entity(self) -> None:
        original = VALIDATOR.load_yaml

        def load_with_hardcoding(path: Path):
            value = copy.deepcopy(original(path))
            if (
                path.name == "registry.yaml"
                and path.parent.name == "asset-site-placement"
            ):
                value["recordTypes"]["business"] = {"route": "businesses"}
            return value

        errors: list[str] = []
        with mock.patch.object(
            VALIDATOR, "load_yaml", side_effect=load_with_hardcoding
        ):
            VALIDATOR.validate_fixture(errors)
        self.assertTrue(
            any("complete non-person entity set" in error for error in errors), errors
        )

    def test_asset_fixture_package_has_only_the_production_identity_keys(self) -> None:
        original = VALIDATOR.load_yaml

        def load_with_unknown_package_key(path: Path):
            value = copy.deepcopy(original(path))
            if (
                path.name == "registry.yaml"
                and path.parent.name == "asset-site-placement"
            ):
                value["package"]["repairMissingIdentity"] = True
            return value

        errors: list[str] = []
        with mock.patch.object(
            VALIDATOR, "load_yaml", side_effect=load_with_unknown_package_key
        ):
            VALIDATOR.validate_fixture(errors)
        self.assertTrue(
            any(
                "asset fixture.package: unknown keys repairMissingIdentity" in error
                for error in errors
            ),
            errors,
        )

    def test_asset_fixture_package_refuses_a_retired_identity_key(self) -> None:
        original = VALIDATOR.load_yaml

        def load_with_retired_sequence(path: Path):
            value = copy.deepcopy(original(path))
            if (
                path.name == "registry.yaml"
                and path.parent.name == "asset-site-placement"
            ):
                value["package"]["sequence"] = 1
            return value

        errors: list[str] = []
        with mock.patch.object(
            VALIDATOR, "load_yaml", side_effect=load_with_retired_sequence
        ):
            VALIDATOR.validate_fixture(errors)
        self.assertIn("asset fixture.package: unknown keys sequence", errors)

    def test_package_layout_cannot_drop_a_required_entry(self) -> None:
        original = VALIDATOR.load_yaml

        def load_without_entry(path: Path):
            value = copy.deepcopy(original(path))
            if path.name == "package-layout.yaml":
                value["entries"].pop()
            return value

        errors: list[str] = []
        with mock.patch.object(VALIDATOR, "load_yaml", side_effect=load_without_entry):
            VALIDATOR.validate_package_layout(errors)
        self.assertTrue(
            any("missing required entry tuples" in error for error in errors), errors
        )

    def test_package_layout_binds_fixture_journeys_as_required_reviewed_source(
        self,
    ) -> None:
        original = VALIDATOR.load_yaml

        def load_with_wrong_fixture_role(path: Path):
            value = copy.deepcopy(original(path))
            if path.name == "package-layout.yaml":
                for entry in value["entries"]:
                    if entry["path"] == "tests/journeys.yaml":
                        entry["role"] = "generated-test-receipt"
            return value

        errors: list[str] = []
        with mock.patch.object(
            VALIDATOR, "load_yaml", side_effect=load_with_wrong_fixture_role
        ):
            VALIDATOR.validate_package_layout(errors)
        self.assertTrue(
            any("missing required entry tuples" in error for error in errors), errors
        )
        self.assertTrue(
            any("unexpected entry tuples" in error for error in errors), errors
        )

    def test_package_layout_requires_the_shared_envelope_and_optional_revision(self) -> None:
        original = VALIDATOR.load_yaml

        def load_without_shared_envelope(path: Path):
            value = copy.deepcopy(original(path))
            if path.name == "package-layout.yaml":
                value["entries"] = [
                    entry
                    for entry in value["entries"]
                    if entry["path"] not in {"SHA256SUMS", "REVISION"}
                ]
            return value

        errors: list[str] = []
        with mock.patch.object(
            VALIDATOR, "load_yaml", side_effect=load_without_shared_envelope
        ):
            VALIDATOR.validate_package_layout(errors)
        missing = "\n".join(errors)
        self.assertIn("SHA256SUMS", missing)
        self.assertIn("shared-checksum-envelope", missing)
        self.assertIn("REVISION", missing)
        self.assertIn("operator-revision", missing)

    def test_package_layout_binds_action_inventory_and_schemas_as_optional_generated_outputs(
        self,
    ) -> None:
        original = VALIDATOR.load_yaml

        def load_without_action_entries(path: Path):
            value = copy.deepcopy(original(path))
            if path.name == "package-layout.yaml":
                value["entries"] = [
                    entry
                    for entry in value["entries"]
                    if entry["path"]
                    not in {"inventories/actions.json", "action-schemas"}
                ]
            return value

        errors: list[str] = []
        with mock.patch.object(
            VALIDATOR, "load_yaml", side_effect=load_without_action_entries
        ):
            VALIDATOR.validate_package_layout(errors)
        self.assertTrue(
            any("missing required entry tuples" in error for error in errors), errors
        )

    def test_package_layout_refuses_a_package_signatures_entry(self) -> None:
        original = VALIDATOR.load_yaml

        def load_with_signatures(path: Path):
            value = copy.deepcopy(original(path))
            if path.name == "package-layout.yaml":
                value["entries"].append(
                    {"path": "signatures", "role": "package-signatures", "required": False}
                )
            return value

        errors: list[str] = []
        with mock.patch.object(VALIDATOR, "load_yaml", side_effect=load_with_signatures):
            VALIDATOR.validate_package_layout(errors)
        self.assertTrue(
            any("unexpected entry tuples" in error and "package-signatures" in error for error in errors),
            errors,
        )

    def test_package_layout_cannot_allow_embedded_migration_credential(self) -> None:
        original = VALIDATOR.load_yaml

        def load_without_migration_credential(path: Path):
            value = copy.deepcopy(original(path))
            if path.name == "package-layout.yaml":
                value["forbiddenEmbeddedRoles"].remove("migration-credential")
            return value

        errors: list[str] = []
        with mock.patch.object(
            VALIDATOR, "load_yaml", side_effect=load_without_migration_credential
        ):
            VALIDATOR.validate_package_layout(errors)
        self.assertTrue(
            any("complete forbidden role set" in error for error in errors), errors
        )


if __name__ == "__main__":
    unittest.main()
