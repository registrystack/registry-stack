#!/usr/bin/env python3

from __future__ import annotations

import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


sys.dont_write_bytecode = True
SCRIPT_DIR = Path(__file__).parent
COMPARATOR_PATH = SCRIPT_DIR / "compare-generated-tree.py"
SPEC = importlib.util.spec_from_file_location("breg_generated_tree", COMPARATOR_PATH)
assert SPEC is not None and SPEC.loader is not None
COMPARATOR = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = COMPARATOR
SPEC.loader.exec_module(COMPARATOR)


class GeneratedGateTests(unittest.TestCase):
    def test_ordinary_gates_preserve_compiler_wrapper_choice(self) -> None:
        # Stop at the first Cargo invocation: these probes need neither a Rust
        # build nor a database, but exercise the scripts' real environment.
        gates = (
            ("check-generated.sh", []),
            ("check-tool-schemas.sh", []),
            ("test-postgres.sh", ["--lane", "immediate-actions"]),
        )
        for name, arguments in gates:
            for wrapper in (None, "", "/compiler wrappers/custom-cache"):
                with self.subTest(gate=name, wrapper=wrapper), tempfile.TemporaryDirectory() as temporary:
                    root = Path(temporary)
                    script = root / "products/breg/scripts" / name
                    script.parent.mkdir(parents=True)
                    shutil.copy2(SCRIPT_DIR / name, script)
                    bin_dir = root / "bin"
                    bin_dir.mkdir()
                    cargo = bin_dir / "cargo"
                    cargo.write_text(
                        "#!/usr/bin/env python3\n"
                        "import json, os\n"
                        "from pathlib import Path\n"
                        "keys = ('RUSTC_WRAPPER', 'CARGO_INCREMENTAL', "
                        "'CARGO_PROFILE_DEV_DEBUG', 'CARGO_PROFILE_TEST_DEBUG')\n"
                        "Path(os.environ['CARGO_ENV_PROBE']).write_text(\n"
                        "    json.dumps({key: os.environ.get(key) for key in keys}))\n"
                        "raise SystemExit(73)\n",
                        encoding="utf-8",
                    )
                    cargo.chmod(0o755)
                    probe = root / "cargo-environment.json"
                    env = dict(os.environ)
                    env.pop("RUSTC_WRAPPER", None)
                    if wrapper is not None:
                        env["RUSTC_WRAPPER"] = wrapper
                    env["PATH"] = str(bin_dir) + os.pathsep + env["PATH"]
                    env["CARGO_ENV_PROBE"] = str(probe)
                    env["BREG_TEST_DATABASE_URL"] = "postgres://unused/unused"
                    result = subprocess.run(
                        ["bash", str(script), *arguments],
                        cwd=root, env=env, capture_output=True, text=True, timeout=10,
                    )
                    self.assertEqual(73, result.returncode, result.stdout + result.stderr)
                    observed = json.loads(probe.read_text(encoding="utf-8"))
                    # Unset lets Cargo use its configured wrapper; empty is an
                    # explicit opt-out; a caller's custom wrapper is retained.
                    self.assertEqual(wrapper, observed.pop("RUSTC_WRAPPER"))
                    self.assertEqual({key: "0" for key in observed}, observed)

    def test_comparator_rejects_a_missing_committed_artifact(self) -> None:
        baseline = SCRIPT_DIR.parent / "generated/minimal"
        with tempfile.TemporaryDirectory() as temporary:
            candidate = Path(temporary) / "candidate"
            shutil.copytree(baseline, candidate)
            (candidate / COMPARATOR.MINIMAL_PATHS[-1]).unlink()
            errors = COMPARATOR.compare(baseline, candidate)
        self.assertTrue(any("candidate is missing expected artifacts" in error for error in errors), errors)

    def test_comparator_requires_native_action_and_proposal_artifacts(self) -> None:
        baseline = SCRIPT_DIR.parent / "generated/facility"
        required = (
            "compiled/actions.json",
            "generated/action-schemas/register-facility.availability.input.schema.json",
            "generated/action-schemas/register-facility.availability.response.schema.json",
            "generated/action-schemas/register-facility.invoke.input.schema.json",
            "generated/action-schemas/register-facility.invoke.response.schema.json",
            "generated/action-schemas/correct-address.invoke.response.schema.json",
            "generated/review-context-schemas/correct-address.schema.json",
            "generated/review-context-schemas/index.json",
        )
        for artifact in required:
            with self.subTest(artifact=artifact), tempfile.TemporaryDirectory() as temporary:
                candidate = Path(temporary) / "candidate"
                shutil.copytree(baseline, candidate)
                (candidate / artifact).unlink()
                errors = COMPARATOR.compare(baseline, candidate)
                self.assertTrue(any(artifact in error for error in errors), errors)
        response = json.loads(
            (
                baseline
                / "generated/action-schemas/correct-address.invoke.response.schema.json"
            ).read_text()
        )
        self.assertLessEqual(
            {"actionId", "submissionVersion", "state", "links"},
            response["properties"].keys(),
        )
        self.assertEqual(["draft", "submitted", "applied", "cancelled", "rejected"], response["properties"]["state"]["enum"])

    def test_action_contract_exports_are_required_and_compared_byte_for_byte(self) -> None:
        baseline = SCRIPT_DIR.parent / "generated/facility"
        export = json.loads((baseline / "generated/action-contracts.json").read_text())
        self.assertEqual("BRegActionContracts", export["kind"])
        self.assertEqual("id.registrystack.org/formats/breg/action-contracts/v1", export["apiVersion"])
        for artifact in ("generated/action-contracts.json", "generated/action-contracts.schema.json"):
            with self.subTest(artifact=artifact), tempfile.TemporaryDirectory() as temporary:
                candidate = Path(temporary) / "candidate"
                shutil.copytree(baseline, candidate)
                path = candidate / artifact
                original = path.read_bytes()
                path.unlink()
                errors = COMPARATOR.compare(baseline, candidate)
                self.assertTrue(any(artifact in error and "missing expected artifacts" in error for error in errors), errors)
                path.write_bytes(original + b"\n")
                self.assertIn(f"generated bytes differ: {artifact}", COMPARATOR.compare(baseline, candidate))

    def test_comparator_rejects_unknown_baselines(self) -> None:
        baseline = SCRIPT_DIR.parent / "generated/minimal"
        with tempfile.TemporaryDirectory() as temporary:
            unknown = Path(temporary) / "unregistered"
            shutil.copytree(baseline, unknown)
            with self.assertRaisesRegex(ValueError, "unknown generated baseline"):
                COMPARATOR.compare(unknown, baseline)

    def test_comparator_rejects_unexpected_artifacts_and_changed_bytes(self) -> None:
        baseline = SCRIPT_DIR.parent / "generated/minimal"
        with tempfile.TemporaryDirectory() as temporary:
            candidate = Path(temporary) / "candidate"
            shutil.copytree(baseline, candidate)
            (candidate / "obsolete.schema.json").write_text("{}")
            artifact = "generated/sdk/project.py"
            with (candidate / artifact).open("a") as output:
                output.write("\n# stale SDK\n")
            errors = COMPARATOR.compare(baseline, candidate)
            self.assertTrue(any("candidate has unexpected artifacts: obsolete.schema.json" in error for error in errors), errors)
            self.assertIn(f"generated bytes differ: {artifact}", errors)

    def test_comparator_rejects_a_missing_artifact_in_both_trees(self) -> None:
        baseline = SCRIPT_DIR.parent / "generated/minimal"
        with tempfile.TemporaryDirectory() as temporary:
            incomplete = Path(temporary) / "minimal"
            candidate = Path(temporary) / "candidate"
            shutil.copytree(baseline, incomplete)
            artifact = "generated/postgres/schema.sql"
            (incomplete / artifact).unlink()
            shutil.copytree(incomplete, candidate)
            errors = COMPARATOR.compare(incomplete, candidate)
            self.assertTrue(any(f"baseline is missing expected artifacts: {artifact}" in error for error in errors), errors)
            self.assertTrue(any(f"candidate is missing expected artifacts: {artifact}" in error for error in errors), errors)

    def test_canonical_gate_compares_sdk_and_proposal_contracts(self) -> None:
        baseline = SCRIPT_DIR.parent / "generated/facility"
        self.assertEqual([], COMPARATOR.compare(baseline, baseline))
        with tempfile.TemporaryDirectory() as temporary:
            candidate = Path(temporary) / "candidate"
            shutil.copytree(baseline, candidate)
            (candidate / "generated/sdk/project.ts").unlink()
            self.assertTrue(any("project.ts" in error for error in COMPARATOR.compare(baseline, candidate)))
        script = (SCRIPT_DIR / "check-generated.sh").read_text()
        self.assertIn("--example example-artifacts", script)
        self.assertIn('python3 "$script_dir/compare-generated-tree.py"', script)
        self.assertIn('"$repository_root/products/breg/generated/facility" "$temporary_root/facility"', script)
        self.assertIn("authoring_baseline", script)
        self.assertIn("runtime_baseline", script)
        self.assertNotIn("change-requests", script)
        self.assertNotIn(" serve ", script)
        self.assertNotIn(" apply ", script)

    def test_canonical_minimal_gate_requires_native_record_sdk(self) -> None:
        baseline = SCRIPT_DIR.parent / "generated/minimal"
        self.assertEqual([], COMPARATOR.compare(baseline, baseline))
        with tempfile.TemporaryDirectory() as temporary:
            candidate = Path(temporary) / "candidate"
            shutil.copytree(baseline, candidate)
            (candidate / "generated/sdk/project.py").unlink()
            errors = COMPARATOR.compare(baseline, candidate)
            self.assertTrue(any("project.py" in error for error in errors), errors)
        script = (SCRIPT_DIR / "check-generated.sh").read_text()
        self.assertIn("--project minimal", script)
        self.assertIn('"$repository_root/products/breg/generated/minimal" "$temporary_root/minimal"', script)

    def test_facility_console_typecheck_inputs_resolve(self) -> None:
        product = SCRIPT_DIR.parent
        console = product / "examples/facility/console"
        sdk = (product / "generated/facility/generated/sdk").resolve()
        typescript = json.loads((console / "tsconfig.json").read_text())
        python = json.loads((console / "pyrightconfig.json").read_text())
        for configured in typescript["files"] + python["include"]:
            with self.subTest(configured=configured):
                self.assertTrue((console / configured).is_file(), configured)
        self.assertEqual(
            sdk,
            (console / typescript["files"][1]).resolve().parent,
        )
        self.assertEqual([sdk], [(console / path).resolve() for path in python["extraPaths"]])
        self.assertEqual(
            SCRIPT_DIR.parents[2].resolve(),
            (console / typescript["compilerOptions"]["rootDir"]).resolve(),
        )
        for configured in typescript["compilerOptions"]["paths"].values():
            for path in configured:
                self.assertTrue((console / path).is_file(), path)

    def test_editor_schemas_expose_native_breg_without_retired_aliases(self) -> None:
        authoring = SCRIPT_DIR.parent / "generated/authoring"
        for name in ("registry-project.schema.json", "registry-module.schema.json"):
            schema = json.loads((authoring / name).read_text())
            properties = schema["properties"]
            self.assertTrue({"recordTypes", "valueTypes", "actionPlans", "actions"} <= properties.keys(), name)
            self.assertNotIn("functions", properties)
            self.assertNotIn("entities", properties)
            self.assertNotIn("extendEntities", properties)
            action = properties["actions"]["additionalProperties"]["properties"]
            self.assertLessEqual({"plan", "execution", "commitGuards"}, action.keys())
            self.assertNotIn("handler", action)
            self.assertNotIn("effects", action)
            plan_variants = {
                variant["properties"]["type"]["const"]: variant
                for variant in schema["$defs"]["ActionPlanSource"]["oneOf"]
            }
            self.assertEqual(set(plan_variants), {"fixed", "scripted"})
            scripted = plan_variants["scripted"]
            self.assertIn("actionPlan", scripted["required"])
            self.assertNotIn("function", scripted["properties"])
            if name == "registry-project.schema.json":
                permissions = schema["$defs"]["ProposalPermissionSource"]["properties"]
                self.assertLessEqual(
                    {
                        "action", "reviewAuthority", "readableInputs", "readableContextFields",
                        "readableAttachments", "writableAttachments",
                    },
                    permissions.keys(),
                )
            record_type = properties["recordTypes"]["additionalProperties"]
            self.assertNotIn("id", record_type["properties"])
            self.assertNotIn("changeRequest", record_type["properties"])

    def test_example_workflows_publish_unsigned_packages(self) -> None:
        product = SCRIPT_DIR.parent
        workflows = [
            SCRIPT_DIR / "test-historical-workflow.sh",
            SCRIPT_DIR / "test-promotion.sh",
            product / "acceptance/person-registration-rhai/tests/live_registration.py",
            product / "acceptance/farmer-landholding-evidence/tests/live_registration.py",
            product / "acceptance/farmer-landholding-evidence/tests/run-live.py",
            product / "acceptance/reviewed-evidence-journey/tests/run_live.py",
        ]
        for workflow in workflows:
            source = workflow.read_text(encoding="utf-8")
            for retired in (
                "--signatures",
                "--signature-threshold",
                "--signature-key-id",
                "--database-id",
                "--baseline-runtime-config",
                "signing-input.json",
                "trustAnchorPath",
                "activeRevision",
                "activeSequence",
                "compilerSourceRevision",
            ):
                with self.subTest(workflow=workflow.name, retired=retired):
                    self.assertNotIn(retired, source)

    def test_operator_project_edits_resolve_against_the_native_fixture(self) -> None:
        import yaml
        fixture = SCRIPT_DIR.parent / "fixtures/generic-operator-workflows"
        for script, variable in (("test-promotion.sh", "project_1"), ("test-backup-restore.sh", "project")):
            with self.subTest(script=script), tempfile.TemporaryDirectory() as temporary:
                project = Path(temporary) / "project"
                shutil.copytree(fixture, project)
                source = (SCRIPT_DIR / script).read_text()
                registry = project / "registry.yaml"
                shell_arguments = ""
                arguments = []
                if script == "test-promotion.sh":
                    legacy = re.search(r"(?m)^promotion_legacy_field='([^']+)'$", source)
                    self.assertIsNotNone(legacy)
                    shell_arguments = ' "$promotion_legacy_field"'
                    arguments.append(legacy.group(1))

                def edit(project_variable: str) -> None:
                    marker = f'python3 - "${project_variable}/registry.yaml"{shell_arguments} <<\'PY\'\n'
                    self.assertIn(marker, source)
                    snippet = source.split(marker, 1)[1].split("\nPY\n", 1)[0]
                    subprocess.run(
                        [sys.executable, "-", str(registry), *arguments],
                        input=snippet, text=True, check=True,
                    )

                edit(variable)
                model = yaml.safe_load(registry.read_text())
                self.assertEqual(
                    "https://generic-registry.example.test",
                    model["project"]["canonicalBaseIri"],
                )
                self.assertNotIn("entities", model)
                records = model["recordTypes"]
                self.assertEqual({"record", "record-group"}, records.keys())
                if script == "test-promotion.sh":
                    fields = records["record"]["fields"]
                    self.assertIn("legacy-note", {item["id"] for item in fields})
                    edit("project_2")
                    successor = yaml.safe_load(registry.read_text())
                    self.assertEqual(
                        [item for item in fields if item["id"] != "legacy-note"],
                        successor["recordTypes"]["record"]["fields"],
                    )
                    self.assertIn('model["recordTypes"]["record"]', source)
                else:
                    grants = model["accessProfiles"]["loader"]["permissions"]["records"]
                    self.assertEqual("record-group", grants[0]["recordType"])
                    self.assertEqual(["import"], grants[0]["operations"])
                    self.assertEqual(10, records["record-group"]["batch"]["maximumItems"])
                    self.assertEqual("record-created-v1", records["record"]["hooks"][0]["id"])
                self.assertIn("project lock", source)
                self.assertNotIn("--entity", source)

    def test_promotion_workflow_moves_one_package_through_two_environments(self) -> None:
        promotion = SCRIPT_DIR / "test-promotion.sh"
        self.assertTrue(os.access(promotion, os.X_OK))
        source = promotion.read_text(encoding="utf-8")
        for marker in (
            "BREG_TEST_TLS_CA_PEM_PATH",
            'if [[ "${BREG_SKIP_BUILD:-0}" != "1" ]]',
            "registry_prepare_cargo_runtime",
            "plan --runtime-config",
            "--initial",
            "status --runtime-config",
            "--baseline-package",
            "--reviewed-migrations",
            "--backup",
            "generate evidence-source",
            "registryRevision",
            "apply.backup-evidence.refused",
            "apply.package.refused",
            "apply.database.identity-mismatch",
            "has not activated the package at package.root",
            "catalog_digest",
        ):
            with self.subTest(marker=marker):
                self.assertIn(marker, source)
        workflow = (SCRIPT_DIR.parents[2] / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        self.assertIn("run: products/breg/scripts/test-promotion.sh", workflow)

    def test_backup_restore_workflow_proves_the_documented_recovery(self) -> None:
        proof = SCRIPT_DIR / "test-backup-restore.sh"
        self.assertTrue(os.access(proof, os.X_OK))
        source = proof.read_text(encoding="utf-8")
        for marker in (
            "BREG_TEST_TLS_CA_PEM_PATH",
            'if [[ "${BREG_SKIP_BUILD:-0}" != "1" ]]',
            "registry_prepare_cargo_runtime",
            "pg_dump",
            "pg_restore --exit-on-error",
            "startup.instance-claim.mismatch",
            "instance-claim.acknowledgement.required",
            "--acknowledge-original-retired",
            "startup.instance-id.pending-deliveries",
        ):
            with self.subTest(marker=marker):
                self.assertIn(marker, source)
        self.assertNotIn("--signing-key", source)
        workflow = (SCRIPT_DIR.parents[2] / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        self.assertIn("run: products/breg/scripts/test-backup-restore.sh", workflow)

    def test_adopter_workflow_uses_public_binaries_database_and_recovery(self) -> None:
        adopter_gate = (SCRIPT_DIR / "test-adopter-workflow.sh").read_text(encoding="utf-8")
        self.assertIn("mktemp -d", adopter_gate)
        self.assertIn('bregctl=${BREGCTL_BIN:-"$repository_root/target/debug/bregctl"}', adopter_gate)
        self.assertIn('breg=${BREG_BIN:-"$repository_root/target/debug/breg"}', adopter_gate)
        self.assertIn("registry_cargo_build", adopter_gate)
        self.assertIn("-p registry-bregctl", adopter_gate)
        self.assertIn("-p registry-breg", adopter_gate)
        self.assertIn("server_hash_before", adopter_gate)
        self.assertIn("server_hash_after", adopter_gate)
        self.assertIn('BREG_SKIP_BUILD=1 "$script_dir/test-historical-workflow.sh"', adopter_gate)
        self.assertNotIn("cargo run", adopter_gate)
        self.assertNotIn("--signing-key", adopter_gate)

        for marker in (
            "BREG_TEST_DATABASE_URL",
            "CREATE ROLE",
            "CREATE DATABASE",
            "CREATE SCHEMA registry_source",
            "CREATE SCHEMA registry_derived",
            "CREATE SCHEMA registry_context",
            "REVOKE ALL ON SCHEMA registry_internal, registry_data, registry_source, registry_derived, registry_context FROM PUBLIC",
            "adopter_schema_test_v1_database",
            "adopter_schema_test_v2_database",
            "adopter_production_database",
            "derive_admin_database_url",
            "secret:file/schema-test-v1-runtime-url",
            "secret:file/schema-test-v1-migration-url",
            "secret:file/schema-test-v2-runtime-url",
            "secret:file/schema-test-v2-migration-url",
            "secret:file/production-runtime-url",
            "secret:file/production-migration-url",
            "BREG_TEST_TLS_CA_PEM_PATH",
            'export SSL_CERT_FILE="$adopter_tls_ca_pem_path"',
            "umask 077",
            "apiVersion: id.registrystack.org/formats/breg/runtime/v1alpha1",
            "kind: BRegRuntimeConfig",
            "maximumTokenLifetimeSeconds: 3600",
            '"exp": now + 3600',
            "jwksSource:",
            "type: static",
            "documentRef: secret:file/oidc-jwks",
            "write_jwt",
            "--production",
            "for selector in openapi schemas manifest metadata sql; do",
            '"$bregctl" generate "$selector" "$fixture" --output "./$selector"',
            "products/breg/acceptance/asset-site-placement",
            "--record-type asset-item",
            'source["recordTypes"]',
            'profile["permissions"]["records"]',
            "schemaFingerprint",
            "missing-migration-url",
            "apply.database-configuration.refused",
            "author refusal changed the production database state",
            "apply --runtime-config",
            '"$breg" --runtime-config',
            "data validate",
            "data import",
            '"assetCode":"ASSET-PUBLIC-001"',
            '"assetClass":"equipment"',
            "entity_list_path",
            "http_get_json",
            "authorized public data read",
            "field-added-optional",
            "compatible-additive",
            "LOCK TABLE",
            "pg_terminate_backend",
            "apply.migration.statement-failed",
            "plan --runtime-config",
            "status --runtime-config",
            "assert_plan",
            "assert_ledger",
            "resumes",
            "maintenanceTargetPackageDigest",
            "--baseline-package",
            "--reviewed-migrations",
            "restricted successor field was disclosed",
        ):
            self.assertIn(marker, adopter_gate)
        self.assertNotIn("compare-generated-tree.py", adopter_gate)
        self.assertNotIn("--entity asset-item", adopter_gate)
        self.assertNotIn("needle =", adopter_gate)
        self.assertNotIn("--from-release", adopter_gate)
        self.assertNotIn("--signature", adopter_gate)
        self.assertNotIn('"psql", admin, "-d", database', adopter_gate)
        self.assertNotIn('"scope": "registry:records"', adopter_gate)

        historical_gate = (SCRIPT_DIR / "test-historical-workflow.sh").read_text(
            encoding="utf-8"
        )
        self.assertIn('if [[ "${BREG_SKIP_BUILD:-0}" != "1" ]]', historical_gate)
        self.assertIn("registry_prepare_cargo_runtime", historical_gate)

    def test_statistics_workflow_consumes_common_report_envelopes(self) -> None:
        source = (SCRIPT_DIR / "test-statistics-workflow.sh").read_text(encoding="utf-8")

        def validator(marker: str) -> str:
            return source.split(marker, 1)[1].split("\nPY\n", 1)[0]

        def validate(marker: str, report: dict[str, object]) -> subprocess.CompletedProcess[str]:
            with tempfile.TemporaryDirectory() as temporary:
                path = Path(temporary) / "report.json"
                path.write_text(json.dumps(report), encoding="utf-8")
                return subprocess.run(
                    [sys.executable, "-", str(path)],
                    input=validator(marker),
                    capture_output=True,
                    text=True,
                    timeout=5,
                )

        dev_marker = 'python3 - "$temporary_root/dev.json" <<\'PY\'\n'
        dev = {
            "schema_version": "registry.rstack.dev.v1",
            "run_id": "run-fixture",
            "products": {"breg": "http://127.0.0.1:8091"},
            "scenarios": [{"id": "facility-bounded-read", "result": "passed"}],
        }
        accepted = validate(dev_marker, dev)
        self.assertEqual(0, accepted.returncode, accepted.stderr)
        self.assertEqual(f'{dev["products"]["breg"]}\n', accepted.stdout)
        for refused_report in (
            {**dev, "scenarios": [{"id": "facility-bounded-read", "result": "failed"}], "recordData": "value-canary"},
            {**dev, "products": {}, "recordData": "value-canary"},
            {**dev, "schema_version": "registry.rstack.error.v1", "recordData": "value-canary"},
        ):
            refused = validate(dev_marker, refused_report)
            self.assertNotEqual(0, refused.returncode)
            self.assertIn("rstack dev did not reach ready", refused.stderr)
            self.assertNotIn("value-canary", refused.stderr)

        publish_marker = 'python3 - "$temporary_root/publish.json" <<\'PY\'\n'
        publish = {
            "ok": True,
            "command": "statistics publish",
            "status": "complete",
            "outcome": "final",
            "period": "2025-01",
            "version": "1.0.0-dev",
            "releaseVersion": 1,
        }
        accepted = validate(publish_marker, publish)
        self.assertEqual(0, accepted.returncode, accepted.stderr)
        for refused_report in (
            {**publish, "outcome": "provisional"},
            {**publish, "releaseVersion": 2},
            {key: value for key, value in publish.items() if key != "releaseVersion"},
        ):
            refused = validate(publish_marker, refused_report)
            self.assertNotEqual(0, refused.returncode)

        withdraw_marker = 'python3 - "$temporary_root/withdraw.json" <<\'PY\'\n'
        withdraw = {
            "ok": True,
            "command": "statistics withdraw",
            "status": "complete",
            "outcome": "final",
            "dataset": "monthly-discharge-reports",
            "period": "2025-01",
            "version": "1.0.0-dev",
            "releaseVersion": 1,
            "withdrawal": {"reason": "source-data-error"},
        }
        accepted = validate(withdraw_marker, withdraw)
        self.assertEqual(0, accepted.returncode, accepted.stderr)
        for refused_report in (
            {**withdraw, "outcome": "provisional"},
            {**withdraw, "releaseVersion": 2},
            {key: value for key, value in withdraw.items() if key != "releaseVersion"},
        ):
            refused = validate(withdraw_marker, refused_report)
            self.assertNotEqual(0, refused.returncode)

    def test_postgres_tls_script_hands_off_public_ca_material_without_retaining_keys(self) -> None:
        tls_gate = (SCRIPT_DIR / "test-postgres-tls.sh").read_text(encoding="utf-8")
        self.assertIn("validate_caller_output_path", tls_gate)
        self.assertIn("BREG_TEST_TLS_CA_DER_PATH", tls_gate)
        self.assertIn("BREG_TEST_TLS_CA_PEM_PATH", tls_gate)
        self.assertIn("trusted-ca.der", tls_gate)
        self.assertIn("trusted-ca.pem", tls_gate)
        self.assertIn("wrong-ca.der", tls_gate)
        self.assertIn('mktemp "$(dirname -- "$caller_ca_pem_path")/.breg-postgres-ca-pem.XXXXXX"', tls_gate)
        self.assertIn('pg_isready -q -d "$database_url"', tls_gate)
        self.assertIn('pg_ctl -D "$postgres_data_directory" reload', tls_gate)
        self.assertIn('rm -rf -- "$tls_dir"', tls_gate)
        self.assertIn('chmod 600 "$tls_dir"/*.key', tls_gate)
        self.assertNotIn("trusted-ca.key\" \"$caller", tls_gate)

    def test_postgres_tls_setup_only_mode_stops_before_the_proof(self) -> None:
        tls_gate = (SCRIPT_DIR / "test-postgres-tls.sh").read_text(encoding="utf-8")
        setup_only = tls_gate.index('BREG_TEST_TLS_SETUP_ONLY:-0}" == "1"')
        self.assertLess(tls_gate.index('pg_isready -q -d "$database_url"'), setup_only)
        self.assertLess(setup_only, tls_gate.index("cargo test --locked -p registry-breg"))

    def test_local_postgres_tls_helper_prepares_the_ci_shape(self) -> None:
        helper = SCRIPT_DIR / "local-postgres-tls.sh"
        self.assertTrue(os.access(helper, os.X_OK))
        text = helper.read_text(encoding="utf-8")
        workflow = (SCRIPT_DIR.parents[2] / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        image = re.search(r"image='(postgis/postgis@sha256:[0-9a-f]{64})'", text)
        self.assertIsNotNone(image)
        self.assertIn(f"image: {image.group(1)}", workflow)
        self.assertIn("BREG_TEST_TLS_SETUP_ONLY=1", text)
        self.assertIn("docker inspect -f '{{.Id}}'", text)
        self.assertIn("-p 127.0.0.1::5432", text)
        self.assertIn('tls_dir="$repo_root/target/breg-postgres-tls"', text)
        for name in (
            "BREG_TEST_DATABASE_URL",
            "BREG_TEST_TLS_DATABASE_URL",
            "BREG_TEST_TLS_HOSTNAME_MISMATCH_DATABASE_URL",
            "BREG_TEST_TLS_DATABASE_HOST",
            "BREG_TEST_TLS_POSTGRES_CONTAINER_ID",
            "BREG_TEST_TLS_CA_PEM_PATH",
        ):
            self.assertIn(f"printf 'export {name}=%q\\n'", text)

    def test_comparator_rejects_a_symbolic_link_without_reading_its_target(self) -> None:
        if os.name == "nt":
            self.skipTest("symbolic-link setup is not portable on Windows")
        baseline = SCRIPT_DIR.parent / "generated/minimal"
        with tempfile.TemporaryDirectory() as temporary:
            candidate = Path(temporary) / "candidate"
            shutil.copytree(baseline, candidate)
            target = candidate / COMPARATOR.MINIMAL_PATHS[0]
            target.unlink()
            target.symlink_to("/not/a-generated-artifact")
            with self.assertRaisesRegex(ValueError, "symbolic link"):
                COMPARATOR.compare(baseline, candidate)


if __name__ == "__main__":
    unittest.main()
