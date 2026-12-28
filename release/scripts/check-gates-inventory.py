#!/usr/bin/env python3
"""Assert that declared RegistryStack gates are wired into root CI."""

from __future__ import annotations

import runpy
import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
CI_WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"
CI_CLASSIFIER = ROOT / ".github" / "scripts" / "ci_changes.py"
PLATFORM_FUZZ_RUNNER = ROOT / "products" / "platform" / "scripts" / "run-fuzz-smoke.sh"
CASEWORK_CHECKPOINT_RUNNER = (
    ROOT / "products" / "casework" / "scripts" / "check-checkpoint.sh"
)
CASEWORK_SCHEMA_RUNNER = (
    ROOT / "products" / "casework" / "scripts" / "check-schemas.sh"
)
SCHEDULING_CHECKPOINT_RUNNER = (
    ROOT / "products" / "scheduling" / "scripts" / "check-checkpoint.sh"
)
MESSAGING_CHECKPOINT_RUNNER = (
    ROOT / "products" / "messaging" / "scripts" / "check-checkpoint.sh"
)
DOCUMENTS_CHECKPOINT_RUNNER = (
    ROOT / "products" / "documents" / "scripts" / "check-checkpoint.sh"
)

# The ordinary Rust steps and host prerequisite are checked by
# RustGateInventoryTest in test_ci_changes.py.
REQUIRED_GATES: tuple[tuple[str, str], ...] = (
    ("Native delegated staff authority journey", "- name: Native delegated staff MCP authority journey"),
    ("Native delegated staff proof executes", "cargo test --locked -p registry-mcp --test native_casework"),
    (
        "Pull request concurrency group",
        "group: ci-${{ github.event_name == 'pull_request' && format('pr-{0}', github.event.pull_request.number) || format('run-{0}', github.run_id) }}",
    ),
    (
        "Pull request concurrency cancellation",
        "cancel-in-progress: ${{ github.event_name == 'pull_request' }}",
    ),
    ("Merge queue trigger", "merge_group:"),
    (
        "CI classifier invocation",
        "python3 .github/scripts/ci_event_routing.py",
    ),
    (
        "CI workflow change classification",
        '".github/workflows/ci.yml",',
    ),
    (
        "Release workflow change classification",
        '".github/workflows/release.yml": frozenset(',
    ),
    (
        "Evidence development workflow change classification",
        '".github/workflows/evidence-dev.yml": frozenset(',
    ),
    (
        "Release candidate workflow change classification",
        '".github/workflows/release-candidate.yml": frozenset(',
    ),
    (
        "Release repeatability workflow change classification",
        '".github/workflows/release-repeatability.yml": frozenset(',
    ),
    (
        "Release candidate cleanup workflow change classification",
        '".github/workflows/release-candidate-cleanup.yml": frozenset(',
    ),
    (
        "Release rehearsal workflow change classification",
        '".github/workflows/release-rehearsal.yml": frozenset(',
    ),
    (
        "Release upgrade rehearsal workflow change classification",
        '".github/workflows/release-upgrade-rehearsal.yml": frozenset(',
    ),
    ("actionlint version pin", 'ACTIONLINT_VERSION: "1.7.12"'),
    (
        "actionlint archive checksum",
        'ACTIONLINT_LINUX_X64_SHA256: "8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8"',
    ),
    (
        "actionlint workflow lint",
        '"${RUNNER_TEMP}/bin/actionlint"',
    ),
    (
        "Debian 13 image contract",
        "run: python3 release/scripts/check-debian13-images.py",
    ),
    (
        "GNU libc floor gate tests",
        "run: python3 -m unittest release/scripts/test_glibc_floor.py",
    ),
    (
        "Compact launcher unit suite",
        "uv run --frozen --project prototypes/compact python -m unittest discover -s prototypes/compact\n",
    ),
    (
        "Compact Functions host tests",
        "node --test prototypes/compact/functions.test.mjs",
    ),
    (
        "Shared process journey",
        "          REFERENCE_COMPACT_IMAGE: ${{ steps.compact-image.outputs.image }}\n"
        '          REFERENCE_COMPACT_ROLLBACK: "1"\n'
        "          REFERENCE_RECOVERY: stopped\n"
        "        run: |\n"
        "          set -euo pipefail\n"
        '          recipe="$GITHUB_WORKSPACE/deploy/examples/business-registration"\n'
        '          bash "$recipe/tests/run-reviewed-notice.sh"',
    ),
    (
        "Shared process online backup and restore drill",
        "          REFERENCE_COMPACT_IMAGE: ${{ steps.compact-image.outputs.image }}\n"
        "          PROFILE: ${{ matrix.profile }}\n"
        "        run: |\n"
        "          set -euo pipefail\n"
        "          # online-held or online-released\n"
        '          export REFERENCE_RECOVERY="${PROFILE#workflow-}"\n'
        '          recipe="$GITHUB_WORKSPACE/deploy/examples/business-registration"\n'
        '          bash "$recipe/tests/run-reviewed-notice.sh"',
    ),
    (
        "Shared process upgrade rehearsal",
        'bash "$recipe/tests/rehearse-upgrade.sh" "$tag" "$source/from-bin" "$old_image"',
    ),
    (
        "Advisory exposure policy tests",
        "run: python3 -m unittest release/scripts/test_check_advisory_baselines.py",
    ),
    ("Cargo metadata", "cargo metadata --locked --no-deps --format-version 1"),
    (
        "Rust shard matrix",
        "matrix: ${{ fromJSON(needs.changes.outputs.rust_matrix) }}",
    ),
    ("Disk-bounded Rust cache", "cache-targets: false"),
    ("Rust disk telemetry", "du -sh target 2>/dev/null || true"),
    (
        "Required Rust aggregate",
        "rust-result:\n    name: Rust workspace",
    ),
    (
        "Stable CI aggregate",
        "ci-result:\n    name: CI result",
    ),
    ("MCP dependency boundary", "python3 products/platform/scripts/check-mcp-dependencies.py"),
    ("MCP configuration schema drift", "run: cargo test --locked -p registry-mcp --features schema --lib schema::tests"),
    (
        "Session dependency boundary",
        "run: python3 products/platform/scripts/check-session-dependencies.py",
    ),
    (
        "Session dependency boundary tests",
        "run: python3 -m unittest products/platform/scripts/test_check_session_dependencies.py",
    ),
    ("Cargo deny", "run: cargo deny check"),
    (
        "Standalone Cargo lockfiles",
        "cargo update --workspace --locked \\\n"
        '              --manifest-path "$(dirname "${lock}")/Cargo.toml"',
    ),
    (
        "Platform path filter",
        "platform: ${{ steps.filter.outputs.platform }}",
    ),
    (
        "Platform assurance path filter",
        "platform_assurance: ${{ steps.filter.outputs.platform_assurance }}",
    ),
    (
        "Platform hygiene path filter",
        "platform_hygiene: ${{ steps.filter.outputs.platform_hygiene }}",
    ),
    ("Platform coverage job", "platform-coverage:"),
    ("Platform coverage version pin", 'CARGO_LLVM_COV_VERSION: "0.8.7"'),
    ("Platform coverage threshold", "--fail-under-lines 80"),
    (
        "YAML reader boundary",
        "run: products/platform/scripts/check-yaml-reader-boundary.sh",
    ),
    (
        "YAML reader boundary tests",
        "run: python3 -m unittest products/platform/scripts/test_check_yaml_reader_boundary.py",
    ),
    (
        "rstack launcher built alone for the check corpus",
        "run: cargo build --locked -p registry-rstack",
    ),
    (
        "rstack dependency boundary",
        "run: python3 products/platform/scripts/check-rstack-dependencies.py",
    ),
    (
        "rstack dependency boundary tests",
        "run: python3 -m unittest products/platform/scripts/test_check_rstack_dependencies.py",
    ),
    (
        "rstack dev plan and journey schema drift check",
        "run: products/platform/scripts/check-dev-schemas.sh",
    ),
    ("Runtime configuration conformance job", "config-conformance:"),
    (
        "Runtime configuration conformance path filter",
        "config_conformance: ${{ steps.filter.outputs.config_conformance }}",
    ),
    (
        "Runtime configuration conformance gate",
        "run: products/platform/scripts/check-config-conformance.py --check-generated",
    ),
    (
        "Runtime configuration conformance gate tests",
        "run: python3 -m unittest products/platform/scripts/test_check_config_conformance.py",
    ),
    ("Configuration conventions rule coverage", '"${lint[@]}" --rule-coverage'),
    (
        "Configuration conformance corpus",
        "run: products/platform/scripts/run-config-conformance.sh --strict --bin-dir target/debug",
    ),
    (
        "Configuration conformance corpus runner tests",
        "run: uv run --no-project --with PyYAML==6.0.2 python -m unittest products/platform/scripts/test_run_config_conformance.py",
    ),
    (
        "BReg citizen service runtime schema drift",
        "run: cargo test --locked -p registry-breg-mcp -p registry-breg-review --features registry-breg-mcp/schema,registry-breg-review/schema --lib schema::tests",
    ),
    ("Secret scan job", "secrets:"),
    ("Gitleaks version pin", 'GITLEAKS_VERSION: "8.30.1"'),
    ("Gitleaks archive checksum", "GITLEAKS_LINUX_X64_SHA256:"),
    ("Gitleaks root config", "--config .gitleaks.toml"),
    ("Gitleaks redaction", "--redact"),
    ("Platform fuzz job", "platform-fuzz:"),
    ("Platform fuzz version pin", 'CARGO_FUZZ_VERSION: "0.13.2"'),
    (
        "Platform fuzz runner",
        "run: products/platform/scripts/run-fuzz-smoke.sh",
    ),
    (
        "Platform fuzz runner tests",
        "run: uv run --no-project --with PyYAML==6.0.2 python -m unittest products/platform/scripts/test_run_fuzz_smoke.py",
    ),
    ("Platform fuzz bounded runtime", "-max_total_time=60"),
    (
        "Platform fuzz directory",
        "cargo +nightly fuzz run --fuzz-dir fuzz",
    ),
    ("Evidence contract gate", "evidence-contracts:"),
    (
        "Evidence contract reproduction",
        "run: products/evidence/scripts/check-contracts.sh",
    ),
    (
        "Evidence source neutrality",
        "run: products/evidence/scripts/check-source-neutrality.sh",
    ),
    (
        "Evidence verifier portability",
        "run: products/evidence/scripts/check-verifier-portability.sh",
    ),
    (
        "Evidence PostgreSQL path filter",
        "evidence_postgres: ${{ steps.filter.outputs.evidence_postgres }}",
    ),
    (
        "Evidence PostgreSQL gate",
        "evidence-postgres:\n    name: Evidence PostgreSQL status ledger and store",
    ),
    (
        "Evidence PostgreSQL 17 image pin",
        "image: docker.io/library/postgres:17.11@sha256:67f41722b7a8cbdb868a44a4995c846eddfdc2973bccb291ce937dce88ad5675\n"
        "        env:\n"
        "          POSTGRES_DB: evidence",
    ),
    (
        "Evidence credential status PostgreSQL suites",
        "cargo test --locked -p registry-evidence --features postgres-test --lib --test cli --test status_ledger --test status_transitions --test status_privacy --test status_publication --test status_operator --test status_reconciliation",
    ),
    (
        "Evidence OID4VCI store PostgreSQL suite",
        "cargo test --locked -p registry-evidence-oid4vci --features postgres-test --test store_contract",
    ),
    ("Base Registry Engine product contract gate", "breg-contracts:"),
    (
        "Base Registry Engine contract consistency",
        "run: uv run --no-project --with PyYAML==6.0.2 products/breg/scripts/check-contracts.sh",
    ),
    (
        "BReg client contract consistency",
        "run: products/breg/scripts/check-client-contract.sh",
    ),
    (
        "Base Registry Engine schema-gated tests",
        "run: cargo test --locked -p registry-breg --features runtime,tooling,schema --lib --test action_evidence_compiler",
    ),
    (
        "Base Registry Engine gated test selection",
        "run: python3 .github/scripts/check_breg_gated_tests.py",
    ),
    ("Feature-gated tests run", "python .github/scripts/check_gated_test_runs.py"),
    ("Bug shapes in added lines", 'run: python3 .github/scripts/check_new_code.py --base "${BASE}"'),
    ("Every script linted", "run: python3 .github/scripts/lint_scripts.py"),
    ("Every test script has a run", "run: python3 .github/scripts/check_script_runs.py"),
    ("Every crate applies the workspace lints", "run: python3 .github/scripts/check_crate_lints.py"),
    ("Node.js bindings take checked numbers", "run: python3 .github/scripts/check_napi_numbers.py"),
    ("Written commands exist", "run: python3 .github/scripts/test_check_cli_references.py"),
    (
        "Base Registry Engine gated test selection tests",
        "run: python3 .github/scripts/test_check_breg_gated_tests.py",
    ),
    (
        "Enforce the citizen gateway's delegated-agent boundary",
        "run: products/breg/scripts/check-mcp-gateway-boundary.sh",
    ),
    (
        "Keep the citizen gateway and review page off the registry runtime",
        "run: products/breg/scripts/check-service-dependencies.sh",
    ),
    (
        "Base Registry Engine PostgreSQL journeys",
        "run: products/breg/scripts/test-postgres.sh",
    ),
    (
        "Base Registry Engine adopter workflow",
        "run: products/breg/scripts/test-adopter-workflow.sh",
    ),
    (
        "Base Registry Engine logical backup and restore",
        "run: products/breg/scripts/test-backup-restore.sh",
    ),
    (
        "Base Registry Engine PostgreSQL 17 / PostGIS 3.5 image pin",
        "postgis/postgis@sha256:01a6a70e41e6c4467c8f55f6063555ed72db2d6662cd0d571040d42eadaeb6f6",
    ),
    (
        "Casework PostgreSQL path filter",
        "casework_postgres: ${{ steps.filter.outputs.casework_postgres }}",
    ),
    (
        "Casework PostgreSQL gate",
        "casework-postgres:\n    name: Casework PostgreSQL transactions (${{ matrix.part }})",
    ),
    (
        # Casework and Scheduling run the same pinned PostgreSQL image, so each
        # pin names the job it belongs to. A bare digest would be satisfied by
        # the other product's copy and would stop reporting its own removal.
        "Casework PostgreSQL 17 image pin",
        "image: docker.io/library/postgres:17.11@sha256:67f41722b7a8cbdb868a44a4995c846eddfdc2973bccb291ce937dce88ad5675\n"
        "        env:\n"
        "          POSTGRES_DB: casework",
    ),
    (
        "Casework product checkpoint wrapper",
        "run: products/casework/scripts/check-checkpoint.sh",
    ),
    (
        "Casework logical backup and restore",
        "run: products/casework/scripts/test-backup-restore.sh",
    ),
    (
        "Casework HTTP contract drift check",
        "python3 products/casework/scripts/generate_openapi.py --check",
    ),
    (
        "Casework dependency-direction guard",
        "python3 products/casework/scripts/check_dependency_direction.py",
    ),
    (
        "Casework product script tests",
        "python3 -m unittest discover -s products/casework/scripts -p 'test_*.py'",
    ),
    (
        # The schema drift tests need no database, so they run in the
        # pull-request test shard rather than in the PostgreSQL job.
        "Casework generated schema drift check",
        "if: contains(matrix.shards, 'casework')\n        run: products/casework/scripts/check-schemas.sh",
    ),
    (
        "Casework offline authoring journeys",
        '"$caseworkctl_bin" --format json test "$project"',
    ),
    (
        "Casework report file journey",
        "run: python3 products/casework/scripts/report-file-journey.py",
    ),
    (
        "Casework current review transaction aggregate",
        "\n          cargo test --locked -p registry-casework --features postgres-test \\\n"
        "            --test review_acceptance_postgres \\\n"
        "            --test review_migration_postgres \\\n"
        "            --test review_directory_postgres \\\n"
        "            --test review_postgres \\\n"
        "            --test review_files_postgres \\\n"
        "            --test review_http \\\n"
        "            --test review_payment_fixture_postgres \\\n"
        "            --test breg_review_journey \\\n"
        "            --test breg_task_context_access_log\n",
    ),
    (
        "Casework current task-grant library suite",
        "cargo test --locked -p registry-casework --features postgres-test --lib task_grants::",
    ),
    (
        "Casework Evidence deployment loader selection",
        "task_grants::native_exchange_tests::"
        "the_rewritten_evidence_deployment_loads_through_the_evidence_loader",
    ),
    (
        "Casework Evidence deployment loader result assertion",
        r"grep -q 'test result: ok\. 1 passed' "
        '"${RUNNER_TEMP}/casework-evidence-fixture.log"',
    ),
    (
        "Casework operator schema-newer refusal",
        "operator_tests::apply_reports_a_schema_newer_than_this_binary_with_its_own_refusal",
    ),
    (
        "Casework operator accepting and cancelling blocked reviews",
        "operator_tests::blocked_reviews_are_planned_accepted_and_cancelled_by_an_operator",
    ),
    (
        "Casework operator refusal result assertion",
        r"grep -q 'test result: ok\. 2 passed' "
        '"${RUNNER_TEMP}/caseworkctl-apply.log"',
    ),
    (
        "Casework Python client binding coverage",
        "registry-breg-client-py registry-casework-client-py",
    ),
    (
        "Casework task approval through Evidence, BReg, and Scheduling",
        "approved_casework_tasks_reach_evidence_breg_and_scheduling_through_stock_thunderid",
    ),
    (
        "Casework task approval result assertion",
        r"grep -q 'test result: ok\. 1 passed' "
        '"${RUNNER_TEMP}/casework-task-approval.log"',
    ),
    (
        "Messaging Python client binding coverage",
        "registry-casework-client-py registry-messaging-client-py",
    ),
    (
        "Scheduling Python client binding coverage",
        "registry-messaging-client-py registry-scheduling-client-py",
    ),
    (
        "Scheduling Node client binding coverage",
        "registry-messaging-client-node registry-scheduling-client-node",
    ),
    (
        "Render Python client binding coverage",
        "registry-coordinator-client-py registry-render-client-py",
    ),
    (
        "Render Node client binding coverage",
        "registry-coordinator-client-node registry-render-client-node",
    ),
    (
        "Document Store Node client binding coverage",
        "registry-render-client-node registry-documents-client-node",
    ),
    (
        "Coordinator Python client binding coverage",
        "registry-scheduling-client-py registry-coordinator-client-py",
    ),
    (
        "Coordinator Node client binding coverage",
        "registry-scheduling-client-node registry-coordinator-client-node",
    ),
    (
        "Scheduling contract path filter",
        "scheduling_contracts: ${{ steps.filter.outputs.scheduling_contracts }}",
    ),
    (
        "Scheduling contract gate",
        "scheduling-contracts:\n    name: Scheduling product contracts",
    ),
    (
        "Scheduling contract reproduction",
        "run: uv run --no-project --with PyYAML==6.0.2 products/scheduling/scripts/check-contracts.sh",
    ),
    (
        # The schema drift tests need no database, so they run in the
        # contracts job on every pull request that reaches Scheduling.
        "Scheduling generated schema drift check",
        "run: products/scheduling/scripts/check-schemas.sh",
    ),
    (
        "Scheduling PostgreSQL path filter",
        "scheduling_postgres: ${{ steps.filter.outputs.scheduling_postgres }}",
    ),
    (
        "Scheduling PostgreSQL gate",
        "scheduling-postgres:\n    name: Scheduling PostgreSQL transactions",
    ),
    (
        "Scheduling PostgreSQL 17 image pin",
        "image: docker.io/library/postgres:17.11@sha256:67f41722b7a8cbdb868a44a4995c846eddfdc2973bccb291ce937dce88ad5675\n"
        "        env:\n"
        "          POSTGRES_DB: scheduling",
    ),
    (
        "Scheduling product checkpoint wrapper",
        "run: uv run --no-project --with PyYAML==6.0.2 products/scheduling/scripts/check-checkpoint.sh",
    ),
    (
        "Scheduling HTTP contract drift check",
        "python3 products/scheduling/scripts/generate_openapi.py --check",
    ),
    (
        "Scheduling dependency-direction guard",
        "python3 products/scheduling/scripts/check_dependency_direction.py",
    ),
    (
        "Scheduling database test isolation guard",
        "python3 products/scheduling/scripts/check_database_test_isolation.py",
    ),
    (
        "Scheduling product script tests",
        "python3 -m unittest discover -s products/scheduling/scripts -p 'test_*.py'",
    ),
    (
        "Scheduling offline authoring journeys",
        '"$schedulingctl_bin" test "$work/$template"',
    ),
    (
        "Scheduling commitment ledger suite",
        "cargo test --locked -p registry-scheduling --features postgres-test --test postgres_commitments",
    ),
    (
        "Scheduling authoring record application suite",
        "cargo test --locked -p registry-schedulingctl --features postgres-test --test records_apply_postgres",
    ),
    (
        "Scheduling delivery intent suite",
        "cargo test --locked -p registry-schedulingctl --features postgres-test --test intents_postgres",
    ),
    (
        "Scheduling package activation suite",
        "cargo test --locked -p registry-schedulingctl --features postgres-test --test activation_postgres",
    ),
    (
        "Messaging contract path filter",
        "messaging_contracts: ${{ steps.filter.outputs.messaging_contracts }}",
    ),
    (
        "Messaging contract gate",
        "messaging-contracts:\n    name: Messaging product contracts",
    ),
    (
        "Messaging contract reproduction",
        "run: uv run --no-project --with PyYAML==6.0.2 products/messaging/scripts/check-contracts.sh",
    ),
    (
        "Messaging PostgreSQL path filter",
        "messaging_postgres: ${{ steps.filter.outputs.messaging_postgres }}",
    ),
    (
        "Messaging PostgreSQL gate",
        "messaging-postgres:\n    name: Messaging PostgreSQL runtime",
    ),
    (
        "Messaging PostgreSQL 17 image pin",
        "image: docker.io/library/postgres:17.11@sha256:67f41722b7a8cbdb868a44a4995c846eddfdc2973bccb291ce937dce88ad5675\n"
        "        env:\n"
        "          POSTGRES_DB: messaging",
    ),
    (
        "Messaging product checkpoint wrapper",
        "run: uv run --no-project --with PyYAML==6.0.2 products/messaging/scripts/check-checkpoint.sh",
    ),
    (
        "Messaging dependency-direction guard",
        "python3 products/messaging/scripts/check_dependency_direction.py",
    ),
    (
        "Messaging database test isolation guard",
        "python3 products/messaging/scripts/check_database_test_isolation.py",
    ),
    (
        "Messaging product script tests",
        "python3 -m unittest discover -s products/messaging/scripts -p 'test_*.py'",
    ),
    (
        "Document Store contract path filter",
        "documents_contracts: ${{ steps.filter.outputs.documents_contracts }}",
    ),
    (
        "Document Store contract gate",
        "documents-contracts:\n    name: Document Store product contracts",
    ),
    (
        "Document Store contract reproduction",
        "run: uv run --no-project --with PyYAML==6.0.2 products/documents/scripts/check-contracts.sh",
    ),
    (
        "Document Store PostgreSQL path filter",
        "documents_postgres: ${{ steps.filter.outputs.documents_postgres }}",
    ),
    (
        "Document Store PostgreSQL gate",
        "documents-postgres:\n    name: Document Store PostgreSQL runtime",
    ),
    (
        "Document Store PostgreSQL 17 image pin",
        "image: docker.io/library/postgres:17.11@sha256:67f41722b7a8cbdb868a44a4995c846eddfdc2973bccb291ce937dce88ad5675\n"
        "        env:\n"
        "          POSTGRES_DB: documents",
    ),
    (
        "Document Store product checkpoint wrapper",
        "run: uv run --no-project --with PyYAML==6.0.2 products/documents/scripts/check-checkpoint.sh",
    ),
    (
        "Document Store dependency-direction guard",
        "python3 products/documents/scripts/check_dependency_direction.py",
    ),
    (
        "Document Store database test isolation guard",
        "python3 products/documents/scripts/check_database_test_isolation.py",
    ),
    (
        "Document Store product script tests",
        "python3 -m unittest discover -s products/documents/scripts -p 'test_*.py'",
    ),
    (
        "Document Store security contract validation",
        "python3 products/documents/scripts/validate_contracts.py",
    ),
    (
        "Document Store generated document drift check",
        "cargo test --locked --quiet -p registry-documents --features schema",
    ),
    (
        "Document Store configuration refusal journeys",
        "expect_refusal unknown-key --runtime-config /listener/port config.unknown-key",
    ),
    (
        "Document Store runtime PostgreSQL suites",
        "cargo test --locked -p registry-documents --features postgres-test --test postgres_startup --test postgres_operator --test postgres_operator_reads --test postgres_operator_actions --test postgres_documents --test postgres_s3",
    ),
    (
        "Document Store operator PostgreSQL suite",
        "cargo test --locked -p registry-documentsctl --features postgres-test --test postgres_cli",
    ),
    (
        "Document Store golden journey PostgreSQL suite",
        "cargo test --locked -p registry-documents --features postgres-test --test postgres_journey",
    ),
    (
        "Document Store hooks PostgreSQL suite",
        "cargo test --locked -p registry-documents --features postgres-test --test postgres_hooks",
    ),
    (
        "Document Store verifier, metrics and refusal PostgreSQL suites",
        "cargo test --locked -p registry-documents --features postgres-test --test postgres_content_verifier --test postgres_metrics --test refusal_golden --test refusal_key_source --test staff_scope_guard",
    ),
    (
        "Coordinator dependency-direction guard",
        "run: python3 products/coordinator/scripts/check_dependency_direction.py",
    ),
    (
        "Coordinator dependency gate tests",
        "run: python3 -m unittest discover -s products/coordinator/scripts -p 'test_*.py'",
    ),
    (
        "Messaging security contract validation",
        "python3 products/messaging/scripts/validate_contracts.py",
    ),
    (
        "Messaging generated document drift check",
        "cargo test --locked --quiet -p registry-messaging --features schema",
    ),
    (
        "Messaging configuration refusal journeys",
        "expect_refusal unknown-key /listener/port config.unknown-key",
    ),
    (
        "Messaging runtime PostgreSQL suite",
        "cargo test --locked -p registry-messaging --features postgres-test --test postgres_migrate",
    ),
    (
        "Release Linux Node client path filter",
        "release_linux_node_clients: ${{ steps.filter.outputs.release_linux_node_clients }}",
    ),
    (
        "Release Linux Node client proof job",
        "release-linux-node-clients:\n    name: Release Linux native clients",
    ),
    (
        "Release Linux Node client helper invocation",
        "release/scripts/build-linux-node-client \\",
    ),
    (
        # The Evidence tutorial job installs maturin from the same pinned
        # requirements file, so this gate names the step that owns the Linux
        # Node client copy and stays blind to the other one.
        "Release Linux Node client pinned tools",
        "      - name: Install pinned Linux client build tools\n"
        "        shell: bash\n"
        "        run: |\n"
        "          set -euo pipefail\n"
        "          rustup toolchain install 1.95.0 --profile minimal\n"
        '          python3 -m venv "${RUNNER_TEMP}/maturin"\n'
        '          "${RUNNER_TEMP}/maturin/bin/pip" install --quiet \\\n'
        "            --require-hashes --only-binary=:all: \\\n"
        '            --requirement "${GITHUB_WORKSPACE}/release/requirements/maturin-1.9.6.txt"',
    ),
    (
        "Release Linux Node client CI aggregate",
        "      - release-linux-node-clients",
    ),
    (
        "Unified Node client ESM entry point smoke",
        '(cd "${smoke}" && node smoke-registry-client-package.mjs)',
    ),
    (
        "Release helper tests",
        "run: uv run --no-project --with PyYAML==6.0.2 python3 -m unittest release/scripts/test_registry_release.py",
    ),
    (
        "Release planning command tests",
        "run: uv run --no-project --with PyYAML==6.0.2 python3 -m unittest release/scripts/test_registry_release_plans.py",
    ),
    (
        "Release candidate manifest and promotion verifier tests",
        "run: python3 -m unittest release/scripts/test_release_candidate.py",
    ),
    (
        "Public release verifier tests",
        "run: python3 -m unittest release/scripts/test_verify_public_release.py",
    ),
    (
        "Client registry reconciliation tests",
        "run: python3 -m unittest release/scripts/test_client_registry.py",
    ),
    (
        "Unified Python wheel assembly tests",
        "run: python3 -m unittest release/scripts/test_assemble_registry_client_wheel.py",
    ),
    (
        "Local client package assembly tests",
        "run: python3 -m unittest release/scripts/test_assemble_registry_client_packages.py",
    ),
    (
        "Release storage preflight tests",
        "run: python3 -m unittest release/scripts/test_check_release_storage.py",
    ),
    (
        "Release candidate cleanup tests",
        "run: python3 -m unittest release/scripts/test_cleanup_release_candidates.py",
    ),
    (
        "Release repeatability workflow tests",
        "run: python3 -m unittest release/scripts/test_release_repeatability_workflow.py",
    ),
    (
        "Release rehearsal workflow tests",
        "run: uv run --no-project --with PyYAML==6.0.2 python3 -m unittest release/scripts/test_release_rehearsal.py",
    ),
    (
        "Linux Node client release build helper tests",
        "run: python3 -m unittest release/scripts/test_build_linux_node_client.py",
    ),
    (
        "Linux Python client release build helper tests",
        "run: python3 -m unittest release/scripts/test_build_linux_python_client.py",
    ),
    (
        "Zig glibc compiler wrapper tests",
        "run: python3 -m unittest release/scripts/test_zig_glibc_compiler.py",
    ),
    (
        "Candidate rstack check tests",
        "run: python3 -m unittest release/scripts/test_check_candidate_rstack.py",
    ),
    (
        "Canonical release binary shard merge tests",
        "run: python3 -m unittest release/scripts/test_merge_release_binary_shards.py",
    ),
    (
        "Native release platform build and merge tests",
        "run: python3 -m unittest release/scripts/test_release_native_platform.py",
    ),
    (
        "Release workflow structure tests",
        "run: uv run --no-project --with PyYAML==6.0.2 python3 -m unittest release/scripts/test_release_workflow_structure.py",
    ),
    (
        "Previous rstack check tests",
        "run: python3 -m unittest release/scripts/test_check_previous_rstack.py",
    ),
    (
        "Release image OCI label checker tests",
        "run: python3 -m unittest release/scripts/test_check_release_image_oci_labels.py",
    ),
    (
        "Container runtime preflight tests",
        "run: python3 -m unittest docker/test_runtime_preflight.py",
    ),
    (
        "Release image OCI label smoke",
        "run: release/scripts/smoke-release-image-oci-labels.sh",
    ),
    (
        "Release image layout comparator tests",
        "run: python3 -m unittest release/scripts/test_compare_release_image_layouts.py",
    ),
    (
        "Release manifest validation",
        "uv run --no-project --with PyYAML==6.0.2 python3 release/scripts/registry-release validate-current-ci",
    ),
    (
        "Release docset validation",
        "uv run --no-project --with PyYAML==6.0.2 python3 release/scripts/registry-release validate-docsets",
    ),
    (
        "Release import audit",
        "uv run --no-project --with PyYAML==6.0.2 python3 release/scripts/registry-release audit",
    ),
    (
        "Release source model",
        "run: uv run --no-project --with PyYAML==6.0.2 release/scripts/check-release-source-model.sh",
    ),
    (
        "Release source model tests",
        "run: uv run --no-project --with PyYAML==6.0.2 python3 -m unittest release/scripts/test_check_release_source_model.py",
    ),
    (
        "Gate inventory self-check",
        "run: python3 release/scripts/check-gates-inventory.py",
    ),
    (
        "Gate inventory tests",
        "run: uv run --no-project --with PyYAML==6.0.2 python3 -m unittest release/scripts/test_check_gates_inventory.py",
    ),
    (
        "Stable error registry path filter",
        '"docs/site/src/content/docs/reference/errors.mdx",',
    ),
    ("Docs dependency install", "run: npm ci"),
    ("Docs tests", "run: npm test"),
    ("Production-shaped docs build check", "run: npm run check:production"),
    (
        "Base Registry Engine tutorial replay",
        'node docs/site/scripts/run-tutorial.mjs --gate breg --shard "$BREG_TUTORIAL_SHARD"\n',
    ),
    (
        "Base Registry Engine tutorial command drift",
        "run: npm run check:tutorial:breg:dry-run",
    ),
    (
        "Base Registry Engine tutorial path filter",
        '"docs/site/scripts/run-tutorial.mjs",',
    ),
    (
        "Registry Casework developer journey",
        "run: products/casework/scripts/check-review-journeys.sh",
    ),
    (
        "Registry Casework tutorial path filter",
        '"docs/site/src/content/docs/tutorials/first-casework.mdx",',
    ),
    (
        "Registry Messaging tutorial replay",
        "bash docs/site/scripts/check-messaging-tutorial.sh",
    ),
    (
        "Registry Messaging tutorial command drift",
        "run: npm run check:tutorial:messaging:dry-run",
    ),
    (
        "Registry Messaging tutorial path filter",
        '"docs/site/scripts/check-messaging-tutorial.sh",',
    ),
)

RELEASE_SECURITY_POLICY_PATHS = (
    ".github/codeql/codeql-config.yml",
    ".github/workflows/codeql.yml",
    ".github/workflows/mirror-buildkit.yml",
    ".github/workflows/docs-pages.yml",
    ".github/workflows/evidence-dev.yml",
    ".github/workflows/nightly-release.yml",
    ".github/workflows/nightly-rust-coverage.yml",
    ".github/workflows/nightly-security.yml",
    ".github/workflows/release.yml",
    ".github/workflows/release-candidate.yml",
    ".github/workflows/release-native-benchmark.yml",
    ".github/workflows/release-canary.yml",
    ".github/workflows/release-repeatability.yml",
    ".github/workflows/release-candidate-cleanup.yml",
    ".github/workflows/release-rehearsal.yml",
    ".github/workflows/release-upgrade-rehearsal.yml",
    ".github/workflows/scorecard.yml",
    "release/scripts/release_candidate.py",
    "release/scripts/cleanup-release-candidates.py",
    "release/scripts/verify_latest_published_release.py",
    "release/scripts/verify_public_release.py",
)

REQUIRED_SECURITY_WORKFLOW_SELECTIONS: dict[str, frozenset[str]] = {
    ".github/workflows/codeql.yml": frozenset({"release_tool"}),
    ".github/workflows/mirror-buildkit.yml": frozenset({"release_tool"}),
    ".github/workflows/docs-pages.yml": frozenset(
        {"docs", "release_source_proof", "release_tool"}
    ),
    ".github/workflows/evidence-dev.yml": frozenset(
        {"release_source_proof", "release_tool"}
    ),
    ".github/workflows/nightly-release.yml": frozenset(
        {"release_source_proof", "release_tool"}
    ),
    ".github/workflows/nightly-security.yml": frozenset(
        {"evidence_assurance", "platform", "release_tool"}
    ),
    ".github/workflows/nightly-rust-coverage.yml": frozenset(
        {"platform", "release_tool"}
    ),
    ".github/workflows/release.yml": frozenset(
        {"docs", "release_source_proof", "release_tool"}
    ),
    ".github/workflows/release-candidate.yml": frozenset(
        {"release_source_proof", "release_tool"}
    ),
    ".github/workflows/release-native-benchmark.yml": frozenset(
        {"release_source_proof", "release_tool"}
    ),
    ".github/workflows/release-canary.yml": frozenset(
        {"release_source_proof", "release_tool"}
    ),
    ".github/workflows/release-repeatability.yml": frozenset(
        {"release_source_proof", "release_tool"}
    ),
    ".github/workflows/release-candidate-cleanup.yml": frozenset(
        {"release_source_proof", "release_tool"}
    ),
    ".github/workflows/release-rehearsal.yml": frozenset(
        {"release_source_proof", "release_tool"}
    ),
    ".github/workflows/release-upgrade-rehearsal.yml": frozenset(
        {"release_source_proof", "release_tool"}
    ),
    ".github/workflows/scorecard.yml": frozenset({"release_tool"}),
}

REQUIRED_NIGHTLY_FUZZ_TARGETS: dict[str, tuple[str, ...]] = {
    "platform-fuzz": (
        "authcommon_parsers",
        "crypto_jwe_decrypt",
        "crypto_jws_parse",
        "sdjwt_issuance",
        "sdjwt_presentation_parse",
        "sqlite_statement",
        "yaml_decode",
        "yaml_reader",
    ),
    "manifest-fuzz": (
        "metadata_manifest_yaml",
        "rendered_artifact_json",
    ),
}

# The compact v2 release contract is the active release inventory.
REQUIRED_RELEASE_SECURITY_GATES = (
    (
        "CodeQL security-and-quality analysis",
        ".github/workflows/codeql.yml",
        (
            "pull_request:",
            # A superseded pull request analysis is cancelled; a main or
            # scheduled analysis always runs to completion.
            "group: codeql-${{ github.event_name == 'pull_request' && format('pr-{0}', github.event.pull_request.number) || format('run-{0}', github.run_id) }}",
            "cancel-in-progress: ${{ github.event_name == 'pull_request' }}",
            "security-events: write",
            "github/codeql-action/init@",
            "queries: security-and-quality",
            "config-file: ./.github/codeql/codeql-config.yml",
            "github/codeql-action/analyze@",
        ),
    ),
    (
        "Scheduled and manual security assurance sweep",
        ".github/workflows/nightly-security.yml",
        (
            "schedule:",
            "workflow_dispatch:",
            "name: Security assurance manifests",
            "name: Platform fuzz smoke",
            "name: Manifest fuzz smoke",
        ),
    ),
    (
        "Scheduled and manual Rust coverage upload",
        ".github/workflows/nightly-rust-coverage.yml",
        (
            "schedule:",
            "workflow_dispatch:",
            "name: Plan Rust coverage shards",
            "name: Rust coverage (${{ matrix.name }})",
            "id-token: write",
            "uses: codecov/codecov-action@",
            "use_oidc: true",
        ),
    ),
    (
        "Scheduled and manual Scorecard analysis",
        ".github/workflows/scorecard.yml",
        (
            "schedule:",
            "workflow_dispatch:",
            "id-token: write",
            "uses: ossf/scorecard-action@",
            "publish_results: true",
        ),
    ),
    (
        "Protected-main Evidence development prerelease",
        ".github/workflows/evidence-dev.yml",
        (
            "workflow_dispatch:",
            '"${GITHUB_REF}" != refs/heads/main',
            "name: Validate manual source and successful CI",
            "actions/workflows/ci.yml/runs?head_sha=${GITHUB_SHA}&status=success",
            'tag="v${version}-dev.${GITHUB_RUN_ID}.${GITHUB_RUN_ATTEMPT}"',
            "name: Smoke the development installer before publication",
            "name: Reverify the closed development asset roster",
            "name: Publish unique development prerelease",
            '--target "${source_sha}"',
            "--prerelease",
            "--latest=false",
        ),
    ),
    (
        "Protected-main candidate-bound annotated tag promotion",
        ".github/workflows/release.yml",
        (
            "workflow_dispatch:",
            "tag:",
            '"${GITHUB_REF}" != refs/heads/main',
            "name: Resolve exact tag identity",
            'if [[ "$(git cat-file -t "refs/tags/${tag}")" != tag ]]; then',
            "git merge-base --is-ancestor",
            "name: Parse compact candidate binding",
            'for field in ("run_id", "run_attempt", "manifest_sha256"):',
        ),
    ),
    (
        "Exact candidate attempt authentication",
        ".github/workflows/release.yml",
        (
            "name: Download exact candidate attempt",
            'artifact_name="registry-stack-release-candidate-${RUN_ID}-${RUN_ATTEMPT}"',
            "expected_archive_digest=",
            "release-candidate-manifest.json",
            "name: Verify binding, candidate, and attestations",
            "verify-tag-binding",
            "gh attestation verify",
        ),
    ),
    (
        "Draft-first exact staged publication",
        ".github/workflows/release.yml",
        (
            "stage-draft:\n    name: Create or reconcile the bound draft",
            "name: Reverify and stage exact candidate payloads",
            "gh release create",
            "--draft",
            "name: Upload draft reconciliation contract",
        ),
    ),
    (
        "Retryable exact image promotion",
        ".github/workflows/release.yml",
        (
            "promote-images:\n    name: Reconcile staged draft, then promote exact image manifests",
            "name: Reconcile exact staged draft before first public image write",
            "diff -u contract/expected-assets contract/actual-assets",
            "name: Reconcile exact image digests",
            "require-package-visibility",
            "--visibility public",
            "reconcile-image-tag",
            '--expected-digest "${digest}"',
            'if [[ "${state}" == absent ]]; then',
            'crane copy "${candidate_ref}" "${final_ref}"',
            'test "$(crane digest "${final_ref}")" = "${digest}"',
        ),
    ),
    (
        "Final signed Beta release closure",
        ".github/workflows/release.yml",
        (
            "finalize-assets:\n    name: Finalize the signed Beta asset closure",
            "name: Clean retryable final additions and reverify exact staged assets",
            "name: Sign the checksum closure",
            "cosign sign-blob --yes",
            "name: Attest the signed checksum closure",
            "uses: actions/attest-build-provenance@",
            "name: Upload the checksum closure and its provenance",
            "contract/final-upload-release.json",
            "name: Upload final reconciliation contract",
        ),
    ),
    (
        "Nightly comparison of the Sigstore trust root of rstack",
        ".github/workflows/release-canary.yml",
        (
            "schedule:",
            "sigstore-trust-root:\n    name: Compare the Sigstore trust root of rstack",
            "name: Refuse a trust root that Sigstore has changed",
            "python3 release/scripts/check_sigstore_trust_root.py",
        ),
    ),
    (
        "New and previous rstack accept the signed release",
        ".github/workflows/release.yml",
        (
            "name: Check that the draft notes give the announced reason",
            "name: Hand over the signed files",
            "check-previous-rstack:\n    name: Check that the new and the previous rstack accept the release",
            "release/scripts/check-previous-rstack.sh",
            "needs.check-previous-rstack.result == 'success' &&",
            "BREAK_REASON: ${{ needs.stage-draft.outputs.break_reason }}",
            "RSTACK_ANSWER: ${{ needs.check-previous-rstack.outputs.answer }}",
        ),
    ),
    (
        "Exact Beta release publication",
        ".github/workflows/release.yml",
        (
            "name: Classify exact bound draft or published release",
            "name: Recheck complete signed release and exact public images",
            "name: Publish immutable release",
            "-F draft=false",
            "-F prerelease=false",
        ),
    ),
    (
        "Authenticated docs promotion dispatch",
        ".github/workflows/release.yml",
        (
            "dispatch-docs:\n    name: Dispatch authenticated docs promotion",
            "needs.verify.outputs.docs_sha256 != ''",
            "name: Dispatch authenticated docs promotion",
            '-f "released_tag=${{ needs.verify.outputs.tag }}"',
            '-f "docs_sha256=${{ needs.verify.outputs.docs_sha256 }}"',
        ),
    ),
    (
        "Client trusted registry promotion",
        ".github/workflows/release.yml",
        (
            "publish_client_npm:",
            "publish_client_pypi:",
            "matrix: ${{ fromJSON(needs.verify.outputs.client_registry_matrix) }}",
            "matrix: ${{ fromJSON(needs.verify.outputs.client_registry_pypi_matrix) }}",
            "id-token: write",
            "environment: npm",
            '{"client": "evidence", "environment": "pypi-evidence"}',
            '{"client": "relay", "environment": "pypi"}',
            '{"client": "stack", "environment": "pypi"}',
            'node_stem="registrystack-client-node"',
            "client_registry.py web-npm-name",
            "client_registry.py npm-state",
            "client_registry.py pypi-state",
            "npm publish",
            "pypa/gh-action-pypi-publish@",
        ),
    ),
    (
        "Latest docs-bearing release deployment on main",
        ".github/workflows/docs-pages.yml",
        (
            "name: Authenticate public release and checksum inventory",
            '"repos/${GITHUB_REPOSITORY}/releases?per_page=100"',
            "python3 release/scripts/verify_latest_published_release.py",
            "name: Recheck latest published docs release immediately before deployment",
            "name: Deploy to GitHub Pages",
        ),
    ),
    (
        "Released docset selector gated on the published release",
        ".github/workflows/docs-pages.yml",
        (
            "name: Resolve latest published docs release",
            "name: Gate the released docset selector on the published release",
            "uv run --no-project --with PyYAML==6.0.2 python3 release/scripts/registry-release validate-docsets \\",
            '--published-releases "${PUBLISHED_RELEASES}"',
        ),
    ),
    (
        "Nonpublishing future-tag release rehearsal",
        ".github/workflows/release-rehearsal.yml",
        (
            "workflow_dispatch:",
            "name: Exercise future-tag release paths on Ubuntu",
            "runs-on: ubuntu-24.04",
            "name: Rehearse prepared release without publishing",
            "uv run --no-project --with PyYAML==6.0.2 release/scripts/rehearse-release",
            "--base-ref origin/main",
        ),
    ),
    (
        "Read-only native release build benchmark",
        ".github/workflows/release-native-benchmark.yml",
        (
            "name: Review-only native release build benchmark",
            "workflow_dispatch:",
            "permissions: {}",
            "name: Build review-only native macOS shard",
            "--purpose review_only",
            "registry-stack.release-native-benchmark.v1",
        ),
    ),
    (
        "Candidate image onboarding bootstrap boundary",
        ".github/workflows/release-candidate.yml",
        (
            "name: Validate manifests, pins, recipes, and scanner policy fixtures",
            "release_candidate.py check-image-onboarding",
            "--allow-missing-baseline",
        ),
    ),
    (
        "Advisory-only rehearsal image onboarding bootstrap boundary",
        ".github/workflows/release-rehearsal.yml",
        (
            "validate:\n    name: Validate release image onboarding before builds",
            "name: Check complete release image onboarding",
            "REHEARSAL_ADVISORY_EVIDENCE: ${{ inputs.advisory_evidence }}",
            "release_candidate.py check-image-onboarding",
            'case "${REHEARSAL_ADVISORY_EVIDENCE}" in',
            "true) onboarding+=(--allow-missing-baseline) ;;",
            "false) ;;",
            "advisory_evidence must be a typed boolean",
            "needs: validate",
            "name: Require reviewed image baselines for release rehearsal",
        ),
    ),
    (
        "Latest docs release metadata fails closed",
        "release/scripts/verify_latest_published_release.py",
        (
            'if value.get("draft") is not False or value.get("prerelease") is not False:',
            "if len(matches) != 1:",
            "if expected_tag is not None and tag != expected_tag:",
            "is stale; latest published ",
        ),
    ),
    (
        "Protected candidate request and pure validation",
        ".github/workflows/release-candidate.yml",
        (
            "repository_dispatch:\n    types: [release_candidate]",
            "run-name: Release candidate ${{ github.event.client_payload.release_id }}",
            "REQUEST_ID: ${{ github.event.client_payload.request_id }}",
            "name: Validate request, source, and destinations",
            "git merge-base --is-ancestor",
            "tag_lookup_status=$?",
            'if [[ "${tag_lookup_status}" -ne 2 ]]; then',
            "cannot prove tag ${tag} is absent",
            "name: Validate manifests, pins, recipes, and scanner policy fixtures",
        ),
    ),
    (
        "Canonical candidate binary shards and complete consumer",
        ".github/workflows/release-candidate.yml",
        (
            "build-canonical-binaries:\n    name: Build canonical Linux ${{ matrix.group }} binary shard",
            "fail-fast: false",
            "group: ${{ fromJSON(needs.validate.outputs.binary_groups) }}",
            "build-canonical:\n    name: Build Linux payload and private images once",
            "name: Restore reusable Cargo cache",
            "restore-keys:",
            "name: Merge and smoke the canonical Linux payload",
            "name: Build private candidate image layouts once",
        ),
    ),
    (
        "Private exact candidate images and advisory gate",
        ".github/workflows/release-candidate.yml",
        (
            "name: Verify local image layouts before package credentials are used",
            "name: Publish exact layouts to private candidate packages",
            "--from-oci-layout",
            "require-package-visibility",
            "--visibility private",
            "name: Verify and scan exact candidate images",
            'scan_image \\\n              "${candidate_ref}"',
            "SYFT_FILE_METADATA_SELECTION=all",
            'crane config "${candidate_ref}"',
            "candidate/security/oci-config/${name}.json",
            '(.rootfs.diff_ids | type) == "array"',
            '.rootfs.diff_ids | length > 0',
            'crane export "${candidate_ref}" -',
            "check-advisory-baselines.py",
            '--rootfs "candidate/security/rootfs/${name}"',
            '--candidate-image-digest "${digest}"',
            '--source-revision "${{ needs.validate.outputs.source_sha }}"',
            '--oci-config "candidate/security/oci-config/${name}.json"',
        ),
    ),
    (
        "Compact candidate manifest and bundle",
        ".github/workflows/release-candidate.yml",
        (
            "name: Seal compact candidate manifest and bundle",
            "seal-candidate",
            "name: Upload one candidate manifest and bundle",
            "registry-stack-release-candidate-${{ github.run_id }}-${{ github.run_attempt }}",
            "candidate/release-candidate-manifest.json",
            "candidate/${{ needs.validate.outputs.prefix }}-${{ needs.validate.outputs.asset_tag }}-candidate.tar.gz",
            "retention-days: 8",
        ),
    ),
    (
        "Candidate verifier and OIDC isolation",
        ".github/workflows/release-candidate.yml",
        (
            "attest:\n    name: Reverify and attest candidate",
            "name: Reverify all bytes before requesting OIDC",
            "verify-candidate",
            "name: Attest manifest and bundle after re-verification",
            "uses: actions/attest-build-provenance@",
        ),
    ),
    (
        "Scheduled protected candidate cleanup trigger",
        ".github/workflows/release-candidate-cleanup.yml",
        (
            "schedule:",
            "repository_dispatch:\n    types: [release-candidate-cleanup]",
            "name: Delete candidate versions older than eight days",
        ),
    ),
    (
        "Candidate cleanup exact package allowlist",
        "release/scripts/cleanup-release-candidates.py",
        (
            'CANDIDATE_PACKAGES = (\n    # Listing an absent package fails closed, so a candidate name joins this\n    # allowlist only after its private package identity is bootstrapped.\n    "breg-candidate",\n    "breg-mcp-candidate",\n    "breg-review-candidate",\n    "casework-candidate",\n    "coordinator-candidate",\n    "discovery-candidate",\n    "documents-candidate",\n    "evidence-candidate",\n    "evidence-oid4vci-candidate",\n    "evidence-oid4vp-candidate",\n    "functions-host-candidate",\n    "messaging-candidate",\n    "mint-candidate",\n    "registry-compact-candidate",\n    "registry-render-candidate",\n    "registry-service-runtime-candidate",\n    "registry-session-candidate",\n    # Retain cleanup access for private historical versions until their\n    # lifecycle is closed explicitly. This does not make Relay releasable.\n    "relay-candidate",\n    "scheduling-candidate",\n)',
            'PUBLIC_PACKAGES = (\n    # Retired public names stay denylisted so cleanup can never delete history.',
            '    "discovery",\n',
            '    "evidence",\n',
            '    "evidence-oid4vci",\n',
            '    "evidence-oid4vp",\n',
            '    "registry-compact",\n',
            '    "registry-render",\n',
            '    "registry-service-runtime",\n',
            '    "mint",\n',
            '    "breg",\n',
            '    "casework",\n',
            '    "scheduling",\n',
            '    "messaging",\n',
            '    "coordinator",\n',
            '    "documents",\n',
            '    "relay",\n',
            "if package in PUBLIC_PACKAGES:",
            "if package not in CANDIDATE_PACKAGES:",
        ),
    ),
)

ORDERED_RELEASE_SECURITY_GATES = (
    (
        "Evidence development smoke before publication permission",
        ".github/workflows/evidence-dev.yml",
        "name: Smoke the development installer before publication",
        "publish:\n    name: Publish unique Evidence development prerelease",
    ),
    (
        "Latest docs release recheck immediately before docs deployment",
        ".github/workflows/docs-pages.yml",
        "name: Recheck latest published docs release immediately before deployment",
        "name: Deploy to GitHub Pages",
    ),
    (
        "Promotion binding before candidate verification",
        ".github/workflows/release.yml",
        "name: Parse compact candidate binding",
        "name: Verify binding, candidate, and attestations",
    ),
    (
        "Candidate verification before draft creation",
        ".github/workflows/release.yml",
        "name: Reverify and stage exact candidate payloads",
        "name: Reconcile bound draft and upload exact staged inventory",
    ),
    (
        "Draft reconciliation before image promotion",
        ".github/workflows/release.yml",
        "name: Reconcile exact staged draft before first public image write",
        "name: Reconcile exact image digests",
    ),
    (
        "Exact image promotion before checksum signing",
        ".github/workflows/release.yml",
        "name: Reconcile exact image digests",
        "name: Sign the checksum closure",
    ),
    (
        "Exact image promotion before release publication",
        ".github/workflows/release.yml",
        "name: Reconcile exact image digests",
        "name: Publish immutable release",
    ),
    (
        "Announced reason before checksum signing",
        ".github/workflows/release.yml",
        "name: Check that the draft notes give the announced reason",
        "name: Sign the checksum closure",
    ),
    (
        "Checksum signing before the rstack check",
        ".github/workflows/release.yml",
        "name: Sign the checksum closure",
        "name: Ask the new and the previous rstack",
    ),
    (
        "Rstack check before release publication",
        ".github/workflows/release.yml",
        "name: Ask the new and the previous rstack",
        "name: Publish immutable release",
    ),
    (
        "Release publication before docs dispatch",
        ".github/workflows/release.yml",
        "name: Publish immutable release",
        "name: Dispatch authenticated docs promotion",
    ),
    (
        "Candidate validation before build",
        ".github/workflows/release-candidate.yml",
        "name: Validate manifests, pins, recipes, and scanner policy fixtures",
        "build-canonical:\n    name: Build Linux payload and private images once",
    ),
    (
        "Local layout verification before package credentials",
        ".github/workflows/release-candidate.yml",
        "name: Verify local image layouts before package credentials are used",
        "name: Publish exact layouts to private candidate packages",
    ),
    (
        "Candidate scan before compact seal",
        ".github/workflows/release-candidate.yml",
        "name: Verify and scan exact candidate images",
        "name: Seal compact candidate manifest and bundle",
    ),
    (
        "Compact candidate before attestation",
        ".github/workflows/release-candidate.yml",
        "name: Upload one candidate manifest and bundle",
        "name: Reverify all bytes before requesting OIDC",
    ),
    (
        "Repeatability rebuild before comparison",
        ".github/workflows/release-repeatability.yml",
        "name: Build canonical Linux payload from clean state",
        "name: Compare published binary hashes",
    ),
)

FORBIDDEN_RELEASE_SECURITY_GATES = (
    (
        "CodeQL cannot gain OIDC or repository write permission",
        ".github/workflows/codeql.yml",
        ("id-token: write", "contents: write", "packages: write"),
    ),
    (
        "Nightly security assurance cannot gain publication permission",
        ".github/workflows/nightly-security.yml",
        (
            "id-token: write",
            "contents: write",
            "packages: write",
            "attestations: write",
        ),
    ),
    (
        "Nightly Rust coverage cannot run pull-request code or publish repository state",
        ".github/workflows/nightly-rust-coverage.yml",
        (
            "pull_request:",
            "push:",
            "repository_dispatch:",
            "contents: write",
            "packages: write",
            "attestations: write",
            "security-events: write",
        ),
    ),
    (
        "Scorecard cannot run pull-request code or write repository state",
        ".github/workflows/scorecard.yml",
        ("push:", "pull_request:", "contents: write", "packages: write"),
    ),
    (
        "Evidence development publication cannot mutate an existing release or use branch workflow code",
        ".github/workflows/evidence-dev.yml",
        (
            "push:",
            "pull_request:",
            "schedule:",
            "repository_dispatch:",
            "gh release upload",
            "gh release delete",
            "--clobber",
            "git push",
            "git update-ref",
            "/git/refs",
            "packages: write",
            "id-token: write",
            "attestations: write",
        ),
    ),
    (
        "Promotion cannot rebuild product bytes or write refs",
        ".github/workflows/release.yml",
        (
            "git push",
            "git tag ",
            "git update-ref",
            "/git/refs",
            "cargo build",
            "docker build",
            "docker push",
            "docker/build-push-action@",
            "buildx build",
            "run: release/scripts/build-release-binaries.sh",
            "run: release/scripts/build-release-image.sh",
            "extended-proof:",
            "release-telemetry:",
        ),
    ),
    (
        "Candidate cannot select branch-controlled workflow code or publish publicly",
        ".github/workflows/release-candidate.yml",
        (
            "workflow_dispatch:",
            "contents: write",
            "git push",
            "git update-ref",
            "crane copy",
            "gh release create",
            "gh release upload",
        ),
    ),
    (
        "Canary cannot write public state",
        ".github/workflows/release-canary.yml",
        (
            "contents: write",
            "packages: write",
            "git push",
            "gh release create",
            "gh release upload",
            "crane copy",
            "oras cp",
        ),
    ),
    (
        "Repeatability cannot write public state",
        ".github/workflows/release-repeatability.yml",
        (
            "contents: write",
            "packages: write",
            "id-token: write",
            "attestations: write",
            "git push",
            "gh release create",
            "gh release upload",
            "crane copy",
        ),
    ),
    (
        "Candidate cleanup cannot select branch-controlled workflow code or write refs",
        ".github/workflows/release-candidate-cleanup.yml",
        ("workflow_dispatch:", "contents: write", "git push", "git update-ref"),
    ),
    (
        "Native benchmark cannot write or qualify as release rehearsal",
        ".github/workflows/release-native-benchmark.yml",
        (
            "contents: write",
            "packages: write",
            "id-token: write",
            "attestations: write",
            "git push",
            "git tag ",
            "gh release",
            "docker ",
            "oras ",
            "crane ",
            "release/scripts/rehearse-release",
        ),
    ),
    (
        "Upgrade rehearsal cannot write public state or bypass asset provenance",
        ".github/workflows/release-upgrade-rehearsal.yml",
        (
            "contents: write",
            "packages: write",
            "id-token: write",
            "attestations: write",
            "git push",
            "gh release create",
            "gh release upload",
            "--from-bin-dir",
        ),
    ),
)


def missing_gates(
    workflow_text: str,
    classifier_text: str | None = None,
    platform_fuzz_runner_text: str | None = None,
    casework_checkpoint_runner_text: str | None = None,
    scheduling_checkpoint_runner_text: str | None = None,
    messaging_checkpoint_runner_text: str | None = None,
    casework_schema_runner_text: str | None = None,
    documents_checkpoint_runner_text: str | None = None,
) -> list[str]:
    if classifier_text is None:
        classifier_text = CI_CLASSIFIER.read_text(encoding="utf-8")
    if platform_fuzz_runner_text is None:
        platform_fuzz_runner_text = (
            PLATFORM_FUZZ_RUNNER.read_text(encoding="utf-8")
            if PLATFORM_FUZZ_RUNNER.is_file()
            else ""
        )
    if casework_checkpoint_runner_text is None:
        casework_checkpoint_runner_text = (
            CASEWORK_CHECKPOINT_RUNNER.read_text(encoding="utf-8")
            if CASEWORK_CHECKPOINT_RUNNER.is_file()
            else ""
        )
    if casework_schema_runner_text is None:
        casework_schema_runner_text = (
            CASEWORK_SCHEMA_RUNNER.read_text(encoding="utf-8")
            if CASEWORK_SCHEMA_RUNNER.is_file()
            else ""
        )
    if scheduling_checkpoint_runner_text is None:
        scheduling_checkpoint_runner_text = (
            SCHEDULING_CHECKPOINT_RUNNER.read_text(encoding="utf-8")
            if SCHEDULING_CHECKPOINT_RUNNER.is_file()
            else ""
        )
    if messaging_checkpoint_runner_text is None:
        messaging_checkpoint_runner_text = (
            MESSAGING_CHECKPOINT_RUNNER.read_text(encoding="utf-8")
            if MESSAGING_CHECKPOINT_RUNNER.is_file()
            else ""
        )
    if documents_checkpoint_runner_text is None:
        documents_checkpoint_runner_text = (
            DOCUMENTS_CHECKPOINT_RUNNER.read_text(encoding="utf-8")
            if DOCUMENTS_CHECKPOINT_RUNNER.is_file()
            else ""
        )
    inventory_text = (
        f"{workflow_text}\n{classifier_text}\n{platform_fuzz_runner_text}\n"
        f"{casework_checkpoint_runner_text}\n{casework_schema_runner_text}\n"
        f"{scheduling_checkpoint_runner_text}\n{messaging_checkpoint_runner_text}\n"
        f"{documents_checkpoint_runner_text}"
    )
    return [name for name, snippet in REQUIRED_GATES if snippet not in inventory_text]


def workflow_policy_violations(
    workflows: dict[str, str],
    *,
    required: tuple[tuple[str, str, tuple[str, ...]], ...] = (),
    ordered: tuple[tuple[str, str, str, str], ...] = (),
    forbidden: tuple[tuple[str, str, tuple[str, ...]], ...] = (),
) -> list[str]:
    """Check security properties scoped to an exact workflow or release script.

    Ordered gates require every occurrence of the first marker to precede every
    occurrence of the second marker. This prevents a later duplicate step from
    silently weakening a publication barrier.
    """

    violations: list[str] = []
    for name, path, snippets in required:
        text = workflows.get(path)
        if text is None or any(snippet not in text for snippet in snippets):
            violations.append(name)
    for name, path, before, after in ordered:
        text = workflows.get(path)
        if (
            text is None
            or before not in text
            or after not in text
            or text.rfind(before) >= text.find(after)
        ):
            violations.append(name)
    for name, path, snippets in forbidden:
        text = workflows.get(path)
        if text is None or any(snippet in text for snippet in snippets):
            violations.append(name)
    return violations


def security_workflow_classification_violations(
    policy_paths: tuple[str, ...],
    selections: dict[str, frozenset[str]],
) -> list[str]:
    """Keep the policy workflow inventory and CI classifier in exact parity."""

    gate = "Security workflow policy classification inventory"
    policy_workflows = {
        path for path in policy_paths if path.startswith(".github/workflows/")
    }
    if (
        policy_workflows != set(REQUIRED_SECURITY_WORKFLOW_SELECTIONS)
        or selections != REQUIRED_SECURITY_WORKFLOW_SELECTIONS
    ):
        return [gate]
    return []


def classifier_security_workflow_gates() -> dict[str, frozenset[str]]:
    """Load the classifier's declarative table without running its CLI."""

    value = runpy.run_path(str(CI_CLASSIFIER)).get("SECURITY_WORKFLOW_GATES")
    if not isinstance(value, dict):
        return {}
    return value


def yaml_job_block(workflow: str, job_id: str) -> str | None:
    lines = workflow.splitlines()
    marker = f"  {job_id}:"
    try:
        start = lines.index(marker)
    except ValueError:
        return None
    end = next(
        (
            index
            for index in range(start + 1, len(lines))
            if lines[index].startswith("  ")
            and not lines[index].startswith("    ")
            and lines[index].endswith(":")
        ),
        len(lines),
    )
    return "\n".join(lines[start:end])


def yaml_step_blocks(workflow: str) -> list[str]:
    lines = workflow.splitlines()
    starts = [
        index for index, line in enumerate(lines) if line.startswith("      - name:")
    ]
    blocks: list[str] = []
    for position, start in enumerate(starts):
        end = starts[position + 1] if position + 1 < len(starts) else len(lines)
        blocks.append("\n".join(lines[start:end]))
    return blocks


def shell_loop_targets(job: str) -> tuple[str, ...]:
    """Return the ordered target names from the nightly fuzz shell loop."""

    start_marker = "          for target in \\\n"
    end_marker = "\n          do"
    if job.count(start_marker) != 1:
        return ()
    target_block = job.split(start_marker, 1)[1].split(end_marker, 1)
    if len(target_block) != 2:
        return ()
    targets = tuple(
        line.strip().removesuffix("\\").strip()
        for line in target_block[0].splitlines()
    )
    if not targets or any(not target or " " in target for target in targets):
        return ()
    return targets


# Every line of the CodeQL config that is not blank or a comment. Any added
# key (another ignored path, a query filter, a path allowlist) narrows what
# code scanning reports, so the whole content is pinned, not only the entries.
CODEQL_CONFIG_CONTENT = (
    "name: Registry Stack CodeQL",
    "paths-ignore:",
    '  - "crates/*/tests/**"',
    '  - "crates/registry-breg/src/tests/**"',
    "  - crates/registry-casework/src/task_grants/native_resource.rs",
    "  - crates/registry-platform-config/src/blocks_tests.rs",
)


def codeql_config_violations(config: str | None) -> list[str]:
    """Require the CodeQL config to ignore exactly the pinned test-only paths."""

    gate = "CodeQL ignores only test-only paths"
    if config is None:
        return [gate]
    content = tuple(
        line.rstrip()
        for line in config.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    )
    if content != CODEQL_CONFIG_CONTENT:
        return [gate]
    return []


def nightly_security_sweep_violations(workflow: str | None) -> list[str]:
    """Require every scheduled/manual security sweep to run its full roster."""

    gate = "Nightly security sweep completeness"
    if workflow is None:
        return [gate]

    jobs = {
        job_id: yaml_job_block(workflow, job_id)
        for job_id in ("assurance", *REQUIRED_NIGHTLY_FUZZ_TARGETS)
    }
    path_suppression_markers = (
        "\n  changes:",
        "\n  save-state:",
        "needs.changes.outputs.run",
        ".nightly-security-state",
        "is_relevant_path",
        "last-success-sha",
    )
    if any(job is None for job in jobs.values()) or any(
        marker in workflow for marker in path_suppression_markers
    ):
        return [gate]
    if any(
        "\n    needs:" in job or "\n    if:" in job
        for job in jobs.values()
        if job is not None
    ):
        return [gate]
    if any(
        shell_loop_targets(jobs[job_id] or "") != required_targets
        for job_id, required_targets in REQUIRED_NIGHTLY_FUZZ_TARGETS.items()
    ):
        return [gate]
    return []


def platform_coverage_oidc_isolation_violations(workflow: str | None) -> list[str]:
    """Confine coverage OIDC upload to an exact protected-main push."""

    gate = "Platform coverage OIDC permission isolation"
    if workflow is None:
        return [gate]
    coverage = yaml_job_block(workflow, "platform-coverage")
    upload = yaml_job_block(workflow, "platform-coverage-upload")
    aggregate = yaml_job_block(workflow, "ci-result")
    if coverage is None or upload is None or aggregate is None:
        return [gate]

    upload_permissions = (
        "    permissions:\n"
        "      actions: read\n"
        "      contents: read\n"
        "      id-token: write"
    )
    permission_block = upload.split("    permissions:\n", 1)
    upload_permission_lines = (
        permission_block[1].split("\n    steps:", 1)[0]
        if len(permission_block) == 2
        else ""
    )
    steps_block = upload.split("\n    steps:\n", 1)
    upload_steps_text = steps_block[1] if len(steps_block) == 2 else ""
    upload_steps = yaml_step_blocks(upload)
    coverage_steps = yaml_step_blocks(coverage)
    staging_step = next(
        (
            step
            for step in coverage_steps
            if "name: Stage platform coverage for trusted upload" in step
        ),
        "",
    )
    protected_push = "github.event_name == 'push' && github.ref == 'refs/heads/main'"
    if (
        "id-token: write" in coverage
        or "permissions: write-all" in workflow
        or f"        if: {protected_push}\n" not in staging_step
        or "actions/upload-artifact@" not in staging_step
        or "retention-days: 1" not in staging_step
        or "needs:\n      - changes\n      - platform-coverage" not in upload
        or f"    if: {protected_push} && needs.changes.outputs.platform_coverage == 'true'\n"
        not in upload
        or upload_permissions not in upload
        or upload_permission_lines
        != "      actions: read\n      contents: read\n      id-token: write"
        or upload_steps_text.count("\n      - ") != 1
        or not upload_steps_text.startswith("      - ")
        or upload_steps_text.count("        uses:") != 2
        or len(upload_steps) != 2
        or "uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333"
        not in upload_steps[0]
        or "uses: codecov/codecov-action@303a32d7a59b442fa8d48b6a1cc6825c09c847a5"
        not in upload_steps[1]
        or "use_oidc: true" not in upload_steps[1]
        or "actions/checkout@" in upload
        or "        run:" in upload
        or workflow.count("id-token: write") != upload.count("id-token: write")
        # Coverage publishes from main and the nightly sweep, outside the
        # merge verdict.
        or "      - platform-coverage-upload" in aggregate
    ):
        return [gate]
    return []


def candidate_build_isolation_violations(workflow: str | None) -> list[str]:
    if workflow is None:
        return ["Candidate build job isolation"]
    shards = yaml_job_block(workflow, "build-canonical-binaries")
    build_a = yaml_job_block(workflow, "build-canonical")
    build_b = yaml_job_block(workflow, "build-b")
    if shards is None or build_a is None or build_b is not None:
        return ["Candidate build job isolation"]
    if (
        "needs: validate" not in shards
        or "actions/cache@" not in shards
        or "group: ${{ fromJSON(needs.validate.outputs.binary_groups) }}" not in shards
        or "fail-fast: false" not in shards
        or shards.count("name: Build canonical Linux binary shard") != 1
        or shards.count("actions/upload-artifact@") != 1
        or "actions/download-artifact@" in shards
        or "name: Build private candidate image layouts once" in shards
        or "      - build-canonical-binaries" not in build_a
        or "actions/cache@" in build_a
        or "release/scripts/build-release-binaries.sh" in build_a
        or build_a.count("actions/download-artifact@") != 6
        or build_a.count("name: Merge and smoke the canonical Linux payload") != 1
        or build_a.count("name: Build private candidate image layouts once") != 1
    ):
        return ["Candidate build job isolation"]
    return []


def candidate_attestation_isolation_violations(
    workflow: str | None,
) -> list[str]:
    """Require candidate inspection to be read-only and OIDC to be attest-only."""

    gate = "Candidate verification and attestation permission isolation"
    if workflow is None:
        return [gate]
    verify = yaml_job_block(workflow, "assemble")
    attest = yaml_job_block(workflow, "attest")
    if verify is None or attest is None:
        return [gate]
    verify_permissions = (
        "    permissions:\n"
        "      actions: read\n"
        "      contents: read\n"
        "      packages: write"
    )
    attest_permissions = (
        "    permissions:\n"
        "      actions: read\n"
        "      attestations: write\n"
        "      contents: read\n"
        "      id-token: write"
    )
    attestation_action = "uses: actions/attest-build-provenance@"
    if (
        verify_permissions not in verify
        or "id-token: write" in verify
        or "attestations: write" in verify
        or "needs:\n      - validate\n      - protected-ci\n      - assemble" not in attest
        or attest_permissions not in attest
        or "packages: write" in attest
        or "name: Upload one candidate manifest and bundle" not in verify
        or verify.rfind("python3 release/scripts/release_candidate.py verify")
        >= verify.find("name: Upload one candidate manifest and bundle")
        or "name: Download compact candidate" not in attest
        or "name: Reverify all bytes before requesting OIDC" not in attest
        or attest.rfind("python3 release/scripts/release_candidate.py verify")
        >= attest.find(attestation_action)
        or attestation_action not in attest
        or workflow.count("id-token: write") != attest.count("id-token: write")
        or workflow.count("attestations: write") != attest.count("attestations: write")
        or workflow.count(attestation_action) != attest.count(attestation_action)
    ):
        return [gate]
    return []


def promotion_first_write_barrier_violations(
    workflow: str | None,
) -> list[str]:
    """Allow only an absent destination or the already-promoted exact digest."""

    gate = "Promotion first-write destination barrier"
    if workflow is None:
        return [gate]
    publish = yaml_job_block(workflow, "promote-images")
    if publish is None:
        return [gate]
    promotion_steps = [
        step
        for step in yaml_step_blocks(publish)
        if "name: Reconcile exact image digests" in step
    ]
    if len(promotion_steps) != 1:
        return [gate]
    promotion_step = promotion_steps[0]
    promotion_required = (
        "name: Reconcile exact image digests",
        "while IFS=$'\\t' read -r candidate_ref digest final_ref; do",
        'test "$(crane digest "${candidate_ref}")" = "${digest}"',
        "gh api --paginate --slurp",
        "reconcile-image-tag",
        '--expected-digest "${digest}"',
        'if [[ "${state}" == absent ]]; then',
        'test "${state}" = present',
        'crane copy "${candidate_ref}" "${final_ref}"',
        'test "$(crane digest "${final_ref}")" = "${digest}"',
        "[.candidate_ref,.digest,.final_ref] | @tsv",
    )
    publish_required = (
        "name: Reconcile exact staged draft before first public image write",
        "name: Log in for exact candidate promotion",
    )
    source_check = 'test "$(crane digest "${candidate_ref}")" = "${digest}"'
    reconcile = "reconcile-image-tag"
    absent_branch = 'if [[ "${state}" == absent ]]; then'
    first_write = 'crane copy "${candidate_ref}" "${final_ref}"'
    final_check = 'test "$(crane digest "${final_ref}")" = "${digest}"'
    if (
        any(marker not in promotion_step for marker in promotion_required)
        or any(marker not in publish for marker in publish_required)
        or promotion_step.find(source_check)
        >= promotion_step.find(reconcile)
        or promotion_step.find(reconcile)
        >= promotion_step.find(absent_branch)
        or promotion_step.find(absent_branch)
        >= promotion_step.find(first_write)
        or promotion_step.find(first_write)
        >= promotion_step.find(final_check)
    ):
        return [gate]
    return []


def release_draft_mutation_barrier_violations(
    workflow: str | None,
) -> list[str]:
    """Require every final release mutation to target the bound draft."""

    gate = "Final release mutations require the bound draft"
    if workflow is None:
        return [gate]
    finalize = yaml_job_block(workflow, "finalize-assets")
    publish = yaml_job_block(workflow, "publish")
    if finalize is None or publish is None:
        return [gate]

    def step_with(job: str, marker: str) -> str | None:
        matches = [step for step in yaml_step_blocks(job) if marker in step]
        return matches[0] if len(matches) == 1 else None

    cleanup = step_with(
        finalize,
        "name: Clean retryable final additions and reverify exact staged assets",
    )
    final_upload = step_with(
        finalize,
        "name: Upload the checksum closure and its provenance",
    )
    classification = step_with(
        publish,
        "name: Classify exact bound draft or published release",
    )
    signed_recheck = step_with(
        publish,
        "name: Recheck complete signed release and exact public images",
    )
    publication = step_with(publish, "name: Publish immutable release")
    if any(
        step is None
        for step in (
            cleanup,
            final_upload,
            classification,
            signed_recheck,
            publication,
        )
    ):
        return [gate]
    assert cleanup is not None
    assert final_upload is not None
    assert classification is not None
    assert signed_recheck is not None
    assert publication is not None

    cleanup_loop = cleanup.find("while IFS= read -r name; do")
    cleanup_guard = cleanup.find("require_bound_draft", cleanup_loop)
    cleanup_delete = cleanup.find("gh api --method DELETE", cleanup_guard)
    final_upload_guard = final_upload.find("contract/final-upload-release.json")
    final_upload_write = final_upload.find(
        'gh release upload "${tag}" "${additions[@]}"'
    )
    publication_state = publication.find("publish-state.json")
    publication_draft = publication.find(".draft == true", publication_state)
    publication_draft_branch = publication.find(
        'if [[ "${EXPECTED_RELEASE_STATE}" == draft ]]; then',
        publication_draft,
    )
    publication_patch = publication.find(
        "gh api --method PATCH",
        publication_draft_branch,
    )
    mutations = (
        "gh release upload",
        "gh api --method DELETE",
        'crane copy "${candidate_ref}" "${final_ref}"',
    )
    if (
        cleanup_loop < 0
        or cleanup_guard < cleanup_loop
        or cleanup_delete < cleanup_guard
        or ".draft == true" not in cleanup
        or final_upload_guard < 0
        or final_upload_write < final_upload_guard
        or ".draft == true" not in final_upload[
            final_upload_guard:final_upload_write
        ]
        or "id: release_state" not in classification
        or '["draft", (.id | tostring)]' not in classification
        or '["published", (.id | tostring)]' not in classification
        or ".draft == true" not in classification
        or ".draft == false" not in classification
        or ".published_at == null" not in classification
        or '(.published_at | type == "string"' not in classification
        or any(mutation in classification for mutation in mutations)
        or ".draft == true" not in signed_recheck
        or ".draft == false" not in signed_recheck
        or '$release_state == "draft"' not in signed_recheck
        or '$release_state == "published"' not in signed_recheck
        or '(.draft | type) == "boolean"' in signed_recheck
        or any(mutation in signed_recheck for mutation in mutations)
        or publication_state < 0
        or publication_draft < publication_state
        or publication_draft_branch < publication_draft
        or publication_patch < publication_draft_branch
        or publication.count("gh api --method PATCH") != 1
        or '$release_state == "published"' not in publication
        or any(mutation in publication for mutation in mutations)
        or "is_draft" in publication
        or '(.draft | type) == "boolean"' in publication
    ):
        return [gate]
    return []


def artifact_retention_violations(workflow: str | None) -> list[str]:
    if workflow is None:
        return ["Candidate artifact retention"]
    upload_steps = [
        block
        for block in yaml_step_blocks(workflow)
        if "actions/upload-artifact@" in block
    ]
    final_steps = [
        block
        for block in upload_steps
        if "name: Upload one candidate manifest and bundle" in block
    ]
    intermediate_steps = [block for block in upload_steps if block not in final_steps]
    if (
        len(final_steps) != 1
        or "retention-days: 8" not in final_steps[0]
        or not intermediate_steps
        or any("retention-days: 2" not in block for block in intermediate_steps)
    ):
        return ["Candidate artifact retention"]
    return []


def promotion_rebuild_violations(workflow: str | None) -> list[str]:
    if workflow is None:
        return ["Promotion consumes candidate bytes without rebuilding"]
    for line in workflow.splitlines():
        if (
            "release/scripts/build-release-binaries.sh" in line
            or "release/scripts/build-release-image.sh" in line
        ) and "sha256sum" not in line:
            return ["Promotion consumes candidate bytes without rebuilding"]
    return []


def nested_workflow_paths(paths: list[str]) -> list[str]:
    """Return tracked workflows that GitHub cannot run from the repository root."""

    return sorted(
        path
        for path in paths
        if "/.github/workflows/" in f"/{path}"
        and not path.startswith(".github/workflows/")
    )


def release_unit_test_paths(root: Path) -> list[str]:
    return sorted(
        path.relative_to(root).as_posix()
        for path in (root / "release" / "scripts").glob("test_*.py")
        if path.is_file()
    )


def unwired_release_unit_tests(workflow_text: str, paths: list[str]) -> list[str]:
    return [
        path for path in paths if f"python3 -m unittest {path}" not in workflow_text
    ]


def policy_file_texts(root: Path, paths: tuple[str, ...]) -> dict[str, str]:
    texts: dict[str, str] = {}
    for path in paths:
        file_path = root / path
        if file_path.is_file():
            texts[path] = file_path.read_text(encoding="utf-8")
    return texts


def tracked_paths(root: Path) -> list[str]:
    completed = subprocess.run(
        ["git", "ls-files", "-z"],
        cwd=root,
        check=True,
        capture_output=True,
    )
    return [path.decode("utf-8") for path in completed.stdout.split(b"\0") if path]


def main() -> int:
    workflow_text = CI_WORKFLOW.read_text(encoding="utf-8")
    missing = missing_gates(workflow_text)
    nested = nested_workflow_paths(tracked_paths(ROOT))
    unwired_tests = unwired_release_unit_tests(
        workflow_text,
        release_unit_test_paths(ROOT),
    )
    policy_violations = workflow_policy_violations(
        policy_file_texts(ROOT, RELEASE_SECURITY_POLICY_PATHS),
        required=REQUIRED_RELEASE_SECURITY_GATES,
        ordered=ORDERED_RELEASE_SECURITY_GATES,
        forbidden=FORBIDDEN_RELEASE_SECURITY_GATES,
    )
    policy_violations.extend(
        security_workflow_classification_violations(
            RELEASE_SECURITY_POLICY_PATHS,
            classifier_security_workflow_gates(),
        )
    )
    policy_texts = policy_file_texts(ROOT, RELEASE_SECURITY_POLICY_PATHS)
    policy_violations.extend(
        platform_coverage_oidc_isolation_violations(workflow_text)
    )
    policy_violations.extend(
        nightly_security_sweep_violations(
            policy_texts.get(".github/workflows/nightly-security.yml")
        )
    )
    policy_violations.extend(
        codeql_config_violations(policy_texts.get(".github/codeql/codeql-config.yml"))
    )
    policy_violations.extend(
        candidate_build_isolation_violations(
            policy_texts.get(".github/workflows/release-candidate.yml")
        )
    )
    policy_violations.extend(
        candidate_attestation_isolation_violations(
            policy_texts.get(".github/workflows/release-candidate.yml")
        )
    )
    policy_violations.extend(
        artifact_retention_violations(
            policy_texts.get(".github/workflows/release-candidate.yml")
        )
    )
    policy_violations.extend(
        promotion_rebuild_violations(policy_texts.get(".github/workflows/release.yml"))
    )
    policy_violations.extend(
        promotion_first_write_barrier_violations(
            policy_texts.get(".github/workflows/release.yml")
        )
    )
    policy_violations.extend(
        release_draft_mutation_barrier_violations(
            policy_texts.get(".github/workflows/release.yml")
        )
    )
    if missing or nested or unwired_tests or policy_violations:
        print("gate inventory check failed", file=sys.stderr)
    if missing:
        print("missing root CI wiring:", file=sys.stderr)
        for gate in missing:
            print(f"- {gate}", file=sys.stderr)
    if nested:
        print(
            "nested workflows are inert and must move to root CI or be removed:",
            file=sys.stderr,
        )
        for path in nested:
            print(f"- {path}", file=sys.stderr)
    if unwired_tests:
        print("release unit tests missing from root CI:", file=sys.stderr)
        for path in unwired_tests:
            print(f"- {path}", file=sys.stderr)
    if policy_violations:
        print("release security workflow policy violations:", file=sys.stderr)
        for gate in policy_violations:
            print(f"- {gate}", file=sys.stderr)
    if missing or nested or unwired_tests or policy_violations:
        return 1
    declared_gate_count = (
        len(REQUIRED_GATES)
        + len(REQUIRED_RELEASE_SECURITY_GATES)
        + len(ORDERED_RELEASE_SECURITY_GATES)
        + len(FORBIDDEN_RELEASE_SECURITY_GATES)
        + len(REQUIRED_SECURITY_WORKFLOW_SELECTIONS)
        + 8  # Structural permission, sweep, CodeQL config, isolation, retention, rebuild, and destination gates.
    )
    print(
        f"gate inventory check passed for {declared_gate_count} gates; "
        "no inert nested workflows"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
