#!/usr/bin/env bash
set -euo pipefail

usage() {
  printf '%s\n' 'Usage: test-postgres.sh [--lane all|runtime|postgres|postgres:SHARD/OF]' >&2
  printf '%s\n' 'runtime runs the server targets; postgres runs every database target.' >&2
  printf '%s\n' 'A postgres:I/N lane runs shard I of N (N >= 2) of the database targets.' >&2
}

# Local runs keep the full suite. CI runs the runtime lane beside its other
# schema-enabled tests and splits the database targets across postgres:I/N.
lane=all
if [[ $# -ne 0 ]]; then
  if [[ $# -ne 2 || $1 != --lane ]]; then
    usage
    exit 2
  fi
  lane=$2
fi
shard_index=1
shard_count=1
case "$lane" in
  all | runtime | postgres) ;;
  postgres:*)
    shard_spec=${lane#postgres:}
    if [[ ! "$shard_spec" =~ ^([1-9][0-9]*)/([2-9]|[1-9][0-9]+)$ ]]; then
      usage
      exit 2
    fi
    shard_index=${BASH_REMATCH[1]}
    shard_count=${BASH_REMATCH[2]}
    if ((shard_index > shard_count)); then
      usage
      exit 2
    fi
    lane=postgres
    ;;
  *)
    usage
    exit 2
    ;;
esac

if [[ -z "${BREG_TEST_DATABASE_URL:-}" ]]; then
  printf '%s\n' 'BREG_TEST_DATABASE_URL must be set for PostgreSQL journeys.' >&2
  exit 2
fi

export CARGO_INCREMENTAL=0
export CARGO_PROFILE_DEV_DEBUG=0
export CARGO_PROFILE_TEST_DEBUG=0

# The owned target inventory. validate_product.py compares these lists with
# POSTGRES_TEST_COMMANDS, so every integration target appears in exactly one
# list and none is added or dropped quietly.
runtime_targets=(
  http_auth
  http_read_only
  runtime_config
  startup_http
  startup_ordering
  fixture_tooling
)
# Each database target carries its measured seconds on a CI runner. Shards
# balance on them; a new target needs a rough figure, not an exact one.
postgres_targets=(
  database_records:168
  database_proposals:297
  database_packages:351
  postgres_unauthenticated_refusals:1
  postgres_history_commit:2
  postgres_history_erasure:14
  postgres_history_rebaseline:8
  postgres_mutation:8
  postgres_membership_access:273
  postgres_webhook_outbox:1
  postgres_webhook_delivery:30
  postgres_hook_changes:53
  postgres_record_timers:82
  postgres_record_timer_native:133
  postgres_record_timer_metrics:21
  postgres_refactor:3
  postgres_proposal:254
  postgres_proposal_open_work:29
  postgres_native_retention:18
  postgres_proposal_review_delivery:169
  postgres_proposal_messages:10
  postgres_proposal_security:25
  postgres_startup:45
  postgres_immediate_actions:11
  postgres_immediate_action_activation:21
  postgres_action_handlers:16
  postgres_field_encryption:15
  postgres_disclosure:39
  postgres_statistics_http:20
  schema_fingerprint_rehearsal:5
)
# Seconds to build one more test program, added to each target above.
program_seconds=12
# The proofs below run on one shard each, and CI adds single-copy steps to the
# same shards. Their seconds count before the targets are assigned.
#   first: the bregctl proofs, and the native citizen and staff journeys
#   second: the library tests, the test-only startup variants and real S3
#   last: the Evidence proof
first_shard_seconds=480
second_shard_seconds=360
last_shard_seconds=140
library_shard=$((shard_count < 2 ? 1 : 2))

# Give each target, longest first, to the least loaded shard, and keep the
# ones this shard owns. Every shard computes the same assignment.
select_postgres_targets() {
  local loads=() ordered=() entry seconds shard lightest
  for ((shard = 1; shard <= shard_count; shard++)); do
    loads[shard]=0
  done
  loads[1]=$((loads[1] + first_shard_seconds))
  loads[library_shard]=$((loads[library_shard] + second_shard_seconds))
  loads[shard_count]=$((loads[shard_count] + last_shard_seconds))
  while IFS= read -r entry; do
    ordered+=("$entry")
  done < <(printf '%s\n' "${postgres_targets[@]}" | LC_ALL=C sort -t : -k 2,2nr -k 1,1)
  selected_targets=()
  for entry in "${ordered[@]}"; do
    seconds=${entry#*:}
    if [[ ! "$entry" =~ ^[a-z0-9_]+:[1-9][0-9]*$ ]]; then
      printf '%s\n' "The database target $entry needs its measured seconds." >&2
      exit 2
    fi
    lightest=1
    for ((shard = 2; shard <= shard_count; shard++)); do
      if ((loads[shard] < loads[lightest])); then
        lightest=$shard
      fi
    done
    loads[lightest]=$((loads[lightest] + seconds + program_seconds))
    if ((lightest == shard_index)); then
      selected_targets+=("${entry%%:*}")
    fi
  done
}

run_postgres_targets() {
  local flags=() two_thread_flags=() serial_record_timers=0 target
  for target in "$@"; do
    if [[ "$target" == postgres_record_timers ]]; then
      serial_record_timers=1
    elif [[ "$target" == postgres_record_timer_native || "$target" == postgres_record_timer_metrics ]]; then
      two_thread_flags+=("--test" "$target")
    else
      flags+=("--test" "$target")
    fi
  done
  if ((${#flags[@]} != 0)); then
    cargo test --locked -p registry-breg --features postgres-test,tooling "${flags[@]}"
  fi
  if ((serial_record_timers == 1)); then
    # These clock- and lease-sensitive storage journeys share one disposable
    # database. Native replica contention remains in its separate target.
    cargo test --locked -p registry-breg --features postgres-test,tooling \
      --test postgres_record_timers -- --test-threads=1
  fi
  if ((${#two_thread_flags[@]} != 0)); then
    # Each native timer journey runs up to three breg processes against one
    # shared PostgreSQL server; two at a time keeps them clear of the CI
    # runner's CPU, storage, and connection limits.
    cargo test --locked -p registry-breg --features postgres-test,tooling "${two_thread_flags[@]}" -- --test-threads=2
  fi
}

# registry-breg takes minutes to build for each feature set, so each lane
# keeps to one. The runtime lane needs its own: runtime_config and
# startup_http select different tests when postgres-test is on, and a test of
# runtime_config needs schema. No database target has a test behind schema;
# check_breg_gated_tests.py refuses one that no CI command selects.
if [[ "$lane" == all || "$lane" == runtime ]]; then
  # The breg package test job runs these targets without schema, and CI names
  # it here when it is selected. runtime_config still runs for its schema test.
  if [[ "${BREG_RUNTIME_TARGETS_RUN_SEPARATELY:-false}" == true ]]; then
    runtime_targets=(runtime_config)
  fi
  runtime_flags=()
  for target in "${runtime_targets[@]}"; do
    runtime_flags+=("--test" "$target")
  done
  cargo test --locked -p registry-breg --features runtime,tooling,schema "${runtime_flags[@]}"
fi

if [[ "$lane" == all || "$lane" == postgres ]]; then
  select_postgres_targets
  if ((${#selected_targets[@]} != 0)); then
    run_postgres_targets "${selected_targets[@]}"
  fi

  # CI runs every library test on the same shard, so this build is shared.
  if ((shard_index == library_shard)); then
    cargo test --locked -p registry-breg --features postgres-test,tooling \
      --lib postgres_posture_
  fi

  # These proofs drive the real bregctl binary, so one shard builds it.
  if ((shard_index == 1)); then
    cargo test --locked -p registry-bregctl --features postgres-test --test cli \
      posture_tests::
    # The status extract test drives the bregctl binary Cargo builds for it
    # against a router it serves in-process.
    cargo test --locked -p registry-bregctl --features postgres-test \
      --test status_extract_postgres

    # The operator proofs drive the actual bregctl binary. Build it once and
    # pass Cargo's reported executable explicitly; the tests must never find a
    # different development binary on PATH or silently skip the CLI journey.
    bregctl_binary=$(cargo build --locked -p registry-bregctl --bin bregctl --features registry-breg/postgres-test --message-format=json | python3 -c '
import json, sys
artifacts = [json.loads(line) for line in sys.stdin]
binaries = [item["executable"] for item in artifacts if item.get("reason") == "compiler-artifact" and item.get("target", {}).get("name") == "bregctl" and item.get("executable")]
if len(binaries) != 1:
    raise SystemExit("expected exactly one built bregctl executable")
print(binaries[0])
')
    [[ -x "$bregctl_binary" ]] || {
      printf '%s\n' 'Built bregctl executable is unavailable.' >&2
      exit 2
    }
    export BREG_TEST_BREGCTL_BINARY="$bregctl_binary"
    cargo test --locked -p registry-breg --features postgres-test,tooling \
      --test postgres_record_timer_operator
    cargo test --locked -p registry-breg --features postgres-test,tooling \
      --test postgres_webhook_delivery -- --ignored --exact production_hook_replays_through_configured_bregctl
    cargo test --locked -p registry-breg --features postgres-test,tooling \
      --test postgres_history_erasure -- --ignored --exact history_erase_previews_then_applies_through_configured_bregctl
    cargo test --locked -p registry-breg --features postgres-test,tooling \
      --test postgres_native_retention -- --ignored --exact proposal_retention_erase_previews_then_applies_through_configured_bregctl
    cargo test --locked -p registry-breg --features postgres-test,tooling \
      --test postgres_action_evidence_retention -- --ignored --exact \
      evidence_retention_previews_then_applies_through_configured_bregctl \
      idempotency_retention_previews_then_applies_through_configured_bregctl
    cargo test --locked -p registry-breg --features postgres-test,tooling \
      --test postgres_external_projection
  fi

  # The Evidence proof builds the real service once, so parallel shards do not
  # each rebuild the Evidence tree. It must start the real Evidence service,
  # never silently skip it.
  if ((shard_index == shard_count)); then
    # The service and compiler use the same profile and default features.
    # Resolve both paths from Cargo, even when the target directory is set.
    evidence_dir=$(cargo build --locked -p registry-evidence -p registry-evidencectl \
      --bin evidence --bin evidencectl --message-format=json | python3 -c '
import json, os, sys
from pathlib import Path
paths = [Path(item["executable"]) for item in map(json.loads, sys.stdin)
         if item.get("reason") == "compiler-artifact" and item.get("executable")]
if (sorted(p.name for p in paths) != ["evidence", "evidencectl"]
        or paths[0].parent != paths[1].parent
        or not all(os.access(p, os.X_OK) for p in paths)):
    raise SystemExit("expected the built evidence and evidencectl executables together")
print(paths[0].parent)
')
    export BREG_TEST_EVIDENCE_BINARY="$evidence_dir/evidence"
    export BREG_TEST_EVIDENCECTL_BINARY="$evidence_dir/evidencectl"
    python_environment="${CARGO_TARGET_DIR:-target}/breg-test-python"
    # cargo runs the proof from the crate directory, so the exported
    # interpreter path must not be relative to this one.
    [[ "$python_environment" == /* ]] || python_environment="$PWD/$python_environment"
    python_binary="$python_environment/bin/python"
    if [[ ! -x "$python_binary" ]] || ! "$python_binary" -c 'import yaml; assert yaml.__version__ == "6.0.2"' >/dev/null 2>&1; then
      uv venv --clear "$python_environment"
      uv pip install --python "$python_binary" PyYAML==6.0.2
    fi
    if [[ ! -x "$python_binary" ]] || ! "$python_binary" -c 'import yaml; assert yaml.__version__ == "6.0.2"' >/dev/null; then
      printf '%s\n' 'Unable to provision the required PyYAML-enabled Python interpreter with uv.' >&2
      exit 2
    fi
    export BREG_TEST_PYTHON_BINARY="$python_binary"
    "$BREG_TEST_PYTHON_BINARY" \
      products/breg/acceptance/farmer-landholding-evidence/evidence/tests/test-provider-pack.py
    # The trio runs as one unit on its owning shard, never split further.
    cargo test --locked -p registry-breg --features postgres-test,tooling \
      --test postgres_action_evidence \
      --test postgres_action_evidence_targets \
      --test postgres_action_evidence_retention
  fi
fi
