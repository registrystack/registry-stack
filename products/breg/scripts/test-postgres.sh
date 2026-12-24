#!/usr/bin/env bash
set -euo pipefail

usage() {
  printf '%s\n' 'Usage: test-postgres.sh [--lane all|postgres|postgres:SHARD/OF|immediate-actions]' >&2
  printf '%s\n' 'A postgres:I/N lane runs shard I of N (N >= 2); plain postgres runs every target.' >&2
}

# Local runs retain the full suite; CI isolates the complete slow action target
# and splits the PostgreSQL journeys across parallel postgres:I/N shards.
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
  all | postgres | immediate-actions) ;;
  postgres:*)
    shard_spec=${lane#postgres:}
    if [[ ! "$shard_spec" =~ ^([1-9][0-9]*)/([2-9][0-9]*)$ ]]; then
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
postgres_targets=(
  database_records
  database_proposals
  database_packages
  postgres_unauthenticated_refusals
  postgres_history_commit
  postgres_history_erasure
  postgres_history_rebaseline
  postgres_mutation
  postgres_membership_access
  postgres_webhook_outbox
  postgres_webhook_delivery
  postgres_hook_changes
  postgres_record_timers
  postgres_record_timer_native
  postgres_record_timer_metrics
  postgres_refactor
  postgres_proposal
  postgres_proposal_open_work
  postgres_native_retention
  postgres_proposal_review_delivery
  postgres_proposal_messages
  postgres_proposal_security
  postgres_startup
  postgres_immediate_action_activation
  postgres_action_handlers
  postgres_field_encryption
  postgres_disclosure
  postgres_statistics_http
  schema_fingerprint_rehearsal
)
immediate_action_targets=(
  postgres_immediate_actions
)

# Round-robin over each list's order spreads related tests across shards.
# In CI, each joined database program has its own shard, and the programs that
# stay separate alternate between shards one and three. Review delivery stays
# off the membership shard. Each pair of shards shares its feature set.
run_sharded_targets() {
  # $1: the feature set; remaining arguments: the owned target list.
  local features=$1
  shift
  local flags=() two_thread_flags=() position=0 selected=0 serial_record_timers=0 target
  local round_robin_count=$shard_count target_shard
  if ((shard_count == 4)); then
    round_robin_count=3
  fi
  for target in "$@"; do
    target_shard=$((position % round_robin_count + 1))
    # Share shard two's runtime build so the Evidence shard only builds
    # the PostgreSQL variant. Shard three keeps its schema-enabled tests.
    if ((shard_count == 4 && target_shard == 1)) && [[ "$features" == runtime,tooling ]]; then
      target_shard=2
    fi
    if ((shard_count == 4)) && [[ "$features" == postgres-test,* ]]; then
      target_shard=$((position % 2 * 2 + 1))
    fi
    case "$shard_count:$target" in
      4:database_records)
        target_shard=1
        ;;
      # Shard two also runs the native citizen and staff journeys.
      4:database_packages)
        target_shard=2
        ;;
      # The serial timer suite is long. Shard one also runs the Evidence proof.
      4:postgres_record_timers)
        target_shard=3
        ;;
      4:database_proposals | 4:postgres_disclosure | 4:postgres_hook_changes | 4:postgres_membership_access | 4:postgres_proposal_messages)
        target_shard=4
        ;;
    esac
    if ((target_shard == shard_index)); then
      selected=1
      if [[ "$target" == postgres_record_timers ]]; then
        serial_record_timers=1
      elif [[ "$target" == postgres_record_timer_native || "$target" == postgres_record_timer_metrics ]]; then
        two_thread_flags+=("--test" "$target")
      else
        flags+=("--test" "$target")
      fi
    fi
    position=$((position + 1))
  done
  if ((selected == 0)); then
    printf '%s\n' "Shard ${shard_index}/${shard_count} has no targets in this list; skipping." >&2
    return 0
  fi
  if ((${#flags[@]} != 0)); then
    cargo test --locked -p registry-breg --features "$features" "${flags[@]}"
  fi
  if ((serial_record_timers == 1)); then
    # These clock- and lease-sensitive storage journeys share one disposable
    # database. Native replica contention remains in its separate target.
    cargo test --locked -p registry-breg --features "$features" \
      --test postgres_record_timers -- --test-threads=1
  fi
  if ((${#two_thread_flags[@]} != 0)); then
    # Each native timer journey runs up to three breg processes against one
    # shared PostgreSQL server; two at a time keeps them clear of the CI
    # runner's CPU, storage, and connection limits.
    cargo test --locked -p registry-breg --features "$features" "${two_thread_flags[@]}" -- --test-threads=2
  fi
}

# Keep registry-breg tests on at most two feature sets per shard so Cargo can reuse
# the runtime and PostgreSQL builds across target groups.
# The runtime set leaves out postgres-test because runtime_config and
# startup_http select different tests when it is on.
if [[ "$lane" == all || "$lane" == postgres ]]; then
  # Shards one and two need no schema derives for their selected tests.
  # Shard three needs schema for runtime_config and the S3 and worker steps.
  # Shard four shares its build with immediate-actions.
  schema_feature=,schema
  if ((shard_count == 4 && shard_index <= 2)); then
    schema_feature=
  fi
  # The breg package test job runs these targets with the same features, and
  # CI names it here when it is selected beside this lane.
  if [[ "${BREG_RUNTIME_TARGETS_RUN_SEPARATELY:-false}" != true ]]; then
    run_sharded_targets "runtime,tooling$schema_feature" "${runtime_targets[@]}"
  fi
  run_sharded_targets "postgres-test,tooling$schema_feature" "${postgres_targets[@]}"

  # CI runs every library test after shard three, so this build is shared there.
  if ((shard_index == (shard_count < 3 ? 1 : 3))); then
    cargo test --locked -p registry-breg --features "postgres-test,tooling$schema_feature" \
      --lib postgres_posture_
  fi

  # The Evidence proof builds the real service once and runs from the first
  # shard only, so parallel shards do not each rebuild the Evidence tree.
  # This proof must start the real Evidence service, never silently skip it.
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
    cargo test --locked -p registry-breg --features "postgres-test,tooling$schema_feature" \
      --test postgres_record_timer_operator
    cargo test --locked -p registry-breg --features "postgres-test,tooling$schema_feature" \
      --test postgres_webhook_delivery -- --ignored --exact production_hook_replays_through_configured_bregctl
    cargo test --locked -p registry-breg --features "postgres-test,tooling$schema_feature" \
      --test postgres_history_erasure -- --ignored --exact history_erase_previews_then_applies_through_configured_bregctl
    cargo test --locked -p registry-breg --features "postgres-test,tooling$schema_feature" \
      --test postgres_native_retention -- --ignored --exact proposal_retention_erase_previews_then_applies_through_configured_bregctl
    cargo test --locked -p registry-breg --features "postgres-test,tooling$schema_feature" \
      --test postgres_action_evidence_retention -- --ignored --exact \
      evidence_retention_previews_then_applies_through_configured_bregctl \
      idempotency_retention_previews_then_applies_through_configured_bregctl
    cargo test --locked -p registry-breg --features "postgres-test,tooling$schema_feature" \
      --test postgres_external_projection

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
    cargo test --locked -p registry-breg --features "postgres-test,tooling$schema_feature" \
      --test postgres_action_evidence \
      --test postgres_action_evidence_targets \
      --test postgres_action_evidence_retention
  fi
fi

if [[ "$lane" == all || "$lane" == immediate-actions ]]; then
  run_sharded_targets postgres-test,tooling,schema "${immediate_action_targets[@]}"
fi
