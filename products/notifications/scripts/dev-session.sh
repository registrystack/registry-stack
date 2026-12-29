#!/usr/bin/env bash
# Shared by the delivery, shared-issuer and throughput journeys.
# Prepare a starter with the mock SMS provider and manage its rstack dev run.
# Source this file to load its functions. The caller sets shell options.

dev_repo_root=$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../../.." && pwd)
# shellcheck source-path=SCRIPTDIR/../../..
# shellcheck source=scripts/cargo-runtime-library-path.sh
. "$dev_repo_root/scripts/cargo-runtime-library-path.sh"

: "${dev_name:?set dev_name before sourcing dev-session.sh}"
dev_work=
dev_project=
dev_run=
# Set by dev_start and read by the sourcing script.
# shellcheck disable=SC2034
{
  dev_api=
  dev_mailpit=
  dev_metrics=
}

dev_log() {
  printf '%s: %s\n' "$dev_name" "$1"
}

# Build notificationsctl with the given Cargo profile flags unless
# NOTIFICATIONSCTL_BIN names one, and create the work directory.
dev_prepare() {
  local tool
  for tool in docker curl python3 uv; do
    if ! command -v "$tool" >/dev/null 2>&1; then
      printf '%s: %s is required\n' "$dev_name" "$tool" >&2
      exit 2
    fi
  done
  local profile=debug
  if [[ " $* " == *" --release "* ]]; then
    profile=release
  fi
  local bin_dir="${CARGO_TARGET_DIR:-$dev_repo_root/target}/$profile"
  if [[ -z "${RSTACK_BIN:-}" || -z "${NOTIFICATIONSCTL_BIN:-}" || -z "${NOTIFICATIONS_BIN:-}" ]]; then
    registry_cargo_build "$dev_repo_root" --locked --quiet \
      -p registry-rstack -p registry-notificationsctl -p registry-notifications "$@"
  fi
  rstack_bin=${RSTACK_BIN:-"$bin_dir/rstack"}
  notificationsctl_bin=${NOTIFICATIONSCTL_BIN:-"$bin_dir/notificationsctl"}
  export RSTACK_NOTIFICATIONSCTL_BIN="$notificationsctl_bin"
  export RSTACK_NOTIFICATIONS_BIN=${NOTIFICATIONS_BIN:-"$bin_dir/notifications"}
  for tool in "$rstack_bin" "$RSTACK_NOTIFICATIONSCTL_BIN" "$RSTACK_NOTIFICATIONS_BIN"; do
    if [[ ! -x "$tool" ]]; then
      printf 'development executable is missing at %s\n' "$tool" >&2
      exit 2
    fi
  done
  dev_work=$(mktemp -d "${TMPDIR:-/tmp}/notifications-dev.XXXXXX")
  chmod 700 "$dev_work"
  dev_project="$dev_work/project"
  trap dev_cleanup EXIT HUP INT TERM

  "$notificationsctl_bin" init "$dev_project" >/dev/null
  rm -r -- "$dev_project/providers/sms-gateway"
  mkdir -p "$dev_project/providers/sms-gateway"
  cp "$dev_repo_root/products/notifications/examples/providers/mock/provider.yaml" \
    "$dev_project/providers/sms-gateway/provider.yaml"
  cp -R "$dev_repo_root/products/notifications/examples/providers/mock/scripts" \
    "$dev_project/providers/sms-gateway/scripts"
  # The script below does its own sends. Keep the starter's read-only journey.
  python3 - "$dev_project/dev-journeys.yaml" <<'JOURNEYS'
import pathlib
import sys

path = pathlib.Path(sys.argv[1])
path.write_text(path.read_text().split("  - id: send-a-reminder-sms", 1)[0])
JOURNEYS
  export RSTACK_DEV_STATE_DIR="$dev_work/runs"
}

# Read one dotted member of a JSON document on standard input.
dev_member() {
  python3 -c 'import json, sys
value = json.load(sys.stdin)
for key in sys.argv[1].split("."):
    value = value[key]
print(value)' "$1"
}

# shellcheck disable=SC2034 # The sourcing script reads dev_api, dev_mailpit and dev_metrics.
dev_start() {
  local ready config metrics
  if ! ready=$("$rstack_bin" --format json dev start "$dev_project" 2>"$dev_work/dev.err"); then
    dev_run=$(dev_member run_id <<<"$ready" 2>/dev/null) || dev_run=
    printf '%s\n' "$ready" >&2
    return 1
  fi
  dev_run=$(dev_member run_id <<<"$ready")
  dev_api=$(dev_member products.notifications <<<"$ready")
  dev_mailpit=$(dev_member sinks.mail-relay.url <<<"$ready")
  config=$(dev_member runtimeConfigs.notifications <<<"$ready")
  metrics=$(uv run --no-project --with PyYAML==6.0.2 python3 -c 'import sys, yaml
try:
    bind = yaml.safe_load(sys.stdin)["metricsListener"]["bind"]
except (yaml.YAMLError, KeyError, TypeError):
    raise SystemExit("could not read the metrics listener from the Notifications runtime YAML") from None
print(bind)' <"$config")
  dev_metrics="http://$metrics/metrics"
}

dev_header() {
  "$rstack_bin" --format json dev token "$dev_run" --as "$1" |
    python3 -c 'import json, sys
entry, = json.load(sys.stdin)["credentials"]
assert entry["product"] == "notifications"
print(entry["header_file"])'
}

dev_containers() {
  docker ps --all --quiet --filter "label=org.registrystack.rstack.dev-run=$dev_run"
}

dev_stop() {
  local stopped
  if ! stopped=$("$rstack_bin" --format json dev stop "$dev_run" --clean); then
    "$rstack_bin" --format json dev stop "$dev_run" --recover >/dev/null || return 1
    stopped=$("$rstack_bin" --format json dev stop "$dev_run" --clean) || return 1
  fi
  if [[ "$(dev_member status <<<"$stopped")" != stopped || -n "$(dev_containers)" ]]; then
    printf '%s: the run did not stop and release its containers\n' "$dev_name" >&2
    return 1
  fi
  dev_run=
}

dev_cleanup() {
  local status=${1:-$?}
  if [[ -n "$dev_run" ]] && ! dev_stop; then
    printf '%s: cleanup failed for run %s, state retained at %s\n' "$dev_name" "$dev_run" "$dev_work" >&2
    exit 1
  fi
  if [[ $status -ne 0 && -f "$dev_work/dev.err" ]]; then
    printf '%s: session error output:\n' "$dev_name" >&2
    cat "$dev_work/dev.err" >&2
  fi
  case "$dev_work" in
  "${TMPDIR:-/tmp}"/notifications-dev.*) rm -rf -- "$dev_work" ;;
  '') ;;
  *) exit 1 ;;
  esac
}
