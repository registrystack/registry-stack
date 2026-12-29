#!/usr/bin/env bash
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

repo_root=$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../../.." && pwd)
# shellcheck source-path=SCRIPTDIR/../../..
# shellcheck source=scripts/cargo-runtime-library-path.sh
. "$repo_root/scripts/cargo-runtime-library-path.sh"

cd "$repo_root"
python3 products/notifications/scripts/check_dependency_direction.py
python3 products/notifications/scripts/check_database_test_isolation.py
python3 -m unittest discover -s products/notifications/scripts -p 'test_*.py'
# CI checks the cited tests in the notifications-contracts job beside this one.
# Local runs, and CI runs without that job, validate them here.
if [ "${CONTRACTS_CHECKED_SEPARATELY:-false}" != true ]; then
  python3 products/notifications/scripts/validate_contracts.py
fi

# The committed runtime configuration schema and OpenAPI document are
# reproduced by their generators, never hand-edited; the drift test runs only
# under the schema feature, so the checkpoint is the gate that runs it.
CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 \
  cargo test --locked --quiet -p registry-notifications --features schema

if [[ -n "${NOTIFICATIONSCTL_BIN:-}" ]]; then
  notificationsctl_bin=$NOTIFICATIONSCTL_BIN
else
  registry_cargo_build "$repo_root" --locked --quiet -p registry-notificationsctl
  notificationsctl_bin="${CARGO_TARGET_DIR:-$repo_root/target}/debug/notificationsctl"
fi
if [[ ! -x "$notificationsctl_bin" ]]; then
  printf 'notificationsctl is not executable at %s\n' "$notificationsctl_bin" >&2
  exit 2
fi

temporary_root=$(CDPATH='' cd -- "${TMPDIR:-/tmp}" && pwd -P)
work=$(mktemp -d "$temporary_root/notifications-checkpoint.XXXXXX")
cleanup() {
  case "$work" in
    "$temporary_root"/notifications-checkpoint.*) rm -rf -- "$work" ;;
    *) exit 1 ;;
  esac
}
trap cleanup EXIT HUP INT TERM

# Rewrite a copy of the starter runtime document: point its operated paths at
# the work directory, then apply one named change for a refusal case.
starter="$repo_root/products/notifications/examples/starter"
variant() {
  local name=$1 change=$2
  mkdir -p "$work/$name/project"
  cp "$starter/notifications.yaml" "$work/$name/project/notifications.yaml"
  cp -R "$starter/templates" "$work/$name/project/templates"
  cp -R "$starter/providers" "$work/$name/project/providers"
  "$notificationsctl_bin" package "$work/$name/project" --output "$work/$name/package" >/dev/null
  python3 - "$starter/runtime.example.yaml" "$work/$name" "$change" <<'PY'
import sys
from pathlib import Path

import yaml

source, root, change = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]
document = yaml.safe_load(source.read_text(encoding="utf-8"))
document["package"]["root"] = str(root / "package")
document["secretProviders"]["file"]["root"] = str(root / "secrets")
document["audit"]["path"] = str(root / "audit.ndjson")
if change == "unknown-key":
    document["listener"]["port"] = 8107
elif change == "environment-in-credential":
    document["database"]["runtimeUrlRef"] = "${NOTIFICATIONS_RUNTIME_DATABASE_URL}"
elif change == "metrics-on-public-socket":
    document["metricsListener"]["bind"] = document["listener"]["bind"]
elif change == "pinned-digest":
    document["package"]["expectedDigest"] = "sha256:" + "0" * 64
elif change == "unadmitted-client":
    document["authentication"]["oidc"]["issuers"]["main"]["allowedClients"] = ["case-system"]
elif change != "none":
    raise SystemExit(f"unknown change {change}")
(root / "runtime.yaml").write_text(yaml.safe_dump(document, sort_keys=False), encoding="utf-8")
PY
}

# The starter checks clean and reports what it would serve.
variant starter none
report=$("$notificationsctl_bin" --format json check --runtime-config "$work/starter/runtime.yaml")
python3 - "$report" <<'PY'
import json
import sys

report = json.loads(sys.argv[1])
assert report["ok"] is True, report
assert report["listener"] == "127.0.0.1:8107", report
assert report["metricsListener"] == "127.0.0.1:9107", report
assert [profile["id"] for profile in report["accessProfiles"]] == ["case-notices", "operations"], report
assert [(t["id"], t["version"]) for t in report["templates"]] == [
    ("appointment-reminder", "1"),
    ("appointment-reminder-sms", "1"),
], report
assert report["projectDigest"].startswith("sha256:"), report
PY
starter_digest=$(python3 -c 'import json, sys; print(json.loads(sys.argv[1])["projectDigest"])' "$report")

# init writes exactly the published starter, beside the AGENTS.md that every
# product's init shares and tests of its own hold, and its package has the same
# digest the runtime configuration above reported.
"$notificationsctl_bin" --format json init "$work/init" >/dev/null
diff -r --exclude=AGENTS.md "$starter" "$work/init"
"$notificationsctl_bin" --format json check "$work/init" >/dev/null
"$notificationsctl_bin" package "$work/init" --output "$work/installed" >/dev/null
report=$("$notificationsctl_bin" --format json check --package "$work/installed")
python3 - "$report" "$starter_digest" <<'PY'
import json
import sys

report, digest = json.loads(sys.argv[1]), sys.argv[2]
assert report["ok"] is True, report
assert report["projectDigest"] == digest, report
PY

# Pinning the digest the check reported is accepted.
python3 - "$work/starter/runtime.yaml" "$starter_digest" <<'PY'
import sys
from pathlib import Path

import yaml

path, digest = Path(sys.argv[1]), sys.argv[2]
document = yaml.safe_load(path.read_text(encoding="utf-8"))
document["package"]["expectedDigest"] = digest
path.write_text(yaml.safe_dump(document, sort_keys=False), encoding="utf-8")
PY
"$notificationsctl_bin" --format json check --runtime-config "$work/starter/runtime.yaml" >/dev/null

# preview renders the sample offline, byte-stable across runs, and refuses a
# locale the template does not declare with its problem code.
sms_sample="$starter/templates/appointment-reminder-sms/1/sample.json"
"$notificationsctl_bin" --format json preview --package "$work/installed" \
  appointment-reminder-sms 1 --locale en --data "$sms_sample" >"$work/preview-1.json"
"$notificationsctl_bin" --format json preview --runtime-config "$work/starter/runtime.yaml" \
  appointment-reminder-sms 1 --locale en --data "$sms_sample" >"$work/preview-2.json"
cmp "$work/preview-1.json" "$work/preview-2.json"
python3 - "$work/preview-1.json" "$starter_digest" <<'PY'
import json
import sys
from pathlib import Path

preview, digest = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8")), sys.argv[2]
assert preview["template"] == {"id": "appointment-reminder-sms", "version": "1"}, preview
assert preview["packageDigest"] == digest, preview
assert preview["channel"] == "sms", preview
assert "Ada Lovelace" in preview["parts"]["text"], preview
assert preview["sms"]["segments"] == 1, preview
PY
status=0
report=$("$notificationsctl_bin" --format json preview --package "$work/installed" \
  appointment-reminder 1 --locale de --data "$sms_sample") || status=$?
if [[ "$status" -ne 1 ]]; then
  printf 'notificationsctl preview exited %s for an undeclared locale, expected 1\n' "$status" >&2
  exit 1
fi
python3 - "$report" <<'PY'
import json
import sys

report = json.loads(sys.argv[1])
assert report["diagnostics"][0]["code"] == "template.locale-unavailable", report
PY

# Each refusal exits 1 and names the member it refused, at its JSON Pointer,
# under its own code.
expect_refusal() {
  local name=$1 path=$2 code=$3 status=0 report
  variant "$name" "$name"
  report=$("$notificationsctl_bin" --format json check --runtime-config "$work/$name/runtime.yaml") || status=$?
  if [[ "$status" -ne 1 ]]; then
    printf 'notificationsctl check exited %s for %s, expected a refusal\n' "$status" "$name" >&2
    exit 1
  fi
  python3 - "$report" "$path" "$code" "$name" <<'PY'
import json
import sys

report, path, code, name = json.loads(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
assert report["ok"] is False, report
refused = [(diagnostic["path"], diagnostic["code"]) for diagnostic in report["diagnostics"]]
assert refused == [(path, code)], f"{name}: refused {refused}, expected {(path, code)}"
PY
}

expect_refusal unknown-key /listener/port config.unknown-key
expect_refusal environment-in-credential /database/runtimeUrlRef config.substitution-not-allowed
expect_refusal metrics-on-public-socket /metricsListener/bind notifications.runtime.invalid-metrics-listener
expect_refusal pinned-digest /package/expectedDigest notifications.package.digest-mismatch
expect_refusal unadmitted-client /authentication/oidc/issuers/main/allowedClients notifications.runtime.profile-client-not-allowed

# messages checks its arguments before any database, and a database it cannot
# reach is an operational failure, never an empty list.
status=0
"$notificationsctl_bin" --format json messages show not-a-message-id \
  --runtime-config "$work/starter/runtime.yaml" >/dev/null 2>&1 || status=$?
if [[ "$status" -ne 2 ]]; then
  printf 'notificationsctl messages show exited %s for a malformed id, expected 2\n' "$status" >&2
  exit 1
fi
status=0
report=$("$notificationsctl_bin" --format json messages list \
  --runtime-config "$work/starter/runtime.yaml") || status=$?
if [[ "$status" -ne 3 ]]; then
  printf 'notificationsctl messages list exited %s without a database, expected 3\n' "$status" >&2
  exit 1
fi
python3 - "$report" <<'PY'
import json
import sys

report = json.loads(sys.argv[1])
assert report["ok"] is False, report
assert report["diagnostics"][0]["code"] == "database.unavailable", report
PY

printf 'Notifications product contracts and offline configuration checks passed.\n'
