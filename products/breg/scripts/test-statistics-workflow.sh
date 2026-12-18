#!/usr/bin/env bash
set -euo pipefail

# Proves the native adopter path for one declared statistical dataset. The
# `rstack dev` run issues each person's credential through its local issuer.
# Records and statistics then use only the public HTTP and bregctl surfaces.

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
repository_root=$(cd -- "$script_dir/../../.." && pwd)
. "$repository_root/scripts/cargo-runtime-library-path.sh"

temporary_root=""
temporary_base=$(cd -- "${TMPDIR:-/tmp}" && pwd -P)
project=""
run_id=""
rstack=${RSTACK_BIN:-"$repository_root/target/debug/rstack"}
bregctl=${BREGCTL_BIN:-"$repository_root/target/debug/bregctl"}
breg=${BREG_BIN:-"$repository_root/target/debug/breg"}

fail() {
  printf 'statistics workflow failed: %s\n' "$1" >&2
  exit 1
}

checkpoint() {
  printf 'statistics workflow: %s\n' "$1" >&2
}

require_command() {
  command -v "$1" >/dev/null 2>&1 || fail "$1 is required"
}

cleanup() {
  local exit_code=$?
  if [[ -n "$run_id" ]]; then
    "$rstack" "${rstack_args[@]}" dev stop "$run_id" --clean >/dev/null ||
      { printf 'statistics workflow could not stop run %s. Run rstack dev stop %s --clean\n' "$run_id" "$run_id" >&2; return 1; }
  fi
  case "$temporary_root" in
    "$temporary_base"/breg-statistics-workflow.*)
      if [[ -d "$temporary_root" && ! -L "$temporary_root" ]]; then
        rm -rf -- "$temporary_root"
      fi
      ;;
    "") ;;
    *) printf 'statistics workflow kept unexpected temporary root: %s\n' "$temporary_root" >&2 ;;
  esac
  return "$exit_code"
}
rstack_args=(--install-root "$repository_root/target/debug")
trap cleanup EXIT HUP INT TERM

if [[ "$#" -ne 0 ]]; then
  printf '%s\n' 'usage: test-statistics-workflow.sh' >&2
  exit 2
fi

require_command docker
require_command python3
umask 077
temporary_root=$(mktemp -d "$temporary_base/breg-statistics-workflow.XXXXXX")
project="$temporary_root/facility"
cp -R "$repository_root/products/breg/acceptance/facility" "$project"

# Require the facility development clients' existing scope in the copied
# project. The profile, authored rehearsal, and injected credentials must agree.
python3 - "$project" <<'PYTHON'
import json
from pathlib import Path
import sys

project = Path(sys.argv[1])
scope = "registry:facility:operate"
registry = project / "registry.yaml"
lines = registry.read_text().splitlines()
try:
    start = lines.index("  facility-operator:") + 1
except ValueError as error:
    raise SystemExit("facility fixture has no facility-operator access profile") from error
end = next(
    (index for index in range(start, len(lines)) if lines[index] and not lines[index].startswith("    ")),
    len(lines),
)
profile = lines[start:end]
if "    requiredScopes:" not in profile or f"      - {scope}" not in profile:
    raise SystemExit(f"facility-operator access profile must require {scope}")
path = project / "tests/journeys.yaml"
text = path.read_text()
path.write_text(text.replace("scopes: []", f"scopes: {json.dumps([scope])}"))
PYTHON

export CARGO_INCREMENTAL=0
export CARGO_PROFILE_DEV_DEBUG=0
export CARGO_PROFILE_TEST_DEBUG=0

checkpoint "building the native binaries"
if [[ "${BREG_SKIP_BUILD:-0}" != "1" ]]; then
  registry_cargo_build "$repository_root" \
    --manifest-path "$repository_root/Cargo.toml" --locked \
    -p registry-bregctl -p registry-breg --features registry-breg/runtime -p registry-rstack
else
  registry_prepare_cargo_runtime "$repository_root" \
    --manifest-path "$repository_root/Cargo.toml" --locked \
    -p registry-bregctl -p registry-breg --features registry-breg/runtime -p registry-rstack
fi
[[ -x "$bregctl" && -x "$breg" && -x "$rstack" ]] || fail "the native binaries are not executable"

checkpoint "starting the facility project and its local issuer"
export RSTACK_DEV_STATE_DIR="$temporary_root/state"
unset RSTACK_DEV_DATABASE_URL RSTACK_DEV_DATABASE_CA
export RSTACK_BREGCTL_BIN="$bregctl"
export RSTACK_BREG_BIN="$breg"
start_status=0
"$rstack" "${rstack_args[@]}" --format json dev start "$project" >"$temporary_root/dev.json" ||
  start_status=$?
run_id=$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1])).get("run_id") or "")' \
  "$temporary_root/dev.json" 2>/dev/null || true)
if [[ "$start_status" -ne 0 ]]; then
  cat "$temporary_root/dev.json" >&2
  fail "rstack dev start did not reach ready"
fi
breg_url=$(
  python3 - "$temporary_root/dev.json" <<'PY'
import json, sys
report = json.load(open(sys.argv[1], encoding="utf-8"))
origin = report.get("products", {}).get("breg")
if (
    report.get("schema_version") != "registry.rstack.dev.v1"
    or not report.get("run_id")
    or not isinstance(origin, str)
    or any(item.get("result") != "passed" for item in report.get("scenarios", []))
):
    raise SystemExit("rstack dev did not reach ready")
print(origin)
PY
)

checkpoint "acquiring client credentials from the run's local issuer"
for person in facility-operator statistics-publisher statistics-reader; do
  "$rstack" "${rstack_args[@]}" --format json dev token "$run_id" --as "$person" \
    >"$temporary_root/$person-token.json"
  python3 - "$temporary_root/$person-token.json" "$temporary_root/$person-token" "$person" <<'PY'
import base64, json, os, sys
report = json.load(open(sys.argv[1], encoding="utf-8"))
credentials = report.get("credentials", [])
if len(credentials) != 1:
    raise SystemExit("the dev issuer token request failed")
line = open(credentials[0]["header_file"], encoding="ascii").read().strip()
prefix = "Authorization: Bearer "
if not line.startswith(prefix) or len(line[len(prefix):].split(".")) != 3:
    raise SystemExit("the dev issuer did not return a compact bearer token")
# Check the synthetic token shape without writing claim values to diagnostics.
payload = line[len(prefix):].split(".")[1]
claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
expected_scope = {
    "facility-operator": "registry:facility:operate",
    "statistics-publisher": "registry:facility:statistics:publish",
    "statistics-reader": "registry:facility:statistics:read",
}[sys.argv[3]]
if claims.get("scope", "").split() != [expected_scope]:
    raise SystemExit("the dev issuer did not issue exactly the profile's scope")
if claims.get("registry_purpose") != "facility-registry":
    raise SystemExit("the synthetic statistics token is missing its audit and cursor context")
with open(sys.argv[2], "w", encoding="ascii") as output:
    output.write(line[len(prefix):])
os.chmod(sys.argv[2], 0o600)
PY
done

checkpoint "seeding five countable January discharge reports through authenticated HTTP"
python3 - "$breg_url" "$temporary_root/facility-operator-token" <<'PY'
import json, sys, urllib.parse, urllib.request

origin, token_file = sys.argv[1:]
token = open(token_file, encoding="ascii").read().strip()

def create(route, key, data):
    request = urllib.request.Request(
        origin + route + "?accessProfile=facility-operator",
        data=json.dumps({"data": data}, separators=(",", ":"), sort_keys=True).encode(),
        headers={
            "Accept": "application/json",
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "Idempotency-Key": f"statistics-workflow-{key}",
        },
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=20) as response:
        if response.status != 201:
            raise SystemExit(f"{route} returned {response.status}")
        document = json.load(response)
    identifier = document.get("data", {}).get("recordId")
    if not isinstance(identifier, str) or not identifier:
        raise SystemExit(f"{route} omitted its record identifier")
    return identifier

facility = create("/v1/records/facilities", "facility", {
    "facilityCode":"FACILITY-STATISTICS-001",
    "displayName":"Statistics workflow facility",
    "administrativeBoundary":"north-district",
})
permit = create("/v1/records/permits", "permit", {
    "permitNumber":"PERMIT-STATISTICS-001", "facility":facility,
    "permitType":"water-discharge", "validFrom":"2024-01-01",
    "administrativeBoundary":"north-district", "importSource":"statistics-workflow",
    "sourceRecordId":"permit-statistics-001",
})
for number in range(1, 6):
    installation = create("/v1/records/installations", f"installation-{number}", {
        "installationCode":f"INSTALLATION-STATISTICS-{number:03d}", "permit":permit,
        "administrativeBoundary":"north-district",
        "centroid":{"type":"Point","coordinates":[30.5,-9.5]},
        "areaValue":"1.0000", "areaUnit":"hectare", "importSource":"statistics-workflow",
        "sourceRecordId":f"installation-statistics-{number:03d}",
    })
    create("/v1/records/discharge-reports", f"report-{number}", {
        "installation":installation, "administrativeBoundary":"north-district",
        "substanceCode":"nitrogen", "periodStart":"2025-01-01", "periodEnd":"2025-02-01",
        "quantityValue":"1.000", "quantityUnit":"kilogram",
    })
PY

checkpoint "publishing the ended period with the public CLI"
if ! "$bregctl" --format json statistics publish --posture development \
  --breg-url "$breg_url" \
  --access-token-file "$temporary_root/statistics-publisher-token" \
  --dataset monthly-discharge-reports --period 2025-01 --status final \
  --profile statistics-publisher \
  --idempotency-key 8a2c2c35-354f-43d5-83a4-7cbe39a5f2f0 \
  >"$temporary_root/publish.json"; then
  cat "$temporary_root/publish.json" >&2
  fail "statistics publish did not complete"
fi
python3 - "$temporary_root/publish.json" <<'PY'
import json, sys
report = json.load(open(sys.argv[1], encoding="utf-8"))
if (
    report.get("ok") is not True
    or report.get("command") != "statistics publish"
    or report.get("status") != "complete"
    or report.get("outcome") != "final"
):
    raise SystemExit("statistics publish did not complete")
if report.get("period") != "2025-01" or report.get("releaseVersion") != 1:
    raise SystemExit(f"statistics publish returned the wrong release: {report}")
PY

checkpoint "reading JSON, CSV, released series, and live authorization boundaries"
python3 - "$breg_url" "$temporary_root/statistics-reader-token" "$temporary_root/facility-operator-token" <<'PY'
import csv, io, json, sys, urllib.error, urllib.request

origin, reader_file, operator_file = sys.argv[1:]
reader = open(reader_file, encoding="ascii").read().strip()
operator = open(operator_file, encoding="ascii").read().strip()

def get(path, token, accept="application/json", expected=200):
    request = urllib.request.Request(origin + path, headers={
        "Accept": accept, "Authorization": f"Bearer {token}",
    })
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            status, body, headers = response.status, response.read(), response.headers
    except urllib.error.HTTPError as error:
        status, body, headers = error.code, error.read(), error.headers
    if status != expected:
        raise SystemExit(f"GET {path} returned {status}, expected {expected}: {body[:500]!r}")
    return body, headers

latest_path = "/v1/statistics/monthly-discharge-reports/releases/2025-01?status=final&accessProfile=statistics-reader"
body, headers = get(latest_path, reader)
document = json.loads(body)
if document.get("release", {}).get("version") != 1 or document.get("release", {}).get("status") != "final":
    raise SystemExit("the dedicated reader did not receive the final release")
if not any(cell.get("value") == 5 for table in document.get("tables", []) for cell in table.get("cells", [])):
    raise SystemExit("the disclosed release did not contain the expected rounded count")
if not headers.get("Repr-Digest"):
    raise SystemExit("the JSON release omitted Repr-Digest")

unnamed_body, _ = get(latest_path, reader, "text/csv", expected=400)
if json.loads(unnamed_body).get("fieldPath") != "table":
    raise SystemExit("a CSV read that names no table did not point at the table parameter")
csv_body, csv_headers = get(latest_path + "&table=administrative-boundary.has-measured-quantity", reader, "text/csv")
rows = list(csv.reader(io.StringIO(csv_body.decode("utf-8"))))
expected_header = ["period", "periodStart", "periodEnd", "administrative-boundary", "has-measured-quantity", "measure", "value", "status"]
if not rows or rows[0] != expected_header or not any(row[-2] == "5" for row in rows[1:]):
    raise SystemExit(f"the CSV release was not the same disclosed count: {rows[:3]}")
if not csv_headers.get("Repr-Digest"):
    raise SystemExit("the CSV release omitted Repr-Digest")

series_path = "/v1/statistics/monthly-discharge-reports/releases:series?from=2025-01&to=2025-01&status=final&accessProfile=statistics-reader"
series_body, _ = get(series_path, reader)
series = json.loads(series_body)
if len(series.get("periods", [])) != 1 or series["periods"][0].get("version", {}).get("version") != 1:
    raise SystemExit("the released-series response did not select version 1")

live_path = "/v1/statistics/monthly-discharge-reports:live?from=2025-01&to=2025-01&accessProfile=facility-operator"
live_body, _ = get(live_path, operator)
if json.loads(live_body).get("live", {}).get("accessProfile") != "facility-operator":
    raise SystemExit("the live profile did not receive a live document")

refused_path = "/v1/statistics/monthly-discharge-reports:live?from=2025-01&to=2025-01&accessProfile=statistics-reader"
refused_body, _ = get(refused_path, reader, expected=403)
refusal = json.loads(refused_body)
if refusal.get("code") != "profile.not-authorized" or refusal.get("failedCheck") != "access-profile":
    raise SystemExit("the release-only reader did not receive the live-mode admission refusal")

missing_path = "/v1/statistics/monthly-discharge-reports/releases/2025-01/versions/2?accessProfile=statistics-reader"
missing_body, _ = get(missing_path, reader, expected=404)
if json.loads(missing_body).get("code") != "resource.not-found":
    raise SystemExit("the missing release version did not receive the concealed response")
PY

checkpoint "reading the documented CSV series through the API command"
"$bregctl" api \
  '/v1/statistics/monthly-discharge-reports/releases:series?accessProfile=statistics-reader&from=2025-01&to=2025-03&status=final&table=administrative-boundary' \
  --url "$breg_url" \
  --token-file "$temporary_root/statistics-reader-token" \
  --accept text/csv \
  --output "$temporary_root/series.csv"
python3 - "$temporary_root/series.csv" <<'PY'
import csv, sys
with open(sys.argv[1], encoding="utf-8", newline="") as source:
    rows = list(csv.reader(source))
expected = ["period", "periodStart", "periodEnd", "administrative-boundary", "measure", "value", "status"]
if not rows or rows[0] != expected or not any(row[-2] == "5" for row in rows[1:]):
    raise SystemExit("the API command did not preserve the released CSV count")
if any(row[0] != "2025-01" for row in rows[1:]):
    raise SystemExit("the series invented rows for an unpublished period")
PY

checkpoint "withdrawing the release with the public CLI"
if ! "$bregctl" --format json statistics withdraw --posture development \
  --breg-url "$breg_url" \
  --access-token-file "$temporary_root/statistics-publisher-token" \
  --dataset monthly-discharge-reports --period 2025-01 --version 1 \
  --reason source-data-error --profile statistics-publisher \
  --idempotency-key 6ce29952-dd3e-495c-949e-60bbca473dae \
  >"$temporary_root/withdraw.json"; then
  cat "$temporary_root/withdraw.json" >&2
  fail "statistics withdraw did not complete"
fi
python3 - "$temporary_root/withdraw.json" <<'PY'
import json, sys
report = json.load(open(sys.argv[1], encoding="utf-8"))
if (
    report.get("ok") is not True
    or report.get("command") != "statistics withdraw"
    or report.get("status") != "complete"
    or report.get("outcome") != "final"
):
    raise SystemExit("statistics withdraw did not complete")
if report.get("dataset") != "monthly-discharge-reports" or report.get("period") != "2025-01" or report.get("releaseVersion") != 1:
    raise SystemExit(f"statistics withdraw returned the wrong release: {report}")
if report.get("withdrawal", {}).get("reason") != "source-data-error":
    raise SystemExit(f"statistics withdraw returned the wrong reason: {report}")
PY

checkpoint "proving the dedicated reader receives the stable withdrawn response"
python3 - "$breg_url" "$temporary_root/statistics-reader-token" <<'PY'
import json, sys, urllib.error, urllib.request

origin, token_file = sys.argv[1:]
token = open(token_file, encoding="ascii").read().strip()
path = "/v1/statistics/monthly-discharge-reports/releases/2025-01/versions/1?accessProfile=statistics-reader"
request = urllib.request.Request(origin + path, headers={
    "Accept": "application/json", "Authorization": f"Bearer {token}",
})
try:
    urllib.request.urlopen(request, timeout=20)
except urllib.error.HTTPError as error:
    if error.code != 410:
        raise SystemExit(f"withdrawn release returned {error.code}, expected 410")
    problem = json.load(error)
else:
    raise SystemExit("withdrawn release remained readable")
if problem.get("code") != "statistical-dataset.version-withdrawn" or problem.get("reasonCode") != "source-data-error":
    raise SystemExit(f"withdrawn release returned the wrong Problem: {problem}")
PY

checkpoint "completed"
