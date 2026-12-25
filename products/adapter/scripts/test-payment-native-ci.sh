#!/usr/bin/env bash
set -euo pipefail

# Run the payment acceptance against a CI-owned TLS PostgreSQL service. The
# fixture launcher owns BReg and keeps it alive until this wrapper stops it.
: "${GITHUB_WORKSPACE:?GITHUB_WORKSPACE is required}"
: "${RUNNER_TEMP:?RUNNER_TEMP is required}"
: "${CARGO_TARGET_DIR:?CARGO_TARGET_DIR is required}"
: "${DATABASE_PORT:?DATABASE_PORT is required}"
: "${POSTGRES_CONTAINER_ID:?POSTGRES_CONTAINER_ID is required}"
[[ "$DATABASE_PORT" =~ ^[0-9]+$ ]] || {
	printf 'DATABASE_PORT must be numeric.\n' >&2
	exit 2
}
[[ "$POSTGRES_CONTAINER_ID" =~ ^[0-9a-f]{12,64}$ ]] || {
	printf 'POSTGRES_CONTAINER_ID must be a Docker container ID.\n' >&2
	exit 2
}

readonly run_root="${RUNNER_TEMP}/adapter-native-payment"
readonly binary_dir="${CARGO_TARGET_DIR}/debug"
readonly fixture_pointer="${run_root}/payment-fee-issuance/latest-run"
readonly acceptance_root="${run_root}/acceptance"
umask 077
mkdir -p "$run_root"
chmod 700 "$run_root"

# The same helper used by BReg's CI prepares this service for verified TLS.
export BREG_TEST_TLS_POSTGRES_CONTAINER_ID="$POSTGRES_CONTAINER_ID"
export BREG_TEST_TLS_DATABASE_HOST=localhost
export BREG_TEST_TLS_DATABASE_URL="postgresql://breg:breg_test@localhost:${DATABASE_PORT}/breg"
export BREG_TEST_TLS_HOSTNAME_MISMATCH_DATABASE_URL="postgresql://breg:breg_test@127.0.0.1:${DATABASE_PORT}/breg"
export BREG_TEST_TLS_CA_PEM_PATH="${run_root}/postgres-ca.pem"
BREG_TEST_TLS_SETUP_ONLY=1 products/breg/scripts/test-postgres-tls.sh
[[ -s "$BREG_TEST_TLS_CA_PEM_PATH" ]] || {
	printf 'TLS setup did not produce a CA.\n' >&2
	exit 1
}

# A separate build per binary keeps the executable feature profiles explicit.
PATH="$HOME/.cargo/bin:$PATH" cargo build --locked -p registry-breg --features runtime --bin breg
PATH="$HOME/.cargo/bin:$PATH" cargo build --locked -p registry-bregctl --bin bregctl
PATH="$HOME/.cargo/bin:$PATH" cargo build --locked -p registry-adapter --bin adapter
PATH="$HOME/.cargo/bin:$PATH" cargo build --locked -p registry-adapterctl --bin adapterctl
PATH="$HOME/.cargo/bin:$PATH" cargo build --locked -p registry-coordinator --bin coordinator --bin coordinatorctl

UV_PROJECT_ENVIRONMENT="${run_root}/simulator-venv" uv --directory tools/payment-simulator sync --locked
readonly simulator_bin="${run_root}/simulator-venv/bin/payment-simulator"
[[ -x "$simulator_bin" ]] || {
	printf 'Locked payment simulator executable is missing.\n' >&2
	exit 1
}

# The native acceptance checks the attested hashes against these exact files.
python3 - "$run_root/build-record.json" "$binary_dir" <<'PY'
import hashlib
import json
import pathlib
import subprocess
import sys

output = pathlib.Path(sys.argv[1])
bin_dir = pathlib.Path(sys.argv[2])
digest = lambda value: hashlib.sha256(value).hexdigest()
source = {
    "head": subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip(),
    "patchSha256": digest(subprocess.check_output(["git", "diff", "--binary", "HEAD"])),
}
binaries = {
    name: {
        "sha256": digest((bin_dir / name).read_bytes()),
        "features": [],
        "profile": "dev",
    }
    for name in ("adapter", "adapterctl", "coordinator", "coordinatorctl")
}
record = {
    "source": source,
    "command": [
        "cargo build --locked -p registry-breg --features runtime --bin breg",
        "cargo build --locked -p registry-bregctl --bin bregctl",
        "cargo build --locked -p registry-adapter --bin adapter",
        "cargo build --locked -p registry-adapterctl --bin adapterctl",
        "cargo build --locked -p registry-coordinator --bin coordinator --bin coordinatorctl",
    ],
    "toolchain": {
        name: subprocess.check_output([name, "--version"], text=True).strip()
        for name in ("cargo", "rustc")
    },
    "binaries": binaries,
}
output.write_text(json.dumps(record, sort_keys=True) + "\n")
output.chmod(0o600)
PY

printf 'postgresql://breg:breg_test@localhost:%s/breg?sslmode=verify-full\n' "$DATABASE_PORT" >"${run_root}/postgres-admin-url"
chmod 600 "${run_root}/postgres-admin-url"
export PAYMENT_FEE_BREGCTL_BIN="${binary_dir}/bregctl"
export PAYMENT_FEE_BREG_BIN="${binary_dir}/breg"
read -r payment_admin_url <"${run_root}/postgres-admin-url"
export PAYMENT_FEE_POSTGRES_CA_FILE="$BREG_TEST_TLS_CA_PEM_PATH"
export PAYMENT_FEE_ACCEPTANCE_ROOT="$run_root"
export PAYMENT_FEE_BREG_FEATURE_PROFILE=runtime
export PAYMENT_FEE_BREGCTL_FEATURE_PROFILE=default
export PAYMENT_FEE_KEEP_RUNNING=1

fixture_pid=
stop_fixture() {
	local status=0
	local attempt
	[[ -n "$fixture_pid" ]] || return 0
	if kill -0 "$fixture_pid" 2>/dev/null; then
		kill -TERM "$fixture_pid" 2>/dev/null || true
		for attempt in {1..30}; do
			if ! kill -0 "$fixture_pid" 2>/dev/null; then
				break
			fi
			sleep 1
		done
	fi
	if kill -0 "$fixture_pid" 2>/dev/null; then
		printf 'The BReg fixture did not stop after TERM.\n' >&2
		return 1
	fi
	if wait "$fixture_pid"; then
		status=0
	else
		status=$?
	fi
	fixture_pid=
	[[ "$status" -eq 0 || "$status" -eq 143 ]] || {
		printf 'The BReg fixture exited unsuccessfully.\n' >&2
		return 1
	}
}
trap 'stop_fixture || true' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP
PAYMENT_FEE_DATABASE_ADMIN_URL="$payment_admin_url" products/breg/examples/payment-fee-issuance/run-native.sh >"${run_root}/breg-fixture.log" 2>&1 &
fixture_pid=$!
unset payment_admin_url
for attempt in {1..900}; do
	if [[ -s "$fixture_pointer" ]]; then
		fixture_root="$(<"$fixture_pointer")"
		if [[ -s "${fixture_root}/handoff.json" ]]; then
			break
		fi
	fi
	if ! kill -0 "$fixture_pid" 2>/dev/null; then
		printf 'The BReg fixture exited before handoff.\n' >&2
		exit 1
	fi
	if [[ "$attempt" == 900 ]]; then
		printf 'The BReg fixture did not publish a handoff in 15 minutes.\n' >&2
		exit 1
	fi
	sleep 1
done
[[ "$fixture_root" == "${run_root}/payment-fee-issuance/runs/"* ]] || {
	printf 'Fixture handoff escaped its owned root.\n' >&2
	exit 1
}

node products/adapter/scripts/test-payment-native.mjs \
	--fixture "${fixture_root}/handoff.json" \
	--bin-dir "$binary_dir" \
	--simulator-bin "$simulator_bin" \
	--admin-url-file "${run_root}/postgres-admin-url" \
	--ca-file "$BREG_TEST_TLS_CA_PEM_PATH" \
	--build-record "${run_root}/build-record.json" \
	--state-dir "$acceptance_root" >"${run_root}/payment-acceptance.log" 2>&1 || {
	completed=$(grep -c '^PASS ' "${run_root}/payment-acceptance.log" || true)
	printf 'Native payment acceptance failed after %s of 16 checks.\n' "$completed" >&2
	# The harness writes its error messages without private values.
	grep -m 1 -E '^([A-Za-z]*Error( \[[A-Z_]+\])?): ' "${run_root}/payment-acceptance.log" >&2 ||
		printf 'The acceptance log names no error.\n' >&2
	exit 1
}

read -r breg_pid <"${fixture_root}/breg.pid"
if [[ ! "$breg_pid" =~ ^[1-9][0-9]*$ ]] || ! kill -0 "$breg_pid" 2>/dev/null; then
	printf 'The owned BReg service was not running at acceptance completion.\n' >&2
	exit 1
fi
stop_fixture
if kill -0 "$breg_pid" 2>/dev/null; then
	printf 'The owned BReg service remained running after fixture shutdown.\n' >&2
	exit 1
fi

python3 - "${acceptance_root}/acceptance.json" <<'PY'
import json
import pathlib
import sys

result = json.loads(pathlib.Path(sys.argv[1]).read_text())
checks = result.get("checks")
assert result.get("result") == "passed", "native payment acceptance did not pass"
assert result.get("shutdown") == "passed", "native payment services did not stop cleanly"
assert isinstance(checks, list) and len(checks) == 16 and len(set(checks)) == 16, (
    "expected 16 distinct payment acceptance checks"
)
print("Native payment acceptance: 16 distinct checks and clean shutdown passed")
PY
