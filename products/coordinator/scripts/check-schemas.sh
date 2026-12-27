#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
repo_root=$(CDPATH='' cd -- "$(dirname -- "$0")/../../.." && pwd)
cd "$repo_root"
export CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0
schema_dir=$(mktemp -d "${TMPDIR:-/tmp}/coordinator-schemas.XXXXXXXX")
trap 'rm -R -- "${schema_dir:?}"' EXIT
cargo run --locked --quiet -p registry-coordinator --features schema --example project-schema -- --output "$schema_dir/project"
cargo run --locked --quiet -p registry-coordinator --features schema --example runtime-schema -- --output "$schema_dir/runtime"
cargo run --locked --quiet -p registry-coordinator --features schema --example fixture-schema -- --output "$schema_dir/fixture"
cargo run --locked --quiet -p registry-coordinator --features schema --example authoring-schemas -- --output "$schema_dir/authoring"
diff -u products/coordinator/generated/project/project.schema.json "$schema_dir/project/project.schema.json"
diff -u products/coordinator/generated/runtime/runtime.schema.json "$schema_dir/runtime/runtime.schema.json"
diff -u products/coordinator/generated/fixture/fixture.schema.json "$schema_dir/fixture/fixture.schema.json"
diff -ru products/coordinator/generated/authoring "$schema_dir/authoring"
cargo run --locked --quiet -p registry-coordinator --features schema --example operation-schemas -- --output "$schema_dir/operations"
diff -ru products/coordinator/generated/operations "$schema_dir/operations"
cargo run --locked --quiet -p registry-coordinator --bin coordinatorctl -- openapi >"$schema_dir/coordinator.openapi.json"
diff -u products/coordinator/generated/openapi/coordinator.openapi.json "$schema_dir/coordinator.openapi.json"
# Unfiltered, because schema tests live throughout the crate and its targets.
cargo test --locked -p registry-coordinator --features schema
