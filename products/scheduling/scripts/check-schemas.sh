#!/usr/bin/env bash
set -euo pipefail

# Every committed Scheduling schema is reproduced by its generator, never
# hand-edited. The drift tests compile only under each crate's schema
# feature, which a default-feature test run leaves off, so this script is
# the gate that runs them. It needs no database.
repo_root=$(CDPATH='' cd -- "$(dirname -- "$0")/../../.." && pwd)
cd "$repo_root"

export CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0
# Unfiltered, so a schema test added anywhere in the crate runs.
cargo test --locked --quiet -p registry-scheduling-core --features schema
cargo test --locked --quiet -p registry-scheduling --features schema --lib schema::tests
