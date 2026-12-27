#!/bin/sh
set -eu
# Derive every maintained contract from the owning Rust DTOs and compiler.
repo_root=$(CDPATH='' cd -- "$(dirname -- "$0")/../../.." && pwd)
cd "$repo_root"
python3 products/casework/scripts/generate_openapi.py --check
python3 products/casework/scripts/generate_cli_schemas.py --check
python3 products/casework/scripts/source-pair-routes.py --check
# Unfiltered, so a schema test added anywhere in these two crates runs.
cargo test --locked --offline -p registry-casework-core -p registry-review-protocol --features schema
cargo test --locked --offline -p registry-casework --features schema --lib schema::tests
cargo test --locked --offline -p registry-caseworkctl --features schema --lib schema::tests
cargo test --locked --offline -p registry-caseworkctl --features schema --lib report::typed_report_tests
