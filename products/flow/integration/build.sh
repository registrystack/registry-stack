#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
set -eu
cd "$(dirname "$0")/../../.."
export CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0
cargo build --locked --bins \
    -p registry-flowctl -p registry-rstack -p registry-breg -p registry-bregctl \
    -p registry-casework -p registry-caseworkctl -p registry-render \
    -p registry-documents -p registry-documentsctl \
    -p registry-messaging -p registry-messagingctl \
    --features registry-breg/runtime,registry-bregctl/schema
cargo build --locked --manifest-path crates/registry-flow/Cargo.toml \
    -p registry-flow-host --bin flow-host --target-dir "${CARGO_TARGET_DIR:-target}"
