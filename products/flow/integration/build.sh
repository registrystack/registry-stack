#!/usr/bin/env bash
set -euo pipefail
# SPDX-License-Identifier: Apache-2.0
cd "$(dirname "$0")/../../.."
export CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0
build=(cargo build)
if [[ $(uname -s) == Darwin ]]; then
	build=(python3 -B scripts/build_flow_local.py)
fi
"${build[@]}" --locked --bins \
	-p registry-flowctl -p registry-rstack -p registry-breg -p registry-bregctl \
	-p registry-casework -p registry-caseworkctl -p registry-document-generation \
	-p registry-documents -p registry-documentsctl \
	-p registry-notifications -p registry-notificationsctl -p registry-session \
	--features registry-breg/runtime,registry-bregctl/schema
"${build[@]}" --locked --manifest-path crates/registry-flow/Cargo.toml \
	-p registry-flow-host --bin flow-host --target-dir "${CARGO_TARGET_DIR:-target}"
