#!/usr/bin/env bash
set -euo pipefail

# `check-vendor-neutrality.sh` is a text sweep, so nothing else in the tree
# proves it can still fail. This exercises it against a disposable sandbox
# shaped the way it expects, planting one violation at a time, and throws the
# sandbox away afterwards: the real tree is never modified.
#
# Two cases below plant a vendor name inside a `#[cfg(test)]` module and a
# doc comment. Both must still fail: unlike a gate that exempts test-only
# code, this one reads every .rs file whole, so a vendor name is not allowed
# even to name a test fixture.

CDPATH=''
scripts_directory=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
gate_under_test="$scripts_directory/check-vendor-neutrality.sh"
sandbox_root=$(mktemp -d)
trap 'rm -rf "$sandbox_root"' EXIT HUP INT TERM

failures=0

swept_crates=(
  registry-notifications
  registry-notifications-core
  registry-notifications-client
  registry-notificationsctl
)

swept_bindings=(
  registry-notifications-client-node
  registry-notifications-client-py
)

swept_platform_crates=(
  registry-platform-dispatch
  registry-platform-httputil
)

build_pristine_tree() {
  local root="$sandbox_root/pristine"
  rm -rf "$root"
  mkdir -p "$root/products/notifications/scripts" "$root/products/notifications/generated"

  cp "$gate_under_test" "$root/products/notifications/scripts/check-vendor-neutrality.sh"

  local crate
  for crate in "${swept_crates[@]}"; do
    mkdir -p "$root/crates/$crate/src"
    printf '/// Sends one message through the configured provider.\npub fn dispatch() -> bool {\n    true\n}\n' \
      >"$root/crates/$crate/src/lib.rs"
  done

  local binding
  for binding in "${swept_bindings[@]}"; do
    mkdir -p "$root/crates/$binding/src"
    printf 'pub fn bind() -> bool {\n    true\n}\n' >"$root/crates/$binding/src/lib.rs"
  done
  printf '/** Sends one message through the configured provider. */\nexport declare function submit(): void;\n' \
    >"$root/crates/registry-notifications-client-node/client.d.ts"
  mkdir -p "$root/crates/registry-notifications-client-py/python/registry_notifications_client"
  printf '"""Send one message through the configured provider."""\n' \
    >"$root/crates/registry-notifications-client-py/python/registry_notifications_client/__init__.py"
  printf 'def submit() -> None: ...\n' \
    >"$root/crates/registry-notifications-client-py/python/registry_notifications_client/__init__.pyi"
  printf "'use strict';\nmodule.exports = { submit() {} };\n" \
    >"$root/crates/registry-notifications-client-node/client.js"

  local platform
  for platform in "${swept_platform_crates[@]}"; do
    mkdir -p "$root/crates/$platform/src"
    printf '/// Claims one queued job.\npub fn claim() -> bool {\n    true\n}\n' \
      >"$root/crates/$platform/src/lib.rs"
  done

  printf '{"openapi": "3.1.0", "info": {"title": "Registry Notifications", "version": "1"}}\n' \
    >"$root/products/notifications/generated/registry-notifications.openapi.json"
}

run_case() {
  local name=$1 expectation=$2 plant=$3
  build_pristine_tree
  local root="$sandbox_root/case"
  rm -rf "$root"
  cp -R "$sandbox_root/pristine" "$root"
  "$plant" "$root"

  local status=0 output
  output=$("$root/products/notifications/scripts/check-vendor-neutrality.sh" 2>&1) || status=$?

  case "$expectation" in
  pass)
    if [[ "$status" -ne 0 ]]; then
      printf 'FAIL %s: expected the gate to pass, got status %s:\n%s\n' \
        "$name" "$status" "$output" >&2
      failures=$((failures + 1))
      return
    fi
    if [[ "$output" != *'vendor neutrality checks passed'* ]]; then
      printf 'FAIL %s: the gate passed without reporting that it did:\n%s\n' \
        "$name" "$output" >&2
      failures=$((failures + 1))
      return
    fi
    ;;
  fail)
    if [[ "$status" -eq 0 ]]; then
      printf 'FAIL %s: expected the gate to fail, it passed:\n%s\n' "$name" "$output" >&2
      failures=$((failures + 1))
      return
    fi
    ;;
  *)
    printf 'FAIL %s: unknown expectation %s\n' "$name" "$expectation" >&2
    failures=$((failures + 1))
    return
    ;;
  esac
  printf 'ok   %s\n' "$name"
}

plant_nothing() { :; }

plant_vendor_name_in_production_code() {
  printf 'pub const PROVIDER: &str = "twilio";\n' >>"$1/crates/registry-notifications-core/src/lib.rs"
}

plant_vendor_name_in_a_test_module() {
  printf '\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn sends_through_twilio() {\n        assert!(true);\n    }\n}\n' \
    >>"$1/crates/registry-notifications/src/lib.rs"
}

plant_vendor_name_in_a_doc_comment() {
  printf '\n/// Mirrors Vonage'"'"'s status callback shape.\npub fn note() {}\n' \
    >>"$1/crates/registry-notificationsctl/src/lib.rs"
}

plant_vendor_name_in_generated_configuration() {
  printf '{"kind": "sendgrid"}\n' >>"$1/products/notifications/generated/registry-notifications.openapi.json"
}

plant_mixed_case_vendor_name() {
  printf 'pub const PROVIDER: &str = "SENDGRID";\n' >>"$1/crates/registry-notifications-client/src/lib.rs"
}

plant_vendor_word_as_a_substring() {
  # "sinch" is a vendor name; "sinchronize" is not, and must not false-positive.
  printf 'pub fn sinchronize() -> bool {\n    true\n}\n' >>"$1/crates/registry-notifications/src/lib.rs"
}

plant_vendor_name_in_binding_rust() {
  printf 'pub const PROVIDER: &str = "Mailgun";\n' >>"$1/crates/registry-notifications-client-node/src/lib.rs"
}

plant_vendor_name_in_a_node_declaration() {
  printf '/** Accepts a Twilio status callback. */\nexport declare function note(): void;\n' \
    >>"$1/crates/registry-notifications-client-node/client.d.ts"
}

plant_vendor_name_in_a_python_facade() {
  printf 'PROVIDER = "postmark"\n' \
    >>"$1/crates/registry-notifications-client-py/python/registry_notifications_client/__init__.py"
}

plant_vendor_name_in_node_binding_javascript() {
  printf 'const PROVIDER = "Plivo";\n' >>"$1/crates/registry-notifications-client-node/client.js"
}

plant_vendor_name_in_a_python_typing_stub() {
  printf '# Mirrors an Infobip delivery report.\ndef note() -> None: ...\n' \
    >>"$1/crates/registry-notifications-client-py/python/registry_notifications_client/__init__.pyi"
}

plant_vendor_name_in_the_dispatch_primitive() {
  printf '/// Retries a Twilio send.\npub fn retry() {}\n' \
    >>"$1/crates/registry-platform-dispatch/src/lib.rs"
}

plant_vendor_name_in_the_http_primitive() {
  printf 'pub const HOST: &str = "api.sendgrid.com";\n' \
    >>"$1/crates/registry-platform-httputil/src/lib.rs"
}

remove_a_named_platform_root() {
  rm -rf "$1/crates/registry-platform-dispatch"
}

empty_every_platform_source() {
  local platform
  for platform in "${swept_platform_crates[@]}"; do
    rm -f "$1/crates/$platform/src/lib.rs"
  done
}

plant_vendor_name_in_installed_dependencies() {
  mkdir -p "$1/crates/registry-notifications-client-node/node_modules/example"
  printf 'module.exports = "twilio";\n' \
    >"$1/crates/registry-notifications-client-node/node_modules/example/index.js"
}

remove_a_named_binding_root() {
  rm -rf "$1/crates/registry-notifications-client-py"
}

empty_every_binding_source() {
  local binding
  for binding in "${swept_bindings[@]}"; do
    find "$1/crates/$binding" -type f -delete
  done
}

remove_a_named_source_root() {
  rm -rf "$1/crates/registry-notifications-client"
}

empty_every_source_root() {
  local crate
  for crate in "${swept_crates[@]}"; do
    rm -f "$1/crates/$crate/src/lib.rs"
  done
}

empty_the_published_configuration() {
  rm -f "$1/products/notifications/generated/registry-notifications.openapi.json"
}

run_case 'a clean tree passes' pass plant_nothing
run_case 'a vendor name in production code fails' \
  fail plant_vendor_name_in_production_code
run_case 'a vendor name in a #[cfg(test)] module fails' \
  fail plant_vendor_name_in_a_test_module
run_case 'a vendor name in a doc comment fails' \
  fail plant_vendor_name_in_a_doc_comment
run_case 'a vendor name in generated configuration fails' \
  fail plant_vendor_name_in_generated_configuration
run_case 'a mixed-case vendor name fails' \
  fail plant_mixed_case_vendor_name
run_case 'a vendor name embedded in a longer identifier passes' \
  pass plant_vendor_word_as_a_substring
run_case 'a vendor name in binding Rust fails' \
  fail plant_vendor_name_in_binding_rust
run_case 'a vendor name in a Node binding declaration fails' \
  fail plant_vendor_name_in_a_node_declaration
run_case 'a vendor name in a Python binding facade fails' \
  fail plant_vendor_name_in_a_python_facade
run_case 'a vendor name in Node binding JavaScript fails' \
  fail plant_vendor_name_in_node_binding_javascript
run_case 'a vendor name in a Python binding typing stub fails' \
  fail plant_vendor_name_in_a_python_typing_stub
run_case 'a vendor name in the shared dispatch primitive fails' \
  fail plant_vendor_name_in_the_dispatch_primitive
run_case 'a vendor name in the shared HTTP primitive fails' \
  fail plant_vendor_name_in_the_http_primitive
run_case 'a named platform root that no longer exists fails' \
  fail remove_a_named_platform_root
run_case 'a tree with no platform Rust left to search fails' \
  fail empty_every_platform_source
run_case 'a vendor name in installed binding dependencies passes' \
  pass plant_vendor_name_in_installed_dependencies
run_case 'a named binding root that no longer exists fails' \
  fail remove_a_named_binding_root
run_case 'a tree with no binding source left to search fails' \
  fail empty_every_binding_source
run_case 'a named source root that no longer exists fails' \
  fail remove_a_named_source_root
run_case 'a tree with no runtime Rust left to search fails' \
  fail empty_every_source_root
run_case 'a tree with no published configuration left to search fails' \
  fail empty_the_published_configuration

if [[ "$failures" -ne 0 ]]; then
  printf '%s vendor-neutrality gate case(s) failed.\n' "$failures" >&2
  exit 1
fi

printf 'The Notifications vendor-neutrality gate reports every planted violation.\n'
