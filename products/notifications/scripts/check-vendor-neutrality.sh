#!/usr/bin/env bash
set -euo pipefail

# Notifications’ runtime, its client and that client's Node.js and Python
# bindings, the shared platform primitives it dispatches and calls providers
# through, its generated configuration and OpenAPI document, and its routes
# stay free of any provider vendor name. A vendor package is
# example adopter material under products/notifications/examples/providers/,
# proven against MockHttpUpstream: it never becomes a Rust type, a config
# schema enum member, or a route.
#
# Unlike a neutrality gate that exempts test-only code, no module, doc
# comment, or test file is exempt here: a vendor name is not allowed even to
# name a test fixture, so every .rs file under the swept crates is read
# whole, with no comment or literal cut out of it first.
#
# grep -E rather than ripgrep: the hosted runner this gates is not
# guaranteed to carry ripgrep, and an absent search command exits 127, which
# a construct that only distinguishes match from no match reads as "found
# nothing". See products/evidence/scripts/check-source-neutrality.sh, the
# sibling gate that first documented this. Every root this gate names is
# checked to exist, and every grep status above 1 is a failure, because a
# gate that cannot fail is not a gate.

CDPATH=''
repository_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../../.." && pwd)

swept_crate_roots=(
  "$repository_root/crates/registry-notifications"
  "$repository_root/crates/registry-notifications-core"
  "$repository_root/crates/registry-notifications-client"
  "$repository_root/crates/registry-notificationsctl"
)

# The bindings carry hand-written JavaScript, TypeScript declarations, and
# Python facades beside their Rust, and a caller reads those first, so every
# language source file in them is swept. Installed dependencies and build
# outputs are not the bindings' own source and are pruned.
swept_binding_roots=(
  "$repository_root/crates/registry-notifications-client-node"
  "$repository_root/crates/registry-notifications-client-py"
)

# The shared platform primitives Notifications queues work and reaches providers
# through. A vendor name there would reach Notifications, and every other product
# that links them, without appearing in a Notifications crate at all.
swept_platform_roots=(
  "$repository_root/crates/registry-platform-dispatch"
  "$repository_root/crates/registry-platform-httputil"
)

published_roots=(
  "$repository_root/products/notifications/generated"
)

fail() {
  printf '%s\n' "$1" >&2
  exit 1
}

for named_root in "${swept_crate_roots[@]}" "${swept_binding_roots[@]}" \
  "${swept_platform_roots[@]}" "${published_roots[@]}"; do
  [[ -d "$named_root" ]] ||
    fail "This gate sweeps $named_root, which no longer exists: update the list it appears in."
done

sources=()
while IFS= read -r source_file; do
  sources+=("$source_file")
done < <(find "${swept_crate_roots[@]}" -type f -name '*.rs' | sort)

if [[ "${#sources[@]}" -eq 0 ]]; then
  fail 'The vendor-neutrality sweep found no Notifications runtime Rust to search.'
fi

binding_sources=()
while IFS= read -r binding_file; do
  binding_sources+=("$binding_file")
done < <(
  find "${swept_binding_roots[@]}" \
    \( -name node_modules -o -name target -o -name __pycache__ \) -prune -o \
    -type f \( -name '*.rs' -o -name '*.js' -o -name '*.mjs' -o -name '*.cjs' \
    -o -name '*.ts' -o -name '*.py' -o -name '*.pyi' \) -print | sort
)

if [[ "${#binding_sources[@]}" -eq 0 ]]; then
  fail 'The vendor-neutrality sweep found no Notifications client binding source to search.'
fi

platform_sources=()
while IFS= read -r platform_file; do
  platform_sources+=("$platform_file")
done < <(find "${swept_platform_roots[@]}" -type f -name '*.rs' | sort)

if [[ "${#platform_sources[@]}" -eq 0 ]]; then
  fail 'The vendor-neutrality sweep found no shared platform Rust to search.'
fi

published_files=()
while IFS= read -r published_file; do
  published_files+=("$published_file")
done < <(find "${published_roots[@]}" -type f | sort)

if [[ "${#published_files[@]}" -eq 0 ]]; then
  fail 'The vendor-neutrality sweep found no Notifications generated configuration to search.'
fi

# Case-insensitive and word-bounded: a boundary is the start or end of the
# text, or any non-alphanumeric byte, so "africa's talking" and
# "bandwidth.com" still bound correctly on their internal punctuation.
vendor_pattern='(^|[^[:alnum:]])(twilio|vonage|nexmo|sendgrid|mailgun|plivo|messagebird|infobip|africastalking|africa'\''s[[:space:]]talking|sinch|bandwidth\.com|amazon[[:space:]]ses|aws[[:space:]]sns|postmark|sparkpost|mailjet|brevo|sendinblue)([^[:alnum:]]|$)'

# grep reports 0 for a match, 1 for none, and above 1 for its own failure.
# The third outcome is a broken check rather than a clean tree, so it fails
# here. /dev/null keeps the file name on every reported line, whatever the
# list size.
sweep() {
  local message=$1
  shift
  local status=0 matches
  matches=$(grep -n -i -E -e "$vendor_pattern" /dev/null "$@") || status=$?
  case "$status" in
  0)
    printf '%s\n' "$matches" >&2
    fail "$message"
    ;;
  1) ;;
  *)
    fail "A vendor-neutrality sweep failed with status $status."
    ;;
  esac
}

sweep \
  'Notifications runtime Rust contains a provider vendor name. Vendor packages belong only under products/notifications/examples/providers/.' \
  "${sources[@]}"

sweep \
  'Notifications client binding source contains a provider vendor name. Vendor packages belong only under products/notifications/examples/providers/.' \
  "${binding_sources[@]}"

sweep \
  'A shared platform primitive Notifications dispatches through contains a provider vendor name.' \
  "${platform_sources[@]}"

sweep \
  'Notifications generated configuration or OpenAPI contains a provider vendor name.' \
  "${published_files[@]}"

printf 'Notifications vendor neutrality checks passed.\n'
