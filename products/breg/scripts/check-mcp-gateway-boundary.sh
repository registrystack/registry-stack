#!/usr/bin/env bash
set -euo pipefail

# The BReg binding of `registry-mcp` reaches the Base Registry Engine only as a citizen's delegated
# agent. Every outbound call carries a token exchanged for the verified inbound
# token, and the tools it serves read, draft, and edit that citizen's own change
# request and nothing else.
#
# `crates/registry-breg-mcp/clippy.toml` is what holds that, by disallowing the
# client methods that would present another credential or reach an operation no
# tool offers. Clippy matches the path the compiler resolved, so an aliased
# import, a type alias, and a re-export all arrive at the lint as the one real
# name.
#
# Ordinary clippy runs already apply that file, because clippy finds it from the
# package directory. This gate exists for the two things an ordinary run does not
# do:
#
#   * an entry that stops resolving is reported as a warning that `-D warnings`
#     does not deny, so a renamed or misspelt path would go quiet with every
#     build still green. Here it fails.
#   * the lint is only worth its reputation while it still catches the shapes it
#     was written for. The probes below compile source holding each of them
#     against the real client and require the verdict, and they require that a
#     read the gateway does make is still allowed.

CDPATH=''
repository_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../../.." && pwd)
crate_directory="$repository_root/crates/registry-breg-mcp"
configuration="$crate_directory/clippy.toml"

if [[ ! -f "$configuration" ]]; then
  printf 'The lint configuration is missing: %s\n' "$configuration" >&2
  exit 1
fi

scratch_root=${TMPDIR:-/tmp}
workspace=$(mktemp -d "$scratch_root/registry-breg-mcp-boundary.XXXXXX")
cleanup() {
  local status=$?
  if [[ "$status" -eq 0 ]]; then
    python3 - "$workspace" "$scratch_root" <<'PY'
import shutil
import sys
from pathlib import Path

workspace = Path(sys.argv[1]).resolve()
scratch_root = Path(sys.argv[2]).resolve()
if (
    workspace.parent != scratch_root
    or not workspace.name.startswith("registry-breg-mcp-boundary.")
):
    raise SystemExit(f"refusing to clean unexpected boundary scratch path: {workspace}")
shutil.rmtree(workspace)
PY
  else
    printf 'Boundary probe scratch retained at %s\n' "$workspace" >&2
  fi
  return "$status"
}
trap cleanup EXIT

printf 'Linting registry-breg-mcp against %s\n' "${configuration#"$repository_root"/}"

lint_output="$workspace/clippy.log"
lint_status=0
(
  cd -- "$repository_root"
  cargo clippy \
    --locked \
    --package registry-breg-mcp \
    --all-targets \
    --all-features \
    -- -D warnings
) >"$lint_output" 2>&1 || lint_status=$?

if [[ "$lint_status" -ne 0 ]]; then
  cat -- "$lint_output" >&2
  printf 'registry-breg-mcp does not satisfy its outbound boundary lints.\n' >&2
  exit 1
fi

# An entry clippy cannot resolve refuses nothing. It says so, once, as a warning
# that survives `-D warnings`, which is precisely the shape of a check that has
# quietly stopped checking.
unresolved_status=0
unresolved=$(grep -E 'does not refer to' -- "$lint_output") || unresolved_status=$?
case "$unresolved_status" in
0)
  printf 'These lint entries resolve to nothing, so they refuse nothing:\n%s\n' \
    "$unresolved" >&2
  exit 1
  ;;
1) ;;
*)
  printf 'The search for unresolved lint entries failed with status %s.\n' \
    "$unresolved_status" >&2
  exit 1
  ;;
esac

# The probes compile against the real `registry-breg-client`. Clippy emits only
# metadata for a dependency, so this build is what puts a linkable client where
# the probes can find it.
(
  cd -- "$repository_root"
  cargo build --locked --package registry-breg-mcp
) >>"$lint_output" 2>&1 || {
  cat -- "$lint_output" >&2
  printf 'registry-breg-mcp does not build, so the probes cannot run.\n' >&2
  exit 1
}

cargo_target_dir="${CARGO_TARGET_DIR:-$repository_root/target}"
if [[ "$cargo_target_dir" != /* ]]; then
  cargo_target_dir="$repository_root/$cargo_target_dir"
fi
dependencies="$cargo_target_dir/debug/deps"
client_library=''
for candidate in "$dependencies"/libregistry_breg_client-*.rlib; do
  [[ -f "$candidate" ]] || continue
  if [[ -z "$client_library" || "$candidate" -nt "$client_library" ]]; then
    client_library="$candidate"
  fi
done

if [[ -z "$client_library" ]]; then
  printf 'No compiled registry-breg-client was found under the cargo target directory debug/deps, so the probes cannot run.\n' >&2
  exit 1
fi

# The platform HTTP library is where the outbound client builder lives, and the
# gateway depends on it directly, so the probes reach it by its own name too.
platform_library=''
for candidate in "$dependencies"/libregistry_platform_httputil-*.rlib; do
  [[ -f "$candidate" ]] || continue
  if [[ -z "$platform_library" || "$candidate" -nt "$platform_library" ]]; then
    platform_library="$candidate"
  fi
done

if [[ -z "$platform_library" ]]; then
  printf 'No compiled registry-platform-httputil was found under the cargo target directory debug/deps, so the probes cannot run.\n' >&2
  exit 1
fi

# The fixed authorization factory is defined by the shared edge. The probe
# references the constructor itself, so it does not couple a token-provider
# value from one dependency artifact to an edge built against another.
edge_library=''
for candidate in "$dependencies"/libregistry_mcp_edge-*.rlib; do
  [[ -f "$candidate" ]] || continue
  if [[ -z "$edge_library" || "$candidate" -nt "$edge_library" ]]; then
    edge_library="$candidate"
  fi
done

if [[ -z "$edge_library" ]]; then
  printf 'No compiled registry-mcp-edge was found under the cargo target directory debug/deps, so the probes cannot run.\n' >&2
  exit 1
fi

# Each probe is one file put through `clippy-driver` directly against a copy of
# the crate's own configuration, so what is proved here is that configuration and
# not a restatement of it.
probe="$workspace/probe"
mkdir -p -- "$probe"
cp -- "$configuration" "$probe/clippy.toml"

driver=${CLIPPY_DRIVER_BIN:-$(cd -- "$repository_root" && rustup which clippy-driver)}
if [[ ! -x "$driver" ]]; then
  printf 'CLIPPY_DRIVER_BIN is not executable: %s\n' "$driver" >&2
  exit 2
fi

# Each probe is compiled alone, so a verdict below belongs to exactly one shape
# rather than to whichever line of a larger file happened to produce it.
lint_probe() {
  local name="$1"
  local log="$workspace/$name.log"
  CLIPPY_CONF_DIR="$probe" "$driver" \
    --edition 2021 \
    --crate-type lib \
    --emit=metadata \
    --out-dir "$probe" \
    -L "dependency=$dependencies" \
    --extern "registry_breg_client=$client_library" \
    --extern "registry_mcp_edge=$edge_library" \
    --extern "registry_platform_httputil=$platform_library" \
    "$probe/$name.rs" >"$log" 2>&1 || true
  local compiled=0
  grep -E '^error' -- "$log" >/dev/null || compiled=$?
  case "$compiled" in
  0)
    printf 'The %s probe does not compile, so its verdicts prove nothing.\n' \
      "$name" >&2
    cat -- "$log" >&2
    exit 1
    ;;
  1) ;;
  *)
    printf 'The search of the %s probe for compile errors failed with status %s.\n' \
      "$name" "$compiled" >&2
    exit 1
    ;;
  esac
}

# A lifecycle action reached through an aliased import. No tool runs one, so a
# change that did would carry the registry past the citizen's draft.
cat >"$probe/lifecycle.rs" <<'RUST'
use registry_breg_client::BaseRegistryClient as Registry;
pub async fn act(registry: &Registry, attempt: &registry_breg_client::BRegPreparedProposal) -> bool {
    registry.execute_proposal(attempt).await.is_ok()
}
RUST

lint_probe lifecycle

cat >"$probe/direct.rs" <<'RUST'
use registry_breg_client::BaseRegistryClient as Registry;
pub async fn create(registry: &Registry, binding: &registry_breg_client::BRegCreateBinding,
    request: &registry_breg_client::BRegCreateRequest, key: &registry_breg_client::BRegIdempotencyKey) -> bool {
    registry.create_record(binding, request, key, registry_breg_client::BRegRecordFormat::Json).await.is_ok()
}
RUST
lint_probe direct

# A credential swapped in through a type alias, and one built from text through
# the client's re-export of the platform token types. Either would let a string
# the gateway did not obtain by exchange reach the registry.
cat >"$probe/credential.rs" <<'RUST'
type Registry = registry_breg_client::BaseRegistryClient;

pub fn swap(registry: &Registry, token: registry_breg_client::BearerToken) -> Registry {
    registry.with_bearer_token(token)
}

pub fn fixed() -> bool {
    registry_breg_client::StaticToken::new("forwarded-inbound-token").is_ok()
}

pub fn built() -> bool {
    registry_breg_client::BearerToken::new("forwarded-inbound-token").is_ok()
}
RUST

lint_probe credential

# A token provider handed to the client configuration directly. The BReg
# provider has one reviewed wrapper that accepts only the edge's opaque
# per-call authorization, so any other call would let an unrelated provider
# reach the registry.
cat >"$probe/provider.rs" <<'RUST'
use std::sync::Arc;

type Config = registry_breg_client::BaseRegistryClientConfig;

pub fn provide(
    config: Config,
    provider: Arc<dyn registry_breg_client::TokenProvider>,
) -> Config {
    config.with_token_provider(provider)
}
RUST

lint_probe provider

# A fixed provider authorization would let BReg use a service credential that
# is not derived from the verified citizen. Merely taking the constructor as a
# function item proves the lint resolves without creating an artifact-sensitive
# token-provider value.
cat >"$probe/fixed_factory.rs" <<'RUST'
pub fn constructor_is_reachable() {
    let _constructor = registry_mcp_edge::FixedAuthorizationFactory::new;
}
RUST

lint_probe fixed_factory

# A bearer header written out of a token, and an HTTP client built beside the
# registry client. Either would let a request reach the registry without going
# through the client the exchange configured.
cat >"$probe/transport.rs" <<'RUST'
pub fn header(token: &registry_breg_client::BearerToken) -> usize {
    token.authorization_header_value().len()
}

pub fn client(options: registry_platform_httputil::client::OutboundOptions<'_>) -> bool {
    registry_platform_httputil::client::build_client(options).is_ok()
}
RUST

lint_probe transport

# Each write surface no tool offers, through an aliased import: tombstone,
# batch, governed action, attachments, ingestion, and statistical releases.
cat >"$probe/tombstone.rs" <<'RUST'
use registry_breg_client::BaseRegistryClient as Registry;

pub async fn tombstone(
    registry: &Registry,
    operation: &registry_breg_client::BRegTombstoneBinding,
    record: registry_breg_client::Uuid,
    etag: &registry_breg_client::BRegEtag,
    key: &registry_breg_client::BRegIdempotencyKey,
    format: registry_breg_client::BRegRecordFormat,
) -> bool {
    registry
        .tombstone_record(operation, record, etag, key, format)
        .await
        .is_ok()
}
RUST

lint_probe tombstone

cat >"$probe/batch.rs" <<'RUST'
use registry_breg_client::BaseRegistryClient as Registry;

pub async fn batch(
    registry: &Registry,
    operation: &registry_breg_client::BRegBatchBinding,
    request: &registry_breg_client::BRegBatchRequest,
    key: &registry_breg_client::BRegIdempotencyKey,
) -> bool {
    registry.batch_records(operation, request, key).await.is_ok()
}

pub async fn batch_with_access_reason(
    registry: &Registry,
    operation: &registry_breg_client::BRegBatchBinding,
    request: &registry_breg_client::BRegBatchRequest,
    key: &registry_breg_client::BRegIdempotencyKey,
    reason: &registry_breg_client::BRegAccessReason,
) -> bool {
    registry
        .batch_records_with_access_reason(operation, request, key, Some(reason))
        .await
        .is_ok()
}
RUST

lint_probe batch

cat >"$probe/invoke.rs" <<'RUST'
use registry_breg_client::BaseRegistryClient as Registry;

pub async fn conditions(
    registry: &Registry,
    action: &registry_breg_client::BRegActionBinding,
    request: &registry_breg_client::BRegActionTargetConditionsRequest,
) -> bool {
    registry
        .action_target_conditions(action, request)
        .await
        .is_ok()
}

pub async fn invoke(
    registry: &Registry,
    action: &registry_breg_client::BRegActionBinding,
    request: &registry_breg_client::BRegActionInvocationRequest,
    key: &registry_breg_client::BRegIdempotencyKey,
) -> bool {
    registry.invoke_action(action, request, key).await.is_ok()
}
RUST

lint_probe invoke

cat >"$probe/attachments.rs" <<'RUST'
use registry_breg_client::BaseRegistryClient as Registry;
pub async fn upload(registry: &Registry, proposal: &registry_breg_client::BRegProposal,
    key: &registry_breg_client::BRegIdempotencyKey) -> bool {
    registry.upload_proposal_attachment(proposal, "slot", "application/pdf", b"value", key).await.is_ok()
}
pub async fn upload_typed(registry: &Registry, proposal: &registry_breg_client::BRegProposal,
    key: &registry_breg_client::BRegIdempotencyKey) -> bool {
    registry.upload_typed_proposal_attachment(proposal, "slot", Some("type"), "application/pdf", b"value", key).await.is_ok()
}
pub async fn delete(registry: &Registry, proposal: &registry_breg_client::BRegProposal,
    key: &registry_breg_client::BRegIdempotencyKey) -> bool {
    registry.delete_proposal_attachment(proposal, "slot", key).await.is_ok()
}
RUST

lint_probe attachments

cat >"$probe/ingestion.rs" <<'RUST'
use registry_breg_client::BaseRegistryClient as Registry;

pub async fn open(
    registry: &Registry,
    route: &str,
    request: &registry_breg_client::BRegIngestionRunRequest,
) -> bool {
    registry.create_ingestion_run(route, request).await.is_ok()
}

pub async fn submit(
    registry: &Registry,
    route: &str,
    run: registry_breg_client::Uuid,
    chunk: &registry_breg_client::BRegIngestionChunk,
) -> bool {
    registry
        .submit_ingestion_chunk(route, run, chunk, "profile")
        .await
        .is_ok()
}

pub async fn cancel(registry: &Registry, route: &str, run: registry_breg_client::Uuid) -> bool {
    registry.cancel_ingestion_run(route, run, None).await.is_ok()
}

pub async fn open_with_access_reason(
    registry: &Registry,
    route: &str,
    request: &registry_breg_client::BRegIngestionRunRequest,
    reason: &registry_breg_client::BRegAccessReason,
) -> bool {
    registry
        .create_ingestion_run_with_access_reason(route, request, Some(reason))
        .await
        .is_ok()
}

pub async fn submit_with_access_reason(
    registry: &Registry,
    route: &str,
    run: registry_breg_client::Uuid,
    chunk: &registry_breg_client::BRegIngestionChunk,
    reason: &registry_breg_client::BRegAccessReason,
) -> bool {
    registry
        .submit_ingestion_chunk_with_access_reason(route, run, chunk, "profile", Some(reason))
        .await
        .is_ok()
}

pub async fn cancel_with_access_reason(
    registry: &Registry,
    route: &str,
    run: registry_breg_client::Uuid,
    reason: &registry_breg_client::BRegAccessReason,
) -> bool {
    registry
        .cancel_ingestion_run_with_access_reason(route, run, None, Some(reason))
        .await
        .is_ok()
}
RUST

lint_probe ingestion

cat >"$probe/statistics.rs" <<'RUST'
use registry_breg_client::BaseRegistryClient as Registry;

pub async fn publish(
    registry: &Registry,
    dataset: &str,
    period: &str,
    status: registry_breg_client::BRegReleaseStatus,
    key: &registry_breg_client::BRegIdempotencyKey,
) -> bool {
    registry
        .statistics_publish(dataset, period, status, "profile", key)
        .await
        .is_ok()
}

pub async fn withdraw(
    registry: &Registry,
    dataset: &str,
    period: &str,
    reason: registry_breg_client::BRegWithdrawalReason,
    key: &registry_breg_client::BRegIdempotencyKey,
) -> bool {
    registry
        .statistics_withdraw(dataset, period, 1, reason, "profile", key)
        .await
        .is_ok()
}
RUST

lint_probe statistics

# The read the gateway makes, through the same alias shapes. A lint that refused
# it would be argued down to nothing well before it ever caught anybody.
cat >"$probe/read.rs" <<'RUST'
use registry_breg_client::BaseRegistryClient as Registry;

pub async fn read(registry: &Registry, route: &str, identifier: &str) -> bool {
    let options = registry_breg_client::BRegRecordOptions::default();
    registry.get_record(route, identifier, &options).await.is_ok()
}
RUST

lint_probe read

# Each entry is a verdict, the probe it belongs to, the shape it is about, and
# the text clippy writes when it reaches that verdict. The backticks are clippy's
# own, quoting the name it refuses, and every one is single-quoted and literal.
# shellcheck disable=SC2016
verdicts=(
  'refuses|direct|direct Record creation|disallowed method `registry_breg_client::BaseRegistryClient::create_record`'
  'refuses|lifecycle|a lifecycle action through an aliased import|disallowed method `registry_breg_client::BaseRegistryClient::execute_proposal`'
  'refuses|credential|a bearer token swapped in through a type alias|disallowed method `registry_breg_client::BaseRegistryClient::with_bearer_token`'
  'refuses|credential|a static token built through a re-export|disallowed method `registry_platform_httputil::client::StaticToken::new`'
  'refuses|credential|a bearer token built through a re-export|disallowed method `registry_platform_httputil::client::BearerToken::new`'
  'refuses|provider|a token provider handed to the client configuration|disallowed method `registry_breg_client::BaseRegistryClientConfig::with_token_provider`'
  'refuses|fixed_factory|a fixed provider authorization for BReg|disallowed method `registry_mcp_edge::FixedAuthorizationFactory::new`'
  'refuses|transport|a bearer header written out of a token|disallowed method `registry_platform_httputil::client::BearerToken::authorization_header_value`'
  'refuses|transport|an HTTP client built beside the registry client|disallowed method `registry_platform_httputil::client::build_client`'
  'refuses|tombstone|a tombstone through an aliased import|disallowed method `registry_breg_client::BaseRegistryClient::tombstone_record`'
  'refuses|batch|a batch write through an aliased import|disallowed method `registry_breg_client::BaseRegistryClient::batch_records`'
  'refuses|batch|a batch write through an aliased import with an access reason|disallowed method `registry_breg_client::BaseRegistryClient::batch_records_with_access_reason`'
  'refuses|invoke|a governed action target-condition read|disallowed method `registry_breg_client::BaseRegistryClient::action_target_conditions`'
  'refuses|invoke|a governed action invocation|disallowed method `registry_breg_client::BaseRegistryClient::invoke_action`'
  'refuses|attachments|an attachment upload|disallowed method `registry_breg_client::BaseRegistryClient::upload_proposal_attachment`'
  'refuses|attachments|an attachment upload with a document type|disallowed method `registry_breg_client::BaseRegistryClient::upload_typed_proposal_attachment`'
  'refuses|attachments|an attachment removal|disallowed method `registry_breg_client::BaseRegistryClient::delete_proposal_attachment`'
  'refuses|ingestion|an ingestion run opened|disallowed method `registry_breg_client::BaseRegistryClient::create_ingestion_run`'
  'refuses|ingestion|an ingestion run opened with an access reason|disallowed method `registry_breg_client::BaseRegistryClient::create_ingestion_run_with_access_reason`'
  'refuses|ingestion|an ingestion chunk submitted|disallowed method `registry_breg_client::BaseRegistryClient::submit_ingestion_chunk`'
  'refuses|ingestion|an ingestion chunk submitted with an access reason|disallowed method `registry_breg_client::BaseRegistryClient::submit_ingestion_chunk_with_access_reason`'
  'refuses|ingestion|an ingestion run cancelled|disallowed method `registry_breg_client::BaseRegistryClient::cancel_ingestion_run`'
  'refuses|ingestion|an ingestion run cancelled with an access reason|disallowed method `registry_breg_client::BaseRegistryClient::cancel_ingestion_run_with_access_reason`'
  'refuses|statistics|a statistical release published|disallowed method `registry_breg_client::BaseRegistryClient::statistics_publish`'
  'refuses|statistics|a statistical release withdrawn|disallowed method `registry_breg_client::BaseRegistryClient::statistics_withdraw`'
  'allows|read|a record read, which is what the gateway does|disallowed method `registry_breg_client::BaseRegistryClient::get_record`'
)

printf '\n%-8s  %-11s  %s\n' 'verdict' 'probe' 'shape'
for verdict in "${verdicts[@]}"; do
  IFS='|' read -r expected name shape reported <<<"$verdict"
  log="$workspace/$name.log"
  found=0
  grep -F -- "$reported" "$log" >/dev/null || found=$?
  case "$expected:$found" in
  refuses:0 | allows:1)
    printf '%-8s  %-11s  %s\n' "$expected" "$name" "$shape"
    ;;
  refuses:1)
    printf 'The lint no longer refuses %s: the %s probe reported no "%s".\n' \
      "$shape" "$name" "$reported" >&2
    cat -- "$log" >&2
    exit 1
    ;;
  allows:0)
    printf 'The lint refuses %s, which the gateway needs.\n' "$shape" >&2
    cat -- "$log" >&2
    exit 1
    ;;
  *)
    printf 'The search of the %s probe for "%s" failed with status %s.\n' \
      "$name" "$reported" "$found" >&2
    exit 1
    ;;
  esac
done

printf '\nThe gateway boundary lints hold, and still refuse every shape probed.\n'
