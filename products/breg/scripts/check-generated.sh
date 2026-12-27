#!/usr/bin/env bash
set -euo pipefail

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
repository_root=$(cd -- "$script_dir/../../.." && pwd)
. "$repository_root/scripts/cargo-runtime-library-path.sh"
authoring_baseline="$repository_root/products/breg/generated/authoring"
runtime_baseline="$repository_root/products/breg/generated/runtime"
redocly_bin="$repository_root/docs/site/node_modules/.bin/redocly"
redocly_config="$repository_root/products/breg/redocly.yaml"
temporary_root=""

cleanup() {
  case "$temporary_root" in
    "$repository_root"/.breg-generated.*)
      if [[ -d "$temporary_root" && ! -L "$temporary_root" ]]; then
        rm -rf -- "$temporary_root"
      fi
      ;;
    "") ;;
    *)
      printf '%s\n' 'generated-artifact temporary directory did not match its validated location' >&2
      return 1
      ;;
  esac
}
trap cleanup EXIT HUP INT TERM

temporary_root=$(mktemp -d "$repository_root/.breg-generated.XXXXXX")
export CARGO_INCREMENTAL=0
export CARGO_PROFILE_DEV_DEBUG=0
export CARGO_PROFILE_TEST_DEBUG=0

authoring_candidate="$temporary_root/authoring"
runtime_candidate="$temporary_root/runtime"
mkdir "$authoring_candidate"
mkdir "$runtime_candidate"
# One build serves every generator. check-tool-schemas.sh and check-contracts.sh
# name the same packages and features, so they reuse it.
registry_cargo_build "$repository_root" --manifest-path "$repository_root/Cargo.toml" --locked \
  -p registry-breg -p registry-bregctl \
  --features registry-breg/runtime,registry-breg/tooling,registry-breg/schema,registry-bregctl/schema \
  --example authoring-schema --example runtime-schema --example example-artifacts \
  --example proposal-event-schema --example statistical-release-event-schema \
  --example hook-envelope-schema
generators=$(cd -- "${CARGO_TARGET_DIR:-$repository_root/target}/debug/examples" && pwd)
(
  cd "$temporary_root"
  "$generators/authoring-schema" --output "$authoring_candidate"
  "$generators/runtime-schema" --output "$runtime_candidate"
  "$generators/example-artifacts" --output "$temporary_root/facility"
  "$generators/example-artifacts" --output "$temporary_root/minimal" --project minimal
  "$generators/proposal-event-schema" --output "$temporary_root/proposal-lifecycle.schema.json"
  "$generators/statistical-release-event-schema" --output "$temporary_root/statistical-release.schema.json"
  "$generators/hook-envelope-schema" --output "$temporary_root/hook-envelope.schema.json"
)

if ! diff -ru "$authoring_baseline" "$authoring_candidate"; then
  printf '%s\n' 'Base Registry Engine authoring schema differs from the committed artifact.' >&2
  printf '%s\n' 'Regenerate it, then review the complete diff:' >&2
  printf '%s\n' '  cargo run -p registry-breg --features schema --example authoring-schema -- --output products/breg/generated/authoring' >&2
  exit 1
fi

if ! diff -ru "$runtime_baseline" "$runtime_candidate"; then
  printf '%s\n' 'Base Registry Engine runtime schema differs from the committed artifact.' >&2
  printf '%s\n' 'Regenerate it, then review the complete diff:' >&2
  printf '%s\n' '  cargo run -p registry-breg --features runtime,schema --example runtime-schema -- --output products/breg/generated/runtime' >&2
  exit 1
fi

if ! cmp "$repository_root/products/breg/generated/event-schemas/proposal-lifecycle.schema.json" \
  "$temporary_root/proposal-lifecycle.schema.json"; then
  printf '%s\n' 'Base Registry Engine Proposal event schema differs from the canonical packaged bytes.' >&2
  exit 1
fi

if ! cmp "$repository_root/products/breg/generated/event-schemas/statistical-release.schema.json" \
  "$temporary_root/statistical-release.schema.json"; then
  printf '%s\n' 'Base Registry Engine statistical release event schema differs from the canonical packaged bytes.' >&2
  printf '%s\n' 'Regenerate it, then review the complete diff:' >&2
  printf '%s\n' '  cargo run -p registry-breg --example statistical-release-event-schema -- --output products/breg/generated/event-schemas/statistical-release.schema.json' >&2
  exit 1
fi

if ! cmp "$repository_root/products/breg/generated/event-schemas/hook-envelope.schema.json" \
  "$temporary_root/hook-envelope.schema.json"; then
  printf '%s\n' 'Base Registry Engine hook envelope schema differs from the committed artifact.' >&2
  printf '%s\n' 'Regenerate it, then review the complete diff:' >&2
  printf '%s\n' '  cargo run -p registry-breg --features schema --example hook-envelope-schema -- --output products/breg/generated/event-schemas/hook-envelope.schema.json' >&2
  exit 1
fi

python3 "$script_dir/compare-generated-tree.py" \
  "$repository_root/products/breg/generated/facility" "$temporary_root/facility"
python3 "$script_dir/compare-generated-tree.py" \
  "$repository_root/products/breg/generated/minimal" "$temporary_root/minimal"

if [[ ! -f "$redocly_config" ]]; then
  printf '%s\n' 'Base Registry Engine Redocly configuration is missing at products/breg/redocly.yaml.' >&2
  exit 1
fi

if [[ ! -f "$redocly_bin" || ! -x "$redocly_bin" ]]; then
  printf '%s\n' 'Base Registry Engine OpenAPI lint requires the pinned Redocly CLI at docs/site/node_modules/.bin/redocly.' >&2
  printf '%s\n' 'Install the docs/site lockfile locally, then re-run:' >&2
  printf '%s\n' '  npm --prefix docs/site ci --ignore-scripts' >&2
  exit 1
fi

REDOCLY_TELEMETRY=off REDOCLY_SUPPRESS_UPDATE_NOTICE=true \
  "$redocly_bin" lint \
  --lint-config error \
  --config "$redocly_config" \
  "$temporary_root/facility/generated/openapi.json" \
  "$temporary_root/minimal/generated/openapi.json"
