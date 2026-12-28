#!/usr/bin/env bash
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
python3 "$script_dir/validate_product.py"
python3 "$script_dir/check_source_neutrality.py"
python3 "$script_dir/check_postgres_session_isolation.py"
"$script_dir/check-generated.sh"
"$script_dir/check-tool-schemas.sh"
# CI sets this when its Rust test job for both packages runs in the same
# selection, because that job runs these targets.
if [[ "${BREG_CONTRACT_TARGETS_RUN_SEPARATELY:-false}" != true ]]; then
  # The packages and features match the generators above, so the tests reuse their build.
  cargo test --locked -p registry-breg -p registry-bregctl \
    --features registry-breg/runtime,registry-breg/tooling,registry-breg/schema,registry-bregctl/schema \
    --test native_source_conventions --test refactor_contract --test access_log \
    --test membership_authoring --test problem_code_catalogues \
    --test explain_contract --test refactor_cli_contract
fi
python3 -m unittest \
  "$script_dir/test_validate_product.py" \
  "$script_dir/test_check_source_neutrality.py" \
  "$script_dir/test_check_postgres_session_isolation.py" \
  "$script_dir/test_postgres_runner.py" \
  "$script_dir/test_generated_gates.py" \
  "$script_dir/test_convert_display.py" \
  "$script_dir/test_reserve_port.py" \
  "$script_dir/test_quickstart.py" \
  "$script_dir/../examples/webhook-receiver/test_receiver.py"
python3 "$script_dir/../examples/external-views/test_source.py"
python3 "$script_dir/../loadtest/external-views/test_scale.py"
python3 "$script_dir/../loadtest/external-views/test_runners.py"
python3 -m unittest discover -s "$script_dir/../acceptance/reviewed-evidence-journey/tests"
python3 -m unittest discover -s "$script_dir/../examples/payment-fee-issuance/tests"

echo "Base Registry Engine product contracts passed"
