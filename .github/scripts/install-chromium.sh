#!/usr/bin/env bash
set -euo pipefail

# Playwright runs apt-get through sudo, which drops APT_CONFIG. Limit the
# hosted runner to its Ubuntu archive during this step and keep other indexes.
sources=/etc/apt/sources.list.d/ubuntu.sources
if [[ ! -s "$sources" ]]; then
  printf 'Missing Ubuntu package sources at %s\n' "$sources" >&2
  exit 1
fi
config="$(sudo mktemp /etc/apt/apt.conf.d/99playwright-XXXXXXXX)"
trap 'sudo rm -- "$config"' EXIT
sudo tee "$config" >/dev/null <<EOF
Dir::Etc::sourcelist "$sources";
Dir::Etc::sourceparts "-";
APT::Update::Error-Mode "any";
APT::Get::List-Cleanup "false";
EOF

node "$GITHUB_WORKSPACE/clients/typescript/node_modules/playwright-core/cli.js" install --with-deps chromium
