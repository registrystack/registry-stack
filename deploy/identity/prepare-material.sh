#!/usr/bin/env bash
set -euo pipefail

if [[ "$#" -ne 3 ]]; then
	printf 'usage: %s GENERATED_DIR POSTGRES_CA_PEM ABSENT_OUTPUT_DIR\n' "$0" >&2
	exit 2
fi

generated_dir="$1"
postgres_ca="$2"
output_dir="$3"
kit_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Deployment names. The defaults are the kit's test identity. The issuer and
# the required environment come from identity-receipt.json.
export IDENTITY_NAMESPACE="${IDENTITY_NAMESPACE:-registry-identity-qualification}"
export IDENTITY_CREDENTIALS_SECRET="${IDENTITY_CREDENTIALS_SECRET:-registry-identity-fixture-credentials}"
export POSTGRES_NAMESPACE="${POSTGRES_NAMESPACE:-directory}"
export POSTGRES_HOST="${POSTGRES_HOST:-registry-postgres.$POSTGRES_NAMESPACE.svc.cluster.local}"
namespace="$IDENTITY_NAMESPACE"

dns_label='^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$'
dns_name='^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?(\.[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?)*$'
for name in IDENTITY_NAMESPACE POSTGRES_NAMESPACE; do
	if [[ ! "${!name}" =~ $dns_label ]]; then
		printf '%s must be a Kubernetes namespace name\n' "$name" >&2
		exit 1
	fi
done
for name in IDENTITY_CREDENTIALS_SECRET POSTGRES_HOST; do
	if [[ ! "${!name}" =~ $dns_name ]]; then
		printf '%s must be a lowercase DNS name\n' "$name" >&2
		exit 1
	fi
done

if [[ ! -f "$generated_dir/identity-receipt.json" ]]; then
	printf 'generated directory is incomplete: identity-receipt.json is absent\n' >&2
	exit 1
fi
# App Kit projects run augment-app-kit-resources.mjs first and use its output.
# Every other project uses the generated resources unchanged.
if [[ -f "$generated_dir/resources/resources.app-kit.yaml" ]]; then
	resources_file="$generated_dir/resources/resources.app-kit.yaml"
elif [[ -f "$generated_dir/resources/resources.yaml" ]]; then
	resources_file="$generated_dir/resources/resources.yaml"
else
	printf 'generated directory is incomplete: resources/resources.yaml is absent\n' >&2
	exit 1
fi
front_gateway="$generated_dir/front-gateway/envoy.yaml"
if [[ ! -f "$front_gateway" ]]; then
	printf 'generated directory is incomplete: front-gateway/envoy.yaml is absent\n' >&2
	exit 1
fi
if [[ ! -f "$postgres_ca" ]]; then
	printf 'PostgreSQL CA file is absent\n' >&2
	exit 1
fi
if [[ -e "$output_dir" ]]; then
	printf 'output directory already exists\n' >&2
	exit 1
fi
if [[ ! -d "$(dirname "$output_dir")" ]]; then
	printf 'parent of the output directory does not exist\n' >&2
	exit 1
fi

# The schema Job mounts one machine-client agent document. The generator names
# it after an identifier derived from the issuer and client, so copy it under
# the fixed key `agent.yaml` that the Job expects. A deployment without
# machine clients needs neither the agent Secrets nor the Job.
shopt -s nullglob
agent_files=("$generated_dir"/registry-schema/agents/*.yaml)
shopt -u nullglob
if [[ "${#agent_files[@]}" -gt 1 ]]; then
	printf 'expected at most one agent document in registry-schema/agents, found %s\n' "${#agent_files[@]}" >&2
	exit 1
fi

if command -v k3s >/dev/null 2>&1; then
	kubectl_command=(sudo -n k3s kubectl)
else
	kubectl_command=(kubectl)
fi
command -v "${kubectl_command[0]}" >/dev/null 2>&1 || {
	printf 'kubectl or k3s is required\n' >&2
	exit 1
}
command -v node >/dev/null 2>&1 || {
	printf 'node is required\n' >&2
	exit 1
}

# Write into a private temporary folder beside the target and move it into
# place only when every manifest was written. A failed run leaves the target
# absent, so the command can be run again.
staging="$(mktemp -d "$output_dir.partial.XXXXXX")"
report_partial() {
	local status=$?
	if [[ "$status" -ne 0 ]]; then
		printf 'failed. Partial output remains in %s. Delete it, because it may contain secrets.\n' "$staging" >&2
	fi
}
trap report_partial EXIT

# Renders helm/values.deployment.yaml and manifests/ from the receipt.
node "$kit_dir/render-deployment.mjs" \
	"$generated_dir/identity-receipt.json" "$kit_dir" "$staging" "${#agent_files[@]}" "$front_gateway"
"${kubectl_command[@]}" create configmap registry-identity-material \
	--namespace "$namespace" \
	--from-file="resources=$resources_file" \
	--from-file="postgres-ca.pem=$postgres_ca" \
	--dry-run=client -o yaml >"$staging/material.yaml"
# The issuer front gateway runs the generated file unedited.
"${kubectl_command[@]}" create configmap thunderid-front-gateway \
	--namespace "$namespace" \
	--from-file="envoy.yaml=$front_gateway" \
	--dry-run=client -o yaml >"$staging/front-gateway-config.yaml"
"${kubectl_command[@]}" create configmap registry-identity-postgres-ca \
	--namespace "$namespace" \
	--from-file="postgres-ca.pem=$postgres_ca" \
	--dry-run=client -o yaml >"$staging/postgres-ca.yaml"
if [[ "${#agent_files[@]}" -eq 1 ]]; then
	"${kubectl_command[@]}" create secret generic registry-identity-agent-type \
		--namespace "$namespace" \
		--from-file="$generated_dir/registry-schema/agent-type.yaml" \
		--dry-run=client -o yaml >"$staging/agent-type.yaml"
	"${kubectl_command[@]}" create secret generic registry-identity-agents \
		--namespace "$namespace" \
		--from-file="agent.yaml=${agent_files[0]}" \
		--dry-run=client -o yaml >"$staging/agents.yaml"
fi
chmod 0600 "$staging"/*.yaml "$staging"/manifests/*.yaml "$staging"/helm/*.yaml
mv "$staging" "$output_dir"
trap - EXIT

printf 'Prepared generated identity material in %s from %s.\n' "$output_dir" "${resources_file##*/}"
if [[ "${#agent_files[@]}" -eq 0 ]]; then
	printf 'The deployment has no machine client, so there are no agent Secrets and no schema Job.\n'
fi
