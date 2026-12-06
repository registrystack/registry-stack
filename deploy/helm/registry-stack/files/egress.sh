#!/usr/bin/env bash
set -euo pipefail
umask 077

destination=${REGISTRY_FUNCTIONS_PRIVATE_DESTINATION:-}
config=$(mktemp /tmp/functions-squid.XXXXXXXX)
cat /run/reference/egress.conf >"$config"
if [[ -n "$destination" ]]; then
  # Admit one exact hostname, pinned private IPv4 address and HTTP(S) port.
  # The hostname pin also prevents a mixed DNS answer from widening this rule.
  label='[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?'
  name="($label\.)+$label"
  octet='(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])'
  private="(10\.$octet|172\.(1[6-9]|2[0-9]|3[01])|192\.168)\.$octet\.$octet"
  if [[ ! "$destination" =~ ^$name\ $private\ (80|443)$ ]]; then
    printf 'Set REGISTRY_FUNCTIONS_PRIVATE_DESTINATION to a DNS name, private IPv4 address and port 80 or 443.\n' >&2
    exit 1
  fi
  read -r host address port <<<"$destination"
  hosts=$(mktemp /tmp/functions-hosts.XXXXXXXX)
  # Keep the container's own hosts and add the operator's pin.
  cat /etc/hosts >"$hosts"
  printf '%s %s\n' "$address" "$host" >>"$hosts"
  {
    printf '\nhosts_file %s\n' "$hosts"
    printf 'acl approved_name dstdomain -n %s\n' "$host"
    printf 'acl approved_address dst %s/32\n' "$address"
    printf 'acl approved_port port %s\n' "$port"
    printf 'http_access allow approved_name approved_address approved_port\n'
  } >>"$config"
fi
printf '\nhttp_access deny private_dst\nhttp_access allow function_host\nhttp_access deny all\n' >>"$config"
exec /usr/sbin/squid -N -f "$config"
