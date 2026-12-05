"""Render the business registration recipe's Compose connection overlay."""

import argparse
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import socket
import subprocess
import sys


RECIPE = Path(__file__).resolve().parent
NAME = re.compile(r"[a-z](?:[a-z0-9-]{0,28}[a-z0-9])?")
CREDENTIAL = re.compile(r"secret:file/([a-z][a-z0-9._-]{0,127})")
DNS_NAME = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?[.])*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
RELAY_PORT = 15432
# Keep in step with the isolated bridge in compose.yaml. It already uses
# .2 and .3 for the HTTP proxy and the function host's namespace.
FRONT = ipaddress.ip_network("172.30.51.0/28")
BLOCKED = tuple(map(ipaddress.ip_network, (
    "0.0.0.0/8", "127.0.0.0/8", "100.100.100.200/32", "168.63.129.16/32", "169.254.0.0/16",
    "224.0.0.0/4", "240.0.0.0/4",
    "::/96", "::ffff:0:0:0/96", "64:ff9b::/96", "64:ff9b:1::/48", "2002::/16", "fd00:ec2::/32", "fe80::/10", "ff00::/8",
))) + (FRONT,)
VERSION = "id.registrystack.org/formats/platform/connections/v1alpha1"


class InvalidInput(ValueError):
    pass


def unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise InvalidInput("A document has a duplicate mapping key.")
        result[key] = value
    return result


def read_mapping(path):
    # Use the deployment gates' YAML 1.2 converter. Its JSON output retains
    # duplicate keys, which unique_pairs checks before creating each object.
    expression = '[([... | anchor] | unique), ([... | tag] | unique), .]'
    try:
        with path.open("rb") as source:
            converted = subprocess.run(
                ["yq", "-p=yaml", "-o=json", "--no-colors", expression, "-"],
                stdin=source, capture_output=True, check=False,
            )
    except OSError:
        raise InvalidInput("Cannot read the mapping. Check the file and install mikefarah yq v4.") from None
    if converted.returncode:
        raise InvalidInput("Use one valid YAML document for the connections mapping.")
    try:
        anchors, tags, document = json.loads(converted.stdout, object_pairs_hook=unique_pairs)
    except (json.JSONDecodeError, UnicodeError):
        raise InvalidInput("Use one valid YAML document for the connections mapping.") from None
    if any(anchors) or set(tags) - {"!!map", "!!str", "!!int"}:
        raise InvalidInput("Use plain YAML mapping, string and integer nodes without anchors or aliases.")
    if not isinstance(document, dict) or document.get("apiVersion") != VERSION or document.get("kind") != "PlatformConnectionsConfig":
        raise InvalidInput(f"Use apiVersion {VERSION} and kind PlatformConnectionsConfig.")
    require_fields(document, {"apiVersion", "kind", "connections"}, "mapping")
    if not isinstance(document["connections"], dict):
        raise InvalidInput("connections must be an object.")
    return document["connections"]


def require_fields(mapping, fields, path):
    if not isinstance(mapping, dict):
        raise InvalidInput(f"{path} must be an object.")
    unknown = sorted(mapping.keys() - fields)
    if unknown:
        key = unknown[0]
        location = f"{path}.{key}" if re.fullmatch(r"[a-zA-Z][a-zA-Z0-9-]{0,63}", key) else path
        raise InvalidInput(f"{location}: unknown field.")
    missing = sorted(fields - mapping.keys())
    if missing:
        raise InvalidInput(f"{path}.{missing[0]}: required field.")


def declarations(manifest):
    if not isinstance(manifest, dict) or not isinstance(manifest.get("functions"), list):
        raise InvalidInput("Use manifest.json from the exported preview bundle.")
    declared = manifest.get("connections", {})
    if not isinstance(declared, dict):
        raise InvalidInput("The preview manifest connections must be an object.")
    for name, spec in declared.items():
        if not NAME.fullmatch(name) or spec not in ({"kind": "postgres"}, {"kind": "tcp"}):
            raise InvalidInput("The preview manifest has an invalid connection declaration.")
    for function in manifest["functions"]:
        if not isinstance(function, dict) or not isinstance(function.get("connections", []), list):
            raise InvalidInput("The preview manifest has an invalid function connection list.")
        for reference in function.get("connections", []):
            name = reference.get("name") if isinstance(reference, dict) else None
            if not isinstance(name, str) or name not in declared or reference.get("kind") != declared[name]["kind"]:
                raise InvalidInput("The preview manifest has an invalid function connection reference.")
    return declared


def destination(host, path):
    if not isinstance(host, str) or "%" in host:
        raise InvalidInput(f"{path}: write an IP address or a lowercase DNS name.")
    try:
        addresses = [ipaddress.ip_address(host)]
    except ValueError:
        if not DNS_NAME.fullmatch(host) or len(host) > 253 or host.rsplit(".", 1)[-1].isdigit():
            raise InvalidInput(f"{path}: write an IP address or a lowercase DNS name.") from None
        if host == "localhost" or host.endswith(".localhost") or host == "metadata" or host.startswith("metadata."):
            raise InvalidInput(f"{path}: loopback and metadata destinations are refused.") from None
        try:
            resolved = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
            addresses = sorted({ipaddress.ip_address(item[4][0]) for item in resolved}, key=lambda ip: (ip.version, ip))
        except (OSError, ValueError):
            raise InvalidInput(f"{path}: cannot resolve the destination on this deployment machine.") from None
    if any(getattr(ip, "ipv4_mapped", None) or any(ip in network for network in BLOCKED) for ip in addresses):
        raise InvalidInput(f"{path}: resolves to a loopback, bridge, metadata or other reserved address.")
    return addresses[0]


def endpoint(host, port):
    return {"socket_address": {"address": str(host), "port_value": port}}


def relay_config(front, host, port):
    return {"static_resources": {
        "listeners": [{
            "name": "destination", "address": endpoint(front, RELAY_PORT),
            "filter_chains": [{"filters": [{
                "name": "envoy.filters.network.tcp_proxy",
                "typed_config": {
                    "@type": "type.googleapis.com/envoy.extensions.filters.network.tcp_proxy.v3.TcpProxy",
                    "stat_prefix": "destination", "cluster": "destination",
                },
            }]}],
        }],
        "clusters": [{
            "name": "destination", "type": "STATIC", "connect_timeout": "2s",
            "load_assignment": {"cluster_name": "destination", "endpoints": [
                {"lb_endpoints": [{"endpoint": {"address": endpoint(host, port)}}]},
            ]},
        }],
    }}


def envoy_image():
    result = subprocess.run(["yq", "-r", '.["x-envoy"].image', str(RECIPE / "compose.yaml")],
                            capture_output=True, check=False, text=True)
    image = result.stdout.strip()
    if result.returncode or not re.fullmatch(r"[^@\s]+@sha256:[a-f0-9]{64}", image):
        raise InvalidInput("The recipe does not declare a digest-pinned Envoy image.")
    return image


def compose_overlay(manifest, digest, mappings, credential_directory):
    declared = declarations(manifest)
    for name in mappings:
        if not NAME.fullmatch(name):
            raise InvalidInput("connections: use names of at most 30 lowercase letters, digits and hyphens, starting with a letter and ending in a letter or digit.")
        if name not in declared:
            raise InvalidInput(f"connections.{name}: mapping for an undeclared connection.")
    for name in declared:
        if name not in mappings:
            raise InvalidInput(f"connections.{name}: missing deployment mapping.")
    if not mappings:
        return {}
    if len(mappings) > FRONT.num_addresses - 5:
        raise InvalidInput("The reference Compose bridge has room for at most 11 connection relays.")
    image = envoy_image()
    application = {
        "environment": {"REGISTRY_FUNCTIONS_MANIFEST_SHA256": digest},
        "configs": [], "depends_on": {},
    }
    overlay = {"services": {"application": application}, "configs": {}, "networks": {}}
    for offset, (name, mapping) in enumerate(sorted(mappings.items()), start=4):
        path = f"connections.{name}"
        kind = declared[name]["kind"]
        postgres = kind == "postgres"
        fields = {"host", "port", "database", "credentialRef"} if postgres else {"host", "port"}
        require_fields(mapping, fields, path)
        port = mapping["port"]
        if type(port) is not int or not 1 <= port <= 65535:
            raise InvalidInput(f"{path}.port: write an integer from 1 to 65535.")
        upstream = destination(mapping["host"], path + ".host")
        relay = f"connection-{name}"
        info = {"kind": kind, "host": relay, "port": RELAY_PORT}
        if postgres:
            database = mapping["database"]
            ref = mapping["credentialRef"]
            match = CREDENTIAL.fullmatch(ref) if isinstance(ref, str) else None
            if not isinstance(database, str) or not database or len(database.encode()) > 63 or any(ord(char) < 32 or ord(char) == 127 for char in database):
                raise InvalidInput(f"{path}.database: write a database name of 1 to 63 bytes without control characters.")
            if match is None:
                raise InvalidInput(f"{path}.credentialRef: write a reference of the form secret:file/name.")
            if credential_directory is None or not credential_directory.is_absolute():
                raise InvalidInput("Set --credential-directory to the absolute directory holding the connection credential files.")
            info["database"] = database
            application.setdefault("volumes", []).append({
                "type": "bind", "source": str(credential_directory / match[1]).replace("$", "$$"),
                "target": f"/run/secrets/functions/{relay}", "read_only": True,
                "bind": {"create_host_path": False},
            })
        overlay["configs"][relay] = {"content": json.dumps(info).replace("$", "$$")}
        application["configs"].append({"source": relay, "target": f"/run/connections/functions/{name}.json"})
        application["depends_on"][relay] = {"condition": "service_started"}
        front = FRONT[offset]
        outbound = f"{relay}-out"
        overlay["networks"][outbound] = {"enable_ipv6": True} if upstream.version == 6 else {}
        # The relay listens only on the isolated bridge, so its outbound
        # interface cannot accept a connection to the listener.
        overlay["services"][relay] = {
            "image": image, "user": "${REFERENCE_UID:-1000}:${REFERENCE_GID:-1000}",
            "entrypoint": ["envoy", "--disable-hot-restart"],
            "read_only": True, "security_opt": ["no-new-privileges:true"],
            "networks": {"function-egress": {"ipv4_address": str(front)}, outbound: {"gw_priority": 1}},
            "cap_drop": ["ALL"],
            "command": ["--log-level=warning", "--config-yaml", json.dumps(relay_config(front, upstream, port))],
        }
    return overlay


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True, type=Path, help="manifest.json from the exported preview bundle")
    parser.add_argument("--mapping", type=Path, default=RECIPE / "connections.yaml")
    parser.add_argument("--credential-directory", type=Path)
    args = parser.parse_args()
    try:
        manifest = args.manifest.read_bytes()
        overlay = compose_overlay(
            json.loads(manifest, object_pairs_hook=unique_pairs), hashlib.sha256(manifest).hexdigest(),
            read_mapping(args.mapping), args.credential_directory,
        )
    except (OSError, json.JSONDecodeError, UnicodeError, InvalidInput) as error:
        detail = str(error) if isinstance(error, InvalidInput) else "Cannot read the exported manifest."
        print(f"render-connections: {detail}", file=sys.stderr)
        return 1
    print(json.dumps(overlay, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
