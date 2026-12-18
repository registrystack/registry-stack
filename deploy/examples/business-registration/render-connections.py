"""Render the business registration recipe's Compose connection overlay."""

import argparse
import errno
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socket
import stat
import subprocess
import sys


RECIPE = Path(__file__).resolve().parent
NAME = re.compile(r"[a-z](?:[a-z0-9-]{0,28}[a-z0-9])?")
MIGRATION_FILE = re.compile(r"([0-9]{4})_[a-z0-9_-]+\.sql")
CREDENTIAL = re.compile(r"secret:file/([a-z][a-z0-9._-]{0,127})")
DNS_NAME = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?[.])*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
RELAY_PORT = 15432
# Keep in step with the database service and trust mount in compose.yaml.
POSTGRES_HOST = "postgres"
POSTGRES_PORT = 5432
POSTGRES_CA = "${REFERENCE_CONFIG}/trust/postgres-ca.pem"
# The service store's name in every Compose artefact. "_store" is its
# connection part for the derived PostgreSQL names only.
STORE = "service-store"
MAPPING_DIRECTORY = "connection-mappings"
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
    expression = '[([... | anchor] | unique), ([... | tag] | unique), ([.. | select(tag == "!!map") | keys | .[] | tag] | unique), .]'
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
        anchors, tags, key_tags, document = json.loads(converted.stdout, object_pairs_hook=unique_pairs)
    except (json.JSONDecodeError, UnicodeError):
        raise InvalidInput("Use one valid YAML document for the connections mapping.") from None
    if any(anchors) or set(tags) - {"!!map", "!!str", "!!int", "!!bool"} or set(key_tags) - {"!!str"}:
        raise InvalidInput("Use plain YAML mapping, string, integer and boolean nodes with string keys and without anchors or aliases.")
    if not isinstance(document, dict) or document.get("apiVersion") != VERSION or document.get("kind") != "PlatformConnectionsConfig":
        raise InvalidInput(f"Use apiVersion {VERSION} and kind PlatformConnectionsConfig.")
    require_fields(document, {"apiVersion", "kind", "connections"}, "mapping")
    if not isinstance(document["connections"], dict):
        raise InvalidInput("connections must be an object.")
    return document["connections"]


def require_fields(mapping, fields, path, optional=frozenset()):
    if not isinstance(mapping, dict):
        raise InvalidInput(f"{path} must be an object.")
    unknown = sorted(mapping.keys() - (fields | optional))
    if unknown:
        key = unknown[0]
        location = f"{path}.{key}" if re.fullmatch(r"[a-zA-Z][a-zA-Z0-9-]{0,63}", key) else path
        raise InvalidInput(f"{location}: unknown field.")
    missing = sorted(fields - mapping.keys())
    if missing:
        raise InvalidInput(f"{path}.{missing[0]}: required field.")


def validate_migrations(name, migrations):
    if not isinstance(migrations, dict):
        raise InvalidInput(f"The preview manifest migrations for connection {name} must be an object.")
    if "directory" not in migrations or "files" not in migrations:
        raise InvalidInput(f"The preview manifest migrations for connection {name} must declare directory and files.")
    if len(migrations) != 2:
        raise InvalidInput(f"The preview manifest migrations for connection {name} carries an unexpected field.")
    expected_directory = f"migrations/{name}"
    if not isinstance(migrations["directory"], str) or migrations["directory"] != expected_directory:
        raise InvalidInput(f"The preview manifest migrations directory for connection {name} must be {expected_directory}.")
    files = migrations["files"]
    if not isinstance(files, list):
        raise InvalidInput(f"The preview manifest migrations files for connection {name} must be an array.")
    seen_versions = set()
    previous_version = -1
    for entry in files:
        if not isinstance(entry, str):
            raise InvalidInput(f"The preview manifest lists a non-string migration file for connection {name}.")
        match = MIGRATION_FILE.fullmatch(entry)
        if match is None:
            raise InvalidInput(f"The preview manifest lists an invalid migration file name for connection {name}.")
        prefix = match[1]
        version = int(prefix)
        if version in seen_versions:
            raise InvalidInput(f"The preview manifest lists duplicate migration version {prefix} for connection {name}.")
        seen_versions.add(version)
        if version <= previous_version:
            raise InvalidInput(f"The preview manifest migration files for connection {name} must be in ascending version order.")
        previous_version = version


def declarations(manifest):
    if not isinstance(manifest, dict) or not isinstance(manifest.get("functions"), list):
        raise InvalidInput("Use manifest.json from the exported preview bundle.")
    declared = manifest.get("connections", {})
    if not isinstance(declared, dict):
        raise InvalidInput("The preview manifest connections must be an object.")
    for name, spec in declared.items():
        if not isinstance(name, str) or not NAME.fullmatch(name) or not isinstance(spec, dict):
            raise InvalidInput("The preview manifest has an invalid connection declaration.")
        kind = spec.get("kind")
        if not isinstance(kind, str) or kind not in ("postgres", "tcp"):
            raise InvalidInput("The preview manifest has an invalid connection declaration.")
        has_migrations = "migrations" in spec
        if len(spec) != (2 if has_migrations else 1):
            raise InvalidInput(f"The preview manifest connection {name} carries an unexpected field.")
        if has_migrations:
            if kind != "postgres":
                raise InvalidInput(f"The preview manifest only supports migrations on postgres connections (connection {name}).")
            validate_migrations(name, spec["migrations"])
    for function in manifest["functions"]:
        if not isinstance(function, dict) or not isinstance(function.get("connections", []), list):
            raise InvalidInput("The preview manifest has an invalid function connection list.")
        for reference in function.get("connections", []):
            name = reference.get("name") if isinstance(reference, dict) else None
            if not isinstance(name, str) or name not in declared or reference.get("kind") != declared[name]["kind"]:
                raise InvalidInput("The preview manifest has an invalid function connection reference.")
    return declared


def declares_store(manifest):
    if "store" not in manifest:
        return False
    store = manifest["store"]
    if not isinstance(store, dict) or set(store) != {"collections"} or not isinstance(store["collections"], list):
        raise InvalidInput("The preview manifest store must be an object with a collections array.")
    # The host reads no collections as no store and refuses the manifest, as rstack service check
    # refuses the empty list, so nothing is provisioned for it.
    if not store["collections"]:
        raise InvalidInput("The preview manifest store lists no collections. Leave store out, or list the collections its functions use.")
    return True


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


def relay_config(front, host, port, cluster_type):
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
            "name": "destination", "type": cluster_type, "connect_timeout": "2s",
            "load_assignment": {"cluster_name": "destination", "endpoints": [
                {"lb_endpoints": [{"endpoint": {"address": endpoint(host, port)}}]},
            ]},
        }],
    }}


def file_secret_name(value, path):
    match = CREDENTIAL.fullmatch(value) if isinstance(value, str) else None
    if match is None:
        raise InvalidInput(f"{path}: write a reference of the form secret:file/name.")
    return match[1]


def readonly_bind_mount(source, target):
    # Operator paths are literal. Recipe strings use Compose interpolation.
    if isinstance(source, Path):
        source = str(source).replace("$", "$$")
    return {
        "type": "bind", "source": source,
        "target": target, "read_only": True,
        "bind": {"create_host_path": False},
    }


def recipe_image(name):
    result = subprocess.run(["yq", "-r", f'.["x-{name.lower()}"].image', str(RECIPE / "compose.yaml")],
                            capture_output=True, check=False, text=True)
    image = result.stdout.strip()
    if result.returncode or not re.fullmatch(r"[^@\s]+@sha256:[a-f0-9]{64}", image):
        raise InvalidInput(f"The recipe does not declare a digest-pinned {name} image.")
    return image


def provision_service(provided, store, credential_directory):
    command = ["rstack-dev", "hosted-service-provision", "--manifest", "/run/provision/manifest.json"]
    volumes = [
        readonly_bind_mount("${REFERENCE_ARTIFACTS}/bregctl", "/opt/native/bregctl"),
        readonly_bind_mount("${REGISTRY_FUNCTIONS_BUNDLE}/manifest.json", "/run/provision/manifest.json"),
        readonly_bind_mount("${REFERENCE_CONFIG}/connections-admin/admin-database-url", "/run/provision/admin-database-url"),
        readonly_bind_mount(POSTGRES_CA, "/run/provision/postgres-ca.pem"),
    ]
    filenames = []
    for name in provided:
        command.extend(["--provided", name])
        filenames.append(f"connection-{name}")
    if store:
        command.append("--store")
        filenames.append(STORE)
    for filename in filenames:
        volumes.append(readonly_bind_mount(credential_directory / filename, f"/run/provision/credentials/{filename}"))
    command.extend([
        "--admin-url-file", "/run/provision/admin-database-url",
        "--ca-file", "/run/provision/postgres-ca.pem",
        "--credential-directory", "/run/provision/credentials",
    ])
    return {
        "image": recipe_image("native"), "user": "${REFERENCE_UID:-1000}:${REFERENCE_GID:-1000}",
        "read_only": True, "cap_drop": ["ALL"], "security_opt": ["no-new-privileges:true"],
        "networks": ["database"], "restart": "no",
        "depends_on": {POSTGRES_HOST: {"condition": "service_healthy"}},
        "entrypoint": ["/opt/native/bregctl"], "command": command, "volumes": volumes,
    }


def postgres_names(service_id, connection):
    qualified = f"{service_id}/{connection}".encode()
    prefix = re.sub(rb"[^a-zA-Z0-9]", b"_", qualified[:43]).decode("ascii")
    stem = f"{prefix}_{hashlib.sha256(qualified).hexdigest()[:16]}"
    return f"db_{stem}", f"rw_{stem}"


def prepare_credentials(directory, validated, provided, store_role):
    # Each generated file: the path that names it, its owner, and its role.
    generated = {
        f"connection-{name}": (f"connections.{name}", f"the provided connection {name}", role)
        for name, role in provided.items()
    }
    if store_role:
        generated[STORE] = ("store", "the service store", store_role)
    referenced = set(generated)
    for entry in validated:
        if entry["provided"]:
            continue
        for key, field in (("credential_file", "credentialRef"), ("ca_file", "caBundleRef")):
            filename = entry.get(key)
            if filename in generated:
                raise InvalidInput(
                    f"connections.{entry['name']}.{field}: {filename} is the generated credential "
                    f"of {generated[filename][1]}. Use another file name."
                )
            if filename:
                referenced.add(filename)

    # Check every existing file before creating even the first missing one.
    missing = {}
    for filename, (location, _owner, role) in generated.items():
        path = directory / filename
        try:
            mode = path.lstat().st_mode
        except FileNotFoundError:
            missing[path] = role
            continue
        except OSError:
            raise InvalidInput(f"{location}: cannot inspect the generated credential file {filename}.") from None
        if not stat.S_ISREG(mode) or mode & 0o077 or not mode & stat.S_IRUSR:
            raise InvalidInput(
                f"{location}: the generated credential file {filename} "
                "must be a regular file readable only by its owner."
            )
    if missing:
        try:
            directory.mkdir(mode=0o700, exist_ok=True)
        except OSError:
            raise InvalidInput("Cannot create the credential directory. Check the parent directory and its permissions.") from None
    for path, role in missing.items():
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "w") as output:
                json.dump({"user": role, "password": secrets.token_urlsafe(32)}, output)
        except OSError:
            raise InvalidInput(f"Cannot create {path.name}. Check the credential directory and its permissions.") from None
    warn_removed(directory, referenced)


def warn_removed(directory, referenced):
    if directory is None:
        return
    for path in [*sorted(directory.glob("connection-*")), directory / STORE]:
        if path.name in referenced:
            continue
        if path.name == STORE:
            subject = "the service store is no longer declared"
        else:
            name = path.name.removeprefix("connection-")
            if not NAME.fullmatch(name):
                continue
            subject = f"connection {name} is no longer provided"
        try:
            if not stat.S_ISREG(path.lstat().st_mode):
                continue
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as source:
                document = json.load(source, object_pairs_hook=unique_pairs)
        except (OSError, ValueError, RecursionError):
            # Unrelated files need not be readable JSON credentials.
            continue
        role = document.get("user") if isinstance(document, dict) else None
        if not isinstance(role, str) or not re.fullmatch(r"rw_[A-Za-z0-9_]{1,43}_[a-f0-9]{16}", role):
            continue
        print(
            f"render-connections: warning: {subject}. "
            f"Its database db_{role[3:]} and role {role} are kept in PostgreSQL. Nothing was dropped. "
            f"Back up or drop the database yourself, then delete {path.name} from the credential directory to stop this warning.",
            file=sys.stderr,
        )


def mapping_placement(explicit, credential_directory):
    """Choose the directory for the mapping files, before anything is written."""
    refusal = (
        "Set --mapping-directory to an absolute directory for the connection mapping files, "
        f"or export REFERENCE_CONFIG to write them to its {MAPPING_DIRECTORY} directory."
    )
    if explicit is not None:
        directory = explicit
    elif os.environ.get("REFERENCE_CONFIG"):
        directory = Path(os.environ["REFERENCE_CONFIG"]) / MAPPING_DIRECTORY
    else:
        # The documented layout keeps the credential directory in REFERENCE_CONFIG,
        # which only its owner can write. A parent its group or others can write,
        # such as /tmp, or this recipe, is no deployment root.
        root = credential_directory.parent if credential_directory is not None else None
        try:
            info = root.stat() if root is not None else None
        except OSError:
            info = None
        if (info is None or not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & (stat.S_IWGRP | stat.S_IWOTH | stat.S_ISVTX) or root.resolve() == RECIPE or RECIPE in root.resolve().parents):
            raise InvalidInput(refusal)
        directory = root / MAPPING_DIRECTORY
    if not directory.is_absolute():
        raise InvalidInput(refusal)
    if credential_directory is not None and (directory == credential_directory or credential_directory in directory.parents):
        raise InvalidInput("Keep the connection mapping files out of the credential directory.")
    return directory


def write_mappings(directory, documents):
    # Content-addressed names: a rerender adds files and never rewrites one a
    # running deployment mounts. Nothing here follows a link.
    unsafe = "The connection mapping directory must be a directory you own that only you can write, not a link."
    try:
        os.mkdir(directory, 0o700)
    except FileExistsError:
        pass
    except OSError:
        raise InvalidInput("Cannot create the connection mapping directory. Check its parent and permissions.") from None
    try:
        handle = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError as error:
        if error.errno in (errno.ELOOP, errno.ENOTDIR):
            raise InvalidInput(unsafe) from None
        raise InvalidInput("Cannot open the connection mapping directory. Check its permissions.") from None
    try:
        info = os.fstat(handle)
        if info.st_uid != os.geteuid() or info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise InvalidInput(unsafe)
        for name, document in documents.items():
            conflict = f"Cannot keep {name}: the connection mapping directory holds other content under that name."
            try:
                existing = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=handle)
            except FileNotFoundError:
                existing = None
            except OSError:
                raise InvalidInput(conflict) from None
            if existing is not None:
                with os.fdopen(existing, "rb") as source:
                    if not stat.S_ISREG(os.fstat(source.fileno()).st_mode) or source.read(len(document) + 1) != document:
                        raise InvalidInput(conflict)
                continue
            # Publish a complete file under its final name, never a partial one,
            # and remove only a temporary this render created.
            cannot = f"Cannot write {name}. Check the connection mapping directory and its permissions."
            partial = f".{name}.{secrets.token_hex(8)}"
            try:
                output = os.open(partial, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=handle)
            except OSError:
                raise InvalidInput(cannot) from None
            try:
                with os.fdopen(output, "wb") as target:
                    target.write(document)
                    os.fchmod(target.fileno(), 0o644)
                os.link(partial, name, src_dir_fd=handle, dst_dir_fd=handle, follow_symlinks=False)
            except FileExistsError:
                raise InvalidInput(conflict) from None
            except OSError:
                raise InvalidInput(cannot) from None
            finally:
                try:
                    os.unlink(partial, dir_fd=handle)
                except FileNotFoundError:
                    pass
    finally:
        os.close(handle)


def validate_mapping(name, kind, mapping, service_id):
    path = f"connections.{name}"
    postgres = kind == "postgres"
    if not isinstance(mapping, dict):
        raise InvalidInput(f"{path} must be an object.")
    if "provided" in mapping:
        if not postgres:
            raise InvalidInput(f"{path}.provided: for postgres connections only.")
        if mapping["provided"] is not True:
            raise InvalidInput(f"{path}.provided: write boolean true, or omit provided for a mapped connection.")
        if len(mapping) != 1:
            raise InvalidInput(f"{path}.provided: cannot be combined with other fields.")
        if not isinstance(service_id, str) or not service_id:
            raise InvalidInput("Use manifest.json with a serviceId from the exported preview bundle.")
        database, role = postgres_names(service_id, name)
        return {
            "name": name, "kind": kind, "provided": True,
            "host": POSTGRES_HOST, "upstream": POSTGRES_HOST, "port": POSTGRES_PORT,
            "database": database, "role": role, "credential_file": f"connection-{name}",
            "ca_file": POSTGRES_CA,
        }
    if not postgres and "caBundleRef" in mapping:
        raise InvalidInput(f"{path}.caBundleRef: for postgres connections only.")
    fields = {"host", "port", "database", "credentialRef"} if postgres else {"host", "port"}
    optional = {"caBundleRef"} if postgres else frozenset()
    require_fields(mapping, fields, path, optional)
    port = mapping["port"]
    if type(port) is not int or not 1 <= port <= 65535:
        raise InvalidInput(f"{path}.port: write an integer from 1 to 65535.")
    upstream = destination(mapping["host"], path + ".host")
    entry = {
        "name": name, "kind": kind, "provided": False,
        "host": mapping["host"], "upstream": upstream, "port": port,
    }
    if postgres:
        database = mapping["database"]
        if not isinstance(database, str) or not database or len(database.encode()) > 63 or any(ord(char) < 32 or ord(char) == 127 for char in database):
            raise InvalidInput(f"{path}.database: write a database name of 1 to 63 bytes without control characters.")
        credential_file = file_secret_name(mapping["credentialRef"], path + ".credentialRef")
        ca_file = file_secret_name(mapping["caBundleRef"], path + ".caBundleRef") if "caBundleRef" in mapping else None
        entry["database"] = database
        entry["credential_file"] = credential_file
        entry["ca_file"] = ca_file
    return entry


def compose_overlay(manifest, digest, mappings, credential_directory, mapping_directory=None):
    declared = declarations(manifest)
    store = declares_store(manifest)
    for name in mappings:
        if not isinstance(name, str) or not NAME.fullmatch(name):
            raise InvalidInput("connections: use names of at most 30 lowercase letters, digits and hyphens, starting with a letter and ending in a letter or digit.")
        if name not in declared:
            raise InvalidInput(f"connections.{name}: mapping for an undeclared connection.")
    for name in declared:
        if name not in mappings:
            raise InvalidInput(f"connections.{name}: missing deployment mapping.")
    if not mappings and not store:
        warn_removed(credential_directory, set())
        return {}
    if len(mappings) + store > FRONT.num_addresses - 5:
        detail = ", and the service store takes one of them" if store else ""
        raise InvalidInput(f"The reference Compose bridge has room for at most 11 connection relays{detail}.")
    validated = [
        validate_mapping(name, declared[name]["kind"], mapping, manifest.get("serviceId"))
        for name, mapping in sorted(mappings.items())
    ]
    provided = {entry["name"]: entry["role"] for entry in validated if entry["provided"]}
    store_role = None
    if store:
        # The store is a provided postgres database with its own artefact names.
        # It takes the last relay address, so adding it moves no connection relay.
        entry = validate_mapping("_store", "postgres", {"provided": True}, manifest.get("serviceId"))
        entry.update(name=STORE, relay=STORE, config=STORE, credential_file=STORE)
        validated.append(entry)
        store_role = entry["role"]
    if any(entry["kind"] == "postgres" for entry in validated):
        if credential_directory is None or not credential_directory.is_absolute():
            raise InvalidInput("Set --credential-directory to the absolute directory holding the connection credential files.")
    if store:
        # Check presence only, never the content. Use the exported root Compose
        # interpolates, else the documented layout beside the credential directory.
        root = Path(os.environ.get("REFERENCE_CONFIG") or credential_directory.parent)
        if not (root / "connections-admin" / "admin-database-url").is_file():
            raise InvalidInput(
                "store: the service store needs the administrator database setting. Add "
                "connections-admin/admin-database-url to REFERENCE_CONFIG, or to the parent of "
                "--credential-directory when REFERENCE_CONFIG is not exported, then render again."
            )
    mapping_directory = mapping_placement(mapping_directory, credential_directory)
    documents = {}
    image = recipe_image("Envoy")
    application = {
        "environment": {"REGISTRY_FUNCTIONS_MANIFEST_SHA256": digest},
        "configs": [], "depends_on": {},
    }
    overlay = {"services": {"application": application}, "configs": {}, "networks": {}}
    if provided or store:
        overlay["services"]["connections-provision"] = provision_service(provided, store, credential_directory)
        application["depends_on"]["connections-provision"] = {"condition": "service_completed_successfully"}
    for offset, entry in enumerate(validated, start=4):
        name = entry["name"]
        kind = entry["kind"]
        upstream = entry["upstream"]
        port = entry["port"]
        relay = entry.get("relay", f"connection-{name}")
        info = {"kind": kind, "host": relay, "port": RELAY_PORT}
        if kind == "postgres":
            info["database"] = entry["database"]
            info["serverName"] = entry["host"]
            volumes = application.setdefault("volumes", [])
            volumes.append(readonly_bind_mount(credential_directory / entry["credential_file"], f"/run/secrets/functions/{relay}"))
            if entry["ca_file"] is not None:
                ca_target = f"/run/secrets/functions/{relay}-ca.pem"
                info["caBundleFile"] = ca_target
                ca_source = entry["ca_file"] if entry["provided"] else credential_directory / entry["ca_file"]
                volumes.append(readonly_bind_mount(ca_source, ca_target))
        # The application is read-only, so Compose can mount each mapping only from a file.
        document = json.dumps(info).encode()
        filename = f"{relay}.{hashlib.sha256(document).hexdigest()}.json"
        documents[filename] = document
        overlay["configs"][relay] = {"file": str(mapping_directory / filename).replace("$", "$$")}
        # The store's file has no .json suffix, so no connection's file can share its path.
        config = entry.get("config", f"{name}.json")
        application["configs"].append({"source": relay, "target": f"/run/connections/functions/{config}"})
        application["depends_on"][relay] = {"condition": "service_started"}
        front = FRONT[offset]
        networks = {"function-egress": {"ipv4_address": str(front)}}
        if entry["provided"]:
            networks["database"] = {}
            cluster_type = "STRICT_DNS"
        else:
            outbound = f"{relay}-out"
            overlay["networks"][outbound] = {"enable_ipv6": True} if upstream.version == 6 else {}
            networks[outbound] = {"gw_priority": 1}
            cluster_type = "STATIC"
        # The relay listens only on the isolated bridge, so its outbound
        # interface cannot accept a connection to the listener.
        overlay["services"][relay] = {
            "image": image, "user": "${REFERENCE_UID:-1000}:${REFERENCE_GID:-1000}",
            "entrypoint": ["envoy", "--disable-hot-restart"],
            "read_only": True, "security_opt": ["no-new-privileges:true"],
            "networks": networks,
            "cap_drop": ["ALL"],
            "command": ["--log-level", "warning", "--config-yaml", json.dumps(relay_config(front, upstream, port, cluster_type))],
        }
        if provided or store:
            overlay["services"][relay]["depends_on"] = {
                "connections-provision": {"condition": "service_completed_successfully"},
            }
    prepare_credentials(credential_directory, validated, provided, store_role)
    write_mappings(mapping_directory, documents)
    return overlay


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True, type=Path, help="manifest.json from the exported preview bundle")
    parser.add_argument("--mapping", type=Path, default=RECIPE / "connections.yaml")
    parser.add_argument("--credential-directory", type=Path)
    parser.add_argument("--mapping-directory", type=Path,
                        help=f"where to write the connection mapping files (default: $REFERENCE_CONFIG/{MAPPING_DIRECTORY})")
    args = parser.parse_args()
    try:
        manifest = args.manifest.read_bytes()
        overlay = compose_overlay(
            json.loads(manifest, object_pairs_hook=unique_pairs), hashlib.sha256(manifest).hexdigest(),
            read_mapping(args.mapping), args.credential_directory, args.mapping_directory,
        )
    except (OSError, json.JSONDecodeError, UnicodeError, InvalidInput) as error:
        detail = str(error) if isinstance(error, InvalidInput) else "Cannot read the exported manifest."
        print(f"render-connections: {detail}", file=sys.stderr)
        return 1
    print(json.dumps(overlay, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
