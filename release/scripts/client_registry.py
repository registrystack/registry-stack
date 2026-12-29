#!/usr/bin/env python3
"""Validate and reconcile historical and unified client packages."""

from __future__ import annotations

import argparse
import base64
import email.parser
import hashlib
import json
import re
import sys
import tarfile
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path, PurePosixPath
from typing import Any, NamedTuple

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import release_roster  # noqa: E402


class ClientDefinition(NamedTuple):
    npm_root_package: str
    npm_tarball_stem: str
    native_binary_stems: tuple[str, ...]
    pypi_project: str
    wheel_stem: str


CLIENTS = {
    "discovery": ClientDefinition(
        npm_root_package="@registrystack/discovery-client",
        npm_tarball_stem="registrystack-discovery-client",
        native_binary_stems=("discovery-client",),
        pypi_project="registry-discovery-client",
        wheel_stem="registry_discovery_client",
    ),
    "evidence": ClientDefinition(
        npm_root_package="@registrystack/evidence-client",
        npm_tarball_stem="registrystack-evidence-client",
        native_binary_stems=("evidence-client",),
        pypi_project="registry-evidence-client",
        wheel_stem="registry_evidence_client",
    ),
    "relay": ClientDefinition(
        npm_root_package="@registrystack/relay-client",
        npm_tarball_stem="registrystack-relay-client",
        native_binary_stems=("relay-client",),
        pypi_project="registry-relay-client",
        wheel_stem="registry_relay_client",
    ),
    "stack": ClientDefinition(
        npm_root_package="@registrystack/client-node",
        npm_tarball_stem="registrystack-client-node",
        native_binary_stems=(
            "discovery-client",
            "evidence-client",
            "breg-client",
        ),
        pypi_project="registry-stack-client",
        wheel_stem="registry_stack_client",
    ),
}
WEB_NPM_NAME = "@registrystack/client"
CLIENT_NPM_SPLIT_RELEASE = (0, 49, 0)
SERVICE_PREVIEW_FIRST_RELEASE = (0, 50, 0)
SERVICE_PREVIEW_DOORS_FIRST_RELEASE = (0, 53, 0)
SERVICE_PREVIEW_SESSION_FIRST_RELEASE = (0, 55, 0)
SERVICE_PREVIEW_STORE_FIRST_RELEASE = (0, 60, 0)
NPM_PLATFORM_NAMES = ("darwin-arm64", "linux-arm64-gnu", "linux-x64-gnu")
WHEEL_PLATFORMS = (
    "manylinux_2_17_x86_64.manylinux2014_x86_64",
    "manylinux_2_17_aarch64.manylinux2014_aarch64",
    "macosx_11_0_arm64",
)
STACK_PYTHON_NAMESPACES = ("breg", "discovery", "evidence")
CASEWORK_CLIENT_MINIMUM_VERSION = (0, 30, 0)
MAXIMUM_ARCHIVE_MEMBERS = 128
MAXIMUM_ARCHIVE_UNCOMPRESSED_BYTES = 128 * 1024 * 1024
MAXIMUM_REGISTRY_METADATA_BYTES = 4 * 1024 * 1024


class ClientRegistryError(RuntimeError):
    """The client package set or public registry state is unsafe."""


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def npm_integrity(path: Path) -> str:
    digest = hashlib.sha512()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return "sha512-" + base64.b64encode(digest.digest()).decode("ascii")


def client_definition(client: str, version: str | None = None) -> ClientDefinition:
    try:
        definition = CLIENTS[client]
    except KeyError as exc:
        raise ClientRegistryError(f"unknown client {client!r}") from exc
    if (
        client == "stack"
        and version is not None
        and release_version(version.split("-", 1)[0]) < CLIENT_NPM_SPLIT_RELEASE
    ):
        # Previously published releases used this name for the native facade.
        return definition._replace(
            npm_root_package=WEB_NPM_NAME,
            npm_tarball_stem="registrystack-client",
        )
    return definition


def release_version(version: str) -> tuple[int, int, int]:
    parts = version.split(".")
    if len(parts) != 3 or any(not part.isdigit() for part in parts):
        raise ClientRegistryError(f"unsupported client version {version!r}")
    major, minor, patch = (int(part) for part in parts)
    return major, minor, patch


# Keep release IDs distinct from language-specific import names. The Node
# loader uses the hyphenated ID on disk and the JS property in the addon map.
COMMON_BINDINGS = ("discovery", "evidence", "breg", "casework")
RENAMED_CLIENTS = ("messaging", "scheduling", "render")
CURRENT_BINDINGS = tuple(release_roster.PRODUCT_NAMES[old] for old in RENAMED_CLIENTS)


def binding_name(version: str, historical: str) -> str:
    return release_roster.release_name(release_version(version), historical)


def node_namespace(product: str) -> str:
    return "documentGeneration" if product == "document-generation" else product


def binding_id(namespace: str) -> str:
    if namespace in ("documentGeneration", "document_generation"):
        return "document-generation"
    return namespace


def add_binding_options(parser: argparse.ArgumentParser) -> None:
    for old in RENAMED_CLIENTS:
        group = parser.add_mutually_exclusive_group()
        current = release_roster.PRODUCT_NAMES[old]
        for name in (current, old):
            group.add_argument(
                f"--include-{name}", dest=f"include_{old}", action="store_const", const=name,
                help="include in a local candidate" if name == current else argparse.SUPPRESS,
            )


def check_binding_options(args: argparse.Namespace, version: str) -> None:
    for old in RENAMED_CLIENTS:
        flag = f"include_{old}"
        selected = getattr(args, flag)
        expected = binding_name(version, old)
        if selected and selected != expected:
            raise ClientRegistryError(f"version {version} uses --include-{expected}")
        setattr(args, flag, bool(selected))


def includes_casework(version: str, *, include_casework: bool = False) -> bool:
    """Select Casework automatically only after it joins the public roster.

    The explicit override is for local candidate integration. It must never be
    inferred from the current checkout when validating already-published bytes.
    """
    return include_casework or release_version(version) >= CASEWORK_CLIENT_MINIMUM_VERSION


def includes_messaging(version: str, *, include_messaging: bool = False) -> bool:
    """Select Messaging at release, or explicitly for local integration checks."""

    return include_messaging or release_roster.messaging_in_release(
        release_version(version)
    )


def includes_scheduling(version: str, *, include_scheduling: bool = False) -> bool:
    """Select Scheduling at release, or explicitly for local integration checks."""

    return include_scheduling or release_roster.scheduling_client_in_release(
        release_version(version)
    )


def includes_render(version: str, *, include_render: bool = False) -> bool:
    return include_render or release_roster.render_client_in_release(release_version(version))


def includes_coordinator(version: str, *, include_coordinator: bool = False) -> bool:
    parsed = release_version(version)
    if include_coordinator and parsed >= release_roster.COORDINATOR_RETIREMENT_RELEASE:
        raise ClientRegistryError("Coordinator retired in v0.63.0")
    return include_coordinator or release_roster.coordinator_client_in_release(parsed)


def includes_documents(version: str, *, include_documents: bool = False) -> bool:
    return include_documents or release_roster.documents_node_client_in_release(
        release_version(version)
    )


def includes_relay(version: str) -> bool:
    """Keep Relay only when validating an immutable historical client release."""

    return release_roster.relay_in_release(release_version(version))


def require_supported_client(client: str, version: str) -> None:
    if client == "relay" and not includes_relay(version):
        raise ClientRegistryError(
            f"Relay client packages are retired from {version}; only historical releases are supported"
        )


def native_binary_stems(
    client: str,
    version: str,
    *,
    include_casework: bool = False,
    include_messaging: bool = False,
    include_scheduling: bool = False,
    include_render: bool = False,
    include_coordinator: bool = False,
    include_documents: bool = False,
) -> tuple[str, ...]:
    definition = client_definition(client)
    stems = definition.native_binary_stems
    if client == "stack" and includes_relay(version):
        stems += ("relay-client",)
    if client == "stack" and includes_casework(
        version, include_casework=include_casework
    ):
        stems += ("casework-client",)
    if client == "stack" and includes_messaging(
        version, include_messaging=include_messaging
    ):
        stems += (binding_name(version, "messaging") + "-client",)
    if client == "stack" and includes_scheduling(
        version, include_scheduling=include_scheduling
    ):
        stems += (binding_name(version, "scheduling") + "-client",)
    if client == "stack" and includes_render(version, include_render=include_render):
        stems += (binding_name(version, "render") + "-client",)
    if client == "stack" and includes_coordinator(version, include_coordinator=include_coordinator):
        stems += ("coordinator-client",)
    if client == "stack" and includes_documents(version, include_documents=include_documents):
        stems += ("documents-client",)
    return stems


def stack_node_namespaces(version: str, **options: bool) -> tuple[str, ...]:
    """Stage the same namespaces as the native addons in the platform packages."""
    stems = native_binary_stems("stack", version, **options)
    return tuple(sorted(node_namespace(stem.removesuffix("-client")) for stem in stems))


def stack_python_namespaces(
    version: str,
    *,
    include_casework: bool = False,
    include_messaging: bool = False,
    include_scheduling: bool = False,
    include_render: bool = False,
    include_coordinator: bool = False,
) -> tuple[str, ...]:
    namespaces = STACK_PYTHON_NAMESPACES
    if includes_relay(version):
        namespaces += ("relay",)
    if includes_casework(version, include_casework=include_casework):
        namespaces += ("casework",)
    if includes_messaging(version, include_messaging=include_messaging):
        namespaces += (binding_name(version, "messaging"),)
    if includes_scheduling(version, include_scheduling=include_scheduling):
        namespaces += (binding_name(version, "scheduling"),)
    if includes_render(version, include_render=include_render):
        namespaces += (binding_name(version, "render").replace("-", "_"),)
    if includes_coordinator(version, include_coordinator=include_coordinator):
        namespaces += ("coordinator",)
    return tuple(sorted(namespaces))


def npm_platforms(
    client: str,
    version: str,
    *,
    include_casework: bool = False,
    include_messaging: bool = False,
    include_scheduling: bool = False,
    include_render: bool = False,
    include_coordinator: bool = False,
    include_documents: bool = False,
) -> tuple[tuple[str, tuple[str, ...]], ...]:
    return tuple(
        (
            platform,
            tuple(
                f"{stem}.{platform}.node"
                for stem in native_binary_stems(
                    client,
                    version,
                    include_casework=include_casework,
                    include_messaging=include_messaging,
                    include_scheduling=include_scheduling,
                    include_render=include_render,
                    include_coordinator=include_coordinator,
                    include_documents=include_documents,
                )
            ),
        )
        for platform in NPM_PLATFORM_NAMES
    )


def expected_optional_dependencies(client: str, version: str) -> dict[str, str]:
    definition = client_definition(client, version)
    return {
        f"{definition.npm_root_package}-{platform}": version
        for platform in NPM_PLATFORM_NAMES
    }


def stage_node_product_roster(root: Path, metadata: dict, products: tuple[str, ...]) -> None:
    """Project a staged source facade onto its version-selected native roster."""
    index_path = root / "index.js"
    index = index_path.read_text(encoding="utf-8")
    source_products = set(re.findall(r"^exports\.(\w+) = require\(", index, re.MULTILINE))
    missing = set(products) - source_products
    if missing:
        raise ClientRegistryError(
            "staged facade lacks selected namespaces; stage the source again: "
            + ", ".join(sorted(missing))
        )
    omitted = source_products - set(products)
    omitted_ids = {binding_id(name) for name in omitted}
    metadata["files"] = [name for name in metadata["files"] if name not in omitted_ids]
    metadata["exports"] = {
        name: target for name, target in metadata.get("exports", {}).items()
        if name.removeprefix("./").split("/", 1)[0] not in omitted_ids
    }
    for product in omitted:
        index = re.sub(rf"^exports\.{re.escape(product)} = require[^\n]*\n", "", index, flags=re.MULTILINE)
    index_path.write_text(index, encoding="utf-8")
    declaration_path = root / "index.d.ts"
    declaration = declaration_path.read_text(encoding="utf-8")
    for product in omitted:
        declaration = re.sub(rf"^import \* as {re.escape(product)} from[^\n]*\n", "", declaration, flags=re.MULTILINE)
    def exports(match):
        names = [name.strip() for name in match[1].split(",") if name.strip() not in omitted]
        return "export { " + ", ".join(names) + " }"
    declaration = re.sub(r"export \{ ([^}]+) \}", exports, declaration)
    declaration_path.write_text(declaration, encoding="utf-8")
    binding_ids = [binding_id(product) for product in products]
    native_path = root / "native.js"
    native = native_path.read_text(encoding="utf-8")
    native, count = re.subn(r"const PRODUCTS = new Set\(\[[^\n]*\]\);", "const PRODUCTS = new Set(" + json.dumps(binding_ids) + ");", native)
    if count != 1:
        raise ClientRegistryError(f"cannot locate the source product loader in {native_path}")
    native_path.write_text(native, encoding="utf-8")
    for platform in NPM_PLATFORM_NAMES:
        directory = root / "npm" / platform
        loaders = "".join(
            f"  {node_namespace(product)}: require('./{product}-client.{platform}.node'),\n"
            for product in binding_ids
        )
        (directory / "index.js").write_text(
            "'use strict';\nmodule.exports = {\n" + loaders + "};\n", encoding="utf-8"
        )
        manifest_path = directory / "package.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest["files"] = [name for name in manifest["files"] if name != "*.node" and not name.endswith(".node")]
        manifest["files"] += [f"{product}-client.{platform}.node" for product in binding_ids]
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")


def bind_optional_dependencies(
    package_json: Path, version: str, client: str, *,
    include_casework: bool = False, include_messaging: bool = False,
    include_scheduling: bool = False, include_render: bool = False,
    include_coordinator: bool = False,
    include_documents: bool = False,
) -> None:
    """Bind a root manifest to its exact platform packages before it is packed.

    The checked-in manifest cannot carry these versions. At preparation time
    they name a release that is not published yet, so npm resolves them to
    placeholder lock entries and `npm ci` stops being satisfiable on the
    default branch from the moment that release publishes. The published root
    package must still bind them exactly, so the binding happens here, against
    the manifest that is about to be packed, and validate_npm_packages proves
    it landed by reading the packed tarball back.
    """
    require_supported_client(client, version)
    definition = client_definition(client, version)
    try:
        metadata = json.loads(package_json.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ClientRegistryError(
            f"cannot read root manifest {package_json}: {exc}"
        ) from exc
    if not isinstance(metadata, dict):
        raise ClientRegistryError(f"root manifest {package_json} is malformed")
    if (
        metadata.get("name") != definition.npm_root_package
        or metadata.get("version") != version
    ):
        raise ClientRegistryError(
            f"root manifest {package_json} must identify "
            f"{definition.npm_root_package} at version {version}"
        )
    compatibility_path = package_json.with_name("compatibility.json")
    compatibility = None
    if client == "stack":
        try:
            compatibility = json.loads(
                compatibility_path.read_text(encoding="utf-8")
            )
        except (OSError, json.JSONDecodeError) as exc:
            raise ClientRegistryError(
                f"cannot read stack compatibility metadata {compatibility_path}: {exc}"
            ) from exc
        package = (
            compatibility.get("sdkPackage")
            if isinstance(compatibility, dict)
            else None
        )
        if (
            not isinstance(compatibility, dict)
            or compatibility.get("schemaVersion")
            != "registry-stack.sdk-compatibility.v1"
            or not isinstance(package, dict)
            or package.get("name") != "registry-stack-client"
            or not isinstance(package.get("version"), str)
            or not isinstance(compatibility.get("namespaces"), dict)
        ):
            raise ClientRegistryError(
                f"stack compatibility metadata {compatibility_path} is malformed"
            )
        package["version"] = version
    if client == "stack" and "index.js" in metadata.get("files", []):
        products = stack_node_namespaces(
            version,
            include_casework=include_casework,
            include_messaging=include_messaging,
            include_scheduling=include_scheduling,
            include_render=include_render,
            include_coordinator=include_coordinator,
            include_documents=include_documents,
        )
        stage_node_product_roster(package_json.parent, metadata, products)
    metadata["optionalDependencies"] = expected_optional_dependencies(client, version)
    if compatibility is not None:
        compatibility_path.write_text(
            json.dumps(compatibility, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
    package_json.write_text(
        json.dumps(metadata, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )


def npm_tarballs(directory: Path, version: str, client: str) -> list[Path]:
    definition = client_definition(client, version)
    return [
        *(
            directory / f"{definition.npm_tarball_stem}-{platform}-{version}.tgz"
            for platform in NPM_PLATFORM_NAMES
        ),
        directory / f"{definition.npm_tarball_stem}-{version}.tgz",
    ]


def wheel_paths(directory: Path, version: str, client: str) -> list[Path]:
    definition = client_definition(client)
    abi_tag = release_roster.python_wheel_abi_tag(release_version(version))
    return [
        directory / f"{definition.wheel_stem}-{version}-{abi_tag}-{platform}.whl"
        for platform in WHEEL_PLATFORMS
    ]


def _safe_archive_name(name: str) -> PurePosixPath:
    path = PurePosixPath(name)
    if path.is_absolute() or ".." in path.parts or not path.parts:
        raise ClientRegistryError(f"package archive contains unsafe member {name!r}")
    return path


def npm_package_metadata(path: Path) -> tuple[dict[str, Any], set[str]]:
    if not path.is_file() or path.is_symlink():
        raise ClientRegistryError(f"npm package is missing: {path.name}")
    try:
        with tarfile.open(path, mode="r:gz") as archive:
            members = archive.getmembers()
            if len(members) > MAXIMUM_ARCHIVE_MEMBERS:
                raise ClientRegistryError(
                    f"npm package {path.name} has too many members"
                )
            if (
                sum(member.size for member in members)
                > MAXIMUM_ARCHIVE_UNCOMPRESSED_BYTES
            ):
                raise ClientRegistryError(
                    f"npm package {path.name} exceeds the unpacked size bound"
                )
            names: set[str] = set()
            for member in members:
                name = str(_safe_archive_name(member.name))
                if member.issym() or member.islnk() or member.isdev():
                    raise ClientRegistryError(
                        f"npm package {path.name} contains a link or device"
                    )
                if name in names:
                    raise ClientRegistryError(
                        f"npm package {path.name} repeats member {name}"
                    )
                names.add(name)
            manifest_members = [
                member for member in members if member.name == "package/package.json"
            ]
            if len(manifest_members) != 1:
                raise ClientRegistryError(
                    f"npm package {path.name} must contain one package.json"
                )
            handle = archive.extractfile(manifest_members[0])
            if handle is None:
                raise ClientRegistryError(
                    f"npm package {path.name} package.json is unreadable"
                )
            metadata = json.load(handle)
    except (OSError, tarfile.TarError, json.JSONDecodeError) as exc:
        raise ClientRegistryError(
            f"cannot read npm package {path.name}: {exc}"
        ) from exc
    if not isinstance(metadata, dict):
        raise ClientRegistryError(f"npm package {path.name} metadata is malformed")
    return metadata, names


def web_npm_tarball(version: str) -> str | None:
    if release_version(version) < CLIENT_NPM_SPLIT_RELEASE:
        return None
    stem = WEB_NPM_NAME.removeprefix("@").replace("/", "-")
    return f"{stem}-{version}.tgz"


def web_npm_preview_files(version: str) -> frozenset[str]:
    """Every file the web client ships under `preview/` for `version`.

    The package publishes `preview/*.mjs`, so a helper added on disk without
    an entry here fails the candidate's web client check.
    """
    release = release_version(version)
    if release < SERVICE_PREVIEW_FIRST_RELEASE:
        return frozenset()
    helpers = ("build", "cli", "config", "configure", "gateway", "host", "run")
    files = set()
    if release >= SERVICE_PREVIEW_DOORS_FIRST_RELEASE:
        helpers += ("call-pass", "function-identity", "log", "review-door")
    if release >= SERVICE_PREVIEW_SESSION_FIRST_RELEASE:
        helpers += (
            "application-ui",
            "dev-ui",
            "function-child",
            "function-generation",
            "session-gateway",
            "static-files",
        )
        files.add("static-types.json")
    if release >= SERVICE_PREVIEW_STORE_FIRST_RELEASE:
        helpers += ("migrations",)
    files.update(f"{name}.mjs" for name in helpers)
    return frozenset(files)


def check_web_npm_preview_directory(preview: Path, version: str) -> None:
    """Refuse a `preview/` source directory that differs from the roster."""
    shipped = {
        path.name for path in preview.iterdir()
        if path.is_file() and (path.suffix == ".mjs" or path.name == "static-types.json")
    }
    expected = web_npm_preview_files(version)
    unlisted = sorted(shipped - expected)
    missing = sorted(expected - shipped)
    if unlisted or missing:
        raise ClientRegistryError(
            f"the web client preview files for {version} differ from the release roster"
            f" (on disk, not in the roster: {', '.join(unlisted) or 'none'};"
            f" in the roster, not on disk: {', '.join(missing) or 'none'})."
            " Update web_npm_preview_files in release/scripts/client_registry.py"
            " with a first-release flag for each added helper."
        )


def validate_web_npm(directory: Path, version: str) -> Path:
    filename = web_npm_tarball(version)
    if filename is None:
        raise ClientRegistryError(f"web npm package is outside the release roster for {version}")
    path = directory / filename
    metadata, names = npm_package_metadata(path)
    release = release_version(version)
    preview = release >= SERVICE_PREVIEW_FIRST_RELEASE
    bins = {"registry-generate": "./registry-generate.js"}
    if preview:
        bins["registry-preview"] = "./preview/cli.mjs"
    if (
        metadata.get("name") != WEB_NPM_NAME
        or metadata.get("version") != version
        or metadata.get("private")
        or metadata.get("license") != "Apache-2.0"
        or metadata.get("types") != "./dist/browser.d.ts"
        or metadata.get("bin") != bins
    ):
        raise ClientRegistryError(f"npm package {path.name} has invalid web client metadata")
    required = {
        "package/LICENSE", "package/README.md", "package/package.json",
        "package/dist/browser.js", "package/dist/browser.d.ts",
        "package/registry-generate.js", "package/dist/generate-project.js",
        "package/dist/generate.js", "package/dist/generate-service.js",
    }
    required.update(f"package/preview/{name}" for name in web_npm_preview_files(version))
    if not required.issubset(names) or any(
        not name.startswith("package/dist/") or not name.endswith((".js", ".d.ts"))
        for name in names - required
    ):
        raise ClientRegistryError(f"npm package {path.name} has an invalid web client payload")
    return path


def validate_npm_packages(
    directory: Path,
    version: str,
    client: str,
    *,
    include_casework: bool = False,
    include_messaging: bool = False,
    include_scheduling: bool = False,
    include_render: bool = False,
    include_coordinator: bool = False,
    include_documents: bool = False,
) -> list[Path]:
    require_supported_client(client, version)
    definition = client_definition(client, version)
    expected_optional = expected_optional_dependencies(client, version)
    paths = npm_tarballs(directory, version, client)
    for path in paths:
        metadata, names = npm_package_metadata(path)
        expected_name = definition.npm_root_package
        expected_binaries = None
        for platform, binaries in npm_platforms(
            client,
            version,
            include_casework=include_casework,
            include_messaging=include_messaging,
            include_scheduling=include_scheduling,
            include_render=include_render,
            include_coordinator=include_coordinator,
            include_documents=include_documents,
        ):
            if path.name == f"{definition.npm_tarball_stem}-{platform}-{version}.tgz":
                expected_name = f"{definition.npm_root_package}-{platform}"
                expected_binaries = binaries
                break
        if metadata.get("name") != expected_name or metadata.get("version") != version:
            raise ClientRegistryError(
                f"npm package {path.name} has the wrong name or version"
            )
        if "package/LICENSE" not in names:
            raise ClientRegistryError(f"npm package {path.name} has no LICENSE")
        native_members = sorted(name for name in names if name.endswith(".node"))
        if expected_binaries is None:
            if native_members:
                raise ClientRegistryError(
                    "root npm package must not contain a native binary"
                )
            if client == "stack":
                casework_members = {
                    "package/casework/client.js",
                    "package/casework/client.d.ts",
                    "package/casework/index.js",
                    "package/casework/index.d.ts",
                }
                exposed_casework = any(
                    name.startswith("package/casework/") for name in names
                )
                casework_expected = includes_casework(
                    version, include_casework=include_casework
                )
                missing_casework = casework_members - names
                if casework_expected and missing_casework:
                    raise ClientRegistryError(
                        f"root npm package {path.name} has an incomplete casework facade: "
                        f"{sorted(missing_casework)!r}"
                    )
                if not casework_expected and exposed_casework:
                    raise ClientRegistryError(
                        f"root npm package {path.name} unexpectedly exposes the casework facade"
                    )
                selected = {
                    binding_id(namespace) for namespace in stack_node_namespaces(
                        version, include_casework=include_casework, include_messaging=include_messaging,
                        include_scheduling=include_scheduling, include_render=include_render,
                        include_coordinator=include_coordinator, include_documents=include_documents,
                    )
                }
                for product in (*RENAMED_CLIENTS, *CURRENT_BINDINGS, "coordinator", "documents"):
                    members = {f"package/{product}/{name}" for name in
                               ("client.js", "client.d.ts", "index.js", "index.d.ts")}
                    exposed = (
                        any(name.startswith(f"package/{product}/") for name in names)
                        or product in metadata.get("files", [])
                        or f"./{product}" in metadata.get("exports", {})
                    )
                    if product in selected and members - names:
                        raise ClientRegistryError(f"root npm package has an incomplete {product} facade")
                    if product not in selected and exposed:
                        raise ClientRegistryError(f"root npm package unexpectedly exposes the {product} facade")
            if metadata.get("optionalDependencies") != expected_optional:
                raise ClientRegistryError(
                    "root npm package does not bind the exact platform versions"
                )
        elif native_members != sorted(
            f"package/{binary}" for binary in expected_binaries
        ):
            raise ClientRegistryError(
                f"platform npm package {path.name} has the wrong native payload"
            )
    return paths


def validate_wheels(
    directory: Path,
    version: str,
    client: str,
    *,
    include_casework: bool = False,
    include_messaging: bool = False,
    include_scheduling: bool = False,
    include_render: bool = False,
    include_coordinator: bool = False,
) -> list[Path]:
    require_supported_client(client, version)
    definition = client_definition(client)
    paths = wheel_paths(directory, version, client)
    for path in paths:
        if not path.is_file() or path.is_symlink():
            raise ClientRegistryError(f"Python wheel is missing: {path.name}")
        try:
            with zipfile.ZipFile(path) as archive:
                entries = archive.infolist()
                if len(entries) > MAXIMUM_ARCHIVE_MEMBERS:
                    raise ClientRegistryError(
                        f"Python wheel {path.name} has too many members"
                    )
                if (
                    sum(entry.file_size for entry in entries)
                    > MAXIMUM_ARCHIVE_UNCOMPRESSED_BYTES
                ):
                    raise ClientRegistryError(
                        f"Python wheel {path.name} exceeds the unpacked size bound"
                    )
                names = [str(_safe_archive_name(entry.filename)) for entry in entries]
        except (OSError, zipfile.BadZipFile) as exc:
            raise ClientRegistryError(
                f"cannot read Python wheel {path.name}: {exc}"
            ) from exc
        if len(names) != len(set(names)):
            raise ClientRegistryError(f"Python wheel {path.name} repeats a member")
        if client == "stack":
            expected_namespaces = stack_python_namespaces(
                version,
                include_casework=include_casework,
                include_messaging=include_messaging,
                include_scheduling=include_scheduling,
                include_render=include_render,
                include_coordinator=include_coordinator,
            )
            for namespace in expected_namespaces:
                prefix = f"registry_client/{namespace}/"
                if not any(name.startswith(prefix) for name in names):
                    raise ClientRegistryError(
                        f"Python wheel {path.name} has no {namespace} namespace"
                    )
            for binding in ("casework", *RENAMED_CLIENTS, *CURRENT_BINDINGS, "coordinator", "documents"):
                namespace = binding.replace("-", "_")
                if namespace not in expected_namespaces and any(
                    name.startswith(f"registry_client/{namespace}/") for name in names
                ):
                    raise ClientRegistryError(
                        f"Python wheel {path.name} unexpectedly contains the {namespace} namespace"
                    )
        metadata_names = [
            name for name in names if name.endswith(".dist-info/METADATA")
        ]
        if len(metadata_names) != 1:
            raise ClientRegistryError(
                f"Python wheel {path.name} must contain one METADATA file"
            )
        with zipfile.ZipFile(path) as archive:
            metadata_bytes = archive.read(metadata_names[0])
        if len(metadata_bytes) > 1024 * 1024:
            raise ClientRegistryError(f"Python wheel {path.name} METADATA is too large")
        try:
            metadata = email.parser.BytesParser().parsebytes(metadata_bytes)
        except (TypeError, ValueError) as exc:
            raise ClientRegistryError(
                f"Python wheel {path.name} METADATA is malformed"
            ) from exc
        if (
            metadata.get("Name") != definition.pypi_project
            or metadata.get("Version") != version
        ):
            raise ClientRegistryError(
                f"Python wheel {path.name} has the wrong name or version"
            )
    return paths


def validate_distribution(
    directory: Path,
    version: str,
    client: str,
    *,
    include_casework: bool = False,
    include_messaging: bool = False,
    include_scheduling: bool = False,
    include_render: bool = False,
    include_coordinator: bool = False,
    include_documents: bool = False,
) -> None:
    require_supported_client(client, version)
    validate_npm_packages(
        directory,
        version,
        client,
        include_casework=include_casework,
        include_messaging=include_messaging,
        include_scheduling=include_scheduling,
        include_render=include_render,
        include_coordinator=include_coordinator,
        include_documents=include_documents,
    )
    validate_wheels(
        directory,
        version,
        client,
        include_casework=include_casework,
        include_messaging=include_messaging,
        include_scheduling=include_scheduling,
        include_render=include_render,
        include_coordinator=include_coordinator,
    )


def npm_registry_state(
    tarball: Path,
    metadata: Any | None,
) -> str:
    package, _names = npm_package_metadata(tarball)
    name = package.get("name")
    version = package.get("version")
    if not isinstance(name, str) or not isinstance(version, str):
        raise ClientRegistryError(f"npm package {tarball.name} has invalid identity")
    if metadata is None:
        return "absent"
    if not isinstance(metadata, dict):
        raise ClientRegistryError(f"npm registry metadata for {name} is malformed")
    dist = metadata.get("dist")
    if metadata.get("name") != name or metadata.get("version") != version:
        raise ClientRegistryError(f"npm registry identity differs for {name}@{version}")
    if not isinstance(dist, dict) or dist.get("integrity") != npm_integrity(tarball):
        raise ClientRegistryError(
            f"npm registry bytes differ for immutable {name}@{version}"
        )
    return "present"


def pypi_registry_state(
    wheels: list[Path],
    version: str,
    metadata: Any | None,
    client: str,
) -> str:
    require_supported_client(client, version)
    definition = client_definition(client)
    expected = {path.name: sha256_file(path) for path in wheels}
    if metadata is None:
        return "absent"
    if not isinstance(metadata, dict):
        raise ClientRegistryError("PyPI registry metadata is malformed")
    info = metadata.get("info")
    urls = metadata.get("urls")
    if (
        not isinstance(info, dict)
        or info.get("name") != definition.pypi_project
        or info.get("version") != version
        or not isinstance(urls, list)
    ):
        raise ClientRegistryError("PyPI registry identity is malformed")
    observed: dict[str, str] = {}
    for entry in urls:
        if not isinstance(entry, dict):
            raise ClientRegistryError("PyPI release file metadata is malformed")
        name = entry.get("filename")
        digests = entry.get("digests")
        if not isinstance(name, str) or not isinstance(digests, dict):
            raise ClientRegistryError("PyPI release file metadata is malformed")
        digest = digests.get("sha256")
        if name in observed or not isinstance(digest, str):
            raise ClientRegistryError("PyPI release repeats or omits a file digest")
        observed[name] = digest
    unexpected = set(observed) - set(expected)
    if unexpected:
        raise ClientRegistryError(
            f"PyPI release contains unexpected immutable files: {sorted(unexpected)!r}"
        )
    for name, digest in observed.items():
        if expected[name] != digest:
            raise ClientRegistryError(
                f"PyPI registry bytes differ for immutable {name}"
            )
    return "present" if observed == expected else "partial"


def fetch_json(url: str) -> Any | None:
    request = urllib.request.Request(
        url,
        headers={"Accept": "application/json", "User-Agent": "registry-stack-release"},
    )
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            if response.status != 200:
                raise ClientRegistryError(
                    f"registry returned unexpected HTTP {response.status}"
                )
            body = response.read(MAXIMUM_REGISTRY_METADATA_BYTES + 1)
            if len(body) > MAXIMUM_REGISTRY_METADATA_BYTES:
                raise ClientRegistryError("registry metadata exceeds the size bound")
            return json.loads(body)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return None
        raise ClientRegistryError(
            f"registry request failed with HTTP {exc.code}"
        ) from exc
    except (OSError, json.JSONDecodeError) as exc:
        raise ClientRegistryError(f"registry request failed: {exc}") from exc


def npm_metadata(tarball: Path) -> Any | None:
    package, _names = npm_package_metadata(tarball)
    name = package.get("name")
    version = package.get("version")
    if not isinstance(name, str) or not isinstance(version, str):
        raise ClientRegistryError(f"npm package {tarball.name} has invalid identity")
    encoded = urllib.parse.quote(name, safe="")
    return fetch_json(f"https://registry.npmjs.org/{encoded}/{version}")


def pypi_metadata(version: str, client: str) -> Any | None:
    project = client_definition(client).pypi_project
    return fetch_json(f"https://pypi.org/pypi/{project}/{version}/json")


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    web_name = subparsers.add_parser("web-npm-name")
    web_name.add_argument("--version", required=True)
    web_validate = subparsers.add_parser("validate-web-npm")
    web_validate.add_argument("--version", required=True)
    web_validate.add_argument("--directory", type=Path, required=True)
    validate = subparsers.add_parser("validate-dist")
    validate.add_argument("--directory", type=Path, required=True)
    validate.add_argument("--version", required=True)
    validate.add_argument("--client", choices=sorted(CLIENTS), required=True)
    validate.add_argument("--include-casework", action="store_true")
    add_binding_options(validate)
    validate.add_argument("--include-coordinator", action="store_true")
    validate.add_argument("--include-documents", action="store_true")
    bind = subparsers.add_parser("bind-optional-deps")
    bind.add_argument("--package-json", type=Path, required=True)
    bind.add_argument("--version", required=True)
    bind.add_argument("--client", choices=sorted(CLIENTS), required=True)
    add_binding_options(bind)
    for product in ("casework", "coordinator", "documents"):
        bind.add_argument(f"--include-{product}", action="store_true")
    npm = subparsers.add_parser("npm-state")
    npm.add_argument("--tarball", type=Path, required=True)
    pypi = subparsers.add_parser("pypi-state")
    pypi.add_argument("--directory", type=Path, required=True)
    pypi.add_argument("--version", required=True)
    pypi.add_argument("--client", choices=sorted(CLIENTS), required=True)
    pypi.add_argument("--include-casework", action="store_true")
    add_binding_options(pypi)
    pypi.add_argument("--include-coordinator", action="store_true")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    try:
        if hasattr(args, "include_messaging"):
            check_binding_options(args, args.version)
        if args.command == "web-npm-name":
            print(web_npm_tarball(args.version) or "")
        elif args.command == "validate-web-npm":
            print(validate_web_npm(args.directory, args.version).name)
        elif args.command == "validate-dist":
            validate_distribution(
                args.directory,
                args.version,
                args.client,
                include_casework=args.include_casework,
                include_messaging=args.include_messaging,
                include_scheduling=args.include_scheduling,
                include_render=args.include_render,
                include_coordinator=args.include_coordinator,
                include_documents=args.include_documents,
            )
            print("validated")
        elif args.command == "bind-optional-deps":
            bind_optional_dependencies(args.package_json, args.version, args.client,
                include_casework=args.include_casework, include_messaging=args.include_messaging,
                include_scheduling=args.include_scheduling, include_render=args.include_render,
                include_coordinator=args.include_coordinator, include_documents=args.include_documents)
            print("bound")
        elif args.command == "npm-state":
            print(npm_registry_state(args.tarball, npm_metadata(args.tarball)))
        elif args.command == "pypi-state":
            wheels = validate_wheels(
                args.directory,
                args.version,
                args.client,
                include_casework=args.include_casework,
                include_messaging=args.include_messaging,
                include_scheduling=args.include_scheduling,
                include_render=args.include_render,
                include_coordinator=args.include_coordinator,
            )
            print(
                pypi_registry_state(
                    wheels,
                    args.version,
                    pypi_metadata(args.version, args.client),
                    args.client,
                )
            )
    except ClientRegistryError as exc:
        print(f"client registry error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
