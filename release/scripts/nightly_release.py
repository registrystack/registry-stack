#!/usr/bin/env python3
"""Build and publish an opt-in nightly channel without replacing release bytes."""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import additional_installers  # noqa: E402
import release_candidate  # noqa: E402
import release_roster  # noqa: E402


ROOT = Path(__file__).resolve().parents[2]
REPOSITORY = "registrystack/registry-stack"
SCHEMA_V1 = "registry-stack.nightly.v1"
SCHEMA_V2 = "registry-stack.nightly.v2"
SCHEMA = SCHEMA_V2
CHANNEL = "nightly-channel"
# A nightly is one immutable roster. Hold the whole build until package
# onboarding and digest-bound reviews are approved. Lift each hold in source.
HELD_NIGHTLY_IMAGES = frozenset({
    "booking", "notifications", "registry-document-generation",
    release_roster.SERVICE_RUNTIME, release_roster.SERVICE_TOOLS,
})
ADVISORY_REMINDER_DAYS = 30
TAG = re.compile(
    r"^v((?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*))-nightly\.([0-9]{8})\.([0-9a-f]{40})$"
)
INSTALLERS = {
    "breg": ("registry-breg", "BREG", ("breg", "bregctl")),
    "evidencectl": (
        "registry-evidencectl",
        "EVIDENCECTL",
        ("evidence", "evidencectl", "evidence-oid4vci"),
    ),
    "casework": ("registry-casework", "CASEWORK", ("casework", "caseworkctl")),
    "scheduling": ("registry-scheduling", "SCHEDULING", ("schedulingctl",)),
}
PRODUCT_VERSION_MANIFESTS = {
    "discovery": "crates/registry-discovery/Cargo.toml",
    "discoveryctl": "crates/registry-discoveryctl/Cargo.toml",
}
# This binary intentionally exposes the Cargo package version. Nightly source
# identity remains authenticated by nightly.json, its asset name, and checksum.
BASE_VERSION_BINARIES = frozenset({"registry-language-server"})
HISTORICAL_INSTALLERS = INSTALLERS | {
    "relay": ("registry-relay-v2", "RELAY", ("relay", "relayctl")),
}
V2_ROSTER_PROFILE = "registry-stack.nightly-roster.v2.0"
# Schema v2 names one frozen publication contract. Keep this inventory literal:
# deriving it from the checkout would let an older public manifest change meaning
# when the source roster evolves. An incompatible inventory requires a new
# schema/profile and reader branch.
V2_IMAGES = (
    "breg",
    "breg-mcp",
    "breg-review",
    "casework",
    "discovery",
    "evidence",
    "evidence-oid4vci",
    "messaging",
    "registry-render",
    "scheduling",
)
V2_INSTALLERS = ("breg", "casework", "evidencectl", "scheduling")
V2_PAYLOAD_TEMPLATES = (
    "THIRD_PARTY_NOTICES",
    "breg-mcp-{tag}-linux-amd64",
    "breg-mcp-{tag}-linux-arm64",
    "breg-mcp-{tag}-macos-arm64.tar.gz",
    "breg-review-{tag}-linux-amd64",
    "breg-review-{tag}-linux-arm64",
    "breg-review-{tag}-macos-arm64.tar.gz",
    "breg-{tag}-linux-amd64",
    "breg-{tag}-linux-arm64",
    "breg-{tag}-macos-arm64.tar.gz",
    "bregctl-{tag}-linux-amd64",
    "bregctl-{tag}-linux-arm64",
    "bregctl-{tag}-macos-arm64.tar.gz",
    "casework-{tag}-linux-amd64",
    "casework-{tag}-linux-arm64",
    "casework-{tag}-macos-arm64.tar.gz",
    "caseworkctl-{tag}-linux-amd64",
    "caseworkctl-{tag}-linux-arm64",
    "caseworkctl-{tag}-macos-arm64.tar.gz",
    "discovery-{tag}-linux-amd64",
    "discoveryctl-{tag}-linux-amd64",
    "evidence-oid4vci-{tag}-linux-amd64",
    "evidence-oid4vci-{tag}-linux-arm64",
    "evidence-oid4vci-{tag}-macos-arm64.tar.gz",
    "evidence-{tag}-linux-amd64",
    "evidence-{tag}-linux-arm64",
    "evidence-{tag}-macos-arm64.tar.gz",
    "evidencectl-{tag}-linux-amd64",
    "evidencectl-{tag}-linux-arm64",
    "evidencectl-{tag}-macos-arm64.tar.gz",
    "messaging-{tag}-linux-amd64",
    "messagingctl-{tag}-linux-amd64",
    "registry-manifest-{tag}-linux-amd64",
    "registry-render-{tag}-linux-amd64",
    "scheduling-{tag}-linux-amd64",
    "schedulingctl-{tag}-linux-amd64",
    "schedulingctl-{tag}-linux-arm64",
    "schedulingctl-{tag}-macos-arm64.tar.gz",
)
# Profile v2.1 is the frozen v2.0 inventory plus Registry Coordinator, which
# joins from the release that release_roster.COORDINATOR_FIRST_RELEASE names.
# A manifest keeps the meaning of the profile it records, so a v2.0 nightly
# built from the same base version before Coordinator joined stays readable.
V2_1_ROSTER_PROFILE = "registry-stack.nightly-roster.v2.1"
V2_1_IMAGES = tuple(sorted((*V2_IMAGES, "coordinator")))
V2_1_PAYLOAD_TEMPLATES = tuple(
    sorted(
        (
            *V2_PAYLOAD_TEMPLATES,
            "coordinator-{tag}-linux-amd64",
            "coordinatorctl-{tag}-linux-amd64",
        )
    )
)
V2_2_ROSTER_PROFILE = "registry-stack.nightly-roster.v2.2"
V2_2_INSTALLERS = (
    "breg", "breg-mcp", "breg-review", "casework", "coordinator", "discovery",
    "evidencectl", "messaging", "registry-manifest", "registry-render", "scheduling",
)
# Keep published inventories frozen, including the standalone Manifest CLI and
# the rstack launcher on every supported platform. The rstack installer remains
# numbered-release-only because it requires that channel's component manifest.
# Coordinator binaries do not imply approval of its separately held image.
V2_2_PAYLOAD_TEMPLATES = tuple(sorted((
    *V2_PAYLOAD_TEMPLATES,
    "scheduling-{tag}-linux-arm64", "scheduling-{tag}-macos-arm64.tar.gz",
    "messaging-{tag}-linux-arm64", "messaging-{tag}-macos-arm64.tar.gz",
    "messagingctl-{tag}-linux-arm64", "messagingctl-{tag}-macos-arm64.tar.gz",
    "discovery-{tag}-linux-arm64", "discovery-{tag}-macos-arm64.tar.gz",
    "discoveryctl-{tag}-linux-arm64", "discoveryctl-{tag}-macos-arm64.tar.gz",
    "registry-render-{tag}-linux-arm64", "registry-render-{tag}-macos-arm64.tar.gz",
    "registry-manifest-{tag}-linux-arm64", "registry-manifest-{tag}-macos-arm64",
    "rstack-{tag}-linux-amd64", "rstack-{tag}-linux-arm64", "rstack-{tag}-macos-arm64.tar.gz",
    "coordinator-{tag}-linux-amd64", "coordinator-{tag}-linux-arm64", "coordinator-{tag}-macos-arm64.tar.gz",
    "coordinatorctl-{tag}-linux-amd64", "coordinatorctl-{tag}-linux-arm64", "coordinatorctl-{tag}-macos-arm64.tar.gz",
)))
V2_3_ROSTER_PROFILE = "registry-stack.nightly-roster.v2.3"
# Adapter binaries and their installer join from the release that
# release_roster.ADAPTER_FIRST_RELEASE names; the facade has no image.
V2_4_ROSTER_PROFILE = "registry-stack.nightly-roster.v2.4"
V2_4_INSTALLERS = tuple(sorted((*V2_2_INSTALLERS, "adapter")))
V2_4_PAYLOAD_TEMPLATES = tuple(sorted((
    *V2_2_PAYLOAD_TEMPLATES,
    "adapter-{tag}-linux-amd64", "adapter-{tag}-linux-arm64", "adapter-{tag}-macos-arm64.tar.gz",
    "adapterctl-{tag}-linux-amd64", "adapterctl-{tag}-linux-arm64", "adapterctl-{tag}-macos-arm64.tar.gz",
)))
V2_5_ROSTER_PROFILE = "registry-stack.nightly-roster.v2.5"
V2_6_ROSTER_PROFILE = "registry-stack.nightly-roster.v2.6"
V2_6_PAYLOAD_TEMPLATES = tuple(
    sorted(
        (
            *V2_4_PAYLOAD_TEMPLATES,
            "registry-language-server-{tag}-linux-amd64",
            "registry-language-server-{tag}-macos-arm64.tar.gz",
        )
    )
)
V2_7_ROSTER_PROFILE = "registry-stack.nightly-roster.v2.7"
# Document Store binaries and their installer join from the base version that
# release_roster.DOCUMENTS_FIRST_RELEASE names. Nightlies never carry its image.
V2_8_ROSTER_PROFILE = "registry-stack.nightly-roster.v2.8"
V2_8_INSTALLERS = tuple(sorted((*V2_4_INSTALLERS, "documents")))
V2_8_PAYLOAD_TEMPLATES = tuple(
    sorted(
        (
            *V2_6_PAYLOAD_TEMPLATES,
            "documents-{tag}-linux-amd64",
            "documents-{tag}-linux-arm64",
            "documents-{tag}-macos-arm64.tar.gz",
            "documentsctl-{tag}-linux-amd64",
            "documentsctl-{tag}-linux-arm64",
            "documentsctl-{tag}-macos-arm64.tar.gz",
        )
    )
)
V2_9_ROSTER_PROFILE = "registry-stack.nightly-roster.v2.9"
# Earlier nightlies from the same base version retain their recorded profile.
V2_10_ROSTER_PROFILE = "registry-stack.nightly-roster.v2.10"
V2_10_INSTALLERS = tuple(name for name in V2_8_INSTALLERS if name != "coordinator")
V2_10_PAYLOAD_TEMPLATES = tuple(
    name for name in V2_8_PAYLOAD_TEMPLATES
    if not name.startswith(("coordinator-", "coordinatorctl-"))
)
# This profile freezes new asset stems without reinterpreting v2.10.
V2_11_ROSTER_PROFILE = "registry-stack.nightly-roster.v2.11"
V2_11_NAMES = {
    "messaging": "notifications",
    "messagingctl": "notificationsctl",
    "registry-render": "registry-document-generation",
    "scheduling": "booking",
    "schedulingctl": "bookingctl",
}
V2_11_IMAGES = tuple(sorted(V2_11_NAMES.get(name, name) for name in V2_IMAGES))
V2_11_INSTALLERS = tuple(sorted(V2_11_NAMES.get(name, name) for name in V2_10_INSTALLERS))
V2_11_PAYLOAD_TEMPLATES = tuple(sorted(
    V2_11_NAMES.get(stem, stem) + separator + rest
    for stem, separator, rest in (name.partition("-{tag}") for name in V2_10_PAYLOAD_TEMPLATES)
))
# The pair adds two amd64 images without adding native downloads.
V2_12_ROSTER_PROFILE = "registry-stack.nightly-roster.v2.12"
V2_12_IMAGES = tuple(sorted((*V2_11_IMAGES, "registry-service-runtime", "registry-service-tools")))
V2_13_ROSTER_PROFILE = "registry-stack.nightly-roster.v2.13"
V2_13_PAYLOAD_TEMPLATES = tuple(sorted((
    *V2_11_PAYLOAD_TEMPLATES,
    "flow-{tag}-linux-amd64", "flow-{tag}-linux-arm64", "flow-{tag}-macos-arm64.tar.gz",
    "flow-host-{tag}-linux-amd64", "flow-host-{tag}-linux-arm64", "flow-host-{tag}-macos-arm64.tar.gz",
    "flow-runtime-{tag}-linux-amd64", "flow-runtime-{tag}-linux-arm64", "flow-runtime-{tag}-macos-arm64.tar.gz",
)))
# The citizen gateway and its confirmation page change names and lose their
# images. v2.14 follows v2.11 and v2.15 follows v2.13, which stay as recorded.
V2_14_ROSTER_PROFILE = "registry-stack.nightly-roster.v2.14"
V2_15_ROSTER_PROFILE = "registry-stack.nightly-roster.v2.15"
V2_14_NAMES = {
    "breg-mcp": "registry-mcp",
    "breg-review": "confirmation",
}
V2_14_IMAGES, V2_15_IMAGES = (
    tuple(name for name in images if name not in V2_14_NAMES) for images in (V2_11_IMAGES, V2_12_IMAGES)
)
V2_14_INSTALLERS = tuple(sorted(V2_14_NAMES.get(name, name) for name in V2_11_INSTALLERS))
V2_14_PAYLOAD_TEMPLATES, V2_15_PAYLOAD_TEMPLATES = (
    tuple(sorted(
        V2_14_NAMES.get(stem, stem) + separator + rest
        for stem, separator, rest in (name.partition("-{tag}") for name in templates)
    ))
    for templates in (V2_11_PAYLOAD_TEMPLATES, V2_13_PAYLOAD_TEMPLATES)
)
# v2.16 follows v2.15 and publishes only the two shared images.
V2_16_ROSTER_PROFILE = "registry-stack.nightly-roster.v2.16"
V2_16_IMAGES = (
    "registry-service-runtime",
    "registry-service-tools",
)
V2_ROSTER_PROFILES = {
    V2_ROSTER_PROFILE: (V2_IMAGES, V2_INSTALLERS, V2_PAYLOAD_TEMPLATES),
    V2_1_ROSTER_PROFILE: (V2_1_IMAGES, V2_INSTALLERS, V2_1_PAYLOAD_TEMPLATES),
    V2_2_ROSTER_PROFILE: (V2_IMAGES, V2_2_INSTALLERS, V2_2_PAYLOAD_TEMPLATES),
    V2_3_ROSTER_PROFILE: (V2_1_IMAGES, V2_2_INSTALLERS, V2_2_PAYLOAD_TEMPLATES),
    V2_4_ROSTER_PROFILE: (V2_IMAGES, V2_4_INSTALLERS, V2_4_PAYLOAD_TEMPLATES),
    V2_5_ROSTER_PROFILE: (V2_1_IMAGES, V2_4_INSTALLERS, V2_4_PAYLOAD_TEMPLATES),
    V2_6_ROSTER_PROFILE: (V2_IMAGES, V2_4_INSTALLERS, V2_6_PAYLOAD_TEMPLATES),
    V2_7_ROSTER_PROFILE: (V2_1_IMAGES, V2_4_INSTALLERS, V2_6_PAYLOAD_TEMPLATES),
    V2_8_ROSTER_PROFILE: (V2_IMAGES, V2_8_INSTALLERS, V2_8_PAYLOAD_TEMPLATES),
    V2_9_ROSTER_PROFILE: (V2_1_IMAGES, V2_8_INSTALLERS, V2_8_PAYLOAD_TEMPLATES),
    V2_10_ROSTER_PROFILE: (V2_IMAGES, V2_10_INSTALLERS, V2_10_PAYLOAD_TEMPLATES),
    V2_11_ROSTER_PROFILE: (V2_11_IMAGES, V2_11_INSTALLERS, V2_11_PAYLOAD_TEMPLATES),
    V2_12_ROSTER_PROFILE: (V2_12_IMAGES, V2_11_INSTALLERS, V2_11_PAYLOAD_TEMPLATES),
    V2_13_ROSTER_PROFILE: (V2_12_IMAGES, V2_11_INSTALLERS, V2_13_PAYLOAD_TEMPLATES),
    V2_14_ROSTER_PROFILE: (V2_14_IMAGES, V2_14_INSTALLERS, V2_14_PAYLOAD_TEMPLATES),
    V2_15_ROSTER_PROFILE: (V2_15_IMAGES, V2_14_INSTALLERS, V2_15_PAYLOAD_TEMPLATES),
    V2_16_ROSTER_PROFILE: (V2_16_IMAGES, V2_14_INSTALLERS, V2_15_PAYLOAD_TEMPLATES),
}
INSTALLERS["booking"] = ("registry-booking", "BOOKING", ("bookingctl", "booking"))
INSTALLERS.update(release_roster.PREVIOUS_INSTALLERS)
INSTALLERS.update(release_roster.ADDITIONAL_INSTALLERS)
INSTALLERS["coordinator"] = release_roster.COORDINATOR_INSTALLER


class NightlyError(ValueError):
    """Refuse an invalid identity or incompatible public state."""


def run(*arguments: str, input: str | None = None) -> str:
    return subprocess.run(
        arguments, input=input, text=True, check=True, stdout=subprocess.PIPE
    ).stdout.strip()


def api(path: str, payload: dict | None = None) -> dict:
    arguments = ["gh", "api", path]
    if payload is not None:
        arguments += ["--method", "POST", "--input", "-"]
    return json.loads(
        run(*arguments, input=json.dumps(payload) if payload is not None else None)
    )


def optional_api(path: str) -> dict | None:
    # Only an explicit 404 means absence. Authentication and service failures
    # must never look like permission to create or replace public state.
    result = subprocess.run(
        ["gh", "api", "--include", path], text=True, capture_output=True,
        check=False,
    )
    if result.returncode:
        if re.search(r"^HTTP/\S+ 404\b", result.stdout, re.MULTILINE):
            return None
        raise NightlyError(f"GitHub lookup failed: {path}")
    return json.loads(result.stdout.split("\n\n", 1)[1])


def identity(tag: str) -> tuple[str, str]:
    match = TAG.fullmatch(tag)
    if match is None:
        raise NightlyError(
            "nightly tag must be v<base>-nightly.<YYYYMMDD>.<full source SHA>"
        )
    try:
        dt.datetime.strptime(match[2], "%Y%m%d")
    except ValueError as error:
        raise NightlyError("nightly tag has an invalid calendar date") from error
    return match[1], match[3]


def expected_binary_version(
    binary: str,
    nightly_version: str,
    *,
    root: Path | None = None,
) -> str:
    """Render one binary's version from the selected nightly source tree."""

    base_version, _ = identity(f"v{nightly_version}")
    if binary in BASE_VERSION_BINARIES:
        return base_version
    manifest_name = PRODUCT_VERSION_MANIFESTS.get(binary)
    if manifest_name is None:
        return nightly_version

    # Keep this import local so native builders can load identity() on older
    # Python runtimes that do not provide tomllib.
    import tomllib

    manifest_path = (root or ROOT) / manifest_name
    try:
        with manifest_path.open("rb") as handle:
            document = tomllib.load(handle)
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise NightlyError(
            f"cannot read explicit {binary} package version from {manifest_path}"
        ) from error
    package = document.get("package")
    package_version = package.get("version") if isinstance(package, dict) else None
    if (
        not isinstance(package_version, str)
        or re.fullmatch(
            r"(?:0|[1-9][0-9]*)\."
            r"(?:0|[1-9][0-9]*)\."
            r"(?:0|[1-9][0-9]*)",
            package_version,
        )
        is None
    ):
        raise NightlyError(
            f"{binary} package must declare an explicit canonical SemVer version"
        )
    suffix = nightly_version.removeprefix(base_version)
    return f"{package_version}{suffix}"


def expected_version_line(binary: str, version: str) -> str:
    """Return the complete --version line for a numbered or nightly executable."""
    if "-nightly." in version:
        version = expected_binary_version(binary, version)
    expected = f"{binary} {version}"
    if binary in {"registry-render", "registry-document-generation"}:
        expected += f" (typst {additional_installers.typst_pin()})"
    return expected


def digest(path: Path) -> str:
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def read_manifest(path: Path) -> dict:
    manifest = json.loads(path.read_text())
    base, sha = identity(manifest["tag"])
    schema = manifest.get("schema_version")
    if (
        manifest.get("base_version"),
        manifest.get("version"),
        manifest.get("source_sha"),
    ) != (base, manifest["tag"][1:], sha) or schema not in {SCHEMA_V1, SCHEMA_V2}:
        raise NightlyError("nightly manifest identity mismatch")
    assets = manifest.get("assets")
    if not isinstance(assets, list) or not assets:
        raise NightlyError("nightly manifest has no assets")
    names = set()
    for asset in assets:
        if not isinstance(asset, dict) or set(asset) != {"name", "sha256"}:
            raise NightlyError("invalid nightly asset record")
        name = asset["name"]
        if (
            not isinstance(name, str)
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", name)
            or name in names
            or not re.fullmatch(r"[0-9a-f]{64}", asset["sha256"])
        ):
            raise NightlyError("invalid or duplicate nightly asset")
        names.add(name)
    if not isinstance(manifest.get("images"), dict) or not manifest["images"]:
        raise NightlyError("nightly manifest has no images")
    if schema == SCHEMA_V1:
        expected_images = historical_image_names(base)
        if set(manifest["images"]) != set(expected_images):
            raise NightlyError("nightly image roster mismatch")
    else:
        roster = validate_v2_roster(manifest.get("roster"), manifest["tag"])
        if set(manifest["images"]) != set(roster["images"]):
            raise NightlyError("nightly image roster mismatch")
        expected_assets = set(roster["payloads"])
        for product in roster["installers"]:
            expected_assets.update(
                {f"{product}-{manifest['tag']}-install.sh", f"{product}-install.sh"}
            )
        for image in roster["images"]:
            expected_assets.update({f"{image}.grype.json", f"{image}.sbom.spdx.json"})
        if names != expected_assets:
            raise NightlyError("nightly asset roster differs from the recorded source roster")
    for name, reference in manifest["images"].items():
        if not re.fullmatch(
            rf"ghcr\.io/registrystack/{re.escape(name)}@sha256:[0-9a-f]{{64}}",
            reference,
        ):
            raise NightlyError("nightly image must be pinned to its public digest")
    return manifest


def image_names(version: str) -> list[str]:
    # Keep numbered-only images out of the frozen nightly roster.
    names = (
        release_candidate._candidate_image_names(version)
        - release_candidate.SESSION_RUNTIME_IMAGE_NAMES
        - release_candidate.COMPACT_RUNTIME_IMAGE_NAMES
        - release_candidate.EVIDENCE_OID4VP_RUNTIME_IMAGE_NAMES
        - {"functions-host"}
        - release_candidate.DOCUMENTS_RUNTIME_IMAGE_NAMES
    )
    parsed = tuple(int(part) for part in version.split("."))
    if not release_roster.standard_service_images(parsed):
        names -= release_candidate.SERVICE_RUNTIME_IMAGE_NAMES
    if not release_roster.coordinator_nightly_image_in_release(parsed):
        names -= release_candidate.COORDINATOR_RUNTIME_IMAGE_NAMES
    return sorted(names)


def historical_image_names(version: str) -> list[str]:
    """Return the v1 base-version roster, including pre-retirement Relay."""

    parsed = tuple(int(part) for part in version.split("."))
    # The v1 reader retains the individual images after the numbered switch.
    names = set(V2_11_IMAGES if parsed >= release_roster.PRODUCT_NAMES_FIRST_RELEASE else image_names(version))
    if parsed >= release_candidate.RELAY_V2_RELEASE_MINIMUM_VERSION:
        names.add("relay")
    return sorted(names)


def frozen_roster(profile: str, tag: str) -> dict:
    images, installers, templates = V2_ROSTER_PROFILES[profile]
    return {
        "profile": profile,
        "images": list(images),
        "installers": list(installers),
        "payloads": [template.format(tag=tag) for template in templates],
    }


def current_roster(version: str, tag: str) -> dict:
    base, _ = identity(tag)
    if base != version:
        raise NightlyError("nightly roster version does not match its tag")
    parsed = tuple(int(part) for part in version.split("."))
    if release_roster.standard_service_images(parsed):
        return frozen_roster(V2_16_ROSTER_PROFILE, tag)
    if parsed >= release_roster.PRODUCT_NAMES_FIRST_RELEASE:
        return frozen_roster(V2_14_ROSTER_PROFILE, tag)
    if parsed >= release_roster.COORDINATOR_RETIREMENT_RELEASE:
        return frozen_roster(V2_10_ROSTER_PROFILE, tag)
    if parsed >= release_roster.ALL_PLATFORMS_FIRST_RELEASE:
        coordinator_image = release_roster.coordinator_nightly_image_in_release(parsed)
        if release_roster.documents_in_release(parsed):
            return frozen_roster(
                V2_9_ROSTER_PROFILE if coordinator_image else V2_8_ROSTER_PROFILE,
                tag,
            )
        if release_roster.language_server_in_release(parsed):
            return frozen_roster(
                V2_7_ROSTER_PROFILE if coordinator_image else V2_6_ROSTER_PROFILE,
                tag,
            )
        if release_roster.adapter_in_release(parsed):
            profile = V2_5_ROSTER_PROFILE if coordinator_image else V2_4_ROSTER_PROFILE
        else:
            profile = V2_3_ROSTER_PROFILE if coordinator_image else V2_2_ROSTER_PROFILE
        return frozen_roster(profile, tag)
    if release_roster.coordinator_nightly_image_in_release(parsed):
        return frozen_roster(V2_1_ROSTER_PROFILE, tag)
    return frozen_roster(V2_ROSTER_PROFILE, tag)


def validate_v2_roster(value: object, tag: str) -> dict:
    if not isinstance(value, dict) or set(value) != {
        "profile",
        "images",
        "installers",
        "payloads",
    }:
        raise NightlyError("invalid nightly source roster")
    if value["profile"] not in V2_ROSTER_PROFILES:
        raise NightlyError("unknown nightly source roster profile")
    for field in ("images", "installers", "payloads"):
        items = value[field]
        if (
            not isinstance(items, list)
            or not items
            or not all(isinstance(item, str) for item in items)
            or items != sorted(set(items))
        ):
            raise NightlyError(f"invalid nightly roster {field}")
    base, _ = identity(tag)
    parsed = release_roster.parse_version(base)
    # The earlier profiles with both shared and individual images were scoped
    # to 0.64 and later. Only v2.16 brings the shared images to 0.63.
    if value["profile"] in (V2_12_ROSTER_PROFILE, V2_13_ROSTER_PROFILE, V2_15_ROSTER_PROFILE) and parsed < (0, 64, 0):
        raise NightlyError("nightly base predates the combined image roster")
    if value["profile"] == V2_16_ROSTER_PROFILE and not release_roster.standard_service_images(parsed):
        raise NightlyError("nightly base predates the standard service images")
    expected = frozen_roster(value["profile"], tag)
    if value != expected:
        raise NightlyError("nightly source roster differs from its frozen profile")
    return value


def channel_metadata() -> tuple[dict | None, str | None]:
    ref = optional_api(f"repos/{REPOSITORY}/git/ref/heads/{CHANNEL}")
    if ref is None:
        return None, None
    head = ref["object"]["sha"]
    content = api(f"repos/{REPOSITORY}/contents/nightly.json?ref={head}")
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "nightly.json"
        path.write_bytes(base64.b64decode(content["content"]))
        return read_manifest(path), head


def workspace_version() -> str:
    # Import locally so native builders that only read the nightly identity do
    # not need an interpreter that carries tomllib.
    import tomllib

    with (ROOT / "Cargo.toml").open("rb") as handle:
        return tomllib.load(handle)["workspace"]["package"]["version"]


def plan(output: Path) -> None:
    if (
        os.environ.get("GITHUB_REPOSITORY") != REPOSITORY
        or os.environ.get("GITHUB_REF") != "refs/heads/main"
        or os.environ.get("GITHUB_EVENT_NAME") not in {"schedule", "workflow_dispatch"}
    ):
        raise NightlyError(
            "nightly builds run only from this repository's protected main"
        )
    sha = os.environ.get("GITHUB_SHA", "")
    if not re.fullmatch(r"[0-9a-f]{40}", sha) or run("git", "rev-parse", "HEAD") != sha:
        raise NightlyError("checkout does not match the exact workflow source")
    if api(f"repos/{REPOSITORY}/branches/main")["commit"]["sha"] != sha:
        raise NightlyError(
            "main advanced before selection; dispatch again from current main"
        )
    version = workspace_version()
    today = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d")
    tag = f"v{version}-nightly.{today}.{sha}"
    identity(tag)
    previous, channel_head = channel_metadata()
    roster = current_roster(version, tag)
    if roster["images"] != image_names(version):
        raise NightlyError("nightly build images differ from the frozen source roster")
    arm64_images = bool(set(roster["images"]) - release_roster.SERVICE_COMMANDS.keys())
    held = HELD_NIGHTLY_IMAGES.intersection(roster["images"])
    if held:
        print(f"::notice::Nightly publication held for {', '.join(sorted(held))}")
    skip = bool(held) or (previous is not None and previous["source_sha"] == sha)
    plan_record = {
        "schema_version": SCHEMA,
        "tag": tag,
        "version": tag[1:],
        "base_version": version,
        "source_sha": sha,
        "created_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "channel_head": channel_head,
        "skip": skip,
        "roster": roster,
    }
    # Preserve the original metadata when reconciling an interrupted build.
    # Uploading nightly.json first makes that recovery identity discoverable.
    existing_release = (
        None if skip else optional_api(f"repos/{REPOSITORY}/releases/tags/{tag}")
    )
    if existing_release is not None and any(
        asset["name"] == "nightly.json" for asset in existing_release["assets"]
    ):
        with tempfile.TemporaryDirectory() as temporary:
            run(
                "gh",
                "release",
                "download",
                tag,
                "--repo",
                REPOSITORY,
                "--pattern",
                "nightly.json",
                "--dir",
                temporary,
            )
            original = read_manifest(Path(temporary) / "nightly.json")
        if original["tag"] != tag:
            raise NightlyError("existing nightly manifest names another build")
        plan_record["created_at"] = original["created_at"]
        plan_record["channel_head"] = original["channel_head"]
    # Require all release image destinations to be pre-provisioned. Actions
    # must not accidentally create public staging packages or private outputs.
    for name in [] if skip else roster["images"]:
        for package, visibility in ((name, "public"), (f"{name}-candidate", "private")):
            metadata = api(f"orgs/registrystack/packages/container/{package}")
            if (
                metadata.get("name") != package
                or metadata.get("visibility") != visibility
            ):
                raise NightlyError(f"{package} must be provisioned as {visibility}")
    output.write_text(json.dumps(plan_record, indent=2) + "\n")
    with Path(os.environ["GITHUB_OUTPUT"]).open("a") as handle:
        for key in ("tag", "version", "base_version", "source_sha"):
            handle.write(f"{key}={plan_record[key]}\n")
        handle.write(
            f"skip={str(skip).lower()}\nimage_names={' '.join(roster['images'])}\n"
            f"arm64_images={str(arm64_images).lower()}\n"
        )


def advisory_checker():
    """Load the release advisory checker for commands that read baselines."""

    spec = importlib.util.spec_from_file_location(
        "check_advisory_baselines", SCRIPT_DIR / "check-advisory-baselines.py"
    )
    checker = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = checker
    spec.loader.exec_module(checker)
    return checker


def advisory_expiry_report(today: dt.date) -> str:
    """Read the release image baselines and report dates without judging exposure."""
    checker = advisory_checker()
    suffix = "-advisory-baseline.json"
    images = set(image_names(workspace_version()))
    # Include baselines kept in the release inventory outside the current image roster.
    images.update(
        path.name.removesuffix(suffix)
        for path in (ROOT / "release/security").glob(f"*{suffix}")
    )
    by_expiry: dict[dt.date, list[tuple[str, str]]] = {}
    for image in sorted(images):
        path = release_candidate.advisory_baseline_path(ROOT, image)
        release_candidate._require_regular_file(path, f"{image} advisory baseline")
        baseline = checker.load_baseline(path)
        if baseline["service"] != image:
            raise NightlyError(f"{path.name} service must equal {image}")
        for exception in checker.baseline_exceptions(baseline):
            reviewed = checker.parse_date(exception["reviewed_at"], "reviewed_at")
            if reviewed <= today:
                expiry = checker.parse_date(exception["expires_at"], "expires_at")
                by_expiry.setdefault(expiry, []).append((image, exception["package"]))

    expiries = sorted(by_expiry)
    earliest = next((expiry for expiry in expiries if expiry >= today), None)
    lines = [
        "## Image advisory exception expiries",
        "",
        f"Inventory as of {today} UTC. Baselines checked: {len(images)}. "
        f"Advance reminder window is {ADVISORY_REMINDER_DAYS} days.",
        "",
        f"Earliest active expiry is {earliest}." if earliest else "No active image advisory exceptions.",
        "",
    ]
    for expiry in expiries:
        days = (expiry - today).days
        span = f"{abs(days)} {'day' if abs(days) == 1 else 'days'}"
        if days < 0:
            timing = f"expired {span} ago"
        elif days == 0:
            timing = "expires today"
        elif days <= ADVISORY_REMINDER_DAYS:
            timing = f"review due in {span}"
        else:
            timing = f"expires in {span}"
        entries = by_expiry[expiry]
        count = len(entries)
        image_count = len({image for image, _ in entries})
        packages = sorted({package for _, package in entries})
        lines.append(
            f"- **{expiry} ({timing}).** {count} {'exception' if count == 1 else 'exceptions'} "
            f"across {image_count} {'image' if image_count == 1 else 'images'}. "
            f"{'Package' if len(packages) == 1 else 'Packages'} {', '.join(packages)}."
        )
    return "\n".join(lines).rstrip()


def reviewed_advisories(baseline: Path | None) -> dict[tuple[str, str, str], str]:
    """Return the severity each current release advisory exception was reviewed at.

    The release advisory checker loads the baseline, so a baseline it cannot
    load is refused here. An exception outside its review dates is left out.
    """

    if baseline is None or not baseline.is_file():
        return {}
    checker = advisory_checker()
    today = dt.datetime.now(dt.timezone.utc).date()
    return {
        checker.exception_key(exception): str(exception["severity"])
        for exception in checker.baseline_exceptions(checker.load_baseline(baseline))
        if checker.parse_date(exception["reviewed_at"], "reviewed_at")
        <= today
        <= checker.parse_date(exception["expires_at"], "expires_at")
    }


def check_scan(path: Path, baseline: Path | None = None) -> None:
    """Refuse a stale scan, an unknown severity, or an unreviewed finding.

    A High or Critical finding passes only while the image's release advisory
    baseline holds a current exception for the same vulnerability, package and
    installed version at the same severity, and the scanner reports no fix. A
    finding the scanner reports twice, or without those three names, is refused.
    """

    reviewed = reviewed_advisories(baseline)
    report = json.loads(path.read_text())
    matches = report.get("matches")
    if not isinstance(matches, list):
        raise NightlyError("scanner did not return a complete matches array")
    database = report.get("descriptor", {}).get("db", {})
    built = database.get("built") or database.get("status", {}).get("built")
    if not isinstance(built, str):
        raise NightlyError("scanner did not identify its vulnerability database")
    age = dt.datetime.now(dt.timezone.utc) - dt.datetime.fromisoformat(
        built.replace("Z", "+00:00")
    )
    if not dt.timedelta(0) <= age <= dt.timedelta(days=3):
        raise NightlyError("scanner database must be current within three days")
    seen = set()
    for match in matches:
        severity = match.get("vulnerability", {}).get("severity")
        if severity not in {"Negligible", "Low", "Medium", "High", "Critical"}:
            raise NightlyError(
                "scanner finding has an unknown severity and needs review"
            )
        if severity not in {"High", "Critical"}:
            continue
        vulnerability = match["vulnerability"]
        artifact = match.get("artifact")
        if not isinstance(artifact, dict):
            artifact = {}
        key = (vulnerability.get("id"), artifact.get("name"), artifact.get("version"))
        finding = f"{key[0]} in {key[1]} {key[2]}"
        fix = vulnerability.get("fix")
        unfixed = (
            all(isinstance(part, str) for part in key)
            and isinstance(fix, dict)
            and fix.get("versions") == []
            and fix.get("state") in ("not-fixed", "wont-fix")
        )
        if not unfixed or str(reviewed.get(key, "")).casefold() != severity.casefold():
            raise NightlyError(
                f"{path.name}: nightly has a high or critical advisory without a "
                f"current release review: {finding}; fix it or review it in the "
                "image's release advisory baseline"
            )
        if key in seen:
            raise NightlyError(
                f"{path.name}: scanner reported {finding} more than once"
            )
        seen.add(key)


def assemble(
    plan_path: Path, directories: list[Path], images: Path, output: Path
) -> None:
    record = json.loads(plan_path.read_text())
    base, sha = identity(record["tag"])
    if base != record["base_version"] or sha != record["source_sha"]:
        raise NightlyError("build plan identity mismatch")
    output.mkdir()
    for directory in directories:
        # The merged canonical Linux bin carries the shard SHA256SUMS. It
        # authenticates the binaries beside it and is never published.
        shard_sums = None
        copied = {}
        for asset in sorted(directory.iterdir()):
            if (
                asset.name == "SHA256SUMS"
                and asset.is_file()
                and not asset.is_symlink()
            ):
                shard_sums = asset
                continue
            if (
                not asset.is_file()
                or asset.is_symlink()
                or not re.fullmatch(
                    rf"[a-z][a-z0-9-]*-{re.escape(record['tag'])}-(?:linux-(?:amd64|arm64)|macos-arm64)(?:\.tar\.gz)?",
                    asset.name,
                )
            ):
                raise NightlyError(f"unexpected nightly payload: {asset.name}")
            if (output / asset.name).exists():
                raise NightlyError(f"duplicate nightly payload: {asset.name}")
            shutil.copy2(asset, output / asset.name)
            copied[asset.name] = digest(output / asset.name)
        if shard_sums is not None:
            listed = {}
            for line in shard_sums.read_text().splitlines():
                checksum, separator, name = line.partition("  ")
                if not separator or name in listed:
                    raise NightlyError(f"invalid shard checksums in {directory}")
                listed[name] = checksum
            if listed != copied:
                raise NightlyError(f"shard checksums differ from {directory}")
    # Compare against the maintained release platform roster, changing only
    # the tag. A missing platform or binary cannot advance the channel.
    expected_roster = current_roster(base, record["tag"])
    if record.get("schema_version") != SCHEMA_V2 or record.get("roster") != expected_roster:
        raise NightlyError("build plan source roster mismatch")
    release_assets = release_candidate._release_payload_inventory(base, nightly=True)
    for name, kind in release_assets.items():
        if kind == "notice":
            notice = ROOT / name
            if not notice.is_file() or notice.is_symlink():
                raise NightlyError(f"release notice must be a regular file: {name}")
            shutil.copy2(notice, output / name)
    expected = set(record["roster"]["payloads"])
    if {path.name for path in output.iterdir()} != expected:
        raise NightlyError(
            "nightly binary roster differs from the release platform roster"
        )
    # Actions artifact transport resets file modes. Restore executable modes
    # only after the complete maintained binary roster has been validated.
    for name, kind in release_assets.items():
        if kind == "binary" and not name.endswith(".tar.gz"):
            (output / name.replace(f"v{base}", record["tag"])).chmod(0o755)
    for product in record["roster"]["installers"]:
        crate, _, _ = INSTALLERS[product]
        installer = (ROOT / "crates" / crate / "install.sh").read_text()
        if installer.count('default_version=""') != 1:
            raise NightlyError("installer pinning template changed")
        installer = installer.replace(
            'default_version=""', f'default_version="{record["tag"]}"'
        )
        for name in (f"{product}-{record['tag']}-install.sh", f"{product}-install.sh"):
            (output / name).write_text(installer)
            (output / name).chmod(0o755)
    image_references = {}
    for name in record["roster"]["images"]:
        reference = (images / f"{name}.digest").read_text().strip()
        if not re.fullmatch(
            rf"ghcr\.io/registrystack/{re.escape(name)}-candidate@sha256:[0-9a-f]{{64}}",
            reference,
        ):
            raise NightlyError("nightly staging image digest is invalid")
        image_references[name] = reference.replace(f"/{name}-candidate@", f"/{name}@")
        for suffix in ("grype.json", "sbom.spdx.json"):
            shutil.copy2(images / f"{name}.{suffix}", output / f"{name}.{suffix}")
        check_scan(
            images / f"{name}.grype.json",
            ROOT / "release" / "security" / f"{name}-advisory-baseline.json",
        )
    assets = [
        {"name": path.name, "sha256": digest(path)} for path in sorted(output.iterdir())
    ]
    record.pop("skip", None)
    record["assets"] = assets
    record["images"] = image_references
    (output / "nightly.json").write_text(json.dumps(record, indent=2) + "\n")
    # Include the manifest itself in SHA256SUMS without a self-referential hash.
    (output / "SHA256SUMS").write_text(
        "".join(f"{digest(path)}  {path.name}\n" for path in sorted(output.iterdir()))
    )
    read_manifest(output / "nightly.json")


def smoke(directory: Path) -> None:
    manifest = read_manifest(directory / "nightly.json")
    for asset in manifest["assets"]:
        name = asset["name"]
        if not name.endswith(f"-{manifest['tag']}-linux-amd64"):
            continue
        binary = name.removesuffix(f"-{manifest['tag']}-linux-amd64")
        expected = expected_version_line(binary, manifest["version"])
        if run(str((directory / name).resolve()), "--version") != expected:
            raise NightlyError(f"nightly {binary} reports another build identity")
    installers = (
        HISTORICAL_INSTALLERS
        if manifest["schema_version"] == SCHEMA_V1
        else {name: INSTALLERS[name] for name in manifest["roster"]["installers"]}
    )
    for product, (_, prefix, binaries) in installers.items():
        with tempfile.TemporaryDirectory(prefix="nightly-install-") as temporary:
            destination = Path(temporary) / "bin"
            environment = os.environ | {
                f"{prefix}_ASSET_DIR": str(directory.resolve()),
                f"{prefix}_INSTALL_DIR": str(destination),
            }
            subprocess.run(
                ["bash", str(directory / f"{product}-{manifest['tag']}-install.sh")],
                env=environment,
                check=True,
            )
            for binary in binaries + (
                ("scheduling",) if product == "scheduling" else ()
            ):
                expected = expected_version_line(binary, manifest["version"])
                if run(str(destination / binary), "--version") != expected:
                    raise NightlyError(f"installed {binary} reports another version")


def require_file_closure(directory: Path, manifest: dict) -> dict[str, str]:
    expected = {asset["name"]: asset["sha256"] for asset in manifest["assets"]}
    expected.update(
        {name: digest(directory / name) for name in ("nightly.json", "SHA256SUMS")}
    )
    if {path.name for path in directory.iterdir()} != set(expected):
        raise NightlyError("publication directory differs from the manifest")
    for name, checksum in expected.items():
        if (directory / name).is_symlink() or digest(directory / name) != checksum:
            raise NightlyError(f"publication checksum mismatch: {name}")
    checksums = "".join(
        f"{expected[name]}  {name}\n"
        for name in sorted(expected)
        if name != "SHA256SUMS"
    )
    if (directory / "SHA256SUMS").read_text() != checksums:
        raise NightlyError("SHA256SUMS differs from the manifest closure")
    return expected


def publish(directory: Path, layouts: Path) -> None:
    manifest = read_manifest(directory / "nightly.json")
    held = HELD_NIGHTLY_IMAGES.intersection(manifest["images"])
    if held:
        raise NightlyError(f"nightly publication held for {', '.join(sorted(held))}")
    expected = require_file_closure(directory, manifest)
    tag, sha = manifest["tag"], manifest["source_sha"]
    if (
        os.environ.get("GITHUB_SHA") != sha
        or os.environ.get("GITHUB_REF") != "refs/heads/main"
        or run("git", "rev-parse", "HEAD") != sha
    ):
        raise NightlyError(
            "publication must use the exact protected-main workflow source"
        )
    # Check all existing destinations before any mutation. Public bytes are
    # recoverable only by exact reconciliation, never --clobber or tag moves.
    ref = optional_api(f"repos/{REPOSITORY}/git/ref/tags/{tag}")
    if ref is not None and (ref["object"].get("sha"), ref["object"].get("type")) != (
        sha,
        "commit",
    ):
        raise NightlyError("nightly source tag already names a different object")
    release = optional_api(f"repos/{REPOSITORY}/releases/tags/{tag}")
    existing_assets = set()
    if release is not None:
        if release.get("tag_name") != tag or not release.get("prerelease"):
            raise NightlyError("nightly destination is not the matching prerelease")
        existing_assets = {asset["name"] for asset in release["assets"]}
        if len(existing_assets) != len(release["assets"]) or not existing_assets <= set(
            expected
        ):
            raise NightlyError("existing nightly has unexpected assets")
        with tempfile.TemporaryDirectory() as temporary:
            for name in sorted(existing_assets):
                run(
                    "gh",
                    "release",
                    "download",
                    tag,
                    "--repo",
                    REPOSITORY,
                    "--pattern",
                    name,
                    "--dir",
                    temporary,
                )
                if digest(Path(temporary) / name) != expected[name]:
                    raise NightlyError(
                        f"published nightly bytes differ: {name}; fix forward"
                    )
        if not release["draft"] and existing_assets != set(expected):
            raise NightlyError("public nightly asset roster is incomplete; fix forward")
    image_states = {}
    for name, reference in manifest["images"].items():
        metadata = api(f"orgs/registrystack/packages/container/{name}")
        if metadata.get("name") != name or metadata.get("visibility") != "public":
            raise NightlyError(
                f"{name} must remain a public pre-provisioned image package"
            )
        destination = f"ghcr.io/registrystack/{name}:{tag}"
        result = subprocess.run(
            ["crane", "digest", destination], text=True, capture_output=True,
            check=False,
        )
        if result.returncode and not (
            "MANIFEST_UNKNOWN" in result.stderr or "NAME_UNKNOWN" in result.stderr
        ):
            raise NightlyError(f"could not establish image destination state: {name}")
        current = result.stdout.strip() if result.returncode == 0 else None
        if current is not None and current != reference.split("@", 1)[1]:
            raise NightlyError(f"nightly image tag differs: {name}; fix forward")
        image_states[name] = current
    for name, current in image_states.items():
        if current is None:
            run(
                "oras",
                "cp",
                "--from-oci-layout",
                f"{layouts / (name + '.oci')}@{manifest['images'][name].split('@', 1)[1]}",
                f"ghcr.io/registrystack/{name}:{tag}",
            )
        if (
            run("crane", "digest", f"ghcr.io/registrystack/{name}:{tag}")
            != manifest["images"][name].split("@", 1)[1]
        ):
            raise NightlyError(f"published image digest mismatch: {name}")
    if ref is None:
        api(f"repos/{REPOSITORY}/git/refs", {"ref": f"refs/tags/{tag}", "sha": sha})
    if release is None:
        release = api(
            f"repos/{REPOSITORY}/releases",
            {
                "tag_name": tag,
                "target_commitish": sha,
                "name": f"Nightly {manifest['version']}",
                "body": f"Opt-in development build from `{sha}`. See release/NIGHTLY.md for installation and verification. Native client registries and numbered release docs are unchanged.",
                "draft": True,
                "prerelease": True,
                "make_latest": "false",
            },
        )
    missing = set(expected) - existing_assets
    for name in sorted(missing, key=lambda name: (name != "nightly.json", name)):
        run("gh", "release", "upload", tag, str(directory / name), "--repo", REPOSITORY)
    if release["draft"]:
        run(
            "gh",
            "release",
            "edit",
            tag,
            "--repo",
            REPOSITORY,
            "--draft=false",
            "--prerelease",
            "--latest=false",
        )
    # Authenticate the downloaded public closure before advancing the channel.
    with tempfile.TemporaryDirectory() as temporary:
        run("gh", "release", "download", tag, "--repo", REPOSITORY, "--dir", temporary)
        if {path.name for path in Path(temporary).iterdir()} != set(expected):
            raise NightlyError("public nightly asset roster mismatch")
        for name, checksum in expected.items():
            if digest(Path(temporary) / name) != checksum:
                raise NightlyError(f"public checksum mismatch: {name}")
    advance_channel(manifest, (directory / "nightly.json").read_text())


def advance_channel(manifest: dict, content: str) -> None:
    previous, head = channel_metadata()
    if head != manifest.get("channel_head"):
        if previous == manifest:
            return
        raise NightlyError(
            "nightly channel advanced during this build; refusing to move it backwards"
        )
    if head is None:
        # Create a metadata-only branch, rather than carrying the source tree.
        tree = api(
            f"repos/{REPOSITORY}/git/trees",
            {
                "tree": [
                    {
                        "path": "nightly.json",
                        "mode": "100644",
                        "type": "blob",
                        "content": content,
                    }
                ]
            },
        )
        parents = []
    else:
        base_tree = api(f"repos/{REPOSITORY}/git/commits/{head}")["tree"]["sha"]
        tree = api(
            f"repos/{REPOSITORY}/git/trees",
            {
                "base_tree": base_tree,
                "tree": [
                    {
                        "path": "nightly.json",
                        "mode": "100644",
                        "type": "blob",
                        "content": content,
                    }
                ],
            },
        )
        parents = [head]
    commit = api(
        f"repos/{REPOSITORY}/git/commits",
        {
            "message": (
                f"chore(release): advance nightly channel to {manifest['tag']}\n\n"
                "Signed-off-by: github-actions[bot] "
                "<41898282+github-actions[bot]@users.noreply.github.com>"
            ),
            "tree": tree["sha"],
            "parents": parents,
        },
    )
    if head is None:
        api(
            f"repos/{REPOSITORY}/git/refs",
            {"ref": f"refs/heads/{CHANNEL}", "sha": commit["sha"]},
        )
    else:
        run(
            "gh",
            "api",
            f"repos/{REPOSITORY}/git/refs/heads/{CHANNEL}",
            "--method",
            "PATCH",
            "--input",
            "-",
            input=json.dumps({"sha": commit["sha"], "force": False}),
        )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    subparsers.add_parser("plan").add_argument("--output", required=True, type=Path)
    scan_parser = subparsers.add_parser("check-scan")
    scan_parser.add_argument("report", type=Path)
    scan_parser.add_argument("--baseline", type=Path)
    reminder_parser = subparsers.add_parser(
        "advisory-expiry", help="report approaching image advisory exception expiries"
    )
    reminder_parser.add_argument(
        "--today", required=True, type=dt.date.fromisoformat, metavar="YYYY-MM-DD"
    )
    assemble_parser = subparsers.add_parser("assemble")
    assemble_parser.add_argument("--plan", required=True, type=Path)
    assemble_parser.add_argument("--binaries", required=True, type=Path, nargs="+")
    assemble_parser.add_argument("--images", required=True, type=Path)
    assemble_parser.add_argument("--output", required=True, type=Path)
    subparsers.add_parser("smoke").add_argument("directory", type=Path)
    expected_version_parser = subparsers.add_parser("expected-version")
    expected_version_parser.add_argument("binary")
    expected_version_parser.add_argument("nightly_version")
    publish_parser = subparsers.add_parser("publish")
    publish_parser.add_argument("directory", type=Path)
    publish_parser.add_argument("--layouts", required=True, type=Path)
    args = parser.parse_args()
    try:
        if args.command == "plan":
            plan(args.output)
        elif args.command == "check-scan":
            check_scan(args.report, args.baseline)
        elif args.command == "advisory-expiry":
            print(advisory_expiry_report(args.today))
        elif args.command == "assemble":
            assemble(args.plan, args.binaries, args.images, args.output)
        elif args.command == "smoke":
            smoke(args.directory)
        elif args.command == "expected-version":
            print(expected_binary_version(args.binary, args.nightly_version))
        else:
            publish(args.directory, args.layouts)
    except (NightlyError, KeyError, ValueError, subprocess.CalledProcessError) as error:
        print(f"nightly release refused: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
