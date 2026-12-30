#!/usr/bin/env python3
"""Release roster decisions shared by the release scripts and workflows.

``RENDER_FIRST_RELEASE`` and ``EVIDENCE_OID4VCI_IMAGE_FIRST_RELEASE`` name the
first release that ships the Registry Render binary and image and the
Evidence OID4VCI adapter image, respectively. The adapter binary predates its
image and remains in every historical payload that already shipped it.

``DISCOVERYCTL_FIRST_RELEASE`` names the first release that publishes the
Discovery packaging CLI beside the existing Discovery runtime binary.
``SCHEDULING_BINARY_FIRST_RELEASE`` adds the Scheduling runtime binary beside
its existing image and operator CLI. Both additions start in v0.38.0.
``DISCOVERY_POSITIONAL_PROJECT_INTRODUCED`` names the first release whose
``discoveryctl check`` and ``discoveryctl package`` take ``PROJECT``
positionally instead of ``--project``.
``DISCOVERY_TLS_TERMINATION_INTRODUCED`` names the first release whose
``discovery`` runtime file requires ``listener.tlsTermination``.

``RELAY_RETIREMENT_RELEASE`` is the first numbered release that omits Relay.
Historical numbered releases keep their original Relay inventory; current and
future release plans use the retained-product roster.

``BREG_SERVICES_FIRST_RELEASE`` is the single place that decides which release
first ships the two Base Registry Engine supporting services, the citizen MCP
gateway ``breg-mcp`` and the citizen review page ``breg-review``. Both join
the binary, image, and security-evidence rosters in v0.38.0. From
PRODUCT_NAMES_FIRST_RELEASE they ship as ``registry-mcp`` and ``confirmation``,
as binaries and installers, and as commands of the shared runtime image.

``MESSAGING_FIRST_RELEASE`` is the single place that decides which release
first ships the Registry Messaging binaries, image, rehearsal leg, and
security evidence. The unified Node and Python client facades add Messaging in
the same release. Those packaging surfaces join in v0.38.0, together with
Messaging's shared package activation contract.

``SCHEDULING_CLIENT_FIRST_RELEASE`` is the single place that decides which
release first adds the Registry Scheduling namespace and native bindings to the
unified Node and Python client packages. The Scheduling runtime, image, and
operator CLI already ship; only the client facades join, in v0.40.0.

``SCHEDULING_INSTALLER_FIRST_RELEASE`` is the single place that decides which
release first publishes the Registry Scheduling installer pair,
``scheduling-<tag>-install.sh`` and ``scheduling-install.sh``. It installs what
the release publishes per platform: the runtime and ``schedulingctl`` on Linux
amd64, ``schedulingctl`` alone on Linux arm64 and macOS arm64. It joins in
v0.42.0.

``COORDINATOR_CLIENT_FIRST_RELEASE`` is the single place that decides which
release first adds the Registry Coordinator namespace and native bindings to the
unified Node and Python client packages, beginning in v0.44.0. Client readiness
does not admit the runtime artifacts, which follow their own roster gates.

``COORDINATOR_BINARY_FIRST_RELEASE`` adds the runtime, operator CLI and
installer in v0.44.0. ``COORDINATOR_FIRST_RELEASE`` adds the numbered image
and its security evidence in v0.52.0. ``COORDINATOR_RETIREMENT_RELEASE``
ends all three rosters in v0.63.0. Frozen nightly profiles retain their
own inventory, including those built from the same base before retirement.

``ADAPTER_FIRST_RELEASE`` decides when the Registry Adapter binaries join the
Stack train: the ``adapter`` facade, the ``adapterctl`` author tool and their
installer, on every supported platform, from v0.46.0.
``ADAPTER_IMAGE_FIRST_RELEASE`` independently decides when the facade image and
its image-specific security evidence join. The image stays held until that
evidence is ready. The ``adapter-job`` host stays source-build only until its
release build enables a destination.

``LANGUAGE_SERVER_FIRST_RELEASE`` decides when the standalone Registry Stack
language server joins the Stack train for the editor hosts that consume it:
Linux amd64 and macOS arm64.

``DOCUMENTS_FIRST_RELEASE`` is the single place that decides which release
first ships the Registry Document Store binaries, ``documents`` and
``documentsctl``, on every supported platform, with their installer pair and
``rstack`` component, from v0.57.0. Nightlies carry them from the same base
version.
``DOCUMENTS_IMAGE_FIRST_RELEASE`` independently decides when the Document Store
image and its image-specific security evidence join, never ahead of the
binaries. It ships with the binaries from v0.57.0, after its package
identities were bootstrapped and its advisory baseline reviewed. Nightlies
never carry it.

``SERVICE_RUNTIME_IMAGE_FIRST_RELEASE`` selects the optional
``registry-service-runtime`` image and its evidence from v0.61.0. It adds no
standalone binary or installer. From STANDARD_SERVICE_IMAGES_FIRST_RELEASE
the runtime contains the existing Linux amd64 product binaries. The matching
tools image, both nightly images and all three native Flow executables join
at the same boundary. Flow uses the pair only, with no separate image.

``COMPACT_FIRST_RELEASE`` decides which numbered release first includes the
``registry-compact`` binary, which serves several products from one process,
from v0.61.0. It is for Linux amd64, the only platform with a production run
behind it, and ``rstack install compact`` installs it there.
``COMPACT_IMAGE_FIRST_RELEASE`` independently adds its image, never ahead of
the binary it packages. Nightlies carry neither.

``SESSION_FIRST_RELEASE`` decides which numbered release first includes the
``registry-session`` binary in the native platform builds, from v0.51.0. It is
a standalone release asset that ``rstack`` does not install.
``SESSION_IMAGE_FIRST_RELEASE`` adds the Session image, built from that
canonical Linux amd64 executable, from v0.52.0. The image and the frozen
nightly inventories are independent of the binary gate.

``EVIDENCE_OID4VP_FIRST_RELEASE`` names the first numbered release that ships
the ``evidence-oid4vp`` OpenID4VP verifier binary (on every supported platform)
and release image, starting in v0.56.1. Frozen nightly profiles keep their
existing inventory.

``PYTHON_311_ABI_FIRST_RELEASE`` is the single place that decides which
release first builds the Python client wheels against the Python 3.11 stable
ABI, which names them ``cp311-abi3``. Releases before v0.41.0 were built
against the Python 3.10 stable ABI and keep their ``cp310-abi3`` wheel names.
"""

from __future__ import annotations

import argparse
import re
import sys


BREG_SERVICES_FIRST_RELEASE: tuple[int, int, int] | None = (0, 38, 0)

MESSAGING_FIRST_RELEASE: tuple[int, int, int] | None = (0, 38, 0)

DISCOVERYCTL_FIRST_RELEASE: tuple[int, int, int] | None = (0, 38, 0)

# The first release whose `discoveryctl check` and `discoveryctl package` take
# `PROJECT` positionally instead of `--project` (CFG-CLI-1).
DISCOVERY_POSITIONAL_PROJECT_INTRODUCED: tuple[int, int, int] = (0, 60, 0)

# The first release whose Discovery runtime file requires
# `listener.tlsTermination`. Earlier releases refuse the unknown member.
DISCOVERY_TLS_TERMINATION_INTRODUCED: tuple[int, int, int] = (0, 61, 0)

SCHEDULING_BINARY_FIRST_RELEASE: tuple[int, int, int] | None = (0, 38, 0)

SCHEDULING_CLIENT_FIRST_RELEASE: tuple[int, int, int] | None = (0, 40, 0)

SCHEDULING_INSTALLER_FIRST_RELEASE: tuple[int, int, int] | None = (0, 42, 0)

# The first release with the unified local command and component manager.
RSTACK_FIRST_RELEASE: tuple[int, int, int] | None = (0, 44, 0)

# Existing releases retain their independently introduced client, binary and image rosters.
COORDINATOR_RETIREMENT_RELEASE = (0, 63, 0)
COORDINATOR_CLIENT_FIRST_RELEASE: tuple[int, int, int] | None = (0, 44, 0)

# Held until native facade and packaging checks pass; no image or binary inference.
RENDER_CLIENT_FIRST_RELEASE: tuple[int, int, int] | None = None

COORDINATOR_FIRST_RELEASE: tuple[int, int, int] | None = (0, 52, 0)
# The image never joined the published nightly roster.
COORDINATOR_NIGHTLY_IMAGE_FIRST_RELEASE: tuple[int, int, int] | None = None

DOCUMENTS_FIRST_RELEASE: tuple[int, int, int] | None = (0, 57, 0)

# Independent of the runtime and image. Only local Node candidates opt in.
DOCUMENTS_NODE_CLIENT_FIRST_RELEASE: tuple[int, int, int] | None = None
DOCUMENTS_IMAGE_FIRST_RELEASE: tuple[int, int, int] | None = (0, 57, 0)

SESSION_FIRST_RELEASE: tuple[int, int, int] | None = (0, 51, 0)
SESSION_IMAGE_FIRST_RELEASE: tuple[int, int, int] = (0, 52, 0)

SERVICE_RUNTIME_IMAGE_FIRST_RELEASE: tuple[int, int, int] | None = (0, 61, 0)

# Earlier releases retain the optional four-product launcher and individual
# product images. Frozen nightly profiles retain their own inventories.
STANDARD_SERVICE_IMAGES_FIRST_RELEASE = (0, 63, 0)
SERVICE_RUNTIME = "registry-service-runtime"
SERVICE_TOOLS = "registry-service-tools"
FLOW_BUILDS = (
    ("registry-flowctl", "flow"),
    ("registry-flow-host", "flow-host"),
    ("registry-flow", "flow-runtime"),
)
FLOW_BINARIES = tuple(binary for _, binary in FLOW_BUILDS)
EXPERIMENTAL_SERVICE_PRODUCTS = ("registry-mcp", "confirmation")
SERVICE_PRODUCTS = (
    "breg", "casework", "documents", "evidence", "flow-host", "notifications", "booking",
    "discovery", "registry-document-generation",
    *EXPERIMENTAL_SERVICE_PRODUCTS, "evidence-oid4vci", "evidence-oid4vp",
)
SERVICE_COMMANDS = {
    SERVICE_RUNTIME: SERVICE_PRODUCTS,
    # Evidence, Document Generation and the Flow host also expose operator commands.
    SERVICE_TOOLS: ("bregctl", "caseworkctl", "documentsctl", "evidencectl",
                    "notificationsctl", "bookingctl", "evidence", *FLOW_BINARIES,
                    "discoveryctl", "registry-document-generation"),
}

COMPACT_FIRST_RELEASE: tuple[int, int, int] | None = (0, 61, 0)
COMPACT_IMAGE_FIRST_RELEASE: tuple[int, int, int] | None = (0, 61, 0)

COORDINATOR_BINARY_FIRST_RELEASE: tuple[int, int, int] = (0, 44, 0)

ADAPTER_FIRST_RELEASE: tuple[int, int, int] | None = (0, 46, 0)

FUNCTIONS_HOST_IMAGE_FIRST_RELEASE = (0, 56, 1)

ADAPTER_IMAGE_FIRST_RELEASE: tuple[int, int, int] | None = None

LANGUAGE_SERVER_FIRST_RELEASE: tuple[int, int, int] | None = (0, 46, 1)

ALL_PLATFORMS_FIRST_RELEASE = (0, 44, 0)

# These are exact, first-party roster identifiers. Never apply this map to
# signed payloads, user input, or nightly manifests with a frozen profile.
PRODUCT_NAMES_FIRST_RELEASE = (0, 63, 0)
PRODUCT_NAMES = {
    "scheduling": "booking",
    "schedulingctl": "bookingctl",
    "registry-scheduling": "registry-booking",
    "registry-schedulingctl": "registry-bookingctl",
    "scheduling-installer": "booking-installer",
    "messaging": "notifications",
    "messagingctl": "notificationsctl",
    "registry-messaging": "registry-notifications",
    "registry-messagingctl": "registry-notificationsctl",
    "registry-render": "registry-document-generation",
    "render": "document-generation",
    # The library crate registry-breg-mcp keeps its name, only its program went.
    "breg-mcp": "registry-mcp",
    "breg-review": "confirmation",
    "registry-breg-review": "registry-confirmation",
}


def release_name(version: tuple[int, int, int], historical: str) -> str:
    """Select a product, crate or executable name for a numbered release."""
    if tuple(version) < PRODUCT_NAMES_FIRST_RELEASE:
        return historical
    return PRODUCT_NAMES.get(historical, historical)


# Each pair is built separately to retain the product's feature boundary.
_ORIGINAL_PLATFORM_BUILDS = (
    ("registry-scheduling", "scheduling"),
    ("registry-messaging", "messaging"),
    ("registry-messagingctl", "messagingctl"),
    ("registry-discovery", "discovery"),
    ("registry-discoveryctl", "discoveryctl"),
    ("registry-render", "registry-render"),
    ("registry-manifest-cli", "registry-manifest"),
    ("registry-coordinator", "coordinator"),
    ("registry-coordinator", "coordinatorctl"),
    ("registry-session", "registry-session"),
    ("registry-adapter", "adapter"),
    ("registry-adapterctl", "adapterctl"),
    ("registry-evidence-oid4vp", "evidence-oid4vp"),
    ("registry-documents", "documents"),
    ("registry-documentsctl", "documentsctl"),
)

ADDITIONAL_PLATFORM_BUILDS = tuple(
    (release_name(PRODUCT_NAMES_FIRST_RELEASE, crate), release_name(PRODUCT_NAMES_FIRST_RELEASE, binary))
    for crate, binary in _ORIGINAL_PLATFORM_BUILDS
)

# Only versioned readers need retired installers' metadata.
PREVIOUS_INSTALLERS = {
    "breg-mcp": ("registry-breg-mcp", "BREG_MCP", ("breg-mcp",)),
    "breg-review": ("registry-breg-review", "BREG_REVIEW", ("breg-review",)),
    "messaging": ("registry-messaging", "MESSAGING", ("messaging", "messagingctl")),
    "registry-render": ("registry-render", "REGISTRY_RENDER", ("registry-render",)),
}
COORDINATOR_INSTALLER = ("registry-coordinator", "COORDINATOR", ("coordinator", "coordinatorctl"))
ADDITIONAL_INSTALLERS = {
    "registry-mcp": ("registry-mcp", "REGISTRY_MCP", ("registry-mcp",)),
    "confirmation": ("registry-confirmation", "CONFIRMATION", ("confirmation",)),
    "notifications": ("registry-notifications", "NOTIFICATIONS", ("notifications", "notificationsctl")),
    "discovery": ("registry-discovery", "DISCOVERY", ("discovery", "discoveryctl")),
    "registry-document-generation": ("registry-document-generation", "REGISTRY_DOCUMENT_GENERATION", ("registry-document-generation",)),
    "registry-manifest": ("registry-manifest-cli", "REGISTRY_MANIFEST", ("registry-manifest",)),
    "adapter": ("registry-adapter", "ADAPTER", ("adapter", "adapterctl")),
    "documents": ("registry-documents", "DOCUMENTS", ("documents", "documentsctl")),
}


def additional_platform_builds(version: tuple[int, int, int], *, nightly: bool = False):
    """Return the additional native binaries without changing historical releases."""
    if tuple(version) < ALL_PLATFORMS_FIRST_RELEASE:
        return ()
    enabled = {
        "registry-scheduling": scheduling_binary_in_release(version),
        "registry-messaging": messaging_in_release(version),
        "registry-messagingctl": messaging_in_release(version),
        "registry-discoveryctl": discoveryctl_in_release(version),
        "registry-render": render_in_release(version),
        "registry-coordinator": coordinator_binaries_in_release(version),
        "registry-session": not nightly and session_in_release(version),
        "registry-adapter": adapter_in_release(version),
        "registry-adapterctl": adapter_in_release(version),
        "registry-evidence-oid4vp": not nightly and evidence_oid4vp_in_release(version),
        "registry-documents": documents_in_release(version),
        "registry-documentsctl": documents_in_release(version),
    }
    builds = tuple(
        (release_name(version, crate), release_name(version, binary))
        for crate, binary in _ORIGINAL_PLATFORM_BUILDS if enabled.get(crate, True)
    )
    return builds + FLOW_BUILDS if standard_service_images(version) else builds


def additional_installers(version: tuple[int, int, int]):
    if tuple(version) < ALL_PLATFORMS_FIRST_RELEASE:
        return {}
    enabled = {release_name(version, "breg-mcp"): breg_services_in_release(version),
               release_name(version, "breg-review"): breg_services_in_release(version),
               release_name(version, "messaging"): messaging_in_release(version),
               release_name(version, "registry-render"): render_in_release(version),
               "adapter": adapter_in_release(version),
               "documents": documents_in_release(version)}
    specs = ADDITIONAL_INSTALLERS.copy()
    if tuple(version) < PRODUCT_NAMES_FIRST_RELEASE:
        for name in PREVIOUS_INSTALLERS:
            del specs[PRODUCT_NAMES[name]]
        specs.update(PREVIOUS_INSTALLERS)
    installers = {name: spec for name, spec in specs.items() if enabled.get(name, True)}
    if coordinator_binaries_in_release(version):
        installers["coordinator"] = COORDINATOR_INSTALLER
    return installers

PYTHON_311_ABI_FIRST_RELEASE: tuple[int, int, int] = (0, 41, 0)

RENDER_FIRST_RELEASE: tuple[int, int, int] | None = (0, 38, 0)

EVIDENCE_OID4VCI_IMAGE_FIRST_RELEASE: tuple[int, int, int] | None = (0, 38, 0)

EVIDENCE_OID4VP_FIRST_RELEASE: tuple[int, int, int] | None = (0, 56, 1)

RELAY_RETIREMENT_RELEASE: tuple[int, int, int] = (0, 39, 0)

VERSION_PATTERN = re.compile(r"^v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")


def parse_version(version: str) -> tuple[int, int, int]:
    match = VERSION_PATTERN.fullmatch(version)
    if match is None:
        raise ValueError(f"release version must be X.Y.Z: {version!r}")
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


def breg_services_in_release(version: tuple[int, int, int]) -> bool:
    """Return whether the release at ``version`` ships the two citizen services.

    They are breg-mcp and breg-review, or their names in ``PRODUCT_NAMES``.

    The constant is read at call time so tests can patch it.
    """
    first_release = BREG_SERVICES_FIRST_RELEASE
    return first_release is not None and tuple(version) >= first_release


def messaging_in_release(version: tuple[int, int, int]) -> bool:
    """Return whether the release at ``version`` ships Registry Messaging.

    The constant is read at call time so tests can patch it.
    """
    first_release = MESSAGING_FIRST_RELEASE
    return first_release is not None and tuple(version) >= first_release


def discoveryctl_in_release(version: tuple[int, int, int]) -> bool:
    """Return whether the release at ``version`` ships discoveryctl."""

    first_release = DISCOVERYCTL_FIRST_RELEASE
    return first_release is not None and tuple(version) >= first_release


def scheduling_binary_in_release(version: tuple[int, int, int]) -> bool:
    """Return whether Scheduling also ships as a standalone runtime binary."""

    first_release = SCHEDULING_BINARY_FIRST_RELEASE
    return first_release is not None and tuple(version) >= first_release


def scheduling_client_in_release(version: tuple[int, int, int]) -> bool:
    """Return whether the unified client packages carry Registry Scheduling.

    The constant is read at call time so tests can patch it.
    """
    first_release = SCHEDULING_CLIENT_FIRST_RELEASE
    return first_release is not None and tuple(version) >= first_release


def scheduling_installer_in_release(version: tuple[int, int, int]) -> bool:
    """Return whether the release publishes the Registry Scheduling installer.

    The constant is read at call time so tests can patch it.
    """
    first_release = SCHEDULING_INSTALLER_FIRST_RELEASE
    return first_release is not None and tuple(version) >= first_release


def rstack_in_release(version: tuple[int, int, int]) -> bool:
    """Return whether the release ships rstack and its component model."""

    first_release = RSTACK_FIRST_RELEASE
    return first_release is not None and tuple(version) >= first_release


def render_client_in_release(version: tuple[int, int, int]) -> bool:
    first_release = RENDER_CLIENT_FIRST_RELEASE
    return first_release is not None and tuple(version) >= first_release


def coordinator_client_in_release(version: tuple[int, int, int]) -> bool:
    """Return whether the unified client packages carry Registry Coordinator.

    The constant is read at call time so tests can patch it.
    """
    first_release = COORDINATOR_CLIENT_FIRST_RELEASE
    return first_release is not None and first_release <= tuple(version) < COORDINATOR_RETIREMENT_RELEASE


def coordinator_in_release(version: tuple[int, int, int]) -> bool:
    """Return whether the release at ``version`` ships Registry Coordinator.

    The constant is read at call time so tests can patch it.
    """
    first_release = COORDINATOR_FIRST_RELEASE
    return first_release is not None and first_release <= tuple(version) < COORDINATOR_RETIREMENT_RELEASE


def coordinator_nightly_image_in_release(version: tuple[int, int, int]) -> bool:
    """Return whether a nightly at base ``version`` carries the Coordinator image.

    The constants are read at call time so tests can patch them.
    """
    first_release = COORDINATOR_NIGHTLY_IMAGE_FIRST_RELEASE
    return (
        coordinator_in_release(version)
        and first_release is not None
        and tuple(version) >= first_release
    )


def documents_node_client_in_release(version: tuple[int, int, int]) -> bool:
    first_release = DOCUMENTS_NODE_CLIENT_FIRST_RELEASE
    return first_release is not None and tuple(version) >= first_release


def documents_in_release(version: tuple[int, int, int]) -> bool:
    """Return whether the release at ``version`` ships Registry Document Store.

    The constant is read at call time so tests can patch it.
    """
    first_release = DOCUMENTS_FIRST_RELEASE
    return first_release is not None and tuple(version) >= first_release


def documents_image_in_release(version: tuple[int, int, int]) -> bool:
    """Return whether the release at ``version`` ships the Document Store image.

    Binary distribution does not waive the independent image evidence gate,
    and the image never ships ahead of the binaries it packages. The constants
    are read at call time so tests can patch them.
    """
    first_release = DOCUMENTS_IMAGE_FIRST_RELEASE
    return (
        documents_in_release(version)
        and first_release is not None
        and tuple(version) >= first_release
    )


def service_runtime_image_in_release(version: tuple[int, int, int]) -> bool:
    """Return whether the numbered release requires the service runtime image."""
    first_release = SERVICE_RUNTIME_IMAGE_FIRST_RELEASE
    return first_release is not None and tuple(version) >= first_release


def standard_service_images(version: tuple[int, int, int]) -> bool:
    return tuple(version) >= STANDARD_SERVICE_IMAGES_FIRST_RELEASE


def compact_in_release(version: tuple[int, int, int]) -> bool:
    """Return whether the numbered release ships the shared process binary."""
    first_release = COMPACT_FIRST_RELEASE
    return first_release is not None and tuple(version) >= first_release


def compact_image_in_release(version: tuple[int, int, int]) -> bool:
    """Return whether the numbered release ships the shared process image.

    The image never ships ahead of the binary it packages.
    """
    first_release = COMPACT_IMAGE_FIRST_RELEASE
    return (
        compact_in_release(version)
        and first_release is not None
        and tuple(version) >= first_release
    )


def session_in_release(version: tuple[int, int, int]) -> bool:
    """Return whether the release at ``version`` ships the session service.

    The constant is read at call time so tests can patch it.
    """
    first_release = SESSION_FIRST_RELEASE
    return first_release is not None and tuple(version) >= first_release


def session_image_in_release(version: tuple[int, int, int]) -> bool:
    """Return whether the release ships the Session image and its evidence."""
    return tuple(version) >= SESSION_IMAGE_FIRST_RELEASE


def coordinator_binaries_in_release(version: tuple[int, int, int]) -> bool:
    """Binary distribution does not waive the independent image evidence gate."""
    return (
        COORDINATOR_BINARY_FIRST_RELEASE <= tuple(version) < COORDINATOR_RETIREMENT_RELEASE
        or coordinator_in_release(version)
    )


def adapter_in_release(version: tuple[int, int, int]) -> bool:
    """Return whether the release at ``version`` ships the Registry Adapter binaries.

    The constant is read at call time so tests can patch it.
    """
    first_release = ADAPTER_FIRST_RELEASE
    return first_release is not None and tuple(version) >= first_release


def adapter_image_in_release(version: tuple[int, int, int]) -> bool:
    """Return whether the release at ``version`` ships the Registry Adapter image.

    Binary distribution does not waive the independent image evidence gate.
    The constant is read at call time so tests can patch it.
    """
    first_release = ADAPTER_IMAGE_FIRST_RELEASE
    return first_release is not None and tuple(version) >= first_release


def language_server_in_release(version: tuple[int, int, int]) -> bool:
    """Return whether the release ships the standalone language server."""

    first_release = LANGUAGE_SERVER_FIRST_RELEASE
    return first_release is not None and tuple(version) >= first_release


def python_wheel_abi_tag(version: tuple[int, int, int]) -> str:
    """Return the interpreter and ABI tag of the release's Python client wheels.

    The tag follows the stable ABI the wheels are compiled against, which is
    the ``abi3-py3xx`` PyO3 feature in the workspace ``Cargo.toml``.
    """

    if tuple(version) >= PYTHON_311_ABI_FIRST_RELEASE:
        return "cp311-abi3"
    return "cp310-abi3"


def render_in_release(version: tuple[int, int, int]) -> bool:
    """Return whether the release at ``version`` ships Registry Render."""

    first_release = RENDER_FIRST_RELEASE
    return first_release is not None and tuple(version) >= first_release


def evidence_oid4vci_image_in_release(version: tuple[int, int, int]) -> bool:
    """Return whether the release at ``version`` ships the OID4VCI image."""

    first_release = EVIDENCE_OID4VCI_IMAGE_FIRST_RELEASE
    return first_release is not None and tuple(version) >= first_release


def evidence_oid4vp_in_release(version: tuple[int, int, int]) -> bool:
    """Return whether the release at ``version`` ships the OID4VP binary and image."""

    first_release = EVIDENCE_OID4VP_FIRST_RELEASE
    return first_release is not None and tuple(version) >= first_release


def relay_in_release(version: tuple[int, int, int]) -> bool:
    """Return whether a numbered release retains the historical Relay roster."""

    return tuple(version) < RELAY_RETIREMENT_RELEASE


def version_argument(value: str) -> tuple[int, int, int]:
    try:
        return parse_version(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError(str(error)) from error


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    platforms = commands.add_parser("additional-platform-builds")
    platforms.add_argument("version", type=version_argument)
    platforms.add_argument("--nightly", action="store_true")
    session = commands.add_parser("session-in-release")
    session.add_argument("version", type=version_argument)
    session.set_defaults(in_release=session_in_release)
    coordinator_binaries = commands.add_parser("coordinator-binaries-in-release")
    coordinator_binaries.add_argument("version", type=version_argument)
    coordinator_binaries.set_defaults(in_release=coordinator_binaries_in_release)
    adapter = commands.add_parser(
        "adapter-in-release",
        help="print true when the numbered release ships the Adapter binaries, else false",
    )
    adapter.add_argument("version", type=version_argument, help="release version as X.Y.Z")
    adapter.set_defaults(in_release=adapter_in_release)
    adapter_image = commands.add_parser(
        "adapter-image-in-release",
        help="print true when the release version ships the Adapter image, else false",
    )
    adapter_image.add_argument("version", type=version_argument, help="release version as X.Y.Z")
    adapter_image.set_defaults(in_release=adapter_image_in_release)
    language_server = commands.add_parser(
        "language-server-in-release",
        help="print true when the release ships the standalone language server",
    )
    language_server.add_argument(
        "version", type=version_argument, help="release version as X.Y.Z"
    )
    language_server.set_defaults(in_release=language_server_in_release)
    breg_services = commands.add_parser(
        "breg-services-in-release",
        help="print true when the release version ships the citizen MCP gateway and its confirmation page, else false",
    )
    breg_services.add_argument("version", type=version_argument, help="release version as X.Y.Z")
    breg_services.set_defaults(in_release=breg_services_in_release)
    messaging = commands.add_parser(
        "messaging-in-release",
        help="print true when the release version ships Registry Messaging, else false",
    )
    messaging.add_argument("version", type=version_argument, help="release version as X.Y.Z")
    messaging.set_defaults(in_release=messaging_in_release)
    discoveryctl = commands.add_parser(
        "discoveryctl-in-release",
        help="print true when the release version ships discoveryctl, else false",
    )
    discoveryctl.add_argument(
        "version", type=version_argument, help="release version as X.Y.Z"
    )
    discoveryctl.set_defaults(in_release=discoveryctl_in_release)
    scheduling_binary = commands.add_parser(
        "scheduling-binary-in-release",
        help="print true when the release publishes the Scheduling runtime binary",
    )
    scheduling_binary.add_argument("version", type=version_argument, help="release version as X.Y.Z")
    scheduling_binary.set_defaults(in_release=scheduling_binary_in_release)
    scheduling_client = commands.add_parser(
        "scheduling-client-in-release",
        help="print true when the unified client packages carry Registry Scheduling, else false",
    )
    scheduling_client.add_argument("version", type=version_argument, help="release version as X.Y.Z")
    scheduling_client.set_defaults(in_release=scheduling_client_in_release)
    scheduling_installer = commands.add_parser(
        "scheduling-installer-in-release",
        help="print true when the release publishes the Scheduling installer, else false",
    )
    scheduling_installer.add_argument("version", type=version_argument, help="release version as X.Y.Z")
    scheduling_installer.set_defaults(in_release=scheduling_installer_in_release)
    rstack = commands.add_parser(
        "rstack-in-release",
        help="print true when the release ships the rstack component manager",
    )
    rstack.add_argument("version", type=version_argument, help="release version as X.Y.Z")
    rstack.set_defaults(in_release=rstack_in_release)
    coordinator_client = commands.add_parser(
        "coordinator-client-in-release",
        help="print true when the unified client packages carry Registry Coordinator, else false",
    )
    coordinator_client.add_argument("version", type=version_argument, help="release version as X.Y.Z")
    coordinator_client.set_defaults(in_release=coordinator_client_in_release)
    coordinator = commands.add_parser(
        "coordinator-in-release",
        help="print true when the release version ships Registry Coordinator, else false",
    )
    coordinator.add_argument("version", type=version_argument, help="release version as X.Y.Z")
    coordinator.set_defaults(in_release=coordinator_in_release)
    coordinator_nightly_image = commands.add_parser(
        "coordinator-nightly-image-in-release",
        help="print true when a nightly at the base version carries the Coordinator image, else false",
    )
    coordinator_nightly_image.add_argument("version", type=version_argument, help="release version as X.Y.Z")
    coordinator_nightly_image.set_defaults(in_release=coordinator_nightly_image_in_release)
    documents = commands.add_parser(
        "documents-in-release",
        help="print true when the release version ships Registry Document Store, else false",
    )
    documents.add_argument("version", type=version_argument, help="release version as X.Y.Z")
    documents.set_defaults(in_release=documents_in_release)
    documents_image = commands.add_parser(
        "documents-image-in-release",
        help="print true when the release version ships the Document Store image, else false",
    )
    documents_image.add_argument("version", type=version_argument, help="release version as X.Y.Z")
    documents_image.set_defaults(in_release=documents_image_in_release)
    session_image = commands.add_parser("session-image-in-release")
    session_image.add_argument("version", type=version_argument)
    session_image.set_defaults(in_release=session_image_in_release)
    service_runtime = commands.add_parser("service-runtime-image-in-release")
    service_runtime.add_argument("version", type=version_argument)
    service_runtime.set_defaults(in_release=service_runtime_image_in_release)
    standard = commands.add_parser("standard-service-images")
    standard.add_argument("version", type=version_argument)
    standard.set_defaults(in_release=standard_service_images)
    compact = commands.add_parser("compact-in-release")
    compact.add_argument("version", type=version_argument)
    compact.set_defaults(in_release=compact_in_release)
    compact_image = commands.add_parser("compact-image-in-release")
    compact_image.add_argument("version", type=version_argument)
    compact_image.set_defaults(in_release=compact_image_in_release)
    render = commands.add_parser(
        "render-in-release",
        help="print true when the release version ships Registry Render, else false",
    )
    render.add_argument("version", type=version_argument, help="release version as X.Y.Z")
    render.set_defaults(in_release=render_in_release)
    evidence_oid4vci_image = commands.add_parser(
        "evidence-oid4vci-image-in-release",
        help="print true when the release version ships the Evidence OID4VCI image, else false",
    )
    evidence_oid4vci_image.add_argument(
        "version", type=version_argument, help="release version as X.Y.Z"
    )
    evidence_oid4vci_image.set_defaults(
        in_release=evidence_oid4vci_image_in_release
    )
    evidence_oid4vp = commands.add_parser(
        "evidence-oid4vp-in-release",
        help="print true when the release version ships the Evidence OID4VP binary and image, else false",
    )
    evidence_oid4vp.add_argument(
        "version", type=version_argument, help="release version as X.Y.Z"
    )
    evidence_oid4vp.set_defaults(in_release=evidence_oid4vp_in_release)
    relay = commands.add_parser(
        "relay-in-release",
        help="print true when the numbered release retains Relay, else false",
    )
    relay.add_argument("version", type=version_argument, help="release version as X.Y.Z")
    relay.set_defaults(in_release=relay_in_release)
    product_names = commands.add_parser("product-names")
    product_names.add_argument("version", type=version_argument)
    args = parser.parse_args(argv)
    if args.command == "product-names":
        print(*(release_name(args.version, item)
                for item in ("scheduling", "messaging", "registry-render", "breg-mcp", "breg-review")))
        return 0
    if args.command == "additional-platform-builds":
        for crate, binary in additional_platform_builds(args.version, nightly=args.nightly):
            print(crate, binary)
        return 0
    print("true" if args.in_release(args.version) else "false")
    return 0


if __name__ == "__main__":
    sys.exit(main())
