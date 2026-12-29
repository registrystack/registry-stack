#!/usr/bin/env python3
"""Enforce the Debian 13 boundary for maintained Registry Stack images."""

from __future__ import annotations

import re
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
REMOTE_PACKAGE_SOURCE_RE = re.compile(r"\b(?:https?|ftp)://", re.IGNORECASE)

RUST_BUILDER = (
    "rust:1.95-trixie@sha256:"
    "f49565f188ee00bc2a18dd418183f2c5f23ef7d6e691890517ed341a598f67c3"
)
RUST_BUILDER_SNAPSHOT = "20250810T000000Z"
RUST_BUILDER_CMAKE = "cmake=3.31.6-2"
RUST_BUILDER_GO = "golang-go=2:1.24~2"
RUST_BUILDER_LIBCLANG = "libclang-19-dev=1:19.1.7-3+b1"
RUST_BUILDER_PROTOC = "protobuf-compiler=3.21.12-11"
RUST_BUILDER_PIP = "python3-pip=25.1.1+dfsg-1"
# The builder compiles and links the product binaries with Zig so they bind the
# glibc symbols of the release floor rather than the builder's own newer ones.
# Zig arrives from the Python index, so its file is pinned by hash the way the
# Debian packages above are pinned by version.
RUST_BUILDER_ZIG_REQUIREMENTS = "release/requirements/ziglang-0.12.1.txt"
RUST_BUILDER_HASHED_INSTALL = "--require-hashes"
RUNTIME_PACKAGE_INSTALLER = Path("release/scripts/install-runtime-packages.sh")
# The standard Debian package overlay on the Distroless cc base, each package
# fixed by version and per-architecture checksum and fetched from a dated
# snapshot.debian.org archive. The installer carries the same list.
RUNTIME_PACKAGES = {
    "libc6": {
        "archive": "debian-security",
        "snapshot": "20261208T173612Z",
        "pool": "pool/updates/main/g/glibc",
        "version": "2.41-12+deb13u6",
        "sha256": {
            "amd64": "e9bb3497fa0def62266ef6300d07ce830ef52d52922352723417d3719ef87f0e",
            "arm64": "ebcfd639bfc151e63d4826ea573aebc2a1cda2e0558b544fe712ea0fbd58ac30",
        },
    },
    "libssl3t64": {
        "archive": "debian-security",
        "snapshot": "20261204T051318Z",
        "pool": "pool/updates/main/o/openssl",
        "version": "3.5.10-1~deb13u1",
        "sha256": {
            "amd64": "0637cf06d62cb22ef7b285b2e9b43a2ad6c27efcd6cc477e4b17115ded573031",
            "arm64": "4b4eaf64e5c5eccbbd561f30620f4e37e66b32de0cde5f90c7c44f5c2a42fc56",
        },
    },
    "zlib1g": {
        "archive": "debian-security",
        "snapshot": "20261107T075304Z",
        "pool": "pool/updates/main/z/zlib",
        "version": "1:1.3.dfsg+really1.3.1-1+deb13u1",
        "sha256": {
            "amd64": "8c27c342230503b73dfde629642c3b352e87b554e06d60cf58772f236a305ceb",
            "arm64": "0e41b3d7ad8ad7fcd36dd4d61ca91a70018478fc4af652e044f4be770784ddff",
        },
    },
    "libzstd1": {
        "archive": "debian-security",
        "snapshot": "20261124T215723Z",
        "pool": "pool/updates/main/libz/libzstd",
        "version": "1.5.7+dfsg-1+deb13u1",
        "sha256": {
            "amd64": "23a6f8a774d5dceda5f759b4ecdcdd652dfbefbf8271912e6a7ab0ee3250dc75",
            "arm64": "ab5ad90f986b315bfa12be50f438aa3453e32da3b29540844d2d847800d2ce08",
        },
    },
}

# These Rust runtimes use the vendor's base without OpenSSL. Keep the GCC
# unwinder from stable Debian, including its exact gcc-14-base dependency.
BASE_NOSSL_GCC_PACKAGES = {
    "gcc-14-base": {
        "archive": "debian",
        "snapshot": "20261114T144101Z",
        "pool": "pool/main/g/gcc-14",
        "version": "14.2.0-19",
        "sha256": {
            "amd64": "5b6825de4263824b78c4c51f6476414f3b4e89c2ab63e81dc8b9b5501e867cf6",
            "arm64": "34ee90679b018c0e64234747a4c4c0ae6b7f63541115037465a8627c2dfbc594",
        },
    },
    "libgcc-s1": {
        "archive": "debian",
        "snapshot": "20261114T144101Z",
        "pool": "pool/main/g/gcc-14",
        "version": "14.2.0-19",
        "sha256": {
            "amd64": "3c71917b490d1a17aed43196a2787a256ecf060526cdb20216a74bedc061b150",
            "arm64": "1108bc87879833d6d9a145f22a4a15cddb34e065b4b5f4b97bee586adbac2851",
        },
    },
}
BASE_NOSSL_PACKAGES = {
    "libc6": RUNTIME_PACKAGES["libc6"],
    **BASE_NOSSL_GCC_PACKAGES,
}


def archive_version(version: str) -> str:
    """Return a Debian version as package file names spell it, without its epoch."""
    return version.split(":", 1)[-1]


def runtime_package_adds(packages: dict) -> tuple[str, ...]:
    return tuple(
        "ADD --checksum=sha256:{checksum} "
        "https://snapshot.debian.org/archive/{archive}/{snapshot}/{pool}/"
        "{name}_{version}_{architecture}.deb "
        "/workspace/runtime-packages/{name}_{version}_{architecture}.deb".format(
            checksum=package["sha256"][architecture],
            archive=package["archive"],
            snapshot=package["snapshot"],
            pool=package["pool"],
            name=name,
            version=archive_version(package["version"]),
            architecture=architecture,
        )
        for name, package in packages.items()
        for architecture in ("amd64", "arm64")
    )


RUNTIME_PACKAGE_ADDS = runtime_package_adds(RUNTIME_PACKAGES)
RUNTIME_PACKAGE_ADD_INSTRUCTIONS = "\n".join(RUNTIME_PACKAGE_ADDS)
BASE_NOSSL_PACKAGE_ADDS = runtime_package_adds(BASE_NOSSL_PACKAGES)
RUNTIME_PACKAGE_MOUNT = (
    "--mount=type=bind,source=release/scripts/install-runtime-packages.sh,"
    "target=/workspace/install-runtime-packages.sh,readonly"
)
RUNTIME_PACKAGE_COMMAND = (
    "/workspace/install-runtime-packages.sh "
    "/workspace/runtime-root /workspace/runtime-packages"
)
BASE_NOSSL_PACKAGE_COMMAND = f"{RUNTIME_PACKAGE_COMMAND} base-nossl"
RUNTIME_ROOT_NORMALIZATION = (
    'find /workspace/runtime-root -exec touch -h '
    '--date="@${SOURCE_DATE_EPOCH}" {} +'
)
DEBIAN_PREPARATION = (
    "docker.io/library/debian:trixie-slim@sha256:"
    "faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979"
)
# The runtime package overlay above pins the reviewed Debian security releases
# independently of the Distroless index. Remove a package from the overlay only
# after the replacement index itself passes the release advisory policy.
DISTROLESS_RUNTIME = (
    "gcr.io/distroless/cc-debian13:nonroot@sha256:"
    "147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd"
)
DISTROLESS_BASE_NOSSL = (
    "gcr.io/distroless/base-nossl-debian13:nonroot@sha256:"
    "a6d287ece9070d33e24682f426e24c95f3ee30ca5a5ffc0826d6be87aba0441b"
)
BASE_NOSSL_DOCKERFILES = {
    Path("release/docker/Dockerfile.evidence-oid4vp"),
    Path("release/docker/Dockerfile.registry-session"),
    Path("release/docker/Dockerfile.registry-service-runtime"),
    Path("release/docker/Dockerfile.registry-service-runtime-standard"),
    Path("release/docker/Dockerfile.registry-service-tools"),
    Path("release/docker/Dockerfile.registry-compact"),
    Path("release/docker/Dockerfile.documents"),
}
DOCKERFILE_FRONTEND = (
    "docker/dockerfile:1.7@sha256:"
    "a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e"
)

# The runtime reference without its digest, used to recognise a Distroless stage
# even when its base is unpinned, so an unpinned base is reported rather than
# quietly dropping the stage out of the scan that follows.
DISTROLESS_REPOSITORY = DISTROLESS_RUNTIME.split("@", 1)[0]

DOCKERFILES = (
    Path("release/docker/Dockerfile.discovery"),
    Path("release/docker/Dockerfile.evidence"),
    Path("release/docker/Dockerfile.evidence-oid4vci"),
    Path("release/docker/Dockerfile.evidence-oid4vp"),
    Path("release/docker/Dockerfile.registry-document-generation"),
    Path("release/docker/Dockerfile.breg"),
    Path("release/docker/Dockerfile.breg-mcp"),
    Path("release/docker/Dockerfile.breg-review"),
    Path("release/docker/Dockerfile.casework"),
    Path("release/docker/Dockerfile.booking"),
    Path("release/docker/Dockerfile.notifications"),
    Path("release/docker/Dockerfile.registry-session"),
    Path("release/docker/Dockerfile.registry-service-runtime"),
    Path("release/docker/Dockerfile.registry-service-runtime-standard"),
    Path("release/docker/Dockerfile.registry-service-tools"),
    Path("release/docker/Dockerfile.registry-compact"),
    Path("release/docker/Dockerfile.adapter"),
    Path("release/docker/Dockerfile.documents"),
)

# Adopter and development images. They build from source like the per-product
# Dockerfiles above, but one file produces two binaries as two targets, so there
# is no single stage named `runtime` and no HEALTHCHECK (Distroless has no shell
# and neither binary has a healthcheck subcommand; both serve GET /health for
# HTTP probes instead). The Debian 13 boundary and the digest pins still bind
# them, so they are checked here under their own shape rather than left
# uncovered for not fitting the release one.
ADOPTER_DOCKERFILES = (Path("docker/Dockerfile"),)
RUST_BUILDER_DOCKERFILES = (Path("release/docker/Dockerfile.builder"),)

# These are the maintained image and image-policy surfaces. Historical release
# notes are immutable evidence and intentionally are not rewritten by this gate.
MAINTAINED_TEXT_PATHS = (
    DOCKERFILES
    + ADOPTER_DOCKERFILES
    + RUST_BUILDER_DOCKERFILES
    + (
        Path(".github/workflows/release-candidate.yml"),
        Path(".github/workflows/release.yml"),
        Path("release/scripts/build-release-binaries.sh"),
        RUNTIME_PACKAGE_INSTALLER,
    )
)

PREPARATION_DOCKERFILES = DOCKERFILES
# Each entry pins the runtime instructions that bind one HTTP-probed service to
# its configuration. A service that reads no environment variable declares no
# `environment` and binds its runtime file through the command instead.
# A stateful product image also carries its operator tool, so an operator can
# run it with the image's exact bytes by overriding the entrypoint. The
# runtime stays the entrypoint.
HTTP_PROBE_DOCKERFILES = {
    Path("release/docker/Dockerfile.discovery"): {
        "binary": "discovery",
        "entrypoint": 'ENTRYPOINT ["/usr/local/bin/discovery"]',
        "command": 'CMD ["--runtime-config", "/etc/registry-discovery/runtime.yaml"]',
    },
    Path("release/docker/Dockerfile.evidence"): {
        "binary": "evidence",
        "entrypoint": 'ENTRYPOINT ["/usr/local/bin/evidence"]',
        "command": 'CMD ["serve", "--runtime-config", "/etc/registry-evidence/runtime.yaml"]',
    },
    Path("release/docker/Dockerfile.evidence-oid4vci"): {
        "binary": "evidence-oid4vci",
        "entrypoint": 'ENTRYPOINT ["/usr/local/bin/evidence-oid4vci"]',
        "command": 'CMD ["serve", "--runtime-config", "/etc/registry-evidence-oid4vci/runtime.yaml"]',
    },
    Path("release/docker/Dockerfile.evidence-oid4vp"): {
        "binary": "evidence-oid4vp",
        "entrypoint": 'ENTRYPOINT ["/usr/local/bin/evidence-oid4vp"]',
        "command": 'CMD ["serve", "--runtime-config", "/etc/registry-evidence-oid4vp/runtime.yaml"]',
        "expose": "EXPOSE 8095",
    },
    Path("release/docker/Dockerfile.registry-document-generation"): {
        "binary": "registry-document-generation",
        "entrypoint": 'ENTRYPOINT ["/usr/local/bin/registry-document-generation"]',
        "command": 'CMD ["serve", "--runtime-config", "/etc/registry-document-generation/runtime.yaml"]',
    },
    Path("release/docker/Dockerfile.breg"): {
        "binary": "breg",
        "tool": "bregctl",
        "entrypoint": 'ENTRYPOINT ["/usr/local/bin/breg"]',
        "command": 'CMD ["--runtime-config", "/etc/breg/runtime.yaml"]',
    },
    Path("release/docker/Dockerfile.breg-mcp"): {
        "binary": "breg-mcp",
        "entrypoint": 'ENTRYPOINT ["/usr/local/bin/breg-mcp"]',
        "command": 'CMD ["--runtime-config", "/etc/breg-mcp/runtime.yaml", "serve"]',
    },
    Path("release/docker/Dockerfile.breg-review"): {
        "binary": "breg-review",
        "entrypoint": 'ENTRYPOINT ["/usr/local/bin/breg-review"]',
        "command": 'CMD ["--runtime-config", "/etc/breg-review/runtime.yaml", "serve"]',
    },
    Path("release/docker/Dockerfile.casework"): {
        "binary": "casework",
        "tool": "caseworkctl",
        "entrypoint": 'ENTRYPOINT ["/usr/local/bin/casework"]',
        "command": 'CMD ["--runtime-config", "/etc/registry-casework/runtime.yaml", "serve"]',
    },
    Path("release/docker/Dockerfile.booking"): {
        "binary": "booking",
        "tool": "bookingctl",
        "entrypoint": 'ENTRYPOINT ["/usr/local/bin/booking"]',
        "command": 'CMD ["--runtime-config", "/etc/registry-booking/runtime.yaml", "serve"]',
    },
    Path("release/docker/Dockerfile.notifications"): {
        "binary": "notifications",
        "tool": "notificationsctl",
        "entrypoint": 'ENTRYPOINT ["/usr/local/bin/notifications"]',
        "command": 'CMD ["--runtime-config", "/etc/registry-notifications/runtime.yaml", "serve"]',
    },
    Path("release/docker/Dockerfile.registry-session"): {
        "binary": "registry-session",
        "entrypoint": 'ENTRYPOINT ["/usr/local/bin/registry-session"]',
        "command": 'CMD ["--runtime-config", "/etc/registry-session/runtime.yaml"]',
    },
    # The deployment must select exactly one product and supply its runtime.
    Path("release/docker/Dockerfile.registry-service-runtime"): {
        "binary": "registry-service-runtime",
        "entrypoint": 'ENTRYPOINT ["/usr/local/bin/registry-service-runtime"]',
    },
    Path("release/docker/Dockerfile.registry-service-runtime-standard"): {
        "binary": "registry-service-runtime",
        "entrypoint": 'ENTRYPOINT ["/usr/local/bin/registry-service-runtime"]',
        "commands": ("breg", "casework", "documents", "evidence", "flow-host", "notifications", "booking"),
    },
    Path("release/docker/Dockerfile.registry-service-tools"): {
        "binary": "registry-service-tools",
        "entrypoint": 'ENTRYPOINT ["/usr/local/bin/registry-service-tools"]',
        "commands": ("bregctl", "caseworkctl", "documentsctl", "evidencectl", "notificationsctl",
                     "bookingctl", "evidence", "flow", "flow-host", "flow-runtime"),
    },
    # The deployment must supply service.yaml and one runtime file per product.
    Path("release/docker/Dockerfile.registry-compact"): {
        "binary": "registry-compact",
        "entrypoint": 'ENTRYPOINT ["/usr/local/bin/registry-compact"]',
    },
    Path("release/docker/Dockerfile.adapter"): {
        "binary": "adapter",
        "tool": "adapterctl",
        "entrypoint": 'ENTRYPOINT ["/usr/local/bin/adapter"]',
        "command": 'CMD ["serve", "--runtime-config", "/etc/registry-adapter/runtime.yaml", "--project", "/etc/registry-adapter/project"]',
    },
    Path("release/docker/Dockerfile.documents"): {
        "binary": "documents",
        "tool": "documentsctl",
        "entrypoint": 'ENTRYPOINT ["/usr/local/bin/documents"]',
        "command": 'CMD ["--runtime-config", "/etc/registry-documents/runtime.yaml", "serve"]',
        "expose": "EXPOSE 8116",
    },
}

FROM_RE = re.compile(r"^FROM\s+(?:--platform=\S+\s+)?(\S+)", re.MULTILINE)
STAGE_NAME_RE = re.compile(r"^FROM\s+\S+\s+AS\s+(\S+)", re.MULTILINE | re.IGNORECASE)
DIGEST_PIN_RE = re.compile(r"@sha256:[0-9a-f]{64}$")
RETIRED_DEBIAN_RE = re.compile(
    r"\b(?:bookworm|debian[\s_:-]*v?[\s_:-]*12)\b",
    re.IGNORECASE,
)
PARSER_DIRECTIVE_RE = re.compile(r"^\s*#\s*(?:syntax|escape|check)\s*=", re.IGNORECASE)
CONTINUATION_RE = re.compile(r"(?<!\\)\\[ \t]*$")
INSTRUCTION_LAYOUT_RE = re.compile(
    r""" "(?:[^"\\]|\\.)*" | '[^']*' | \\. | (?P<gap>[ \t]+) """,
    re.VERBOSE,
)


def read(root: Path, relative: Path, failures: list[str]) -> str:
    path = root / relative
    try:
        if relative in BASE_NOSSL_DOCKERFILES:
            # Keep lone carriage returns visible to the exact recipe checker.
            return path.read_bytes().decode("utf-8").replace("\r\n", "\n")
        return path.read_text(encoding="utf-8")
    except FileNotFoundError:
        failures.append(f"missing maintained image surface: {relative}")
        return ""


def require(
    text: str,
    needle: str,
    relative: Path,
    detail: str,
    failures: list[str],
) -> None:
    if needle not in text:
        failures.append(f"{relative}: missing {detail}: {needle!r}")


def runtime_base(relative: Path) -> str:
    if relative in BASE_NOSSL_DOCKERFILES:
        return DISTROLESS_BASE_NOSSL
    return DISTROLESS_RUNTIME


def runtime_stage(text: str, relative: Path) -> str:
    marker = f"FROM {runtime_base(relative)} AS runtime"
    offset = text.find(marker)
    return text[offset:] if offset >= 0 else ""


def distroless_stages(text: str) -> list[tuple[str, str]]:
    """Return each stage built on the Distroless runtime."""
    stages = []
    for segment in re.split(r"^FROM ", text, flags=re.MULTILINE)[1:]:
        base = segment.split(maxsplit=1)[0] if segment.split() else ""
        if not base.startswith(DISTROLESS_REPOSITORY):
            continue
        instructions = "\n".join(
            line for line in segment.splitlines() if not line.lstrip().startswith("#")
        )
        stages.append((base, f"\n{instructions}"))
    return stages


def normalized_instructions(text: str) -> tuple[str, ...]:
    """Fold logical instructions for the fixed recipes under the pinned frontend."""
    text = text.replace("\r\n", "\n")
    if "\r" in text:
        raise ValueError("unsupported carriage return in Dockerfile")
    # The first non-directive line closes the parser directive header.
    text = text.removeprefix(f"# syntax={DOCKERFILE_FRONTEND}\n")
    if PARSER_DIRECTIVE_RE.match(text.partition("\n")[0]):
        raise ValueError("unsupported Dockerfile parser directive")

    instructions = []
    parts = []
    for physical_line in text.split("\n"):
        trimmed = physical_line.lstrip(" \t")
        # Whole-line comments and blank lines never contribute to a continuation.
        if not trimmed or trimmed.startswith("#"):
            continue
        line = physical_line if parts else trimmed
        continuation = CONTINUATION_RE.search(line)
        if continuation:
            parts.append(line[: continuation.start()])
            continue

        parts.append(line)
        # Keep quoted and escaped text intact when comparing horizontal layout.
        instruction = INSTRUCTION_LAYOUT_RE.sub(
            lambda match: " " if match["gap"] else match[0],
            "".join(parts).rstrip(" \t"),
        )
        instructions.append(instruction)
        parts.clear()
    if parts:
        raise ValueError("unterminated Dockerfile line continuation")
    return tuple(instructions)


def named_stage(instructions: tuple[str, ...], name: str) -> tuple[str, ...]:
    """Return one named Dockerfile stage, including its FROM instruction."""
    marker = f" AS {name}".upper()
    starts = tuple(
        index
        for index, instruction in enumerate(instructions)
        if instruction.upper().startswith("FROM ")
        and instruction.upper().endswith(marker)
    )
    if len(starts) != 1:
        return ()
    start = starts[0]
    end = next(
        (
            index
            for index in range(start + 1, len(instructions))
            if instructions[index].upper().startswith("FROM ")
        ),
        len(instructions),
    )
    return instructions[start:end]


def check_base_nossl_recipe(text: str, relative: Path, failures: list[str]) -> None:
    """Bind the overlay and all files that enter each base-nossl runtime."""
    try:
        instructions = normalized_instructions(text)
    except ValueError as error:
        failures.append(f"{relative}: {error}")
        return
    preparation = named_stage(instructions, "runtime-root")
    runtime = named_stage(instructions, "runtime")
    contract = HTTP_PROBE_DOCKERFILES[relative]
    binary = contract["binary"]
    tool = contract.get("tool")
    binaries = (binary, tool) if tool else (binary,)
    root = "/workspace/runtime-root"
    service = f"registry-{binary.removeprefix('registry-')}"
    workdir = f"/var/lib/{service}"
    licenses = f"{root}/licenses/{binary}"
    exposed_ports = (contract["expose"],) if "expose" in contract else ()

    package_adds = tuple(line for line in preparation if line.startswith("ADD "))
    if package_adds != BASE_NOSSL_PACKAGE_ADDS:
        failures.append(f"{relative}: expected exactly the fixed runtime package inputs")

    binary_installs = tuple(
        f"&& install -m 0755 /workspace/image-bin/{name} {root}/usr/local/bin/{name}"
        for name in binaries
    )
    copies = ()
    if "commands" in contract:
        binary_installs = (f"&& test -x /workspace/image-bin/{binary}",)
        copies = tuple(
            f"COPY --chmod=0755 dist/image-bin/{item} /usr/local/bin/{item}"
            for item in (binary, *contract["commands"])
        )
    run = " ".join(
        (
            "RUN --mount=type=bind,source=dist/image-bin,target=/workspace/image-bin",
            "--mount=type=bind,source=LICENSE,target=/workspace/LICENSE",
            "--mount=type=bind,source=THIRD_PARTY_NOTICES,target=/workspace/THIRD_PARTY_NOTICES,readonly",
            RUNTIME_PACKAGE_MOUNT,
            BASE_NOSSL_PACKAGE_COMMAND,
            f"&& mkdir -p {root}/etc/{service} {licenses} {root}/usr/local/bin {root}{workdir}",
            *binary_installs,
            f"&& install -m 0644 /workspace/LICENSE {licenses}/LICENSE",
            f"&& install -m 0644 /workspace/THIRD_PARTY_NOTICES {licenses}/THIRD_PARTY_NOTICES",
            f"&& chown -R 65532:65532 {root}{workdir}",
            f"&& chmod 0700 {root}{workdir}",
            f"&& {RUNTIME_ROOT_NORMALIZATION}",
        )
    )
    expected_preparation = (
        f"FROM {DEBIAN_PREPARATION} AS runtime-root",
        "ARG SOURCE_DATE_EPOCH",
        *package_adds,
        run,
    )
    expected_runtime = (
        f"FROM {DISTROLESS_BASE_NOSSL} AS runtime",
        'LABEL org.registrystack.runtime.uid="65532" org.registrystack.runtime.gid="65532"',
        f"COPY --from=runtime-root {root}/ /",
        f"WORKDIR {workdir}",
        *exposed_ports,
        *copies,
        contract["entrypoint"],
        *((contract["command"],) if "command" in contract else ()),
    )
    if preparation != expected_preparation:
        failures.append(f"{relative}: expected exactly the fixed runtime preparation instructions")
    if runtime != expected_runtime:
        failures.append(f"{relative}: expected exactly the fixed runtime instructions")
    if instructions != ("ARG SOURCE_DATE_EPOCH=0", *preparation, *runtime):
        failures.append(f"{relative}: expected only runtime-root and runtime stages")


def check_repository(root: Path = ROOT) -> list[str]:
    failures: list[str] = []
    expected_release_dockerfiles = set(DOCKERFILES + RUST_BUILDER_DOCKERFILES)
    actual_release_dockerfiles = {
        path.relative_to(root)
        for path in (root / "release/docker").glob("Dockerfile.*")
    }
    missing_release_dockerfiles = sorted(
        expected_release_dockerfiles - actual_release_dockerfiles
    )
    unexpected_release_dockerfiles = sorted(
        actual_release_dockerfiles - expected_release_dockerfiles
    )
    if missing_release_dockerfiles:
        failures.append(
            "release Dockerfile policy is missing maintained files: "
            + ", ".join(map(str, missing_release_dockerfiles))
        )
    if unexpected_release_dockerfiles:
        failures.append(
            "release Dockerfile policy does not cover files: "
            + ", ".join(map(str, unexpected_release_dockerfiles))
        )
    texts = {
        relative: read(root, relative, failures)
        for relative in MAINTAINED_TEXT_PATHS
    }

    for relative, text in texts.items():
        if RETIRED_DEBIAN_RE.search(text):
            failures.append(
                f"{relative}: retired Debian image generation marker remains"
            )

    installer = texts[RUNTIME_PACKAGE_INSTALLER]
    installer_requirements = [
        ("sha256sum --check --strict", "strict runtime package checksum check"),
        ('dpkg-deb --field "$archive" Package', "runtime package identity"),
        ('dpkg-deb --field "$archive" Version', "runtime package version identity"),
        ('dpkg-deb --field "$archive" Architecture', "runtime package architecture identity"),
        ("dpkg-deb --control", "runtime package control extraction"),
        ("dpkg-deb --extract", "runtime package extraction"),
        (
            'dpkg-deb --field "$archive" >"$runtime_root/var/lib/dpkg/status.d/${package}"',
            "runtime package metadata",
        ),
        (
            '"$runtime_root/var/lib/dpkg/status.d/${package}.md5sums"',
            "runtime package file metadata",
        ),
    ]
    for name, package in (RUNTIME_PACKAGES | BASE_NOSSL_GCC_PACKAGES).items():
        installer_requirements += [
            (
                f"install_package {name} {package['version']} \\\n",
                f"exact fixed runtime {name} version",
            ),
            (package["sha256"]["amd64"], f"amd64 runtime {name} checksum"),
            (package["sha256"]["arm64"], f"arm64 runtime {name} checksum"),
        ]
    for needle, detail in installer_requirements:
        require(installer, needle, RUNTIME_PACKAGE_INSTALLER, detail, failures)
    if REMOTE_PACKAGE_SOURCE_RE.search(installer):
        failures.append(
            f"{RUNTIME_PACKAGE_INSTALLER}: runtime package installer must not "
            "fetch remote sources"
        )

    for relative in DOCKERFILES:
        text = texts[relative]
        base_nossl = relative in BASE_NOSSL_DOCKERFILES
        package_command = (
            BASE_NOSSL_PACKAGE_COMMAND if base_nossl else RUNTIME_PACKAGE_COMMAND
        )
        bases = FROM_RE.findall(text)
        if not bases:
            failures.append(f"{relative}: no FROM instruction found")
            continue
        for base in bases:
            if not DIGEST_PIN_RE.search(base):
                failures.append(
                    f"{relative}: upstream base is not pinned by immutable digest: {base}"
                )

        require(
            text,
            f"FROM {runtime_base(relative)} AS runtime",
            relative,
            "Distroless Debian 13 non-root final runtime",
            failures,
        )
        require(
            text,
            RUNTIME_PACKAGE_MOUNT,
            relative,
            "read-only fixed runtime package installer mount",
            failures,
        )
        require(
            text,
            f"{package_command} \\\n",
            relative,
            "fixed runtime package overlay",
            failures,
        )
        if base_nossl:
            check_base_nossl_recipe(text, relative, failures)
        else:
            for runtime_package_add in RUNTIME_PACKAGE_ADDS:
                if text.count(runtime_package_add) != 1:
                    failures.append(
                        f"{relative}: fixed runtime package input must appear exactly once: "
                        f"{runtime_package_add!r}"
                    )
        runtime = runtime_stage(text, relative)
        for forbidden in ("\nRUN ", "apt-get", "/bin/sh", "curl ", "wget "):
            if forbidden in runtime:
                failures.append(
                    f"{relative}: final Distroless runtime contains {forbidden.strip()!r}"
                )
        if relative not in HTTP_PROBE_DOCKERFILES:
            require(
                runtime,
                "HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3",
                relative,
                "binary healthcheck",
                failures,
            )

    for relative in RUST_BUILDER_DOCKERFILES:
        text = texts[relative]
        if not text.startswith(f"# syntax={DOCKERFILE_FRONTEND}\n"):
            failures.append(
                f"{relative}: pinned Dockerfile frontend must be the first line"
            )
        bases = FROM_RE.findall(text)
        if not bases:
            failures.append(f"{relative}: no FROM instruction found")
        for base in bases:
            if not DIGEST_PIN_RE.search(base):
                failures.append(
                    f"{relative}: upstream base is not pinned by immutable digest: {base}"
                )
        require(
            text,
            f"FROM {RUST_BUILDER} AS builder",
            relative,
            "pinned Debian 13 Rust builder",
            failures,
        )
        require(
            text,
            f"snapshot.debian.org/archive/debian/{RUST_BUILDER_SNAPSHOT}",
            relative,
            "dated Debian package snapshot",
            failures,
        )
        require(
            text,
            RUST_BUILDER_CMAKE,
            relative,
            "exact CMake build package",
            failures,
        )
        require(
            text,
            RUST_BUILDER_GO,
            relative,
            "exact Go build package",
            failures,
        )
        require(
            text,
            RUST_BUILDER_LIBCLANG,
            relative,
            "exact libclang build package",
            failures,
        )
        require(
            text,
            RUST_BUILDER_PIP,
            relative,
            "exact pip build package",
            failures,
        )
        require(
            text,
            RUST_BUILDER_ZIG_REQUIREMENTS,
            relative,
            "hash-pinned Zig requirements file",
            failures,
        )
        require(
            text,
            RUST_BUILDER_HASHED_INSTALL,
            relative,
            "hash-checked Python install",
            failures,
        )
        require(
            text,
            RUST_BUILDER_PROTOC,
            relative,
            "exact protobuf build package",
            failures,
        )

    for relative in PREPARATION_DOCKERFILES:
        text = texts[relative]
        if not text.startswith(f"# syntax={DOCKERFILE_FRONTEND}\n"):
            failures.append(
                f"{relative}: pinned Dockerfile frontend must be the first line"
            )
        require(
            text,
            f"FROM {DEBIAN_PREPARATION} AS runtime-root",
            relative,
            "pinned Debian 13 runtime preparation base",
            failures,
        )
        require(
            text,
            "ARG SOURCE_DATE_EPOCH=0",
            relative,
            "fixed release filesystem timestamp",
            failures,
        )
        require(
            text,
            "RUN --mount=type=bind,source=dist/image-bin,target=/workspace/image-bin",
            relative,
            "ephemeral release input mount",
            failures,
        )
        require(
            text,
            RUNTIME_ROOT_NORMALIZATION,
            relative,
            "normalized release filesystem metadata",
            failures,
        )
        if (
            RUNTIME_PACKAGE_COMMAND in text
            and RUNTIME_ROOT_NORMALIZATION in text
            and text.index(RUNTIME_PACKAGE_COMMAND)
            > text.index(RUNTIME_ROOT_NORMALIZATION)
        ):
            failures.append(
                f"{relative}: fixed runtime package overlay must precede timestamp "
                "normalization"
            )

    for relative in ADOPTER_DOCKERFILES:
        text = texts[relative]
        if not text.startswith(f"# syntax={DOCKERFILE_FRONTEND}\n"):
            failures.append(
                f"{relative}: pinned Dockerfile frontend must be the first line"
            )
        bases = FROM_RE.findall(text)
        if not bases:
            failures.append(f"{relative}: no FROM instruction found")
        local_stages = set(STAGE_NAME_RE.findall(text))
        for base in bases:
            if base in local_stages:
                continue
            if not DIGEST_PIN_RE.search(base):
                failures.append(
                    f"{relative}: upstream base is not pinned by immutable digest: {base}"
                )
        require(
            text,
            f"FROM {RUST_BUILDER} AS chef",
            relative,
            "pinned Debian 13 Rust builder",
            failures,
        )
        require(
            text,
            "chown -R 65532:65532",
            relative,
            "numeric nonroot-owned runtime directories",
            failures,
        )
        if re.search(
            r"chown -R 65532:65532 /workspace/runtime-root(?:\s|$)", text
        ):
            failures.append(
                f"{relative}: adopter runtime must not make the complete libc root nonroot-owned"
            )
        if text.count(RUNTIME_ROOT_NORMALIZATION) != 2:
            failures.append(
                f"{relative}: each adopter runtime must normalize fixed runtime "
                "package metadata"
            )
        if text.count(RUNTIME_PACKAGE_MOUNT) != 2:
            failures.append(
                f"{relative}: each adopter runtime must mount the fixed runtime "
                "package installer"
            )
        if text.count(f"{RUNTIME_PACKAGE_COMMAND} \\\n") != 2:
            failures.append(
                f"{relative}: each adopter runtime must install the fixed runtime "
                "package overlay"
            )
        for runtime_package_add in RUNTIME_PACKAGE_ADDS:
            if text.count(runtime_package_add) != 2:
                failures.append(
                    f"{relative}: each adopter runtime must use the fixed runtime "
                    f"package input: {runtime_package_add!r}"
                )
        stages = distroless_stages(text)
        if not stages:
            failures.append(
                f"{relative}: no stage runs on the Distroless Debian 13 non-root runtime"
            )
        for base, stage in stages:
            if base != DISTROLESS_RUNTIME:
                failures.append(
                    f"{relative}: Distroless runtime is not the pinned base: {base}"
                )
            for forbidden in ("\nRUN ", "apt-get", "/bin/sh", "curl ", "wget "):
                if forbidden in stage:
                    failures.append(
                        f"{relative}: Distroless runtime contains {forbidden.strip()!r}"
                    )

    for relative, contract in HTTP_PROBE_DOCKERFILES.items():
        runtime = runtime_stage(texts[relative], relative)
        binary = contract["binary"]
        require(
            texts[relative],
            f"/usr/local/bin/{binary}",
            relative,
            f"{binary} binary",
            failures,
        )
        for key in ("environment", "entrypoint", "command"):
            expected = contract.get(key)
            if expected is None:
                continue
            require(
                runtime,
                expected,
                relative,
                f"fixed {binary} {key}",
                failures,
            )
        if f"\n{runtime}".count("\nENTRYPOINT ") != 1:
            failures.append(
                f"{relative}: {binary} runtime must declare exactly one ENTRYPOINT"
            )
        tool = contract.get("tool")
        if tool is not None:
            install = (
                f"install -m 0755 /workspace/image-bin/{tool} "
                f"/workspace/runtime-root/usr/local/bin/{tool}"
            )
            require(
                texts[relative],
                install,
                relative,
                f"{tool} operator tool",
                failures,
            )
            if (
                install in texts[relative]
                and RUNTIME_ROOT_NORMALIZATION in texts[relative]
                and texts[relative].index(install)
                > texts[relative].index(RUNTIME_ROOT_NORMALIZATION)
            ):
                failures.append(
                    f"{relative}: {tool} operator tool must precede timestamp "
                    "normalization"
                )
            if f"if [ -e /workspace/image-bin/{tool} ]" in texts[relative]:
                failures.append(
                    f"{relative}: {tool} operator tool must be required by every "
                    "release image build"
                )
        if "environment" not in contract and "\nENV " in f"\n{runtime}":
            failures.append(
                f"{relative}: {binary} binds its configuration through the "
                "command, so its runtime must declare no runtime environment"
            )
        if "HEALTHCHECK" in runtime:
            failures.append(
                f"{relative}: HTTP-probed runtime must not carry a binary HEALTHCHECK"
            )

    candidate_workflow = texts[Path(".github/workflows/release-candidate.yml")]
    release_workflow = texts[Path(".github/workflows/release.yml")]
    binary_recipe = texts[Path("release/scripts/build-release-binaries.sh")]
    require(
        candidate_workflow,
        f"RELEASE_BUILDER_IMAGE: {RUST_BUILDER}",
        Path(".github/workflows/release-candidate.yml"),
        "pinned Debian 13 release builder",
        failures,
    )
    # The workflow passes the builder in, and the recipe refuses anything but
    # its own default, so both ends have to carry the same pin.
    require(
        binary_recipe,
        f'default_builder_image="{RUST_BUILDER}"',
        Path("release/scripts/build-release-binaries.sh"),
        "pinned Debian 13 release builder",
        failures,
    )
    for forbidden in (
        "RELEASE_BUILDER_IMAGE:",
        "release/scripts/build-release-binaries.sh",
        "release/scripts/build-release-image.sh",
        "cargo build",
        "docker buildx build",
    ):
        if forbidden in release_workflow:
            failures.append(
                ".github/workflows/release.yml: promotion workflow must not "
                f"rebuild candidate artifacts: {forbidden!r}"
            )
    return failures


def main() -> int:
    failures = check_repository()
    if failures:
        print("Debian 13 image contract check failed:", file=sys.stderr)
        for failure in failures:
            print(f"- {failure}", file=sys.stderr)
        return 1
    print("Debian 13 image contract check passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
