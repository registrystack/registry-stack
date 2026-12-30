#!/usr/bin/env python3
"""Collect review-only image evidence from release-rehearsal build products."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import time
from collections.abc import Mapping, Sequence
from datetime import datetime
from pathlib import Path
from typing import Any, TextIO


SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import image_exposure  # noqa: E402
import release_roster  # noqa: E402


ROOT = Path(__file__).resolve().parents[2]
HISTORICAL_IMAGES = frozenset(
    {
        "breg",
        "breg-mcp",
        "breg-review",
        "casework",
        "coordinator",
        "discovery",
        "documents",
        "evidence",
        "evidence-oid4vci",
        "evidence-oid4vp",
        "messaging",
        "registry-render",
        "scheduling",
    }
)
IMAGE_NAMES = HISTORICAL_IMAGES | frozenset(
    {
        "functions-host",
        "registry-compact",
        "registry-service-runtime",
        "registry-service-tools",
        "registry-session",
    }
)
# The operator tool each stateful product image may carry beside its runtime.
OPERATOR_TOOLS = {
    "breg": "bregctl",
    "casework": "caseworkctl",
    "scheduling": "schedulingctl",
    "messaging": "messagingctl",
    "coordinator": "coordinatorctl",
    "documents": "documentsctl",
}
SEMVER_RE = re.compile(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)")
SHA256_RE = re.compile(r"sha256:[0-9a-f]{64}")
REVISION_RE = re.compile(r"[0-9a-f]{40}")
SOURCE_RE = re.compile(r"https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
OCI_LABELS = {
    "org.registrystack.runtime.uid": "65532",
    "org.registrystack.runtime.gid": "65532",
}


class EvidenceError(RuntimeError):
    """Advisory evidence could not be collected or verified exactly."""


def run_command(
    command: Sequence[str],
    *,
    env: Mapping[str, str] | None = None,
    stdout_path: Path | None = None,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    output: TextIO | int
    if stdout_path is None:
        output = subprocess.PIPE
    else:
        stdout_path.parent.mkdir(parents=True, exist_ok=True)
        output = stdout_path.open("w", encoding="utf-8")
    try:
        return subprocess.run(
            list(command),
            check=check,
            env=dict(env) if env is not None else None,
            stdout=output,
            stderr=subprocess.PIPE,
            text=True,
        )
    finally:
        if stdout_path is not None:
            output.close()


def require_identity(version: str, source: str, revision: str) -> None:
    if SEMVER_RE.fullmatch(version) is None:
        raise EvidenceError("version must be canonical semantic version text")
    if SOURCE_RE.fullmatch(source) is None:
        raise EvidenceError("source must be a canonical GitHub repository URL")
    if REVISION_RE.fullmatch(revision) is None:
        raise EvidenceError("revision must be a lowercase 40-character Git SHA")


def parse_roster(output: str) -> tuple[str, ...]:
    names = tuple(output.split())
    if not names:
        raise EvidenceError("release image roster is empty")
    if len(names) != len(set(names)):
        raise EvidenceError("release image roster contains duplicate names")
    unsupported = sorted(set(names) - IMAGE_NAMES)
    if unsupported:
        raise EvidenceError(
            f"release image roster contains unsupported names: {unsupported}"
        )
    return names


def parse_operator_tools(output: str, names: Sequence[str]) -> dict[str, str]:
    tools: dict[str, str] = {}
    for pair in output.split():
        image, separator, tool = pair.partition("=")
        if not separator or OPERATOR_TOOLS.get(image) != tool:
            raise EvidenceError(
                f"release operator tool roster contains an unsupported pair: {pair!r}"
            )
        if image in tools:
            raise EvidenceError(
                f"release operator tool roster names {image} more than once"
            )
        if image not in names:
            raise EvidenceError(
                f"release operator tool roster names {image}, which is not a "
                "release image"
            )
        tools[image] = tool
    return tools


def load_json_object(path: Path, description: str) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise EvidenceError(
            f"could not read {description} at {path}: {error}"
        ) from error
    if not isinstance(value, dict) or not value:
        raise EvidenceError(f"{description} at {path} must be a nonempty JSON object")
    return value


def validate_oci_config(
    path: Path,
    *,
    source: str,
    revision: str,
    version: str,
) -> tuple[str, ...]:
    document = load_json_object(path, "OCI config")
    if document.get("architecture") != "amd64" or document.get("os") != "linux":
        raise EvidenceError(f"OCI config at {path} must describe linux/amd64")
    rootfs = document.get("rootfs")
    if not isinstance(rootfs, dict) or rootfs.get("type") != "layers":
        raise EvidenceError(f"OCI config at {path} must contain a layers rootfs")
    diff_ids = rootfs.get("diff_ids")
    if (
        not isinstance(diff_ids, list)
        or not diff_ids
        or len(diff_ids) != len(set(diff_ids))
        or any(
            not isinstance(value, str) or SHA256_RE.fullmatch(value) is None
            for value in diff_ids
        )
    ):
        raise EvidenceError(f"OCI config at {path} must contain unique SHA-256 DiffIDs")
    config = document.get("config")
    if not isinstance(config, dict) or config.get("User") != "65532":
        raise EvidenceError(f"OCI config at {path} must retain runtime user 65532")
    labels = config.get("Labels")
    expected = {
        "org.opencontainers.image.source": source,
        "org.opencontainers.image.revision": revision,
        "org.opencontainers.image.version": version,
        **OCI_LABELS,
    }
    if not isinstance(labels, dict):
        raise EvidenceError(f"OCI config at {path} must contain identity labels")
    for label, wanted in expected.items():
        if labels.get(label) != wanted:
            raise EvidenceError(
                f"OCI config at {path} has {label}={labels.get(label)!r}; expected {wanted!r}"
            )
    return tuple(diff_ids)


def entrypoint_executable(path: Path) -> str:
    document = load_json_object(path, "OCI config")
    config = document.get("config")
    entrypoint = config.get("Entrypoint") if isinstance(config, dict) else None
    executable = (
        entrypoint[0] if isinstance(entrypoint, list) and entrypoint else None
    )
    if (
        not isinstance(executable, str)
        or not executable.startswith("/")
        or "\0" in executable
    ):
        raise EvidenceError(
            f"OCI config at {path} must name an absolute Entrypoint executable"
        )
    return executable


def write_exposure_report(
    *,
    name: str,
    rootfs_tar: Path,
    executable: str,
    temporary: Path,
    output: Path,
    subject: str | None = None,
) -> None:
    try:
        report = image_exposure.report_archive_executable(
            rootfs_tar, executable, image=name, temporary=temporary
        )
    except image_exposure.ExposureError as error:
        raise EvidenceError(
            f"ELF exposure report for {subject or name} failed: {error}"
        ) from error
    output.write_text(image_exposure.render_report(report), encoding="utf-8")


def validate_grype_database(descriptor: dict[str, Any]) -> None:
    database = descriptor.get("db")
    if not isinstance(database, dict):
        raise EvidenceError("Grype report lacks database metadata")
    status = database.get("status")
    status = status if isinstance(status, dict) else {}
    built = database.get("built") or status.get("built")
    checksum = database.get("checksum")
    if not isinstance(checksum, str) or not checksum:
        origin = status.get("from")
        if (
            not isinstance(origin, str)
            or re.search(r"checksum=sha256%3A[0-9a-fA-F]{64}", origin) is None
        ):
            raise EvidenceError("Grype report lacks database checksum metadata")
    if not isinstance(built, str):
        raise EvidenceError("Grype report lacks database build time")
    try:
        timestamp = datetime.fromisoformat(built.replace("Z", "+00:00"))
        if timestamp.tzinfo is None:
            raise ValueError("database build time must include a timezone")
        age = time.time() - timestamp.timestamp()
    except ValueError as error:
        raise EvidenceError("Grype database build time is invalid") from error
    if age < 0 or age > 259200:
        raise EvidenceError("Grype database is future-dated or older than three days")


def validate_scan(
    path: Path, *, tool: str, target_key: str, digest: str
) -> tuple[str, ...]:
    document = load_json_object(path, f"{tool} report")
    descriptor = document.get("descriptor")
    if not isinstance(descriptor, dict) or descriptor.get("name") != tool.lower():
        raise EvidenceError(f"{tool} report at {path} has an invalid descriptor")
    source = document.get("source")
    target = source.get(target_key) if isinstance(source, dict) else None
    if (
        not isinstance(source, dict)
        or source.get("type") != "image"
        or not isinstance(target, dict)
    ):
        raise EvidenceError(f"{tool} report at {path} must describe an image")
    user_input = target.get("userInput")
    repo_digests = target.get("repoDigests")
    if (
        not isinstance(user_input, str)
        or user_input.rsplit("@", 1)[-1] != digest
        or not isinstance(repo_digests, list)
        or not any(
            isinstance(value, str) and value.rsplit("@", 1)[-1] == digest
            for value in repo_digests
        )
    ):
        raise EvidenceError(f"{tool} report at {path} is not bound to {digest}")
    if target.get("architecture") != "amd64" or target.get("os") != "linux":
        raise EvidenceError(
            f"{tool} report at {path} was not collected from linux/amd64 "
            "daemon metadata"
        )
    layers = target.get("layers")
    if not isinstance(layers, list) or not layers:
        raise EvidenceError(f"{tool} report at {path} must retain image layers")
    layer_ids = tuple(
        layer.get("digest") if isinstance(layer, dict) else None for layer in layers
    )
    if len(layer_ids) != len(set(layer_ids)) or any(
        not isinstance(layer_id, str) or SHA256_RE.fullmatch(layer_id) is None
        for layer_id in layer_ids
    ):
        raise EvidenceError(f"{tool} report at {path} has invalid image layers")
    if tool == "Syft":
        if not isinstance(document.get("artifacts"), list) or not isinstance(
            document.get("files"), list
        ):
            raise EvidenceError(
                f"Syft report at {path} must retain artifacts and file metadata"
            )
    else:
        if not isinstance(document.get("matches"), list):
            raise EvidenceError(
                f"Grype report at {path} must retain vulnerability matches"
            )
        validate_grype_database(descriptor)
    return layer_ids


def reject_special_files(rootfs: Path) -> None:
    for path in rootfs.rglob("*"):
        mode = path.lstat().st_mode
        if (
            stat.S_ISBLK(mode)
            or stat.S_ISCHR(mode)
            or stat.S_ISFIFO(mode)
            or stat.S_ISSOCK(mode)
        ):
            raise EvidenceError(
                f"exported rootfs contains a forbidden special file: {path}"
            )


def registry_address(container: str) -> str:
    result = run_command(["docker", "port", container, "5000/tcp"])
    address = result.stdout.strip()
    if re.fullmatch(r"127\.0\.0\.1:[1-9][0-9]{0,4}", address) is None:
        raise EvidenceError(f"local registry returned an unsafe address: {address!r}")
    if int(address.rpartition(":")[2]) > 65535:
        raise EvidenceError(f"local registry returned an invalid port: {address!r}")
    return address


def wait_for_registry(address: str) -> None:
    for _ in range(30):
        result = run_command(
            ["curl", "--fail", "--silent", "--show-error", f"http://{address}/v2/"],
            check=False,
        )
        if result.returncode == 0:
            return
        time.sleep(1)
    raise EvidenceError("local registry did not become ready")


def staged_binary_sha256(name: str) -> str:
    directory = ROOT / "dist/image-bin"
    binary = directory / name
    sums = directory / "SHA256SUMS"
    for path in (binary, sums):
        if path.is_symlink() or not path.is_file():
            raise EvidenceError(f"{name} requires a regular staged file: {path}")
    with binary.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    entries = [
        line
        for line in sums.read_text(encoding="utf-8").splitlines()
        if line.endswith(f"  {name}")
    ]
    if entries != [f"{digest}  {name}"]:
        raise EvidenceError(f"{name} must have one matching staged checksum")
    return digest


def verifier_diagnostic(stderr: str) -> str:
    lines = stderr.strip().splitlines()
    if not lines:
        return "no diagnostic"
    if lines[0] == "Traceback (most recent call last):":
        # Report the exception type without forwarding paths or subprocess output.
        exception = re.match(r"([A-Z]\w*(?:Error|Exception)):", lines[-1])
        return exception[1][:400] if exception else "unexpected verifier exception"
    return lines[0][:400]


def service_probe_failure(result: subprocess.CompletedProcess[str]) -> str:
    if result.returncode == 0:
        return "completion marker mismatch"
    stages = {
        "fixture failed during Evidence package preparation": "fixture preparation",
        "fixture failed during signed Evidence answers": "signed Evidence answers",
        "Missing signed Evidence answers": "signed Evidence answer mismatch",
        "Evidence failed to drain": "Evidence drain",
        "Evidence audit or fixture teardown failed": "fixture audit or teardown",
        "missing private fixture volume": "fixture volume",
    }
    for line in reversed((result.stderr or "").splitlines()):
        stage = stages.get(line.strip().removeprefix("RuntimeError: "))
        if line.strip().startswith("RuntimeError: ") and stage:
            return f"probe exit {result.returncode}; {stage}"
    return f"probe exit {result.returncode}"


def prove_service_runtime(
    args: argparse.Namespace, *, digest_ref: str, digest: str
) -> None:
    fixture_image = getattr(args, "service_fixture_image", None)
    python_root = getattr(args, "service_python_root", None)
    binaries = getattr(args, "service_binaries", None)
    if (
        not isinstance(fixture_image, str)
        or SHA256_RE.fullmatch(fixture_image) is None
        or not isinstance(python_root, Path)
        or not isinstance(binaries, Path)
    ):
        raise EvidenceError("signed Evidence exercise requires a local fixture and staged binaries")
    root = python_root.resolve()
    interpreters = {path.resolve() for path in root.glob("*/bin/python3.13")}
    if len(interpreters) != 1:
        raise EvidenceError("signed Evidence exercise requires one portable Python 3.13")
    interpreter = interpreters.pop()
    if not interpreter.is_file() or not interpreter.is_relative_to(root):
        raise EvidenceError("signed Evidence exercise requires one portable Python 3.13")
    image_id = run_command(
        ["docker", "image", "inspect", "--format", "{{.Id}}", digest_ref]
    ).stdout.strip()
    if SHA256_RE.fullmatch(image_id) is None:
        raise EvidenceError("verified service runtime has no full local image ID")
    result = run_command(
        [
            str(interpreter), "-B",
            str(ROOT / "prototypes/compact/production_image.py"),
            "--image", image_id,
            "--fixture-image", fixture_image,
            "--python-root", str(python_root),
            "--binaries", str(binaries),
        ],
        env={**os.environ, "PYTHONPATH": str(python_root / "lib")},
        check=False,
    )
    if (
        result.returncode != 0
        or result.stdout.strip()
        != "Signed Evidence, access and release audit, denials and clean shutdown verified."
    ):
        raise EvidenceError(
            f"signed Evidence image exercise failed ({service_probe_failure(result)})"
        )
    receipt = {
        "schema_version": "registry-stack.service-runtime-signed-evidence.v1",
        "purpose": "review_only",
        "publication_eligible": False,
        "version": args.version,
        "revision": args.revision,
        "image_digest": digest,
        "image_id": image_id,
        "readiness_status": 200,
        "signed_evidence_status": 200,
        "signed_evidence_content_type": "application/jose+json",
        "denials_verified": True,
        "audit_verified": True,
        "clean_shutdown_verified": True,
    }
    output = args.output / "service-runtime"
    output.mkdir()
    (output / "signed-evidence.json").write_text(
        json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )


def collect(args: argparse.Namespace) -> None:
    require_identity(args.version, args.source, args.revision)
    if re.search(r"@sha256:[0-9a-f]{64}$", args.registry_image) is None:
        raise EvidenceError("registry image must be pinned by SHA-256 digest")
    if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", args.buildx_builder) is None:
        raise EvidenceError("Buildx builder name is invalid")
    if args.output.exists():
        raise EvidenceError(f"output path already exists: {args.output}")
    try:
        image_exposure.require_binutils()
    except image_exposure.ExposureError as error:
        raise EvidenceError(str(error)) from error
    head = run_command(["git", "rev-parse", "HEAD"]).stdout.strip()
    if head != args.revision:
        raise EvidenceError(
            f"checked-out source is {head!r}, expected {args.revision!r}"
        )
    roster_result = run_command(
        [
            sys.executable,
            str(ROOT / "release/scripts/release_candidate.py"),
            "image-names",
            "--version",
            args.version,
        ]
    )
    names = parse_roster(roster_result.stdout)
    standard = release_roster.standard_service_images(release_roster.parse_version(args.version))
    if standard and (
        HISTORICAL_IMAGES.intersection(names)
        or not release_roster.SERVICE_COMMANDS.keys() <= set(names)
    ):
        raise EvidenceError("release image roster must use both shared images without individual products")
    operator_tools_result = run_command(
        [
            sys.executable,
            str(ROOT / "release/scripts/release_candidate.py"),
            "image-operator-tools",
            "--version",
            args.version,
        ]
    )
    operator_tools = parse_operator_tools(operator_tools_result.stdout, names)

    args.output.mkdir(parents=True)
    for directory in ("exposure", "grype", "oci-config", "rootfs", "syft"):
        (args.output / directory).mkdir()
    registry_name = f"registry-stack-rehearsal-{os.getpid()}"
    registry_started = False
    daemon_refs: list[str] = []
    temporary_parent = Path(os.environ.get("RUNNER_TEMP", tempfile.gettempdir()))
    try:
        with tempfile.TemporaryDirectory(
            prefix="registry-stack-rehearsal-images.", dir=temporary_parent
        ) as temporary:
            temporary_path = Path(temporary)
            run_command(
                [
                    "docker",
                    "run",
                    "--detach",
                    "--rm",
                    "--name",
                    registry_name,
                    "--publish",
                    "127.0.0.1::5000",
                    args.registry_image,
                ]
            )
            registry_started = True
            address = registry_address(registry_name)
            wait_for_registry(address)
            run_command(["grype", "db", "update"])
            run_command(
                ["grype", "db", "status", "-o", "json"],
                stdout_path=args.output / "grype/grype-db-status.json",
            )
            load_json_object(
                args.output / "grype/grype-db-status.json", "Grype database status"
            )

            images: list[dict[str, str]] = []
            for name in names:
                layout = temporary_path / f"{name}.oci"
                metadata = temporary_path / f"{name}.metadata.json"
                image = f"rehearsal.invalid/{name}:{args.version}"
                build_env = {
                    **os.environ,
                    "RELEASE_BUILDX_BUILDER": args.buildx_builder,
                    "RELEASE_IMAGE_OCI_LAYOUT": str(layout),
                }
                run_command(
                    [
                        str(ROOT / "release/scripts/build-release-image.sh"),
                        name,
                        image,
                        args.source,
                        args.revision,
                        args.version,
                        str(metadata),
                    ],
                    env=build_env,
                )
                metadata_document = load_json_object(metadata, "BuildKit metadata")
                digest = metadata_document.get("containerimage.digest")
                if not isinstance(digest, str) or SHA256_RE.fullmatch(digest) is None:
                    raise EvidenceError(
                        f"BuildKit metadata for {name} has no exact image digest"
                    )
                run_command(
                    [
                        sys.executable,
                        str(ROOT / "release/scripts/check-release-image-oci-labels.py"),
                        f"oci-layout://{layout}",
                        "--source",
                        args.source,
                        "--revision",
                        args.revision,
                        "--version",
                        args.version,
                    ]
                )
                if name in release_roster.SERVICE_COMMANDS:
                    probe = []
                    if name == release_roster.SERVICE_RUNTIME and standard:
                        probe = [
                            "--ready", "--rstack", str(ROOT / f"dist/bin/rstack-v{args.version}-linux-amd64"),
                            "--postgres-bin-dir", "/usr/lib/postgresql/17/bin",
                        ]
                    verification = run_command(
                        [
                            sys.executable,
                            str(ROOT / "release/scripts/verify-service-runtime-image.py"),
                            "--name", name,
                            "--checksums", str(ROOT / "dist/image-bin/SHA256SUMS"),
                            "--layout",
                            str(layout),
                            "--metadata",
                            str(metadata),
                            "--revision",
                            args.revision,
                            "--version",
                            args.version,
                            "--binary-sha256",
                            staged_binary_sha256(name),
                            "--smoke", *probe,
                        ],
                        check=False,
                    )
                    if verification.returncode:
                        reason = verifier_diagnostic(verification.stderr)
                        raise EvidenceError(
                            f"{name} verifier exited {verification.returncode}: {reason}"
                        )
                tag_ref = f"{address}/{name}:review"
                run_command(
                    [
                        "oras",
                        "cp",
                        "--from-oci-layout",
                        "--to-plain-http",
                        f"{layout}@{digest}",
                        tag_ref,
                    ]
                )
                observed = run_command(
                    ["crane", "digest", "--insecure", tag_ref]
                ).stdout.strip()
                if observed != digest:
                    raise EvidenceError(
                        f"local registry digest for {name} is {observed!r}, expected {digest!r}"
                    )
                digest_ref = f"{address}/{name}@{digest}"
                run_command(["docker", "pull", "--platform", "linux/amd64", digest_ref])
                daemon_refs.append(digest_ref)
                repo_digests = json.loads(
                    run_command(
                        [
                            "docker",
                            "image",
                            "inspect",
                            "--format",
                            "{{json .RepoDigests}}",
                            digest_ref,
                        ]
                    ).stdout
                )
                if not isinstance(repo_digests, list) or digest_ref not in repo_digests:
                    raise EvidenceError(
                        f"Docker daemon did not retain exact image {digest_ref}"
                    )
                config_path = args.output / f"oci-config/{name}.json"
                run_command(
                    ["crane", "config", "--insecure", digest_ref],
                    stdout_path=config_path,
                )
                config_layers = validate_oci_config(
                    config_path,
                    source=args.source,
                    revision=args.revision,
                    version=args.version,
                )
                if name == "registry-service-runtime":
                    prove_service_runtime(args, digest_ref=digest_ref, digest=digest)
                executable = entrypoint_executable(config_path)
                syft_path = args.output / f"syft/{name}.syft.json"
                scan_env = {
                    **os.environ,
                    "SYFT_FILE_METADATA_SELECTION": "all",
                    "SYFT_FILE_METADATA_DIGESTS": "sha256",
                }
                run_command(
                    ["syft", f"docker:{digest_ref}", "-o", f"syft-json={syft_path}"],
                    env=scan_env,
                )
                grype_path = args.output / f"grype/{name}.grype.json"
                run_command(
                    ["grype", f"docker:{digest_ref}", "-o", "json"],
                    stdout_path=grype_path,
                )
                syft_layers = validate_scan(
                    syft_path, tool="Syft", target_key="metadata", digest=digest
                )
                grype_layers = validate_scan(
                    grype_path, tool="Grype", target_key="target", digest=digest
                )
                if syft_layers != grype_layers or syft_layers != config_layers:
                    raise EvidenceError(
                        f"OCI config, Syft, and Grype evidence for {name} have "
                        "different image layers"
                    )

                rootfs = temporary_path / f"{name}.rootfs"
                rootfs.mkdir()
                rootfs_tar = args.output / f"rootfs/{name}.tar"
                run_command(
                    ["crane", "export", "--insecure", digest_ref, str(rootfs_tar)]
                )
                run_command(
                    [
                        "tar",
                        "--extract",
                        f"--file={rootfs_tar}",
                        f"--directory={rootfs}",
                        "--no-same-owner",
                        "--no-same-permissions",
                    ]
                )
                reject_special_files(rootfs)
                write_exposure_report(
                    name=name,
                    rootfs_tar=rootfs_tar,
                    executable=executable,
                    temporary=temporary_path,
                    output=args.output / f"exposure/{name}.json",
                )
                # Every additional executable needs an exposure report. The
                # selector alone tells us nothing about its child processes.
                tools = [operator_tools[name]] if name in operator_tools else []
                if standard:
                    tools.extend(release_roster.SERVICE_COMMANDS.get(name, ()))
                for tool in tools:
                    write_exposure_report(
                        name=name,
                        rootfs_tar=rootfs_tar,
                        executable=f"/usr/local/bin/{tool}",
                        temporary=temporary_path,
                        output=args.output / f"exposure/{name}.{tool}.json",
                        subject=(f"{name} command {tool}" if name in release_roster.SERVICE_COMMANDS
                                 else f"{name} operator tool {tool}"),
                    )
                images.append({"name": name, "digest": digest})

            manifest = {
                "schema_version": "registry-stack.rehearsal-advisory-evidence.v1",
                "purpose": "review_only",
                "publication_eligible": False,
                "advisory_accepted": False,
                "version": args.version,
                "source": args.source,
                "revision": args.revision,
                "images": images,
            }
            (args.output / "collection.json").write_text(
                json.dumps(manifest, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
    finally:
        for image_ref in daemon_refs:
            run_command(["docker", "image", "rm", "--force", image_ref], check=False)
        if registry_started:
            run_command(["docker", "rm", "--force", registry_name], check=False)


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True)
    parser.add_argument("--source", required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--registry-image", required=True)
    parser.add_argument("--buildx-builder", required=True)
    parser.add_argument("--service-fixture-image", help="Full local PostgreSQL 17 fixture image ID")
    parser.add_argument("--service-python-root", type=Path, help="Offline Linux Python 3.13 fixture root")
    parser.add_argument("--service-binaries", type=Path, help="Matching Evidence fixture binaries")
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    try:
        collect(parse_args(argv))
    except (
        EvidenceError,
        OSError,
        subprocess.SubprocessError,
        json.JSONDecodeError,
    ) as error:
        print(f"advisory evidence collection failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
