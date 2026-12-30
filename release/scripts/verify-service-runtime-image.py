#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Verify and optionally smoke a local, single-platform shared process image."""

import argparse
import gzip
import hashlib
from importlib import import_module
import io
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import tarfile
import tempfile

from nightly_release import expected_version_line
import release_roster

layouts = import_module("compare-release-image-layouts")
labels = import_module("check-release-image-oci-labels")
ROOT = Path(__file__).resolve().parents[2]
SERVICE_RUNTIME = release_roster.SERVICE_RUNTIME
SERVICE_TOOLS = release_roster.SERVICE_TOOLS
COMPACT = "registry-compact"
SOURCE = "https://github.com/registrystack/registry-stack"
RUNTIME_ENV = [
    "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    "SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt",
]


def diff_id(layer):
    # The OCI config identifies uncompressed bytes, including tar padding.
    with layer.open("rb") as raw:
        if raw.peek(2)[:2] == b"\x1f\x8b":
            with gzip.GzipFile(fileobj=raw) as stream:
                digest = hashlib.file_digest(stream, "sha256")
        else:
            digest = hashlib.file_digest(raw, "sha256")
    return f"sha256:{digest.hexdigest()}"


def staged_commands(name, version, path):
    if name == COMPACT:
        return {}
    if not release_roster.standard_service_images(release_roster.parse_version(version.split("-")[0])):
        if name == SERVICE_TOOLS:
            raise ValueError("tools image predates the standard roster")
        return {}
    if not path or path.is_symlink() or not path.is_file():
        raise ValueError("standard images require the merged image-bin checksums")
    checksums = {}
    for line in path.read_text().splitlines():
        digest, separator, binary = line.partition("  ")
        if (not separator or not re.fullmatch("[0-9a-f]{64}", digest)
                or not binary or binary in checksums):
            raise ValueError("invalid or duplicate staged checksum")
        checksums[binary] = digest
    missing = set(release_roster.SERVICE_COMMANDS[name]) - checksums.keys()
    if missing:
        raise ValueError(f"missing staged checksums: {', '.join(sorted(missing))}")
    return {binary: checksums[binary] for binary in release_roster.SERVICE_COMMANDS[name]}


def verify_files(name, layers, binaries):
    # Read the tar members in place. Never unpack image paths on the host.
    state = PurePosixPath(f"var/lib/{name}")
    settings = PurePosixPath(f"etc/{name}")
    expected = {f"usr/local/bin/{binary}": (sha, 0o755) for binary, sha in binaries.items()}
    state_found = False
    for notice in ("LICENSE", "THIRD_PARTY_NOTICES"):
        digest = hashlib.sha256((ROOT / notice).read_bytes()).hexdigest()
        expected[f"licenses/{name}/{notice}"] = (digest, 0o644)
    for layer in layers:
        with tarfile.open(layer, "r|*") as archive:
            for member in archive:
                path = PurePosixPath(member.name)
                if path.is_absolute() or ".." in path.parts:
                    raise ValueError("unexpected absolute or parent path in OCI layer")
                if any(part.startswith(".wh.") for part in path.parts):
                    raise ValueError("unexpected whiteout in runtime image")
                if path == state:
                    if not member.isdir() or (member.uid, member.gid, member.mode) != (
                        65532,
                        65532,
                        0o700,
                    ):
                        raise ValueError(
                            f"unexpected runtime directory permissions: {path}"
                        )
                    state_found = True
                    continue
                if path == settings and member.isdir():
                    continue
                if path.is_relative_to(state) or path.is_relative_to(settings):
                    raise ValueError(f"expected empty runtime directories: {path}")
                if not (
                    path.is_relative_to("usr/local/bin")
                    or path.is_relative_to(f"licenses/{name}")
                ):
                    continue
                if member.isdir():
                    continue
                wanted = expected.pop(str(path), None)
                if (
                    not wanted
                    or not member.isfile()
                    or member.uid != 0
                    or member.mode != wanted[1]
                ):
                    raise ValueError(f"unexpected runtime file or permissions: {path}")
                if (
                    hashlib.file_digest(
                        archive.extractfile(member), "sha256"
                    ).hexdigest()
                    != wanted[0]
                ):
                    raise ValueError(f"runtime file differs from staged input: {path}")
    if expected:
        raise ValueError(f"missing runtime files: {', '.join(expected)}")
    if not state_found:
        raise ValueError(f"missing runtime directory: {state}")


def smoke(name, application, media_type, config, layers, version, commands=()) -> str:
    """Return the inspected Docker image ID after all smoke checks pass."""
    # Preserve the verified application manifest for containerd. Classic Docker
    # reads manifest.json and addresses the same layers by the config digest.
    def path(blob):
        return f"blobs/sha256/{blob.name}"

    manifest_id = f"sha256:{application.name}"
    config_id = f"sha256:{config.name}"
    descriptor = {
        "digest": manifest_id,
        "mediaType": media_type,
        "size": application.stat().st_size,
    }
    entries = {
        "oci-layout": {"imageLayoutVersion": "1.0.0"},
        "index.json": {"schemaVersion": 2, "manifests": [descriptor]},
        "manifest.json": [
            {
                "Config": path(config),
                "Layers": [path(p) for p in layers],
                "RepoTags": [],
            }
        ],
    }
    with tempfile.TemporaryFile() as stream:
        with tarfile.open(fileobj=stream, mode="w") as archive:
            for path_name, value in entries.items():
                entry = tarfile.TarInfo(path_name)
                data = json.dumps(value).encode()
                entry.size = len(data)
                archive.addfile(entry, io.BytesIO(data))
            for blob in (application, config, *layers):
                archive.add(blob, arcname=path(blob), recursive=False)
        stream.seek(0)
        subprocess.run(["docker", "image", "load", "--quiet"], stdin=stream, stdout=sys.stderr, check=True)

    for image_id in (manifest_id, config_id):
        inspected = subprocess.run(
            ["docker", "image", "inspect", image_id], capture_output=True, timeout=30,
            check=False,
        )
        if inspected.returncode == 0:
            break
    else:
        raise ValueError("loaded runtime is unavailable under either verified identity")

    def run(*args):
        return subprocess.run(
            [
                "docker",
                "run",
                "--rm",
                "--pull=never",
                "--read-only",
                "--network=none",
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges",
                image_id,
                *args,
            ],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )

    result = run("--version")
    if result.returncode != 0 or result.stdout != expected_version_line(name, version) + "\n":
        raise ValueError(f"{name} failed version smoke")
    if commands:
        wrong_role = (("flow",), ("flow-runtime",)) if name == SERVICE_RUNTIME else (("breg",),)
        for args in ((), ("multi",), ("/usr/local/bin/breg",), *wrong_role, ("--development",)):
            result = run(*args)
            if result.returncode != 2 or "Choices: " + ", ".join(commands) not in result.stderr:
                raise ValueError(f"{name} did not report its command list for {args}")
        for command in commands:
            result = run(command, "--version")
            if result.returncode != 0 or result.stdout != expected_version_line(command, version) + "\n":
                raise ValueError(f"{name} failed version smoke for {command}")
    if (name == SERVICE_RUNTIME and commands) or name in release_roster.SERVICE_PRODUCTS:
        for product in commands or [name]:
            args = ["--runtime-config", "/missing.yaml"]
            if product == "flow-host":
                args = ["--installation", "/missing.yaml", "--runtime", "/missing.yaml", "serve"]
            elif product in ("evidence", "evidence-oid4vci", "evidence-oid4vp", "registry-document-generation"):
                args.insert(0, "serve")
            elif product not in ("breg", "discovery"):
                args.append("serve")
            prefix = [product] if commands else []
            result = run(*prefix, *args)
            if product == "registry-document-generation":
                if result.returncode != 20 or "runtime-invalid" not in result.stderr:
                    raise ValueError(f"{product} failed native missing-config smoke")
                # The native server re-execs itself as __worker. Without stdin,
                # the worker must reject the missing frame, not reach the CLI.
                result = run(*prefix, "__worker")
                if result.returncode != 11 or "worker: cannot read request" not in result.stderr:
                    raise ValueError(f"{product} failed native worker smoke")
            elif result.returncode not in (1, 2) or not result.stderr or "Usage:" in result.stderr:
                raise ValueError(f"{product} failed native missing-config smoke")
        return image_id
    if name == SERVICE_TOOLS:
        for command in ("flow-host", "flow-runtime"):
            result = run(command, "migrate", "--help")
            if result.returncode != 0 or "migrate" not in result.stdout:
                raise ValueError(f"{command} failed migration help smoke")
        return image_id
    if name == COMPACT:
        for args, status, text in (
            ((), 2, "see --help"),
            (("/missing/service.yaml",), 1, f"{COMPACT} stopped: "),
        ):
            result = run(*args)
            if result.returncode != status or text not in result.stderr:
                raise ValueError(f"expected refusal for {args}")
        return image_id
    for args in (
        (),
        ("--development",),
        ("multi", "--runtime-config", "/missing.yaml"),
    ):
        result = run(*args)
        if result.returncode != 2 or "Usage:" not in result.stderr:
            raise ValueError(f"expected usage refusal for {args}")
    previous = release_roster.parse_version(version.split("-")[0])
    for product in ("breg", "casework", release_roster.release_name(previous, "messaging"), "evidence"):
        result = run(product, "--runtime-config", "/missing.yaml")
        if result.returncode != 1 or product not in result.stderr:
            raise ValueError(f"{product} failed missing-config smoke")
    return image_id


def verify(args):
    if args.ready and not (
        args.smoke and args.rstack and args.postgres_bin_dir and args.name == SERVICE_RUNTIME
        and release_roster.standard_service_images(release_roster.parse_version(args.version.split("-")[0]))
    ):
        raise ValueError("--ready requires the standard runtime, --smoke, --rstack and --postgres-bin-dir")
    state = f"/var/lib/{args.name}"
    if not re.fullmatch(r"[0-9a-f]{64}", args.binary_sha256):
        raise ValueError("expected one staged executable SHA-256")
    metadata = layouts.read_json(args.metadata)
    digest = metadata["containerimage.digest"]
    if not isinstance(digest, str):
        raise ValueError("missing BuildKit image digest")
    context = layouts.manifest_context(
        args.layout, expected_platform=args.platform, published_digest=digest
    )
    image_id = context["config_digest"]
    if metadata.get("containerimage.config.digest") != image_id:
        raise ValueError("BuildKit config digest does not match the OCI manifest")
    config_path = layouts.digest_blob(args.layout, image_id)
    document = layouts.read_json(config_path)
    if f"{document['os']}/{document['architecture']}" != args.platform:
        raise ValueError("unexpected image platform")
    config = document["config"]
    labels.require_oci_labels(
        str(args.layout),
        config,
        {"source": SOURCE, "revision": args.revision, "version": args.version},
        {},
    )
    if config.get("Entrypoint") != [f"/usr/local/bin/{args.name}"] or config.get("Cmd") not in (
        None,
        [],
    ):
        raise ValueError("expected only the runtime Entrypoint and no default Cmd")
    if config.get("WorkingDir") != state:
        raise ValueError("expected the private runtime WorkingDir")
    if "Healthcheck" in config:
        raise ValueError("the deployment owns probes, expected no Healthcheck")
    if config.get("Env") != RUNTIME_ENV:
        raise ValueError("expected only the pinned runtime base Env")
    layers = [
        layouts.digest_blob(args.layout, d) for d in context["ordered_layer_digests"]
    ]
    rootfs = document.get("rootfs")
    if (
        not isinstance(rootfs, dict)
        or rootfs.get("type") != "layers"
        or rootfs.get("diff_ids") != [diff_id(layer) for layer in layers]
    ):
        raise ValueError("OCI rootfs diff_ids do not match the ordered layers")
    commands = staged_commands(args.name, args.version, args.checksums)
    if commands and args.platform != "linux/amd64":
        raise ValueError("standard service images require Linux amd64")
    verify_files(args.name, layers, {args.name: args.binary_sha256, **commands})
    if args.smoke:
        loaded = smoke(
            args.name,
            layouts.digest_blob(args.layout, context["application_manifest_digest"]),
            context["topology"]["application_descriptor"]["media_type"],
            config_path,
            layers,
            args.version,
            commands,
        )
        if args.ready:
            subprocess.run([
                sys.executable, str(Path(__file__).with_name("smoke-service-runtime.py")),
                "--image", loaded, "--bin-dir", str(args.checksums.parent),
                "--rstack", str(args.rstack), "--postgres-bin-dir", str(args.postgres_bin_dir),
            ], check=True)
        if commands and args.name == SERVICE_RUNTIME:
            # Exercise the operator recipe against these exact bytes before promotion.
            single = import_module("build-single-product-image")
            for product in commands:
                with tempfile.TemporaryDirectory() as work:
                    single.build(args.layout, digest, product, Path(work) / product, run=True)
    print(f"Verified {args.name} {digest}, config {image_id}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--name", default=SERVICE_RUNTIME, choices=[SERVICE_RUNTIME, SERVICE_TOOLS, COMPACT]
    )
    parser.add_argument("--layout", type=Path, required=True)
    parser.add_argument("--checksums", type=Path, help="trusted image-bin/SHA256SUMS")
    parser.add_argument("--metadata", type=Path, required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument(
        "--binary-sha256", required=True, help="trusted staged executable SHA-256"
    )
    parser.add_argument(
        "--platform", default="linux/amd64", choices=["linux/amd64", "linux/arm64"]
    )
    parser.add_argument(
        "--smoke", action="store_true", help="load and run the verified local image"
    )
    parser.add_argument("--ready", action="store_true", help="start, probe and stop the verified runtime")
    parser.add_argument("--rstack", type=Path, help="staged Linux amd64 rstack for --ready")
    parser.add_argument("--postgres-bin-dir", type=Path, help="PostgreSQL server tools for --ready")
    try:
        verify(parser.parse_args())
    except (
        EOFError,
        OSError,
        ValueError,
        KeyError,
        TypeError,
        tarfile.TarError,
        subprocess.SubprocessError,
        labels.CheckError,
    ) as error:
        print(f"Shared process image verification failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
