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

layouts = import_module("compare-release-image-layouts")
labels = import_module("check-release-image-oci-labels")
ROOT = Path(__file__).resolve().parents[2]
SERVICE_RUNTIME = "registry-service-runtime"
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


def verify_files(name, layers, binary_sha256):
    # Read the tar members in place. Never unpack image paths on the host.
    state = PurePosixPath(f"var/lib/{name}")
    settings = PurePosixPath(f"etc/{name}")
    expected = {f"usr/local/bin/{name}": (binary_sha256, 0o755)}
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


def smoke(name, application, media_type, config, layers, version):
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
        subprocess.run(["docker", "image", "load", "--quiet"], stdin=stream, check=True)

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
    if result.returncode != 0 or result.stdout != f"{name} {version}\n":
        raise ValueError(f"{name} failed version smoke")
    if name == COMPACT:
        for args, status, text in (
            ((), 2, "see --help"),
            (("/missing/service.yaml",), 1, f"{COMPACT} stopped: "),
        ):
            result = run(*args)
            if result.returncode != status or text not in result.stderr:
                raise ValueError(f"expected refusal for {args}")
        return
    for args in (
        (),
        ("--development",),
        ("multi", "--runtime-config", "/missing.yaml"),
    ):
        result = run(*args)
        if result.returncode != 2 or "Usage:" not in result.stderr:
            raise ValueError(f"expected usage refusal for {args}")
    for product in ("breg", "casework", "coordinator", "messaging", "evidence"):
        result = run(product, "--runtime-config", "/missing.yaml")
        if result.returncode != 1 or product not in result.stderr:
            raise ValueError(f"{product} failed missing-config smoke")


def verify(args):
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
    verify_files(args.name, layers, args.binary_sha256)
    if args.smoke:
        smoke(
            args.name,
            layouts.digest_blob(args.layout, context["application_manifest_digest"]),
            context["topology"]["application_descriptor"]["media_type"],
            config_path,
            layers,
            args.version,
        )
    print(f"Verified {args.name} {digest}, config {image_id}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--name", default=SERVICE_RUNTIME, choices=[SERVICE_RUNTIME, COMPACT]
    )
    parser.add_argument("--layout", type=Path, required=True)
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
