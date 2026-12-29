#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Make a local OCI image from a verified standard runtime digest. Never push."""

import argparse
import hashlib
from importlib import import_module
import json
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile

from release_roster import SERVICE_PRODUCTS, SERVICE_RUNTIME, parse_version, standard_service_images

verify = import_module("verify-service-runtime-image")
layouts = verify.layouts
REPOSITORY = f"ghcr.io/registrystack/{SERVICE_RUNTIME}"


def write_json_blob(output, value, media_type):
    data = json.dumps(value, separators=(",", ":"), sort_keys=True).encode()
    digest = "sha256:" + hashlib.sha256(data).hexdigest()
    layouts.digest_blob(output, digest).write_bytes(data)
    return {"mediaType": media_type, "digest": digest, "size": len(data)}


def build(layout, digest, product, output, *, run, fetch=False):
    """Reuse the base and one COPY layer. Verify every consumed blob before use."""
    def read(target, kind="blob"):
        path = layouts.digest_blob(layout, target)
        if fetch and not path.exists():
            with path.open("xb") as stream:
                subprocess.run(["crane", kind, f"{REPOSITORY}@{target}"], stdout=stream, check=True)
        return layouts.verified_digest_blob(layout, target)

    manifest = layouts.read_json(read(digest, "manifest"))
    if not isinstance(manifest, dict) or manifest.get("mediaType") != layouts.OCI_MANIFEST or manifest.get("schemaVersion") != 2:
        raise ValueError("expected the single-platform release OCI manifest")
    config_path = read(manifest["config"]["digest"])
    if config_path.stat().st_size != manifest["config"]["size"]:
        raise ValueError("release image config size mismatch")
    source = layouts.read_json(config_path)
    config = source["config"]
    labels = config["Labels"]
    version = labels["org.opencontainers.image.version"]
    revision = labels["org.opencontainers.image.revision"]
    verify.labels.require_oci_labels(
        digest, config, {"source": verify.SOURCE, "revision": revision, "version": version}, {}
    )
    if (source["os"], source["architecture"]) != ("linux", "amd64") or (
        config.get("Entrypoint") != [f"/usr/local/bin/{SERVICE_RUNTIME}"]
        or config.get("Cmd") or "Healthcheck" in config or config.get("Env") != verify.RUNTIME_ENV
        or config.get("WorkingDir") != f"/var/lib/{SERVICE_RUNTIME}"
        or not re.fullmatch("[0-9a-f]{40}", revision)
        or not isinstance(version, str) or not version
    ):
        raise ValueError("expected the standard Linux amd64 serving image")
    if not standard_service_images(parse_version(version.split("-")[0])):
        raise ValueError("release predates the standard service images")
    # The fixed Dockerfile ends with the selector, then one COPY per product.
    layers = manifest["layers"]
    base = len(layers) - 1 - len(SERVICE_PRODUCTS)
    ids = source["rootfs"]["diff_ids"]
    if base < 1 or len(ids) != len(layers) or source["rootfs"]["type"] != "layers":
        raise ValueError("invalid service image layer inventory")
    indexes = [*range(base), base + 1 + SERVICE_PRODUCTS.index(product)]
    selected = [layers[i] for i in indexes]
    paths = [read(layer["digest"]) for layer in selected]
    for i, path in zip(indexes, paths, strict=True):
        if path.stat().st_size != layers[i]["size"] or verify.diff_id(path) != ids[i]:
            raise ValueError("release image layer size or DiffID mismatch")
    with tarfile.open(paths[-1], "r|*") as archive:
        binary = None
        for member in archive:
            if member.isdir():
                continue
            if (binary or not member.isfile()
                    or PurePosixPath(member.name) != PurePosixPath("usr/local/bin", product)):
                raise ValueError(f"expected only the {product} executable in its layer")
            binary = hashlib.file_digest(archive.extractfile(member), "sha256").hexdigest()
    if not binary:
        raise ValueError(f"missing {product} executable")
    verify.verify_files(SERVICE_RUNTIME, paths, {product: binary})

    # Do not inherit the original image's history, attestation or release identity.
    document = {
        "os": "linux", "architecture": "amd64",
        "rootfs": {"type": "layers", "diff_ids": [ids[i] for i in indexes]},
        "config": {
            "User": "65532", "Env": verify.RUNTIME_ENV, "WorkingDir": config["WorkingDir"],
            "Entrypoint": [f"/usr/local/bin/{product}"],
            "Labels": {**labels, "org.registrystack.derived-from": f"{REPOSITORY}@{digest}"},
        },
    }
    output.mkdir(mode=0o700)
    (output / "blobs/sha256").mkdir(parents=True)
    for path in paths:
        shutil.copyfile(path, output / "blobs/sha256" / path.name)
    config_blob = write_json_blob(output, document, "application/vnd.oci.image.config.v1+json")
    application = write_json_blob(output, {
        "schemaVersion": 2, "mediaType": layouts.OCI_MANIFEST, "config": config_blob, "layers": selected,
    }, layouts.OCI_MANIFEST)
    (output / "index.json").write_text(json.dumps({"schemaVersion": 2, "manifests": [application]}))
    (output / "oci-layout").write_text('{"imageLayoutVersion":"1.0.0"}')
    derived = application["digest"]
    context = layouts.manifest_context(output, published_digest=derived)
    if run:
        image_id = verify.smoke(
            product, layouts.digest_blob(output, derived), layouts.OCI_MANIFEST,
            layouts.digest_blob(output, context["config_digest"]),
            [layouts.digest_blob(output, item) for item in context["ordered_layer_digests"]], version,
        )
        print(f"{product} OCI manifest {derived}, source {digest}", file=sys.stderr)
        print(image_id)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("product", choices=SERVICE_PRODUCTS)
    parser.add_argument("--image", required=True, help="authenticated runtime repository@sha256:…")
    parser.add_argument("--output", type=Path, required=True, help="new OCI layout directory")
    args = parser.parse_args()
    repository, _, digest = args.image.partition("@")
    if (repository != REPOSITORY or not re.fullmatch("sha256:[0-9a-f]{64}", digest)
            or digest == "sha256:" + "0" * 64):
        parser.error(f"use the verified {REPOSITORY} digest")
    try:
        with tempfile.TemporaryDirectory() as work:
            layout = Path(work)
            (layout / "blobs/sha256").mkdir(parents=True)
            build(layout, digest, args.product, args.output, run=True, fetch=True)
    except (OSError, EOFError, ValueError, TypeError, KeyError, tarfile.TarError,
            subprocess.SubprocessError, verify.labels.CheckError) as error:
        parser.exit(1, f"Single-product image build failed: {error}\n")


if __name__ == "__main__":
    main()
