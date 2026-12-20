# SPDX-License-Identifier: Apache-2.0
"""Count unique bytes in local Docker save layers under a shared scratch-image recipe."""

from argparse import ArgumentParser
import json
from pathlib import Path
import subprocess
import tarfile

from bench import PRODUCTS

BUILD = Path(__file__).resolve().parents[2] / "deploy/examples/service-runtime/build.sh"


def layers(stream):
    sizes = {}
    manifest = []
    with tarfile.open(fileobj=stream, mode="r|") as archive:
        for entry in archive:
            if entry.name == "manifest.json":
                manifest = json.load(archive.extractfile(entry))
            elif entry.isfile():
                sizes[entry.name] = entry.size
    if len(manifest) != 1 or not manifest[0].get("Layers"):
        raise ValueError("expected a single local image with layers")
    try:
        return {name: sizes[name] for name in manifest[0]["Layers"]}
    except KeyError:
        raise ValueError("saved image is missing a layer") from None


def total(sets):
    unique = {}
    for group in sets:
        for layer, size in group.items():
            if unique.setdefault(layer, size) != size:
                raise ValueError("inconsistent layer size")
    return sum(unique.values())


def measure(binary):
    image = subprocess.check_output(["bash", BUILD, binary], text=True).strip()
    with subprocess.Popen(
        ["docker", "image", "save", image], stdout=subprocess.PIPE
    ) as saved:
        result = layers(saved.stdout)
        if saved.wait() != 0:
            raise RuntimeError("image export failed")
    print(
        json.dumps(
            {"executable": binary.name, "image": image, "bytes": total([result])}
        ),
        flush=True,
    )
    return result


if __name__ == "__main__":
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--binaries", type=Path, required=True)
    bins = parser.parse_args().binaries.resolve(strict=True)
    separate = [measure(bins / name) for name in PRODUCTS]
    common = measure(bins / "examples/compact")
    print(
        json.dumps(
            {"separateUniqueBytes": total(separate), "commonBytes": total([common])}
        )
    )
