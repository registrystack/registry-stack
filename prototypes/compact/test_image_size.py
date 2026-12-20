# SPDX-License-Identifier: Apache-2.0
import io
import json
import tarfile
import unittest

from image_size import layers, total


def archive(paths, manifest):
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w") as output:
        for name, value in [
            *paths.items(),
            ("manifest.json", json.dumps(manifest).encode()),
        ]:
            item = tarfile.TarInfo(name)
            item.size = len(value)
            output.addfile(item, io.BytesIO(value))
    data.seek(0)
    return data


class SavedLayers(unittest.TestCase):
    def test_counts_only_layers_once_per_content_address(self):
        layers_a = layers(
            archive(
                {"lib": b"abc", "a": b"1", "unrelated": b"123"},
                [{"Layers": ["lib", "a"]}],
            )
        )
        layers_b = layers(
            archive({"lib": b"abc", "b": b"12"}, [{"Layers": ["lib", "b"]}])
        )
        self.assertEqual(total([layers_a]), 4)
        self.assertEqual(total([layers_a, layers_b]), 6)

    def test_refuses_ambiguous_or_missing_layers(self):
        for manifest in (
            [],
            [{"Layers": ["missing"]}],
            [{"Layers": []}],
            [{"Layers": ["a"]}] * 2,
        ):
            with self.assertRaises(ValueError):
                layers(archive({"a": b"1"}, manifest))
        with self.assertRaises(ValueError):
            total([{"shared": 1}, {"shared": 2}])
