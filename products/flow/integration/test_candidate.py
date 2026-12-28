# SPDX-License-Identifier: Apache-2.0
"""A local deployment must use the exact supplied native definitions."""
import tempfile
import unittest
from pathlib import Path

from licensing import stage_definitions


class Candidate(unittest.TestCase):
    def test_owner_inputs_are_copied_exactly_without_runtime_settings(self):
        with tempfile.TemporaryDirectory() as tmp:
            src, dst = Path(tmp) / "owners", Path(tmp) / "dev"
            files = ("breg/registry.yaml", "breg/tests/journeys.yaml", "casework/casework.yaml")
            for name in files:
                for root in (src, dst):
                    (root / name).parent.mkdir(exist_ok=True, parents=True)
                    (root / name).write_bytes(b"version: '2'\n" if root == src else b"old")
            (src / "dev.yaml").write_text("must not be copied")
            stage_definitions(src, dst)
            for name in files:
                self.assertEqual((dst / name).read_bytes(), (src / name).read_bytes())
            self.assertFalse((dst / "dev.yaml").exists())
            (src / files[0]).unlink()
            (src / files[0]).symlink_to(src / files[1])
            with self.assertRaises(ValueError):
                stage_definitions(src, dst)
