"""Opt-in integration with a locally built registry-transform binary."""

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

from test_check import MAPPED, ROOT, SOURCE, host

GRAPH = ROOT.parent / "transform" / "graph"


class TransformGraphTest(unittest.TestCase):
    def transform(self, **pupil_changes):
        with tempfile.TemporaryDirectory() as directory:
            sample = GRAPH / "input.json"
            if pupil_changes:
                snapshot = json.loads(sample.read_bytes())
                snapshot["people"][0].update(pupil_changes)
                sample = Path(directory) / "input.json"
                sample.write_bytes(json.dumps(snapshot).encode())
            output = Path(directory) / "export.json"
            result = subprocess.run(
                [
                    os.environ["REGISTRY_TRANSFORM_BIN"],
                    "run",
                    GRAPH / "graph.mapping.yaml",
                    "--input",
                    sample,
                    "--output",
                    output,
                ],
                capture_output=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stderr, b"")
            return output.read_bytes()

    def test_sign_and_deliver_cli_bytes_unchanged(self):
        mapped = self.transform()
        self.assertEqual(json.loads(mapped), json.loads(MAPPED))
        sign, deliver = Mock(), Mock()
        report = host(mapped, SOURCE, sign, deliver)
        self.assertEqual(report, {"ok": True, "findings": []})
        sign.assert_called_once_with(mapped)
        deliver.assert_called_once_with(mapped, sign.return_value)

    def test_schema_valid_exports_held_before_signing(self):
        for changes, expected, reason in (
            ({"school": "s2"}, {"schoolId": "s2"}, "constraint"),
            ({"id": "p2"}, {"id": "p2"}, "focus"),
        ):
            with self.subTest(reason=reason):
                mapped = self.transform(**changes)
                document = json.loads(MAPPED)
                document["pupils"][0].update(expected)
                self.assertEqual(json.loads(mapped), document)
                sign, deliver = Mock(), Mock()
                report = host(mapped, SOURCE, sign, deliver)
                sign.assert_not_called()
                deliver.assert_not_called()
                self.assertFalse(report["ok"])
                self.assertEqual(
                    [finding["code"] for finding in report["findings"]],
                    ["adapter.graph." + reason],
                )
