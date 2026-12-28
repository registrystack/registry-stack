# SPDX-License-Identifier: Apache-2.0
"""Check the shared render project and the owner readback assertions."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from render_reuse import project, mutations


class SharedRender(unittest.TestCase):
    def test_identical_source_and_distinct_store_steps(self):
        with TemporaryDirectory() as work:
            root = Path(work)
            journey = project(root)
            definitions = (root / "processes" / (journey.process + ".bpmn")).read_text()
            self.assertEqual(definitions.count('ref="press.compose"'), 1)
            self.assertEqual(definitions.count('ref="custody.archive"'), 2)
            self.assertEqual(definitions.count('name="content" from="compose.content"'), 2)
            self.assertIn('from="keep.version"', definitions)
            self.assertIn('from="preserve.version"', definitions)
            self.assertIn('id="keep_rejected"', definitions)

    def test_wrong_receipt_and_repeated_upload_do_not_pass(self):
        events = [("reserve", "first", "body", 201), ("reserve-read", "first", "body", 200),
                  ("upload", "version", "pdf", 200), ("document-read", None, "", 200)]
        mutations(events, stored=1)
        for changed in [events + [events[2]], events[:1] + events[2:],
                        [events[0], ("reserve-read", "other", "body", 200), *events[2:]],
                        [events[0], ("reserve-read", "first", "different", 200), *events[2:]]]:
            with self.assertRaises(AssertionError):
                mutations(changed, stored=1)
