# SPDX-License-Identifier: Apache-2.0
"""Check the shared render project and the owner readback assertions."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from render_reuse import check_attempts, project, mutations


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

    def test_a_store_needs_both_receipts_and_every_send_is_audited(self):
        rows = [(step, 1, "confirmed", 1, 0, 0) for step in ("compose", "summarize")]
        rows += [(step, 1, "confirmed", 1, 1, 1) for step in ("allow", "represent", "notify")]
        stored = ("keep", 2, "confirmed", 2, 2, 2)
        rows += [("preserve", *stored[1:])]
        check_attempts([*rows, stored])
        check_attempts([*rows, ("keep", 3, "confirmed", 3, 2, 2)])
        for bad in ([], [stored, stored], [("keep", 1, "confirmed", 1, 2, 2)], [("keep", 4, "confirmed", 4, 2, 2)],
                    [("keep", 2, "confirmed", 1, 2, 2)], [("keep", 2, "confirmed", 2, 2, 1)],
                    [("keep", 2, "unknown", 2, 2, 2)]):
            with self.subTest(bad=bad), self.assertRaises(AssertionError):
                check_attempts([*rows, *bad])
        with self.assertRaises(AssertionError):
            check_attempts([("compose", 2, "confirmed", 2, 0, 0), *rows[1:], stored])

    def test_wrong_receipt_and_repeated_upload_do_not_pass(self):
        events = [("reserve", "first", "body", 201), ("reserve-read", "first", "body", 200),
                  ("upload", "version", "pdf", 200), ("document-read", None, "", 200)]
        mutations(events, stored=1)
        for changed in [events + [events[2]], events[:1] + events[2:],
                        [events[0], ("reserve-read", "other", "body", 200), *events[2:]],
                        [events[0], ("reserve-read", "first", "different", 200), *events[2:]]]:
            with self.assertRaises(AssertionError):
                mutations(changed, stored=1)
