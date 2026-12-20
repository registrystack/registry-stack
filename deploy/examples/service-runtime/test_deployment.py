# SPDX-License-Identifier: Apache-2.0
"""Planning is safe to repeat even when there is a live owner."""

import os
from pathlib import Path
import signal
import tempfile
import unittest
from unittest.mock import Mock, patch

import deployment as deploy


class InstallationTests(unittest.TestCase):
    def test_native_casework_must_acknowledge_shutdown(self):
        process = Mock(args=[Path("/bin/casework")])
        process.poll.return_value = None
        process.wait.return_value = -signal.SIGTERM
        with self.assertRaisesRegex(deploy.Refused, "unclean shutdown of casework"):
            with deploy.children() as children:
                children["casework"] = process
        process.terminate.assert_called_once_with()

    def test_private_input_is_bounded_and_cancellable_without_eof(self):
        read, write = os.pipe()
        try:
            os.write(write, b"x" * 32)
            with self.assertRaisesRegex(deploy.Refused, "timed out"):
                deploy.read_key(read, lambda: False, timeout=0.02)
            with self.assertRaisesRegex(deploy.Refused, "cancelled"):
                deploy.read_key(read, lambda: True)
        finally:
            os.close(read)
            os.close(write)

    def test_key_is_read_exactly_until_eof(self):
        read, write = os.pipe()
        try:
            os.write(write, b"x" * 32)
            os.close(write)
            self.assertEqual(deploy.read_key(read, lambda: False), b"x" * 32)
        finally:
            os.close(read)

    def test_assign_once_and_keep_evidence_separate(self):
        products = ["evidence", "coordinator", "breg"]
        for layout in ("standalone", "split", "isolated", "compact"):
            with self.subTest(layout=layout):
                tasks = deploy.groups(products, layout)
                self.assertEqual(
                    sorted(x for group in tasks for x in group), sorted(products)
                )
                if layout != "compact":
                    self.assertIn(("evidence",), tasks)
                if layout in ("standalone", "split"):
                    self.assertEqual(len(tasks), 3)
                self.assertEqual(tasks, deploy.groups(reversed(products), layout))
                self.assertEqual([("evidence",)], deploy.groups(["evidence"], layout))
        for bad in (["breg", "breg"], []):
            with self.assertRaises(deploy.Refused):
                deploy.groups(bad, "split")

    def test_no_duplicate_or_symlink_can_redirect_an_input(self):
        with tempfile.TemporaryDirectory() as td:
            original = Path(td).resolve() / "original"
            original.write_bytes(b"ok")
            alias = original.with_name("alias")
            alias.symlink_to(original)
            for mapping in [
                [("breg", original), ("breg", original)],
                [("breg", alias)],
                [("breg", Path("relative"))],
                [("breg", original), ("messaging", original)],
            ]:
                with self.subTest(mapping=mapping), self.assertRaises(deploy.Refused):
                    deploy.runtimes(mapping)

    def test_lock_covers_aliases_and_releases_after_a_refused_handover(self):
        with tempfile.TemporaryDirectory() as td:
            folder = Path(td).resolve()
            first = folder / "first"
            first.write_bytes(b"private")
            alias = folder / "alias"
            os.link(first, alias)
            second = folder / "second"
            second.touch()
            with deploy.ownership([first]) as held:
                self.assertEqual(len(held), 1)
                with self.assertRaisesRegex(deploy.Refused, "owner"):
                    with deploy.ownership([second, alias]):
                        self.fail("two owners")
                with deploy.ownership([second]):
                    pass
            with deploy.ownership([first, second]):
                pass
            self.assertEqual(first.read_bytes(), b"private")

    def test_no_product_inherits_other_credentials_or_posture_overrides(self):
        with patch.dict(
            os.environ, {"DB_PASSWORD": "fixture", "NODE_OPTIONS": "fixture"}
        ):
            self.assertNotIn("DB_PASSWORD", deploy.child_env())
            self.assertNotIn("NODE_OPTIONS", deploy.child_env())
        with patch.dict(os.environ, {"REGISTRY_STACK_POSTURE": "production"}):
            with self.assertRaisesRegex(deploy.Refused, "posture"):
                deploy.child_env()

    def test_unit_receives_only_its_own_runtime(self):
        files = {"breg": Path("/private/breg"), "evidence": Path("/private/evidence")}
        for layout in ("standalone", "split"):
            actual = deploy.command(
                Path("/bin"), Path("/service.yaml"), files, layout, ("breg",), False
            )
            self.assertIn(files["breg"], actual)
            self.assertNotIn(files["evidence"], actual)
            self.assertNotIn("evidence", actual)

    def test_changes_require_a_new_review(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "host"
            path.write_bytes(b"first")
            plan = {"app": deploy.file_digest(path), "layout": "split"}
            self.assertEqual(
                deploy.digest(plan), deploy.digest(dict(reversed(plan.items())))
            )
            path.write_bytes(b"next")
            self.assertNotEqual(
                deploy.digest(plan),
                deploy.digest({**plan, "app": deploy.file_digest(path)}),
            )
            self.assertNotEqual(
                deploy.digest(plan), deploy.digest({**plan, "layout": "isolated"})
            )
