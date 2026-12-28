# SPDX-License-Identifier: Apache-2.0
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import yaml

from services import Register, breg_fixture, write


class Services(unittest.TestCase):
    def test_fixture_inputs_are_private_from_creation_and_never_replaced(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        target = root / "fixture"
        previous = os.umask(0o022)
        self.addCleanup(os.umask, previous)

        # Check the initial mode even when a writer tightens it after opening.
        def check_mode(path, mode):
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)

        with patch.object(Path, "chmod", check_mode):
            self.assertEqual(write(target, b"first"), target)
        self.assertEqual(target.stat().st_mode & 0o777, 0o600)
        with self.assertRaises(FileExistsError):
            write(target, "replacement")
        self.assertEqual(target.read_bytes(), b"first")

    def test_verified_breg_uses_production_posture_across_rehearsal_and_apply(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        ca = root / "ca.pem"
        ca.write_text("test root")
        administrators = []

        def ctl(*args):
            if "provision" in args:
                file = args[args.index("--admin-url-file") + 1]
                administrators.append(file.read_text())
            return {"schemaFingerprint": "test"}

        with (
            patch("services.sql"),
            patch(
                "services.role", return_value="postgresql://synthetic@127.0.0.1/breg"
            ),
            patch("services.tool", side_effect=ctl) as tool,
        ):
            app = breg_fixture(root, root, "postgresql://127.0.0.1/breg", ca=ca)
        for path in [app.config, root / "rehearsal.yaml"]:
            database = yaml.safe_load(path.read_text())["database"]
            self.assertEqual(database["transport"], "verified-tls")
            self.assertEqual(database["caBundleRef"], "secret:file/database-ca")
        self.assertEqual((root / "secrets/database-ca").read_text(), "test root")
        self.assertTrue(
            (root / "secrets/runtime-database-url")
            .read_text()
            .endswith("?sslmode=verify-full")
        )
        # bregctl refuses an administrator URL that names the database it prepares.
        self.assertEqual(
            administrators, ["postgresql://127.0.0.1/postgres?sslmode=verify-full"] * 2
        )
        self.assertFalse((root / "secrets/admin-database-url").exists())
        self.assertFalse((root / "secrets/migration-database-url").exists())
        for invocation in (tool.call_args_list[0], tool.call_args_list[-1]):
            args = invocation.args
            self.assertEqual(args[args.index("--posture") + 1], "production")

    def test_scoped_reader_gets_only_the_original_name(self):
        register = Register(None, "127.0.0.1:12345", "access", "foreign")
        register.record_id, register.revision_id = "contact", "first"
        original = {"recordId": "contact", "revisionId": "first", "domainData": {"name": "Example contact"}}
        register.issue_reader = lambda: "reader"
        for change in ({}, {"recordId": "other"}, {"revisionId": "second"},
                       {"domainData": {"name": "Example contact", "email": "hidden@example.test"}}):
            with self.subTest(change=change), patch.object(
                register, "call", side_effect=[{"data": original}, {}, {"data": original | change}]
            ) as request:
                if change:
                    with self.assertRaisesRegex(RuntimeError, "original contact name"):
                        register.verify()
                else:
                    register.verify()
                request.assert_called_with(f"{register.path}/contact", token="reader")

    def test_record_read_rejects_other_rows(self):
        register = Register(None, "127.0.0.1:12345", "access", "foreign")
        with patch.object(
            register, "call", return_value={"data": {"domainData": {"name": "wrong"}}}
        ):
            with self.assertRaises(RuntimeError):
                register.request()
