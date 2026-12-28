# SPDX-License-Identifier: Apache-2.0
"""A human-signed file set and its date must be checked at the committing owner."""
import os
import socket
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from projects import project, read
from services import STACK
from signed_runs import custody_fixture


class SignedTests(unittest.TestCase):
    def test_native_database_keeps_its_port_until_startup_returns(self):
        fixture = custody_fixture()
        env = {"PGAPPNAME": "renewal"}
        with tempfile.TemporaryDirectory() as work, socket.socket() as held:
            held.bind(("127.0.0.1", 0))
            port = held.getsockname()[1]
            owner = fixture.Journey(Path(work))
            owner.native = work

            def start(program, *args, **options):
                if program.name == "initdb":
                    return
                self.assertEqual(program.name, "pg_ctl")
                self.assertEqual(held.getsockname()[1], port)
                self.assertIn(f"-p {port} ", args[args.index("-o") + 1])
                self.assertEqual(args[-2:], ("-w", "start"))
                self.assertIs(options["env"], env)
                raise RuntimeError("startup refused")

            with patch.object(fixture, "reserved_port", return_value=(held, port)), \
                    patch.object(fixture, "run", side_effect=start), \
                    self.assertRaisesRegex(RuntimeError, "startup refused"):
                owner.infrastructure(postgres_env=env)
            self.assertEqual(held.fileno(), -1)

    def test_exact_signed_terms_and_two_person_policy(self):
        with tempfile.TemporaryDirectory() as work:
            source = project(Path(work), "renewal-files", "http://127.0.0.1:41415", Path(os.getenv("FLOW_BIN_DIR", STACK / "target/debug")))
            policy = read(source / "casework/casework.yaml")["reviewPolicies"]["licence_renewal"]
            self.assertTrue(policy["outcomes"]["renew"]["resultRequired"])
            self.assertEqual(policy["stages"][0]["requiredApprovals"], 2)
            self.assertEqual(set(policy["resultSchema"]["required"]), {"report", "newExpiry"})
            owner = read(source / "breg/registry.yaml")
            action = owner["actions"]["renew_licence"]
            proof = action["commitGuards"]["approval"]
            self.assertEqual(proof["resultFields"], ["new-expiry"])
            self.assertEqual(proof["resultFiles"], ["report"])
            self.assertIn("new-expiry", proof["contextInputs"])
