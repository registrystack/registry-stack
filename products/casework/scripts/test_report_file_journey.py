# SPDX-License-Identifier: Apache-2.0
"""Verify the native database startup used by the report and signed file journeys."""

import importlib.util
import socket
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SCRIPT = Path(__file__).with_name("report-file-journey.py")
SPEC = importlib.util.spec_from_file_location("report_file_journey", SCRIPT)
fixture = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(fixture)


class NativeDatabaseTests(unittest.TestCase):
    def test_native_database_keeps_its_port_until_startup_returns(self):
        for refused in (True, False):
            with self.subTest(refused=refused):
                self.check_reservation(refused)

    def check_reservation(self, refused):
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
                if refused:
                    raise RuntimeError("startup refused")

            # Stop before starting a real object store in the offline check.
            with (
                patch.object(fixture, "reserved_port", return_value=(held, port)),
                patch.object(fixture, "run", side_effect=start) as run,
                patch.object(
                    owner, "container", side_effect=RuntimeError("object store")
                ),
                self.assertRaisesRegex(
                    RuntimeError, "startup refused" if refused else "object store"
                ),
            ):
                owner.infrastructure(postgres_env=env)
            self.assertEqual(
                [call.args[0].name for call in run.call_args_list], ["initdb", "pg_ctl"]
            )
            self.assertEqual(held.fileno(), -1)
