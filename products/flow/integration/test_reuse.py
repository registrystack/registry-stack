# SPDX-License-Identifier: Apache-2.0
"""A run assembled from mismatched tools is never a successful reuse check."""
from argparse import Namespace
import tempfile
import unittest
from pathlib import Path

import reuse


class SameBuild(unittest.TestCase):
    def test_installed_issuer_and_office_checks_share_the_exact_tools(self):
        args = Namespace(bin_dir=Path("installed"), postgres_bin_dir=Path("postgres"),
                         candidate=None, expiry_clock=None)
        runs = list(reuse.cases(args))
        self.assertEqual(len(runs), len(dict(runs)))
        commands = dict(runs)
        for label in ("issuance", "issuance-loss", "issuance-archive", "issuance-no-contact",
                      "issuance-wrong-source", "issuance-wrong-recipient", "issuance-failed",
                      "issuance-missing-time", "issuance-wrong-policy", "register-modes"):
            with self.subTest(label=label):
                self.assertIn(label, commands)
                run = commands[label]
                self.assertEqual(run[run.index("--bin-dir") + 1], args.bin_dir)
                if label.startswith("issuance"):
                    self.assertEqual(run[run.index("--flow-bin-dir") + 1], args.bin_dir)
        self.assertTrue(commands["office-exchange-files"][2].is_file())

    def test_digest_drift_stops_the_suite(self):
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            for name in reuse.EXECUTABLES:
                (folder / name).write_bytes(name.encode())
                (folder / name).chmod(0o700)
            baseline = reuse.manifest(folder)
            self.assertIn("casework", baseline)
            self.assertIn("flow-host", baseline)
            reuse.require_pins(folder, baseline)
            (folder / "flow").write_bytes(b"new")
            with self.assertRaises(RuntimeError):
                reuse.require_pins(folder, baseline)

    def test_captured_evidence_excludes_transport_and_contact_data(self):
        sample = ("Authorization: Bearer synthetic\n"
                  "Customer contact 12345\n"
                  "Package sha256:" + "1" * 64 + "\n"
                  "Terminal receipt aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa\n")
        captured = reuse.evidence(sample)
        self.assertIn("sha256:" + "1" * 64, captured["packages"])
        self.assertEqual(len(captured["receipts"]), 1)
        self.assertNotIn("synthetic", str(captured))
        self.assertNotIn("12345", str(captured))
