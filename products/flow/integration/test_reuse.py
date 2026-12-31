# SPDX-License-Identifier: Apache-2.0
"""A run assembled from mismatched tools is never a successful reuse check."""
from argparse import Namespace
import tempfile
import unittest
from pathlib import Path

import reuse


class SameBuild(unittest.TestCase):
    def test_arrow_back_uses_the_same_owners_as_the_drawn_rounds(self):
        args = Namespace(bin_dir=Path("installed"), postgres_bin_dir=Path("postgres"),
                         candidate=None, expiry_clock=None)
        runs = dict(reuse.cases(args))
        for scenario in ("refused", "changed"):
            self.assertEqual(runs.get("arrow-back-" + scenario),
                             [*runs["changed-filing"], "--arrow-back", scenario])

    def test_installed_issuer_and_office_checks_share_the_exact_tools(self):
        args = Namespace(bin_dir=Path("installed"), postgres_bin_dir=Path("postgres"),
                         candidate=None, expiry_clock=None)
        runs = list(reuse.cases(args))
        self.assertEqual(len(runs), len(dict(runs)))
        commands = dict(runs)
        for label in ("issuance", "issuance-loss", "issuance-archive", "issuance-no-contact",
                      "issuance-wrong-source", "issuance-outside-reader", "issuance-rejected", "issuance-failed",
                      "issuance-missing-time", "issuance-wrong-policy", "register-modes",
                      "directory-check", "approval-conditions", "inspection", "inspection-report",
                      "render-reuse", "certificate-loss", "public-reasons", "collection-owner", "currency",
                      "collection-host", "creation", "file-currency", "local-origins", "letter-record",
                      "dispatch-recovery", "notification-recovery", "grant-restart", "stored-access"):
            with self.subTest(label=label):
                self.assertIn(label, commands)
                run = commands[label]
                self.assertEqual(run[run.index("--bin-dir") + 1], args.bin_dir)
                if label.startswith("issuance") or label in ("notification-recovery", "grant-restart", "stored-access"):
                    self.assertEqual(run[run.index("--flow-bin-dir") + 1], args.bin_dir)
        controls = commands["local-controls"]
        self.assertEqual(controls[controls.index("--flow-bin-dir") + 1], args.bin_dir)
        self.assertTrue(commands["office-exchange-files"][2].is_file())

    def test_capture_local_control_plan_and_package(self):
        plan = "sha256:" + "2" * 64
        package = "sha256:" + "3" * 64
        result = reuse.evidence(f"Verified package {package} maximum work {{'rows': 16}}\n"
                                f"Activated plan {plan} after four over-budget refusals\n")
        self.assertEqual(result["plans"], [plan])
        self.assertEqual(result["packages"], [package])

    def test_capture_preserves_selected_operations_and_owner_counts(self):
        plan = "sha256:" + "2" * 64
        package = "sha256:" + "3" * 64
        sample = ('Operations ["branches.read", "counters.read"] plan ' + plan + '\n'
                  'Verified package ' + package + '\n'
                  'Owner proof renewal renew requests=1 signatures=2 writes=1\n'
                  'Owner proof renewal decline requests=1 signatures=1 writes=0\n'
                  'Operations ["private value"]\n')
        captured = reuse.evidence(sample)
        self.assertEqual(captured["plans"], [plan])
        self.assertEqual(captured["packages"], [package])
        self.assertEqual(captured["operations"], ["branches.read", "counters.read"])
        self.assertEqual(captured["ownerCounts"], [dict(requests=1, signatures=2, writes=1),
                                                    dict(requests=1, signatures=1, writes=0)])
        self.assertNotIn("private", str(captured))

    def test_clock_suite_includes_exact_owner_deadlines(self):
        args = Namespace(bin_dir=Path("installed"), postgres_bin_dir=Path("postgres"),
                         candidate=None, expiry_clock=Path("clock"))
        command = dict(reuse.cases(args))["owner-deadline"]
        for flag, path in (("--bin-dir", args.bin_dir), ("--postgres-bin-dir", args.postgres_bin_dir),
                           ("--expiry-clock", args.expiry_clock)):
            self.assertEqual(command[command.index(flag) + 1], path)
        args.expiry_clock = None
        self.assertNotIn("owner-deadline", dict(reuse.cases(args)))

    def test_activation_digests_survive_distinct_names_and_approved_packages(self):
        plan = "sha256:" + "2" * 64
        package = "sha256:" + "3" * 64
        for line in (f"Activated membership_grant {package} {plan}",
                     f"Activated issuance currency {package} {plan}",
                     f"Approved package {package}\nApproved installation {plan}"):
            with self.subTest(line=line):
                result = reuse.evidence(line)
                self.assertEqual(result["packages"], [package])
                self.assertEqual(result["plans"], [plan])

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
