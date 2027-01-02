# SPDX-License-Identifier: Apache-2.0
"""Regression checks for the hosted Evidence journey's acceptance criteria."""
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import Mock, patch
from xml.etree import ElementTree

from evidence_journey.journey import check_finding, check_recovery


class EvidenceJourney(unittest.TestCase):
    def test_wallet_fixture_uses_cargos_macros_and_runtime_on_macos(self):
        from evidence_journey import build_fixture

        def artifact(name, extension):
            return json.dumps(dict(reason="compiler-artifact", target=dict(name=name), package_id=name,
                                   filenames=[f"/deps/lib{name}.{extension}"]))

        messages = "\n".join([artifact("registry_evidence_oid4vci", "rlib"),
                              artifact("async_trait", "dylib")]).encode()
        local = Mock()
        local.resolve_aws_lc_fips_artifacts.return_value = Path("/native")
        output = Path("/bin/evidence-flow-fixture")
        with patch.object(sys, "platform", "darwin"), patch.dict(sys.modules, build_flow_local=local), \
                patch.object(subprocess, "run", return_value=Mock(stdout=messages)) as run:
            build_fixture.build(output)
        command = run.call_args.args[0]
        self.assertIn("async_trait=/deps/libasync_trait.dylib", command)
        self.assertIn("native=/native", command)
        local.prepare.assert_called_once_with(output, Path("/native"))

    def test_unchecked_status_cannot_assert_a_credential_is_current(self):
        from evidence_journey.project import operation

        for name, codes in [("status", ["current", "suspended", "revoked"]), ("unchecked", ["not-checked"])]:
            contract = operation(name, dict(purpose="check"))
            self.assertEqual(contract["activity"], "check-credential-status")
            self.assertEqual([role["field"] for role in contract["requires"]], ["filing", "applicant", "asset"])
            self.assertEqual(contract["outputs"], {"status": dict(type="code", codes=codes, basis="confirmed")})

    def test_lost_offer_and_issued_lookup_are_separate(self):
        from evidence_journey.recovery import Replies
        from evidence_journey.project import fingerprint

        relay = Replies()
        key = "sha256:" + "1" * 64
        pin = fingerprint("test-v1")
        self.assertEqual(pin, "sha256:dae23e878b89723c0beb5d5903133eea8cfbe0545da54d47324002006a0c19c1")

        def send(mode, outcome):
            call = dict(nonce="one", mode=mode, expectedGeneration=pin, request=dict(kind="offer", key=key))
            reply = dict(nonce="one", generation=pin, receipt=dict(handle="first", outcome=outcome, generation=pin))
            return relay.drop_reply("exchange", 200, "/", json.dumps(call), json.dumps(reply))

        self.assertTrue(send("create", "offered"))
        self.assertEqual(relay.offered, (key, dict(handle="first", outcome="offered", generation=pin)))
        relay.lose = key
        self.assertFalse(send("observe", "received"))
        self.assertFalse(send("observe", "received"))
        self.assertFalse(send("observe", "issued"))  # Access check
        self.assertTrue(send("observe", "issued"))  # Receipt lookup
        check_recovery(key, dict(handle="first", outcome="issued", generation=pin), relay.lost)

    def test_unchecked_status_needs_its_own_owner_reference(self):
        from evidence_journey.wallet import Participant

        data = dict(template=dict(credentialRef="checked"), generation="test-v1",
                    endpoint="http://127.0.0.1:8001", token="fixture")
        for ref in (None, "", "checked", "separate"):
            if ref is not None:
                data["uncheckedCredentialRef"] = ref
            owner = Participant(io.BytesIO(json.dumps(data).encode()))
            if ref == "separate":
                self.assertEqual(owner.unchecked_request()["credentialRef"], ref)
                self.assertEqual(owner.request("status")["credentialRef"], "checked")
            else:
                with self.assertRaises(AssertionError):
                    owner.unchecked_request()

    def test_scheduled_read_retry_is_not_an_exhausted_budget(self):
        from evidence_journey import site

        host = Mock()
        admission = dict(run="test", version="1", receipt="admission")
        waiting = dict(admission, state="blocked", reason="unknown", receipt=None,
                       outcome=None, checkExpectedAt="2026-01-01T00:00:00Z")
        exhausted = dict(waiting, reason="attempt-budget", checkExpectedAt="2026-01-02T00:00:00Z")
        host.status.side_effect = [waiting, dict(waiting, checkExpectedAt=None), exhausted]
        host.cli.return_value = exhausted
        self.assertEqual(site.terminal(Mock(host=host), admission, None, state="blocked"), exhausted)

    def test_evidence_processes_have_distinct_bpmn_ids(self):
        from evidence_journey import project

        profiles = {name: dict(selection=dict(purpose="check")) for name in project.OPERATIONS}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            project.author(root, profiles)
            files = list((root / "processes").glob("*.bpmn"))
            self.assertEqual(len(files), len(profiles) + 1)  # Plus the status change during consent.
            for path in files:
                with self.subTest(file=path.name):
                    ids = [node.attrib["id"] for node in ElementTree.parse(path).iter() if "id" in node.attrib]
                    self.assertCountEqual(ids, set(ids))

    def test_only_requests_to_the_holder_say_that_no_office_decides(self):
        from evidence_journey import project

        answers = {name: project.operation(name, dict(purpose="check")).get("decision")
                   for name in project.OPERATIONS}
        self.assertEqual(answers, dict(check=None, present="none", offer="none", status=None, unchecked=None))

    def test_a_negative_finding_is_not_absence_or_unavailability(self):
        now = datetime.now(timezone.utc)
        finding = dict(status="verified", answer=False, verifiedAt=now.isoformat(),
                       usableUntil=(now + timedelta(seconds=45)).isoformat())
        check_finding(finding, False)
        check_finding({"status": "not-established"}, None)
        for result, expected in (
            (finding, True),
            (dict(finding, answer=0), False),
            (dict(finding, usableUntil=finding["verifiedAt"]), False),
            (dict(finding, verifiedAt=(now - timedelta(seconds=50)).isoformat(),
                  usableUntil=(now - timedelta(seconds=5)).isoformat()), False),
            (dict(finding, selector="private"), False),
            ({"status": "not-established"}, False),
            ({"status": "not-established", "answer": False}, None),
            ({"status": "unavailable"}, None),
        ):
            with self.assertRaises(AssertionError):
                check_finding(result, expected)

    def test_recovery_requires_the_original_key_and_receipt_after_loss(self):
        from evidence_journey.project import fingerprint

        original = {"generation": fingerprint("test-v1"), "handle": "first", "outcome": "verified-true",
                    "verifiedAt": 10, "usableUntil": 30}
        key = "sha256:" + "1" * 64
        check_recovery(key, original, [(key, original)])
        for outcome in ("pending", "offered", "received"):
            pending = {"handle": "first", "outcome": outcome, "generation": original["generation"]}
            with self.assertRaises(AssertionError):
                check_recovery(key, pending, [(key, pending)])
        for observations in ([], [(key + "0", original)], [(key, dict(original, handle="second"))],
                             [(key, dict(original, generation=fingerprint("test-v2")))],
                             [(key, dict(original, usableUntil=60))], [(key, None)]):
            with self.assertRaises(AssertionError):
                check_recovery(key, original, observations)


class Installed(unittest.TestCase):
    """Run the same command developers use. Missing registration must fail the hosted tests."""

    def run_driver(self, case, *, controls=False):
        driver = Path(__file__).resolve().with_name("evidence_journey.py")
        binaries = os.environ["FLOW_BIN_DIR"]
        command = [sys.executable, "-B", driver, "--case", case, "--bin-dir", binaries,
                   "--flow-bin-dir", os.environ.get("FLOW_HOST_BIN_DIR", binaries),
                   "--postgres-bin-dir", os.environ["FLOW_PG_BIN"]]
        if controls:
            command.append("--owners-only")
        result = subprocess.run(command, timeout=300, capture_output=True, check=False)
        if result.returncode:
            self.fail(result.stderr.decode().splitlines()[-1] if result.stderr else "driver failed")
        if controls:
            self.assertIn(b"Hosted acceptance was not run", result.stdout)
        elif case == "filing":
            self.assertIn(b"1 hosted BReg read", result.stdout)
        else:
            self.assertIn(b"Hosted", result.stdout)
            self.assertNotIn(b"Owner controls only", result.stdout)

    def test_source_owner(self):
        self.run_driver("check", controls=True)

    def test_wallet_owner(self):
        self.run_driver("wallet", controls=True)

    def test_confirmed_filing(self):
        self.run_driver("filing")

    def test_hosted_checked_boolean(self):
        self.run_driver("check")

    def test_hosted_consent_and_recovery(self):
        self.run_driver("wallet")
