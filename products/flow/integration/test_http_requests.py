# SPDX-License-Identifier: Apache-2.0
"""Regression checks for the native, mapping-free HTTP provider and its hosted journey."""

from contextlib import closing
import hashlib
from http.client import HTTPConnection, RemoteDisconnected
import json
import os
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from urllib.parse import urlsplit
import uuid

import http_requests as journey
from projects import read, write

SOURCE = journey.SOURCE


class Fixtures(unittest.TestCase):
    def test_the_grant_is_independent_of_the_target(self):
        for name in ("search", "submit"):
            source = SOURCE / name
            mapping = read(source / "flow.yaml")["httpRequests"][name]
            contract = read(source / journey.PROVIDER)
            op, = contract["operations"]["request"]
            self.assertNotIn("http", op)
            self.assertEqual(op["activity"], "http-request")
            self.assertEqual(op["inputs"], mapping["inputs"])
            self.assertEqual(op["recovery"], mapping["recovery"])
            self.assertEqual(op["origins"].keys(), op["inputs"].keys())
            self.assertNotIn("privateTag", op["inputs"])
            self.assertEqual({f["basis"] for f in op["outputs"].values()}, {"proposed"})
            enabled = journey.installation(name, "10.20.30.40", True)
            web = enabled["providers"]["web"]
            self.assertNotIn("endpoint", web)
            self.assertEqual(web["expectedDigest"], journey.digest((source / journey.PROVIDER).read_bytes()))
            grant = web["operations"]["request"]
            self.assertNotIn("tokenRef", grant)
            if name == "submit":
                self.assertEqual(grant.get("reconciliationRole"), "flow-operator")
                self.assertEqual(op["recovery"], dict(method="reconcile", protection="none",
                                 settlement="manual", maximumAttempts=1, retryDelaySeconds=1,
                                 windowSeconds=15, evidenceSeconds=300))
            else:
                self.assertNotIn("reconciliationRole", grant)
            self.assertNotIn("reconciliationRole", op)
            variant, = grant["variants"]
            self.assertEqual(variant["settings"], op["settings"])
            policy = variant["directHttp"]
            self.assertEqual(policy["authentication"], "none")
            self.assertEqual(policy["allowedPrivateCidrs"], ["10.20.30.40/32"])
            self.assertEqual(policy["destination"], "unrestricted")
            for field in ("purpose", "recipient"):
                self.assertEqual(policy[field], op[field])
            self.assertTrue(policy["enabled"])
            policy["enabled"] = False
            self.assertEqual(enabled, journey.installation(name, "10.20.30.40", False))

    def test_report_names_the_one_unknown_occurrence_and_digests_only_the_officer_record(self):
        run = str(uuid.uuid4())
        opaque = "opaque-status-key"
        detail = dict(step="send", state="unknown", cutoff="2026-01-01T00:00:15Z")
        status = dict(run=run, state="blocked", revision=7, occurrences=dict(details={opaque: detail}))
        command = journey.unverified_command(status)
        self.assertEqual(uuid.UUID(command.pop("commandId")).version, 4)
        record = f"Run {run}\nOccurrence {opaque}\nNo authenticated dispatch receipt. Owner outcome unknown.\n"
        self.assertEqual(command, dict(action="close-unverified", reasonCode="incident", expectedRevision=7,
                         report=dict(occurrence=opaque, reportedDisposition="unknown",
                                     evidenceDigest="sha256:" + hashlib.sha256(record.encode()).hexdigest())))
        for invalid in ({}, {opaque: detail, "other": detail}, {opaque: dict(detail, state="confirmed")},
                        {opaque: dict(detail, step="read")}, {opaque: dict(detail, disposition="committed")}):
            with self.assertRaises((AssertionError, ValueError)):
                journey.unverified_command(dict(status, occurrences=dict(details=invalid)))

    def test_only_the_end_of_the_recovery_time_of_the_same_held_write_renews_a_reconcile(self):
        run = str(uuid.uuid4())
        admission = dict(run=run, statusLink="/v1/runs/" + run)
        detail = dict(step="send", state="unknown", cutoff="2026-01-01T00:00:15Z", nextAction="await-operator")
        blocked = dict(run=run, state="blocked", reason="unknown", revision=7, receipt=None, outcome=None,
                       nextAction="operator-close-unverified", checkExpectedAt="2026-01-02T00:00:00Z",
                       occurrences=dict(details={"opaque": detail}, byState={"unknown": 1}, byDisposition={}))
        conflict = (409, dict(code="flow.run.changed"), {})
        nothing = (409, dict(code="flow.reconcile.nothing-to-ask"), {})
        denied = (403, {}, {})
        lookup = dict(detail, nextAction="await-lookup")
        polling = dict(blocked, revision=5, reason="unknown", checkExpectedAt=detail["cutoff"],
                       occurrences=dict(blocked["occurrences"], details={"opaque": lookup}))
        tick = dict(polling, revision=6, checkExpectedAt=None)
        current = dict(blocked, revision=8, reason="recovery-expired")
        silent = dict(blocked, revision=8)
        host = SimpleNamespace(origin="unused", env=dict(RECONCILER="officer"), headers=dict(view="only"),
                               status=Mock(side_effect=[polling, tick, blocked, current, current]))
        replies = iter([denied, conflict, denied, nothing])

        def respond(*args, expected=(200,), **kwargs):
            reply = next(replies)
            self.assertIn(reply[0], expected)
            return reply

        with patch.object(journey, "exchange", side_effect=respond) as send:
            self.assertEqual(journey.reconcile(host, admission), current)
        calls = send.call_args_list
        commands = [call.kwargs["body"] for call in calls]
        self.assertEqual([body["expectedRevision"] for body in commands], [7, 7, 8, 8])
        self.assertNotEqual(commands[1]["commandId"], commands[3]["commandId"])
        for index in (0, 2):
            self.assertEqual(calls[index].kwargs["expected"], (403,))
            self.assertEqual(calls[index + 1].kwargs["expected"], (200, 409))
        other = dict(current, occurrences=dict(current["occurrences"], details={"other": detail}))
        changed = dict(current, occurrences=dict(current["occurrences"],
                                               details={"opaque": dict(detail, cutoff="2026-01-01T00:00:30Z")}))
        for fresh in (blocked, silent, other, changed):
            host.status = Mock(side_effect=[blocked, fresh])
            with patch.object(journey, "exchange", side_effect=[denied, conflict]) as send:
                with self.assertRaises(AssertionError):
                    journey.reconcile(host, admission)
                self.assertEqual(send.call_count, 2)

    def test_private_interface_only(self):
        for address in ("", "127.0.0.1", "0.0.0.0", "::1", "fc00::1", "169.254.1.1", "192.0.2.1"):
            with self.assertRaises(ValueError):
                journey.private_ipv4(address)

    def test_only_the_literal_target_changes_for_the_disposable_site(self):
        origin = "http://10.20.30.40:9765"
        for name in ("search", "submit"):
            with tempfile.TemporaryDirectory() as directory:
                copy = journey.project(Path(directory), name, origin)
                original = read(SOURCE / name / "flow.yaml")
                if name == "search":
                    original["httpRequests"]["search"]["url"] = {"value": origin + "/catalogue"}
                self.assertEqual(read(copy / "flow.yaml"), original)
                self.assertEqual((copy / journey.PROVIDER).read_bytes(), (SOURCE / name / journey.PROVIDER).read_bytes())

    def test_duplicate_sends_remain_visible_after_reopen(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "partner.sqlite"
            key = "sha256:" + "1" * 64
            lost = (key, "first", "SUBMIT", "lost")
            self.assertIsNone(journey.Partner(path).receive(*lost))
            self.assertIsNone(journey.Partner(path).receive(*lost))
            self.assertEqual(journey.Partner(path).calls(), [lost + (None,)] * 2)

    @unittest.skipUnless(os.getenv("FLOW_TEST_EXTERNAL_IP"), "Choose a disposable private IPv4")
    def test_disposable_receivers_without_flow(self):
        # Test only the wire expectations and durable partner counts.
        ip = os.environ["FLOW_TEST_EXTERNAL_IP"]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "partner.sqlite"
            partner = journey.Partner(path)
            one, two = ("sha256:" + i * 64 for i in "12")

            def send(origin, method, target, key, mime, body):
                with closing(HTTPConnection(ip, urlsplit(origin).port, timeout=4)) as client:
                    client.putrequest(method, target, skip_accept_encoding=True)
                    client.putheader("Content-Type", mime)
                    client.putheader("Content-Length", len(body))
                    client.putheader("Accept", "application/json")
                    client.putheader("Idempotency-Key", key)
                    client.endheaders(body)
                    response = client.getresponse()
                    response.read()
                    return response.status

            with journey.listener(ip, partner) as first, journey.listener(ip, partner) as second:
                self.assertNotEqual(first, second)
                target = "/parcels?tag=a%2Fb+%25&tag=local"
                body = b'{"parcel":{"name":"a/b %","count":3}}'
                self.assertEqual(send(first, "PATCH", target, one, "application/json", body), 200)
                with self.assertRaises(RemoteDisconnected):
                    send(second, "SUBMIT", "/parcels?tag=lost&tag=local", two, "application/json",
                         b'{"parcel":{"name":"lost","count":3}}')
                parts = (b'--b\r\nContent-Disposition: form-data; name="item"\r\nContent-Type: text/plain\r\n\r\ntemporary\r\n'
                         b'--b\r\nContent-Disposition: form-data; name="scope"\r\nContent-Type: text/plain\r\n\r\nlocal\r\n--b--\r\n')
                key = "sha256:" + "3" * 64
                for code in (503, 200):
                    self.assertEqual(send(first, "SEARCH", "/catalogue", key, "multipart/form-data; boundary=b",
                                          parts), code)
            self.assertEqual(partner.rejected, 0)
            self.assertEqual(journey.Partner(path).calls(), [
                (one, first, "PATCH", "a/b %", 200), (two, second, "SUBMIT", "lost", None),
                (key, first, "SEARCH", "temporary", 503), (key, first, "SEARCH", "temporary", 200)])


@unittest.skipUnless(os.getenv("FLOW_BIN_DIR"), "Set FLOW_BIN_DIR to test the installed checker")
class NativeRequests(unittest.TestCase):
    def test_catalogue_accepts_the_export_before_the_mapping_is_available(self):
        binary = Path(os.environ["FLOW_BIN_DIR"]) / "flow-host"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            write(root / "service.yaml", dict(apiVersion="id.registrystack.org/formats/rstack/service/v1alpha1",
                                               kind="RStackService", roles=journey.roles()))
            for name in ("submit", "search"):
                with self.subTest(name=name):
                    write(root / "installation.yaml", journey.installation(name, "10.20.30.40", True))
                    export = (SOURCE / name / journey.PROVIDER).read_text()
                    env = {k: os.environ[k] for k in ("PATH", "HOME", "LD_LIBRARY_PATH", "TMPDIR") if k in os.environ}
                    command = [binary, "--posture", "development", "--installation", root / "installation.yaml",
                               "catalogue", "--service", root / "service.yaml"]
                    result = subprocess.run(command, capture_output=True, env=dict(env, HTTP_EXPORT=export), timeout=30, check=False)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    web = json.loads(result.stdout)["providers"]["web"]
                    variant, = web["operations"]["request"]["variants"]
                    self.assertEqual(variant["installation"], "directHttp")
                    self.assertNotIn("http", variant["contract"])
                    self.assertEqual(variant["contract"]["settings"], {"request": name, "version": "1"})

    def test_project_mapping_and_proposed_response(self):
        flow = Path(os.environ["FLOW_BIN_DIR"]) / "flow"
        for name, count in (("submit", 1), ("search", 2)):
            with self.subTest(name=name):
                result = subprocess.run([flow, "test", SOURCE / name, "--format", "json"],
                                        capture_output=True, timeout=30, check=False)
                report = json.loads(result.stdout)
                self.assertEqual(result.returncode, 0, report["diagnostics"])
                self.assertEqual(report["simulation"]["passed"], count)
                self.assertEqual(report["simulation"]["liveCalls"], 0)
                procedure = "dispatch_parcel" if name == "submit" else name
                step = report["objects"][procedure + ".send"]
                self.assertEqual(step["reference"], "web.request")
                self.assertEqual(step["settings"], {"request": name, "version": "1"})
                self.assertEqual({f["basis"] for f in step["outputs"].values()}, {"proposed"})
                # A generic reply cannot be promoted into an authoritative owner field.
                with tempfile.TemporaryDirectory() as directory:
                    altered = journey.project(Path(directory), name, "http://directory.invalid")
                    path = altered / journey.PROVIDER
                    provider = read(path)
                    provider["operations"]["request"][0]["outputs"]["note"]["basis"] = "confirmed"
                    write(path, provider)
                    refused = subprocess.run([flow, "check", altered, "--format", "json"],
                                             capture_output=True, timeout=30, check=False)
                    self.assertEqual(refused.returncode, 1)
                    codes = {d["code"] for d in json.loads(refused.stdout)["diagnostics"]}
                    self.assertIn("flow.external.authority", codes)


if __name__ == "__main__":
    unittest.main()
