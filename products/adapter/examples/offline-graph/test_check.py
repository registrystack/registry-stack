import json
import socket
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import check
import worker


ROOT = Path(__file__).resolve().parent
MAPPED = (ROOT / "mapped.json").read_bytes()
SOURCE = (ROOT / "source.json").read_bytes()


def validate_fixture():
    return worker.validate(
        json.loads(MAPPED),
        json.loads(SOURCE),
        json.loads((check.PROFILE / "context.jsonld").read_bytes()),
        (check.PROFILE / "shapes.ttl").read_text(),
    )


def host(mapped, source, sign, deliver):
    # The host has already checked the mapped JSON against its schema.
    report = check.verify(mapped, source)
    if report["ok"]:
        deliver(mapped, sign(mapped))
    return report


class OfflineGraphTest(unittest.TestCase):
    def refused(self, code, mapped=MAPPED, source=SOURCE):
        sign, deliver = Mock(), Mock()
        report = host(mapped, source, sign, deliver)
        sign.assert_not_called()
        deliver.assert_not_called()
        self.assertFalse(report["ok"])
        self.assertEqual(len(report["findings"]), 1)
        finding = report["findings"][0]
        self.assertEqual(finding["code"], "adapter.graph." + code)
        self.assertNotIn("private", json.dumps(report))

    def test_sign_and_deliver_original_bytes_only_after_success(self):
        sign, deliver = Mock(), Mock()
        payload = b"  " + MAPPED
        report = host(payload, SOURCE, sign, deliver)
        self.assertEqual(report, {"ok": True, "findings": []})
        sign.assert_called_once_with(payload)
        deliver.assert_called_once_with(payload, sign.return_value)

    def test_dangling_reference_and_unknown_code(self):
        for collection, field in (("pupils", "schoolId"), ("schools", "kind")):
            with self.subTest(field=field):
                document = json.loads(MAPPED)
                document[collection][0][field] = "private"
                self.refused("constraint", json.dumps(document).encode())

    def test_each_shape_has_exact_independent_focus(self):
        for collection in ("pupils", "schools"):
            with self.subTest(collection=collection):
                document = json.loads(MAPPED)
                document[collection] = []
                self.refused("focus", json.dumps(document).encode())
                document = json.loads(MAPPED)
                document[collection][0]["id"] = "private"
                if collection == "schools":
                    document["pupils"][0]["schoolId"] = "private"
                self.refused("focus", json.dumps(document).encode())
        self.refused("focus", source=b'{"pupilIds":["s1"],"schoolIds":["p1"]}')
        self.refused("focus", source=b'{"pupilIds":[],"schoolIds":[]}')

    def test_duplicate_rows_do_not_collapse_silently(self):
        document = json.loads(MAPPED)
        document["pupils"] *= 2
        self.refused("focus", json.dumps(document).encode())

    def test_missing_context_and_changed_profile_bytes_stop_before_worker(self):
        read = Path.read_bytes
        for filename in ("context.jsonld", "shapes.ttl", "worker.py", "uv.lock"):

            def altered(path):
                if path.name != filename:
                    return read(path)
                if filename == "context.jsonld":
                    raise FileNotFoundError("private")
                return read(path) + b" "

            with (
                self.subTest(filename=filename),
                patch.object(Path, "read_bytes", altered),
            ):
                with patch.object(subprocess, "run") as launch:
                    self.refused("profile")
                    launch.assert_not_called()

    def test_bad_expansion_and_injected_context(self):
        document = json.loads(MAPPED)
        document["pupils"][0]["id"] = "private bad IRI"
        self.refused("expansion", json.dumps(document).encode())
        document = json.loads(MAPPED)
        document["@context"] = "https://private.invalid/"
        self.refused("expansion", json.dumps(document).encode())

    def test_timeout_and_crash_hold_delivery(self):
        with patch.object(check, "TIMEOUT_SECONDS", 0):
            self.refused("timeout")
        with patch.object(
            subprocess,
            "run",
            return_value=subprocess.CompletedProcess([], 1, b"private"),
        ):
            self.refused("validator")

    def test_validator_version_and_expansion_errors(self):
        with patch("importlib.metadata.version", return_value="private"):
            self.assertEqual(validate_fixture(), "profile")
        with patch(
            "rdflib.plugins.parsers.jsonld.to_rdf", side_effect=ValueError("private")
        ):
            self.assertEqual(validate_fixture(), "expansion")

    def test_no_focus_even_with_both_rows_present(self):
        from rdflib import Graph

        with patch.object(worker, "expand", return_value=Graph()):
            self.assertEqual(validate_fixture(), "focus")

    def test_input_refusals(self):
        self.refused("input", b'{"pupils":[],"pupils":[]}')
        self.refused("input", b" " * check.MAX_BYTES + MAPPED)
        self.refused("input", source=b"private")

    def test_no_network_during_expansion_or_validation(self):
        with (
            patch.object(socket.socket, "connect") as connect,
            patch.object(socket, "getaddrinfo") as dns,
        ):
            self.assertEqual(validate_fixture(), "ok")
            connect.assert_not_called()
            dns.assert_not_called()
        for event in ("socket.connect", "socket.getaddrinfo", "urllib.Request"):
            with self.assertRaises(PermissionError):
                worker.offline(event, ())

    def test_cli_reports_only_verdict_and_findings(self):
        for mapped, status in (("mapped.json", 0), ("private-missing.json", 1)):
            result = subprocess.run(
                [
                    sys.executable,
                    ROOT / "check.py",
                    ROOT / mapped,
                    ROOT / "source.json",
                ],
                capture_output=True,
                check=False,
            )
            self.assertEqual(result.returncode, status)
            self.assertEqual(result.stderr, b"")
            self.assertNotIn(b"private", result.stdout)
            report = json.loads(result.stdout)
            self.assertEqual(set(report), {"ok", "findings"})
            self.assertEqual(report["ok"], status == 0)
