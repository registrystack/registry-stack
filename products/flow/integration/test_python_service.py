# SPDX-License-Identifier: Apache-2.0
"""Check the real calculator, native projection and offline disclosure assertions."""

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

import python_service as service


class PythonQuotation(unittest.TestCase):
    def test_handler_enforces_the_reviewed_source_before_calculation(self):
        self.assertEqual(service.revision(service.round_amount), service.PIN)
        peer = service.Calculator()
        for amount, rounded in service.CASES.values():
            self.assertEqual(peer.get(f"/round_amount/{service.PIN}?amount={amount}"),
                             (200, {"rounded": rounded, "revision": service.PIN}))
        peer.calculate = service.round_tens
        self.assertEqual(peer.get(f"/round_amount/{service.PIN}?amount=299"), (412, {}))
        self.assertEqual(len(peer.calls), len(service.CASES))
        current = service.revision(peer.calculate)
        self.assertNotEqual(current, service.PIN)
        self.assertEqual(peer.get(f"/round_amount/{current}?amount=299"),
                         (200, {"rounded": 290, "revision": current}))

    def test_only_the_bounded_amount_is_accepted(self):
        peer = service.Calculator()
        for query in ("", "amount=00", "amount=1.0", "amount=-1", "amount=1000001",
                      "amount=2&other=3", "amount=2&amount=3", "amount=true"):
            with self.subTest(query=query):
                self.assertEqual(peer.get(f"/round_amount/{service.PIN}?{query}"), (400, {}))
        self.assertEqual(peer.calls, [])

    def test_listener_needs_an_explicit_private_interface(self):
        for value in ("", "localhost", "0.0.0.0", "127.0.0.1", "::1", "169.254.169.254",
                      "192.0.2.1", "100.100.100.200", "10.0.0.1/24"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                service.interface(value)
        self.assertEqual(str(service.interface("10.2.3.4")), "10.2.3.4")

    def test_provider_pins_request_and_response_and_publishes_only_the_result(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = service.project(Path(tmp))
            provider = json.loads((source / "contracts/providers/python.estimates.json").read_text())
            op, = provider["operations"]["round_amount"]
            self.assertNotIn("function", op)
            self.assertEqual(op["settings"], {"version": service.PIN})
            self.assertEqual(list(op["inputs"]), ["amount"])
            self.assertEqual(op["http"]["path"], "/round_amount/" + service.PIN)
            self.assertEqual(op["http"]["query"], [{"name": "amount", "value": {"from": "amount"}}])
            self.assertEqual(op["outputs"]["revision"]["codes"], [service.PIN])
            self.assertEqual([k for k, v in op["outputs"].items() if v.get("publish")], ["rounded"])

    @unittest.skipUnless(os.getenv("FLOW_BIN_DIR"), "Set FLOW_BIN_DIR for the installed CLI")
    def test_cli_examples_review_and_rejections(self):
        flow = Path(os.environ["FLOW_BIN_DIR"]) / "flow"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = service.project(root)
            digest = service.check(flow, source)
            package = root / "package"
            subprocess.check_output([flow, "build", source, "--output", package], timeout=30)
            subprocess.check_output([flow, "verify", package, "--digest", digest], timeout=30)
            path = source / "examples/round.json"
            original = path.read_text()
            for fault in ("missing", "changed", "extra disclosure", "wrong result"):
                with self.subTest(fault=fault):
                    example = json.loads(original)
                    reply = example["events"][-1]["response"]
                    if fault == "missing":
                        del reply["revision"]
                    elif fault == "changed":
                        reply["revision"] = service.revision(service.round_tens)
                    elif fault == "extra disclosure":
                        example["expect"]["disclosures"]["round"]["fields"].append("privateTag")
                    else:
                        reply["rounded"] = 290
                    path.write_text(json.dumps(example))
                    result = subprocess.run([flow, "test", source, "--format", "json"],
                                            timeout=30, capture_output=True, check=False)
                    self.assertEqual(result.returncode, 1)
                    self.assertFalse(json.loads(result.stdout)["ok"])


if __name__ == "__main__":
    unittest.main()
