# SPDX-License-Identifier: Apache-2.0
"""Refusal, uncertainty, authentication and report binding of the laboratory
facade. The register here is a stand-in that answers what each case needs; the
native `order_receiver_native` test composes the facade with a built BReg."""
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import HTTPError
from urllib.request import Request, urlopen

FACADE = Path(__file__).resolve().parents[1] / "examples/laboratory-order/facade.mjs"
NODE = shutil.which("node") or "node"
ORDER = {"application": "application-17", "revision": "2", "assignment": "assignment-4",
         "lot": "lot-231", "visit": "visit-2"}
ORDER_ID = "00000000-0000-4000-8000-000000000002"
REPORT_ID = "00000000-0000-4000-8000-000000000003"
ACCEPTED = {"action": "accept-order", "applicationId": "00000000-0000-4000-8000-000000000001",
            "results": {"order": {"recordType": "laboratory-order", "recordId": ORDER_ID, "revision": 1},
                        "report": {"recordType": "laboratory-report", "recordId": REPORT_ID, "revision": 1}}}

def stored(record):
    """The register reserves `revision`, so it keeps the application's under its own name."""
    return {("applicationRevision" if name == "revision" else name): value for name, value in record.items()}


# Signs ES256 tokens with a throwaway key so the facade verifies real signatures.
SIGNER = r"""
const { generateKeyPairSync, sign } = require('node:crypto')
const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' })
const part = (value) => Buffer.from(JSON.stringify(value)).toString('base64url')
const now = Math.floor(Date.now() / 1000)
const claims = { iss: 'https://issuer.example.test', aud: 'urn:example:laboratory', client_id: 'report-reader',
  scope: 'laboratory:reports', exp: now + 600 }
const token = (change) => {
  const body = part({ alg: 'ES256', kid: 'k', typ: 'at+jwt' }) + '.' + part({ ...claims, ...change })
  return body + '.' + sign('sha256', Buffer.from(body), { key: privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64url')
}
process.stdout.write(JSON.stringify({
  jwks: { keys: [{ ...publicKey.export({ format: 'jwk' }), kid: 'k', alg: 'ES256' }] },
  good: token({}), expired: token({ exp: now - 1 }), audience: token({ aud: 'urn:other' }),
  client: token({ client_id: 'someone-else' }), scope: token({ scope: 'laboratory:other' }) }))
"""


class Register:
    """Answers the three calls the facade makes and records them."""

    def __init__(self):
        self.action = (200, ACCEPTED)
        self.order = dict(ORDER)
        self.report = {"order": ORDER_ID, "application": "application-17", "revision": "2",
                       "state": "pending"}
        self.calls = []
        register = self

        class Handler(BaseHTTPRequestHandler):
            def answer(self, status, body):
                data = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                register.calls.append((self.path, self.headers.get("Idempotency-Key"), body))
                if register.action is None:
                    self.close_connection = True
                    return
                self.answer(*register.action)

            def do_GET(self):
                register.calls.append((self.path, None, None))
                record = register.order if "/laboratory-orders/" in self.path else register.report
                if record is None:
                    self.answer(404, {"code": "record.not-found"})
                    return
                self.answer(200, {"data": {"recordId": self.path.split("/")[4].split("?")[0],
                                           "revisionId": "1", "domainData": stored(record)}})

            def log_message(self, *_):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_port}"

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class LaboratoryFacadeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tokens = json.loads(subprocess.check_output([NODE, "-e", SIGNER]))

    def setUp(self):
        self.register = Register()
        self.addCleanup(self.register.close)
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        directory = Path(root.name)
        (directory / "key").write_text("synthetic-function-key")
        (directory / "token").write_text("synthetic-register-token")
        (directory / "jwks").write_text(json.dumps(self.tokens["jwks"]))
        self.process = subprocess.Popen([NODE, str(FACADE)], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                        text=True, env={
            "LAB_REGISTER_URL": self.register.url,
            "LAB_REGISTER_TOKEN_FILE": str(directory / "token"),
            "LAB_FUNCTION_KEY_FILE": str(directory / "key"), "LAB_JWKS_FILE": str(directory / "jwks"),
            "LAB_ISSUER": "https://issuer.example.test", "LAB_AUDIENCE": "urn:example:laboratory",
            "LAB_REPORT_CLIENT": "report-reader", "LAB_PORT": "0"})
        self.addCleanup(self.stop)
        self.url = self.process.stdout.readline().strip()
        self.assertTrue(self.url.startswith("http://127.0.0.1:"), "facade starts on loopback")

    def stop(self):
        self.process.terminate()
        self.process.communicate(timeout=10)

    def logged(self):
        self.process.terminate()
        return self.process.communicate(timeout=10)[1].splitlines()

    def call(self, path, token, body=None, key=None):
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        if key:
            headers["Idempotency-Key"] = key
        if body is not None:
            headers["Content-Type"] = "application/json"
        data = None if body is None else json.dumps(body).encode()
        try:
            with urlopen(Request(self.url + path, data=data, headers=headers), timeout=20) as response:
                return response.status, json.load(response), response.headers
        except HTTPError as error:
            with error:
                return error.code, json.load(error), error.headers

    def order(self, body=None, key="original-key", token="synthetic-function-key"):
        return self.call("/functions/accept-order", token, ORDER if body is None else body, key)

    def read(self, token=None, **query):
        query = {"receiptId": REPORT_ID, **ORDER, **query}
        suffix = "&".join(f"{name}={value}" for name, value in query.items() if value is not None)
        return self.call(f"/reports?{suffix}", self.tokens["good"] if token is None else token)

    def test_an_order_passes_the_original_key_and_returns_the_report_identifier(self):
        status, body, _ = self.order()
        self.assertEqual((status, body), (200, {"receiptId": REPORT_ID, **ORDER}))
        self.assertEqual(self.register.calls, [
            ("/v1/actions/accept-order?accessProfile=order-client", "original-key", {"input": stored(ORDER)}),
            (f"/v1/records/laboratory-orders/{ORDER_ID}?accessProfile=order-client", None, None),
            (f"/v1/records/laboratory-reports/{REPORT_ID}?accessProfile=order-client", None, None)])

    def test_an_accepted_order_is_answered_only_from_the_stored_record(self):
        for stored in [{**ORDER, "visit": "visit-9"}, None]:
            self.register.order = stored
            status, body, headers = self.order()
            self.assertEqual(status, 502, stored)
            self.assertTrue(body["outcomeUnknown"])
            self.assertEqual(headers["Registry-Function-Outcome"], "unknown")

    def test_an_acceptance_is_issued_only_for_a_report_of_the_stored_order(self):
        for change in [{"order": REPORT_ID}, {"application": "other"}, {"revision": "9"}]:
            self.register.report = {"order": ORDER_ID, "application": "application-17", "revision": "2",
                                    "state": "pending", **change}
            status, body, headers = self.order()
            self.assertEqual((status, body["outcomeUnknown"]), (502, True), change)
            self.assertEqual(headers["Registry-Function-Outcome"], "unknown")

    def test_failures_log_fixed_lines_without_data_or_exception_text(self):
        self.register.action = None
        self.order()
        self.register.action = (503, {"code": "synthetic-register-detail"})
        self.order()
        self.register.report = None
        self.read()
        self.assertEqual(self.logged(), ["order unconfirmed", "order unconfirmed", "report unavailable"])

    def test_an_order_without_the_exact_five_strings_and_a_key_is_never_sent(self):
        for body, key in [({**ORDER, "priority": "high"}, "k"), ({**ORDER, "lot": 231}, "k"),
                          ({name: ORDER[name] for name in ORDER if name != "visit"}, "k"), (ORDER, None)]:
            status, answer, _ = self.order(body=body, key=key)
            self.assertEqual(status, 400, answer)
            self.assertFalse(answer["outcomeUnknown"])
        self.assertEqual(self.register.calls, [])

    def test_only_a_final_register_refusal_is_a_declared_refusal(self):
        for status, code in [(409, "mutation.conflict"), (422, "action.refused")]:
            self.register.action = (status, {"code": code})
            answered, body, headers = self.order()
            self.assertEqual((answered, body), (422, {"code": "order-refused",
                                                        "outcomeUnknown": False}))
            self.assertIsNone(headers.get("Registry-Function-Outcome"))

    def test_a_lost_or_unrecognised_answer_is_unknown_and_never_a_refusal(self):
        for answer in [None, (503, {"code": "service.unavailable"}), (409, {"code": "idempotency.expired"}),
                       (409, {"code": "idempotency.key-reused"}), (403, {"code": "action.refused"}),
                       (200, {"results": {}})]:
            self.register.action = answer
            status, body, headers = self.order()
            self.assertEqual(status, 502, answer)
            self.assertTrue(body["outcomeUnknown"])
            self.assertEqual(headers["Registry-Function-Outcome"], "unknown")

    def test_each_route_admits_only_its_own_credential(self):
        for token in [None, "wrong", self.tokens["good"]]:
            self.assertEqual(self.order(token=token)[0], 401)
        for token in ["", "synthetic-function-key", self.tokens["expired"], self.tokens["audience"],
                      self.tokens["client"], self.tokens["scope"], self.tokens["good"][:-4] + "AAAA"]:
            self.assertEqual(self.read(token=token)[0], 401)
        self.assertEqual(self.register.calls, [])

    def recorded(self, **change):
        self.register.report = {**self.register.report, "state": "recorded", "assignment": "assignment-4",
                                "lot": "lot-231", "visit": "visit-2", "cleaning": "passed",
                                "germination": "failed", **change}

    def test_a_report_carries_findings_only_once_the_register_records_it(self):
        expected = {"receiptId": REPORT_ID, **ORDER}
        self.assertEqual(self.read()[:2], (200, {**expected, "state": "pending"}))
        self.recorded()
        self.assertEqual(self.read()[:2], (200, {**expected, "state": "recorded", "cleaning": "passed",
                                                 "germination": "failed"}))

    def test_a_report_that_does_not_match_the_stored_order_is_held(self):
        for name in ["assignment", "lot", "visit"]:
            self.recorded(**{name: "other"})
            status, body, _ = self.read()
            self.assertEqual((status, body["code"]), (409, "report-mismatched"), name)
        self.register.report = {"order": ORDER_ID, "application": "other", "revision": "2",
                                "state": "pending"}
        self.assertEqual(self.read()[0], 409)
        self.register.report["application"] = "application-17"
        for name in ORDER:
            self.assertEqual(self.read(**{name: "other"})[0], 409, name)

    def test_a_finding_the_register_cannot_name_is_held(self):
        self.recorded(cleaning="unsure")
        self.assertEqual(self.read()[0], 409)

    def test_an_unavailable_or_unknown_report_is_never_a_finding(self):
        self.register.report = None
        status, body, _ = self.read()
        self.assertEqual(status, 502)
        self.assertNotIn("state", body)
        self.assertEqual(self.read(receiptId="not-a-uuid")[0], 400)
        self.assertEqual(self.read(visit=None)[0], 400)


if __name__ == "__main__":
    unittest.main()
