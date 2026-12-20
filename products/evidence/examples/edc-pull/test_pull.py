"""Check the HTTP boundary of the pinned EDC sample in an isolated container."""

import json
import secrets
import subprocess
import threading
import time
import unittest
from contextlib import ExitStack, closing, contextmanager
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import urlsplit

PROVIDER = "http://localhost:19193/management/v3/"
CONSUMER = "http://localhost:29193/management/v3/"
PUBLIC = "http://localhost:19291/public"


def residence_request():
    return {
        "requestNonce": secrets.token_urlsafe(32),
        "purpose": "residence-check",
        "requirement": "urn:example:requirement:residence-region:v1",
        "subjects": [
            {
                "role": "subject",
                "selector": {
                    "profile": "record-by-id",
                    "values": {"record-id": "adult"},
                },
            }
        ],
    }


def call(url, method, payload=None, token=None):
    parsed = urlsplit(url)
    headers = {}
    if token:
        headers["Authorization"] = token
        if method == "POST":
            headers["Accept"] = "application/jose+json"
    if payload is not None:
        headers["Content-Type"] = "application/json"
        payload = json.dumps(payload)
    with closing(HTTPConnection("127.0.0.1", parsed.port, timeout=15)) as connection:
        connection.request(method, parsed.path, payload, headers)
        response = connection.getresponse()
        return response.status, response.read()


class Backend(BaseHTTPRequestHandler):
    """Observe transport only. No route from here to a register or signer."""

    def log_message(self, *args):
        pass

    def do_GET(self):
        self.server.requests.append((self.command, self.path))
        self.server.forwarded = {name.lower() for name in self.headers}
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"transport-control")

    def do_POST(self):
        self.server.requests.append((self.command, self.path))
        self.send_error(403)


@contextmanager
def connectors():
    if {p.name for p in Path("/sys/class/net").iterdir()} != {"lo"}:
        raise RuntimeError("Run in a container with --network none")
    with ExitStack() as stack:
        backend = stack.enter_context(HTTPServer(("127.0.0.1", 8080), Backend))
        backend.requests = []
        threading.Thread(target=backend.serve_forever, daemon=True).start()
        stack.callback(backend.shutdown)
        processes = []
        for role in ("provider", "consumer"):
            # The upstream consumer file accidentally continues the control path
            # onto the next property. Keep the two listener settings separate.
            config = Path("/tmp", role + ".properties")
            config.write_text(
                Path(role + ".properties")
                .read_text()
                .replace("/control\\\n", "/control\n")
            )
            process = stack.enter_context(
                subprocess.Popen(
                    [
                        "/opt/java/openjdk/bin/java",
                        "-Xmx256m",
                        f"-Dedc.fs.config={config}",
                        "-jar",
                        role + ".jar",
                    ],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                )
            )
            logs = bytearray()
            processes.append(process)
            reader = threading.Thread(
                target=collect, args=(process.stdout, logs), daemon=True
            )
            reader.start()
            stack.callback(stop, process, reader, logs, backend)
        for base in (PROVIDER, CONSUMER):
            deadline = time.monotonic() + 60
            while time.monotonic() < deadline:
                if any(process.poll() is not None for process in processes):
                    raise RuntimeError("EDC exited during startup")
                try:
                    query = {
                        "@context": fixture("fetch-catalog")["@context"],
                        "@type": "QuerySpec",
                    }
                    status, _ = call(base + "assets/request", "POST", query)
                except ConnectionError:
                    # A live JVM can still be starting its management listener.
                    status = None
                if status == 200:
                    break
                time.sleep(0.25)
            else:
                raise RuntimeError(f"Management API did not start on {base}")
        yield backend


def collect(stream, logs):
    for line in stream:
        logs.extend(line)


def stop(process, reader, logs, backend):
    process.terminate()
    try:
        process.wait(timeout=10)
    except subprocess.TimeoutExpired:
        process.kill()
    reader.join()
    if any(marker.encode() in logs for marker in getattr(backend, "markers", ())):
        raise AssertionError("Sensitive value in connector output")


def fixture(name):
    return json.loads(Path(name + ".json").read_text())


def management(url, payload=None):
    status, body = call(url, "POST" if payload else "GET", payload)
    if status != 200:
        raise RuntimeError(
            f"Management API returned {status} on {urlsplit(url).path.split('/')[3]}"
        )
    return json.loads(body)


def wait_for(resource, identifier, state):
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        result = management(CONSUMER + resource + "/" + identifier)
        if result["state"] == state:
            return result
        if result["state"] == "TERMINATED":
            break
        time.sleep(0.25)
    raise RuntimeError(f"{resource} did not reach {state}")


def negotiate():
    asset = fixture("create-asset")
    asset["properties"]["name"] = "residence-check"
    asset["dataAddress"] = {
        "type": "HttpData",
        "baseUrl": "http://127.0.0.1:8080/v1/evidence",
        "method": "POST",
        "proxyBody": "true",
        "proxyPath": "false",
        "proxyMethod": "false",
        "proxyQueryParams": "false",
    }
    management(PROVIDER + "assets", asset)
    management(PROVIDER + "policydefinitions", fixture("create-policy"))
    management(PROVIDER + "contractdefinitions", fixture("create-contract-definition"))
    catalog = management(CONSUMER + "catalog/request", fixture("fetch-catalog"))
    (dataset,) = catalog["dataset"]
    if dataset["@id"] != asset["@id"]:
        raise AssertionError("Unexpected offer")
    request = fixture("negotiate-contract")
    (offer,) = dataset["hasPolicy"]
    request["policy"]["@id"] = offer["@id"]
    negotiation = management(CONSUMER + "contractnegotiations", request)
    agreement = wait_for("contractnegotiations", negotiation["@id"], "FINALIZED")
    transfer = fixture("start-transfer")
    if (
        transfer["protocol"] != "dataspace-protocol-http:2025-1"
        or transfer["transferType"] != "HttpData-PULL"
    ):
        raise AssertionError("Unexpected transfer protocol")
    transfer["contractId"] = agreement["contractAgreementId"]
    process = management(CONSUMER + "transferprocesses", transfer)
    wait_for("transferprocesses", process["@id"], "STARTED")
    address = management(CONSUMER + "edrs/" + process["@id"] + "/dataaddress")
    if address["endpoint"] != PUBLIC or not address["authorization"]:
        raise AssertionError("Unexpected endpoint or missing authorization")
    return PUBLIC, address["authorization"]


class ConsumerPull(unittest.TestCase):
    def test_negotiated_pull(self):
        with connectors() as backend:
            endpoint, token = negotiate()
            self.assertEqual(call(endpoint, "GET")[0], 401)
            self.assertEqual(backend.requests, [])
            status, body = call(endpoint, "GET", token=token)
            self.assertEqual(status, 200)
            if body != b"transport-control":
                self.fail("Unexpected transport control body")
            self.assertEqual(backend.requests, [("GET", "/v1/evidence/")])
            # Only Java HTTP transport headers should reach this backend.
            self.assertLessEqual(
                backend.forwarded,
                {
                    "host",
                    "user-agent",
                    "connection",
                    "content-length",
                    "http2-settings",
                    "upgrade",
                    "transfer-encoding",
                },
            )
            request = residence_request()
            backend.markers = [
                token,
                request["requestNonce"],
                "record-id",
                "PRIVATE KEY",
            ]
            status, _ = call(endpoint, "POST", request, token)
            self.assertEqual(status, 405, "Re-evaluate POST and participant binding")
            self.assertEqual(backend.requests, [("GET", "/v1/evidence/")])
        print(
            "HttpData-PULL started. GET without token 401, with token 200. "
            "POST 405, zero backend POSTs. Signed exchange unsupported."
        )


if __name__ == "__main__":
    unittest.main()
