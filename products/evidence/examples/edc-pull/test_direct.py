# manual-test: Gap: no job runs it after building evidence and evidencectl.
"""Exercise the standalone residence definition and its offline verifier."""

import base64
import json
import os
import subprocess
import tempfile
import unittest
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

BIN = Path(os.environ.get("CARGO_TARGET_DIR", "target")).resolve() / "debug"
STARTER = Path(__file__).resolve().parents[1] / "standalone"
PRIVATE = (
    b"PRIVATE_ADDRESS_CANARY_DO_NOT_RELEASE",
    b"birth_date",
    b"address_canary",
    b"1980-01-02",
    b"2015-01-02",
    b"record-id",
    b"record_id",
)


def check_output(data, markers):
    if any(value in data for value in (*PRIVATE, b"Bearer ", b"PRIVATE KEY", *markers)):
        raise AssertionError("Sensitive value in output")


@dataclass
class Request:
    nonce: str
    response: Path
    context: Path


class Run:
    def __init__(self, root):
        self.root = root
        self.markers = []
        self.project = root / "project"
        self.env = {
            key: value
            for key, value in os.environ.items()
            if not key.startswith(("RSTACK_", "EVIDENCE_"))
        }
        self.env.update(
            RSTACK_DEV_STATE_DIR=str(root / "state"),
            RSTACK_EVIDENCE_BIN=str(BIN / "evidence"),
            RSTACK_EVIDENCECTL_BIN=str(BIN / "evidencectl"),
            EVIDENCE_BIN=str(BIN / "evidence"),
        )

    def command(self, *args, refusal=False):
        result = subprocess.run(
            [BIN / args[0], *args[1:]],
            cwd=self.root,
            env=self.env,
            capture_output=True,
            timeout=90,
            check=False,
        )
        if refusal:
            if not result.returncode or b"verification failed" not in result.stderr:
                raise AssertionError("Expected a verification refusal")
        elif result.returncode:
            action = args[args.index("dev") + 1] if args[0] == "rstack" else args[1]
            raise RuntimeError(f"{args[0]} {action} failed ({result.returncode})")
        check_output(result.stderr + result.stdout, self.markers)
        return result.stdout

    def check_logs(self, requests):
        state = self.root / "state" / self.report["run_id"]
        logs = state / "logs"
        for name in (
            "supervisor",
            "evidence-runtime",
            "source-mock-synthetic-register-runtime",
        ):
            if not (logs / f"{name}.log").is_file():
                raise AssertionError(f"Missing {name} log")
        source = state / "evidence-project/.generated/secrets/synthetic-source-token"
        markers = [*self.markers, source.read_bytes().strip()]
        for request in requests:
            markers.extend(
                [
                    request.nonce.encode(),
                    json.loads(request.response.read_bytes())["payload"].encode(),
                ]
            )
        audit = (state / "evidence-audit.jsonl").read_bytes()
        if not audit:
            raise AssertionError("Empty Evidence audit")
        check_output(audit, markers)
        for log in logs.glob("*.log"):
            check_output(log.read_bytes(), markers)

    def dev(self, *args):
        result = self.command(
            "rstack",
            "--install-root",
            self.root / "install",
            "--bin-dir",
            self.root / "bin",
            "--format",
            "json",
            "dev",
            *args,
        )
        return json.loads(result)

    def header(self):
        token = self.dev("token", self.report["run_id"], "--as", "caller")
        path = token["credentials"][0]["header_file"]
        self.markers.append(Path(path).read_bytes().strip().split()[-1])
        return "@" + path

    def request(self, name, subject):
        url = self.report["products"]["evidence"]
        self.command(
            "evidencectl",
            "request",
            "prepare",
            "--definition",
            "residence-region",
            "--posture",
            "development",
            "--evidence-url",
            url,
            "--header",
            self.header(),
            "--runtime-config",
            self.report["runtimeConfigs"]["evidence"],
            "--purpose",
            "residence-check",
            "--subject",
            "subject:record-id=" + subject,
            "--name",
            name,
        )
        directory = self.root / ".evidence" / "requests" / name
        request = directory / "request.json"
        response = directory / "response.json"
        self.command(
            "evidencectl",
            "api",
            "/v1/evidence",
            "--url",
            url,
            "--header",
            self.header(),
            "--input",
            request,
            "--accept",
            "application/jose+json",
            "--output",
            response,
        )
        return Request(
            json.loads(request.read_bytes())["requestNonce"],
            response,
            directory / "verification.json",
        )

    def verify(self, request, response, refusal=False):
        output = response.with_suffix(".refused" if refusal else ".verified")
        self.command(
            "evidencectl",
            "verify",
            response,
            "--context",
            request.context,
            "--output",
            output,
            refusal=refusal,
        )
        if refusal:
            if output.exists():
                raise AssertionError("Refused response produced verified output")
            return None
        return json.loads(output.read_bytes())


@contextmanager
def standalone():
    with tempfile.TemporaryDirectory() as tmp:
        run = Run(Path(tmp).resolve())
        run.command(
            "evidencectl",
            "init",
            "--profile",
            "local",
            "--template-dir",
            STARTER,
            run.project,
        )
        case = run.project / "mocks/cases/people-minor.json"
        source = json.loads(case.read_bytes())
        source["record"]["residence_region"] = "south"
        case.write_text(json.dumps(source))
        try:
            run.report = run.dev("start", run.project)
        except Exception:
            # A failed startup journey may also leave a supervisor running.
            for lock in (run.root / "state").glob("*/worker.lock"):
                run.dev("stop", lock.parent.name)
            raise
        try:
            yield run
        finally:
            run.dev("stop", run.report["run_id"])


def altered(response):
    jws = json.loads(response.read_bytes())
    payload = base64.urlsafe_b64decode(jws["payload"] + "==")
    if b'"north"' not in payload:
        raise AssertionError("Missing original answer")
    jws["payload"] = (
        base64.urlsafe_b64encode(payload.replace(b'"north"', b'"south"'))
        .decode()
        .rstrip("=")
    )
    path = response.with_name("altered.json")
    path.write_text(json.dumps(jws))
    return path


class DirectEvidence(unittest.TestCase):
    def test_log_check_rejects_sensitive_values_without_printing_them(self):
        for marker in (*PRIVATE, b"Bearer ", b"PRIVATE KEY", b"canary"):
            with self.assertRaisesRegex(AssertionError, "^Sensitive value in output$"):
                check_output(b"line: " + marker, [b"canary"])

    def test_residence(self):
        with standalone() as run:
            north = run.request("north", "adult")
            south = run.request("south", "minor")
            repeat = run.request("again", "adult")
            self.assertEqual(len({north.nonce, south.nonce, repeat.nonce}), 3)
            for request, region in [
                (north, "north"),
                (south, "south"),
                (repeat, "north"),
            ]:
                verified = run.verify(request, request.response)
                # Keep nonces and unexpected source values out of failure messages.
                if verified["requestNonce"] != request.nonce:
                    self.fail("Request nonce mismatch")
                now = datetime.now(UTC)
                self.assertLessEqual(datetime.fromisoformat(verified["issuedAt"]), now)
                self.assertLess(now, datetime.fromisoformat(verified["validUntil"]))
                contents = request.response.read_bytes() + json.dumps(verified).encode()
                self.assertFalse(any(field in contents for field in PRIVATE))
                self.assertEqual(verified["purpose"], "residence-check")
                self.assertEqual(
                    verified["issuedBy"], "urn:example:issuer:standalone-evidence"
                )
                self.assertEqual(
                    verified["audience"], "urn:example:audience:standalone-app"
                )
                self.assertEqual(
                    verified["supportsRequirement"],
                    "urn:example:requirement:residence-region:v1",
                )
                if verified["supportedValues"] != [
                    {
                        "providesValueFor": "urn:example:concept:residence-region:v1",
                        "value": region,
                    }
                ]:
                    self.fail("Unexpected residence values")
            # Same subject and claims. Only the fresh request should verify.
            run.verify(repeat, north.response, refusal=True)
            run.verify(north, altered(north.response), refusal=True)
            run.check_logs([north, south, repeat])


if __name__ == "__main__":
    unittest.main()
