# SPDX-License-Identifier: Apache-2.0
"""Run five products in one production process against disposable test identities.

The products use verified TLS to PostgreSQL. Evidence reads a synthetic HTTPS
register and signs through a test Transit service, which the check stops and
starts again while the other products keep working. Run it only in an isolated
test network, because the register listens on the address you name.
"""

import argparse
import json
import re
import shutil
import subprocess
import time
from contextlib import ExitStack, closing, contextmanager
from http.client import HTTPConnection
from pathlib import Path
from urllib.parse import urlsplit

import yaml

import production_probe as evidence
from bench import PreparedService, check, launches, probe
from casework_fixture import casework_fixture
from database import cluster
from evidence_fixture import _check_reply, evidence_fixture
from inventory import prepare_service
from messaging_fixture import messaging_fixture
from production_breg import check_runtime_tls
from qualify import closed, wrong_caller
from services import breg_fixture, coordinator_fixture, role

# One route per product that needs a caller, and the audit file of each.
PROTECTED = {
    "breg": ("GET", "/v1/records/contacts"),
    "casework": ("GET", "/v1/review-tasks?queue=decisions"),
    "coordinator": ("GET", "/v1/workflows/pending-review"),
    "messaging": ("POST", "/v1/messages/receipt"),
    "evidence": ("GET", evidence.DEFINITIONS),
}
# Production refuses this in the runtime file of each PostgreSQL product.
PLAINTEXT = "platform.posture.database-private-plaintext"
# Evidence takes its development-only settings from the package instead.
LOCAL_PACKAGE = "evidence.posture.local-assurance"


class Assertions:
    """Ask Evidence for the same signed answer as the development benchmark."""

    def __init__(self, work, binaries, config, address, issuer, source):
        self.config = config
        self.url = f"http://{address}"
        self.ready = self.url + "/ready"
        self._inputs = work, binaries, source, address
        self._issuer = issuer
        self._renew_at = 0

    def _token(self):
        if time.time() >= self._renew_at:
            claims = evidence.caller_claims()
            self._renew_at = claims["exp"] - 40
            self._current = self._issuer.token(
                evidence.RESOURCE, "synthetic-service", **claims
            )
        return self._current

    def request(self):
        body = evidence._request_body()
        address = self._inputs[-1]
        raw = evidence.request_answer(address, self._token(), body, 200)
        _check_reply(raw, body["requestNonce"], "production")

    def verify(self):
        token = self._token()
        address = self._inputs[-1]
        revision = evidence.check_definitions(
            evidence.get(address, evidence.DEFINITIONS, 200, token)
        )
        evidence.verify_answer(*self._inputs, token, revision, [])


@contextmanager
def fixtures(work, binaries, config, address, issuer, source):
    """Prepare the other four products beside an activated Evidence package."""
    with ExitStack() as stack:
        databases, pid = stack.enter_context(cluster(work, verified_tls=True))
        ca = work / "db/ca.pem"
        roots = {}
        for name in databases:
            roots[name] = work / name
            roots[name].mkdir(mode=0o700)

        def runtime(name):
            url = role(databases[name], f"{name}_runtime", ca=ca)
            return url + "?sslmode=verify-full"

        breg = breg_fixture(roots["breg"], binaries, databases["breg"], ca=ca)
        prepared = {"breg": breg}
        for name, fixture in (
            ("casework", casework_fixture),
            ("messaging", messaging_fixture),
        ):
            prepared[name] = stack.enter_context(
                fixture(
                    roots[name],
                    binaries,
                    databases[name] + "?sslmode=verify-full",
                    runtime(name),
                    ca=ca,
                )
            )
        prepared["coordinator"] = coordinator_fixture(
            roots["coordinator"],
            binaries,
            databases["coordinator"],
            stack=stack,
            register=breg,
            ca=ca,
        )
        shutil.copytree(evidence.PROJECT, work / "project")
        prepared["evidence"] = Assertions(
            work, binaries, config, address, issuer, source
        )
        service = prepare_service(work, prepared, peer=True)
        prepared = PreparedService(
            service, prepared, posture="production", database_ca=ca
        )
        yield prepared, (databases, pid)


def check_refusal(result, product, code):
    """The host names the product whose own configuration was refused."""
    if (
        result.returncode != 1
        or result.stdout
        or not result.stderr.startswith(f"registry-compact stopped: {product}: ")
        or code not in result.stderr
    ):
        raise RuntimeError(f"Expected the host to refuse {product} for {code}")


def start_refused(command, prepared, product, code):
    check_refusal(
        subprocess.run(command, capture_output=True, text=True, timeout=40, check=False),
        product,
        code,
    )
    closed(prepared)


def refuse_development_settings(command, prepared, work, binaries):
    for product, fixture in prepared.items():
        if product == "evidence":
            continue
        config = fixture.config
        original = config.read_bytes()
        changed = yaml.safe_load(original)
        changed["database"]["transport"] = "private-network-plaintext"
        config.write_text(yaml.safe_dump(changed))
        try:
            start_refused(command, prepared, product, PLAINTEXT)
        finally:
            config.write_bytes(original)
    with evidence_fixture(work, binaries) as local:
        activated = prepared["evidence"].config
        start_refused(
            [local.config if part == activated else part for part in command],
            prepared,
            "evidence",
            LOCAL_PACKAGE,
        )


def anonymous(prepared):
    """Every product refuses a caller without a token, whatever its neighbours admit."""
    for product, (method, path) in PROTECTED.items():
        url = urlsplit(prepared[product].url)
        with closing(HTTPConnection(url.hostname, url.port, timeout=5)) as client:
            client.request(method, path, "{}" if method == "POST" else None)
            response = client.getresponse()
            response.read()
            if response.status != 401:
                raise RuntimeError(
                    f"{product} answered {response.status} without a token"
                )


def check_peers(prepared):
    for name, fixture in prepared.items():
        if name != "evidence":
            url = urlsplit(fixture.ready)
            evidence.check_ready(evidence.get(url.netloc, url.path, 200))
            fixture.verify()


def audit_files(prepared):
    files = {}
    for name, fixture in prepared.items():
        config = yaml.safe_load(fixture.config.read_bytes())
        path = (
            config["deployment"]["auditFile"]
            if name == "coordinator"
            else config["audit"]["path"]
        )
        files[name] = Path(path)
    return files


def check_journals(contents, protected):
    """Each product wrote its own journal, and none holds a protected value."""
    for name, raw in contents.items():
        if not raw.strip() or not all(
            isinstance(json.loads(line), dict) for line in raw.splitlines()
        ):
            raise RuntimeError(f"{name} left no audit record")
        if any(value in raw for value in protected):
            raise RuntimeError(f"The {name} audit contains a protected value")


def answer_status(address, token, revision):
    body = evidence._request_body()
    body["expectedConfigurationRevision"] = revision
    with closing(HTTPConnection(address, timeout=15)) as client:
        client.request(
            "POST",
            "/v1/evidence",
            json.dumps(body),
            {
                "Accept": "application/jose+json",
                "Content-Type": "application/json",
                "Authorization": "Bearer " + token,
            },
        )
        response = client.getresponse()
        raw = response.read(262145)
        return response.status, raw


def check_outage(status, raw):
    """Without its signer Evidence gives an error, never an unsigned answer."""
    if status != 503 or re.search(rb'"(payload|supportedValues)"', raw):
        raise RuntimeError(f"Expected no answer without the signer, got HTTP {status}")


def recovered(address, token, revision, seconds=60):
    start = time.monotonic()
    while (status := answer_status(address, token, revision)[0]) != 200:
        if time.monotonic() - start > seconds:
            raise RuntimeError(f"Evidence did not recover, last HTTP {status}")
        time.sleep(0.2)
    return time.monotonic() - start


def wait_ready(children, prepared, seconds=45):
    deadline = time.monotonic() + seconds
    while not all(probe(fixture.ready) for fixture in prepared.values()):
        check(children)
        if time.monotonic() > deadline:
            raise RuntimeError("The products did not become ready")
        time.sleep(0.05)


def check_reported(log):
    """The host's log says which product cannot start, and why."""
    for line in log.splitlines():
        # A refusal of the whole host is plain text.
        record = json.loads(line) if line.startswith("{") else {}
        fields = record.get("fields", {})
        if (
            record.get("level") in ("WARN", "ERROR")
            and fields.get("product") == "evidence"
            and "signing" in fields.get("reason", "")
        ):
            return
    raise RuntimeError("The log does not say that Evidence cannot sign")


def start_without_signer(children, prepared, log):
    """An absent signer at the start keeps only Evidence from serving."""
    peers = {name: f for name, f in prepared.items() if name != "evidence"}
    wait_ready(children, peers)
    check_peers(prepared)
    prepared["coordinator"].handoff()
    try:
        prepared["evidence"].request()
    except (OSError, RuntimeError):
        pass
    else:
        raise RuntimeError("Evidence answered without a signer")
    if probe(prepared["evidence"].ready):
        raise RuntimeError("Evidence claims to be ready without a signer")
    check_reported(log.read_text())
    check(children)


def stop(children, seconds):
    for child in children:
        child.terminate()
    deadline = time.monotonic() + seconds
    failed = []
    for child in children:
        try:
            child.wait(timeout=max(deadline - time.monotonic(), 0))
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()
        if child.returncode:
            failed.append(child.returncode)
    if failed:
        raise RuntimeError(f"The products did not drain cleanly: {failed}")


def serve(layout, work, binaries, config, address, issuer, source):
    with fixtures(work, binaries, config, address, issuer, source) as (
        prepared,
        (databases, _),
    ):
        seconds = 75
        if layout == "compact":
            (command,) = launches(binaries, prepared, layout)
            report = subprocess.run(
                [command[0], "--inspect", *command[1:]],
                capture_output=True,
                text=True,
                timeout=40,
                check=False,
            )
            if report.returncode:
                raise RuntimeError(report.stderr)
            report = json.loads(report.stdout)
            if report["posture"] != "production":
                raise RuntimeError("Expected production without a posture flag")
            # Evidence finishes an evaluation however long it takes, so the
            # host names no limit. The register here answers at once.
            if report["stopSeconds"] is not None or report["stopsWithoutLimit"] != [
                "evidence"
            ]:
                raise RuntimeError("Expected Evidence to stop without a limit")
            refuse_development_settings(command, prepared, work, binaries)
        signer = ExitStack()
        if layout == "standalone":
            # A native Evidence server exits when its signer is absent.
            signer.enter_context(evidence.transit(work))
        children = []
        try:
            for command in launches(binaries, prepared, layout):
                children.append(
                    subprocess.Popen(
                        command,
                        stdout=subprocess.DEVNULL,
                        stderr=(work / f"log-{len(children)}").open("wb"),
                    )
                )
            if layout == "compact":
                start_without_signer(children, prepared, work / "log-0")
                signer.enter_context(evidence.transit(work))
            # The host may pause up to 60 seconds before it tries again.
            wait_ready(children, prepared, 90)
            protected, answers = evidence.exercise(
                children[-1], address, issuer, work, binaries, source
            )
            journals = audit_files(prepared)
            evidence.check_audit(journals["evidence"].read_text(), protected, answers)
            check_peers(prepared)
            check_runtime_tls(databases["breg"], prepared.database_ca)
            prepared["coordinator"].handoff()
            wrong_caller(prepared["breg"], prepared["coordinator"])
            anonymous(prepared)

            token = protected[0]
            revision = evidence.check_definitions(
                evidence.get(address, evidence.DEFINITIONS, 200, token)
            )
            signer.close()
            for _ in range(3):
                check_outage(*answer_status(address, token, revision))
                check_peers(prepared)
            prepared["coordinator"].handoff()
            (work / "transit.sock").unlink()
            signer.enter_context(evidence.transit(work))
            seconds_to_recover = recovered(address, token, revision)
            evidence.verify_answer(
                work, binaries, source, address, token, revision, protected
            )
            check_peers(prepared)
            if any(child.poll() is not None for child in children):
                raise RuntimeError("A process ended during the signer outage")
        finally:
            try:
                stop(children, seconds)
            finally:
                signer.close()
        closed(prepared)
        check_journals({n: p.read_text() for n, p in journals.items()}, protected)
        print(
            f"{layout}: {len(children)} production process(es) passed, signed answers "
            f"returned {seconds_to_recover:.1f} s after the signer"
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument("--work-root", type=Path, required=True)
    parser.add_argument(
        "--isolated-source-ip",
        required=True,
        help="Private IPv4 of this isolated test container for the HTTPS register",
    )
    parser.add_argument(
        "--layout",
        choices=("compact", "standalone"),
        default="compact",
        help="standalone runs the same checks on the five native servers",
    )
    arguments = parser.parse_args()
    evidence.probe(
        arguments.bin_dir.resolve(),
        arguments.work_root,
        arguments.isolated_source_ip,
        serve=lambda *inputs: serve(arguments.layout, *inputs),
    )
