# SPDX-License-Identifier: Apache-2.0
"""Exercise a signed filing, confirmed BReg read and the native Adapter inspection route.

Set FLOW_PG_BIN. Run python3 -B adapter_booking.py --flow-bin-dir FLOW_BIN
--bin-dir OWNER_BIN --adapter-bin-dir ADAPTER_BIN on disposable products only.
"""

import argparse
from base64 import b64encode
from contextlib import contextmanager, ExitStack
from hashlib import sha256
import hmac
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import tempfile
from threading import Thread
import time
from uuid import uuid4

import direct_booking as direct
from receiver import unique_fields, wait_for

FLOW = Path(__file__).resolve().parents[1]
ROUTE = FLOW.parent / "adapter/fixtures/inspection"
AUDIENCE = "registry-adapter-test"
DISCOVERY = "/.well-known/registry-adapter/effective-contract"
WORKER = "licensing-worker"


def digest(data):
    return "sha256:" + sha256(data).hexdigest()


def report(binary, *args):
    data = json.loads(subprocess.check_output([binary, *args, "--format", "json"], timeout=60))
    assert data["ok"]
    return data


def project(root, flow, bregctl, register):
    """Version the reviewed mapping and export it against the actual owner."""
    source = shutil.copytree(Path(__file__).with_suffix(""), root / "authored")
    mapping = json.loads((FLOW / "mappings/enquiry/breg.json").read_text())
    version = mapping.pop("capabilityVersion")
    assert version == 2
    mapping["apiVersion"] = "id.registrystack.org/formats/flow/mapping/v1alpha2"
    path, native = root / "mapping.json", root / "breg.json"
    path.write_text(json.dumps(mapping))
    native.write_text(json.dumps(report(bregctl, "explain", "model", register)))
    export = source / "contracts/providers/breg.licensing.json"
    exported = report(flow, "export", path, "--owner-report", native, "--output", export)
    assert exported["digest"] == digest(export.read_bytes())
    return source


class Office(direct.Partner):
    """The Adapter pack supplies the key in both header and body, and hex in paths."""
    fault = None

    def send(self, key, fingerprint, application):
        if self.fault == "taken":
            self.fault = None
            return 409, dict(requestKey=key, code="slot_taken")
        result = super().send(key, fingerprint, application)
        if result[0] == 409 and self.record(key):
            return 409, dict(requestKey=key, code="duplicate_key")
        return result

    def receive(self, method, path, keys, raw):
        body = json.loads(raw, object_pairs_hook=unique_fields) if raw else None
        if method == "POST":
            if not isinstance(body, dict) or keys != [body.get("requestKey")]:
                raise ValueError("Missing or changed idempotency key")
        elif method != "GET" or keys or raw:
            raise ValueError("Unexpected lookup request")
        if path == "/visits":
            if method != "POST" or set(body) != {"applicationRef", "requestKey"}:
                raise ValueError("Unapproved disclosure")
            application = body["applicationRef"]
            if self.fault in ("miss", "lost", "before", "after"):
                self.drop.add(application)
                if self.fault == "miss":
                    self.miss.add(application)
                if self.fault == "before":
                    self.defer.add(application)
                self.fault = None
            result = self.exchange(method, path, dict(application=application, requestKey=keys[0]), digest(raw))
        else:
            match = re.fullmatch(r"/visits/by-request/([0-9a-f]{64})(/settle)?", path)
            if not match:
                raise ValueError("Unknown route")
            key = "sha256:" + match[1]
            result = self.exchange(method, path.replace(match[1], key), body)
        if not result:
            return None
        status, response = result
        if status == 404:
            return status, response
        fingerprint = self.events[response["requestKey"]][-1][1]
        return status, dict(response, requestDigest=fingerprint)


@contextmanager
def partner(office, username, password):
    """Match the inspection pack's Basic test endpoint on development loopback only."""
    basic = "Basic " + b64encode(f"{username}:{password}".encode()).decode()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            self.connection.settimeout(4)
            auth = self.headers.get_all("Authorization", [])
            if len(auth) != 1 or not hmac.compare_digest(auth[0], basic):
                office.rejected += 1
                return self.send_error(403)
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if not 0 <= length <= 8192 or "Transfer-Encoding" in self.headers:
                    raise ValueError("Invalid request length")
                keys = self.headers.get_all("Idempotency-Key", [])
                result = office.receive(self.command, self.path, keys, self.rfile.read(length))
            except (TypeError, ValueError):
                office.rejected += 1
                return self.send_error(400)
            if result is None:
                office.handed.set()
                if not office.release.wait(15):
                    office.rejected += 1
                self.close_connection = True
                return None
            status, data = result
            payload = json.dumps(data).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return None

        do_GET = do_POST

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = Thread(target=server.serve_forever)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}"
        finally:
            office.release.set()
            server.shutdown()
            thread.join()


def deployment(args, root, stack, office):
    """Use the ordinary Adapter facade, its PostgreSQL custody and its reviewed inspection pack."""
    import jwt
    from cryptography.hazmat.primitives.asymmetric import ec
    from projects import write
    from services import database, PLATFORM

    root.mkdir(mode=0o700)
    db = stack.enter_context(database(root, args.postgres_bin_dir))
    env = {k: os.environ[k] for k in ("PATH", "HOME", "LD_LIBRARY_PATH", "TMPDIR") if k in os.environ}
    signer = ec.generate_private_key(ec.SECP256R1())
    public = json.loads(jwt.algorithms.ECAlgorithm.to_jwk(signer.public_key()))
    public.update(kid="inspections", use="sig", alg="ES256")
    env.update(DB_URL=db["RSTACK_DEV_DATABASE_URL"], DB_CA=Path(db["RSTACK_DEV_DATABASE_CA"]).read_text(),
               JWKS=json.dumps(dict(keys=[public])), AUDIT_KEY=secrets.token_hex(32),
               PARTNER_USER="inspection-service", PARTNER_PASSWORD=secrets.token_urlsafe(32))
    issuer = "https://issuer.inspection.example.test"
    now = int(time.time())
    token = jwt.encode(dict(iss=issuer, aud=AUDIENCE, client_id=WORKER, sub=WORKER, scope="inspection.book",
                            iat=now, nbf=now, exp=now+900, jti=str(uuid4())), signer, algorithm="ES256",
                       headers={"typ": "at+jwt", "kid": "inspections"})
    upstream = stack.enter_context(partner(office, env["PARTNER_USER"], env["PARTNER_PASSWORD"]))
    credential = dict(type="basic", usernameRef="secret:env/PARTNER_USER", passwordRef="secret:env/PARTNER_PASSWORD")
    runtime = root / "runtime.yaml"
    address = f"127.0.0.1:{PLATFORM['port']()}"
    audit = root / "audit"
    audit.mkdir(mode=0o700)
    primary = dict(issuer=issuer, audience=AUDIENCE, allowedClients=[WORKER],
                   jwksSource=dict(type="static", documentRef="secret:env/JWKS"))
    write(runtime, dict(apiVersion="id.registrystack.org/formats/adapter/runtime/v1alpha1",
          kind="AdapterRuntimeConfig", id="inspection-test",
          listener=dict(bind=address, tlsTermination="loopback-plaintext"),
          endpoints=[dict(endpoint="partner", baseUrl=upstream, credential=credential)],
          database=dict(runtimeUrlRef="secret:env/DB_URL", migrationUrlRef="secret:env/DB_URL",
                        transport="verified-tls", caBundleRef="secret:env/DB_CA"),
          oidc=dict(issuers=dict(primary=primary)), allowedPrivateCidrs=["192.168.0.1/32"],
          audit=dict(hashKeyRef="secret:env/AUDIT_KEY", path=str(audit / "audit.jsonl"), retentionDays=90),
          idempotency=dict(responseRetentionSeconds=86400)))
    command = [args.adapter_bin_dir / "adapter", "serve", "--posture", "development",
               "--runtime-config", runtime, "--project", ROUTE]
    return command, env, "http://" + address, token


@contextmanager
def facade(command, env, origin, token):
    from services import exchange

    with subprocess.Popen(command, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as process:
        def ready():
            if process.poll() is not None:
                raise RuntimeError("Adapter exited before discovery")
            try:
                return exchange(origin, "/ready")[0] == 200
            except OSError:
                return False

        try:
            wait_for(ready, 60)
            headers = {"Authorization": "Bearer " + token}
            _, public, gateway = exchange(origin, DISCOVERY, headers)
            assert "x-registry-adapter-native-binding" not in gateway
            headers["x-registry-adapter-native-profile"] = "inspector"
            _, manifest, grant = exchange(origin, DISCOVERY, headers)
            assert manifest["digest"] == public["digest"]
            assert grant["x-registry-adapter-retention-seconds"] == "86400"
            pins = dict(contractDigest=manifest["digest"], guaranteeSeconds=86400,
                        nativeBindingDigest=grant["x-registry-adapter-native-binding"])
            assert direct.DIGEST.fullmatch(pins["nativeBindingDigest"])
            print("Adapter verified native grant", pins, flush=True)
            yield pins
            assert process.poll() is None
        finally:
            if process.poll() is None:
                process.terminate()
            try:
                process.wait(timeout=30)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
                raise


def install(args, root, stack, endpoint, token, pins):
    import hosted
    import issuance_runs
    import licensing
    import register_runs
    import upgrade
    from projects import read, write

    address, origin, env = issuance_runs.host_environment(args, root, stack)
    env.update(hosted.operator(recovery=True))
    owners = stack.enter_context(hosted.launch("enquiry", args.bin_dir, args.postgres_bin_dir, hook_origin=origin))
    flow, bregctl = args.flow_bin_dir / "flow", args.bin_dir / "bregctl"
    source = project(root, flow, bregctl, owners.source / "breg")
    tested = report(flow, "test", source)
    assert tested["simulation"]["passed"] == 2 and tested["simulation"]["liveCalls"] == 0
    package = upgrade.build(flow, source, root / "package", env)
    assert tested["digest"] == package == report(flow, "review", source)["review"]["digest"]

    # Reuse the licensing read selection only. No Casework or register-write credential enters Flow.
    dev = read(owners.source / "dev.yaml")
    registry = owners.source / "breg"
    meta = dict(id="licensing", revision=report(bregctl, "check", registry)["registryRevision"],
                actions=report(bregctl, "explain", "actions", registry)["explanation"]["actions"])
    policy = licensing.policies(owners.source, owners.bin_dir)["licence_renewal"]
    lookup, _ = register_runs.variants(meta, dev["issuer"], policy["digest"])
    trigger, hook = licensing.hook_binding("enquiry", owners)
    env.update(EVENT_KEY=(owners.source / "fixture/submissions-key").read_text(),
               READ_TOKEN=owners.token("read-worker")["Authorization"].split(" ", 1)[1],
               ADAPTER_TOKEN=token)

    def provider(name, ref, destination, audience, **operations):
        raw = (source / "contracts/providers" / (name + ".json")).read_bytes()
        env[ref] = raw.decode()
        return dict(provider=name, contractRef="secret:env/" + ref, expectedDigest=digest(raw),
                    endpoint=destination, audience=audience, operations=operations)

    read_grant = dict(hosted.grant("licensing_read", WORKER, "READ_TOKEN"), variants=[lookup])
    register = provider("breg.licensing", "REGISTER_EXPORT", owners.origins["breg"], dev["audiences"]["breg"],
                        read=read_grant)
    settings = dict(operationName="inspection.book", version="1")
    book = dict(hosted.grant("inspector", WORKER, "ADAPTER_TOKEN"), variants=[dict(settings=settings, adapter=pins)])
    inspection = provider("adapter.inspection", "INSPECTION_EXPORT", endpoint, AUDIENCE, book=book)
    config = dict(apiVersion="id.registrystack.org/formats/flow/installation/v1alpha2",
                  kind="FlowInstallation", capabilityVersion=2, secretProviders=dict(environment={}),
                  providers=dict(register=register, inspection=inspection), hooks={trigger: hook})
    write(root / "installation.yaml", config)
    roles = {"flow-operator": hosted.role(flow=["inspect"]),
             WORKER: hosted.role(breg=["licensing_read"], adapter=["inspector"])}
    host = issuance_runs.create_host(args, root, env, address, origin, hook, roles, package)
    host, plan = direct.activate(host, root, package, ["register.read", "inspection.book"])
    step = plan["processes"][trigger]["steps"]["reserve"]
    assert step["settings"] == settings and step["profile"] == "inspector" and step["serviceRole"] == WORKER
    assert step["providerDigest"] == inspection["expectedDigest"] and plan["eventTriggers"] == [trigger]
    return host, plan, owners


def verify(host, ledger, office, admission, outcome, statuses, attempts=1):
    final = direct.terminal_run(host, admission, outcome, statuses)
    assert host.output(final) == {}
    booking, read = ledger.execute(
        "SELECT kind,operation_key,attempts,request->'call',request #> '{protected,prepared}',disposition,output,evidence "
        "FROM registry_flow.flow_effects WHERE run_id=%s ORDER BY kind", (admission["run"],)).fetchall()
    assert read[0] == "read" and read[2] == 1 and read[3]["operation"] == "register.read"
    assert read[5] == "committed" and read[7] and read[6]["status"] == "current"
    application = read[6]["licence"]
    assert read[3]["values"] == dict(recordId=application, revision=2)
    kind, key, count, call, prepared, disposition, output, evidence = booking
    assert kind == "other" and key != read[1] and count == attempts
    assert call == dict(step="reserve", operation="inspection.book", operationName="inspection.book",
                        version="1", values=dict(applicationRef=application))
    body = json.dumps(dict(applicationRef=application, requestKey=key), separators=(",", ":")).encode()
    fingerprint = digest(body)
    assert prepared["key"] == key and prepared["digest"] == fingerprint and direct.DIGEST.fullmatch(prepared["binding"])
    assert office.events[key] == [(action, fingerprint, status) for action, status in statuses], office.events[key]
    if statuses[-1] == ("settle", 410):
        assert disposition == "prevented" and output == {}
        assert evidence == dict(key=key, digest=fingerprint, prevented=True)
        assert final["occurrences"]["byDisposition"] == {"committed": 1, "prevented": 1}
        assert office.deferred[key] == (key, fingerprint, application)
        assert Office(office.path).receive("POST", "/visits", [key], body) == (
            410, dict(requestKey=key, requestDigest=fingerprint, code="key_retired"))
        assert office.record(key) is None
    else:
        assert disposition == "committed" and final["occurrences"]["byDisposition"] == {"committed": 2}
        if outcome == "unavailable":
            assert office.record(key) is None and output == {"status": "unavailable"}
        else:
            assert office.record(key) == (fingerprint, application, output["bookingId"])
            assert output["status"] == "booked"
        proof = json.dumps([key, fingerprint, output], separators=(",", ":"), sort_keys=True).encode()
        assert evidence == dict(key=key, digest=fingerprint, receiptDigest=digest(proof))
    print(outcome, key, "attempts", count, "partner", statuses, disposition, final["receipt"], flush=True)
    return final["receipt"]


def exercise(args):
    import hosted
    import register_runs
    import upgrade

    if not __debug__:
        raise RuntimeError("Enable assertions for the acceptance checks")
    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="flow-adapter-")))
        office = Office(root / "partner.sqlite")
        adapter = deployment(args, root / "adapter", stack, office)
        with facade(*adapter) as pins:
            host, plan, owners = install(args, root, stack, adapter[2], adapter[3], pins)
            ledger = direct.observer(root, host, stack)

            def submit(index, fault=None):
                office.fault = fault
                record = register_runs.file_renewal(owners, f"L-{200+index}", "retail", "2028-01-31")
                _, reference, revision = hosted.committed_record(owners, host.hook["eventType"], index)
                assert revision == 2
                admission = host.admitted(reference)
                assert register_runs.inspect_licence(owners, record)["recordId"] == record
                return admission

            with upgrade.worker(host, plan):
                first = submit(0)
                receipt = verify(host, ledger, office, first, "booked", [("send", 201)])
                if not args.booked_only:
                    verify(host, ledger, office, submit(1, "taken"), "unavailable", [("send", 409)])
                    missed = submit(2, "miss")
                    key, prepared = direct.unknown(ledger, missed)
        if not args.booked_only:
            assert office.events[key] == [("send", prepared["digest"], None)]
            assert Office(office.path).record(key)[0] == prepared["digest"]
            print("Unknown at shutdown of Flow and Adapter, source committed", key, flush=True)
        with facade(*adapter) as recovered:
            assert recovered == pins
            with upgrade.worker(host, plan):
                assert host.status(first)["receipt"] == receipt
                if not args.booked_only:
                    # Adapter's custody replays the original 502. A second Flow dispatch
                    # must not produce a second partner send, even after both restarts.
                    verify(host, ledger, office, missed, "booked",
                           [("send", None), ("lookup", 404), ("lookup", 200)], attempts=2)
                    verify(host, ledger, office, submit(3, "lost"), "booked", [("send", None), ("lookup", 200)])
                    for index, fault, status in [(4, "before", 410), (5, "after", 200)]:
                        admission = direct.withdraw_at_handoff(host, office, lambda: submit(index, fault))
                        verify(host, ledger, office, admission, "withdrawn", [("send", None), ("settle", status)])
                hosted.check_delivery(owners)
        if args.booked_only:
            direct.check_counts(office, 1, [1, 0, 0], (1, 0))
        else:
            direct.check_counts(office, 6, [6, 3, 2], (4, 1))


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("bin-dir", "flow-bin-dir", "adapter-bin-dir"):
        parser.add_argument("--" + name, type=lambda s: Path(s).resolve(), required=True)
    parser.add_argument("--postgres-bin-dir", type=Path, default=os.getenv("FLOW_PG_BIN"))
    parser.add_argument("--booked-only", action="store_true", help="run one booking and restart only")
    options = parser.parse_args()
    if not options.postgres_bin_dir:
        parser.error("set FLOW_PG_BIN or --postgres-bin-dir")
    exercise(options)
