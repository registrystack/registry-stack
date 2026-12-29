# SPDX-License-Identifier: Apache-2.0
"""Launch only disposable loopback services owned by this test invocation."""

import hmac
import http.client
import json
import os
import re
import runpy
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, quote, unquote, urlencode, urlsplit
from contextlib import contextmanager, ExitStack
from pathlib import Path

STACK = Path(__file__).resolve().parents[3]
PLATFORM = runpy.run_path(str(STACK / "products/platform/scripts/test-rstack-dev.py"))


@contextmanager
def database(root, pg, *, test_clock=None):
    """Reuse the platform's fresh CA, loopback-only cluster and random credentials."""
    cluster, ca, url, _ = PLATFORM["prepare_postgres"](root, pg)
    ctl = (pg / "pg_ctl", "-D", cluster, "-w")
    try:
        clock_env = None
        if test_clock:
            # Apply a test clock only to the new local PostgreSQL process.
            # Never change the system clock or pass this environment to products.
            library, stamp = test_clock
            stamp.write_text("+0\n")
            clock_env = dict(os.environ, LD_PRELOAD=str(library.resolve(strict=True)),
                             FAKETIME_TIMESTAMP_FILE=str(stamp), FAKETIME_NO_CACHE="1",
                             FAKETIME_DONT_FAKE_MONOTONIC="1", FAKETIME_DONT_FAKE_STAT="1")
        PLATFORM["checked"](*ctl, "-l", root / "postgres.log", "start", env=clock_env)
        yield {"RSTACK_DEV_DATABASE_URL": url, "RSTACK_DEV_DATABASE_CA": str(ca)}
    finally:
        if (cluster / "postmaster.pid").exists():
            PLATFORM["checked"](*ctl, "-m", "fast", "stop")


def loopback(origin):
    address = urlsplit(origin)
    if (address.scheme != "http" or address.hostname != "127.0.0.1" or not address.port
            or address.username or address.password or address.fragment):
        raise ValueError("expected a disposable loopback HTTP listener")
    return address


def request_target(target):
    """Build an origin-form target for the fixture's separately selected loopback listener."""
    route, separator, query = target.partition("?")
    if not route.startswith("/") or "#" in target or any(ord(char) < 32 for char in target):
        raise ValueError("unexpected path")
    segments = [] if route == "/" else route[1:].split("/")
    encoded = []
    for segment in segments:
        part = unquote(segment, errors="strict")
        if part in ("", ".", "..") or "/" in part or "\\" in part:
            raise ValueError("unexpected path segment")
        # A colon is part of the batch route, e.g. /v1/records/slots:get.
        encoded.append(quote(part, safe=":"))
    local = "/" + "/".join(encoded)
    if separator:
        pairs = parse_qsl(query, keep_blank_values=True, strict_parsing=True, errors="strict")
        local += "?" + urlencode(pairs)
    return local


def owner_route(target):
    """Relays match and forward the same local owner route, including the query."""
    try:
        local = request_target(target)
    except ValueError:
        return None
    return urlsplit(local) if local.startswith("/v1/") else None


def exchange(origin, path, headers=None, method="GET", body=None, expected=(200,)):
    """HTTP test probe. Never redirect a credential or include a body in a failure."""
    address = loopback(origin)
    target = request_target(path)
    conn = http.client.HTTPConnection(address.hostname, address.port, timeout=30)
    headers = dict(headers or {})
    if body is not None and not isinstance(body, bytes):
        body = json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode()
        headers["Content-Type"] = "application/json"
    try:
        conn.request(method, target, body=body, headers=headers)
        response = conn.getresponse()
        data = response.read(4 * 1024 * 1024 + 1)
        if len(data) > 4 * 1024 * 1024:
            raise ValueError("response too large")
        if data and "json" in response.headers.get_content_type():
            data = json.loads(data)
        if response.status not in expected:
            code = data.get("code") if isinstance(data, dict) else None
            safe = code if isinstance(code, str) and re.fullmatch(r"[a-z.-]{1,80}", code) else ""
            raise AssertionError(f"expected {expected}, got HTTP {response.status} {safe}")
        return response.status, data, response.headers
    finally:
        conn.close()


class Owners:
    def __init__(self, source, bin_dir, env):
        self.source, self.bin_dir, self.env = source, bin_dir, env
        self.report = self.dev("start", ".", "--ttl", "30m", "--no-watch")
        self.origins = self.report["products"]
        self.run = self.report["run_id"]
        self.roles = {}
        for origin in self.origins.values():
            loopback(origin)
        if any(s["result"] != "passed" for s in self.report["scenarios"]):
            raise RuntimeError("an owner startup journey failed")

    def dev(self, *args):
        try:
            return PLATFORM["dev"](self.bin_dir, self.env, self.source, *args)
        except (RuntimeError, AssertionError) as error:
            codes = re.findall(r"'code': '([a-z0-9._-]{1,90})'", str(error))
            raise RuntimeError(f"rstack dev {args[0]} failed {codes}") from None

    def token(self, person, product=None):
        if person in self.roles:  # A separately provisioned single-product identity.
            return self.roles[person]
        key = person, product
        if key not in self.roles:
            items = self.dev("token", self.run, "--as", person)["credentials"]
            [item] = [c for c in items if product is None or c["product"] == product]
            path = Path(item["header_file"])
            if path.stat().st_mode & 0o077:
                raise RuntimeError("expected a private credential file")
            self.roles[key] = dict(line.split(": ", 1) for line in path.read_text().splitlines())
        return self.roles[key]

    def request(self, product, path, person=None, *, key=None, revision=None, headers=None, **options):
        request = dict(self.token(person, product)) if person else {}
        request.update(headers or {})
        if key:
            request["Idempotency-Key"] = key
        if revision is not None:
            request["If-Match"] = f'"{revision}"'
        return exchange(self.origins[product], path, request, **options)


SIGNATURE = runpy.run_path(
    str(STACK / "products/breg/examples/webhook-receiver/sign_delivery.py")
)["webhook_signature"]


def verify_hook(key, headers, body):
    fields = ("webhook-id", "webhook-timestamp", "webhook-signature")
    if any(len(headers.get_all(name, [])) != 1 for name in fields):
        return False
    event_id, timestamp, signature = (headers[name] for name in fields)
    if not (re.fullmatch(r"[a-zA-Z0-9-]{1,100}", event_id)
            and re.fullmatch(r"[0-9]{1,12}", timestamp) and signature.isascii()):
        return False
    if abs(time.time() - int(timestamp)) > 300:
        return False
    return hmac.compare_digest(SIGNATURE([key], event_id, int(timestamp), body), signature)


class Capture(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        size = int(self.headers.get("Content-Length", "0"))
        if not 0 < size <= 1024 * 1024:
            self.send_error(400)
            return
        raw = self.rfile.read(size)
        binding = self.server.binding
        if (not binding or binding[0] != self.path
                or not verify_hook(binding[1], self.headers, raw)):
            self.send_error(401)
            return
        self.server.events.append((self.path, raw, self.headers))
        # Deliberately lose the first acknowledgement after recording the bytes.
        if len(self.server.events) > 1:
            self.send_response(204)
            self.end_headers()


@contextmanager
def launch(variant, bin_dir, pg, *, hook_origin=None, test_clock=None, candidate=None):
    from projects import project, read, write

    if not __debug__:
        raise RuntimeError("tests require Python assertions")
    bin_dir, pg = bin_dir.resolve(), pg.resolve()
    with tempfile.TemporaryDirectory(prefix="owners-") as private:
        root = Path(private)
        state = root / "runs"
        env = {k: v for k, v in os.environ.items()
               if not k.startswith(("RSTACK_", "PG", "REGISTRY_STACK_"))}
        env["RSTACK_DEV_STATE_DIR"] = str(state)
        env["RSTACK_DEV_NOTIFICATIONS_MOCK_LATENCY_MS"] = "1500"
        for name in ("breg", "bregctl", "casework", "caseworkctl", "documents", "documentsctl",
                     "notifications", "notificationsctl", "document-generation"):
            env[f"RSTACK_{name.upper().replace('-', '_')}_BIN"] = str(
                bin_dir / ("registry-document-generation" if name == "document-generation" else name))
        with ExitStack() as resources:
            events = []
            if hook_origin is None:
                listener = resources.enter_context(ThreadingHTTPServer(("127.0.0.1", 0), Capture))
                listener.events = events
                hook_origin = f"http://127.0.0.1:{listener.server_port}"
                source = project(root, variant, hook_origin, bin_dir)
                listener.binding = None
                dev = read(source / "dev.yaml")
                hooks = dev.get("externalBreg", {}).get("hooks", {})
                if hooks:
                    [(name, config)] = hooks.items()
                    # Capture acknowledges BReg itself. Replays use the separate
                    # receipt API, including when exercising the previous host.
                    assert config["path"].endswith("/hooks")
                    config["path"] = config["path"].removesuffix("/hooks") + "/events"
                    write(source / "dev.yaml", dev)
                    key = (source / "fixture" / (name + "-key")).read_bytes()
                    listener.binding = config["path"], key
                thread = threading.Thread(target=listener.serve_forever, daemon=True)
                thread.start()
                resources.callback(thread.join, timeout=5)
                resources.callback(listener.shutdown)
            else:
                loopback(hook_origin)
                source = project(root, variant, hook_origin, bin_dir)
            if candidate is not None:
                from licensing import stage_definitions
                stage_definitions(candidate / "owners", source)
                if variant == "renewal":
                    # A filer who also works at the office must still be excluded
                    # from deciding this filing. Only the test roster changes.
                    people = read(source / "dev.yaml")
                    people["people"]["clerk"]["roles"].append("staff")
                    write(source / "dev.yaml", people)
            group = None
            if variant == "grouped":
                import group_runs
                group = resources.enter_context(group_runs.authority(root, source))
            custody = None
            if variant == "renewal-files":
                import signed_runs
                custody = resources.enter_context(signed_runs.launch(root, source, bin_dir, pg))
            env.update(resources.enter_context(database(root, pg, test_clock=test_clock)))
            try:
                owners = Owners(source, bin_dir, env)
                owners.events = events
                if custody:
                    origin, staff = custody
                    owners.origins["casework"] = origin
                    owners.roles.update(staff)
                if group:
                    with group_runs.office_service(owners, group):
                        yield owners
                else:
                    yield owners
            finally:
                for run in PLATFORM["live_runs"](state):
                    PLATFORM["dev"](bin_dir, env, source, "stop", run.name)
                PLATFORM["nothing_left_behind"](state)
