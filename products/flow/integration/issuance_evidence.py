# SPDX-License-Identifier: Apache-2.0
"""Count real owner calls without retaining bearer tokens, message bodies or PDFs."""
import json
import threading
from collections import Counter
from datetime import datetime
from http.server import ThreadingHTTPServer
from urllib.parse import parse_qs

from admission import check_admission, check_single_run
from delivery_loss import DOCUMENTS, MESSAGING, Evidence, transport
from issuance_owners import PROJECTION
from receiver import wait_for
from services import Capture, exchange

REGISTER = {
    ("GET", r"/v1/registry"): "metadata-read",
    ("GET", r"/v1/records/licences/[a-f0-9-]+"): "record-read",
    ("GET", r"/v1/records/licences/[a-f0-9-]+/revisions/[0-9]+"): "issued-read",
    ("POST", r"/v1/actions/renew_licence/target-conditions"): "conditions-read",
    ("POST", r"/v1/actions/renew_licence"): "commit",
}
RENDER = {
    ("GET", r"/v1/document-types"): "template-read",
    ("POST", r"/v1/render/letter"): "letter",
    ("POST", r"/v1/render/licence-pdf"): "licence",
}


def replay_listener(stack):
    """Reuse the signed-event test receiver. Its first acknowledgement is lost."""
    listener = stack.enter_context(ThreadingHTTPServer(("127.0.0.1", 0), Capture))
    listener.events = []
    listener.binding = None
    thread = threading.Thread(target=listener.serve_forever, daemon=True)
    thread.start()
    stack.callback(thread.join, timeout=5)
    stack.callback(listener.shutdown)
    return listener


def admit(service, host, event_id, reference):
    if not hasattr(service, "events"):
        return host.admitted(reference)
    wait_for(lambda: len(service.events) > 1, 90)
    for _, raw, _ in service.events:
        event = json.loads(raw)
        assert event["id"] == event_id and event["source"] == host.hook["source"]
        assert event["subject"]["recordReference"] == reference
    return check_admission(service, host.origin, host.headers, host.hook["objectType"])


def replay(service, host, reference, admission):
    """Replay the same genuine event across a host restart, without changing its signature."""
    path, body, original = service.events[0]
    headers = {key: original[key] for key in ("Content-Type", "webhook-id",
                                              "webhook-timestamp", "webhook-signature")}
    receipt = exchange(host.origin, path, headers=headers, method="POST", body=body, expected=(202,))[1]
    assert receipt == admission
    check_single_run(admission, host.status(admission), host.lookup(reference))
    print("Signed replay preserved one admission through restart", flush=True)


class Observations(Evidence):
    def __init__(self, stack, config, loss):
        super().__init__()
        self.loss = loss
        self.effects = []
        self.projections = []
        self.projected_at = None
        self.renders = []
        self.grants = []
        self.recovered = []
        self.access = []
        self.checked_at_send = []
        stack.callback(self.summary)
        for alias, routes in (("register", REGISTER), ("press", RENDER),
                              ("custody", DOCUMENTS), ("outbox", MESSAGING)):
            provider = config["providers"][alias]
            provider["endpoint"] = stack.enter_context(transport(provider["endpoint"], routes, self))

    @staticmethod
    def classify(tag, body):
        # BReg serves receipt observations on the same action endpoint.
        # Only the exact one-field envelope qualifies as a lookup.
        if tag == "commit":
            for prefix in (b'{"observeReceipt":', b'{"lookupReceipt":'):
                if body.startswith(prefix) and body.endswith(b"}"):
                    original = body[len(prefix):-1]
                    try:
                        if isinstance(json.loads(original), dict):
                            return "commit-read", original
                    except ValueError:
                        pass
        return tag, body

    def summary(self):
        counts = Counter((tag, status) for tag, _, _, status in self.events)
        print("Owner HTTP responses", dict(counts), flush=True)

    def drop_reply(self, tag, status, path, request, reply):
        if not 200 <= status < 300:
            return False
        if tag == "commit":
            record = json.loads(reply)["results"]["licence"]
            self.effects.append((record["recordId"], record["revision"]))
        elif tag == "issued-read":
            item = json.loads(reply)["data"]
            clock = item["domainData"].get("issuedAt")
            self.projected_at = datetime.fromisoformat(clock) if clock else None
            print("Issued projection", sorted(item["domainData"]),
                  "has timestamp", bool(clock), "UTC offset", self.projected_at.utcoffset()
                  if self.projected_at else None, flush=True)
            args = parse_qs(path.query)
            self.projections.append((item["recordId"], int(item["revisionId"]),
                                     args.get("accessProfile"), set(item["domainData"])))
        elif tag in ("letter", "licence"):
            data = json.loads(request)
            self.renders.append((tag, datetime.fromisoformat(data["issuedAt"]), json.loads(reply)["pdfDigest"],
                                 set(data["data"])))
        elif tag == "access-read":
            view, = json.loads(reply)["items"]
            assert view["state"] == "active"
            self.access.append((view["id"], view["documentId"], view["versionId"]))
        elif tag == "send":
            self.checked_at_send.append(self.access.copy())
        elif tag in ("grant", "grant-read"):
            receipt = json.loads(reply)
            if tag == "grant-read":
                assert receipt["status"] == "found"
                receipt = receipt["value"]
            entry = (receipt["id"], receipt["documentId"], receipt["versionId"])
            if tag == "grant-read":
                self.recovered.append(entry)
            else:
                self.grants.append(entry)
                return self.loss and len(self.grants) == 1
        return False

    def verify(self, record, issued_at, sent):
        counts = Counter(tag for tag, *_ in self.events)
        # Reducing repeated receipts to lookups cannot hide a new invocation.
        invoked, = [(key, body) for tag, key, body, _ in self.events if tag == "commit"]
        assert all((key, body) == invoked for tag, key, body, _ in self.events if tag == "commit-read")
        assert self.effects == [(record, 3)]
        assert self.projected_at == issued_at
        assert self.projections == [(record, 3, ["licensing_issued"], set(PROJECTION.values()))]
        assert [tag for tag, *_ in self.events if tag in (
            "commit", "issued-read", "letter", "licence", "reserve", "upload", "grant", "send"
        )] == ["commit", "issued-read", "letter", "licence", "reserve", "upload",
               "reserve", "upload", "grant", "grant"] + ["send"] * int(sent), counts
        for action in ("commit", "reserve", "upload", "grant", "send"):
            keys = [key for tag, key, _, status in self.events if tag == action and 200 <= status < 300]
            assert all(keys) and len(set(keys)) == counts[action]
        assert len(self.checked_at_send) == int(sent)
        if sent:
            before, = self.checked_at_send
            # One owner read confirms the release. Another rechecks the same
            # applicant grant and exact version before dispatch to Messaging.
            assert before[-2:] == [self.grants[1], self.grants[1]]
        assert len({sha for _, _, sha, _ in self.renders}) == 2
        fields = {"registrationNumber", "holder"}
        assert [(tag, when, data) for tag, when, _, data in self.renders] == [
            ("letter", issued_at, fields), ("licence", issued_at, fields | {"currentExpiry"})]
        if self.loss:
            matches = [(key, body) for tag, key, body, _ in self.events if tag == "grant"]
            reads = [(key, body) for tag, key, body, code in self.events if tag == "grant-read" and code == 200]
            assert reads and all(read == matches[0] for read in reads)
            assert all(entry == self.grants[0] for entry in self.recovered) and self.recovered
        print("Owner requests", dict(counts), flush=True)
