# SPDX-License-Identifier: Apache-2.0
"""What BReg answers, stores, removes and sends for one set of requests, and where two
releases differ.

`rehearse-upgrade.py` sends the same requests three times to each project of
products/breg/contracts/rebuild-requests.yaml:

- point A: the published release with its own package
- point B: this source with that package, untouched
- point C: this source with the rebuilt package, activated

Each point starts from the same database, so an accepted write runs at every
point. `compare` then names each difference by request, profile and member. It
never repeats a value, because an answer can hold a restricted field.

A difference is accepted only when `EXPECTED` names its place and the two
values have the form that entry allows. Everything else is reported, a member
that nobody knew before included.
"""

from __future__ import annotations

import collections
import contextlib
import copy
import dataclasses
import fnmatch
import hashlib
import json
import re
import threading
import time
import uuid
from collections.abc import Callable, Iterator
from datetime import UTC, date, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import quote, urlencode, urlsplit
from zoneinfo import ZoneInfo

POINTS = ("A", "B", "C")
OUTCOMES = ("allowed", "refused")
REQUEST_MEMBERS = {"id", "outcome", "send", "exercises", "withholds"}
SEND_MEMBERS = {
    # The call.
    "profile", "method", "path", "query", "headers", "body",
    # True where the call names no access profile and `profile` is the default one.
    "defaultProfile",
    # Runs `bregctl data export`, which reads `path` itself: the Record type and the fields.
    "export",
    # The caller, where it differs from what the access profile asks for.
    "claims", "principal", "client", "actorKind", "scopes", "purpose",
    # What the rehearsal does around the call.
    "seed", "ifMatch", "keep", "settled", "review",
}
SETTLE_SECONDS = 60
# The client of a profile that admits any.
CLIENT = "release-rehearsal"
PLACEHOLDER = re.compile(r"\{([a-z][a-z0-9-]*)\}")
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


class AnswersError(RuntimeError):
    """A request that could not be sent, or that had another outcome than its file states."""


# ---------------------------------------------------------------------------
# The requests.
# ---------------------------------------------------------------------------


def check_requests(document: dict[str, Any]) -> list[dict[str, Any]]:
    """The projects of the request file, after a check of its form."""
    failures = []
    for project in document["projects"]:
        name = project["id"]
        allowed = {request.get("id") for request in project["requests"] if request.get("outcome") == "allowed"}
        seen = set()
        for request in project["requests"]:
            label = f"{name} {request.get('id')}"
            send = request.get("send") or {}
            if request.get("id") in seen:
                failures.append(f"{label}: the id is used twice")
            seen.add(request.get("id"))
            if request.get("outcome") not in OUTCOMES:
                failures.append(f"{label}: the outcome must be allowed or refused")
            for member in ("profile", "method", "path"):
                if not send.get(member):
                    failures.append(f"{label}: send has no {member}")
            unknown = (set(request) - REQUEST_MEMBERS) | (set(send) - SEND_MEMBERS)
            if unknown:
                failures.append(f"{label}: unknown members {', '.join(sorted(unknown))}")
            if send.get("seed") and request.get("outcome") != "allowed":
                failures.append(f"{label}: a seed request must be allowed")
            for withheld in request.get("withholds", []):
                if withheld["shownBy"] not in allowed - {request.get("id")}:
                    failures.append(f"{label}: withholds {withheld['missing']}, and {withheld['shownBy']} "
                                    "is no other allowed request")
    if failures:
        raise AnswersError("; ".join(failures))
    return document["projects"]


def caller(profiles: dict[str, Any], send: dict[str, Any]) -> dict[str, Any]:
    """The caller of one request: what its access profile asks for, unless the request says otherwise."""
    profile = profiles[send["profile"]]
    scopes = profile.get("requiredScopes")
    purposes = profile.get("requiredPurposes")
    return {
        "principal": send.get("principal", f"synthetic-{send['profile']}"),
        "client": send.get("client", (profile.get("requesterClients") or [CLIENT])[0]),
        "actorKind": send.get("actorKind", profile.get("actorKind", "service")),
        "scopes": send.get("scopes", scopes if isinstance(scopes, list) else []),
        "purpose": send.get("purpose", purposes[0] if isinstance(purposes, list) else None),
        "claims": send.get("claims", {}),
    }


def clients(profiles: dict[str, Any], requests: list[dict[str, Any]]) -> list[str]:
    """Every client a request of this project can come from."""
    return sorted({caller(profiles, request["send"])["client"] for request in requests})


def resolve(value: Any, kept: dict[str, Any]) -> Any:
    """Put kept values into `{name}` places. A text that is only a place takes the value as it is."""
    if isinstance(value, dict):
        return {key: resolve(item, kept) for key, item in value.items()}
    if isinstance(value, list):
        return [resolve(item, kept) for item in value]
    if not isinstance(value, str):
        return value

    def named(name: str) -> Any:
        if name not in kept:
            raise AnswersError(f"no earlier request kept a value named {name}")
        return kept[name]

    whole = PLACEHOLDER.fullmatch(value)
    if whole:
        return named(whole[1])
    return PLACEHOLDER.sub(lambda match: str(named(match[1])), value)


def stands_in(document: Any, name: str) -> bool:
    """Whether `name` is the name of a member or a whole text, at any depth."""
    if isinstance(document, dict):
        return name in document or any(stands_in(value, name) for value in document.values())
    if isinstance(document, list):
        return any(stands_in(value, name) for value in document)
    return document == name


def withheld_problems(requests: list[dict[str, Any]], recorded: list[dict[str, Any]]) -> list[str]:
    """What stands in an answer or event of one point although its request withholds it."""
    answers = {request["id"]: answered for request, answered in zip(requests, recorded, strict=True)}

    def events(identifier: str) -> list[Any]:
        return [event["payload"] for event in answers[identifier].get("sent", [])]

    problems = []
    for request in requests:
        label = f"{request['id']} as {request['send']['profile']}"
        for withheld in request.get("withholds", []):
            missing, shown_by = withheld["missing"], withheld["shownBy"]
            in_event = withheld.get("in") == "event"
            looked_at = events(request["id"]) if in_event else [answers[request["id"]]["answer"]["body"]]
            if not looked_at:
                problems.append(f"{label}: withholds {missing} from an event and causes none")
            if stands_in(looked_at, missing):
                problems.append(f"{label}: {missing} stands in {'an event' if in_event else 'the answer'}")
            if not stands_in([answers[shown_by]["answer"]["body"], *events(shown_by)], missing):
                problems.append(f"{label}: {shown_by} does not show {missing}")
    return problems


def member(document: Any, pointer: str) -> Any:
    """The value at a JSON pointer."""
    for part in pointer.split("/")[1:]:
        try:
            document = document[int(part)] if isinstance(document, list) else document[part]
        except (KeyError, IndexError, ValueError, TypeError) as exc:
            raise AnswersError(f"the answer has no member {pointer}") from exc
    return document


@dataclasses.dataclass(frozen=True)
class Day:
    """The date where a project is, and the date in UTC."""

    zone: str
    local: date
    utc: date

    @classmethod
    def at(cls, zone: str, moment: datetime) -> Day:
        return cls(zone, moment.astimezone(ZoneInfo(zone)).date(), moment.astimezone(UTC).date())

    def kept(self) -> dict[str, str]:
        """The dates that a request can name."""
        return {name: (self.local + timedelta(days=days)).isoformat()
                for name, days in (("yesterday", -1), ("today", 0), ("tomorrow", 1))}

    def report(self) -> dict[str, Any]:
        return {"timeZone": self.zone, "today": self.local.isoformat(), "differsFromUtc": self.local != self.utc}


def within_one_day(zone: str, ask: Callable[[Day], Any],
                   clock: Callable[[], datetime] = lambda: datetime.now(UTC)) -> tuple[Any, Day]:
    """Ask again if midnight passed meanwhile, there or in UTC. Every point must see the same dates."""
    while True:
        day = Day.at(zone, clock())
        answers = ask(day)
        if Day.at(zone, clock()) == day:
            return answers, day


# ---------------------------------------------------------------------------
# The two services BReg calls.
# ---------------------------------------------------------------------------


class Listener:
    """One loopback HTTP service that answers with JSON."""

    def __init__(self) -> None:
        listener = self
        self.lock = threading.Lock()

        class Handler(BaseHTTPRequestHandler):
            def answer(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length)
                status, body = listener.reply(
                    self.command, urlsplit(self.path).path,
                    {name.lower(): value for name, value in self.headers.items()}, raw)
                encoded = b"" if body is None else json.dumps(body).encode()
                self.send_response(status)
                if body is not None:
                    self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(encoded)))
                self.send_header("traceparent", "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01")
                self.end_headers()
                self.wfile.write(encoded)

            do_GET = do_POST = answer

            def log_message(self, *_args: Any) -> None:
                return

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.origin = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def reply(self, method: str, path: str, headers: dict[str, str], raw: bytes) -> tuple[int, Any]:
        raise NotImplementedError

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


class HookReceiver(Listener):
    """Keep every event BReg delivers, by its event ID."""

    # The time of the delivery and the signature over it.
    OMITTED_HEADERS = {"webhook-timestamp", "webhook-signature", "host", "content-length"}

    def __init__(self) -> None:
        self.events: dict[str, dict[str, Any]] = {}
        super().__init__()

    def reply(self, method: str, path: str, headers: dict[str, str], raw: bytes) -> tuple[int, Any]:
        with self.lock:
            self.events[headers["webhook-id"]] = {
                "path": path, "body": json.loads(raw),
                "headers": {name: value for name, value in headers.items()
                            if name not in self.OMITTED_HEADERS}}
        return 204, None

    def complete(self, captured: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Add what arrived to each captured event that BReg delivers."""
        deadline = time.monotonic() + SETTLE_SECONDS
        for event in captured:
            if not event.pop("delivered"):
                continue
            while event["event_id"] not in self.events:
                if time.monotonic() >= deadline:
                    raise AnswersError(f"the event {event['event_type']} was not delivered in {SETTLE_SECONDS} s")
                time.sleep(0.05)
            delivery = self.events[event["event_id"]]
            event["payload"] = delivery["body"]
            event["delivery"] = {name: delivery[name] for name in ("path", "headers")}
        return captured


class ReviewAuthority(Listener):
    """Accept review requests and answer them when the rehearsal says so."""

    PRODUCER = "release-rehearsal"

    def __init__(self) -> None:
        self.requests: dict[str, dict[str, Any]] = {}
        self.results: dict[str, dict[str, Any]] = {}
        super().__init__()

    def reply(self, method: str, path: str, headers: dict[str, str], raw: bytes) -> tuple[int, Any]:
        with self.lock:
            if method == "POST" and path == "/v1/review-requests":
                request = json.loads(raw)
                identity = json.dumps(
                    {"producer": self.PRODUCER, "sourceNamespace": request["subject"]["source"],
                     "request": request}, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
                accepted = {
                    "requestId": str(uuid.uuid5(uuid.NAMESPACE_URL, identity)), "subject": request["subject"],
                    "policy": {"version": "1", "digest": "sha256:" + "b" * 64, **request["policy"]},
                    "submissionDigest": "sha256:" + hashlib.sha256(identity.encode()).hexdigest()}
                self.requests[accepted["requestId"]] = accepted
                return 201, accepted
            if path == "/v1/review-results":
                return 200, {"items": []}
            found = re.fullmatch(r"/v1/review-requests/([0-9a-f-]+)/result", path)
            if method == "GET" and found and found[1] in self.requests:
                result = self.results.get(found[1])
                return (200, result) if result else (202, None)
            return 404, {}

    def decide(self, outcome: str) -> None:
        """Give every open review request the same result."""
        with self.lock:
            for identifier, accepted in self.requests.items():
                self.results.setdefault(identifier, {
                    **accepted, "resultId": str(uuid.uuid4()), "status": outcome, "outcome": outcome,
                    "completedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 1)),
                    "availableUntil": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 86400))})

    def saved(self) -> tuple[dict[str, Any], dict[str, Any]]:
        with self.lock:
            return copy.deepcopy((self.requests, self.results))

    def restore(self, saved: tuple[dict[str, Any], dict[str, Any]]) -> None:
        with self.lock:
            self.requests, self.results = copy.deepcopy(saved)


# ---------------------------------------------------------------------------
# Sending.
# ---------------------------------------------------------------------------


# Calls that write nothing take no Idempotency-Key.
UNKEYED_PATHS = re.compile(r":(lookup|get)$|/(target-conditions|availability)$")
# Headers of the transport. Content-Length repeats what the body shows.
OMITTED_HEADERS = {"date", "content-length", "connection", "transfer-encoding"}


class Conversation:
    """The requests of one project, sent to one program."""

    def __init__(self, origin: str, http: Callable[..., tuple[int, dict[str, str], Any]],
                 token: Callable[[dict[str, Any]], str], profiles: dict[str, Any],
                 database: Database, receiver: HookReceiver, authority: ReviewAuthority,
                 export: Callable[[dict[str, Any], str], tuple[int, dict[str, str], Any]]) -> None:
        self.origin = origin
        self.http = http
        self.token = token
        self.profiles = profiles
        self.database = database
        self.receiver = receiver
        self.authority = authority
        self.export = export
        self.kept: dict[str, Any] = {}
        # A client that repeats a write sends the same call again.
        self.first_calls: dict[str, dict[str, Any]] = {}

    def call(self, request: dict[str, Any]) -> dict[str, Any]:
        """The method, address, headers and body of one request, without its token."""
        send = request["send"]
        path = resolve(send["path"], self.kept)
        headers = dict(resolve(send.get("headers", {}), self.kept))
        if send["method"] != "GET" and not UNKEYED_PATHS.search(path):
            headers.setdefault("Idempotency-Key", request["id"])
        if "ifMatch" in send:
            status, answered, _ = self.http(
                "GET", self.address(send, resolve(send["ifMatch"], self.kept), {}),
                headers=self.authorization(send))
            if status != 200 or "etag" not in answered:
                raise AnswersError(f"the read for If-Match returned {status}")
            headers["If-Match"] = answered["etag"]
        return {"method": send["method"], "headers": headers, "body": resolve(send.get("body"), self.kept),
                "url": self.address(send, path, resolve(send.get("query", {}), self.kept))}

    def address(self, send: dict[str, Any], path: str, query: dict[str, str]) -> str:
        named = {} if send.get("defaultProfile") else {"accessProfile": send["profile"]}
        # BReg refuses a `?` with nothing behind it.
        asked = urlencode({**named, **query}, quote_via=quote)
        return f"{self.origin}{quote(path, safe='/:')}" + (f"?{asked}" if asked else "")

    def authorization(self, send: dict[str, Any]) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.token(caller(self.profiles, send))}"}

    def send(self, request: dict[str, Any]) -> dict[str, Any]:
        """Send one request and record what BReg answered, stored, removed and sent."""
        send = request["send"]
        label = f"{request['id']} as {send['profile']}"
        try:
            if "review" in send:
                self.authority.decide(send["review"])
            call = self.first_calls.get(request["id"]) or self.call(request)
            if send.get("seed"):
                self.first_calls[request["id"]] = call
            reads = call["method"] == "GET"
            if reads and "settled" in send:
                self.settle(send)
            content = {"content_type": "application/json-patch+json"} if call["method"] == "PATCH" else {}
            if "export" in send:
                status, headers, body = self.export(send, self.token(caller(self.profiles, send)))
            else:
                status, headers, body = self.http(
                    call["method"], call["url"], headers={**self.authorization(send), **call["headers"]},
                    body=call["body"], **content)
            code = body.get("code") if isinstance(body, dict) else None
            outcome = request.get("outcome")
            if outcome and (200 <= status < 300) != (outcome == "allowed"):
                raise AnswersError(f"expected {outcome}, got status {status}"
                                   + (f" {code}" if isinstance(code, str) else ""))
            if outcome == "refused" and not isinstance(code, str):
                raise AnswersError(f"the refusal with status {status} has no code")
            for name, pointer in send.get("keep", {}).items():
                self.kept[name] = member(body, pointer)
            if not reads and "settled" in send:
                self.settle(send)
            recorded = {"id": request["id"], "profile": send["profile"], "call": {
                name: call[name] for name in ("url", "body")}, "answer": {
                "status": status, "body": body,
                "headers": {name: value for name, value in headers.items() if name not in OMITTED_HEADERS}}}
            if not reads or "settled" in send:
                recorded["stored"], recorded["lost"], captured = self.database.changed()
                recorded["sent"] = self.receiver.complete(captured)
            return recorded
        except AnswersError as exc:
            raise AnswersError(f"{label}: {exc}") from exc

    def settle(self, send: dict[str, Any]) -> None:
        """Wait for work BReg does in the background: before a read, after a write."""
        settled = send["settled"]
        url = self.address(send, resolve(settled["path"], self.kept), {})
        deadline = time.monotonic() + SETTLE_SECONDS
        while True:
            status, _, body = self.http("GET", url, headers=self.authorization(send))
            reached = member(body, settled["member"]) if status == 200 else status
            if reached == settled["equals"]:
                return
            if time.monotonic() >= deadline:
                raise AnswersError(f"{settled['member']} did not become {settled['equals']} "
                                   f"in {SETTLE_SECONDS} s")
            time.sleep(0.25)


# ---------------------------------------------------------------------------
# What a write stores.
# ---------------------------------------------------------------------------


OUTBOX = "registry_internal.registry_outbox"
# Tables whose rows a background worker of BReg keeps writing: leases, attempts
# and the times of the next try. Their rows depend on when they are read. What
# those workers send is compared as it arrives.
WORKER_TABLES = {
    "registry_internal.registry_webhook_delivery_state",
    "registry_internal.registry_proposal_review_submissions",
    "registry_internal.registry_proposal_review_feed_checkpoints",
    "registry_internal.registry_proposal_application_jobs",
}


class Database:
    """What one database gained and lost since the last call: rows and captured events."""

    def __init__(self, sql: Callable[[str], str]) -> None:
        self.sql = sql
        keys = dict(line.split("|") for line in sql(
            "SELECT format('%I.%I', nspname, relname), (SELECT string_agg(quote_ident(attname), ', ' ORDER BY attnum) "
            "FROM pg_index JOIN pg_attribute ON attrelid = indrelid AND attnum = ANY (indkey) "
            "WHERE indrelid = c.oid AND indisprimary) FROM pg_class c JOIN pg_namespace n ON n.oid = relnamespace "
            "WHERE relkind IN ('r', 'p') AND nspname LIKE 'registry\\_%' ORDER BY 1;").splitlines())
        # Without a primary key, the whole row is its name.
        self.tables = {table: key or "t" for table, key in keys.items() if table not in WORKER_TABLES | {OUTBOX}}
        self.transaction, self.event = sql(
            f"SELECT pg_current_xact_id(), coalesce(max(outbox_id), 0) FROM {OUTBOX};").strip().split("|")
        # The name of every row, by table: its primary key.
        self.names = "SELECT json_object_agg(place, names) FROM (" + " UNION ALL ".join(
            f"SELECT '{table}' AS place, (SELECT coalesce(json_agg(json_build_array({key})::text), '[]') FROM {table} t) "
            "AS names" for table, key in self.tables.items()) + ") n"
        self.held = json.loads(sql(f"{self.names};"))

    def changed(self) -> tuple[dict[str, list[Any]], dict[str, list[str]], list[dict[str, Any]]]:
        """The rows written and the rows gone since the last call by table, and the events captured since then."""
        rows = " UNION ALL ".join(
            f"SELECT '{table}' AS place, to_jsonb(t) AS content FROM {table} t "
            f"WHERE t.xmin::text::bigint >= {self.transaction}" for table in self.tables)
        # BReg clears a payload once every delivery of the event is finished.
        events = (
            "SELECT to_jsonb(o) || jsonb_build_object('payload', convert_from(o.payload, 'UTF8')::jsonb, "
            "'delivered', EXISTS (SELECT FROM registry_internal.registry_webhook_deliveries d "
            f"WHERE d.event_id = o.event_id)) AS event FROM {OUTBOX} o WHERE o.outbox_id > {self.event} "
            "ORDER BY o.outbox_id")
        found = json.loads(self.sql(
            "SELECT json_build_object('transaction', pg_current_xact_id()::text, "
            f"'rows', (SELECT json_agg(json_build_array(place, content)) FROM ({rows}) r), 'held', ({self.names}), "
            f"'events', (SELECT json_agg(event) FROM ({events}) e));"))
        self.transaction = found["transaction"]
        stored: dict[str, list[Any]] = {}
        for place, content in found["rows"] or []:
            stored.setdefault(place, []).append({name: readable(value) for name, value in content.items()})
        for place in stored:
            stored[place].sort(key=order)
        captured = found["events"] or []
        if captured:
            self.event = captured[-1]["outbox_id"]
        lost, self.held = gone(self.held, found["held"]), found["held"]
        return stored, lost, captured


def gone(held: dict[str, list[str]], now: dict[str, list[str]]) -> dict[str, list[str]]:
    """The names of the rows that are in `held` and not in `now`, by table."""
    missing = {table: sorted(set(names) - set(now.get(table, []))) for table, names in held.items()}
    return {table: names for table, names in missing.items() if names}


TIME = re.compile(r"\d{4}-\d\d-\d\dT[0-9:.+]+")
VOLATILE = re.compile(rf"{UUID.pattern}|[0-9a-f]{{64,}}|{TIME.pattern}")


def order(row: dict[str, Any]) -> tuple[str, list[str]]:
    """One order of the rows at every point: by what they share, then by their times."""
    text = json.dumps(row, sort_keys=True)
    return VOLATILE.sub("", text), TIME.findall(text)


def readable(value: Any) -> Any:
    """The document BReg stored as bytes, or the value as it is."""
    if isinstance(value, str) and re.fullmatch(r"\\x([0-9a-f]{2})+", value):
        raw = bytes.fromhex(value[2:])
        with contextlib.suppress(ValueError):
            return json.loads(raw)
        # Stored response headers hold readable names and values between lengths.
        if b"application/" in raw:
            return raw.decode("latin-1")
    return value


# Roles are shared by the cluster. A password never enters the snapshot.
ROLE_SNAPSHOT = """
SELECT json_build_object(
  'attributes', (SELECT json_object_agg(rolname, json_build_object(
      'superuser', rolsuper, 'inherit', rolinherit, 'createrole', rolcreaterole,
      'createdb', rolcreatedb, 'login', rolcanlogin, 'replication', rolreplication,
      'bypassrls', rolbypassrls, 'connections', rolconnlimit, 'valid until', rolvaliduntil))
    FROM pg_roles WHERE rolname !~ '^pg_'),
  'settings', (SELECT coalesce(json_object_agg(
      coalesce(r.rolname, 'every role') || ' in ' || coalesce(d.datname, 'every database'), s.setconfig), '{}')
    FROM pg_db_role_setting s LEFT JOIN pg_roles r ON r.oid = s.setrole
    LEFT JOIN pg_database d ON d.oid = s.setdatabase),
  'memberships', (SELECT coalesce(json_object_agg(
      member.rolname || ' in ' || granted.rolname || ' by ' || grantor.rolname,
      json_build_object('admin', m.admin_option, 'inherit', m.inherit_option, 'set', m.set_option)), '{}')
    FROM pg_auth_members m JOIN pg_roles member ON member.oid = m.member
    JOIN pg_roles granted ON granted.oid = m.roleid JOIN pg_roles grantor ON grantor.oid = m.grantor
    WHERE member.rolname !~ '^pg_'),
  'database grants', (SELECT json_object_agg(d.datname, (
      SELECT json_agg(entry ORDER BY entry) FROM (
        SELECT coalesce(r.rolname, 'PUBLIC') || ' ' || a.privilege_type
          || CASE WHEN a.is_grantable THEN ' with grant option' ELSE '' END AS entry
        FROM aclexplode(coalesce(d.datacl, acldefault('d', d.datdba))) a
        LEFT JOIN pg_roles r ON r.oid = a.grantee) grants))
    FROM pg_database d WHERE d.datname = current_database()));
"""


def role_changes(before: dict[str, Any], after: dict[str, Any]) -> list[str]:
    """What `provision` changed in the roles and in their access to the database."""
    changes = []
    for part in sorted(before.keys() | after.keys()):
        old, new = before.get(part) or {}, after.get(part) or {}
        for name in sorted(old.keys() | new.keys()):
            if name not in new:
                changes.append(f"{part}: {name} is gone")
            elif name not in old:
                changes.append(f"{part}: {name} is new: {json.dumps(new[name], sort_keys=True)}")
            elif old[name] != new[name]:
                changes.append(f"{part}: {name} was {json.dumps(old[name], sort_keys=True)}, "
                               f"is {json.dumps(new[name], sort_keys=True)}")
    return changes


# ---------------------------------------------------------------------------
# Requests that follow from the package.
# ---------------------------------------------------------------------------


# The read routes of Proposals, which the route inventory of a package leaves out.
PROPOSAL_READS = ("", "/review-context", "/{proposal_id}", "/{proposal_id}/review-context",
                  "/{proposal_id}/review-status", "/{proposal_id}/submissions/1")
CALLER_MEMBERS = ("claims", "principal", "client", "actorKind", "scopes", "purpose")


def derived_requests(model: dict[str, Any], routes: list[dict[str, Any]], records: dict[str, list[str]],
                     proposals: list[str], requests: list[dict[str, Any]],
                     read: Callable[[dict[str, Any]], Any]) -> list[dict[str, Any]]:
    """Every read route for every access profile, whether the profile has it or not.

    They state no outcome. A profile without the route, or a Record outside its
    boundary, answers with a refusal, and that refusal is compared too. Each
    profile also sends one request without content to each other route.
    """
    callers: dict[str, dict[str, Any]] = {}
    for request in requests:
        if request["outcome"] == "allowed":
            callers.setdefault(request["send"]["profile"], {
                name: value for name, value in request["send"].items() if name in CALLER_MEMBERS})
    derived = []
    for profile, as_caller in sorted(callers.items()):
        def ask(name: str, path: str, method: str = "GET", **members: Any) -> dict[str, Any]:
            return {"id": f"derived {name}", "send": {
                **as_caller, "profile": profile, "method": method, "path": path, **members}}

        derived.append(ask("registry metadata", "/v1/registry"))
        if proposals:
            derived.extend(ask(f"proposals{path.replace('{proposal_id}', str(number))}",
                               "/v1/proposals" + path.replace("{proposal_id}", proposal))
                           for path in PROPOSAL_READS
                           for number, proposal in enumerate(proposals if "{" in path else proposals[:1], start=1))
        derived.extend(ask(f"{record_type} schema", f"/v1/schemas/{record_type}")
                       for record_type in sorted(model["recordTypes"]))
        for route in [*routes, *model.get("actionInventory", {}).get("routes", [])]:
            record_type = route.get("recordType")
            examples = [*records.get(record_type, []), str(uuid.UUID(int=0))]
            path = re.sub(r"\{[a-z_]+\}", "1", route["path"].replace("{record_id}", examples[0]))
            if path.endswith(":get"):
                derived.append(ask(route["id"], path, route["method"], body={"ids": examples}))
                continue
            if route["method"] != "GET":
                derived.append(ask(f"{route['id']} without content", path, route["method"], body={}))
                continue
            derived.append(ask(route["id"], path))
            compiled = model["recordTypes"].get(record_type, {})
            access = compiled.get("accessProfiles", {}).get(profile, {})
            names = {field["id"]: field["apiName"] for field in compiled.get("storedFields", [])}
            if route.get("operation") == "get":
                derived.extend(ask(f"{route['id']} {number}", route["path"].replace("{record_id}", record))
                               for number, record in enumerate(examples[1:], start=2))
                derived.append(ask(f"{route['id']} with Actions", path, query={"include": "actions"}))
                derived.extend(
                    ask(f"{route['id']} with only {name}", path, query={"$select": name})
                    for name in sorted(names.values()))
            elif route.get("operation") == "list" and "list" in access.get("operations", []):
                derived.extend(ask(f"{route['id']} {name}", path, query=query)
                               for name, query in list_queries(
                                   sorted(names.get(field, field) for field in access.get("readableFields", [])),
                                   read(ask(route["id"], path))))
    return derived


def list_queries(readable: list[str], answer: Any) -> Iterator[tuple[str, dict[str, str]]]:
    """A filter and an order on each field the profile reads, whether it may use them or not."""
    items = answer.get("items")
    first = items[0]["domainData"] if items else {}
    yield "one per page", {"limit": "1"}
    yield "with its count", {"$count": "true"}
    for name in readable:
        value = first.get(name)
        literal = "'" + value.replace("'", "''") + "'" if isinstance(value, str) else json.dumps(value)
        yield f"by {name}", {"$filter": f"{name} eq {literal}"}
        yield f"in the order of {name}", {"$orderby": name}


# ---------------------------------------------------------------------------
# Comparing.
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class Difference:
    """One difference: the request, its access profile, the member, and what happened to it."""

    request: str
    profile: str
    member: str
    change: str

    def __str__(self) -> str:
        return f"{self.request} as {self.profile}: {self.member} {self.change}"


class Here:
    """What the two points have in common so far, for one comparison.

    An identifier both points started with must be the same. One that a write
    made must stand wherever its counterpart stands.
    """

    def __init__(self, shared: set[str]) -> None:
        self.forward = {identifier: identifier for identifier in shared}
        self.backward = dict(self.forward)
        # Whether the request at hand shows something its own point wrote.
        self.fresh = False

    def correspond(self, before: str, after: str) -> bool:
        return (self.forward.setdefault(before, after) == after
                and self.backward.setdefault(after, before) == before)


ABSENT = object()
Rule = Callable[[Any, Any, Here], bool]


def is_text_with_identifiers(before: Any, after: Any, here: Here) -> bool:
    """The same text around identifiers that correspond."""
    if not (isinstance(before, str) and isinstance(after, str)):
        return False
    old, new = UUID.findall(before), UUID.findall(after)
    return (bool(old) and len(old) == len(new) and UUID.sub("", before) == UUID.sub("", after)
            and all(here.correspond(*pair) for pair in zip(old, new, strict=True)))


def is_time(before: Any, after: Any, _here: Here) -> bool:
    try:
        return all(datetime.fromisoformat(value).tzinfo is not None for value in (before, after))
    except (TypeError, ValueError):
        return False


def has_form(pattern: str) -> Rule:
    """Both values have one form."""
    form = re.compile(pattern)
    return lambda before, after, _here: all(
        isinstance(value, str) and form.fullmatch(value) for value in (before, after))


def when_fresh(rule: Rule) -> Rule:
    """The rule, for a request that shows something its own point wrote."""
    return lambda before, after, here: here.fresh and rule(before, after, here)


def same_around(pattern: str) -> Rule:
    """The same text around parts of one form."""
    part = re.compile(pattern)
    return lambda before, after, _here: (
        isinstance(before, str) and isinstance(after, str) and bool(part.search(before))
        and part.sub("", before) == part.sub("", after))


def is_earlier_revisions(before: Any, after: Any, _here: Here) -> bool:
    """A new list of the register revisions a prepared Action call may come from."""
    return before is ABSENT and isinstance(after, list) and bool(after) and all(
        isinstance(entry, dict) and entry.keys() == {"registryRevision", "revision"}
        and all(isinstance(value, str) and re.fullmatch(DIGEST, value) for value in entry.values())
        for entry in after)


@dataclasses.dataclass(frozen=True)
class Expected:
    """One difference that is no change of behaviour: where it may stand and what it may be."""

    name: str
    allows: Rule
    members: tuple[str, ...]
    points: tuple[str, ...] = ("B", "C")


DIGEST = r"sha256:[0-9a-f]{64}"
KEYED_DIGEST = r"hmac-sha256:[0-9a-f]{64}"
VERSION = r'"breg-(action-condition-|proposal-)?hmac-sha256:[0-9a-f]{64}"'
DATA = "/stored/registry_data.*/*"
STORED = "/stored/registry_internal.*/*"
SUBMISSION = "/stored/registry_internal.registry_proposal_submissions/*"
REVIEW_RESULT = "/stored/registry_internal.registry_proposal_review_results/*"
VERSION_MEMBERS = (
    "/answer/headers/etag", "/answer/body/links/*/ifMatch", "/answer/body/preconditions/*/ifMatch")
CALLER_REFERENCES = (
    "/answer/body/items/*/actorReference", "/answer/body/items/*/requestReference",
    f"{STORED}/actor_reference", f"{STORED}/principal_reference", f"{STORED}/request_reference")
RECORD_REFERENCES = (f"{STORED}/record_reference", f"{STORED}/target_record_reference",
                     "/sent/*/record_reference", "/sent/*/payload/subject/recordReference")
EXPECTED: tuple[Expected, ...] = (
    Expected("trace of the request", has_form(r"00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}|[0-9a-f]{32}"), (
        "/answer/headers/traceparent", "/answer/body/traceId")),
    Expected("release that answers", has_form(r"\d+\.\d+\.\d+(-dev)?"), (
        "/answer/headers/registry-engine-version",)),
    Expected("time of a write", is_time, (
        "/answer/body/createdAt", "/answer/body/firstSubmittedAt", "/answer/body/decision/decidedAt",
        "/answer/body/items/*/createdAt", f"{DATA}/created_at", f"{DATA}/updated_at",
        f"{STORED}/created_at", f"{STORED}/updated_at", f"{STORED}/recorded_at", f"{STORED}/reserved_at",
        f"{STORED}/applied_at", f"{STORED}/first_submitted_at", f"{STORED}/receipt_expires_at",
        f"{SUBMISSION}/snapshot/submittedAt",
        f"{REVIEW_RESULT}/available_until", f"{REVIEW_RESULT}/completed_at", f"{REVIEW_RESULT}/verified_at",
        f"{REVIEW_RESULT}/result/availableUntil", f"{REVIEW_RESULT}/result/completedAt",
        "/sent/*/created_at", "/sent/*/payload_expires_at", "/sent/*/payload/time")),
    Expected("identifier made by a write", is_text_with_identifiers, (
        "/answer/headers/location", "/answer/body/id", "/answer/body/data/recordId",
        "/answer/body/applicationId", "/answer/body/application/applicationId",
        "/answer/body/application/resultLinks/*/recordId", "/answer/body/results/*/recordId",
        "/answer/body/items/*/recordId", "/answer/body/links/*/path",
        # A reference field of a project.
        "/answer/body/data/domainData/*", "/answer/body/items/*/domainData/*", f"{DATA}/breg_f_*",
        f"{STORED}/snapshot/*", f"{STORED}/after_snapshot/*", "/sent/*/payload/data/values/*",
        f"{DATA}/record_id", f"{STORED}/record_id", f"{STORED}/proposal_id", f"{STORED}/application_id",
        f"{STORED}/change_id", f"{STORED}/snapshot_reference", f"{STORED}/event_id", f"{STORED}/result_id",
        f"{STORED}/target_record_id", f"{STORED}/idempotency_key",
        f"{SUBMISSION}/snapshot/effects/*/target/reserved_record_id", f"{REVIEW_RESULT}/result/resultId",
        f"{STORED}/record_reference",
        "/sent/*/event_id", "/sent/*/application_reference", "/sent/*/record_reference",
        "/sent/*/delivery/headers/webhook-id", "/sent/*/payload/id", "/sent/*/payload/causation/root",
        "/sent/*/payload/data/recordId", "/sent/*/payload/data/proposalId",
        "/sent/*/payload/subject/proposalReference")),
    Expected("digest over such an identifier", when_fresh(has_form(rf"{DIGEST}|{KEYED_DIGEST}|\\x[0-9a-f]{{64}}")), (
        "/answer/body/effectDigest", "/answer/body/application/effectDigest",
        "/answer/body/items/*/requestReference",
        f"{STORED}/effect_digest", f"{STORED}/binding_reference", f"{STORED}/key_reference",
        f"{STORED}/request_reference", f"{STORED}/payload_digest", f"{SUBMISSION}/snapshot/effectDigest",
        "/sent/*/application_reference", "/sent/*/payload/data/effectDigest", *RECORD_REFERENCES)),
    Expected("version of a Record or Proposal of this point", when_fresh(has_form(VERSION)), VERSION_MEMBERS),
    Expected("version of a Record or Proposal of this point", when_fresh(same_around(f"{VERSION}|{UUID.pattern}")), (
        f"{STORED}/response_headers",)),
    # The rehearsal's projects give this form to one field, `code`.
    Expected("random part of a generated code", has_form(r"REF-[0-9A-Z]{8}"), (
        "/answer/body/data/domainData/code", "/answer/body/items/*/domainData/code",
        f"{DATA}/breg_f_contact_code_*", f"{STORED}/snapshot/code", f"{STORED}/after_snapshot/code",
        f"{STORED}/generated_value",
        f"{SUBMISSION}/snapshot/effects/*/fieldChanges/*/after/value",
        "/sent/*/payload/data/values/code")),
    # A cursor is sealed and holds the time it ends.
    Expected("cursor", has_form(r"[A-Za-z0-9_-]{100,}"), ("/answer/body/pageInfo/nextCursor",)),
    # An activation gets its own revision, and what BReg derives from it moves
    # with it. A program that only serves the untouched package moves none.
    Expected("revision of the activation", has_form(rf"{UUID.pattern}|{DIGEST}"), (
        "/answer/body/items/*/packageRevision", f"{DATA}/active_package_revision",
        f"{STORED}/package_revision", f"{STORED}/originating_package_revision",
        f"{SUBMISSION}/snapshot/originatingPackage",
        "/sent/*/package_revision", "/sent/*/payload/data/packageRevision"), points=("C",)),
    Expected("version bound to the activation", has_form(VERSION), VERSION_MEMBERS, points=("C",)),
    Expected("reference bound to the activation", has_form(KEYED_DIGEST), (
        *CALLER_REFERENCES, *RECORD_REFERENCES), points=("C",)),
    Expected("earlier register revisions of an Action", is_earlier_revisions, (
        "/answer/body/actions/*/continuesFrom",), points=("C",)),
)


# The answer BReg holds for a retry has the members of the answer.
HELD_ANSWER = re.compile(r"^/stored/registry_internal\.registry_idempotency/\d+/response_body(?=/)")


def stands_at(pattern: str, place: str) -> bool:
    """Match a member path, where `*` is one step."""
    steps, wanted = place.split("/"), pattern.split("/")
    return len(steps) == len(wanted) and all(map(fnmatch.fnmatchcase, steps, wanted))


@dataclasses.dataclass
class Comparison:
    differences: list[Difference]
    expected: collections.Counter[str]


def compare(before: list[dict[str, Any]], after: list[dict[str, Any]], point: str,
            shared: set[str]) -> Comparison:
    """Compare what two points recorded for the same requests."""
    result = Comparison([], collections.Counter())
    here = Here(shared)
    for old, new in zip(before, after, strict=True):
        request, profile = old["id"], old["profile"]
        if (request, profile) != (new["id"], new["profile"]):
            raise AnswersError(f"point {point} sent {new['id']} where point A sent {request}")
        # The call counts: conditions for a Record do not repeat its identifier.
        here.fresh = not set(UUID.findall(json.dumps(new))) <= shared

        def report(place: str, was: Any, now: Any, change: str) -> None:
            known = HELD_ANSWER.sub("/answer/body", place)
            for entry in EXPECTED:
                if (point in entry.points and any(stands_at(member, known) for member in entry.members)
                        and entry.allows(was, now, here)):
                    result.expected[entry.name] += 1
                    return
            result.differences.append(Difference(request, profile, place, change))

        def visit(place: str, was: Any, now: Any) -> None:
            if isinstance(was, dict) and isinstance(now, dict):
                for name in sorted(was.keys() | now.keys()):
                    inner = f"{place}/{UUID.sub('{id}', name)}"
                    if name not in now:
                        report(inner, was[name], ABSENT, "is missing")
                    elif name not in was:
                        report(inner, ABSENT, now[name], "is new")
                    else:
                        visit(inner, was[name], now[name])
            elif isinstance(was, list) and isinstance(now, list):
                if len(was) != len(now):
                    report(place, was, now, f"has {len(now)} entries, had {len(was)}")
                # A length difference is reported above; compare the entries both have.
                for number, pair in enumerate(zip(was, now, strict=False)):
                    visit(f"{place}/{number}", *pair)
            elif was != now or type(was) is not type(now):
                # A status and a refusal code are fixed words of the product.
                fixed = place in ("/answer/status", "/answer/body/code")
                report(place, was, now, f"was {was}, is {now}" if fixed else "has another value")

        for part in ("answer", "stored", "lost", "sent"):
            visit(f"/{part}", old.get(part), new.get(part))
    return result
