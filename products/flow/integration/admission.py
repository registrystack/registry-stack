# SPDX-License-Identifier: Apache-2.0
"""Replay only the unmodified deliveries captured from the disposable register."""

import json
import uuid

from receiver import unique_fields
from services import exchange, loopback


def check_single_run(admission, status, rows):
    run = admission["run"]
    assert str(uuid.UUID(run)) == run
    # A direct delivery gives us an operator status, not the admission response.
    if "state" not in admission:
        assert str(uuid.UUID(admission["receipt"])) == admission["receipt"]
    assert admission["statusLink"] == "/v1/runs/" + run
    assert isinstance(rows, list) and len(rows) == 1
    for view in (status, rows[0]):
        assert view["run"] == run
        assert view["version"] == admission["version"]
        if view.get("receipt") is not None:
            assert str(uuid.UUID(view["receipt"])) == view["receipt"]
    # Completion creates its own durable receipt. Only compare terminal views.
    if status.get("receipt") is not None:
        assert rows[0]["receipt"] == status["receipt"]


def replay_event(service, host, reference, admission, terminal=None):
    """Redeliver an original signed event and check both durable identities."""
    path, body, original = service.events[0]
    headers = {key: original[key] for key in ("Content-Type", "webhook-id",
                                              "webhook-timestamp", "webhook-signature")}
    receipt = exchange(host.origin, path, headers=headers, method="POST", body=body, expected=(202,))[1]
    assert receipt == admission
    status = host.status(admission)
    check_single_run(admission, status, host.lookup(reference))
    if terminal is not None:
        for field in ("state", "outcome", "receipt"):
            assert status[field] == terminal[field]
    print("Signed replay preserved one admission and the existing run", flush=True)


def check_admission(service, origin, operator_headers, object_type):
    """An installed host must trust the same ephemeral source, schema and signing key."""
    loopback(origin)
    route, raw, headers = service.events[0]
    event = json.loads(raw, object_pairs_hook=unique_fields)
    subject = event["subject"]
    reference = subject["proposalReference" if object_type == "proposal" else "recordReference"]
    target = dict(source=event["source"], objectType=object_type, reference=reference)

    def lookup():
        return exchange(origin, "/v1/runs/lookup", operator_headers, method="POST", body=target)[1]

    def send(path, body, signed, expected):
        fields = {key: signed[key] for key in ("Content-Type", "webhook-id",
                                               "webhook-timestamp", "webhook-signature")}
        return exchange(origin, path, headers=fields, method="POST", body=body, expected=expected)[1]

    assert lookup() == []
    assert route.endswith("/events")
    hook = route.removesuffix("/events") + "/hooks"
    send(route, raw + b" ", headers, (401,))
    send(hook, raw + b" ", headers, (401,))
    assert lookup() == []
    # The bodyless hook and JSON receipt paths must share admission identity.
    assert send(hook, raw, headers, (204,)) == b""
    first = send(route, raw, headers, (202,))
    assert send(hook, raw, headers, (204,)) == b""
    for path, body, signed in service.events:
        assert body == raw and path == route
        assert send(path, body, signed, (202,)) == first
    run = str(uuid.UUID(first["run"]))
    status = exchange(origin, "/v1/runs/" + run, operator_headers)[1]
    check_single_run(first, status, lookup())
    print("Signed Flow admission, tamper refusal, repeated receipt and one run by reference passed",
          flush=True)
    return first


def describe(delivery):
    """Print only the verified synthetic contract, never application fields or headers."""
    _, raw, _ = delivery
    event = json.loads(raw, object_pairs_hook=unique_fields)
    print(json.dumps(dict(source=event["source"], eventType=event["type"],
                          schema=event["dataschema"], subject=sorted(event["subject"]),
                          data=sorted(event["data"])), sort_keys=True), flush=True)
