# SPDX-License-Identifier: Apache-2.0
"""Start flows from a page with people who sign in at the real ThunderID, and take a role away.

The office has only flows. ThunderID, its front gateway, Session and Flow run with the files that
`rstack identity generate thunderid` makes. Every person, key and password is disposable, and
everything listens on this machine only. The containers of ThunderID and Envoy must be here already.

After the role is taken away, the scene also asks how long a session that was open keeps it. That
takes up to six minutes. It reports the answer and expects none.
"""
import argparse
import secrets
import time
from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import page_start_runs as pages
import session_start_runs as through_session
import stored_access_runs as stored
from page_start_runs import CLAIMANT, COLLEAGUE, OFFICER, RESIDENT, Person, refused
from services import database, exchange
from thunderid import password_name, thunder_id

MOVING = "colleague-moving"
# An account needs a role in the file of the office, so the resident has the one for claimants.
STAFF = {COLLEAGUE: [OFFICER], MOVING: [OFFICER], RESIDENT: [CLAIMANT]}
ROLE_TAKEN = {**STAFF, MOVING: [CLAIMANT]}
EXCHANGE = "national-exchange"
PATIENCE, PAUSE = 360, 10


def scene(args):
    with TemporaryDirectory(prefix="thunderid-") as private, ExitStack() as stack:
        root = Path(private)
        pages.build_project(root / "flow")
        db = stack.enter_context(database(root, args.postgres_bin_dir))
        tls = [root / "postgres" / name for name in ("server.crt", "server.key")]
        with patch.object(through_session, "SignIn", pages.OutsideSignIn):
            national = stack.enter_context(through_session.sign_in_service(tls))
        people = stack.enter_context(thunder_id(root / "thunderid", tls, stored.FLOW, db["RSTACK_DEV_DATABASE_CA"]))
        print("Real: ThunderID, its generated front gateway, Session and Flow. Stand-ins: the outside sign-in "
              "and the gateway in front of Session and Flow", flush=True)

        session = pages.GeneratedSession(root / "session", args.bin_dir, people, db, dict(national=national), False)
        roles = pages.service_roles({})
        pages.write_service(root, roles)
        pages.write_installation(root)
        # No operator calls Flow here. The host of the other scenes wants a token for one.
        env = stored.environment(db, OPERATOR="nobody")
        office = pages.flow_only_runtime(args, root, env, people, roles)

        def generate(staff, **given):
            return pages.generate(args, root, people, national, EXCHANGE, False, staff=staff, **given)

        made = generate(STAFF)
        people.install(made, {"PORTAL_SECRET": people.secret, **{
            password_name(person): secrets.token_urlsafe(24) for person in STAFF}})
        print("ThunderID runs with the generated resources, as they were written", flush=True)
        session.adopt(made)
        stack.enter_context(session.serving())
        env["JWKS"] = people.keys()
        host = pages.completed_host(args, root, env, office, made)
        with pages.running(host, root, db) as (flow, ledger):
            def signed_in(page, person):
                return Person(session, people, flow.origin, page, person)

            open_session = before(signed_in, ledger)
            changed = generate(ROLE_TAKEN, before=made, name="role-taken")
            only_people_changed(made, changed)
            people.restart(changed)
            since = time.monotonic()
            print("The office took the role from one officer, generated again and restarted ThunderID. "
                  "Session and Flow kept running", flush=True)
            after(signed_in, ledger)
            watch(open_session, since)


def before(signed_in, ledger):
    colleague, moving, resident = (signed_in("/staff/", person) for person in (COLLEAGUE, MOVING, RESIDENT))
    claimant = signed_in("/national/", RESIDENT)
    for officer in (colleague, moving):
        with ledger.grows(1):
            officer.press("assign", "press-1")
    with ledger.grows(0):
        refused(resident.press("assign", "press-1", 403), "flow.start.role-required", RESIDENT)
    with ledger.grows(1):
        resident.press("suggest", "press-2")
    with ledger.grows(1):
        claimant.press("claim", "press-1")
    print("Two officers sign in at ThunderID and start the flow for officers. A resident signs in at the same "
          "page, starts the flow for everybody and cannot start this one", flush=True)
    return moving


def only_people_changed(old, new):
    """A role of a person concerns ThunderID alone. No other service gets a new file."""
    def content(made):
        return {str(path.relative_to(made)): path.read_bytes() for path in made.rglob("*") if path.is_file()}

    first, second = content(old), content(new)
    changed = sorted(name for name in first.keys() | second.keys() if first.get(name) != second.get(name))
    assert changed == ["identity-receipt.json", "resources/resources.yaml"], changed


def after(signed_in, ledger):
    colleague, moving = (signed_in("/staff/", person) for person in (COLLEAGUE, MOVING))
    with ledger.grows(0):
        refused(moving.press("assign", "press-3", 403), "flow.start.role-required", MOVING)
    with ledger.grows(1):
        moving.press("suggest", "press-4")
    with ledger.grows(1):
        colleague.press("assign", "press-3")
    print("At the next sign-in this officer cannot start the flow for officers, and still starts the one for "
          "everybody. The other officer starts both", flush=True)


def watch(person, since):
    """Press in the session that was open. Say each change of the answer, and when it came."""
    last, press = None, 0
    while (passed := time.monotonic() - since) < PATIENCE:
        press += 1
        answer = attempt(person, "assign", f"open-{press}")
        if answer != last:
            print(f"The session that was open, {passed:.0f} s after the restart: {answer}", flush=True)
            last = answer
        if "flow.start.role-required" in answer:
            return
        time.sleep(PAUSE)
    print(f"The answer stayed the same until {PATIENCE} s", flush=True)


def attempt(person, flow, key):
    """Press once and say who answered with what. Name only a status and a code."""
    path = f"/v1/flows/{flow}/runs"
    any_status = range(200, 600)

    def said(who, status, body):
        return f"{who} answers HTTP {status} {body.get('code', '') if isinstance(body, dict) else ''}".strip()

    status, body, given = exchange(
        person.session.check, "/check" + pages.PREFIX + path,
        {"Cookie": person.cookie, "Origin": person.session.public, "Registry-Client": "page"},
        method="POST", expected=any_status)
    if status != 200:
        return said("Session", status, body)
    headers = {**{name: given[name] for name in ("Authorization", "Txn-Token")}, "Idempotency-Key": key}
    status, body, _ = exchange(person.flow, path, headers, method="POST", body=dict(title="Folding ladder"),
                               expected=any_status)
    return said("Flow", status, body)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", required=True, type=Path)
    parser.add_argument("--flow-bin-dir", required=True, type=Path)
    parser.add_argument("--postgres-bin-dir", required=True, type=Path)
    given = parser.parse_args()
    if not __debug__:
        raise RuntimeError("tests require Python assertions")
    scene(given)
