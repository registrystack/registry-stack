# SPDX-License-Identifier: Apache-2.0
"""Run the hosted refusals with test_register_modes.py --bin-dir /path/to/bin."""

from contextlib import contextmanager
from copy import deepcopy
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import ANY, patch

from projects import read, write
import register_runs as register


class RegisterModes(unittest.TestCase):
    def test_channel_refuses_an_undeclared_profile_before_forwarding(self):
        from services import exchange

        service = SimpleNamespace(origins={"breg": "http://127.0.0.1:1234"})
        with patch("services.exchange", return_value=(200, {}, {})) as owner, _channel(service) as channel:
            origin, _, seen, _ = channel
            exchange(origin, "/v1/registry?accessProfile=inventory_clerk", expected=(403,))
            self.assertEqual(seen, ["unexpected"])
            owner.assert_not_called()
            exchange(origin, "/v1/registry?accessProfile=inventory_write")
            owner.assert_called_once_with(service.origins["breg"], "/v1/registry?accessProfile=inventory_write", ANY)

    def test_handler_is_immediate_but_has_no_fixed_commit_shape(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            inventory_with_proposal(root)
            owner = read(root / "breg/registry.yaml")
            create, handler = (owner["actions"][name] for name in ("create_slot", "plan_slot"))
            self.assertEqual(handler["execution"], create["execution"])
            self.assertEqual(handler["inputs"], create["inputs"])
            self.assertEqual(handler["plan"]["type"], "scripted")
            self.assertEqual(handler["plan"]["writes"][0]["id"], "slot")
            self.assertTrue((root / "breg/scripts/plan.rhai").is_file())

    def test_owner_publishes_two_actions_with_identical_input_and_effects(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            inventory_with_proposal(root)
            owner = read(root / "breg/registry.yaml")
            create, propose = (owner["actions"][name] for name in ("create_slot", "propose_slot"))
            self.assertEqual(create["execution"], {"mode": "immediate"})
            self.assertEqual(propose["execution"]["mode"], "proposal")
            self.assertEqual(create["inputs"], propose["inputs"])
            self.assertEqual(create["plan"], propose["plan"])
            writes = owner["accessProfiles"]["inventory_write"]["permissions"]
            self.assertEqual([(a["action"], a["operations"]) for a in writes["actions"]
                              if a["action"].endswith("_slot")],
                             [("create_slot", ["invoke"]), ("plan_slot", ["invoke"]),
                              ("propose_slot", ["start"])])
            self.assertNotIn("apply", writes["proposals"][0]["operations"])


_inventory = register.inventory


def inventory_with_proposal(root):
    """Same schema and grants over the same target, differing only in execution rights."""
    result = _inventory(root)
    path = root / "breg/registry.yaml"
    owner = read(path)
    proposal = deepcopy(owner["actions"]["create_slot"])
    proposal["execution"] = dict(mode="proposal", proposal=dict(
        review=dict(type="none"), application=dict(mode="manual"), retention=dict(mode="retain")))
    owner["actions"]["propose_slot"] = proposal
    permissions = owner["accessProfiles"]["inventory_write"]["permissions"]
    handler = deepcopy(owner["actions"]["create_slot"])
    owner["actionPlans"] = {"slot-plan": dict(runtime="rhai", source="scripts/plan.rhai",
                                              entrypoint="handle", abi="registry.action-plan/v1")}
    handler["plan"] = dict(type="scripted", actionPlan="slot-plan", inputs=["serial", "label", "quantity"],
                            writes=[dict(id="slot", target=dict(recordType="slot"), operation="create",
                                         fields=["label", "serial", "quantity"])])
    owner["actions"]["plan_slot"] = handler
    directory = root / "breg/scripts"
    directory.mkdir()
    (directory / "plan.rhai").write_text(
        'fn handle(ctx) { #{effects:[#{id:"slot",set:#{label:ctx.inputs.label,serial:ctx.inputs.serial,'
        'quantity:ctx.inputs.quantity}}]} }\n')
    permissions["actions"].append(dict(permissions["actions"][0], action="plan_slot"))
    start = dict(action="propose_slot", operations=["start"], targets=permissions["actions"][0]["targets"])
    permissions["actions"].append(start)
    permissions["proposals"] = [dict(start, operations=["get", "submit", "cancel"], party="owner",
                                     readableInputs=["serial", "label", "quantity"])]
    write(path, owner)
    return result


def _host(hosted, root, address, service, binaries, base_env, action, endpoint):
    import shutil

    root.mkdir(mode=0o700)
    env = dict(base_env)
    project = Path(__file__).resolve().parents[1] / "examples/inventory"
    if action != "create_slot":
        project = shutil.copytree(project, root / "inventory")
        for path in ("processes/transfer.bpmn", "contracts/providers/breg.inventory.json"):
            file = project / path
            file.write_text(file.read_text().replace("create_slot", action))
    package = hosted.run([binaries / "flow", "build", project, "--output", root / "package",
                          "--format", "json"], env)
    config, roles = register._inventory_installation(project, service, env, hosted)
    owner = config["providers"]["register"]
    owner["endpoint"] = endpoint
    if action != "create_slot":
        metadata = service.request("breg", "/v1/registry?accessProfile=inventory_write", "write-worker")[1]
        proposed, = [a for a in metadata["actions"] if a["id"] == action]
        if action == "propose_slot":
            assert proposed["execution"]["mode"] == "proposal"
        else:
            assert proposed["execution"]["mode"] == "immediate" and proposed["inputMode"] == "handler"
        for variant in owner["operations"]["action"]["variants"]:
            if variant["settings"]["action"] == "create_slot":
                variant["settings"]["action"] = action
                variant["register"]["action"].update(name=action, definitionRevision=proposed["revision"])
    settings = hosted.runtime(root, package["digest"], address)
    settings["clients"]["counter-intake"] = dict(
        role="counter-intake", scopes={"flow:start": "start", "flow:own": "read-own",
                                       "flow:result": "read-result"})
    write(root / "installation.yaml", config)
    write(root / "runtime.yaml", settings)
    write(root / "service.yaml", dict(apiVersion="id.registrystack.org/formats/rstack/service/v1alpha1",
                                      kind="RStackService", roles=roles))
    command = [binaries / "flow-host", "--posture", "development", "--runtime", root / "runtime.yaml",
               "--installation", root / "installation.yaml"]
    host = hosted.Host("http://" + address, command, env, None)
    host.cli("capabilities")
    return host


def _check_plans(hosted, root, address, service, binaries, env, endpoint, pinned):
    import subprocess

    for name in ("propose_slot", "plan_slot"):
        candidate = _host(hosted, root / name, address, service, binaries, env, name, endpoint)
        candidate.cli("migrate")
        pinned.clear()
        result = subprocess.run(candidate.command + ["plan"], capture_output=True, timeout=60,
                                env=candidate.env, check=False)
        assert result.returncode == 1 and pinned
        code = hosted.check_refusal(result.stderr, "flow.request.invalid", "flow.deployment.incompatible",
                                    "flow.access.denied")
        assert not service.request("breg", "/v1/records/slots", "inspector")[1]["items"]
        print("Rejected", name, "at plan", code, flush=True)
    immediate = _host(hosted, root / "immediate", address, service, binaries, env, "create_slot", endpoint)
    plan = immediate.cli("plan")
    immediate.cli("apply", "--approved-plan", plan["planDigest"], "--operator", "supervisor")
    print("Installed immediate action control", plan["planDigest"], flush=True)
    return immediate


def _inventory_and_office(root):
    """Offer a real staff approval over the submitted Proposal without granting Apply."""
    import human_runs as office
    from projects import closed

    inventory, store, _ = inventory_with_proposal(root)
    path = root / "breg/registry.yaml"
    model = read(path)
    writer = model["accessProfiles"]["inventory_write"]["permissions"]
    clerk = dict(actions=[writer["actions"][-1]], proposals=writer["proposals"])
    model["accessProfiles"]["inventory_clerk"] = dict(
        actorKind="human", principalClaim="sub", requiredScopes=["inventory:clerk"], permissions=clerk)
    write(path, model)
    service, dev, probe = office.licensing_office(root)
    path = root / "casework/casework.yaml"
    casework = read(path)
    policy = casework["reviewPolicies"]["licence_renewal"]
    policy["label"] = "Review a proposed slot"
    policy["displaySchema"] = closed(serial=office.REGISTRATION, label=office.REGISTRATION,
                                     quantity=dict(type="integer", minimum=0, maximum=1))
    policy["outcomes"]["accept"] = dict(policy["outcomes"].pop("renew"), label="Accept")
    casework["reviewPolicies"] = dict(slot_review=policy)
    casework["trustedProducers"]["flow"].update(sourceNamespaces=["inventory"], reviewPolicies=["slot_review"])
    write(path, casework)
    service["products"].update(inventory["products"])
    service["roles"].update(inventory["roles"], inventory_clerk=dict(
        actorKind="human", accessProfiles={"breg": ["inventory_clerk"]}))
    dev["audiences"].update(store["audiences"])
    dev["people"].update(store["people"], clerk=dict(
        subject="inventory-clerk", client="inventory-clerk", roles=["inventory_clerk"]))
    return service, dev, probe


def _non_receipt(service, body, kind):
    """Three authentic responses, none of which records a BReg application."""
    import human_runs as office

    def clerk(path, **options):
        return service.request("breg", "/v1/" + path + "?accessProfile=inventory_clerk", "clerk", **options)[1]

    display = dict(serial=body["fromSerial"], quantity=body["fromQuantity"], label=body["label"])
    started = clerk("actions/propose_slot/proposals", method="POST", key="propose-" + kind,
                    body=dict(input=display), expected=(201,))
    path = "proposals/" + started["id"]
    if kind == "reference":
        return display, started, started["id"], "draft"
    link = clerk(path)["links"]["submit"]
    submitted = clerk(path + "/submit", method="POST", key="submit-" + kind, body={},
                      headers={"If-Match": link["ifMatch"]})
    assert submitted["id"] == started["id"] and submitted["state"] == "submitted"
    if kind == "submission":
        return display, submitted, started["id"], "submitted"
    office.staff_office(service)
    subject = dict(source="inventory", type="proposal", id=submitted["id"],
                   version=str(submitted["submissionVersion"]), digest=submitted["effectDigest"])
    question = dict(policy=dict(id="slot_review"), subject=subject, requesterReference="slot-approval",
                    initiator=dict(issuer=office.ISSUER, principalClaim="sub", subject="inventory-clerk"),
                    context=dict(mode="submitted", snapshot=display))
    accepted = service.request("casework", "/v1/review-requests", office.WORKER, method="POST",
                               key="slot-approval", body=question, expected=(201,))[1]
    result = office.decide(service, accepted["policy"], display, dict(type="approve", outcome="accept"))
    assert result["subject"] == subject and result["status"] == "approved"
    assert clerk(path)["state"] == "submitted"
    return display, result, started["id"], "submitted"


@contextmanager
def _channel(service):
    """Forward BReg metadata. Replace the selected action reply with actual owner evidence."""
    from hashlib import sha256
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    import json
    from threading import Thread
    from services import exchange, loopback

    origin = service.origins["breg"]
    loopback(origin)
    routes = (
        ("GET", "/v1/registry?accessProfile=inventory_read"),
        ("GET", "/v1/registry?accessProfile=inventory_write"),
        ("POST", "/v1/actions/create_slot?accessProfile=inventory_write"),
    )
    variants, seen, pinned = {}, [], []

    class Channel(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def forward(self):
            length = int(self.headers.get("Content-Length", "0"))
            if not (0 <= length <= 1048576) or self.headers.get("Transfer-Encoding"):
                self.send_error(400)
                return
            target = next((route for method, route in routes
                           if method == self.command and route == self.path), None)
            if target is None:
                seen.append("unexpected")
                self.send_error(403)
                return
            ignore = {"content-length", "connection", "transfer-encoding", "host"}
            headers = {k: v for k, v in self.headers.items() if k.lower() not in ignore}
            if self.command == "GET":
                _, data, reply = exchange(origin, target, headers)
                if any(a["id"] == "propose_slot" and a["execution"]["mode"] == "proposal"
                       for a in data.get("actions", [])):
                    pinned.append(True)
            else:
                raw = self.rfile.read(length)
                lookup = "observeReceipt" in json.loads(raw)
                if lookup:
                    prefix = b'{"observeReceipt":'
                    assert raw.startswith(prefix) and raw.endswith(b"}")
                    command = raw[len(prefix):-1]
                else:
                    command = raw
                payload = json.loads(command)["input"]
                serial = payload["serial"]
                assert self.headers["Idempotency-Key"]
                expected, data = variants[serial]
                assert payload == expected
                # Ask the real BReg for the exact prepared receipt first. The command
                # must have no application. A 200 carrying other proof cannot supply it.
                observation = b'{"observeReceipt":' + command + b'}'
                _, absent, reply = exchange(origin, target, headers, method="POST",
                                            body=observation, expected=(409,))
                assert absent["code"] == "action.receipt-absent"
                assert not any(name in reply for name in ("ETag", "Location", "Link"))
                seen.append((serial, lookup, self.headers["Idempotency-Key"], sha256(command).digest()))
                ignore.update(("content-type", "cache-control", "vary"))
            raw = json.dumps(data, separators=(",", ":"), ensure_ascii=False).encode()
            self.send_response(200)
            for name, value in reply.items():
                if name.lower() not in ignore:
                    self.send_header(name, value)
            if self.command == "POST":
                self.send_header("Content-Type", "application/json")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Vary", "authorization, accept")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        do_GET = forward
        do_POST = forward

    with ThreadingHTTPServer(("127.0.0.1", 0), Channel) as channel:
        thread = Thread(target=channel.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{channel.server_port}", variants, seen, pinned
        finally:
            channel.shutdown()
            thread.join(timeout=5)


def _check_responses(hosted, host, service, variants, seen):
    from uuid import uuid4

    project = Path(__file__).resolve().parents[1] / "examples/inventory"
    base = read(project / "examples/transfer.json")["input"]
    for index, kind in enumerate(("reference", "submission", "approval")):
        serial = "S-" + str(index)
        # Both unconditional creates claim their known business identities
        # before dispatch. Keep separate negative cases independent.
        order = dict(base, movement=str(uuid4()), change=str(uuid4()),
                     fromSerial=serial, intoSerial="D-" + str(index))
        display, proof, proposal, state = _non_receipt(service, order, kind)
        variants[serial] = (display, proof)
        admission = register._inventory_order(hosted, host, order)

        def observed():
            status = host.status(admission)
            steps = list(status["occurrences"].get("details", {}).values())
            return status, steps, [row for row in seen if row[0] == serial and row[1]]

        def rejected():
            status, steps, lookups = observed()
            assert not status["outcome"] and not status.get("receipt") and not status.get("output")
            assert status["state"] not in ("failed", "completed", "blocked")
            # An unrelated response does not settle the command. Observe the
            # same unresolved request twice without issuing a second mutation.
            assert [step["step"] for step in steps] in ([], ["origin"])
            assert not any(step.get("disposition") for step in steps)
            unresolved = ((status["state"], status["reason"], status["nextAction"]) == ("waiting", None, "await-owner")
                          and [(step["state"], step["nextAction"]) for step in steps] == [("unknown", "await-lookup")])
            return status if len(lookups) >= 2 and unresolved else None

        try:
            refusal = hosted.wait_for(rejected, 75)
        except Exception:
            status, steps, lookups = observed()
            print("Run", *(status.get(key) for key in ("state", "reason", "nextAction")), "lookups", len(lookups),
                  *(tuple(step.get(key) for key in ("step", "state", "disposition", "nextAction"))
                    for step in steps), flush=True)
            raise
        assert register._inventory_order(hosted, host, order) == admission
        assert "unexpected" not in seen
        assert [row[0] for row in seen if not row[1]] == list(variants)
        for key in variants:
            assert len({row[2:] for row in seen if row[0] == key}) == 1
        current = service.request("breg", "/v1/proposals/" + proposal + "?accessProfile=inventory_clerk",
                                  "clerk")[1]
        assert current["state"] == state and not current.get("application")
        assert not service.request("breg", "/v1/records/slots", "inspector")[1]["items"]
        print("Rejected", kind, refusal["state"], refusal["nextAction"], "no BReg receipt or record", flush=True)
        if index == 0:
            other = dict(order, fromSerial="S-1", movement=str(uuid4()), change=str(uuid4()))
            duplicate = register._inventory_order(hosted, host, other)
            hosted.wait_for(lambda: host.status(duplicate)["state"] == "blocked", 75)
            state = host.status(duplicate)
            assert state["reason"] == "duplicate-business-key" and not state.get("receipt")
            assert all(row[0] == serial for row in seen)
            print("Unresolved destination retained its original claim before any later call", flush=True)


def exercise(binaries, postgres):
    from contextlib import ExitStack
    import os
    import secrets
    import socket
    import hosted

    with tempfile.TemporaryDirectory(prefix="register-modes-") as work, ExitStack() as stack:
        root = Path(work)
        pg = root / "database"
        pg.mkdir(mode=0o700)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            address = "127.0.0.1:" + str(sock.getsockname()[1])
        db = stack.enter_context(hosted.database(pg, postgres))
        # Change only the disposable example's source before launching the real owner.
        with patch.object(register, "inventory", _inventory_and_office):
            service = stack.enter_context(hosted.launch("inventory", binaries, postgres,
                                                       hook_origin="http://" + address))
        env = {name: os.environ[name] for name in ("PATH", "HOME", "LD_LIBRARY_PATH", "TMPDIR")
               if name in os.environ}
        env.update(hosted.operator(documents=True), DATABASE=db["RSTACK_DEV_DATABASE_URL"],
                   CA=Path(db["RSTACK_DEV_DATABASE_CA"]).read_text(), AUDIT_KEY=secrets.token_hex(32))
        endpoint, variants, seen, pinned = stack.enter_context(_channel(service))
        host = _check_plans(hosted, root, address, service, binaries, env, endpoint, pinned)
        assert not seen
        with hosted.serving(host.command, host.env, host.origin):
            _check_responses(hosted, host, service, variants, seen)


def main(argv=None):
    import argparse
    import os

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument("--postgres-bin-dir", type=Path, default=os.environ.get("FLOW_PG_BIN"),
                        required="FLOW_PG_BIN" not in os.environ)
    args = parser.parse_args(argv)
    exercise(args.bin_dir.resolve(), args.postgres_bin_dir.resolve())


if __name__ == "__main__":
    main()
