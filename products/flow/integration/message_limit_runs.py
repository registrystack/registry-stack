# SPDX-License-Identifier: Apache-2.0
"""Let a letter wait for the daily limit of its address and leave by itself, exactly once.

The access profile of Notifications accepts one message of one template for one
address in 24 hours. The first letter takes that place. The second letter waits
until the place is free again, and its status says why and until when. A letter
from another template does not wait.
"""
import argparse
from contextlib import contextmanager, ExitStack
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import shutil
import tempfile
import time
from urllib.parse import urlsplit
from xml.sax.saxutils import quoteattr

import psycopg

import delivery_runs as runs
import hosted
import issuance_runs
from delivery import digest, inbox, message, reject_leaks
from projects import read, write
from receiver import wait_for
from services import exchange

FORMAT = "id.registrystack.org/formats/flow"
SOURCE = "service.letters"
OWNER = "messaging.letters"
ADDRESS = "resident@example.test"
SENDER, LOCALE = runs.EMAIL_SETTINGS["sender"], runs.EMAIL_SETTINGS["locale"]
# Each process sends one template. The words tell the letters apart.
TEMPLATES = {
    "remind": dict(template="due", version="7"),
    "confirm": dict(template="received", version="1"),
}
WORDS = {"remind": "Avis", "confirm": "Confirmation"}
FIELDS = dict(to=dict(type="string", maximumLength=254), title=runs.NAME, copies=runs.COUNT)
# The recovery time is shorter than the wait. A wait that the owner asked for
# must not use it up.
RECOVERY = dict(method="lookup", settlement="by-key", protection="business-key", maximumAttempts=3,
                retryDelaySeconds=1, windowSeconds=20, evidenceSeconds=86400)
PLACE_FREE_AFTER = 45


def settings(process):
    return dict(TEMPLATES[process], sender=SENDER, locale=LOCALE, evidence="accepted")


def contracts():
    def origin(field):
        return dict(group="request", field=field, start=True,
                    trigger=dict(provider=SOURCE, version="1", request="submit"))

    sends = [dict(activity="send-message", recipient="resident", purpose="letters",
                  settings=settings(process), inputs=runs.confirmed(FIELDS),
                  origins={field: origin(field) for field in FIELDS}, recovery=RECOVERY)
             for process in TEMPLATES]
    head = dict(apiVersion=FORMAT + "/provider/v1alpha2", kind="FlowProvider", version="1")
    return {
        SOURCE: dict(head, provider=SOURCE,
                     requests=dict(submit=dict(version="1", fields=runs.confirmed(FIELDS)))),
        OWNER: dict(head, provider=OWNER, operations=dict(send=sends)),
    }


def diagram(process):
    chosen = " ".join(f"{key}={quoteattr(value)}" for key, value in settings(process).items())
    values = "".join(f'<flow:input name="{field}" from="start.{field}"/>' for field in FIELDS)
    return f"""<definitions xmlns="http://www.omg.org/spec/BPMN/20100524/MODEL"
    xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
    xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL"
    xmlns:flow="urn:registry:flow:1" targetNamespace="urn:example:letters"
    expressionLanguage="urn:registry:flow:condition:1">
  <process id="{process}" isExecutable="true">
    <startEvent id="start" name="Letter requested"><extensionElements><flow:request ref="intake.submit"/></extensionElements></startEvent>
    <serviceTask id="notify" name="Send the letter"><extensionElements><flow:call ref="outbox.send" {chosen}>{values}</flow:call></extensionElements></serviceTask>
    <exclusiveGateway id="outcome" gatewayDirection="Diverging"/>
    <endEvent id="completed" name="Letter sent"><extensionElements><flow:output name="message" from="notify.message"/></extensionElements></endEvent>
    <endEvent id="unreachable" name="No address"/>
    <sequenceFlow id="begin" sourceRef="start" targetRef="notify"/>
    <sequenceFlow id="answer" sourceRef="notify" targetRef="outcome"/>
    <sequenceFlow id="sent" sourceRef="outcome" targetRef="completed"><conditionExpression xsi:type="bpmn:tFormalExpression">notify.status = "accepted"</conditionExpression></sequenceFlow>
    <sequenceFlow id="nobody" sourceRef="outcome" targetRef="unreachable"><conditionExpression xsi:type="bpmn:tFormalExpression">notify.status = "no-recipient"</conditionExpression></sequenceFlow>
  </process>
</definitions>
"""


def build_project(root):
    for name, contract in contracts().items():
        write(root / "contracts/providers" / (name + ".json"), contract)
    (root / "processes").mkdir(parents=True)
    processes = {}
    for process in TEMPLATES:
        path = f"processes/{process}.bpmn"
        (root / path).write_text(diagram(process))
        processes[process] = dict(file=path, callers=dict(machine=dict(roles=[runs.CLIENT])),
                                  asService=dict(role=runs.SERVICE, products=["outbox"]))
    write(root / "flow.yaml", dict(apiVersion=FORMAT + "/project/v1alpha2", kind="FlowProject",
                                   project=dict(id="letters", version="1"), processes=processes,
                                   connections=dict(intake=SOURCE, outbox=OWNER)))


def owner_projects(root, bin_dir, scenario=None):
    """One message a day for each address and template, and a second email template."""
    source = runs.owner_projects(root, bin_dir, scenario)
    notifications = source / "notifications"
    first, other = TEMPLATES["remind"], TEMPLATES["confirm"]
    copy = notifications / "templates" / other["template"] / other["version"]
    shutil.copytree(notifications / "templates" / first["template"] / first["version"], copy)
    for part in copy.glob("*/*.j2"):
        text = part.read_text()
        assert WORDS["remind"] in text or part.parent.name != LOCALE
        part.write_text(text.replace(WORDS["remind"], WORDS["confirm"]))
    model = read(notifications / "notifications.yaml")
    model["templates"].append(dict(id=other["template"], version=other["version"]))
    profile = model["accessProfiles"]["case-notices"]
    profile["templates"].append(other["template"])
    profile["maximumMessagesPerRecipientPerDay"] = 1
    write(notifications / "notifications.yaml", model)
    return source


def installation(service, root, env):
    audience = read(service.source / "dev.yaml")["audiences"]["notifications"]
    env["OUTBOX_TOKEN"] = service.token("notifications-case-system")["Authorization"].split(" ", 1)[1]
    providers = {}
    for alias, identity in read(root / "flow.yaml")["connections"].items():
        raw = (root / "contracts/providers" / (identity + ".json")).read_bytes()
        ref = alias.upper() + "_EXPORT"
        env[ref] = raw.decode()
        providers[alias] = dict(provider=identity, contractRef="secret:env/" + ref, expectedDigest=digest(raw))
    variants = [dict(settings=settings(process),
                     delivery=dict(type="message", transport="email",
                                   data={field: field for field in FIELDS if field != "to"}))
                for process in TEMPLATES]
    providers["outbox"].update(
        endpoint=service.origins["notifications"], audience=audience,
        operations=dict(send=dict(hosted.grant("case-notices", runs.SERVICE, "OUTBOX_TOKEN"), variants=variants)))
    config = dict(apiVersion=FORMAT + "/installation/v1alpha2", kind="FlowInstallation", capabilityVersion=2,
                  secretProviders=dict(environment={}), providers=providers, hooks={})
    roles = {"flow-operator": hosted.role(flow=["inspect"]), runs.CLIENT: hosted.role(flow=["intake"]),
             runs.SERVICE: hosted.role(notifications=["case-notices"])}
    return config, roles


def install(args, service, root, stack):
    address, origin, env = issuance_runs.host_environment(args, root, stack)
    env.update(hosted.operator(documents=True))
    report = hosted.run([args.flow_bin_dir / "flow", "build", root / "flow",
                         "--output", root / "package", "--format", "json"], env)
    assert report["ok"]
    config, roles = installation(service, root / "flow", env)
    write(root / "installation.yaml", config)
    host = issuance_runs.create_host(args, root, env, address, origin, None, roles, report["digest"])
    runtime = read(root / "runtime.yaml")
    runtime["clients"][runs.CLIENT] = dict(role=runs.CLIENT, scopes={"flow:start": "start", "flow:own": "read-own",
                                                                    "flow:result": "read-result"})
    write(root / "runtime.yaml", runtime)
    host.cli("migrate")
    plan = host.cli("plan")
    host.cli("apply", "--approved-plan", plan["planDigest"], "--operator", "supervisor")
    return host


@contextmanager
def owner_database(service):
    """The database of this disposable Notifications, on the loopback cluster of this test."""
    state = Path(service.env["RSTACK_DEV_STATE_DIR"]) / service.run
    address = urlsplit((state / "notifications-runtime-url").read_text())
    admin = urlsplit(service.env["RSTACK_DEV_DATABASE_URL"])
    assert address.hostname == admin.hostname == "127.0.0.1" and address.port == admin.port
    assert service.run in address.path
    with psycopg.connect(service.env["RSTACK_DEV_DATABASE_URL"], dbname=address.path[1:],
                         sslmode="verify-full", sslrootcert=service.env["RSTACK_DEV_DATABASE_CA"]) as db:
        yield db


def let_a_day_pass(service, seconds_left):
    """Move the only counted message back, so that its place is free after `seconds_left`.

    Nothing in Flow is touched: Notifications itself says how long to wait, and
    Flow waits that long.
    """
    with owner_database(service) as db:
        [(free_at,)] = db.execute(
            "UPDATE messaging_recipient_counts "
            "SET accepted_at = clock_timestamp() - interval '24 hours' + %s * interval '1 second' "
            "RETURNING accepted_at + interval '24 hours'", (seconds_left,)).fetchall()
    return free_at


def submit(host, process, copies):
    headers = {"Authorization": "Bearer " + host.env["INTAKE"], "Idempotency-Key": f"letter-{copies}"}
    body = dict(to=ADDRESS, title="Atlas", copies=copies)
    admission = exchange(host.origin, f"/v1/flows/{process}/runs", headers, method="POST", body=body,
                         expected=(202,))[1]
    reject_leaks(admission, ADDRESS, "Atlas")
    return admission


def text(process, copies):
    return f"{WORDS[process]} Atlas {copies}"


def sent(service):
    """Every letter that left Notifications, with the address that it went to."""
    letters = [entry["body"] for entry in inbox(service)]
    assert all(letter["channel"] == "email" and letter["to"] == ADDRESS for letter in letters)
    return [letter["text"] for letter in letters]


def check_wait(status, free_at):
    """The status names the limit and the time, and never the address."""
    assert (status["state"], status["reason"]) == ("waiting", "owner-busy"), status
    [step] = [entry for entry in status["occurrences"]["details"].values() if entry["step"] == "notify"]
    assert step["limit"]["name"] == "recipient-limit"
    until = datetime.fromisoformat(step["limit"]["until"])
    # Notifications answers in whole seconds. Flow adds a little, so that the
    # runs that wait for one place do not all come back at once.
    assert free_at - timedelta(seconds=1) <= until <= free_at + timedelta(seconds=60), (free_at, until)
    assert datetime.fromisoformat(status["checkExpectedAt"]) == until
    # Nobody has to act.
    assert (status["nextAction"], step["nextAction"]) == ("await-owner", "await-dispatch"), status
    reject_leaks(status, ADDRESS, "Atlas")


def attempts(host, root, admission):
    with psycopg.connect(host.env["DATABASE"], sslmode="verify-full", sslrootcert=str(root / "ca.pem"),
                         options="-c default_transaction_read_only=on") as db:
        [(count, phase)] = db.execute(
            "SELECT attempts, phase FROM registry_flow.flow_effects "
            "WHERE run_id=%s AND request #>> '{protected,step}'='notify'", (admission["run"],)).fetchall()
    assert phase == "confirmed"
    return count


def exercise(args):
    if not __debug__:
        raise RuntimeError("tests require Python assertions")
    with tempfile.TemporaryDirectory(prefix="message-limit-") as private, ExitStack() as stack:
        root = Path(private)
        build_project(root / "flow")
        service = stack.enter_context(runs.owners(args.bin_dir, args.postgres_bin_dir, prepare=owner_projects))
        host = install(args, service, root, stack)
        stack.enter_context(hosted.serving(host.command, host.env, host.origin))

        first = submit(host, "remind", 1)
        host.completed(first, "completed", None)
        wait_for(lambda: sent(service) == [text("remind", 1)], 30)
        free_at = let_a_day_pass(service, PLACE_FREE_AFTER)

        second = submit(host, "remind", 2)
        waiting = wait_for(lambda: s if (s := host.status(second))["state"] == "waiting"
                           and s["reason"] else None, 30)
        check_wait(waiting, free_at)

        # The limit counts each template by itself. This letter leaves at once.
        third = submit(host, "confirm", 3)
        host.completed(third, "completed", None)
        wait_for(lambda: sent(service) == [text("remind", 1), text("confirm", 3)], 30)
        assert datetime.now(timezone.utc) < free_at, "the third letter came too late to prove anything"
        check_wait(host.status(second), free_at)

        # Nobody touches the second letter.
        result = host.completed(second, "completed", None)
        assert datetime.now(timezone.utc) >= free_at
        expected = [text("remind", 1), text("confirm", 3), text("remind", 2)]
        wait_for(lambda: sent(service) == expected, 30)
        assert attempts(host, root, second) == 1, "a refused try must not use up an attempt"
        identity = host.output(result)["message"]
        accepted = datetime.fromisoformat(message(service, identity)["acceptedAt"])
        assert accepted >= free_at - timedelta(seconds=1)
        with owner_database(service) as db:
            [(messages,)] = db.execute("SELECT count(*) FROM messaging_messages").fetchall()
        assert messages == 3
        time.sleep(5)
        assert sent(service) == expected, "a letter left twice"
        reject_leaks((root / "audit.jsonl").read_bytes(), ADDRESS, "Atlas")
        print(json.dumps(dict(letters=len(expected), waited=PLACE_FREE_AFTER)), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("--bin-dir", "--flow-bin-dir", "--postgres-bin-dir"):
        parser.add_argument(name, required=True, type=Path)
    exercise(parser.parse_args())
