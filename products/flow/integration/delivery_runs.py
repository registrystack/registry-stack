# SPDX-License-Identifier: Apache-2.0
"""Build standalone delivery projects and exercise them through the installed host."""
import argparse
from contextlib import contextmanager, ExitStack
import copy
from datetime import datetime, timedelta
from pathlib import Path
import json
import os
import secrets
import shutil
import socket
import subprocess
import tempfile
from xml.sax.saxutils import quoteattr

from delivery import NAME as SUBJECT
from delivery import PHONE, ISSUED, check_pdf, digest, download, inbox, message, reject_leaks
from projects import PRODUCTS, closed, project, read, write, TEXT
from receiver import wait_for
from services import Owners, PLATFORM, database, exchange


CASES = ("letter", "mail", "sms", "archive", "grant", "combined")
SOURCE = "service.membership"
CLIENT = "counter-intake"
SERVICE = "membership-worker"
READER = "starter-staff"
REPRESENTATIVE = "other-reader"
EMAIL = "member@example.org"
PIN = "membership_letters"
ROLE = {
    "press": ("document-generation", "render.membership", "document-generation-reader", "render"),
    "custody": ("documents", "documents.membership", "documents-reader", "custodian-app"),
    "outbox": ("notifications", "messaging.membership", "notifications-case-system", "case-notices"),
}
REF = {"type": "reference"}
WHEN = {"type": "instant"}
NAME = {"type": "string", "maximumLength": 120, "nonblankWithoutControls": True}
COUNT = {"type": "integer", "minimum": 1, "maximum": 99}
MEMBERS = {"type": "collection", "maximumItems": 4, "maximumBytes": 2048,
           "identity": "member",
           "items": {"member": dict(REF, basis="confirmed"), "title": NAME, "copies": COUNT}}
LETTER = dict(documentType="letter", template="letter", version="3", locale="fr")
SUMMARY = dict(documentType="summary", template="summary", version="1", locale="en")
ARCHIVE = dict(policy=PIN, custodian="archive")
ACCESS = dict(policy=PIN, selector="applicant", expiryHours="48", granteeKind="human")
AGENT = dict(ACCESS, selector="representative", expiryHours="12")
EMAIL_SETTINGS = dict(sender="library", template="due", version="7", locale="fr",
                      evidence="accepted", selector="member")
SMS_SETTINGS = dict(sender="mobile", template="reminder", version="5", locale="en",
                    evidence="delivered", selector="member")
READY = dict(SMS_SETTINGS, template="ready", version="1", selector="applicant")
DELIVERY_STATUSES = ["delivered", "failed", "delivery-expired", "cancelled"]


def provider(identity, **fields):
    return dict(apiVersion="id.registrystack.org/formats/flow/provider/v1alpha1",
                kind="FlowProvider", provider=identity, version="1", capabilityVersion=2,
                **fields)


def origin(group, field, alias, operation, settings, **extras):
    return dict(group=group, field=field, provider=ROLE[alias][1],
                operation=operation, settings=settings, **extras)


def confirmed(fields):
    return {key: dict(spec, basis="confirmed") for key, spec in fields.items()}


def start(field):
    return dict(group="admission", field=field, start=True,
                trigger=dict(provider=SOURCE, version="1", request="request"))


def capability(activity, settings, inputs, outputs, statuses, origins=None, requires=None):
    protected = activity in ("grant-document-access", "store-document")
    contract = dict(activity=activity, recipient="membership", purpose="membership",
                    settings=settings, inputs=inputs,
                    outputs=confirmed(dict(outputs, status=dict(type="code", codes=statuses))),
                    origins={key: (origins or {}).get(key, start(key)) for key in inputs},
                    recovery=dict(method="lookup", protection="business-key" if protected else "none",
                                  maximumAttempts=3 if protected else 1, retryDelaySeconds=1,
                                  windowSeconds=600, evidenceSeconds=86400))
    if requires:
        contract["requires"] = requires
    return contract


class Journey:
    """Emit real, editable provider contracts and BPMN, with one edge for every outcome."""

    def __init__(self, process):
        self.process, self.fields, self.providers = process, {}, {}
        self.tail = ("start", None)
        self.nodes = ['<startEvent id="start" name="Request received"><extensionElements>'
                      '<flow:request ref="intake.request"/></extensionElements></startEvent>']
        self.edges = []

    def edge(self, target):
        source, condition = self.tail
        element = f'<sequenceFlow id="s{len(self.edges)}" sourceRef="{source}" targetRef="{target}"'
        if condition:
            element += ('><conditionExpression xsi:type="bpmn:tFormalExpression">'
                        f'{condition}</conditionExpression></sequenceFlow>')
        else:
            element += '/>'
        self.edges.append(element)
        self.tail = (target, None)

    def end(self, name, **published):
        self.edge(name)
        fields = "".join(f'<flow:output name="{key}" from="{path}"/>'
                         for key, path in published.items())
        extension = f"<extensionElements>{fields}</extensionElements>" if fields else ""
        self.nodes.append(f'<endEvent id="{name}" name="{name}">{extension}</endEvent>')

    def call(self, step, alias, operation, contract, inputs=None, sources=None):
        variants = self.providers.setdefault(alias, {}).setdefault(operation, [])
        if contract not in variants:
            variants.append(contract)
        arguments = []
        for key, spec in contract["inputs"].items():
            value = (inputs or {}).get(key, f"start.{key}")
            if value.startswith("start."):
                assert self.fields.setdefault(key, spec) == spec
            arguments.append(f'<flow:input name="{key}" from="{value}"/>')
        for role, name in (sources or {}).items():
            arguments.append(f'<flow:source role="{role}" step="{name}"/>')
        settings = " ".join(f"{key}={quoteattr(value)}" for key, value in contract["settings"].items())
        self.edge(step)
        self.nodes.append(f'<serviceTask id="{step}" name="{step}"><extensionElements>'
                          f'<flow:call ref="{alias}.{operation}" {settings}>{"".join(arguments)}'
                          '</flow:call></extensionElements></serviceTask>')
        success, *others = contract["outputs"]["status"]["codes"]
        if others:
            gate = step + "_outcome"
            self.edge(gate)
            self.nodes.append(f'<exclusiveGateway id="{gate}" gatewayDirection="Diverging"/>')
            for code in others:
                self.tail = gate, f'{step}.status = "{code}"'
                self.end(step + "_" + code.replace("-", "_"))
            self.tail = gate, f'{step}.status = "{success}"'

    def render(self, step, settings):
        data = {"name": NAME, "issuedAt": WHEN}
        if settings == LETTER:
            data["members"] = MEMBERS
        output = dict(content=REF, digest=dict(type="string", maximumLength=71, publish=True),
                      length=dict(type="integer", minimum=1, maximum=16777216),
                      mediaType=dict(type="code", codes=["pdf"]))
        self.call(step, "press", "compose", capability("render-document", settings, data, output,
                                                        ["rendered"]))

    def store(self, step, source, multiple=False):
        rendered = origin("rendered", "content", "press", "compose", LETTER)
        if multiple:
            rendered["alternativeSettings"] = [SUMMARY]
        out = dict(REF, publish=True, on=["ready"])
        contract = capability("store-document", ARCHIVE,
                              dict(application=REF, content=REF, label=NAME),
                              dict(document=out, version=out), ["ready", "rejected"],
                              dict(content=rendered))
        self.call(step, "custody", "archive", contract, dict(content=source + ".content"))

    def grant(self, step, settings, source=None):
        keys = ("document", "version")
        origins = {k: archived(k) for k in keys} if source else {}
        inputs = {k: f"{source}.{k}" for k in keys} if source else {}
        contract = capability("grant-document-access", settings,
                              dict(application=REF, document=REF, version=REF),
                              dict(grant=dict(REF, publish=True), expiry=dict(WHEN, publish=True)),
                              ["active"], origins)
        self.call(step, "custody", "release", contract, inputs)

    def send(self, settings, source=None, grant=None):
        data, origins, requires, inputs, sources = dict(application=REF), {}, [], {}, {}
        if source:
            data["document"] = REF
            origins["document"] = archived("document")
            inputs["document"] = source + ".document"
            sources["permission"] = grant
            requires.append(origin("permission", "grant", "custody", "release", ACCESS,
                                   inputs={k: archived(k) for k in ("document", "version")}))
        else:
            data.update(title=NAME, copies=COUNT)
        statuses = ["accepted"] if settings["evidence"] == "accepted" else DELIVERY_STATUSES
        contract = capability("send-message", settings, data, dict(message=dict(REF, publish=True)),
                              statuses, origins, requires)
        self.call("notify", "outbox", "deliver", contract, inputs, sources)

    def write(self, root):
        model = f"""<definitions xmlns="http://www.omg.org/spec/BPMN/20100524/MODEL"
    xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
    xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL"
    xmlns:flow="urn:registry:flow:1" targetNamespace="urn:example:{self.process}"
    expressionLanguage="urn:registry:flow:condition:1">
  <process id="{self.process}" isExecutable="true">
    """ + "\n    ".join(self.nodes + self.edges) + """
  </process>
</definitions>
"""
        path = f"processes/{self.process}.bpmn"
        (root / "processes").mkdir(parents=True, exist_ok=True)
        (root / path).write_text(model)
        providers = root / "contracts/providers"
        req = dict(request=dict(version="1", fields=confirmed(self.fields)))
        write(providers / (SOURCE + ".json"), provider(SOURCE, requests=req))
        connections = dict(intake=SOURCE)
        for alias, operations in self.providers.items():
            identity = ROLE[alias][1]
            connections[alias] = identity
            write(providers / (identity + ".json"), provider(identity, operations=operations))
        process = dict(file=path, callers=dict(machine=dict(roles=[CLIENT])),
                       asService=dict(role=SERVICE, products=list(self.providers)))
        write(root / "flow.yaml", dict(apiVersion="id.registrystack.org/formats/flow/project/v1alpha1",
                                       kind="FlowProject", capabilityVersion=2,
                                       project=dict(id=self.process, version="1"),
                                       processes={self.process: process}, connections=connections))


def archived(key):
    return origin("archived", key, "custody", "archive", ARCHIVE,
                  inputs=dict(application=start("application")))



def build_project(root, case):
    journey = Journey("membership_" + case)
    if case in ("mail", "sms"):
        journey.send(EMAIL_SETTINGS if case == "mail" else SMS_SETTINGS)
        journey.end("completed", message="notify.message")
    elif case == "grant":
        journey.grant("allow", AGENT)
        journey.end("completed", grant="allow.grant", expiry="allow.expiry")
    elif case in ("letter", "archive", "combined"):
        journey.render("compose", LETTER)
        if case == "letter":
            journey.end("completed", digest="compose.digest")
        else:
            if case == "combined":
                journey.render("summarize", SUMMARY)
            journey.store("keep", "compose", case == "combined")
            outputs = dict(document="keep.document", version="keep.version")
            if case == "combined":
                journey.store("preserve", "summarize", True)
                journey.grant("allow", ACCESS, "keep")
                journey.grant("represent", AGENT, "preserve")
                journey.send(READY, "keep", "allow")
                outputs.update(summary="preserve.document", edition="preserve.version",
                               permission="allow.grant", proxy="represent.grant",
                               message="notify.message")
            journey.end("completed", **outputs)
    else:
        raise ValueError("unrecognized delivery case")
    journey.write(root)
    return journey


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", type=Path, help="empty path for a standalone Flow project")
    parser.add_argument("--case", choices=CASES, default="combined")
    from delivery_outcomes import CASES as OUTCOMES
    parser.add_argument("--scenario", choices=OUTCOMES, help="drive a live SMS status through Notifications")
    parser.add_argument("--loss", action="store_true", help="drop successful mutation replies and restart the host")
    parser.add_argument("--bin-dir", type=Path)
    parser.add_argument("--postgres-bin-dir", type=Path)
    parser.add_argument("--flow-bin-dir", type=Path)
    args = parser.parse_args()
    if args.project:
        if args.project.exists() and any(args.project.iterdir()):
            parser.error("--project must be empty")
        build_project(args.project, args.case)
    else:
        if not (args.bin_dir and args.flow_bin_dir and args.postgres_bin_dir):
            parser.error("supply --project or all three binary directories")
        exercise(args)


ROWS = [dict(member="item-9", title="Atlas", copies=2),
        dict(member="item-2", title="Guide", copies=3)]
WORK_LIMITS = dict(rows=100000, predicates=1000000, tables=100000, bytes=67108864)
APPLICATION = "membership-21"


def owner_projects(root, bin_dir, scenario=None):
    source = project(root, "documents", None, bin_dir)
    documents = source / "documents/documents.yaml"
    model = read(documents)
    model["documentPolicies"] = {PIN: model["documentPolicies"]["issued_certificates"]}
    write(documents, model)
    render = source / "document-generation"
    model = read(render / "document-generation.yaml")
    labels = read(render / "labels/en.yaml")
    labels["labels"]["title"] = "Avis de renouvellement"
    write(render / "labels/fr.yaml", labels)
    items = closed(member=TEXT, title=TEXT, copies=dict(type="integer", minimum=1, maximum=99))
    model["documentTypes"] = []
    for settings in (LETTER, SUMMARY):
        name = settings["documentType"]
        model["documentTypes"].append(dict(id=name, version=int(settings["version"]),
                                          labels=[settings["locale"]],
                                          entryFile=f"templates/{name}.typ",
                                          schemaFile=f"schemas/{name}.schema.json"))
        fields = dict(name=TEXT)
        page = "Summary for #d.name"
        if settings == LETTER:
            fields["members"] = dict(type="array", minItems=1, maxItems=4, items=items)
            page = ("#payload.labels.fr.title pour #d.name\n\n"
                    "#for item in d.members [#item.title #item.copies ]")
        write(render / f"schemas/{name}.schema.json", closed(**fields))
        (render / f"templates/{name}.typ").write_text(
            '#let payload = json(bytes(sys.inputs.data))\n#let d = payload.data\n'
            '#set text(font: "Libertinus Serif")\n' + page + '\n\nMembership · #payload.issuedAt\n')
    write(render / "document-generation.yaml", model)
    notifications = source / "notifications"
    (notifications / "templates").rename(root / "unused-starter-templates")
    model = read(notifications / "notifications.yaml")
    model["senderProfiles"] = dict(mobile=model["senderProfiles"]["counter"],
                                   library=dict(channel="email", provider="sms-gateway",
                                                sender="notices@example.org"))
    if scenario in ("cancelled", "delivery-expired", "unknown"):
        model["senderProfiles"]["mobile"].update(defaultExpirySeconds=60 if scenario == "delivery-expired" else 3600,
                                                 retry=dict(maximumAttempts=2, initialDelaySeconds=600,
                                                            maximumDelaySeconds=600))
    model["accessProfiles"]["case-notices"].update(senderProfiles=["mobile", "library"],
                                                   templates=["ready", "reminder", "due"])
    model["templates"] = []
    starter = PRODUCTS / "notifications/examples/starter/templates"
    for settings in (SMS_SETTINGS, EMAIL_SETTINGS, READY):
        name, version = settings["template"], settings["version"]
        model["templates"].append(dict(id=name, version=version))
        dest = notifications / "templates" / name / version
        directory = "appointment-reminder" if settings == EMAIL_SETTINGS else "appointment-reminder-sms"
        shutil.copytree(starter / directory / "1", dest)
        if settings == READY:
            schema, example = closed(document=TEXT), dict(document="document-17")
        else:
            schema = closed(title=TEXT, copies=dict(type="integer", minimum=1, maximum=99))
            example = dict(title="Atlas", copies=2)
        write(dest / "schema.json", schema)
        write(dest / "sample.json", example)
        for part in dest.glob("*/*.j2"):
            text = "Avis" if part.parent.name == "fr" else "Reminder"
            text += " {{ document }}" if settings == READY else " {{ title }} {{ copies }}"
            part.write_text(f"<p>{text}</p>" if part.name == "html.j2" else text)
    write(notifications / "notifications.yaml", model)
    return source


@contextmanager
def owners(bin_dir, pg, scenario=None, *, prepare=owner_projects):
    """Isolate all synthetic owners and their private credentials for this exercise."""
    bin_dir, pg = bin_dir.resolve(), pg.resolve()
    with tempfile.TemporaryDirectory(prefix="delivery-owners-") as private:
        root = Path(private)
        state = root / "runs"
        env = {k: v for k, v in os.environ.items()
               if not k.startswith(("RSTACK_", "PG", "REGISTRY_STACK_"))}
        env.update(RSTACK_DEV_STATE_DIR=str(state), RSTACK_DEV_NOTIFICATIONS_MOCK_LATENCY_MS="1500")
        for name in ("breg", "bregctl", "casework", "caseworkctl", "documents", "documentsctl",
                     "notifications", "notificationsctl", "document-generation"):
            env[f"RSTACK_{name.upper().replace('-', '_')}_BIN"] = str(
                bin_dir / ("registry-document-generation" if name == "document-generation" else name))
        source = prepare(root, bin_dir, scenario)
        with database(root, pg) as db:
            env.update(db)
            try:
                yield Owners(source, bin_dir, env)
            finally:
                for run in PLATFORM["live_runs"](state):
                    PLATFORM["dev"](bin_dir, env, source, "stop", run.name)
                PLATFORM["nothing_left_behind"](state)


def reference_pdf(service, settings):
    name = settings["documentType"]
    body = dict(locale=settings["locale"], issuedAt=ISSUED, data=dict(name=SUBJECT))
    expected = ["Summary for"]
    if settings == LETTER:
        body["data"]["members"] = ROWS
        expected = ["Avis de renouvellement", "Atlas", "Guide"]
    _, content, headers = service.request("document-generation", "/v1/render/" + name, "document-generation-reader",
                                          method="POST", body=body)
    assert headers.get_content_type() == "application/pdf"
    assert headers["X-Registry-Document-Version"] == name + " v" + settings["version"]
    assert headers["X-Registry-Pdf-Digest"] == digest(content)
    assert headers["X-Registry-Warning-Count"] == "0"
    check_pdf(content, *expected, "Membership", SUBJECT, ISSUED)
    return content


def policy_binding(service, policy_id=PIN):
    policy = read(service.source / "documents/documents.yaml")["documentPolicies"][policy_id]
    envelope = dict(schema="registry-documents-document-policy/v1", id=policy_id, policy=policy)
    raw = json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode()
    return dict(id=policy_id, version=policy["version"], digest=digest(raw))


def prepare_directory(env, name, entries):
    raw = json.dumps(entries, separators=(",", ":"))
    env[name] = raw
    return dict(entriesRef="secret:env/" + name, entriesDigest=digest(raw.encode()))


def configuration(service, root, env, journey, existing):
    from hosted import ISSUER, role

    process = journey.process
    dev = read(service.source / "dev.yaml")
    roles = {"flow-operator": role(flow=["inspect"]), CLIENT: role(flow=["intake"])}
    profiles, providers = {}, {}
    config = dict(apiVersion="id.registrystack.org/formats/flow/installation/v1alpha1",
                  kind="FlowInstallation", capabilityVersion=2, secretProviders=dict(environment={}),
                  providers=providers, hooks={})
    if "members" in journey.fields:
        config["workLimits"] = WORK_LIMITS

    def variant(contract):
        settings = contract["settings"]
        kind = contract["activity"]
        if kind == "render-document":
            result = service.request("document-generation", "/v1/document-types", "document-generation-reader")[1]
            data = {k: k for k in contract["inputs"] if k != "issuedAt"}
            return dict(type="render", packageDigest="sha256:" + result["bundleHash"], data=data)
        if kind == "store-document":
            return dict(type="store", policy=policy_binding(service), custodian="office",
                        contentRole="rendered")
        selector = settings["selector"]
        target = REPRESENTATIVE if selector == "representative" else READER
        entry = dict(issuer=ISSUER, subject=CLIENT, process=process, application=APPLICATION,
                     selector=selector, recipient=target,
                     recipientSignInIssuer=service.sign_in_issuer("documents-staff"))
        if kind == "grant-document-access":
            options = {}
            if existing:
                entry.update(document=existing[0], version=existing[1])
            else:
                options.update(documentRole="archived")
            directory = prepare_directory(env, "ENTITLEMENT_" + selector.upper(), [entry])
            return dict(type="grant", policy=policy_binding(service), custodian="office",
                        directory=directory, **options)
        assert kind == "send-message"
        email = settings == EMAIL_SETTINGS
        entry["address"] = dict(email=EMAIL) if email else dict(phone=PHONE)
        directory = prepare_directory(env, "CONTACTS", [entry])
        data = {k: k for k in contract["inputs"] if k != "application"}
        result = dict(type="message", data=data, directory=directory,
                      transport="email" if email else "sms-reports")
        if settings == READY:
            result["access"] = dict(grantRole="permission", documentRole="archived",
                                    policy=policy_binding(service), custodian="office", expiryHours=48)
        return result

    for alias, provider_id in read(root / "flow.yaml")["connections"].items():
        raw = (root / "contracts/providers" / (provider_id + ".json")).read_bytes()
        ref = alias.upper() + "_EXPORT"
        env[ref] = raw.decode()
        providers[alias] = dict(provider=provider_id, contractRef="secret:env/" + ref,
                                expectedDigest=digest(raw))
        if alias == "intake":
            continue
        product, _, actor, profile = ROLE[alias]
        # Authorize the current product while retaining the pinned provider identity.
        profiles[product] = [profile]
        grants = {}
        for op, contracts in journey.providers[alias].items():
            name = alias.upper() + "_" + op.upper() + "_TOKEN"
            env[name] = service.token(actor)["Authorization"].split(" ", 1)[1]
            grants[op] = dict(profile=profile, role=SERVICE, tokenRef="secret:env/" + name,
                              attemptTimeoutMilliseconds=60000,
                              variants=[dict(settings=c["settings"], delivery=variant(c))
                                        for c in contracts])
        providers[alias].update(endpoint=service.origins[product],
                                audience=dev["audiences"][product], operations=grants)
    roles[SERVICE] = role(**profiles)
    return config, roles


def existing_version(service, content):
    """Prepare a separate, owner-verified version. Do not grant anyone access."""
    body = dict(policyId=PIN, custodian=dict(subject="office"), expectedDigest=digest(content),
                length=len(content), mediaType="application/pdf")
    reserve = service.request("documents", "/v1/documents", "documents-reader", method="POST",
                              body=body, key="outside-flow", expected=(201,))[1]
    service.request("documents", reserve["uploadPath"], "documents-reader", method="PUT",
                    headers={"Content-Type": "application/pdf"}, body=content)
    doc = reserve["document"]["id"]
    ver = reserve["document"]["version"]["id"]
    path = "/v1/documents/" + doc
    wait_for(lambda: service.request("documents", path, "documents-reader")[1]
             ["version"]["status"] == "ready", 30)
    assert service.request("documents", path + "/grants", "documents-reader")[1]["items"] == []
    download(service, doc, ver, "other-reader", expected=(404,))
    return doc, ver


def verify_grant(service, doc, ver, grant_id, recipient, hours, content):
    path = "/v1/documents/" + doc + "/grants"
    [grant] = service.request("documents", path, "documents-reader")[1]["items"]
    assert grant["id"] == grant_id and grant["state"] == "active"
    assert grant["documentId"] == doc and grant["versionId"] == ver
    assert (grant["grantee"]["kind"], grant["grantee"]["subject"]) == ("human", recipient)
    assert (datetime.fromisoformat(grant["expiresAt"]) - datetime.fromisoformat(grant["issuedAt"])
            == timedelta(hours=hours))
    person, other = ("documents-staff", "other-reader")
    if recipient == REPRESENTATIVE:
        person, other = other, person
    assert download(service, doc, ver, person) == content
    download(service, doc, ver, other, expected=(404,))
    return grant


def verify_doc(service, doc, ver, content, verdicts):
    path = "/v1/documents/" + doc
    view = service.request("documents", path, "documents-reader")[1]
    assert view["policy"] == policy_binding(service)
    assert view["id"] == doc and view["version"]["id"] == ver
    assert view["version"]["status"] == "ready"
    assert view["version"]["expectedDigest"] == digest(content)
    assert view["label"] == "Membership letter"
    assert (digest(content), "approved") in verdicts


def verify_notice(service, case, output, previous):
    expected = "Avis Atlas 2" if case == "mail" else "Reminder " + output.get("document", "Atlas 2")
    sent = wait_for(lambda: inbox(service)[previous:], 30)
    assert len(sent) == 1
    item = sent[0]["body"]
    assert item["text"] == expected
    assert item["channel"] == ("email" if case == "mail" else "sms")
    assert item["to"] == (EMAIL if case == "mail" else PHONE)
    if case == "mail":
        assert item["subject"] == expected and item["html"] == "<p>" + expected + "</p>"
    else:
        status = message(service, output["message"])
        assert status["report"] == "delivered" and status["status"] == "delivered"
        assert status["dispatch"] == "submitted"


def submit(host, process, body, restart=None, observe=None):
    path = "/v1/flows/" + process + "/runs"
    headers = {"Authorization": "Bearer " + host.env["INTAKE"], "Idempotency-Key": "request-21"}

    def begin():
        return exchange(host.origin, path, headers, method="POST", body=body, expected=(202,))[1]

    admission = begin()
    assert begin() == admission
    reject_leaks(admission, SUBJECT, PHONE, EMAIL, APPLICATION)
    if restart:
        restart()
    if observe:
        observe(admission)
        return None
    status = host.completed(admission, "completed", None)
    output = host.output(status)
    reject_leaks([status, output], SUBJECT, PHONE, EMAIL, APPLICATION)
    assert begin() == admission
    return output


def values(journey, existing):
    all_fields = dict(application=APPLICATION, title="Atlas", copies=2, issuedAt=ISSUED,
                      name=SUBJECT, members=ROWS, label="Membership letter")
    if existing:
        all_fields.update(document=existing[0], version=existing[1])
    return {key: all_fields[key] for key in journey.fields}


def hosted_setup(args, service, root, env, journey, existing, stack, adapt=None):
    """Activate the journey. `adapt` may change the installation and the runtime file before that."""
    import hosted
    report = hosted.run([args.flow_bin_dir / "flow", "build", root / "flow",
                         "--output", root / "package", "--format", "json"], env)
    assert report["ok"]
    config, roles = configuration(service, root / "flow", env, journey, existing)
    loss = None
    if getattr(args, "loss", False):
        from delivery_loss import lose_replies
        if args.case == "letter":
            raise ValueError("the pure render fixture has no submitted owner mutation")
        loss = stack.enter_context(lose_replies(config))
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        address = f"127.0.0.1:{sock.getsockname()[1]}"
    settings = hosted.runtime(root, report["digest"], address)
    settings["clients"][CLIENT] = dict(role=CLIENT, scopes={"flow:start": "start",
                                                          "flow:own": "read-own",
                                                          "flow:result": "read-result"})
    if adapt:
        adapt(config, settings)
    write(root / "runtime.yaml", settings)
    write(root / "service.yaml", dict(apiVersion="id.registrystack.org/formats/rstack/service/v1alpha1",
                                      kind="RStackService", roles=roles))
    write(root / "installation.yaml", config)
    command = [args.flow_bin_dir / "flow-host", "--posture", "development",
               "--runtime", root / "runtime.yaml", "--installation", root / "installation.yaml"]
    host = hosted.Host("http://" + address, command, env, None)
    host.cli("capabilities")
    hosted.run(command + ["capabilities"], {**env, "INTAKE_EXPORT": env["INTAKE_EXPORT"] + " "},
               denied=True)
    host.cli("migrate")
    if args.case == "letter":
        check_package_preflight(command, env, root / "installation.yaml", config)
    plan = host.cli("plan")
    if "CONTACTS" in env:
        hosted.run(command + ["plan"], {**env, "CONTACTS": env["CONTACTS"] + " "}, denied=True)
    host.cli("apply", "--approved-plan", plan["planDigest"], "--operator", "supervisor")
    print("Activated", journey.process, report["digest"], plan["planDigest"], flush=True)
    return host, loss


def check_package_preflight(command, env, path, config):
    """A plan names the served template package and the one in the installation."""
    changed = copy.deepcopy(config)
    [(alias, name, delivery)] = [
        (alias, name, variant["delivery"])
        for alias, provider in changed["providers"].items()
        for name, grant in provider["operations"].items()
        for variant in grant.get("variants", [])
        if variant.get("delivery", {}).get("type") == "render"]
    served, delivery["packageDigest"] = delivery["packageDigest"], "sha256:" + "0" * 64
    write(path, changed)
    attempt = subprocess.run(command + ["plan"], env=env, capture_output=True, timeout=30, check=False)
    write(path, config)
    assert attempt.returncode == 1 and not attempt.stdout
    diagnostic = json.loads(attempt.stderr)["diagnostic"]
    assert diagnostic["code"] == "flow.document.other-package"
    assert diagnostic["path"] == f"/providers/{alias}/operations/{name}"
    assert served in diagnostic["message"] and delivery["packageDigest"] in diagnostic["message"]


def exercise(args):
    import hosted
    from verifier import verified_store
    if not __debug__:
        raise RuntimeError("tests require Python assertions")
    case = args.case
    scenario = getattr(args, "scenario", None)
    if scenario and case != ("combined" if scenario == "late-revoked" else "sms"):
        raise ValueError("use combined for late-revoked and sms for other status checks")
    with tempfile.TemporaryDirectory(prefix="delivery-flow-") as private, ExitStack() as stack:
        root = Path(private)
        journey = build_project(root / "flow", case)
        db = stack.enter_context(database(root, args.postgres_bin_dir))
        service = stack.enter_context(owners(args.bin_dir, args.postgres_bin_dir, scenario))
        env = {name: os.environ[name] for name in ("PATH", "HOME", "LD_LIBRARY_PATH", "TMPDIR")
               if name in os.environ}
        env.update(hosted.operator(documents=True), DATABASE=db["RSTACK_DEV_DATABASE_URL"],
                   CA=Path(db["RSTACK_DEV_DATABASE_CA"]).read_text(), AUDIT_KEY=secrets.token_hex(32))
        existing = None
        if "custody" in journey.providers:
            verdicts = stack.enter_context(verified_store(service, root, expected="Membership"))
        if case in ("letter", "archive", "combined", "grant"):
            letter = reference_pdf(service, LETTER)
        if case == "grant":
            existing = existing_version(service, letter)
        if case == "combined":
            summary = reference_pdf(service, SUMMARY)
        observer = None
        if scenario:
            import delivery_outcomes
            server = stack.enter_context(delivery_outcomes.provision(service, root, scenario))

            def observer(admission):
                delivery_outcomes.verify(service, host, admission, server)
        previous = len(inbox(service))
        host, loss = hosted_setup(args, service, root, env, journey, existing, stack)
        worker = stack.enter_context(ExitStack())

        def serve():
            worker.enter_context(hosted.serving(host.command, env, host.origin))

        def restart():
            assert loss.interrupted.wait(timeout=60)
            worker.close()
            serve()

        serve()
        output = submit(host, journey.process, values(journey, existing), restart if loss else None, observer)
        if scenario:
            return
        if loss:
            loss.verify(case)
        if case == "letter":
            assert output == dict(digest=digest(letter))
        if case in ("archive", "combined"):
            doc, ver = output["document"], output["version"]
            verify_doc(service, doc, ver, letter, verdicts)
            if case == "archive":
                assert verdicts == [(digest(letter), "approved")]
                download(service, doc, ver, "documents-staff", expected=(404,))
        if case == "combined":
            other, ver2 = output["summary"], output["edition"]
            assert doc != other and ver != ver2 and len(verdicts) == 2
            verify_doc(service, other, ver2, summary, verdicts)
            verify_grant(service, doc, ver, output["permission"], READER, 48, letter)
            verify_grant(service, other, ver2, output["proxy"], REPRESENTATIVE, 12, summary)
        if case == "grant":
            grant = verify_grant(service, *existing, output["grant"], REPRESENTATIVE, 12, letter)
            assert datetime.fromisoformat(output["expiry"]) == datetime.fromisoformat(grant["expiresAt"])
        if case in ("mail", "sms", "combined"):
            verify_notice(service, case, output, previous)
        else:
            assert len(inbox(service)) == previous
        print("Verified", journey.process, flush=True)


if __name__ == "__main__":
    main()
