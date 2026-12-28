# SPDX-License-Identifier: Apache-2.0
"""Disposable BReg projects and assertions over BReg's public, caller-filtered API."""

from projects import PRODUCTS, bind_hook, read, write

CASES = (("R-104", "retail", "2028-01-31"), ("P-302", "professional", "2029-01-31"))
CURRENT = "2027-01-31"
FILED = ["registrationNumber", "category", "currentExpiry", "proposedExpiry"]


def _field(name, kind, *, api=None, required=True, **details):
    result = dict(id=name, type=kind, classification="restricted", **details)
    if required:
        result["required"] = True
    if api:
        result["apiName"] = api
    return result


def _grant(action, *records):
    return dict(action=action, operations=["invoke"],
                targets=[dict(recordType=name, rowBoundaries="unrestricted") for name in records],
                results=list(records))


def _read(name, operations, fields):
    return dict(recordType=name, operations=operations, readableFields=fields,
                rowBoundaries="unrestricted")


def _profile(actor, scope, **permissions):
    profile = dict(actorKind=actor, principalClaim="sub", requiredScopes=["registry:licensing:" + scope],
                   permissions=permissions)
    if actor == "service":
        profile["requesterClients"] = ["licensing-worker"]
    return profile


def _effect(name, target, operation, **mappings):
    return dict(id=name, target=target, operation=operation,
                set={field: (dict(fromInput=value) if isinstance(value, str) else value)
                     for field, value in mappings.items()})


def _immediate(inputs, effects, **guards):
    action = dict(execution=dict(mode="immediate"), inputs=inputs, plan=dict(type="fixed", effects=effects))
    if guards:
        action["commitGuards"] = guards
    return action


def licensing_project(policy_digest, *, with_class=False, answers=()):
    """Build two independently pinned Actions. The clerk alone can file as a human."""
    model = read(PRODUCTS / "breg/examples/event-permits/registry.yaml")
    initial = [
        _field("registration-number", "string", api="registrationNumber", minimumLength=1, maximumLength=64),
        _field("category", "vocabulary-code", vocabulary="category"),
        _field("current-expiry", "date", api="currentExpiry"),
    ]
    filing = [
        _field("first-submitted-at", "timestamp", api="firstSubmittedAt", required=False),
        _field("submitter-issuer", "string", api="submitterIssuer", maximumLength=1024, required=False),
        _field("submitter-claim", "string", api="submitterClaim", maximumLength=128, required=False),
        _field("submitter-subject", "string", api="submitterSubject", maximumLength=1024, required=False),
    ]
    reference = _field("licence", "reference", api="licenceId", target="licence")
    receipt = [_field("approval-request", "uuid", api="approvalRequestId"),
               _field("approval-result", "uuid", api="approvalResultId")]
    renewal_class = [_field("class", "vocabulary-code", vocabulary="renewal-class")] if with_class else []
    proposed = _field("proposed-expiry", "date", api="proposedExpiry")
    fields = [*initial, _field("status", "vocabulary-code", vocabulary="filing-state"), *filing,
              *[dict(item, required=False) for item in [proposed, *receipt, *renewal_class]]]
    model["project"] = dict(id="licensing", version="1", defaultLanguage="en",
                            canonicalBaseIri="https://licensing.example.test", label="Licence renewal")
    model["package"] = dict(sourceRevision="licensing-1")
    model["datasets"] = dict(licensing={})
    model["vocabularies"] = {"filing-state": dict(values=["active", "filed", "renewed"]),
                             "category": dict(values=["retail", "professional"])}
    if with_class:
        model["vocabularies"]["renewal-class"] = dict(values=["ordinary", "special"])
    model["reviewAuthorities"] = {"licensing": {"protocol": "id.registrystack.org/protocols/review/v1"}}
    licence = dict(route="licences", primaryDataset="licensing", mutationMode="mutable",
                   classification="restricted", fields=fields,
                   constraints=[dict(id="unique-number", type="unique", fields=["registration-number"])],
                   hooks=[dict(id="renewal_filed", phase="after", trigger="patched",
                               when={"after": dict(field="status", equals="filed")},
                               projection=["status"], handler=dict(type="url", destinationId="submissions"))])
    model["recordTypes"] = {"licence": licence}
    create = _immediate(initial, [_effect("licence", dict(recordType="licence"), "create",
                                        status=dict(value="active"), **{f["id"]: f["id"] for f in initial})])

    def when(state):
        return [dict(input="licence", when=dict(field="status", equals=state))]

    target = dict(fromInput="licence")
    submit = _immediate([reference, proposed], [
        _effect("licence", target, "patch", status=dict(value="filed"), **{
            "proposed-expiry": "proposed-expiry", "first-submitted-at": dict(fromSystem="request-time"),
            "submitter-issuer": dict(fromSystem="human-issuer"),
            "submitter-claim": dict(fromSystem="human-principal-claim"),
            "submitter-subject": dict(fromSystem="human-subject")})], targets=when("active"))
    approval = dict(authority="licensing", policy=dict(id="licence_renewal", version="1", digest=policy_digest),
                    target="licence", request="approval-request", result="approval-result",
                    submission="approval-submission", initiator=dict(issuer="submitter-issuer",
                    principalClaim="submitter-claim", subject="submitter-subject"),
                    firstSubmittedAt="first-submitted-at",
                    subjectFields=[field["id"] for field in [*initial, proposed]],
                    contextFields=["registration-number", "current-expiry"],
                    contextInputs=["new-expiry"] + (["class"] if with_class else []))
    if answers:
        approval["requiredAnswers"] = list(answers)
    renew = _immediate(
        [reference, _field("new-expiry", "date", api="newExpiry"), *renewal_class, *receipt,
         _field("approval-submission", "string", api="approvalSubmission", minimumLength=1, maximumLength=65536)],
        [_effect("licence", target, "patch", status=dict(value="renewed"), **{
            "current-expiry": "new-expiry", **{f["id"]: f["id"] for f in [*receipt, *renewal_class]}})],
        targets=when("filed"), approval=approval)
    model["actions"] = dict(create_licence=create, file_renewal=submit, renew_licence=renew)
    model["accessProfiles"] = dict(
        licensing_clerk=dict(_profile("human", "file",
                             actions=[_grant(name, "licence") for name in ("create_licence", "file_renewal")]),
                             default=True),
        licensing_read=_profile("service", "read", records=[
            _read("licence", ["get"], [f["id"] for f in [*initial, proposed, *filing]])]),
        licensing_write=_profile("service", "renew", actions=[_grant("renew_licence", "licence")]),
        licensing_inspector=_profile("human", "inspect", records=[
            _read("licence", ["get", "list"], [f["id"] for f in fields if f not in filing])]))
    return model


def licensing(root, origin, service, dev, policy_digest, *, with_class=False, answers=(), trigger="renewal"):
    model = licensing_project(policy_digest, with_class=with_class, answers=answers)
    write(root / "breg/registry.yaml", model)
    service["products"]["breg"] = {"projects": {"breg": {"path": "breg"}}}
    dev["audiences"]["breg"] = "urn:example:licensing"
    dev["bindings"] = {"bregReviewAuthority": {
        "id": "licensing", "producer": "flow", "identity": "licensing-worker"}}
    for person, suffix in (("clerk", "clerk"), ("inspector", "inspector"),
                           ("read-worker", "read"), ("write-worker", "write")):
        actor = "service" if person.endswith("-worker") else "human"
        identity = "licensing-worker" if actor == "service" else "licensing-" + person
        role = "licensing_" + suffix
        service["roles"][role] = dict(actorKind=actor, accessProfiles={"breg": [role]})
        dev["people"][person] = dict(subject=identity, client=identity, roles=[role])
    starter = PRODUCTS / "breg/examples/minimal"
    tests = read(starter / "tests/journeys.yaml")
    tests["journeys"] = [dict(id="empty-licences", steps=[dict(
        id="list", actor="inspector", recordType="licence", accessProfile="licensing_inspector",
        claims=dict(principal="licensing-inspector", actorKind="human", scopes=["registry:licensing:inspect"]),
        request={"type": "list"}, expect=dict(outcome="success", status=200, count=0)
    )])]
    write(root / "breg/tests/journeys.yaml", tests)
    bind_hook(root, dev, "submissions", origin, trigger)


def variants(registry_meta, issuer, policy_digest, *, with_class=False, answers=None):
    if registry_meta["id"] != "licensing":
        raise ValueError("unexpected register")
    common = dict(source="licensing", registryRevision=registry_meta["revision"])
    record = dict(recordType="licence", route="licences", dataset="licensing")
    read_config = dict(**record, recordId="recordId", revision="revision", identity="licence",
                       status="current", fields={name: name for name in FILED}, proposed=["proposedExpiry"],
                       filing=dict(subject="subject", initiator="initiator", issuer=issuer, principalClaim="sub",
                                   issuerField="submitterIssuer", claimField="submitterClaim",
                                   subjectField="submitterSubject", firstSubmittedAt="firstSubmittedAt",
                                   subjectFields=FILED))
    approved = dict(authority="licensing", producer="flow", subject="subject", receipt="approval", target="licenceId",
                    policy=dict(id="licence_renewal", version="1", digest=policy_digest),
                    request="approvalRequestId", result="approvalResultId", submission="approvalSubmission",
                    subjectFields=FILED, contextFields=["registrationNumber", "currentExpiry"],
                    contextInputs=["newExpiry"] + (["class"] if with_class else []))
    if answers:
        approved["answers"] = answers
    definition, = [a for a in registry_meta["actions"] if a["id"] == "renew_licence"]
    action = dict(name="renew_licence", definitionRevision=definition["revision"],
                  inputs=dict(licenceId="licence", **{n: n for n in approved["contextInputs"]}),
                  targets=dict(licenceId=dict(**record, field="currentExpiry")),
                  effects=dict(licence=dict(recordType="licence", target="licenceId",
                                            recordId="licence", revision="revision")), approval=approved)
    return (dict(settings=dict(projection="renewal"), register=dict(**common, read=read_config)),
            dict(settings=dict(action="renew_licence"), register=dict(**common, action=action)))


def file_renewal(service, number, category, proposed, *, business=None):
    """Drive the filing under the clerk's own role and preserve independent owner evidence."""
    def post(path, body, key=None):
        return service.request("breg", "/v1/actions/" + path, "clerk", method="POST",
                               body=body, key=key)[1]

    create = dict(input=dict(registrationNumber=number, category=category, currentExpiry=CURRENT))
    if business:
        create["input"]["businessId"] = business
    receipt = post("create_licence", create, "create-" + number)
    assert receipt == post("create_licence", {"lookupReceipt": create}, "create-" + number)
    identifier = receipt["results"]["licence"]["recordId"]
    refs = dict(licenceId=identifier)
    conditions = post("file_renewal/target-conditions", dict(input=refs))
    file = dict(input=dict(**refs, proposedExpiry=proposed), preconditions=conditions["preconditions"])
    receipt = post("file_renewal", file, "file-" + number)
    assert receipt == post("file_renewal", {"lookupReceipt": file}, "file-" + number)
    assert receipt["results"]["licence"]["revision"] == 2
    return identifier


def inspect_licence(service, identifier):
    return service.request("breg", "/v1/records/licences/" + identifier +
                           "?accessProfile=licensing_inspector", "inspector")[1]["data"]


def inventory(root):
    """Two single-unit storage slots. BReg checks both balances under the same lock."""
    starter = PRODUCTS / "breg/examples/minimal"
    service, dev = read(starter / "service.yaml"), read(starter / "dev.yaml")
    service["products"]["breg"]["projects"]["breg"]["path"] = "breg"
    dev.update(issuer="https://identity.inventory.example.test", audiences={"breg": "urn:example:inventory"},
               people={})
    service["roles"] = {}
    model = read(starter / "registry.yaml")
    model.update(project=dict(id="inventory", version="1", defaultLanguage="en",
                              canonicalBaseIri="https://inventory.example.test", label="Stock control"),
                 package=dict(sourceRevision="stock-1"), datasets=dict(warehouse={}))
    label = _field("label", "string", minimumLength=1, maximumLength=64)
    serial = _field("serial", "string", minimumLength=1, maximumLength=64)
    quantity = _field("quantity", "int64")
    movement = _field("movement", "uuid")
    fields = [serial, label, quantity, dict(movement, required=False)]
    slot = dict(route="slots", primaryDataset="warehouse", mutationMode="mutable",
                classification="restricted", fields=fields,
                constraints=[dict(id="unique-slot", type="unique", fields=["serial"])])
    model["recordTypes"] = dict(slot=slot)
    create = _immediate([serial, label, quantity], [_effect("slot", dict(recordType="slot"), "create",
                                                         label="label", serial="serial", quantity="quantity")])

    def ref(name):
        return _field(name, "reference", api=name + "Id", target="slot")

    amend = _immediate([ref("slot"), label, movement], [_effect("slot", dict(fromInput="slot"), "patch",
                                                               label="label", movement="movement")])
    move = _immediate([ref("from"), ref("into"), movement], [
        _effect("debit", dict(fromInput="from"), "patch", quantity=dict(value=0), movement="movement"),
        _effect("credit", dict(fromInput="into"), "patch", quantity=dict(value=1), movement="movement"),
    ], targets=[dict(input="from", when=dict(field="quantity", equals=1)),
                dict(input="into", when=dict(field="quantity", equals=0))])
    model["actions"] = dict(create_slot=create, relabel=amend, move_unit=move)
    reader = _read("slot", ["get", "list", "revisions", "snapshot"], ["serial", "label", "quantity"])
    reader.update(revisionAccess=True, filterableFields=["label"])
    inspector = _read("slot", ["get", "list", "revisions"], [f["id"] for f in fields])
    inspector.update(revisionAccess=True)
    grants = [_grant(name, "slot") for name in model["actions"]]
    grants[-1]["results"] = ["debit", "credit"]
    model["accessProfiles"] = {}
    for person, role, permissions in [
        ("inspector", "inspect", dict(records=[inspector])),
        ("read-worker", "read", dict(records=[reader])),
        ("write-worker", "write", dict(actions=grants)),
    ]:
        actor = "service" if person.endswith("-worker") else "human"
        identity = "inventory-worker" if actor == "service" else "inventory-inspector"
        profile = "inventory_" + role
        entry = dict(actorKind=actor, principalClaim="sub", requiredScopes=["registry:inventory:" + role],
                     permissions=permissions)
        if actor == "service":
            entry["requesterClients"] = [identity]
        else:
            entry["default"] = True
        model["accessProfiles"][profile] = entry
        service["roles"][profile] = dict(actorKind=actor, accessProfiles={"breg": [profile]})
        dev["people"][person] = dict(subject=identity, client=identity, roles=[profile])
    write(root / "breg/registry.yaml", model)
    tests = read(starter / "tests/journeys.yaml")
    tests["journeys"] = [dict(id="empty-inventory", steps=[dict(
        id="list", actor="inspector", recordType="slot", accessProfile="inventory_inspect",
        claims=dict(principal="inventory-inspector", actorKind="human", scopes=["registry:inventory:inspect"]),
        request={"type": "list"}, expect=dict(outcome="success", status=200, count=0)
    )])]
    write(root / "breg/tests/journeys.yaml", tests)
    return service, dev, ("breg", "inspector", "/v1/records/slots")


def inventory_variants(registry_meta):
    if registry_meta["id"] != "inventory":
        raise ValueError("unexpected register")
    common = dict(source="inventory", registryRevision=registry_meta["revision"])
    record = dict(recordType="slot", route="slots", dataset="warehouse")
    fields = dict(serial="serial", label="label", quantity="quantity")
    revisions = {a["id"]: a["revision"] for a in registry_meta["actions"]}

    def action(name, inputs, targets, effects):
        inputs = dict(inputs)
        inputs["serial" if name == "create_slot" else "movement"] = "businessId"
        config = dict(name=name, definitionRevision=revisions[name], inputs=inputs, targets=targets,
                      effects=effects)
        return dict(settings=dict(action=name), register=dict(**common, action=config))

    def projection(name, **kwargs):
        config = dict(**record, recordId="recordId", identity="slot", version="version", fields=fields,
                      status="current", **kwargs)
        return dict(settings=dict(projection=name), register=dict(**common, read=config))

    def group(name, request, size=1, pages=4):
        config = dict(**record, identity="slot", version="version", fields=fields, request=request, status="loaded",
                      output="slots", pageSize=size, maximumPages=pages, maximumItems=4, maximumBytes=32768)
        return dict(settings=dict(projection=name), register=dict(**common, collection=config))

    changes = dict(recordType="slot", recordId="slot", revision="version")
    target = dict(**record, field="quantity")
    return dict(
        slot=projection("slot"), historic=projection("historic", historical=True, revision="version"),
        create_slot=action("create_slot", fields, {}, dict(slot=changes)),
        relabel=action("relabel", dict(slotId="slot", label="label", movement="movement"),
                       dict(slotId=target), dict(slot=dict(**changes, target="slotId"))),
        move_unit=action("move_unit", dict(fromId="fromSlot", intoId="intoSlot", movement="movement"),
                         dict(fromId=target, intoId=target),
                         dict(debit=dict(recordType="slot", target="fromId", recordId="fromSlot",
                                         revision="fromVersion"),
                              credit=dict(recordType="slot", target="intoId", recordId="intoSlot",
                                          revision="intoVersion"))),
        pair=group("pair", dict(type="batch", ids=["fromSlot", "intoSlot"]), size=2, pages=1),
        search=group("search", dict(type="query", snapshot=False, equals=dict(label="label"))),
        snapshot=group("snapshot", dict(type="query", snapshot=True, equals={})),
    )


def _inventory_installation(project, service, env, host):
    """Resolve the selected operations against BReg's caller-filtered contract."""
    import hashlib

    counting = project.name == "stocktaking"
    if counting:
        profiles = dict(read="inventory_read", detail="inventory_case", related="inventory_search")
        variants = stocktaking_variants(service.request(
            "breg", "/v1/registry?accessProfile=inventory_case", "case-worker")[1])
        selection = [("read", [variants[n] for n in ("slot", "historic", "pair", "linked", "snapshot", "search")],
                      "read-worker"),
                     ("detail", [variants["proposal"], variants["retained"]], "case-worker"),
                     ("related", [variants["related"]], "search-worker")]
    else:
        profiles = dict(read="inventory_read", action="inventory_write")
        variants = inventory_variants(service.request(
            "breg", "/v1/registry?accessProfile=inventory_write", "write-worker")[1])
        action = [dict(variants[name], settings=dict(action=name, projection=projection))
                  for name, projection in [("create_slot", "from"), ("create_slot", "into"), ("relabel", "from")]]
        action.append(variants["move_unit"])
        selection = [("read", [variants["slot"]], "read-worker"), ("action", action, "write-worker")]
    operations = {}
    providers = {}
    for alias, identity in (("register", "breg.inventory"), ("intake", "service." + project.name)):
        raw = (project / "contracts/providers" / (identity + ".json")).read_bytes()
        ref = alias.upper() + "_EXPORT"
        env[ref] = raw.decode()
        providers[alias] = dict(provider=identity, contractRef="secret:env/" + ref,
                                expectedDigest="sha256:" + hashlib.sha256(raw).hexdigest())
    providers["register"].update(endpoint=service.origins["breg"], audience="urn:example:inventory",
                                 operations=operations)
    for name, selected, person in selection:
        ref = name.upper() + "_TOKEN"
        env[ref] = service.token(person)["Authorization"].split(" ", 1)[1]
        operations[name] = dict(host.grant(profiles[name], "inventory-worker", ref), variants=selected)
    config = dict(apiVersion="id.registrystack.org/formats/flow/installation/v1alpha1",
                  kind="FlowInstallation", capabilityVersion=2,
                  workLimits=dict(rows=100, predicates=1000, tables=4, bytes=1048576),
                  secretProviders=dict(environment={}), providers=providers, hooks={})
    roles = {"counter-intake": host.role(flow=["intake"]), "flow-operator": host.role(flow=["inspect"]),
             "inventory-worker": host.role(breg=list(profiles.values()))}
    return config, roles


def _inventory_order(hosted, host, body, *, process="transfer"):
    path = "/v1/flows/" + process + "/runs"
    key = body["movement"] if process == "transfer" else body["proposal"]
    headers = {"Authorization": "Bearer " + host.env["INTAKE"], "Idempotency-Key": process + "-" + key}

    def post():
        return hosted.exchange(host.origin, path, headers, method="POST", body=body, expected=(202,))[1]

    first = post()
    assert post() == first
    return first


def _inventory_receipt(host, service, body, admission):
    result = host.completed(admission, "moved", None)
    output = host.output(result)
    assert set(output) == {"fromSlot", "intoSlot"}
    assert output["fromSlot"] != output["intoSlot"]
    for field, rev, serial, label, quantity in (
            ("fromSlot", 3, "fromSerial", "updated", 0), ("intoSlot", 2, "intoSerial", "label", 1)):
        path = "/v1/records/slots/" + output[field] + "?accessProfile=inventory_inspect"
        row = service.request("breg", path, "inspector")[1]
        assert row["data"]["revisionId"] == str(rev)
        assert row["data"]["domainData"] == dict(serial=body[serial], label=body[label], quantity=quantity,
                                   movement=body["movement"])
    listing = service.request("breg", "/v1/records/slots?accessProfile=inventory_inspect", "inspector")[1]
    assert len(listing["items"]) == 2
    print("BReg confirmed two distinct creates, one update and both stock changes", flush=True)


def _conflicting_order(hosted, host, service, body):
    """The source must not open when the destination serial is already claimed."""
    from uuid import uuid4

    for serial in (body["intoSerial"], "R-388"):
        second = dict(body, fromSerial="R-388", intoSerial=serial,
                      change=str(uuid4()), movement=str(uuid4()))
        admission = _inventory_order(hosted, host, second)
        hosted.wait_for(lambda: host.status(admission)["state"] == "blocked", 90)
        status = host.status(admission)
        assert status["reason"] == "duplicate-business-key" and "output" not in status
        assert _inventory_order(hosted, host, second) == admission
        rows = service.request("breg", "/v1/records/slots?accessProfile=inventory_inspect", "inspector")[1]
        assert len(rows["items"]) == 2, "one half of a known duplicate pair reached the owner"
    # The rejected pair must not spend the previously unused serial.
    fresh = dict(body, fromSerial="R-388", intoSerial="R-389",
                 change=str(uuid4()), movement=str(uuid4()))
    accepted = _inventory_order(hosted, host, fresh)
    result = host.completed(accepted, "moved", None)
    output = host.output(result)
    for field, serial in (("fromSlot", "fromSerial"), ("intoSlot", "intoSerial")):
        path = "/v1/records/slots/" + output[field] + "?accessProfile=inventory_inspect"
        row = service.request("breg", path, "inspector")[1]
        assert row["data"]["domainData"]["serial"] == fresh[serial]
    print("Both conflicts blocked before creation and the unused serial remained available", flush=True)


def exercise_inventory(args):
    _exercise_register(args, "inventory")


def exercise_stocktaking(args):
    _exercise_register(args, "stocktaking")


def _exercise_register(args, variant, *, project=None):
    """Exercise the installed binary and its enrolled BReg instance without Casework."""
    import os
    import secrets
    import socket
    import tempfile
    from contextlib import ExitStack
    from pathlib import Path
    import hosted
    from register_loss import check_reads, check_recovery, interrupt

    with tempfile.TemporaryDirectory(prefix=variant + "-") as work, ExitStack() as stack:
        root = Path(work)
        pg = root / "database"
        pg.mkdir(mode=0o700)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            address = "127.0.0.1:" + str(sock.getsockname()[1])
        origin = "http://" + address
        db = stack.enter_context(hosted.database(pg, args.postgres_bin_dir))
        service = stack.enter_context(hosted.launch(variant, args.bin_dir, args.postgres_bin_dir,
                                                   hook_origin=origin))
        env = {name: os.environ[name] for name in ("PATH", "HOME", "LD_LIBRARY_PATH", "TMPDIR")
               if name in os.environ}
        env.update(hosted.operator(documents=True), DATABASE=db["RSTACK_DEV_DATABASE_URL"],
                   CA=Path(db["RSTACK_DEV_DATABASE_CA"]).read_text(), AUDIT_KEY=secrets.token_hex(32))
        project = project or Path(__file__).resolve().parents[1] / "examples" / variant
        report = hosted.run([args.flow_bin_dir / "flow", "build", project, "--output", root / "package",
                             "--format", "json"], env)
        if args.expected_digest and args.expected_digest != report["digest"]:
            raise ValueError("unexpected inventory digest")
        print(variant, "package", report["digest"], flush=True)
        config, roles = _inventory_installation(project, service, env, hosted)
        settings = hosted.runtime(root, report["digest"], address)
        settings["clients"]["counter-intake"] = dict(
            role="counter-intake", scopes={"flow:start": "start", "flow:own": "read-own",
                                           "flow:result": "read-result"})
        if variant == "stocktaking":
            body = _stocktake(service)
        else:
            body = read(project / "examples/transfer.json")["input"]
        seen = moved = release = None
        if args.recovery or variant == "stocktaking":
            endpoint, seen, moved, release = stack.enter_context(
                interrupt(service, body, observing=variant == "stocktaking"))
            config["providers"]["register"]["endpoint"] = endpoint
        write(root / "installation.yaml", config)
        write(root / "runtime.yaml", settings)
        write(root / "service.yaml", dict(apiVersion="id.registrystack.org/formats/rstack/service/v1alpha1",
                                         kind="RStackService", roles=roles))
        command = [args.flow_bin_dir / "flow-host", "--posture", "development",
                   "--runtime", root / "runtime.yaml", "--installation", root / "installation.yaml"]
        host = hosted.Host(origin, command, env, None)
        host.cli("capabilities")
        hosted.run(command + ["capabilities"], {**env, "REGISTER_EXPORT": env["REGISTER_EXPORT"] + " "},
                   denied=True)
        host.cli("migrate")
        plan = host.cli("plan")
        print(variant, "plan", plan["planDigest"], flush=True)
        host.cli("apply", "--approved-plan", "different", "--operator", "supervisor", denied=True)
        host.cli("apply", "--approved-plan", plan["planDigest"], "--operator", "supervisor")
        with hosted.serving(command, env, origin):
            if variant == "stocktaking":
                admission = _inventory_order(hosted, host, body, process="count")
                terminal = host.completed(admission, "counted", None)
                assert host.output(terminal) == dict(current="East", former="West", latest=False)
                assert _inventory_order(hosted, host, body, process="count") == admission
                assert seen is not None
                check_reads(seen, body)
                print("Verified current, retained and grouped Record and Proposal reads", flush=True)
                return
            admission = _inventory_order(hosted, host, body)
            if args.recovery:
                assert moved is not None
                completed = moved.wait(90)
                assert completed
            else:
                _inventory_receipt(host, service, body, admission)
                _conflicting_order(hosted, host, service, body)
        if args.recovery:
            assert release is not None and seen is not None
            release.set()
            with hosted.serving(command, env, origin):
                assert _inventory_order(hosted, host, body) == admission
                _inventory_receipt(host, service, body, admission)
                check_recovery(seen)
                print("Verified absence before retry and two receipt-only recoveries across restart", flush=True)


def stocktaking(root):
    """The clerk alone writes inventory. The Flow worker has three separate read scopes."""
    service, dev, probe = inventory(root)
    model = read(root / "breg/registry.yaml")
    profiles = model["accessProfiles"]
    del profiles["inventory_write"], service["roles"]["inventory_write"], dev["people"]["write-worker"]
    records = model["recordTypes"]
    visible = ["serial", "label", "quantity"]
    label = _field("label", "string", minimumLength=1, maximumLength=64)
    aisle = _field("aisle", "reference", api="aisleId", target="aisle",
                   relationship=dict(inverseName="assignments"))
    slot = _field("slot", "reference", api="slotId", target="slot",
                  relationship=dict(inverseName="slotAssignments"))
    records["aisle"] = dict(route="aisles", primaryDataset="warehouse", mutationMode="create-only",
                            classification="restricted", fields=[label], readPaths=[
                                dict(id="members", through="assignment", to="slot", route="members")])
    records["assignment"] = dict(
        route="assignments", primaryDataset="warehouse", mutationMode="create-only", classification="restricted",
        fields=[aisle, slot], indexes=[dict(id="by-aisle", fields=["aisle"]), dict(id="by-slot", fields=["slot"])])
    profiles["inventory_read"]["permissions"]["records"].extend([
        dict(_read("aisle", ["get", "list"], ["label"]),
             readPaths=[dict(path="members", readableFields=visible)]),
        dict(_read("assignment", ["get", "list"], ["aisle", "slot"]), filterableFields=["aisle", "slot"])])
    model["actions"] = dict(suggest=dict(
        execution=dict(mode="proposal", proposal=dict(
            review=dict(type="none"), application=dict(mode="manual"), retention=dict(mode="retain"))),
        inputs=[_field("slot", "reference", api="slotId", target="slot"), label],
        commitGuards=dict(targets=[dict(input="slot", revision="unchanged")]),
        plan=dict(type="fixed", effects=[_effect("slot", dict(fromInput="slot"), "patch", label="label")])))
    targets = [dict(recordType="slot", rowBoundaries="unrestricted")]
    detail = dict(action="suggest", operations=["get"], readableInputs=["slot", "label"], targets=targets)
    clerk = dict(records=[
        dict(_read("slot", ["create", "get", "patch"], visible), writableFields=visible),
        dict(_read("aisle", ["create", "get"], ["label"]), writableFields=["label"]),
        dict(_read("assignment", ["create", "get"], ["aisle", "slot"]), writableFields=["aisle", "slot"])],
        actions=[dict(action="suggest", operations=["start"], targets=targets)],
        proposals=[dict(detail, party="owner",
                        operations=["get", "list", "submit", "edit", "cancel", "revise", "rebase", "apply"])])
    for name, person, permissions in [
        ("clerk", "clerk", clerk),
        ("case", "case-worker", dict(proposals=[detail])),
        ("search", "search-worker", dict(proposals=[
            dict(detail, operations=["get", "list"], readableInputs=["slot"])])),
    ]:
        actor = "human" if name == "clerk" else "service"
        identity = "inventory-clerk" if actor == "human" else "inventory-worker"
        role = "inventory_" + name
        grant = dict(actorKind=actor, principalClaim="sub", requiredScopes=["inventory:" + name],
                     permissions=permissions)
        if actor == "service":
            grant["requesterClients"] = [identity]
        profiles[role] = grant
        service["roles"][role] = dict(actorKind=actor, accessProfiles={"breg": [role]})
        dev["people"][person] = dict(subject=identity, client=identity, roles=[role])
    write(root / "breg/registry.yaml", model)
    return service, dev, probe


def stocktaking_variants(meta):
    if meta["id"] != "inventory":
        raise ValueError("unexpected register")
    common = dict(source="inventory", registryRevision=meta["revision"])
    definition, = [a["revision"] for a in meta["actions"] if a["id"] == "suggest"]
    record = dict(recordType="slot", route="slots", dataset="warehouse", identity="slot", version="version",
                  fields=dict(label="label", serial="serial", quantity="quantity"))
    limits = dict(maximumItems=4, maximumBytes=32768, maximumPages=4, pageSize=1)

    def projection(name, **options):
        return dict(settings=dict(projection=name), register=dict(**common, **options))

    def collection(name, request, **bounds):
        return projection(name, collection=dict(**record, output="slots", status="loaded", request=request,
                                                **dict(limits, **bounds)))

    def proposal(name, request):
        return projection(name, proposal=dict(action="suggest", definitionRevision=definition, status="loaded",
                                              maximumBytes=32768, identity="proposal", submission="submission",
                                              request=request))

    return dict(
        slot=projection("slot", read=dict(record, status="current", recordId="recordId")),
        historic=projection("historic", read=dict(record, status="historical", historical=True,
                                                  recordId="recordId", revision="version")),
        pair=collection("pair", dict(type="batch", ids=["fromSlot", "intoSlot"]), pageSize=2, maximumPages=1),
        linked=collection("linked", dict(type="relationship", sourceRecordType="aisle", sourceRoute="aisles",
                                         path="members", route="members", **{"from": "aisle"})),
        search=collection("search", dict(type="query", snapshot=False, equals=dict(label="label"))),
        snapshot=collection("snapshot", dict(type="query", snapshot=True, equals={})),
        proposal=proposal("proposal", dict(type="current", proposalId="proposalId", revision="observed",
                                          version="version", state="state",
                                          fields=dict(suggested="label", requestedSlot="slotId"))),
        retained=proposal("retained", dict(type="retained", proposalId="proposalId",
                                          submissionVersion="version", current="latest", effect="frozen")),
        related=proposal("related", dict(type="for-target", target="slot", recordType="slot", reference="slotId",
                                        version="version", state="state", output="proposals", pageSize=1,
                                        maximumItems=4, maximumPages=4)),
    )


def _stocktake(service):
    """Submit two proposals. A change to the original target blocks applying submission one."""
    import json

    def clerk(path, **kwargs):
        return service.request("breg", "/v1/" + path + "?accessProfile=inventory_clerk",
                               "clerk", **kwargs)

    def add(name, key, **fields):
        _, row, headers = clerk("records/" + name, method="POST", key=key, body={"data": fields},
                                expected=(201,))
        return row["data"]["recordId"], headers["ETag"]

    first, guard = add("slots", "first", label="West", serial="X-10", quantity=1)
    other, _ = add("slots", "other", label="West", serial="Y-40", quantity=0)
    aisle, _ = add("aisles", "aisle", label="Lakeside")
    for index, slot in enumerate([first, other]):
        add("assignments", "member-" + str(index), aisleId=aisle, slotId=slot)

    def command(identifier, op, key, body=None, expected=(200,)):
        latest = clerk("proposals/" + identifier)[1]
        link = latest["links"][op]
        return clerk("proposals/" + identifier + "/" + op, method="POST",
                     headers={"If-Match": link["ifMatch"]}, body=body or {}, key=key, expected=expected)[1]

    def proposal(key, label):
        started = clerk("actions/suggest/proposals", method="POST", key=key,
                        body=dict(input=dict(slotId=first, label=label)), expected=(201,))[1]
        return command(started["id"], "submit", key + "-submit")

    pending = proposal("suggest-first", "Lower")
    revised = clerk("records/slots/" + first, method="PATCH", key="move-slot",
                    headers={"If-Match": guard, "Content-Type": "application/json-patch+json"},
                    body=json.dumps([dict(op="replace", path="/data/label", value="East")]).encode())[1]
    assert revised["data"]["revisionId"] == "2"
    change = pending["id"]
    blocked = command(change, "apply", "stale", dict(submissionVersion=pending["submissionVersion"],
                                                       effectDigest=pending["effectDigest"]), expected=(412,))
    assert blocked["code"] == "precondition.failed"
    assert clerk("proposals/" + change)[1]["blockedReason"] == "application-rebase"
    command(change, "rebase", "fix", dict(input=dict(slotId=first, label="Upper")))
    submitted = command(change, "submit", "submit-fixed")
    assert submitted["submissionVersion"] == 2
    proposal("suggest-second", "Central")
    return dict(first=first, other=other, aisle=aisle, historic=1, label="West",
                proposal=change, observed=submitted["revision"], submission=1)
