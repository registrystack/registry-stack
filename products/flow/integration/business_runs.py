# SPDX-License-Identifier: Apache-2.0
"""A filing and its supporting business share a register, with independent evidence."""
import register_runs as register
from projects import read, write


def extend_office(root):
    path = root / "casework/casework.yaml"
    model = read(path)
    schema = model["reviewPolicies"]["licence_renewal"]["displaySchema"]
    schema["properties"]["businessName"] = dict(type="string", minLength=1, maxLength=64)
    schema["required"].append("businessName")
    write(path, model)


def extend_register(root, service, dev, *, decision_only):
    path = root / "breg/registry.yaml"
    model = read(path)
    profiles = model["accessProfiles"]
    grants = profiles["licensing_clerk"]["permissions"]
    field = register._field
    name = field("business-name", "string", api="businessName", minimumLength=1, maximumLength=64)
    business = field("business", "reference", api="businessId", target="business")
    model["recordTypes"]["business"] = dict(route="businesses", primaryDataset="licensing",
                                             mutationMode="mutable", classification="restricted",
                                             fields=[name])
    model["recordTypes"]["licence"]["fields"].append(business)
    actions = model["actions"]
    for action, target, verb in (("register_business", {"recordType": "business"}, "create"),
                                 ("rename_business", {"fromInput": "business"}, "patch")):
        effect = register._effect("business", target, verb, **{"business-name": "business-name"})
        actions[action] = register._immediate([name] if verb == "create" else [business, name], [effect])
        grants["actions"].append(register._grant(action, "business"))
    create_grant = next(item for item in grants["actions"] if item["action"] == "create_licence")
    create_grant["targets"].append(dict(recordType="business", rowBoundaries="unrestricted"))
    create = actions["create_licence"]
    create["inputs"].append(business)
    create["plan"]["effects"][0]["set"]["business"] = dict(fromInput="business")
    review = actions["renew_licence"]
    review["inputs"].append(name)
    guard = review["commitGuards"]["approval"]
    guard["subjectFields"].append("business")
    guard["contextInputs"].append("business-name")
    for profile in ("licensing_read", "licensing_inspector"):
        records = profiles[profile]["permissions"]["records"]
        records[0]["readableFields"].append("business")
        records.append(register._read("business", ["get"], ["business-name"]))
    if decision_only:
        del service["roles"]["licensing_write"], dev["people"]["write-worker"]
    write(path, model)


def read_bindings(lookup, apply):
    initial = lookup["register"]
    initial["read"]["fields"]["businessId"] = "businessId"
    initial["read"]["filing"]["subjectFields"] = [*register.FILED, "businessId"]
    guard = apply["register"]["action"]
    guard["approval"]["subjectFields"] = [*register.FILED, "businessId"]
    guard["approval"]["contextInputs"].append("businessName")
    guard["inputs"]["businessName"] = "businessName"
    supporting = dict(recordType="business", route="businesses", dataset="licensing",
                      recordId="business", fields=dict(businessName="businessName"), status="current")
    return dict(settings=dict(projection="company"), register=dict(source=initial["source"],
                registryRevision=initial["registryRevision"], read=supporting))


def company(service, number, name, reference=None):
    """Update a supporting fact with the clerk's permission, leaving the licence revision alone."""
    def post(path, body, key=None):
        return service.request("breg", "/v1/actions/" + path, "clerk", method="POST",
                               body=body, key=key)[1]

    if reference is None:
        result = post("register_business", dict(input=dict(businessName=name)), "register-" + number)
    else:
        identity = dict(businessId=reference)
        conditions = post("rename_business/target-conditions", dict(input=identity))
        command = dict(input=dict(**identity, businessName=name), preconditions=conditions["preconditions"])
        result = post("rename_business", command, "rename-" + number)
    record = result["results"]["business"]["recordId"]
    assert reference is None or record == reference
    row = service.request("breg", "/v1/records/businesses/" + record +
                          "?accessProfile=licensing_inspector", "inspector")[1]["data"]
    assert row["domainData"] == dict(businessName=name)
    assert int(row["revisionId"]) == (2 if reference else 1)
    return record
