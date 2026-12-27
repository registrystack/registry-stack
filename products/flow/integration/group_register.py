# SPDX-License-Identifier: Apache-2.0
"""A filed licence and its complete, ordered set of sites in the disposable register."""

from typing import NamedTuple
from uuid import UUID

import register_runs as register
from projects import read, write


class Site(NamedTuple):
    key: str
    version: int
    name: str


class Filing(NamedTuple):
    record: str
    sites: tuple[Site, ...]


def licensing(root, origin, service, dev, policy_digest, *, trigger="renewal"):
    """Keep the original filing, hook and approved update. Bind the decision to all sites."""
    register.licensing(root, origin, service, dev, policy_digest, answers=("file", "sites"), trigger=trigger)
    path = root / "breg/registry.yaml"
    model = read(path)
    approval = model["actions"]["renew_licence"]["commitGuards"]["approval"]
    approval["answerGroups"] = dict(sites=dict(relationship="sites", maximumItems=2))

    records = model["recordTypes"]
    records["licence"]["readPaths"] = [dict(id="sites", through="licence-site", to="site", route="sites")]
    immutable = dict(primaryDataset="licensing", mutationMode="create-only", classification="restricted")
    name = register._field("name", "string", minimumLength=1, maximumLength=64)
    licence = register._field("licence", "reference", api="licenceId", target="licence")
    site = register._field("site", "reference", api="siteId", target="site")
    records["site"] = dict(immutable, route="sites", fields=[name])
    records["licence-site"] = dict(immutable, route="licence-sites", fields=[licence, site],
                                   constraints=[dict(id="one-link", type="unique", fields=["licence", "site"])])

    profiles = model["accessProfiles"]
    profiles["licensing_clerk"]["permissions"]["records"] = [
        dict(recordType="licence", operations=["reference"], rowBoundaries="unrestricted"),
        dict(register._read("site", ["create", "get"], ["name"]), writableFields=["name"]),
        dict(register._read("licence-site", ["create", "get"], ["licence", "site"]),
             writableFields=["licence", "site"])]
    # Flow and the independent review authority read the complete path with
    # separate credentials. The invoking profile can only read status and that path.
    [filing] = profiles["licensing_read"]["permissions"]["records"]
    filing["readPaths"] = [dict(path="sites", readableFields=["name"])]
    profiles["licensing_write"]["permissions"]["records"] = [
        dict(register._read("licence", ["get"], ["status"]), readPaths=filing["readPaths"])]
    role, client = "licensing_membership", "licensing-membership"
    profiles[role] = dict(register._profile("service", "membership", records=[filing]), requesterClients=[client])
    service["roles"][role] = dict(actorKind="service", accessProfiles={"breg": [role]})
    dev["people"]["membership-worker"] = dict(subject=client, client=client, roles=[role])
    write(path, model)


def sites_variant(meta):
    """The Flow worker reads one bounded relationship through its existing read grant."""
    if meta["id"] != "licensing":
        raise ValueError("unexpected register")
    request = dict(kind="relationship", sourceRecordType="licence", sourceRoute="licences",
                   path="sites", route="sites", **{"from": "licence"})
    sites = dict(recordType="site", route="sites", dataset="licensing", output="sites", status="current",
                 identity="site", version="version", fields=dict(name="name"), request=request,
                 maximumItems=2, maximumBytes=32768, maximumPages=1, pageSize=2)
    return dict(settings=dict(projection="sites"),
                register=dict(source="licensing", registryRevision=meta["revision"], collection=sites))


def members(service, record):
    """Read the whole path, including any later addition. Never repair its order or truncate it."""
    path = f"/v1/records/licences/{record}/sites?accessProfile=licensing_membership"
    page = service.request("breg", path, "membership-worker")[1]
    meta = page["meta"]
    assert (meta["registryId"], meta["datasetId"], meta["recordTypeId"]) == ("licensing", "licensing", "site")
    assert page["pageInfo"]["nextCursor"] is None
    sites = []
    for row in page["items"]:
        key, revision, data = row["recordId"], row["revisionId"], row["domainData"]
        assert str(UUID(key)) == key and (not sites or sites[-1].key < key)
        assert revision == str(int(revision)) and 0 < int(revision) <= 9007199254740991
        assert set(data) == {"name"}
        sites.append(Site(key, int(revision), data["name"]))
    return tuple(sites)


def _link(service, record, name):
    def create(route, **fields):
        path = f"/v1/records/{route}?accessProfile=licensing_clerk"
        row = service.request("breg", path, "clerk", method="POST", expected=(201,),
                              key=f"{route}-{record}-{name}", body=dict(data=fields))[1]["data"]
        assert row["domainData"] == fields and row["revisionId"] == "1"
        return row["recordId"]

    key = create("sites", name=name)
    create("licence-sites", licenceId=record, siteId=key)
    return Site(key, 1, name)


def file_renewal(service, number, category, proposed):
    """Create both links before filing can emit the signed renewal event."""
    def post(action, body, key=None):
        return service.request("breg", "/v1/actions/" + action, "clerk", method="POST", body=body, key=key)[1]

    def invoke(action, command, key):
        receipt = post(action, command, key)
        original = post(action, dict(lookupReceipt=command), key)
        assert receipt == original
        return receipt["results"]["licence"]

    initial = dict(registrationNumber=number, category=category, currentExpiry=register.CURRENT)
    created = invoke("create_licence", dict(input=initial), "create-" + number)
    record = created["recordId"]
    assert created["revision"] == 1
    sites = tuple(sorted(_link(service, record, name) for name in ("A", "B")))
    assert members(service, record) == sites

    target = dict(licenceId=record)
    conditions = post("file_renewal/target-conditions", dict(input=target))
    command = dict(input=dict(target, proposedExpiry=proposed), preconditions=conditions["preconditions"])
    filed = invoke("file_renewal", command, "file-" + number)
    assert (filed["recordId"], filed["revision"]) == (record, 2)
    row = register.inspect_licence(service, record)
    assert (row["recordId"], row["revisionId"]) == (record, "2")
    for key, value in dict(initial, proposedExpiry=proposed, status="filed").items():
        assert row["domainData"][key] == value
    assert members(service, record) == sites
    return Filing(record, sites)


def add_site(service, filing):
    """After approval, the clerk changes only membership while the licence stays filed."""
    record, sites = filing
    before = register.inspect_licence(service, record)
    assert (before["recordId"], before["revisionId"], before["domainData"]["status"]) == (record, "2", "filed")
    assert len(sites) == 2 and members(service, record) == sites
    added = _link(service, record, "C")
    current = members(service, record)
    assert current == tuple(sorted((*sites, added)))
    assert register.inspect_licence(service, record) == before
    return current
