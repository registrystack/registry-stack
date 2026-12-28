# SPDX-License-Identifier: Apache-2.0
"""Read a rejected retained submission after Casework has settled its native BReg review."""

from hashlib import sha256
import shutil

import delivery_runs
import hosted
import reading_runs as reading
from projects import PRODUCTS, read, write

OWNER = PRODUCTS / "breg/acceptance/reviewed-evidence-journey"
ACTION = "correct-status"
PROFILE = "inventory_case"
WORKER = "inventory-worker"


def owner_project(root, _binaries, _scenario):
    source = root / "service"
    for folder in ("registry", "casework"):
        shutil.copytree(OWNER / folder, source / folder)
    service, dev = read(OWNER / "service.yaml"), read(OWNER / "dev.yaml")
    service["products"] = dev.pop("products")
    model = read(source / "registry/registry.yaml")
    # This decision does not ask for documents. No destination is installed for that hook.
    del model["actions"][ACTION]["execution"]["proposal"]["hooks"]
    grant = dict(action=ACTION, operations=["get"], readableInputs=["record", "status"],
                 targets=[dict(recordType="record", rowBoundaries="unrestricted")])
    claim = model["accessProfiles"]["review-status"]["principalClaim"]
    model["accessProfiles"][PROFILE] = dict(actorKind="service", principalClaim=claim,
                                            requiredScopes=["inventory:case"], requesterClients=[WORKER],
                                            permissions=dict(proposals=[grant]))
    service["roles"][PROFILE] = dict(hosted.role(breg=[PROFILE]), claims=[claim])
    dev["people"]["case-worker"] = dict(subject=WORKER, client=WORKER, roles=[PROFILE])
    write(source / "registry/registry.yaml", model)
    write(source / "dev.yaml", dev)
    write(source / "service.yaml", service)
    # Keep the source, claimant, staff member and producer roles from the native owner journey.
    journey = read(OWNER / "dev-journeys.yaml")
    steps = {step["id"]: step for step in journey["journeys"][0]["steps"]}
    initial = ["staff-queue", "create-record", "start-proposal", "submit-proposal", "find-task",
               "read-context-from-breg", "claim-task"]
    decision = steps["approve-correction"]
    decision["id"] = "reject-correction"
    decision["headers"].update({"If-Match": '"{{claimRevision}}"', "Idempotency-Key": "reject-correction"})
    decision["body"] = dict(decision=dict(type="reject", outcome="rejected", reason="No change warranted",
                                          publicReason="Status remains retired"))
    result = steps["read-review-result"]
    result["expect"]["json"]["/status"] = "rejected"
    result["capture"] = dict(decisionId=dict(type="pointer", pointer="/resultId"))
    settled = steps["await-source-decision"]
    settled["expect"]["json"]["/decision/status"] = "rejected"
    del settled["capture"]
    retained = dict(id="retained", product="breg", **{"as": "operator"}, method="GET",
                    path="/v1/proposals/{{proposal}}/submissions/1",
                    expect=dict(status=200, json={"/review/state": "rejected", "/review/resultId": "{{decisionId}}",
                                                  "/application/state": "rejected"}))
    journey["journeys"] = [dict(id="decline", steps=[*[steps[name] for name in initial],
                                                      decision, result, settled, retained])]
    write(source / "dev-journeys.yaml", journey)
    return source


def project(root):
    source = root / "stocktaking"
    model = read(reading.stock.STOCK / "flow.yaml")
    model["connections"]["register"] = "breg.registry"
    write(source / "flow.yaml", model)
    providers = reading.stock.STOCK / "contracts/providers"
    contracts = source / "contracts/providers"
    intake = read(providers / "service.stocktaking.json")
    request = intake["requests"]["count"]
    request["fields"] = {name: request["fields"][name] for name in ("proposal", "submission")}
    resource = dict(source="breg.registry", kind="proposal", name=ACTION)
    request["fields"]["proposal"]["resource"] = resource
    write(contracts / "service.stocktaking.json", intake)
    provider = read(providers / "breg.inventory.json")
    provider["provider"] = "breg.registry"
    current, retained = reading.details(provider)
    for variant in (current, retained):
        variant["recipient"] = "registry"
        variant["inputs"]["proposalId"]["resource"] = resource
        variant["outputs"]["proposal"]["resource"] = resource
    outputs = current["outputs"]
    del outputs["requestedSlot"]
    outputs["requestedRecord"] = dict(type="reference", basis="proposed",
                                      resource=dict(source="breg.registry", kind="record", name="record"))
    outputs["suggested"] = dict(type="code", basis="proposed", codes=["active", "retired"])
    journey = delivery_runs.Journey("count")
    journey.nodes[0] = journey.nodes[0].replace("intake.request", "intake.count")
    journey.call("request", "register", "detail", current, dict(proposalId="start.proposal"))
    journey.call("retained", "register", "detail", retained,
                 dict(proposalId="start.proposal", version="start.submission"))
    journey.end("counted", latest="retained.latest")
    provider["operations"] = journey.providers["register"]
    write(contracts / "breg.registry.json", provider)
    diagram = source / "processes/count.bpmn"
    diagram.parent.mkdir()
    diagram.write_text('<definitions xmlns="http://www.omg.org/spec/BPMN/20100524/MODEL" '
                       'xmlns:flow="urn:registry:flow:1" targetNamespace="urn:example:stocktaking">'
                       '<process id="count" isExecutable="true">\n' +
                       "\n".join(journey.nodes + journey.edges) + "\n</process></definitions>\n")
    return source


def configure(source, service, env):
    metadata = service.request("breg", "/v1/registry?accessProfile=" + PROFILE, "case-worker")[1]
    assert metadata["id"] == "registry"
    [definition] = [a["revision"] for a in metadata["actions"] if a["id"] == ACTION]

    def binding(name, request):
        proposal = dict(action=ACTION, definitionRevision=definition, status="loaded", maximumBytes=32768,
                        identity="proposal", submission="submission", request=request)
        register = dict(source="registry", registryRevision=metadata["revision"], proposal=proposal)
        return dict(settings=dict(projection=name), register=register)

    current = binding("proposal", dict(kind="current", proposalId="proposalId", version="version", state="state",
                                       fields=dict(suggested="status", requestedRecord="subjectId")))
    retained = binding("retained", dict(kind="retained", proposalId="proposalId", submissionVersion="version",
                                        current="latest", effect="frozen", review="review", application="application"))
    providers = {}
    for alias, identity in read(source / "flow.yaml")["connections"].items():
        raw = (source / "contracts/providers" / (identity + ".json")).read_bytes()
        ref = alias.upper() + "_EXPORT"
        env[ref] = raw.decode()
        providers[alias] = dict(provider=identity, contractRef="secret:env/" + ref,
                                expectedDigest="sha256:" + sha256(raw).hexdigest())
    env["DETAIL_TOKEN"] = service.token("case-worker")["Authorization"].split(" ", 1)[1]
    detail = dict(hosted.grant(PROFILE, WORKER, "DETAIL_TOKEN"), variants=[current, retained])
    providers["register"].update(endpoint=service.origins["breg"], operations=dict(detail=detail),
                                 audience=read(service.source / "dev.yaml")["audiences"]["breg"])
    config = dict(apiVersion="id.registrystack.org/formats/flow/installation/v1alpha1",
                  kind="FlowInstallation", capabilityVersion=2, secretProviders=dict(environment={}),
                  workLimits=delivery_runs.WORK_LIMITS, providers=providers, hooks={})
    roles = {"counter-intake": hosted.role(flow=["intake"]), "flow-operator": hosted.role(flow=["inspect"]),
             WORKER: hosted.role(breg=[PROFILE])}
    return config, roles


def exercise(host, root, service):
    listed = service.request("breg", "/v1/proposals?action=" + ACTION + "&accessProfile=operator", "operator")[1]
    [row] = listed["items"]
    assert not listed.get("nextCursor")

    def detail(suffix=""):
        path = "/v1/proposals/" + row["id"] + suffix + "?accessProfile=" + PROFILE
        return service.request("breg", path, "case-worker")[1]

    current, item = detail(), detail("/submissions/1")
    assert current["id"] == row["id"] and current["revision"] == row["revision"]
    assert current["state"] == row["state"] == "rejected" and current["submissionVersion"] == 1
    assert item["current"] and item["submissionVersion"] == 1 and item["effectDigest"] == current["effectDigest"]
    assert item["review"]["state"] == item["application"]["state"] == "rejected"
    assert item["review"]["resultId"] and "applicationId" not in item["application"]
    record = current["input"]["subjectId"]
    path = "/v1/records/records/" + record + "?accessProfile=operator"
    before = service.request("breg", path, "operator")[1]["data"]
    assert before["revisionId"] == "1" and before["domainData"]["status"] == "retired"
    assert current["input"] == dict(subjectId=record, status="active")
    effects = reading.observed(host, root, "rejected", dict(proposal=row["id"], submission=1), True)
    assert set(effects) == {"request", "retained"}
    reading.check_details(effects, current, item, source="registry", action=ACTION,
                          fields=dict(requestedRecord=record, suggested="active"))
    assert detail() == current and detail("/submissions/1") == item
    assert service.request("breg", path, "operator")[1]["data"] == before
    print("Matched Casework rejection", item["review"]["resultId"], "no application receipt or record change")


if __name__ == "__main__":
    reading.run(reading.arguments(), prepare=owner_project, authored=project, configure=configure, exercise=exercise)
