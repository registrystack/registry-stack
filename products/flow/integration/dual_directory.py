# SPDX-License-Identifier: Apache-2.0
"""Owner definitions, reviewed exports and disposable bindings for dual.py."""

from contextlib import contextmanager
from hashlib import sha256
import json
import os
import shutil
import subprocess

from hosted import grant, role
from licensing import report
from projects import PRODUCTS, read, write
from services import Owners, PLATFORM, database

BASE = PRODUCTS / "flow"
PROJECT = BASE / "examples/directory-check"
OWNERS = BASE / "owners/directory-check"
MAPPINGS = BASE / "mappings/directory-check"


def author(root, binaries, expected):
    """Regenerate the two owner exports from original native reports before building."""
    flow = binaries / "flow"
    project = shutil.copytree(PROJECT, root / "authored", ignore=shutil.ignore_patterns("breg.*.json"))
    for name in ("branches", "counters"):
        source = OWNERS / name
        revision = report(binaries / "bregctl", "check", source)["registryRevision"]
        native = root / (name + "-model.json")
        with native.open("xb") as output:
            subprocess.run([binaries / "bregctl", "explain", "model", source, "--format", "json"],
                           stdout=output, stderr=subprocess.PIPE, timeout=60, check=True)
        path = project / "contracts/providers" / ("breg." + name + ".json")
        result = report(flow, "export", MAPPINGS / (name + ".json"), "--owner-report", native,
                        "--output", path)
        assert path.read_bytes() == (PROJECT / path.relative_to(project)).read_bytes()
        pin = read(path)["operations"]["read"][0]["native"]
        assert pin["project"] == name and pin["revision"] == revision
        print("Owner", name, revision, "export", result["digest"])
    report(flow, "check", project, "--deny-warnings")
    report(flow, "test", project, "--deny-warnings")
    # The two operation names and output types coincide. Their inputs still cannot be swapped.
    wrong = shutil.copytree(project, root / "wrong-source")
    bpmn = wrong / "processes/compare.bpmn"
    bpmn.write_text(bpmn.read_text().replace("start.counterId", "start.branchId"))
    result = subprocess.run([flow, "check", wrong, "--format", "json"], capture_output=True,
                            timeout=60, check=False)
    assert result.returncode == 1
    assert any(d["code"] == "flow.mapping.origin" and d["field"] == "counter.recordId"
               for d in json.loads(result.stdout)["diagnostics"])
    print("Checker refused wrong Record source for counter.recordId")
    package = root / "package"
    digest = report(flow, "build", project, "--output", package, "--deny-warnings")["digest"]
    report(flow, "verify", package, "--digest", expected or digest, "--deny-warnings")
    print("Verified package", digest)
    return project, digest


@contextmanager
def launch_owner(root, name, binaries, postgres):
    """One BReg per run, each with its own roles, issuer and verified TLS database."""
    source = root / "service"
    shutil.copytree(OWNERS / name, source / "breg")
    assert read(source / "breg/registry.yaml")["project"]["id"] == name
    singular = {"branches": "branch", "counters": "counter"}[name]
    roles, people = {}, {}

    def add(person, identity, profile):
        roles[person] = dict(actorKind="human" if person == "editor" else "service",
                             claims=["jurisdiction"], accessProfiles={"breg": [profile]})
        people[person] = dict(subject=identity, client=identity, roles=[person],
                              claims={"breg": {"jurisdiction": "town"}})

    add("editor", singular + "-editor", "edit-" + name)
    add("reader", singular + "-reader", "read-" + name)
    if name == "counters":
        add("limited", "jurisdiction-reader", "read-jurisdiction")
    write(source / "service.yaml", dict(apiVersion="id.registrystack.org/formats/rstack/service/v1alpha1",
                                       kind="RStackService", roles=roles,
                                       products={"breg": {"projects": {"breg": {"path": "breg"}}}}))
    write(source / "dev.yaml", dict(apiVersion="id.registrystack.org/formats/rstack/dev/v1alpha1",
                                   kind="RStackDev", issuer=f"https://identity.{name}.example.test",
                                   audiences={"breg": "urn:example:" + name}, people=people,
                                   journeyFile="dev-journeys.yaml"))
    probe = dict(id="list", product="breg", **{"as": "editor"}, method="GET",
                 path="/v1/records/" + name, expect={"status": 200})
    write(source / "dev-journeys.yaml", dict(apiVersion="id.registrystack.org/formats/rstack/journeys/v1alpha1",
                                            kind="RStackJourneys", journeys=[dict(id="empty", steps=[probe])]))
    state = root / "runs"
    env = {k: os.environ[k] for k in ("PATH", "HOME", "LD_LIBRARY_PATH", "TMPDIR") if k in os.environ}
    env.update(RSTACK_DEV_STATE_DIR=str(state), RSTACK_BREG_BIN=str(binaries / "breg"),
               RSTACK_BREGCTL_BIN=str(binaries / "bregctl"))
    with database(root, postgres) as db:
        env.update(db)
        try:
            yield Owners(source, binaries, env)
        finally:
            for run in PLATFORM["live_runs"](state):
                PLATFORM["dev"](binaries, env, source, "stop", run.name)
            PLATFORM["nothing_left_behind"](state)


def installation(project, owners, env):
    providers = {}
    for alias, identity in read(project / "flow.yaml")["connections"].items():
        raw = (project / "contracts/providers" / (identity + ".json")).read_bytes()
        ref = alias.upper() + "_EXPORT"
        env[ref] = raw.decode()
        provider = dict(provider=identity, contractRef="secret:env/" + ref,
                        expectedDigest="sha256:" + sha256(raw).hexdigest())
        providers[alias] = provider
        if alias == "intake":
            continue
        owner = owners[alias]
        profile = "read-" + alias
        info = owner.request("breg", "/v1/registry?accessProfile=" + profile, "reader")[1]
        op, = json.loads(raw)["operations"]["read"]
        pin = op["native"]
        assert info["id"] == alias and info["revision"] == pin["revision"]
        record = read(owner.source / "breg/registry.yaml")["recordTypes"][pin["recordType"]]
        selection = dict(recordType=pin["recordType"], route=record["route"], dataset=record["primaryDataset"],
                         recordId="recordId", status="current", fields=pin["outputs"])
        register = dict(source=alias, registryRevision=info["revision"], read=selection)
        variant = dict(settings=op["settings"], register=register)
        ref = alias.upper() + "_TOKEN"
        env[ref] = owner.token("reader")["Authorization"].split(" ", 1)[1]
        operation = dict(grant(profile, "directory-worker", ref), variants=[variant])
        audience = read(owner.source / "dev.yaml")["audiences"]["breg"]
        provider.update(endpoint=owner.origins["breg"], audience=audience,
                        operations={"read": operation})
    roles = {"counter-intake": role(flow=["intake"]), "flow-operator": role(flow=["inspect"]),
             "directory-worker": role(branches=["read-branches"], counters=["read-counters", "read-jurisdiction"])}
    config = dict(apiVersion="id.registrystack.org/formats/flow/installation/v1alpha2",
                  kind="FlowInstallation", capabilityVersion=2,
                  workLimits=dict(rows=100, predicates=1000, tables=4, bytes=1048576),
                  secretProviders=dict(environment={}), providers=providers, hooks={})
    return config, roles
