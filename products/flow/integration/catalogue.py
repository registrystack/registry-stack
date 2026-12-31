# SPDX-License-Identifier: Apache-2.0
"""Export only the host's filtered choices for a blank local authoring exercise."""

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from hosted import grant, role
from human_runs import human_variant, ISSUER, WORKER
from register_runs import variants
from projects import write
from services import STACK

RESOURCES = STACK / "products/flow/examples/issuance/contracts/providers"
PINS = {
    "breg.licensing": "74ff3f854d47fd34ec289fbcc524ab28ecf1e3c199232eac7bc70e75b6e3e6e3",
    "casework.licensing": "6ac446751f1f3baec114c5195ebfbae05ad9f5611c3072e6c42fb87097dfab46",
    "documents.licensing": "2fc9f258f6de577b4281be37c55d84a7672d829cd43b0b7acee90b78bfe00f4e",
    "messaging.licensing": "69637d83a281820dda94ebe42eaef955ce74e087376f78ae9a5b50898da135bb",
    "render.licensing": "cf57a717547d03d95d431f6dc8602e3da691f7ecbe82edced2a5b1aa506030c6",
}
GRANTS = {
    "register": ("breg.licensing", "breg", "register",
                 {"read": "licensing_read", "action": "licensing_write", "issued": "licensing_issued"}),
    "offices": ("casework.licensing", "casework", "human", {"review": "licensing_producer"}),
    "renderer": ("render.licensing", "document-generation", "delivery", {"compose": "render"}),
    "store": ("documents.licensing", "documents", "delivery", {"archive": "custodian-app", "release": "custodian-app"}),
    "notices": ("messaging.licensing", "notifications", "delivery", {"deliver": "case-notices"}),
}


def contracts(identity):
    raw = (RESOURCES / (identity + ".json")).read_bytes()
    if hashlib.sha256(raw).hexdigest() != PINS[identity]:
        raise ValueError("unrecognised provider export")
    return json.loads(raw)["operations"]


# The catalogue expands each selected operation with its public defaults,
# including the receipt fields of a message. Pin the complete disclosure.
CATALOGUE = "bf30155e52c504bd1a924e9141f3657592ed473547034acbfe8485ed796ec286"


def selections():
    registry = contracts("breg.licensing")
    revision = registry["read"][0]["native"]["revision"]
    policy = contracts("casework.licensing")["review"][0]["native"]["revision"]
    action = dict(id="renew_licence", revision=registry["action"][0]["native"]["actionRevision"])
    lookup, apply = variants(dict(id="licensing", revision=revision, actions=[action]), ISSUER, policy)
    lookup["register"]["read"]["fields"] = registry["read"][0]["native"]["outputs"]
    projection = dict(recordType="licence", route="licences", dataset="licensing", historical=True,
                      recordId="recordId", revision="revision", fields=registry["issued"][0]["native"]["outputs"],
                      status="issued")
    issued = dict(settings=dict(projection="issued"), register=dict(source="licensing", registryRevision=revision,
                                                                   read=projection))
    review = human_variant(dict(id="licence_renewal", version="1", digest=policy))
    return dict(read=[lookup], action=[apply], issued=[issued], review=[review]), revision


def delivery_choice(op, contract):
    # The catalogue needs the shape of the selection. No package is activated.
    settings = contract["settings"]
    digest = "sha256:" + "1" * 64
    if op == "compose":
        binding = dict(type="render", packageDigest=digest)
    elif op == "deliver":
        binding = dict(type="message", transport="sms-reports")
    else:
        policy = dict(id=settings["policy"], version="1", digest=digest)
        binding = (dict(type="store", policy=policy, custodian="office", contentRole="rendered")
                   if op == "archive" else dict(type="grant", policy=policy, custodian="office", documentRole="archived"))
    return dict(settings=settings, delivery=binding)


def check_catalogue(report):
    if hashlib.sha256(json.dumps(report, sort_keys=True).encode()).hexdigest() != CATALOGUE:
        raise ValueError("the operator catalogue did not match the permitted disclosure")


def catalogue(host):
    # There is no package, network call, listener or token in this test.
    # References to credentials are deliberately unresolved.
    env = {name: os.environ[name] for name in ("HOME", "PATH", "LD_LIBRARY_PATH", "TMPDIR")
           if name in os.environ}
    providers, profiles = {}, {}
    selected, revision = selections()
    for alias, (identity, product, component, operations) in GRANTS.items():
        definitions = contracts(identity)
        profiles[product] = sorted(set(operations.values()))
        name = alias.upper() + "_EXPORT"
        env[name] = (RESOURCES / (identity + ".json")).read_text()
        grants = {}
        for op, profile in operations.items():
            choices = ([delivery_choice(op, c) for c in definitions[op]] if component == "delivery" else selected[op])
            grants[op] = dict(grant(profile, WORKER, op.upper() + "_TOKEN"), variants=choices)
        providers[alias] = dict(provider=identity, expectedDigest="sha256:" + PINS[identity],
                                contractRef="secret:env/" + name, audience="urn:example:" + product,
                                operations=grants)
    hook = dict(provider="register", source="urn:registrystack:registry:licensing:instance:dev-catalogue-breg",
                eventType="renewal_filed", objectType="licence",
                schema="urn:breg:event-schema:licensing:licence:renewal_filed:" + revision,
                projection=dict(recordId="data.recordId", revision="revision"),
                hmacSha256KeyRef="secret:env/EVENT_KEY", replaySeconds=86400)
    config = dict(apiVersion="id.registrystack.org/formats/flow/installation/v1alpha2",
                  kind="FlowInstallation", capabilityVersion=2, secretProviders=dict(environment={}),
                  providers=providers, hooks={"request": hook})
    service = dict(apiVersion="id.registrystack.org/formats/rstack/service/v1alpha1",
                   kind="RStackService", roles={WORKER: role(**profiles)})
    with tempfile.TemporaryDirectory(prefix="authoring-") as directory:
        root = Path(directory)
        write(root / "installation.yaml", config)
        write(root / "service.yaml", service)
        command = [host, "--posture", "development", "--installation", root / "installation.yaml",
                   "catalogue", "--service", root / "service.yaml"]
        result = subprocess.run(command, env=env, capture_output=True, timeout=90, check=True)
        check_catalogue(json.loads(result.stdout))
        for key in (alias.upper() + "_EXPORT" for alias in GRANTS):
            denied = subprocess.run(command, env={**env, key: env[key] + " "}, capture_output=True,
                                    timeout=90, check=False)
            if denied.returncode <= 0 or denied.stdout:
                raise ValueError("altered export did not fail closed")
        profiles["breg"].remove("licensing_write")
        write(root / "service.yaml", service)
        denied = subprocess.run(command, env=env, capture_output=True, timeout=90, check=False)
        if denied.returncode <= 0 or denied.stdout:
            raise ValueError("missing service profile did not fail closed")
        return result.stdout


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--flow-bin-dir", type=Path, default=STACK / "target/debug")
    sys.stdout.buffer.write(catalogue(parser.parse_args().flow_bin_dir / "flow-host"))
