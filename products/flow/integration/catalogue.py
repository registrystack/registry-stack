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

from hosted import grant, hook_binding, role
from projects import write
from services import STACK

RESOURCES = STACK / "products/flow/examples/permit-resources/contracts/providers"
ROLE = "permit-worker"
PINS = {
    "breg.events": "b362dba7a2f704dc4cdca70b581a64163a4c1ec41fcee4a030d0a5950d84a31d",
    "casework.municipal": "acd92ed150c272f7254cc8dc28d319cde4df35c657f49b49086ea4d458e77709",
    "render.certificates": "dfb262ce3afadf0cb427f3273044e33f5000facd0d1a2984e92de13eed23261a",
    "documents.municipal": "c763b2fac41d96e30604a8299e2506075eb8cc43a0985719acaffe18c63b5f38",
    "messaging.counter": "ff6d91a50eda3bdf8b81058f15bba7825e48c2f4b2431cdcb12666ef56e37fb7",
}
GRANTS = {
    "register": ("breg.events", "breg", "events", {"read": "permit_review_attendance", "action": "permit_issuer"}),
    "offices": ("casework.municipal", "casework", "municipal", {"ask": "producer", "review": "producer"}),
    "renderer": ("render.certificates", "document-generation", "document-generation", {"render": "render"}),
    "store": ("documents.municipal", "documents", "documents", {"reserve_and_upload": "custodian-app", "grant": "custodian-app"}),
    "notices": ("messaging.counter", "notifications", "notifications", {"send": "case-notices"}),
}


def expected():
    return dict(providers={
        alias: dict(provider=identity, expectedDigest="sha256:" + PINS[identity],
                    operations={op: dict(role=ROLE) for op in profiles})
        for alias, (identity, _, _, profiles) in GRANTS.items()
    }, hooks={"request": dict(provider="register", eventType="application_submitted", version="1")})


def check_catalogue(report):
    if report != expected():
        raise ValueError("the operator catalogue did not match the permitted disclosure")


def catalogue(host):
    # There is no package, network call, listener or token in this test.
    # References to credentials are deliberately unresolved.
    env = {name: os.environ[name] for name in ("HOME", "PATH", "LD_LIBRARY_PATH", "TMPDIR")
           if name in os.environ}
    providers, profiles = {}, {}
    for alias, (identity, product, audience, operations) in GRANTS.items():
        raw = (RESOURCES / (identity + ".json")).read_bytes()
        if hashlib.sha256(raw).hexdigest() != PINS[identity]:
            raise ValueError("unrecognised provider export")
        profiles[product] = sorted(set(operations.values()))
        name = alias.upper() + "_EXPORT"
        env[name] = raw.decode()
        providers[alias] = dict(provider=identity, expectedDigest="sha256:" + PINS[identity],
                                contractRef="secret:env/" + name, audience="urn:example:" + audience,
                                operations={op: grant(profile, ROLE, op.upper() + "_TOKEN")
                                            for op, profile in operations.items()})
    profiles["breg"].append("permit_readback")
    _, hook = hook_binding("permits", "catalogue")
    config = dict(apiVersion="id.registrystack.org/formats/flow/installation/v1alpha1",
                  kind="FlowInstallation", secretProviders=dict(environment={}),
                  providers=providers, hooks={"request": hook})
    service = dict(apiVersion="id.registrystack.org/formats/rstack/service/v1alpha1",
                   kind="RStackService", roles={ROLE: role(**profiles)})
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
        profiles["breg"].remove("permit_issuer")
        write(root / "service.yaml", service)
        denied = subprocess.run(command, env=env, capture_output=True, timeout=90, check=False)
        if denied.returncode <= 0 or denied.stdout:
            raise ValueError("missing service profile did not fail closed")
        return result.stdout


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--flow-bin-dir", type=Path, default=STACK / "target/debug")
    sys.stdout.buffer.write(catalogue(parser.parse_args().flow_bin_dir / "flow-host"))
