# SPDX-License-Identifier: Apache-2.0
"""Regenerate the reviewed permit bindings with the installed owner tools."""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

from hosted import POLICY, hook_binding, role
from licensing import report
from permit_runs import variants
from services import STACK


def recipe(binaries):
    owner = STACK / "products/breg/examples/event-permits"
    registry = report(binaries / "bregctl", "check", owner)
    actions = report(binaries / "bregctl", "explain", "actions", owner)
    [action] = [op for op in actions["explanation"]["actions"] if op["id"] == "issue_permit"]
    issuer = "https://identity.municipal.example.test"
    lookup, issue, review = variants(registry["registryRevision"], action["revision"], issuer, POLICY)
    process, hook = hook_binding("permits", "{run}")
    del hook["hmacSha256KeyRef"]
    project = STACK / "products/flow/examples/permit"
    with tempfile.TemporaryDirectory() as temp:
        result = subprocess.run([binaries / "flow", "build", project, "--output", Path(temp) / "package",
                                 "--format", "json"], check=True, stdout=subprocess.PIPE)
        digest = json.loads(result.stdout)["digest"]

    def grant(identity, profile, selection):
        return dict(identity=identity, profile=profile, role="permit-worker",
                    attemptTimeoutMilliseconds=5000, variants=[selection])

    return dict(digest=digest, issuer=issuer, destination="submissions", process=process, hook=hook,
                roles={"permit-worker": role(breg=["permit_review", "permit_issuer"], casework=["producer"])},
                providers=dict(
                    register=dict(owner="breg", provider="breg.events",
                                  operations=dict(read=grant("read-worker", "permit_review", lookup),
                                                  action=grant("issue-worker", "permit_issuer", issue))),
                    offices=dict(owner="casework", provider="casework.municipal",
                                 operations=dict(review=grant("permit-worker", "producer", review)))))


if __name__ == "__main__":
    print(json.dumps(recipe(Path(sys.argv[1]).resolve()), indent=2))
