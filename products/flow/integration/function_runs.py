# SPDX-License-Identifier: Apache-2.0
"""Exercise a deployed, digest-pinned JavaScript Function with a disposable service identity."""

import json
from pathlib import Path
import shutil

HERE = Path(__file__).resolve().with_suffix("")
STACK = HERE.parents[3]
SERVICE = "estimates"
HANDLER = "round_amount"
FORMAT = "id.registrystack.org/formats/flow"
WORKER = "quotation-worker"
CASES = {"zero": (0, 0), "round": (299, 200), "maximum": (1_000_000, 1_000_000)}


def project(root, pin):
    """Use one native provider contract, including the reviewed exported bundle."""
    source = root / "calculator"

    def write(path, kind, **data):
        target = source / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(dict(apiVersion=f"{FORMAT}/{kind}/v1alpha2",
                                          kind="Flow" + kind.title(), **data), indent=2) + "\n")

    estimate = dict(file="processes/round.bpmn", runDeadlineDays=1,
                    callers=dict(machine=dict(roles=["counter-intake"])),
                    asService=dict(role=WORKER, products=["analytics"]))
    provider = "functions." + SERVICE
    write("flow.yaml", "project", project=dict(id="calculator", version="1"),
          processes=dict(estimate=estimate), connections=dict(intake="service.quote", analytics=provider))
    (source / "processes").mkdir()
    shutil.copyfile(HERE / "round.bpmn", source / "processes/round.bpmn")
    amount = dict(type="integer", minimum=0, maximum=1_000_000, basis="confirmed")
    write("contracts/providers/service.quote.json", "provider", provider="service.quote", version="1",
          requests=dict(quote=dict(version="1", fields=dict(amount=amount))))
    op = dict(activity="call-external", recipient=SERVICE, purpose="quotation", function=pin,
              settings=dict(version="1"), inputs=dict(amount=amount),
              origins=dict(amount=dict(group="quote", field="amount", start=True)),
              outputs=dict(status=dict(type="code", codes=["computed"], basis="derived"),
                           rounded=dict(amount, basis="derived", publish=True)),
              recovery=dict(method="read", protection="none", maximumAttempts=1,
                            retryDelaySeconds=1, windowSeconds=30, evidenceSeconds=86400))
    write(f"contracts/providers/{provider}.json", "provider", provider=provider, version="1",
          operations={HANDLER: [op]})
    for name, (value, result) in CASES.items():
        call = dict(step="round", operation="analytics." + HANDLER, values=dict(amount=value))
        write(f"examples/{name}.json", "example", process="estimate", input=dict(amount=value),
              events=[dict(step="round", response=dict(status="computed", rounded=result))],
              expect=dict(calls=[call], end="quoted", output=dict(rounded=result)))
    return source
