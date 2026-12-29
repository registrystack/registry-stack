# SPDX-License-Identifier: Apache-2.0
"""Install the reviewed project and inspect only its disposable, read-only ledger."""
import json
import subprocess
from types import SimpleNamespace
import uuid

import hosted
from delivery import digest, reject_leaks
from issuance_runs import create_host, host_environment
from procedure_upgrade import ledger
from projects import read, write
from receiver import wait_for
from services import exchange

from . import project
from .owners import FIELDS, SYSTEM


def install(args, root, stack, register, revision, profiles, endpoint=None, resource=None, token=None, keys=None):
    package = project.build(args.flow_bin_dir / "flow", root)
    address, origin, env = host_environment(args, root, stack)
    env.update(hosted.operator(documents=True, recovery=True))
    env["READ_TOKEN"] = register.token("read-worker", "breg")["Authorization"].split(" ", 1)[1]
    dev = read(register.source / "dev.yaml")
    filing = dict(subject="filing", initiator="applicant", issuer=dev["issuer"], principalClaim="sub",
                  issuerField=SYSTEM[0], claimField=SYSTEM[1], subjectField=SYSTEM[2],
                  firstSubmittedAt=SYSTEM[3], subjectFields=list(FIELDS.values()))
    projection = dict(recordType="licence", route="licences", dataset="licensing", recordId="recordId",
                      revision="revision", status="current", fields=FIELDS, filing=filing)
    variant = dict(settings=project.READ, register=dict(source="licensing", registryRevision=revision,
                                                       read=projection))
    worker = project.WORKER
    grant = dict(hosted.grant("licensing_read", worker, "READ_TOKEN"), variants=[variant])
    providers = {}
    for alias, identity in read(root / "flow/flow.yaml")["connections"].items():
        raw = (root / "flow/contracts/providers" / (identity + ".json")).read_bytes()
        ref = alias.upper() + "_EXPORT"
        env[ref] = raw.decode()
        providers[alias] = dict(provider=identity, contractRef="secret:env/" + ref,
                                expectedDigest=digest(raw))
    providers["register"].update(endpoint=register.origins["breg"], audience=dev["audiences"]["breg"],
                                 operations=dict(read=grant))
    operations = {}
    for name, profile in profiles.items():
        owner = hosted.grant(profile["accessProfile"], worker, "EVIDENCE_TOKEN")
        operations[name] = dict(owner, variants=[dict(settings=dict(evidence=name), evidence=profile)])
    access = dict(breg=["licensing_read"])
    if profiles:
        providers["authority"].update(endpoint=endpoint, audience=resource, operations=operations)
        access["evidence"] = sorted({v["accessProfile"] for v in profiles.values()})
        env.update(EVIDENCE_TOKEN=token, EVIDENCE_KEYS=keys)
    write(root / "installation.yaml",
          dict(apiVersion=project.PREFIX + "installation/v1alpha2", kind="FlowInstallation",
               capabilityVersion=2, workLimits=dict(rows=100, predicates=1000, tables=4, bytes=1048576),
               secretProviders=dict(environment={}), providers=providers, hooks={}))
    roles = {"counter-intake": hosted.role(flow=["intake"]), "flow-operator": hosted.role(flow=["inspect"]),
             worker: hosted.role(**access)}
    host = create_host(args, root, env, address, origin, None, roles, package)
    runtime = read(root / "runtime.yaml")
    runtime["clients"]["counter-intake"] = dict(role="counter-intake", scopes={"flow:start": "start",
                                             "flow:own": "read-own", "flow:result": "read-result"})
    runtime["clients"]["supervisor"]["scopes"]["flow:withdraw"] = "withdraw"
    write(root / "runtime.yaml", runtime)
    host.cli("capabilities")
    ref = "AUTHORITY_EXPORT" if profiles else "REGISTER_EXPORT"
    hosted.run(host.command + ["capabilities"], {**env, ref: env[ref] + " "}, denied=True)
    host.cli("migrate")
    if "offer" in profiles:
        check_retired_offer(host, root)
    plan = host.cli("plan")
    assert plan["packageDigest"] == package and plan["inventory"]["active"] is None
    assert set(plan["operations"]) == {"register.read", *("authority." + k for k in profiles)}
    for process in plan["processes"].values():
        for step in process["steps"].values():
            alias = step["operation"].split(".")[0]
            assert step["providerDigest"] == providers[alias]["expectedDigest"]
            assert step["serviceRole"] == worker
    host.cli("apply", "--approved-plan", "different", "--operator", "supervisor", denied=True)
    release = host.cli("apply", "--approved-plan", plan["planDigest"], "--operator", "supervisor")
    return SimpleNamespace(host=host, root=root, package=package, activation=release["activation"],
                           profiles=profiles, binding=plan["bindingRevision"])


def check_retired_offer(host, root):
    """Only prior deployments can retain a private operation past its horizon."""
    retired = read(root / "installation.yaml")
    variant, = retired["providers"]["authority"]["operations"]["offer"]["variants"]
    variant["evidence"]["operations"]["availableUntil"] = 1
    path = root / "retired.yaml"
    write(path, retired)
    previous = host.command.copy()
    previous[previous.index("--installation") + 1] = path

    def rejected(command, code):
        result = subprocess.run(command, env=host.env, capture_output=True, timeout=90, check=False)
        assert result.returncode == 1 and json.loads(result.stderr)["code"] == code

    rejected(previous + ["plan"], "flow.deployment.incompatible")
    rejected([previous[0], "--posture", "development", "--installation", path,
              "catalogue", "--service", root / "service.yaml", "--for-check", root / "retired.json"],
             "flow.target.unsupported")
    paired = host.command + ["--prior-installation", path, "plan", "--prior", root / "runtime.yaml"]
    review = hosted.run(paired, host.env)
    old, = review["priorBindingRevisions"]
    assert old != review["bindingRevision"] and not review["inventory"]["incompatible"]


def serve(site):
    return hosted.serving(site.host.command, site.host.env, site.host.origin)


def admit(site, process, filing):
    headers = {"Authorization": "Bearer " + site.host.env["INTAKE"], "Idempotency-Key": str(uuid.uuid4())}

    def submit():
        return exchange(site.host.origin, f"/v1/flows/{process}/runs", headers, method="POST",
                        body=filing, expected=(202,))[1]

    admission = submit()
    assert submit() == admission
    return admission


def terminal(site, admission, outcome, *, state="completed"):
    def poll():
        status = site.host.status(admission)
        # The reason stays unknown while the worker schedules and dispatches
        # the next read. The run timer may clear before the hold is projected.
        if state == status["state"] == "blocked" and status["reason"] == "unknown":
            assert not status["receipt"] and not status["outcome"] and "output" not in status
            return None
        if status["state"] in ("completed", "failed", "blocked", "cancelled"):
            return status
        return None

    end = wait_for(poll, 100)
    assert end["state"] == state and end["outcome"] == outcome
    assert end["run"] == admission["run"] and end["version"] == admission["version"]
    assert "output" not in end
    cli = site.host.cli("call", "--token-ref", "secret:env/OPERATOR", "status", admission["run"])
    assert cli["state"] == state and cli["receipt"] == end["receipt"]
    if state == "blocked":
        assert end["reason"] == cli["reason"] == "attempt-budget" and not end["receipt"]
    else:
        assert end["receipt"] and end["receipt"] != admission["receipt"]
    return end


def effects(site, admission, filing, end=None):
    run = admission["run"]
    with ledger(site) as db:
        pins = db.execute(
            "SELECT activation_id::text, package_digest, binding_revision, admission_receipt::text "
            "FROM registry_flow.flow_runs JOIN registry_flow.flow_activations USING(activation_id) "
            "JOIN registry_flow.flow_packages USING(activation_id) WHERE run_id=%s", (run,)).fetchall()
        assert pins == [(site.activation, site.package, site.binding, admission["receipt"])]
        rows = db.execute(
            "SELECT request #>> '{call,step}',operation_key,request,attempts,phase,acceptance,output,evidence,"
            "reason,next_check,leased_until "
            "FROM registry_flow.flow_effects WHERE run_id=%s", (run,)).fetchall()
    result = {step: SimpleNamespace(key=key, request=req, attempts=attempts, phase=phase,
                                    acceptance=accepted, output=output, proof=proof,
                                    reason=reason, next_check=next_check, leased_until=leased_until)
              for step, key, req, attempts, phase, accepted, output, proof, reason, next_check, leased_until in rows}
    assert len(rows) == len(result) == len({row.key for row in result.values()})
    load = result["load"]
    assert load.attempts == 1 and load.phase == "confirmed" and load.output["status"] == "current"
    assert load.proof["selection"] == FIELDS and not load.proof["historical"]
    assert all(load.proof[k] == v for k, v in filing.items())
    assert all(load.proof["facts"][v] == load.output[k] for k, v in FIELDS.items())
    assert load.output["filing"] == project.fingerprint(load.proof["submission"])
    reject_leaks([admission, end], filing["recordId"], *load.proof["facts"].values(),
                 load.proof["submission"]["initiator"]["subject"], "PRIVATE_ADDRESS_CANARY_DO_NOT_RELEASE")
    for step, effect in result.items():
        req = effect.request
        assert req["operationKey"] == effect.key and req["bindingRevision"] == site.binding
        assert req["run"] == run and req["serviceRole"] == project.WORKER
        occurrence = req["protected"]["occurrence"]
        assert occurrence["run"] == run and occurrence["step"] == step
        assert req["step"] == project.fingerprint(["flow.occurrence/2", occurrence])
        assert effect.key == project.fingerprint(["flow.effect/2", "town", "filings", occurrence,
                                                 req["operation"], req["destination"], "business"])
        if step == "load":
            continue
        name = req["call"]["evidence"]
        assert req["call"] == dict(step=step, operation="authority." + name, evidence=name, values={})
        cfg = site.profiles[name]
        profile = project.fingerprint(cfg)
        request = project.fingerprint(["evidence/1", profile, site.binding, effect.key,
                                       req["protected"]["occurrence"], req["call"], load.key,
                                       load.output["filing"]])
        if effect.acceptance:
            binding = effect.acceptance["binding"]
            assert binding["key"] == effect.key and binding["requestDigest"] == request
            assert binding["profileDigest"] == profile and binding["handle"]
            reject_leaks([admission, end], binding["handle"])
        if effect.phase == "confirmed":
            proof = effect.proof
            assert proof["key"] == effect.key and proof["requestDigest"] == request
            assert proof["questionDigest"] == cfg["questionDigest"] and proof["profileDigest"] == profile
            assert proof["filingDigest"] == load.output["filing"]
            result_data = ([effect.output, proof["verifiedAt"], proof["usableUntil"]]
                           if name == "status" else effect.output)
            assert proof["resultDigest"] == project.fingerprint(result_data)
    return result
