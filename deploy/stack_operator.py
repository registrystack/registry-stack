#!/usr/bin/env python3
"""Operate the BReg reference installation on a named Kubernetes context."""

import argparse
import contextlib
import copy
import hashlib
import json
import math
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

from state_bundle import DNS_LABEL, BundleError, capture_timestamp, file_hashes, stderr_tail, verify_capture_age

CHART = Path(__file__).resolve().parent / "helm" / "registry-stack"
PACKAGE_ANNOTATION = "registrystack.org/package-digest"
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
DNS_NAME = re.compile(r"[a-z0-9](?:[-a-z0-9.]*[a-z0-9])?")
# kubectl prints these when the API server rejected a request without storing
# anything. It reports a failed validation (422) as "The <Kind> "<name>" is
# invalid" or "The request is invalid". Any other failure, such as a server
# timeout or a lost connection, may still have created the object.
REFUSED_REQUEST = re.compile(
    r'^(?:Error from server \((?:BadRequest|Forbidden|Invalid)\)|The \S+ "[^"]*" is invalid|The request is invalid)',
    re.MULTILINE,
)
MODULES = ("breg", "appKit", "casework", "evidence")
# The public front: Session with its gateway, and the page and function host.
# They stop before the products and start after them, so nothing serves in
# front of a stopped BReg.
FRONT = ("session", "application")
# BReg and Coordinator record an operator reference only for package
# activations, as a keyed hash.
ACTIVATION_KINDS = ("apply-initial", "apply-successor")
BUNDLE_OPERATIONS = ("plan", "apply-initial", "status", "doctor")
BUNDLE_CHANGE_REFERENCE = "reviewed-change-reference"
BUNDLE_ANNOTATION = "registrystack.org/reviewed-bundle-sha256"
OPERATION_ID = "registrystack.org/operation-id"
BREG_JOB_TEMPLATE = "templates/breg-operation-job.yaml"
COORDINATOR_JOB_TEMPLATE = "templates/coordinator-operation-job.yaml"
COORDINATOR_BUNDLE_OPERATIONS = ("plan", "apply-initial", "deployment-status")
# The shared operator reference grammar both ctls refuse anything outside of.
OPERATOR_REFERENCE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/#-]{0,63}")
# The operator Lease expires this long after its holder last renewed it, so a
# run that crashed or lost the API server stops blocking the next one.
LEASE_SECONDS = 60
# The Lease verbs the operator's Role needs: to create the Lease, and to hold, renew and release it.
CREATE_VERBS = "create, get, update and delete"
HOLD_VERBS = "get, update and delete"
# A Lease kept for a Job whose outcome nobody read names that Job and never
# expires. A person inspects the Job and ledger, then deletes it.
HELD_FOR_JOB = "registrystack.org/held-for-job"
# Jobs whose unread outcome may have changed the database. A read-only Job
# that ended releases the Lease even when its report cannot be read.
STATE_CHANGING_KINDS = (*ACTIVATION_KINDS, "claim-adopt")
OPERATION_COMPONENTS = "app.kubernetes.io/component in (breg-operation,coordinator-operation)"
# kubectl and Helm print these when they could not reach the API server, or
# the API server could not answer yet. Only reads and the Lease's own renewal
# and release are repeated after them.
UNREACHABLE = re.compile(
    r"Unable to connect to the server|connection refused|connection reset|i/o timeout|TLS handshake timeout"
    r"|unexpected EOF|Kubernetes cluster unreachable|context deadline exceeded|no route to host"
    r"|the server is currently unable to handle the request|net/http: request canceled|http2: "
    r"|Error from server \((?:Timeout|ServiceUnavailable|InternalError|TooManyRequests)\)",
)
RETRY_SECONDS = 180


class OperationError(Exception):
    """A failed precondition or a refused operation."""


class CommandTimedOut(OperationError):
    """The command did not finish. Whatever it asked for may still have happened."""


class CommandFailed(OperationError):
    """A command that ran and exited non-zero, with its error output."""

    def __init__(self, message, stderr):
        super().__init__(message)
        self.stderr = stderr or ""


def activation_action(plan, digest, command):
    if (
        plan.get("ok") is not True or plan.get("command") != "plan"
        or plan.get("packageDigest") != digest or plan.get("roleMode") != "split"
    ):
        raise OperationError("The plan did not verify the selected package in split-role mode.")
    if plan.get("resumesActivationId"):
        raise OperationError("An activation was interrupted. Inspect and reconcile it with bregctl before proceeding.")
    if plan.get("requiredBackups"):
        raise OperationError("This migration requires a reviewed backup binding. Use the product migration procedure.")
    activation = plan.get("activation")
    active = plan.get("activePackageDigest")
    if plan.get("pending") is False and activation == "none" and active == digest:
        return None
    if plan.get("pending") is not True:
        raise OperationError("The product returned an inconsistent activation plan.")
    if activation == "initial" and active is None:
        if command == "upgrade":
            raise OperationError("The database has no active package. Use install for a new registry.")
        return "apply-initial"
    if activation == "successor" and isinstance(active, str) and DIGEST.fullmatch(active):
        if command == "install":
            raise OperationError("The database already has an active package. Use upgrade.")
        return "apply-successor"
    raise OperationError(f"Unsupported activation transition {activation!r}. Use the product migration procedure.")


def verify_active(report, digest, database_id):
    if (
        report.get("ok") is not True or report.get("command") != "status"
        or report.get("databaseId") != database_id
        or report.get("activePackageDigest") != digest
        or not report.get("activationId") or report.get("roleMode") != "split"
        or report.get("maintenanceStatus") != "ready" or report.get("maintenanceTargetPackageDigest") is not None
    ):
        raise OperationError("BReg status did not verify the expected ready database, package and split-role activation.")


def successor_job_values(deployed, target, active_runtime=None):
    """Values of the plan and apply Jobs: the active inputs beside the candidate package.

    The Jobs run the target image. `active_runtime` names the active runtime
    file as written for that image, when the image refuses the deployed one.
    """
    inputs = ("runtimeConfig", "runtimeSecrets", "migrationSecrets", "package", "audit", "caBundleKey", "hostAliases")
    breg = {key: deployed[key] for key in inputs if key in deployed}
    if active_runtime:
        breg["runtimeConfig"] = active_runtime
    breg["operation"] = {
        "candidate": {key: target[key] for key in ("existingClaim", "expectedDigest")},
    }
    if "subPath" in target:
        breg["operation"]["candidate"]["subPath"] = target["subPath"]
    return {"breg": breg}


def require_supported_bundle_workloads(values, declared=(), *, coordinator=False, status_only=False):
    """Keep workloads that require a separate shutdown procedure out of reviewed bundles."""
    # Status only uses the reviewed product status Jobs. Stop reapplies the bundle
    # stages, which in older bundles can include a provisioning Job or leave a
    # verifier serving after the products stop.
    provisioning = values.get("functions", {}).get("provided", {}).get("operation", {})
    if not status_only and (provisioning.get("name") or provisioning.get("adminSecretName")):
        raise OperationError(
            "Remove functions.provided.operation. Run provisioning separately before installation. "
            "Existing bundles need a separate shutdown procedure to avoid replaying the provisioning Job."
        )
    for product in ("coordinator", "messaging", "documents", "evidenceOid4vp"):
        if (product == "coordinator" and coordinator) or (product == "evidenceOid4vp" and status_only):
            continue
        settings = values.get(product)
        if product in declared or (isinstance(settings, dict) and settings.get("enabled")):
            if product == "coordinator":
                raise OperationError(
                    "Reviewed Helm service bundles include coordinator only with its reviewed runtime. "
                    "Pass --coordinator-runtime with the reviewed Coordinator runtime.yaml to helm_service_bundle.py."
                )
            raise OperationError(
                f"Reviewed Helm service bundles do not support {product}. "
                "Use the ordinary chart deployment procedure for this service and review a separate shutdown plan."
            )


def release_values(target, *, serve):
    values = copy.deepcopy(target)
    for module in ("breg", "casework", "evidence"):
        values.setdefault(module, {}).setdefault("operation", {})["enabled"] = False
    # Their operation Jobs render whenever enabled. Leave values without them unchanged.
    for module in ("coordinator", "messaging", "documents"):
        if module in values:
            values[module].setdefault("operation", {})["enabled"] = False
    if not serve:
        for module in MODULES:
            values.setdefault(module, {})["serve"] = False
        values = without_front(values)
    return values


def without_front(values):
    """The same values with every enabled front module not serving."""
    values = copy.deepcopy(values)
    for module in FRONT:
        if values.get(module, {}).get("enabled"):
            values[module]["serve"] = False
    return values


def breg_operation_values(target, kind, name, operator_reference=None, overrides=None):
    override = (overrides or {}).get("breg", {})
    operation = {
        **target["breg"].get("operation", {}), **override.get("operation", {}),
        "enabled": True, "name": name, "kind": kind,
    }
    operation.pop("operatorReference", None)
    if operator_reference is not None:
        operation["operatorReference"] = operator_reference
    # The chart requires BReg and its front to stop before rendering a Job.
    # Suppress other operation Jobs because Helm validates the whole release.
    release = release_values(target, serve=True)
    return without_front({
        **release, "breg": {**target["breg"], **override, "serve": False, "operation": operation},
    })


def without_coordinator(values):
    values = copy.deepcopy(values)
    values["coordinator"]["serve"] = False
    return values


def coordinator_workflow_digest(deployment):
    workflows = deployment.get("workflows")
    if not isinstance(workflows, dict) or not 1 <= len(workflows) <= 16:
        raise OperationError("Pin each of the Coordinator deployment's workflow packages.")
    digests = set()
    for workflow in workflows.values():
        package = workflow.get("package") if isinstance(workflow, dict) else None
        digest = package.get("expectedDigest") if isinstance(package, dict) else None
        if not isinstance(digest, str) or not DIGEST.fullmatch(digest) or digest in digests:
            raise OperationError("Pin each Coordinator workflow package with its distinct SHA-256 digest.")
        digests.add(digest)
    encoded = json.dumps(sorted(digests), separators=(",", ":")).encode()
    return f"sha256:{hashlib.sha256(encoded).hexdigest()}"


def coordinator_active_matches(active, digest, database_id):
    return (
        isinstance(active, dict) and active.get("databaseId") == database_id
        and active.get("packageDigest") == digest and active.get("roleMode") == "split"
        and active.get("posture") == "production" and bool(active.get("activationId"))
    )


def coordinator_needs_activation(plan, digest, database_id):
    if (plan.get("ok") is not True or plan.get("command") != "plan"
            or plan.get("databaseId") != database_id or plan.get("workflowsDigest") != digest
            or "active" not in plan):
        raise OperationError("The Coordinator plan did not verify the reviewed database and workflow set.")
    initial = plan["active"] is None
    workflows = plan.get("workflows")
    if not initial and not coordinator_active_matches(plan["active"], digest, database_id):
        raise OperationError("Coordinator already has a different active deployment. Use its explicit package procedure.")
    if not isinstance(workflows, list) or not workflows or any(
        not isinstance(workflow, dict) or workflow.get("change") != ("install" if initial else "unchanged")
        or not isinstance(workflow.get("packageDigest"), str) or not DIGEST.fullmatch(workflow["packageDigest"])
        or "activePackageDigest" not in workflow
        or workflow["activePackageDigest"] != (None if initial else workflow["packageDigest"])
        for workflow in workflows
    ):
        raise OperationError("The Coordinator plan is neither a fresh install nor an exact reopen.")
    # Coordinator would refuse to start, so say it while the service still runs.
    if not initial and plan.get("settingsChanged") is True:
        raise OperationError(
            "The connections in the Coordinator runtime.yaml are not the ones that were last applied. "
            "A reviewed bundle reopens only the applied ones. Use the runtime file that was applied."
        )
    return initial


def verify_coordinator_status(status, digest, database_id):
    if (status.get("ok") is not True or status.get("command") != "deployment-status"
            or status.get("status") != "complete" or status.get("outcome") != "checked"
            or status.get("databaseId") != database_id or status.get("workflowsDigest") != digest
            or status.get("diagnostics") != []
            or not coordinator_active_matches(status.get("active"), digest, database_id)):
        raise OperationError("Coordinator status did not verify the reviewed database and active workflow set.")


def bundle_release_renders(target):
    serving = release_values(target, serve=True)
    renders = {
        "workloads.yaml": serving,
        "workloads-without-front.yaml": without_front(serving),
        "workloads-stopped.yaml": release_values(target, serve=False),
    }
    if serving.get("coordinator", {}).get("enabled"):
        renders["workloads-without-coordinator.yaml"] = without_coordinator(renders["workloads-without-front.yaml"])
        renders["workloads-stopped.yaml"] = without_coordinator(renders["workloads-stopped.yaml"])
    return renders


def bundle_operation_values(target, kind, database_id):
    if kind not in BUNDLE_OPERATIONS:
        raise OperationError("The bundle does not review that BReg operation. For upgrades, use the ordinary operator path.")
    guard = {"expectedDatabaseId": database_id} if kind in ("plan", "apply-initial") else {}
    reference = BUNDLE_CHANGE_REFERENCE if kind == "apply-initial" else None
    return breg_operation_values(target, kind, f"review-{kind}", reference, {"breg": {"operation": guard}})


def coordinator_operation_values(target, kind):
    if kind not in COORDINATOR_BUNDLE_OPERATIONS:
        raise OperationError("The bundle does not review that Coordinator operation.")
    values = without_coordinator(without_front(release_values(target, serve=True)))
    values["coordinator"]["operation"] = {"enabled": True, "name": f"review-{kind}", "kind": kind}
    if kind == "apply-initial":
        values["coordinator"]["operation"]["operatorReference"] = BUNDLE_CHANGE_REFERENCE
    return values


def require_install_retry(target, deployed):
    serving = release_values(target, serve=True)
    # A stop interrupted after the front stopped leaves the products serving.
    if deployed not in (serving, without_front(serving), release_values(target, serve=False)):
        raise OperationError("Installed inputs differ from the requested values. Use upgrade for changes to an existing release.")


def json_sha256(value):
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(encoded).hexdigest()


def upgrade_inputs_sha256(chart, target):
    if chart.is_dir():
        try:
            chart_contents = file_hashes(chart)
        except BundleError as error:
            raise OperationError("Cannot hash the staged chart directory.") from error
    else:
        with chart.open("rb") as stream:
            chart_contents = hashlib.file_digest(stream, "sha256").hexdigest()
    return json_sha256({"chart": chart_contents, "values": release_values(target, serve=True)})


def verify_backup_receipt(receipt, namespace, release, database_id, digest, activation_id, max_age_hours=26):
    """Check that the receipt names this activation and, unless max_age_hours is None, that it is recent."""
    if (
        receipt.get("namespace") != namespace or receipt.get("release") != release
        or receipt.get("databaseId") != database_id or receipt.get("packageDigest") != digest
        or receipt.get("activationId") != activation_id
        or not re.fullmatch(r"[0-9a-f]{8,64}", receipt.get("snapshotId", ""))
        or not re.fullmatch(r"[0-9a-f]{64}", receipt.get("manifestSha256", ""))
    ):
        raise OperationError("The backup receipt does not identify the current installation and activation.")
    if max_age_hours is None:
        return
    try:
        verify_capture_age(receipt, datetime.now(timezone.utc), timedelta(hours=max_age_hours))
    except BundleError as error:
        raise OperationError(
            f"{error} An upgrade needs a recent backup of the active registry so that a failed activation can be "
            "recovered without losing later changes. Take and check a new backup, or set --max-backup-age-hours "
            "to the recovery point the service owner accepts."
        ) from error


def verify_restored_database(status, receipt, database_id, digest):
    """Check that a restored database is the one --database-id and its backup receipt name, on the staged package.

    A physical copy has no receipt, so receipt is None and only the other checks run.
    """
    if status.get("databaseId") != database_id:
        raise OperationError(
            "The restored database has another database ID than --database-id. "
            "Restore the backup into the intended database or correct --database-id."
        )
    if receipt is not None and receipt.get("databaseId") != database_id:
        raise OperationError(
            "The backup receipt names another database than --database-id. "
            "Use the receipt of the bundle you restored or correct --database-id."
        )
    if receipt is not None and (
        not isinstance(receipt.get("packageDigest"), str) or not receipt.get("activationId")
        or status.get("activePackageDigest") != receipt["packageDigest"]
        or status.get("activationId") != receipt["activationId"]
    ):
        raise OperationError(
            "The restored database does not match the backup receipt. Its package digest or activation differs. "
            "Restore the bundle the receipt names into an empty database."
        )
    if status.get("activePackageDigest") != digest:
        raise OperationError(
            "The restored database runs another package than the values file stages. "
            "Stage the package the backup was taken with."
        )
    try:
        verify_active(status, digest, database_id)
    except OperationError as error:
        raise OperationError(
            f"{error} If the backup was taken during an activation, restore another recovery point, or settle only "
            "the activation as \"Resolve an interrupted upgrade\" in deploy/OPERATIONS.md describes. Then run "
            "adopt-restored again, not upgrade."
        ) from error


def claimed_since_backup(claim, receipt):
    """Whether the instance claim was recorded after the backup was captured, so on a restored copy of it."""
    try:
        return datetime.fromisoformat(claim["claimedAt"]) > capture_timestamp(receipt)
    except (BundleError, ValueError) as error:
        raise OperationError(
            f"Cannot compare the instance claim with the backup receipt. {error} Use the receipt that snapshot wrote."
        ) from error


def operator_reference(value):
    """Accept the change reference BReg and Coordinator record as a keyed hash with an activation."""
    if not OPERATOR_REFERENCE.fullmatch(value):
        raise argparse.ArgumentTypeError(
            "use a change reference of 1 to 64 ASCII letters, digits and . _ : / # -, starting with a letter or digit"
        )
    return value


def previous_activation(status, previous_digest):
    ledger = status["ledger"]
    active = next((entry for entry in ledger if entry["activationId"] == status["activationId"]), None)
    if active is None or active["predecessorPackageDigest"] != previous_digest or active["outcome"] != "applied":
        raise OperationError("The database does not record the candidate as the direct successor of the Helm release.")
    previous = max(
        (entry for entry in ledger if entry["applyOrder"] < active["applyOrder"] and entry["outcome"] == "applied"),
        key=lambda entry: entry["applyOrder"], default=None,
    )
    if previous is None or previous["packageDigest"] != previous_digest:
        raise OperationError("The previous Helm activation is missing from the database ledger.")
    return previous["activationId"]


def command_output(args, label, data=None, timeout=60):
    try:
        result = subprocess.run(
            args, input=data, stdin=subprocess.DEVNULL if data is None else None,
            capture_output=True, text=True, timeout=timeout, check=False,
        )
    except FileNotFoundError as error:
        raise OperationError(f"Required command is unavailable: {args[0]}") from error
    except subprocess.TimeoutExpired as error:
        raise CommandTimedOut(
            f"{label} timed out. Inspect its state before retrying.{stderr_tail(error.stderr)}"
        ) from error
    if result.returncode:
        raise CommandFailed(
            f"{label} failed with exit {result.returncode}. Inspect the selected resource.{stderr_tail(result.stderr)}",
            result.stderr,
        )
    return result.stdout


def forbidden(error):
    """Whether the API server refused a command because the caller's Role lacks a permission."""
    return isinstance(error, CommandFailed) and "(Forbidden)" in (error.stderr or "")


def unreachable(error):
    """Whether a failed command could not reach the API server, so repeating a read may succeed."""
    return isinstance(error, CommandTimedOut) or (
        isinstance(error, CommandFailed) and bool(UNREACHABLE.search(error.stderr or ""))
    )


def retrying(call, budget=RETRY_SECONDS):
    """Repeat a call that is safe to repeat while the API server is unreachable, for a few minutes at most."""
    deadline = time.monotonic() + budget
    delay = 1
    while True:
        try:
            return call()
        except OperationError as error:
            if not unreachable(error) or time.monotonic() + delay > deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30)


def micro_time():
    """The current time as a Kubernetes MicroTime."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def job_terminal(status):
    """A Job's terminal condition, once no Pod of it is still active or terminating."""
    if status.get("active") or status.get("terminating"):
        return None
    return next((
        condition["type"] for condition in status.get("conditions") or []
        if condition.get("status") == "True" and condition.get("type") in {"Complete", "Failed"}
    ), None)


def job_finished(job):
    return job_terminal(job.get("status") or {}) is not None


def decode_json(output, label):
    try:
        return json.loads(output)
    except ValueError as error:
        raise OperationError(f"{label} did not produce JSON.") from error


def decode_job_report(output, name, product="BReg"):
    def unique_members(pairs):
        obj = dict(pairs)
        if len(obj) != len(pairs):
            raise ValueError("Duplicate JSON member")
        return obj

    def reject_constant(_):
        raise ValueError("Invalid JSON numeric token")

    try:
        report = json.loads(output, object_pairs_hook=unique_members, parse_constant=reject_constant)
        if not isinstance(report, dict):
            raise ValueError("Expected a JSON object")
    except (ValueError, RecursionError) as error:
        raise OperationError(f"Job {name} did not produce one valid {product} JSON report. Review its logs and product ledger.") from error
    return report


def rendered_operation(output):
    """Read kubectl's individual JSON objects or List for an operation."""
    documents = []
    decoder = json.JSONDecoder()
    remaining = output.strip()
    try:
        while remaining:
            document, end = decoder.raw_decode(remaining)
            documents.extend(document["items"] if document.get("kind") == "List" else [document])
            remaining = remaining[end:].strip()
    except (ValueError, KeyError, AttributeError) as error:
        raise OperationError("The rendered operation did not produce Kubernetes objects.") from error
    jobs = [resource for resource in documents if resource.get("kind") == "Job"]
    policies = [resource for resource in documents if resource.get("kind") == "NetworkPolicy"]
    if len(jobs) != 1 or len(policies) > 1 or len(jobs) + len(policies) != len(documents):
        raise OperationError("The rendered operation must contain one Job and at most one NetworkPolicy.")
    job = jobs[0]
    digest = job.get("metadata", {}).get("annotations", {}).get(PACKAGE_ANNOTATION)
    if not isinstance(digest, str) or not DIGEST.fullmatch(digest):
        raise OperationError("The rendered Job is missing its selected package digest.")
    return job, policies[0] if policies else None, digest


def name_reviewed_operation(job, policy, kind, operation_id, reference, *, product="breg"):
    """Fill only the documented runtime inputs of the reviewed Job and policy."""
    reviewed_id = f"review-{kind}"
    prefix, found, suffix = job["metadata"]["name"].rpartition(reviewed_id)
    labels = [job["metadata"]["labels"], job["spec"]["template"]["metadata"]["labels"]]
    if policy is not None:
        if policy["metadata"]["name"] != job["metadata"]["name"]:
            raise OperationError("The reviewed NetworkPolicy must name the reviewed Job.")
        labels.extend([policy["metadata"]["labels"], policy["spec"]["podSelector"]["matchLabels"]])
    if (product == "breg" and (not found or suffix)) or any(
        item.get(OPERATION_ID) != reviewed_id or item.get("registry.stack/operation") != kind for item in labels
    ):
        raise OperationError("The reviewed Job and policy must match their operation and review name.")
    name = prefix + operation_id
    if product == "coordinator":
        metadata = job["metadata"]
        stem = prefix.rstrip("-") if found and not suffix else metadata["name"]
        name = f"{stem}-{operation_id}"
        if len(name) > 63:
            # The rendered name may already be truncated. Include the release
            # identity so two releases with the same visible prefix stay distinct.
            identity = [metadata["namespace"], labels[0]["app.kubernetes.io/instance"], name]
            digest = json_sha256(identity)[:16]
            stem = stem[:63 - len(digest) - 1].rstrip("-")
            name = f"{stem}-{digest}"
    for resource in (job, policy):
        if resource is not None:
            resource["metadata"]["name"] = name
    for item in labels:
        item[OPERATION_ID] = operation_id
    if kind == "apply-initial":
        containers = job["spec"]["template"]["spec"]["containers"]
        args = next((item.get("args", []) for item in containers if item["name"] == f"{product}ctl"), [])
        flag = "--operator-reference"
        if args.count(flag) != 1:
            raise OperationError("The reviewed initial activation must contain one change reference.")
        position = args.index(flag) + 1
        if args[position:position + 1] != [BUNDLE_CHANGE_REFERENCE]:
            raise OperationError("The reviewed initial activation must contain the change-reference placeholder.")
        # Reopen renders the Coordinator Job only to compare it with the
        # retained one, so it keeps the placeholder and submits nothing.
        if reference is not None:
            args[position] = reference


def named_item(item):
    """A listed object with a name and, if any, annotations and a deletion time."""
    metadata = item.get("metadata")
    return isinstance(metadata, dict) and isinstance(metadata.get("name"), str) and bool(metadata["name"]) and \
        isinstance(metadata.get("annotations"), (dict, type(None))) and \
        isinstance(metadata.get("deletionTimestamp", ""), str)


def phased_item(item):
    """A listed object whose status, if any, is an object whose phase, if any, is a string."""
    status = item.get("status", {})
    return isinstance(status, dict) and isinstance(status.get("phase", ""), str)


class Installation:
    def __init__(self, args):
        self.args = args
        self.chart = args.chart
        self.kube = [args.kubectl_bin, "--context", args.kube_context, "--namespace", args.namespace]
        self.helm = [args.helm_bin, "--kube-context", args.kube_context, "--namespace", args.namespace]
        self.selector = f"app.kubernetes.io/instance={args.release}"
        self.upgrade_record_name = f"{args.release}-operator-upgrade"
        self.active_job = None
        self.lease_name = f"{args.release}-operator-lock"
        self.lease_seconds = LEASE_SECONDS
        self.lease = None
        self.holder = None
        self.lease_lost = None
        self.renewed_at = None
        self.renewal_error = None
        # Serializes the renewal thread's write with a fence's own renewal, so
        # neither replaces the Lease from a version the other just changed.
        self.renewing = threading.Lock()
        self.renewal = None
        self.taken_at = None
        self.serving_render = None
        self.target = decode_json(args.values.read_text(), "Operator values")

    @property
    def coordinator_database_id(self):
        return getattr(self.args, "coordinator_database_id", None)

    def require_staged_package(self):
        """Refuse a values file without the BReg package that every BReg operation stages."""
        for path in ("breg.package.expectedDigest", "breg.package.existingClaim"):
            value = self.target
            for key in path.split("."):
                value = value.get(key) if isinstance(value, dict) else None
            if value is None:
                raise OperationError(f"The values file has no {path}. Add it for the staged BReg package.")

    def kubectl(self, *args, data=None, timeout=60, retry=True):
        def call():
            return command_output([*self.kube, *args], f"kubectl {args[0]}", data, timeout)
        # A read is safe to repeat. A change whose first attempt may have
        # reached the API server is never repeated.
        return retrying(call) if retry and args[0] in ("get", "logs") else call()

    def releases(self):
        output = retrying(lambda: command_output(
            [*self.helm, "list", "--filter", f"^{re.escape(self.args.release)}$", "-o", "json"],
            "Read Helm releases",
        ))
        return decode_json(output, "helm list")

    def values(self, *, all_values=True):
        output = retrying(lambda: command_output(
            [*self.helm, "get", "values", self.args.release, "-o", "json", *(["--all"] if all_values else [])],
            "Read current Helm values",
        ))
        return decode_json(output, "helm get values")

    def require_settled_release(self):
        """Refuse a Helm release that an interrupted Helm command left pending, and name its repair."""
        release = self.args.release
        output = retrying(lambda: command_output(
            [*self.helm, "list", "--pending", "--filter", f"^{re.escape(release)}$", "-o", "json"],
            "Read the Helm release state",
        ))
        for item in decode_json(output, "helm list --pending") or []:
            state = str(item.get("status", ""))
            if not state.startswith("pending-"):
                continue
            history = decode_json(retrying(lambda: command_output(
                [*self.helm, "history", release, "-o", "json"], "Read the Helm release history",
            )), "helm history")
            deployed = [entry.get("revision") for entry in history or [] if entry.get("status") == "deployed"]
            if deployed:
                rollback = shlex.join([*self.helm, "rollback", release, str(max(deployed))])
                repair = f"roll Helm back to its last deployed revision with `{rollback}`"
            else:
                repair = "repair the release by hand: Helm has no deployed revision to roll back to"
            if self.args.action == "adopt-restored":
                repair += (
                    ". Keep the restored database offline meanwhile, because the repaired release can start BReg. "
                    "Run `stop` if a release still exists, bring the database back"
                )
            raise OperationError(
                f"Helm release {release} is in {state} at revision {item.get('revision')}. An earlier Helm "
                "command stopped before it finished, and Helm refuses every later change until it is repaired. "
                f"Once no Helm command or operator is running, {repair}, then run the same command again."
            )

    def read_lease(self, once=False, timeout=60):
        args = ("get", "lease", self.lease_name, "--ignore-not-found", "-o", "json")
        output = self.kubectl(*args, timeout=timeout, retry=not once)
        return decode_json(output, "Lease") if output.strip() else None

    def lease_body(self, lease, **spec):
        body = copy.deepcopy(lease)
        body["metadata"].pop("managedFields", None)
        body["spec"] = {**body.get("spec", {}), **spec}
        return body

    def lease_is_mine(self, lease):
        uid = lease["metadata"].get("uid") if lease is not None else None
        return (isinstance(uid, str) and uid != "" and (lease.get("spec") or {}).get("holderIdentity") == self.holder
                and uid == self.lease["metadata"].get("uid"))

    @staticmethod
    def lease_refusal(refusal, verbs, *errors):
        """The refusal with every kubectl error, naming the Role's Lease verbs when one was Forbidden."""
        role = f" The operator's Role needs {verbs} on Leases." if any(map(forbidden, errors)) else ""
        return OperationError(" ".join([f"{refusal}{role}", *map(str, errors)]))

    def acquire_lease(self):
        name = self.lease_name
        refusal = OperationError(f"Cannot acquire Lease {name}. Check for another operation and inspect its Jobs.")
        self.holder = str(uuid.uuid4())
        self.lease_lost = None
        sent = time.monotonic()
        now = micro_time()
        document = {
            "apiVersion": "coordination.k8s.io/v1",
            "kind": "Lease",
            "metadata": {"name": name, "namespace": self.args.namespace},
            "spec": {"holderIdentity": self.holder, "leaseDurationSeconds": self.lease_seconds,
                     "acquireTime": now, "renewTime": now, "leaseTransitions": 0},
        }
        try:
            self.lease = decode_json(self.kubectl("create", "-f", "-", "-o", "json", data=json.dumps(document)), "Lease")
        except OperationError as error:
            # The create is not repeated. Reading the Lease shows whether it
            # reached the API server or another operation holds the Lease.
            try:
                existing = self.read_lease(once=True)
            except OperationError as read_error:
                raise self.lease_refusal(refusal, CREATE_VERBS, error, read_error) from error
            if existing is None:
                raise self.lease_refusal(refusal, CREATE_VERBS, error) from error
            if (existing.get("spec") or {}).get("holderIdentity") == self.holder:
                self.lease = existing
            else:
                try:
                    self.lease = self.take_over(existing, refusal)
                except OperationError as taken:
                    # A live holder hides a Role that cannot create Leases. Name it.
                    if taken is refusal and forbidden(error):
                        raise self.lease_refusal(refusal, CREATE_VERBS, error) from error
                    raise
                sent = self.taken_at
        self.renewed_at = sent
        # Renew once before any change. Fencing and the renewal thread then
        # start from a Lease this run just confirmed, even after a slow write
        # or a re-read after a lost response, and a Role that cannot update
        # Leases is refused here rather than at the first renewal, when the
        # operation may already have stopped the products.
        try:
            renewed = self.renew_lease(once=True)
        except OperationError as error:
            self.release_lease(failed=True)
            role = f" The operator's Role needs {HOLD_VERBS} on Leases." if forbidden(error) else ""
            raise OperationError(f"{refusal} Lease {name} could not be renewed.{role} {error}") from error
        if not renewed:
            raise OperationError(f"{refusal} Lease {name} {self.lease_lost}.")

    def take_over(self, lease, refusal):
        """Take a Lease over only after its holder left it unchanged for a full duration."""
        name = self.lease_name
        metadata, spec = lease.get("metadata") or {}, lease.get("spec") or {}
        job = (metadata.get("annotations") or {}).get(HELD_FOR_JOB)
        if job:
            raise OperationError(
                f"Lease {name} is held for Job {job}, whose outcome is uncertain. Inspect the Job and the product "
                f"ledger, then delete the Lease with `kubectl delete lease {name}` and run the command again."
            )
        duration = spec.get("leaseDurationSeconds")
        if type(duration) is not int or not 1 <= duration <= 3600 or not spec.get("renewTime"):
            raise refusal
        observed = (spec.get("holderIdentity"), spec.get("renewTime"), metadata.get("resourceVersion"))
        print(f"registry-stack: Lease {name} exists. Waiting {duration} seconds to see whether its holder still "
              "renews it.", file=sys.stderr)
        # Wait by this process's own clock. The Lease's times come from
        # another machine's clock and are only compared for change.
        time.sleep(duration)
        try:
            current = self.read_lease()
        except OperationError as error:
            raise self.lease_refusal(refusal, HOLD_VERBS, error) from error
        if current is None:
            document = self.lease_body(lease, **spec)
            document["metadata"] = {"name": name, "namespace": self.args.namespace}
            return self.create_lease_once(document, refusal)
        spec = current.get("spec") or {}
        if (spec.get("holderIdentity"), spec.get("renewTime"), current["metadata"].get("resourceVersion")) != observed:
            raise refusal
        now = micro_time()
        self.taken_at = time.monotonic()
        body = self.lease_body(
            current, holderIdentity=self.holder, leaseDurationSeconds=self.lease_seconds, acquireTime=now,
            renewTime=now, leaseTransitions=int(spec.get("leaseTransitions") or 0) + 1,
        )
        try:
            taken = decode_json(self.kubectl("replace", "-f", "-", "-o", "json", data=json.dumps(body)), "Lease")
        except OperationError as error:
            # A conflict means another operation took it first. A lost
            # response may still have stored this replace.
            try:
                taken = self.read_lease()
            except OperationError as read_error:
                raise self.lease_refusal(refusal, HOLD_VERBS, error, read_error) from error
            if taken is None or (taken.get("spec") or {}).get("holderIdentity") != self.holder:
                raise self.lease_refusal(refusal, HOLD_VERBS, error) from error
        print(f"registry-stack: Lease {name} taken over from a holder that stopped renewing it.", file=sys.stderr)
        return taken

    def create_lease_once(self, document, refusal):
        self.taken_at = time.monotonic()
        now = micro_time()
        document["spec"] = {"holderIdentity": self.holder, "leaseDurationSeconds": self.lease_seconds,
                            "acquireTime": now, "renewTime": now,
                            "leaseTransitions": int(document["spec"].get("leaseTransitions") or 0) + 1}
        try:
            return decode_json(self.kubectl("create", "-f", "-", "-o", "json", data=json.dumps(document)), "Lease")
        except OperationError as error:
            try:
                created = self.read_lease()
            except OperationError as read_error:
                raise self.lease_refusal(refusal, CREATE_VERBS, error, read_error) from error
            if created is None or (created.get("spec") or {}).get("holderIdentity") != self.holder:
                raise self.lease_refusal(refusal, CREATE_VERBS, error) from error
            return created

    def renew_lease(self, once=False):
        """Renew the Lease once. Record a loss when it is gone or names another holder."""
        timeout = max(1, int(self.lease_seconds / 3))
        with self.renewing:
            try:
                current = self.read_lease(once=once, timeout=timeout)
                if current is None:
                    self.lease_lost = "was lost: it no longer exists"
                    return False
                if not self.lease_is_mine(current):
                    self.lease_lost = "was lost: another operation holds it"
                    return False
                body = self.lease_body(current, renewTime=micro_time())
                # Freshness counts from before the request: the API server may
                # have stored it at any time until the response arrived.
                sent = time.monotonic()
                output = self.kubectl("replace", "-f", "-", "-o", "json", data=json.dumps(body), timeout=timeout)
                self.lease = decode_json(output, "Lease")
            except Exception as error:
                self.renewal_error = f"{type(error).__name__}: {error}"
                raise
            self.renewed_at = sent
            self.renewal_error = None
            return True

    def keep_renewing(self, stopped):
        interval = self.lease_seconds / 3
        delay = interval
        failing = False
        while not stopped.wait(delay):
            # This loop is the renewal's retry: each attempt is single and
            # short, and a failed one is tried again sooner. Fencing refuses
            # the next change once the Lease has gone unrenewed for most of
            # its duration.
            try:
                if not self.renew_lease(once=True):
                    return
                delay, failing = interval, False
            except Exception as error:  # noqa: BLE001 - the thread must keep renewing; fencing reports the error.
                if not failing:
                    print(f"registry-stack: Lease {self.lease_name} was not renewed. Retrying. {error}", file=sys.stderr)
                delay, failing = min(2, interval), True

    def start_renewal(self):
        stopped = threading.Event()
        thread = threading.Thread(target=self.keep_renewing, args=(stopped,), daemon=True)
        thread.start()
        self.renewal = (stopped, thread)

    def stop_renewal(self):
        if self.renewal:
            stopped, thread = self.renewal
            stopped.set()
            thread.join()
            self.renewal = None

    def fence(self):
        """Refuse the next change unless this run renews the Lease it still holds."""
        name = self.lease_name
        stopping = "Stopping before the next change. Inspect the release, its Jobs and the product ledger."
        if self.lease_lost:
            raise OperationError(f"Lease {name} {self.lease_lost}. {stopping}")
        if self.holder is None:
            return
        # A renewal write, not only a read: a run whose writes fail while its
        # reads succeed would otherwise start a change that is still running
        # when another operation takes the Lease over.
        try:
            renewed = self.renew_lease(once=True)
        except OperationError as error:
            age = time.monotonic() - self.renewed_at
            raise OperationError(
                f"Lease {name} could not be renewed and was last renewed {int(age)} seconds ago, so another "
                "operation may take it over. Stopping before the next change. Check that the operator may update "
                f"Leases, then inspect the release and its Jobs. Last renewal error: {self.renewal_error}"
            ) from error
        if not renewed:
            raise OperationError(f"Lease {name} {self.lease_lost}. {stopping}")
        # Checked after the renewal, so a write answered late cannot hide an expiry.
        age = time.monotonic() - self.renewed_at
        if age > self.lease_seconds * 3 / 4:
            raise OperationError(f"Lease {name} was not renewed for {int(age)} seconds, so another operation may take "
                                 "it over. Stopping before the next change. Inspect the release and its Jobs.")

    def settle_operation_jobs(self):
        """Wait for any operation Job an earlier run left running, then remove finished Jobs' policies."""
        selector = f"{self.selector},{OPERATION_COMPONENTS}"
        deadline = time.monotonic() + self.args.timeout
        reported = set()
        while True:
            jobs = decode_json(self.kubectl("get", "jobs", "-l", selector, "-o", "json"), "Operation Jobs")
            items = jobs.get("items") or []
            active = [job["metadata"]["name"] for job in items if not job_finished(job)]
            if not active:
                break
            if time.monotonic() >= deadline:
                self.active_job = active[0]
                names = ", ".join(active)
                raise OperationError(
                    f"Operation Job {names} is still running. The Lease stays held for {active[0]}. "
                    "Inspect the Jobs and the product ledger."
                )
            for name in set(active) - reported:
                print(f"registry-stack: Waiting for operation Job {name} from an earlier run to finish.", file=sys.stderr)
            reported.update(active)
            time.sleep(2)
        policies = decode_json(self.kubectl("get", "networkpolicies", "-l", selector, "-o", "json"), "Operation NetworkPolicies")
        for policy in policies.get("items") or []:
            name = policy["metadata"]["name"]
            # The list holds every operation policy of the release. Only the
            # Lease holder may remove one, or a run that lost the Lease while
            # it waited could cut the database egress of the new holder's Job.
            self.fence()
            owned = bool(policy["metadata"].get("ownerReferences"))
            self.remove_policy(name, name, policy["metadata"].get("uid"), owned=owned)

    def hold_lease(self):
        """Keep the Lease without an expiry for the Job whose outcome is uncertain."""
        name, job = self.lease_name, self.active_job
        print(f"Lease {name} retained while Job {job} has an uncertain outcome.", file=sys.stderr)
        deadline = time.monotonic() + RETRY_SECONDS
        delay = 1
        while True:
            error = None
            try:
                current = self.read_lease()
                if not self.lease_is_mine(current):
                    print(f"registry-stack: Lease {name} is no longer held by this operation and was left in place.",
                          file=sys.stderr)
                    return
                body = self.lease_body(current)
                body["spec"].pop("leaseDurationSeconds", None)
                body["metadata"].setdefault("annotations", {})[HELD_FOR_JOB] = job
                self.lease = decode_json(self.kubectl("replace", "-f", "-", "-o", "json", data=json.dumps(body)), "Lease")
                return
            except OperationError as failure:
                error = failure
            if (isinstance(error, CommandFailed) and "(Conflict)" in (error.stderr or "")
                    and time.monotonic() < deadline):
                # Read again: either a renewal's lost response moved the
                # version, or another operation now holds the Lease.
                continue
            if not unreachable(error) or time.monotonic() + delay > deadline:
                break
            time.sleep(delay)
            delay = min(delay * 2, 30)
        print(
            f"registry-stack: Lease {name} could not be kept for Job {job}, so it expires about "
            f"{self.lease_seconds} seconds after its last renewal. The next operation waits for Job {job} to "
            f"finish before it continues. {error}",
            file=sys.stderr,
        )

    def release_lease(self, failed):
        name = self.lease_name
        path = f"/apis/coordination.k8s.io/v1/namespaces/{self.args.namespace}/leases/{name}"
        deadline = time.monotonic() + RETRY_SECONDS
        delay = 1
        while True:
            metadata = self.lease["metadata"]
            preconditions = {"uid": metadata["uid"]}
            if metadata.get("resourceVersion"):
                preconditions["resourceVersion"] = metadata["resourceVersion"]
            options = {"apiVersion": "v1", "kind": "DeleteOptions", "preconditions": preconditions}
            try:
                self.kubectl("delete", "--raw", path, "-f", "-", data=json.dumps(options))
                return
            except OperationError as error:
                failure = error
            try:
                current = self.read_lease()
            except OperationError:
                current = self.lease
            if current is None:
                return
            if not self.lease_is_mine(current):
                print(f"registry-stack: Lease {name} is now held by another operation and was left in place.",
                      file=sys.stderr)
                return
            if current["metadata"].get("resourceVersion") != metadata.get("resourceVersion"):
                # A renewal whose response was lost changed the version.
                self.lease = current
            elif not unreachable(failure) or time.monotonic() + delay > deadline:
                break
            else:
                time.sleep(delay)
                delay = min(delay * 2, 30)
            if time.monotonic() > deadline:
                break
        # Keep the operation's own failure as the reported error.
        message = f"Lease {name} was not released. Delete it once no operation is running. {failure}"
        if not failed:
            raise OperationError(message) from failure
        print(f"registry-stack: {message}", file=sys.stderr)

    @contextlib.contextmanager
    def lock(self):
        try:
            self.acquire_lease()
        except BaseException:
            # A run without the Lease must not fence as its holder, and a
            # caller that catches the error must not write unfenced.
            self.holder = None
            self.lease_lost = "was not acquired"
            raise
        failed = False
        try:
            self.start_renewal()
            # A Lease that expired or was deleted can leave a Job running.
            self.settle_operation_jobs()
            yield
        except BaseException:
            failed = True
            raise
        finally:
            self.stop_renewal()
            if self.lease_lost:
                print(f"registry-stack: Lease {self.lease_name} {self.lease_lost} and was left in place.", file=sys.stderr)
            elif self.active_job:
                self.hold_lease()
            else:
                self.release_lease(failed)
            self.holder = None

    def render_job(self, kind, overrides=None, *, product="breg"):
        coordinator_initial = product == "coordinator" and kind == "apply-initial"
        name = ("initial-" + self.args.bundle_manifest_sha256[:16] if coordinator_initial
                else f"{kind[:12]}-{uuid.uuid4().hex[:8]}")
        # Only --operator-reference supplies the reference, never a values file.
        reference = None
        if product == "breg" and kind in ACTIVATION_KINDS:
            reference = getattr(self.args, "operator_reference", None)
            if not reference:
                raise OperationError("A package activation needs --operator-reference.")
        elif coordinator_initial:
            reference = getattr(self.args, "operator_reference", None) or None
        review = getattr(self.args, "bundle_review", None)
        if review is not None:
            kinds = COORDINATOR_BUNDLE_OPERATIONS if product == "coordinator" else BUNDLE_OPERATIONS
            if kind not in kinds or overrides is not None:
                label = "BReg" if product == "breg" else "Coordinator"
                raise OperationError(
                    f"The bundle does not review that {label} operation. For upgrades, use the ordinary operator path."
                )
            manifest = (review / "operations" / f"{product}-{kind}.yaml").read_text(encoding="utf-8")
            job, policy, digest = rendered_operation(
                self.kubectl("create", "--dry-run=client", "-f", "-", "-o", "json", data=manifest)
            )
            name_reviewed_operation(job, policy, kind, name, reference, product=product)
            if coordinator_initial:
                job["metadata"]["annotations"][BUNDLE_ANNOTATION] = self.args.bundle_manifest_sha256
            return job, policy, digest
        # Values travel over standard input so the reference is never parsed
        # as a Helm --set expression.
        values = breg_operation_values(self.target, kind, name, reference, overrides)
        manifest = command_output([
            *self.helm, "template", self.args.release, str(self.chart), "-f", "-",
            "--show-only", BREG_JOB_TEMPLATE,
        ], f"Render the BReg {kind} Job", data=json.dumps(values))
        return rendered_operation(
            self.kubectl("create", "--dry-run=client", "-f", "-", "-o", "json", data=manifest)
        )

    def job(self, kind, expected_digest=None, overrides=None, *, product="breg"):
        job, policy, digest = (self.render_job(kind, overrides) if product == "breg"
                               else self.render_job(kind, overrides, product=product))
        if expected_digest and digest != expected_digest:
            raise OperationError("The configured package changed during the operation.")
        name = job["metadata"]["name"]
        if product == "coordinator" and kind == "apply-initial":
            prior = self.kubectl("get", "job", name, "--ignore-not-found", "-o", "name")
            if prior.strip():
                raise OperationError(
                    f"Reviewed Coordinator Job {name} already exists. Inspect its outcome. If deployment-status "
                    f"shows no activation, delete it with `kubectl delete job {name}` and retry."
                )
        self.fence()
        policy_uid = None
        if policy:
            created_policy = decode_json(
                self.kubectl("create", "-f", "-", "-o", "json", data=json.dumps(policy)), "NetworkPolicy"
            )
            policy_uid = (created_policy.get("metadata") or {}).get("uid")
            # The create may have taken most of its timeout. Check the Lease
            # again before the Job. A refused run removes only its own policy,
            # by uid, which is safe without the Lease.
            try:
                if not isinstance(policy_uid, str) or not policy_uid:
                    raise OperationError(f"Kubernetes did not return the uid of NetworkPolicy {policy['metadata']['name']}.")
                self.fence()
            except OperationError:
                self.remove_policy(policy["metadata"]["name"], name, policy_uid, owned=False)
                raise
        # If creation times out, the Job might still exist. Leave the lock for
        # the operator until Kubernetes and the product ledger agree.
        self.active_job = name
        try:
            created = decode_json(self.kubectl("create", "-f", "-", "-o", "json", data=json.dumps(job)), "Job")
        except OperationError as error:
            # A live Job needs its policy. Drop the policy and the lock only
            # when the API server refused the create and Kubernetes confirms
            # the Job is absent. Any other failure stays uncertain, as above.
            if isinstance(error, CommandFailed) and REFUSED_REQUEST.search(error.stderr):
                self.abandon_job(name, policy["metadata"]["name"] if policy else None, policy_uid)
            raise
        if policy:
            reference = {"apiVersion": "batch/v1", "kind": "Job", "name": name, "uid": created["metadata"]["uid"]}
            # The uid makes the patch a precondition: it applies only to the
            # policy this run created, never to a same-named replacement.
            patch = {"metadata": {"uid": policy_uid, "ownerReferences": [reference]}}
            self.kubectl(
                "patch", "networkpolicy", policy["metadata"]["name"], "--type", "merge", "-p", json.dumps(patch)
            )
        deadline = time.monotonic() + self.args.timeout
        terminal = None
        while time.monotonic() < deadline:
            status = decode_json(self.kubectl("get", "job", name, "-o", "json"), "Job status").get("status", {})
            terminal = job_terminal(status)
            if terminal:
                if kind not in STATE_CHANGING_KINDS:
                    # A read-only Job that ended cannot change anything.
                    self.active_job = None
                break
            time.sleep(2)
        if terminal is None:
            raise OperationError(
                f"Job {name} timed out. Its Lease and NetworkPolicy remain. "
                "Inspect the Job and product ledger before unlocking."
            )
        if policy:
            self.remove_policy(policy["metadata"]["name"], name, policy_uid, owned=True)
        output = self.kubectl("logs", f"job/{name}", "--container", f"{product}ctl")
        label = "BReg" if product == "breg" else "Coordinator"
        report = decode_job_report(output, name, label)
        # Only a report that was read and decoded makes the outcome known. A
        # Failed Job can mean its Pod was deleted while the command still ran.
        self.active_job = None
        command = "apply" if product == "coordinator" and kind == "apply-initial" else kind
        if (terminal != "Complete" or report.get("ok") is not True
                or (product == "coordinator" and report.get("command") != command)):
            diagnostic = next(iter(report.get("diagnostics", [])), {})
            code = diagnostic.get("code", "") if isinstance(diagnostic, dict) else ""
            suffix = f" ({code})" if re.fullmatch(r"[a-z0-9.-]{1,100}", str(code)) else ""
            raise OperationError(f"{label} {kind} failed in Job {name}{suffix}. Review the Job and product ledger.")
        return report, digest

    def coordinator_receipt_name(self):
        return self.args.release + "-coordinator-activation"

    def coordinator_activation_evidence(self, digest, active):
        """Bind reopen to an immutable receipt or the retained successful apply Job."""
        name = self.coordinator_receipt_name()
        expected = {
            "apiVersion": "v1", "kind": "ConfigMap", "immutable": True,
            "metadata": {"name": name, "namespace": self.args.namespace},
            "data": {
                "bundle": self.args.bundle_manifest_sha256, "databaseId": self.coordinator_database_id,
                "workflowsDigest": digest, "activationId": active["activationId"],
            },
        }
        try:
            if self.bundle_configmap(expected) is not None:
                return active["activationId"]
        except OperationError as error:
            raise OperationError("The live activation does not match the recorded Coordinator activation receipt.") from error
        job, _, job_digest = self.render_job("apply-initial", product="coordinator")
        job_name = job["metadata"]["name"]
        output = self.kubectl("get", "job", job_name, "--ignore-not-found", "-o", "json")
        retained = decode_json(output, "Reviewed Coordinator activation Job") if output.strip() else {}
        metadata = retained.get("metadata", {})
        if (job_digest != digest or metadata.get("name") != job_name
                or metadata.get("namespace") != self.args.namespace or not metadata.get("uid")
                or metadata.get("deletionTimestamp") is not None
                or any(metadata.get("annotations", {}).get(key) != value
                       for key, value in job["metadata"]["annotations"].items())
                or not any(c.get("type") == "Complete" and c.get("status") == "True"
                           for c in retained.get("status", {}).get("conditions", []))):
            raise OperationError("No complete review-bound Job proves the recorded Coordinator activation. Keep the front closed and inspect the Job and ledger.")
        report = decode_job_report(self.kubectl("logs", f"job/{job_name}", "--container", "coordinatorctl"),
                                   job_name, "Coordinator")
        observed = report.get("activation")
        if (report.get("ok") is not True or report.get("command") != "apply"
                or report.get("workflowsDigest") != digest
                or not coordinator_active_matches(observed, digest, self.coordinator_database_id)
                or observed["activationId"] != active["activationId"]):
            raise OperationError("The live activation differs from the recorded Coordinator activation in the reviewed Job.")
        self.fence()
        try:
            created = decode_json(
                self.kubectl("create", "-f", "-", "-o", "json", data=json.dumps(expected)),
                "Coordinator activation receipt",
            )
        except OperationError:
            if self.bundle_configmap(expected) is None:
                raise
        else:
            if not self.bundle_configmap_matches(created, expected):
                raise OperationError("The Coordinator activation receipt did not preserve the reviewed identity.")
        return active["activationId"]

    def abandon_job(self, job, policy, policy_uid):
        """Release a Job's policy and lock once Kubernetes confirms it never created the Job."""
        try:
            if self.kubectl("get", "job", job, "--ignore-not-found", "-o", "name").strip():
                return
        except OperationError as error:
            kept = f" Check it before deleting NetworkPolicy {policy}." if policy else ""
            print(f"registry-stack: Cannot confirm whether Job {job} exists.{kept} {error}", file=sys.stderr)
            return
        self.active_job = None
        if policy:
            try:
                self.delete_policy(policy, policy_uid)
            except OperationError as error:
                print(f"registry-stack: NetworkPolicy {policy} has no Job and was not removed. Delete it. {error}", file=sys.stderr)

    def delete_policy(self, policy, uid):
        """Delete a NetworkPolicy only while it is still the object with this uid.

        Two runs can create policies of the same name, as the reviewed
        Coordinator apply does, so a name alone could remove another run's.
        """
        if not isinstance(uid, str) or not uid:
            raise OperationError(f"NetworkPolicy {policy} has no uid to delete it by.")
        path = f"/apis/networking.k8s.io/v1/namespaces/{self.args.namespace}/networkpolicies/{policy}"
        options = {"apiVersion": "v1", "kind": "DeleteOptions", "preconditions": {"uid": uid}}
        try:
            self.kubectl("delete", "--raw", path, "-f", "-", data=json.dumps(options))
        except CommandFailed as error:
            if "(NotFound)" not in (error.stderr or ""):
                raise

    def remove_policy(self, policy, job, uid, *, owned):
        """Remove the operation's database egress once its Job has a known outcome."""
        try:
            self.delete_policy(policy, uid)
        except OperationError as error:
            if owned:
                cleanup = f"Kubernetes removes it with Job {job}."
            else:
                cleanup = (f"No Job owns it, so Kubernetes does not remove it. The next operator command removes it, "
                           f"or delete it with `kubectl delete networkpolicy {policy}` once no operation is running.")
            print(f"registry-stack: NetworkPolicy {policy} was not removed. {cleanup} {error}", file=sys.stderr)

    def require_no_ordinary_coordinator(self, values):
        coordinator = values.get("coordinator", {})
        if not self.coordinator_database_id and coordinator.get("enabled") and coordinator.get("serve"):
            raise OperationError(
                "The Helm values serve Coordinator outside a reviewed bundle, and the operator changes a serving "
                "Coordinator only through its reviewed bundle. Set coordinator.serve to false in the applied Helm "
                "values first, or use the reviewed bundle."
            )

    def stop(self):
        self.fence()
        releases = self.releases()
        if not releases:
            raise OperationError("Helm has no release to stop.")
        # Keep the release's recorded inputs, which name the active package,
        # and record serve=false so any later Helm apply keeps it stopped.
        if getattr(self.args, "bundle_review", None) is not None:
            recorded = self.require_reviewed_revision(releases)
        else:
            recorded = self.values(all_values=False) or {}
            self.require_no_ordinary_coordinator(recorded)
        stopped = release_values(recorded, serve=False)
        if self.coordinator_database_id:
            stopped = without_coordinator(stopped)
        if recorded != stopped:
            front_stopped = without_front(recorded)
            if recorded != front_stopped:
                self.apply_values(front_stopped, "Stop Session and the application host")
            if any(recorded.get(module, {}).get("enabled") for module in FRONT):
                front = f"{self.selector},app.kubernetes.io/component in (session,application)"
                deadline = time.monotonic() + self.args.timeout
                self.refuse_surviving_front(front, deadline)
                # Helm's wait does not cover the Pods of removed Deployments,
                # a terminating front Pod can still forward to BReg, and a
                # ReplicaSet left by Helm's background deletion can start one.
                self.wait_for_pods(
                    front, "Session and application host Pods did not terminate. The products still serve.",
                    ("replicasets", "pods"), deadline,
                )
            if self.coordinator_database_id:
                coordinator_stopped = without_coordinator(front_stopped)
                if coordinator_stopped != front_stopped:
                    self.apply_values(coordinator_stopped, "Stop Coordinator before its dependencies")
                coordinator = f"{self.selector},app.kubernetes.io/component=coordinator"
                deadline = time.monotonic() + self.args.timeout
                message = "Coordinator did not terminate. Its dependencies still serve."
                self.refuse_surviving_front(coordinator, deadline, message=message)
                self.wait_for_pods(coordinator, message, ("replicasets", "pods"), deadline)
            self.apply_values(stopped, "Stop the Helm release")
        self.wait_for_pods(self.selector, "Serving Pods did not terminate. The release is held in maintenance.")

    def refuse_surviving_front(self, selector, deadline, *, message=None):
        """Refuse a Deployment of this release that a failed apply left behind."""
        detail = message or "Could not check the front Deployments. The products still serve."
        if (remaining := deadline - time.monotonic()) <= 0:
            raise OperationError(detail)
        deployments = self.list_within("deployments", selector, remaining, detail, named_item)
        if deadline - time.monotonic() <= 0:
            raise OperationError(detail)
        for deployment in deployments:
            annotations = deployment["metadata"].get("annotations") or {}
            owner = (annotations.get("meta.helm.sh/release-name"), annotations.get("meta.helm.sh/release-namespace"))
            # One Kubernetes is deleting is left to the ReplicaSet and Pod wait.
            if owner == (self.args.release, self.args.namespace) and \
                    not deployment["metadata"].get("deletionTimestamp"):
                name = deployment["metadata"]["name"]
                command = shlex.join(["kubectl", "--context", self.args.kube_context, "--namespace",
                                      self.args.namespace, "delete", "deployment", name])
                stage = "stage" if message else "front"
                state = message or "The products still serve."
                raise OperationError(
                    f"Deployment {name} of this release outlived its stopped {stage}. {state} "
                    f"With the kubeconfig this operator used, run `{command}`, then retry stop."
                )

    def list_within(self, resource, selector, remaining, message, usable=phased_item):
        """List resource by selector in the remaining budget; any failure names message's state.

        usable says whether an item holds the fields its caller reads.
        """
        try:
            listed = decode_json(self.kubectl(
                "get", resource, "-l", selector, "-o", "json",
                f"--request-timeout={math.ceil(remaining)}s", timeout=remaining, retry=False,
            ), resource)
            if not isinstance(listed, dict) or not isinstance(listed.get("items"), list) or \
                    not all(isinstance(item, dict) for item in listed["items"]):
                raise OperationError(f"{resource} did not produce a list.")
            if not all(usable(item) for item in listed["items"]):
                raise OperationError(f"{resource} did not produce usable items.")
        except OperationError as error:
            raise OperationError(f"{message} {error}") from error
        except (OSError, UnicodeDecodeError) as error:
            raise OperationError(f"{message} {resource} could not be read: {error}") from error
        return listed["items"]

    def wait_for_pods(self, selector, message, resources=("pods",), deadline=None, notice=None):
        """Wait until every listed item has ended, or refuse with message. notice is printed once if any has not."""
        if deadline is None:
            deadline = time.monotonic() + self.args.timeout
        while (remaining := deadline - time.monotonic()) > 0:
            items = []
            for resource in resources:
                # Bound each request by the budget left, and accept no answer
                # that arrives after it. An unusable answer also names the state.
                items += self.list_within(resource, selector, remaining, message)
                if (remaining := deadline - time.monotonic()) <= 0:
                    raise OperationError(message)
            # A listed ReplicaSet has no phase, so it holds the wait.
            if all(item.get("status", {}).get("phase") in {"Succeeded", "Failed"} for item in items):
                return
            if notice:
                print(f"registry-stack: {notice}", file=sys.stderr)
                notice = None
            time.sleep(min(2, max(0, deadline - time.monotonic())))
        raise OperationError(message)

    def check_reviewed_render(self, reviewed, values, *options):
        try:
            manifest = command_output(
                [*self.helm, "template", self.args.release, str(self.chart), "-f", "-", *options],
                "Render reviewed Helm inputs", data=json.dumps(values),
            )
        except OperationError as error:
            raise OperationError(f"Helm refused the reviewed inputs for {reviewed.name}. Check them with Helm.") from error
        if manifest != reviewed.read_text(encoding="utf-8"):
            raise OperationError(f"The Helm render differs from the reviewed {reviewed.name}. Regenerate and review the bundle.")

    def check_serving_render(self):
        """Refuse serving values the chart rejects, before anything changes.

        Job renders and a stopped release leave the front out, so the chart
        would otherwise first judge the serving front at the final apply,
        after a stop or a package activation.
        """
        review = getattr(self.args, "bundle_review", None)
        if review is not None:
            for file, values in bundle_release_renders(self.target).items():
                self.check_reviewed_render(review / file, values)
            for kind in BUNDLE_OPERATIONS:
                self.check_reviewed_render(
                    review / "operations" / f"breg-{kind}.yaml",
                    bundle_operation_values(self.target, kind, self.args.database_id),
                    "--show-only", BREG_JOB_TEMPLATE,
                )
            if self.coordinator_database_id:
                for kind in COORDINATOR_BUNDLE_OPERATIONS:
                    self.check_reviewed_render(
                        review / "operations" / f"coordinator-{kind}.yaml",
                        coordinator_operation_values(self.target, kind),
                        "--show-only", COORDINATOR_JOB_TEMPLATE,
                    )
            return
        try:
            self.serving_render = command_output(
                [*self.helm, "template", self.args.release, str(self.chart), "-f", "-"],
                "Render the serving release", data=json.dumps(release_values(self.target, serve=True)),
            )
        except OperationError as error:
            raise OperationError(f"The chart refuses the serving values. Nothing was changed. {error}") from error

    def reviewed_stage(self, values):
        return next((self.args.bundle_review / file for file, expected in bundle_release_renders(self.target).items()
                     if values == expected), None)

    @contextlib.contextmanager
    def reviewed_workload_chart(self, reviewed):
        # Helm still owns release history and wait semantics. Its only template
        # emits the reviewed resources as a file, without evaluating their contents.
        with tempfile.TemporaryDirectory(prefix="registry-stack-reviewed-chart-") as directory:
            chart = Path(directory)
            metadata = decode_json((self.chart / "Chart.yaml").read_text(encoding="utf-8"), "Bundle chart metadata")
            metadata["annotations"] = {
                **(metadata.get("annotations") or {}), BUNDLE_ANNOTATION: self.args.bundle_manifest_sha256,
            }
            (chart / "Chart.yaml").write_text(json.dumps(metadata) + "\n", encoding="utf-8")
            for file in ("values.yaml", "values.schema.json"):
                if (self.chart / file).is_file():
                    shutil.copyfile(self.chart / file, chart / file)
            templates = chart / "templates"
            templates.mkdir()
            shutil.copyfile(reviewed, chart / "reviewed.yaml")
            (templates / "reviewed.yaml").write_text('{{ .Files.Get "reviewed.yaml" }}\n', encoding="utf-8")
            yield chart

    def require_reviewed_revision(self, releases):
        refusal = OperationError(
            "The existing Helm release is not a reviewed stage of this bundle. "
            "Use its original reviewed bundle or the ordinary operator path."
        )
        if len(releases) != 1:
            raise refusal
        revision = str(releases[0].get("revision", ""))
        if not re.fullmatch(r"[1-9][0-9]*", revision):
            raise refusal
        flags = [self.args.release, "--revision", revision, "-o", "json"]
        metadata = decode_json(command_output([*self.helm, "get", "metadata", *flags],
                                              "Read the existing Helm chart metadata"), "helm get metadata")
        target = (self.args.release, self.args.namespace, int(revision))
        if (metadata.get("name"), metadata.get("namespace"), metadata.get("revision")) != target:
            raise refusal
        if (metadata.get("annotations") or {}).get(BUNDLE_ANNOTATION) != self.args.bundle_manifest_sha256:
            raise refusal
        release = decode_json(command_output([*self.helm, "status", *flags],
                                             "Read the existing Helm release"), "helm status")
        if (release.get("name"), release.get("namespace"), release.get("version")) != target or release.get("hooks"):
            raise refusal
        values = release.get("config")
        reviewed = self.reviewed_stage(values)
        manifest = release.get("manifest", "")
        if reviewed is None or not isinstance(manifest, str):
            raise refusal
        with self.reviewed_workload_chart(reviewed) as chart:
            expected = command_output(
                [*self.helm, "template", self.args.release, str(chart), "-f", "-"],
                "Render the reviewed workload stage", data=json.dumps(values),
            )
        # Helm template trims the surrounding whitespace of the stored manifest.
        if manifest.strip() != expected.strip():
            raise refusal
        return values

    def apply_values(self, values, label):
        review = getattr(self.args, "bundle_review", None)
        if review is None:
            self.helm_apply(self.chart, values, label)
            return
        reviewed = self.reviewed_stage(values)
        if reviewed is None:
            raise OperationError("These Helm values have no reviewed workload manifest. Use the ordinary operator path.")
        if releases := self.releases():
            self.require_reviewed_revision(releases)
        with self.reviewed_workload_chart(reviewed) as chart:
            self.helm_apply(chart, values, label)

    def helm_apply(self, chart, values, label):
        self.fence()
        command_output([
            *self.helm, "upgrade", "--install", self.args.release, str(chart),
            "-f", "-", "--wait", f"--timeout={self.args.timeout}s",
        ], label, data=json.dumps(values), timeout=self.args.timeout + 30)

    def apply_release(self, serve):
        values = release_values(self.target, serve=serve)
        if self.coordinator_database_id and not serve:
            values = without_coordinator(values)
        # Helm waits for each apply, so a stopped or absent front starts after
        # the products are ready. A front that already serves stays up: taking
        # it down would recreate Session and sign everyone out.
        if serve and without_front(values) != values:
            deployed = self.values(all_values=False) if self.releases() else None
            front = [(deployed or {}).get(module, {}) for module in FRONT]
            if not any(module.get("enabled") and module.get("serve") for module in front):
                before_front = without_front(values)
                if self.coordinator_database_id and not (deployed or {}).get("coordinator", {}).get("serve"):
                    self.apply_values(without_coordinator(before_front), "Start Coordinator dependencies")
                self.apply_values(before_front, "Apply Helm release before Session and the application host")
        self.apply_values(values, "Apply Helm release")

    def verify_ready(self, digest):
        status, _ = self.job("status", digest)
        verify_active(status, digest, self.args.database_id)
        self.job("doctor", digest)
        return status

    def coordinator_status(self):
        digest = self.target["coordinator"]["package"]["expectedDigest"]
        status, _ = self.job("deployment-status", digest, product="coordinator")
        verify_coordinator_status(status, digest, self.coordinator_database_id)
        return status

    def read_receipt(self):
        try:
            receipt = decode_json(self.args.backup_receipt.read_text(), "Backup receipt")
        except (OSError, UnicodeDecodeError) as error:
            raise OperationError("Cannot read the required backup receipt.") from error
        if not isinstance(receipt, dict):
            raise OperationError("Backup receipt is not a JSON object. Use the receipt that capture wrote.")
        return receipt

    def verify_backup(self, digest, activation_id, check_age=True):
        receipt = self.read_receipt()
        verify_backup_receipt(
            receipt, self.args.namespace, self.args.release, self.args.database_id, digest, activation_id,
            self.args.max_backup_age_hours if check_age else None,
        )
        return receipt

    def upgrade_record(self):
        output = self.kubectl("get", "configmap", self.upgrade_record_name, "--ignore-not-found", "-o", "json")
        return decode_json(output, "Upgrade checkpoint") if output.strip() else None

    def create_upgrade_record(self, data):
        record = {
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"name": self.upgrade_record_name, "namespace": self.args.namespace},
            "immutable": True,
            "data": data,
        }
        self.fence()
        created = decode_json(self.kubectl("create", "-f", "-", "-o", "json", data=json.dumps(record)), "Upgrade checkpoint")
        if created.get("data") != data or created.get("immutable") is not True or not created["metadata"].get("uid"):
            raise OperationError("The upgrade checkpoint did not preserve the accepted inputs.")
        return created

    def remove_upgrade_record(self, record):
        path = f"/api/v1/namespaces/{self.args.namespace}/configmaps/{self.upgrade_record_name}"
        options = {"apiVersion": "v1", "kind": "DeleteOptions", "preconditions": {"uid": record["metadata"]["uid"]}}
        self.fence()
        try:
            self.kubectl("delete", "--raw", path, "-f", "-", data=json.dumps(options))
        except OperationError:
            if self.upgrade_record() is not None:
                raise

    def require_no_upgrade_record(self):
        if self.upgrade_record() is not None:
            raise OperationError(
                "An upgrade is pending. Use upgrade with the original chart, values and backup receipt. "
                "If you restored the database, use adopt-restored instead."
            )

    def bundle_configmap(self, reviewed):
        """Read one reviewed ConfigMap without exposing its contents in an error."""
        name = reviewed["metadata"]["name"]
        try:
            output = self.kubectl("get", "configmap", name, "--ignore-not-found", "-o", "json")
        except OperationError as error:
            raise OperationError(f"Cannot read reviewed ConfigMap {name}. Inspect it before retrying.") from error
        if not output.strip():
            return None
        try:
            existing = decode_json(output, f"ConfigMap {name}")
        except OperationError as error:
            raise OperationError(f"Reviewed ConfigMap {name} did not return a usable object.") from error
        if not self.bundle_configmap_matches(existing, reviewed):
            raise OperationError(
                f"Existing ConfigMap {name} does not match the reviewed immutable bundle data and target. "
                "Give changed content a new ConfigMap name."
            )
        return existing

    def bundle_configmap_matches(self, existing, reviewed):
        """Accept only the exact reviewed data at its reviewed immutable target."""
        if not isinstance(existing, dict):
            return False
        metadata = existing.get("metadata")
        target = reviewed["metadata"]
        return (
            existing.get("apiVersion") == "v1" and existing.get("kind") == "ConfigMap"
            and existing.get("immutable") is True and isinstance(metadata, dict)
            and metadata.get("name") == target["name"] and metadata.get("namespace") == target["namespace"]
            and metadata.get("deletionTimestamp") is None
            and isinstance(metadata.get("uid"), str) and bool(metadata["uid"])
            and existing.get("data") == reviewed.get("data")
            and existing.get("binaryData") == reviewed.get("binaryData")
        )

    def stage_bundle_configmaps(self):
        """Create missing reviewed ConfigMaps, reusing but never modifying exact immutable matches."""
        path = getattr(self.args, "bundle_configmaps", None)
        if path is None:
            return
        maps = decode_json(path.read_text(encoding="utf-8"), "Bundle ConfigMaps")
        missing = [reviewed for reviewed in maps["items"] if self.bundle_configmap(reviewed) is None]
        for reviewed in missing:
            name = reviewed["metadata"]["name"]
            # Outside the try: a refusal must stop the command, not count as a failed create.
            self.fence()
            try:
                output = self.kubectl("create", "-f", "-", "-o", "json", data=json.dumps(reviewed))
            except OperationError as error:
                # A timeout, lost response or concurrent create may have stored
                # the object. Re-read it and accept only the reviewed immutable
                # map. A later retry follows the same create-only path.
                try:
                    existing = self.bundle_configmap(reviewed)
                except OperationError as reconcile_error:
                    raise reconcile_error from error
                if existing is not None:
                    continue
                raise OperationError(
                    f"Kubernetes did not create reviewed ConfigMap {name}. Inspect it before retrying."
                ) from error
            try:
                created = decode_json(output, f"Created ConfigMap {name}")
            except OperationError as error:
                raise OperationError(
                    f"Kubernetes did not verify created ConfigMap {name}. Inspect it before retrying."
                ) from error
            if not self.bundle_configmap_matches(created, reviewed):
                raise OperationError(
                    f"Created ConfigMap {name} did not preserve the reviewed immutable data and target. "
                    "Inspect it before retrying."
                )

    def serves_target(self):
        """Whether Helm's deployed release is exactly the target's serving render with this chart."""
        releases = self.releases()
        if len(releases) != 1 or releases[0].get("status") != "deployed":
            return False
        if self.values(all_values=False) != release_values(self.target, serve=True):
            return False
        manifest = retrying(lambda: command_output(
            [*self.helm, "get", "manifest", self.args.release], "Read the deployed Helm manifest",
        ))
        # Helm trims the surrounding whitespace of the stored manifest.
        rendered = self.serving_render
        return isinstance(rendered, str) and bool(rendered.strip()) and manifest.strip() == rendered.strip()

    def upgrade(self):
        self.require_no_ordinary_coordinator(self.target)
        if not self.releases():
            raise OperationError("Helm has no existing release to upgrade.")
        live_values = self.values()
        self.require_no_ordinary_coordinator(live_values)
        self.check_serving_render()
        deployed = live_values["breg"]
        current = deployed["package"]["expectedDigest"]
        target = self.target["breg"]["package"]
        digest = target["expectedDigest"]
        identity = {
            "version": "1",
            "databaseId": self.args.database_id,
            "candidatePackageDigest": digest,
            "inputsSha256": upgrade_inputs_sha256(self.chart, self.target),
        }
        record = self.upgrade_record()
        previous = current
        if record is not None:
            data = record["data"]
            if any(data.get(key) != value for key, value in identity.items()):
                raise OperationError("An upgrade is pending. Retry with the original chart and values for this database.")
            previous = data["previousPackageDigest"]
            if previous == digest or current not in (previous, digest):
                raise OperationError("Helm does not identify the predecessor or candidate of the pending upgrade.")

        status, _ = self.job("status", digest)
        if record is None and status.get("activePackageDigest") == digest and self.serves_target():
            verify_active(status, digest, self.args.database_id)
            self.job("doctor", digest)
            print(f"BReg already serves {digest}. Nothing to do.")
            return None
        committed = previous != digest and status.get("activePackageDigest") == digest
        verify_active(status, digest if committed else previous, self.args.database_id)
        activation_id = previous_activation(status, previous) if committed else status["activationId"]
        # A pending upgrade checked the receipt's age when it started, and the
        # recorded digest below binds the retry to that same receipt.
        backup_sha256 = json_sha256(self.verify_backup(previous, activation_id, check_age=record is None))
        if committed and record is None:
            raise OperationError("BReg committed a successor with no recorded upgrade. Use reviewed recovery with the original inputs.")
        if record is not None:
            if record["data"]["previousActivationId"] != activation_id:
                raise OperationError("The recorded upgrade identifies a different predecessor activation.")
            if record["data"].get("backupSha256") != backup_sha256:
                raise OperationError("An upgrade is pending. Retry with the original backup receipt.")

        action = overrides = None
        if not committed:
            if current != previous:
                raise OperationError("Helm records the candidate before its BReg activation. Inspect both before continuing.")
            active_runtime = self.target["breg"].get("operation", {}).get("activeRuntimeConfig")
            overrides = successor_job_values(deployed, target, active_runtime) if previous != digest else None
            plan, _ = self.job("plan", digest, overrides)
            action = activation_action(plan, digest, "upgrade")
            if plan.get("activePackageDigest") != previous:
                raise OperationError("The database's active package differs from the serving Helm release.")
            if action and not getattr(self.args, "operator_reference", None):
                raise OperationError(
                    "Activating the successor package needs --operator-reference. "
                    "An upgrade that keeps the active package does not."
                )

        if action == "apply-successor" and record is None:
            record = self.create_upgrade_record({
                **identity, "previousPackageDigest": previous, "previousActivationId": activation_id,
                "backupSha256": backup_sha256,
            })

        # A resumed upgrade whose Helm release already serves the committed
        # target needs no maintenance stop before it is verified.
        if not committed or self.values(all_values=False) != release_values(self.target, serve=True):
            self.stop()
        if action:
            self.job(action, digest, overrides)
        status = self.verify_ready(digest)
        self.apply_release(serve=True)
        if record is not None:
            self.remove_upgrade_record(record)
        return status

    def apply(self):
        self.require_no_ordinary_coordinator(self.target)
        # Use the same chart bytes for the plan, activation and Helm apply.
        with tempfile.TemporaryDirectory(prefix="registry-stack-chart-") as directory:
            source = self.chart
            if source.is_dir():
                staged = Path(directory) / "chart"
                shutil.copytree(source, staged)
            else:
                staged = Path(directory) / "chart.tgz"
                shutil.copyfile(source, staged)
            self.chart = staged
            try:
                return self.upgrade() if self.args.action == "upgrade" else self.install()
            finally:
                self.chart = source

    def install(self):
        self.require_no_upgrade_record()
        self.check_serving_render()
        existing = self.releases()
        recorded = {}
        if existing:
            if getattr(self.args, "bundle_review", None) is not None:
                recorded = self.require_reviewed_revision(existing)
            else:
                recorded = self.values(all_values=False)
                self.require_no_ordinary_coordinator(recorded or {})
                require_install_retry(self.target, recorded)
        digest = self.target["breg"]["package"]["expectedDigest"]
        plan, _ = self.job("plan", digest)
        if getattr(self.args, "bundle_review", None) is not None and plan.get("databaseId") != self.args.database_id:
            raise OperationError(
                "The plan did not verify the reviewed BReg database ID. Check identity.databaseId in runtime.yaml."
            )
        action = activation_action(plan, digest, "install")
        if not existing and action is None:
            raise OperationError("The database is already active outside this Helm release. Use the recovery procedure.")
        if action and not getattr(self.args, "operator_reference", None):
            raise OperationError(
                "Activating the package needs --operator-reference. Reopening an active installation does not."
            )
        self.stage_bundle_configmaps()
        coordinator_initial = False
        if self.coordinator_database_id:
            coordinator_digest = self.target["coordinator"]["package"]["expectedDigest"]
            coordinator_plan, _ = self.job("plan", coordinator_digest, product="coordinator")
            coordinator_initial = coordinator_needs_activation(
                coordinator_plan, coordinator_digest, self.coordinator_database_id,
            )
            if not existing and not coordinator_initial:
                raise OperationError("Coordinator is active outside this Helm release. Use its recovery procedure.")
            if coordinator_initial and recorded.get("coordinator", {}).get("serve"):
                raise OperationError("The serving Coordinator lost its activation. Inspect deployment-status and recover it explicitly.")
            if coordinator_initial and not getattr(self.args, "operator_reference", None):
                raise OperationError("Activating Coordinator needs --operator-reference.")
            if coordinator_initial:
                receipt = self.kubectl("get", "configmap", self.coordinator_receipt_name(),
                                       "--ignore-not-found", "-o", "name")
                if receipt.strip():
                    raise OperationError("The recorded Coordinator activation is missing from the database. Use its recovery procedure.")
            else:
                recorded_activation = self.coordinator_activation_evidence(coordinator_digest, coordinator_plan["active"])
        if existing and action:
            self.stop()
        elif not existing:
            self.apply_release(serve=False)
        if action:
            self.job(action, digest)
        status = self.verify_ready(digest)
        if self.coordinator_database_id:
            active = coordinator_plan["active"]
            if coordinator_initial:
                report, _ = self.job("apply-initial", coordinator_digest, product="coordinator")
                active = report.get("activation")
                if (report.get("workflowsDigest") != coordinator_digest
                        or not coordinator_active_matches(active, coordinator_digest, self.coordinator_database_id)):
                    raise OperationError("Coordinator initial apply did not verify the reviewed activation.")
                recorded_activation = self.coordinator_activation_evidence(coordinator_digest, active)
            coordinator = self.coordinator_status()
            if coordinator["active"]["activationId"] != recorded_activation:
                raise OperationError("The reviewed Coordinator activation changed before serving. Inspect deployment-status.")
            status = {**status, "coordinator": coordinator}
        self.apply_release(serve=True)
        return status

    def adopt(self):
        self.require_no_ordinary_coordinator(self.target)
        messaging = self.target.get("messaging") or {}
        if messaging.get("enabled") and messaging.get("serve") and not self.args.confirm_messages_settled:
            raise OperationError(
                "The values serve Messaging, and messages that waited in the backup would leave when it starts. "
                "Nothing was changed. Set messaging.serve to false in the values file and run the command again. Then "
                "mark the messages with `messagingctl messages park-restored` and settle them. If they are settled "
                "already, run the command with --confirm-messages-settled."
            )
        physical = self.args.physical_copy
        receipt = None if physical else self.read_receipt()
        if self.upgrade_record() is not None:
            raise OperationError(
                f"An upgrade record from before the restore exists, the ConfigMap {self.upgrade_record_name}. Do not "
                "run upgrade. Follow step 3 of \"Restore a physical copy\" in deploy/OPERATIONS.md, then run the same "
                "command again."
            )
        self.check_serving_render()
        live_values = self.values() if self.releases() else None
        if live_values is not None:
            self.require_no_ordinary_coordinator(live_values)
            if live_values["breg"].get("serve"):
                raise OperationError(
                    "This release already serves BReg. Nothing was changed. If adopt-restored finished, nothing is "
                    "left to do. If it stopped before it finished, or you restored a physical copy under this "
                    "release, run `stop`, then run the same command again. The copy must be claimed before BReg "
                    "serves it. If you restored a dump under this release, use a clean target Helm release instead."
                )
        # The recorded values do not show a Pod that outlived its Deployment.
        self.wait_for_pods(
            self.selector,
            "Could not confirm that every Pod of this release has ended. One of them may serve the restored database. "
            "Nothing was changed. Find out why they still run, then run the same command again. For a Pod on a lost "
            "server, confirm that the server is off, then remove the node or the Pod. `stop` does not stop "
            "Coordinator, Messaging or the Document Store: set their serve values to false in the applied Helm "
            "values, and keep breg.serve false there.",
            notice=f"Waiting up to {self.args.timeout} seconds for the Pods of this release to end.",
        )
        # The checks only read. Nothing changes until they pass.
        digest = self.check_physical_copy() if physical else self.check_logical_copy(live_values, receipt)
        # A claim that names this database does not prove that claim-adopt ran on this copy, because a physical copy
        # keeps the claim it was taken with. Nothing serves the copy yet, so claiming it again is safe, and a retry
        # does that rather than trust an earlier run.
        self.job("claim-adopt", digest)
        status = self.verify_ready(digest)
        self.apply_release(serve=True)
        return status

    def check_logical_copy(self, live_values, receipt):
        """Check a restored dump against its backup receipt and return its package digest."""
        report, digest = self.job("claim-status")
        claim = report.get("instanceClaim")
        if not isinstance(claim, dict) or not claim.get("claim") or type(claim.get("matches")) is not bool:
            raise OperationError(
                "The target did not show a restored logical copy with a prior instance claim. "
                "Restore the bundle into the database that the database URLs name, then run the same command again."
            )
        if live_values is not None and (
            not claim["matches"] or live_values["breg"]["package"]["expectedDigest"] != digest
        ):
            raise OperationError("Use a clean target Helm release for a logical restore.")
        # The status report answers for a copy that has not been adopted, with instanceClaim.matches false.
        restored, _ = self.job("status", digest)
        verify_restored_database(restored, receipt, self.args.database_id, digest)
        if claim["matches"] and not claimed_since_backup(claim["claim"], receipt):
            raise OperationError(
                "The instance claim already names this database and is not newer than the backup in the receipt, so "
                "nothing shows that adopt-restored ever claimed this copy. Nothing was changed. If this is a physical "
                "copy (a base backup, point-in-time recovery, storage snapshot or promoted standby), run the command "
                "with --physical-copy instead of --backup-receipt. If you restored the bundle, either the database "
                "URLs still name the original, or the clock of the database server is behind the backup host. Correct "
                "that, then run the same command again. If it refuses again, restore the bundle again into an empty "
                "database first."
            )
        return digest

    def check_physical_copy(self):
        """Check what a physical copy itself records, name what stays unchecked and return its package digest."""
        # A stopped release may record another package: the recovery point can lie before an upgrade.
        restored, digest = self.job("status")
        verify_restored_database(restored, None, self.args.database_id, digest)
        if (restored.get("instanceClaim") or {}).get("matches") is not True:
            raise OperationError(
                "The instance claim names another database, so this is not a physical copy. For a restored dump, run "
                "the command with --backup-receipt instead of --physical-copy."
            )
        print(
            f"registry-stack: A physical copy has no backup receipt. Checked: database ID {self.args.database_id}, "
            f"active package {digest} as staged, and a ready activation {restored['activationId']}. Not checked: "
            "which backup this copy came from, whether it reached the intended recovery point, and whether this is "
            "the copy and not the original. Compare the activation with your backup record. This path has not been run "
            "on a Kubernetes cluster by the project yet.",
            file=sys.stderr,
        )
        return digest


def bind_service_bundle(args, snapshot):
    """Bind a reviewed deployment's target and snapshot the exact Helm inputs."""
    try:
        hashes = file_hashes(args.bundle)
        manifest_bytes = (args.bundle / "bundle.json").read_bytes()
        reviewed = args.bundle_manifest_sha256
        if (hashes.pop("bundle.json", None) != reviewed
                or hashlib.sha256(manifest_bytes).hexdigest() != reviewed):
            raise OperationError("The bundle manifest differs from the reviewed SHA-256.")
        manifest = decode_json(manifest_bytes.decode("utf-8"), "Helm service bundle")
        if (not isinstance(manifest, dict) or manifest.get("version") != 1
                or manifest.get("files") != hashes):
            raise OperationError("Helm service bundle file hashes differ from the recorded inventory.")
        args.namespace = manifest.get("namespace")
        args.release = manifest.get("release")
        args.database_id = manifest.get("databaseId")
        args.coordinator_database_id = manifest.get("coordinatorDatabaseId")
        args.chart = snapshot / "chart"
        args.values = snapshot / "values.json"
        args.bundle_configmaps = snapshot / "configmaps.json"
        args.bundle_review = snapshot
        shutil.copytree(args.bundle / "chart", args.chart, symlinks=True)
        shutil.copyfile(args.bundle / "values.json", args.values, follow_symlinks=False)
        shutil.copyfile(args.bundle / "configmaps.json", args.bundle_configmaps, follow_symlinks=False)
        values = decode_json(args.values.read_text(encoding="utf-8"), "Reviewed Helm values")
        if not isinstance(values, dict):
            raise OperationError("Reviewed Helm values must be a JSON object.")
        managed_coordinator = isinstance(args.coordinator_database_id, str) and bool(args.coordinator_database_id)
        require_supported_bundle_workloads(values, coordinator=managed_coordinator, status_only=args.action == "status")
        if (args.coordinator_database_id is not None and not managed_coordinator
                or managed_coordinator != bool(values.get("coordinator", {}).get("enabled"))):
            raise OperationError("The reviewed Coordinator values and database identity must agree.")
        reviewed_manifests = [
            *bundle_release_renders(values),
            *(f"operations/breg-{kind}.yaml" for kind in BUNDLE_OPERATIONS),
        ]
        if managed_coordinator:
            reviewed_manifests.extend(f"operations/coordinator-{kind}.yaml" for kind in COORDINATOR_BUNDLE_OPERATIONS)
        (snapshot / "operations").mkdir()
        for file in reviewed_manifests:
            shutil.copyfile(args.bundle / file, snapshot / file, follow_symlinks=False)
        helm_hashes = {file: digest for file, digest in hashes.items()
                       if file in {"values.json", "configmaps.json", *reviewed_manifests} or file.startswith("chart/")}
        if file_hashes(snapshot) != helm_hashes:
            raise OperationError("Helm service bundle changed while staging the reviewed inputs.")
        maps = decode_json(args.bundle_configmaps.read_text(encoding="utf-8"), "Bundle ConfigMaps")
        if not isinstance(maps, dict) or maps.get("apiVersion") != "v1" or maps.get("kind") != "List":
            raise OperationError("The Helm service bundle must contain a Kubernetes ConfigMap List.")
        items = maps.get("items")
        if not isinstance(items, list) or not items:
            raise OperationError("The Helm service bundle must contain immutable ConfigMaps in its recorded namespace.")
        names = set()
        for item in items:
            metadata = item.get("metadata") if isinstance(item, dict) else None
            data = item.get("data") if isinstance(item, dict) else None
            name = metadata.get("name") if isinstance(metadata, dict) else None
            if (
                not isinstance(item, dict) or item.get("apiVersion") != "v1" or item.get("kind") != "ConfigMap"
                or item.get("immutable") is not True or not isinstance(metadata, dict)
                or metadata.get("namespace") != args.namespace or not isinstance(name, str)
                or len(name) > 253 or not DNS_NAME.fullmatch(name) or name in names
                or not isinstance(data, dict)
                or any(not isinstance(key, str) or not isinstance(value, str) for key, value in data.items())
            ):
                raise OperationError(
                    "The Helm service bundle must contain uniquely named immutable ConfigMaps in its recorded namespace."
                )
            names.add(name)
        if managed_coordinator:
            runtime = values["coordinator"].get("runtimeConfig", {})
            key = runtime.get("key", "runtime.yaml")
            if not any(item["metadata"]["name"] == runtime.get("configMapName") and key in item["data"]
                       for item in items):
                raise OperationError("The reviewed bundle must contain the immutable Coordinator runtime ConfigMap.")
    except (BundleError, OSError, UnicodeError) as error:
        raise OperationError(f"Cannot read the Helm service bundle. {error}") from error


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kube-context", required=True)
    parser.add_argument("--bundle", type=Path, help="Reviewed service bundle with its chart, values and target.")
    parser.add_argument("--bundle-manifest-sha256", help="The reviewed SHA-256 of bundle.json, required with --bundle.")
    parser.add_argument("--namespace")
    parser.add_argument("--release")
    parser.add_argument("--database-id")
    parser.add_argument("--values", type=Path, help="Operator Helm values in JSON.")
    parser.add_argument("--chart", type=Path)
    parser.add_argument("--helm-bin", default=os.environ.get("REGISTRY_STACK_HELM", "helm"))
    parser.add_argument("--kubectl-bin", default=os.environ.get("REGISTRY_STACK_KUBECTL", "kubectl"))
    parser.add_argument("--timeout", type=int, default=300)
    commands = parser.add_subparsers(dest="action", required=True)
    install = commands.add_parser("install", help="Activate a new registry or resume the exact installation.")
    commands.add_parser("status", help="Inspect the product ledger and Helm release.")
    commands.add_parser("claim-status", help="Inspect the connected BReg database instance claim.")
    commands.add_parser("stop", help="Record a stopped Helm release for a coordinated backup and wait for its Pods.")
    upgrade = commands.add_parser("upgrade", help="Quiesce and apply a reviewed successor.")
    upgrade.add_argument("--backup-receipt", type=Path, required=True)
    upgrade.add_argument("--max-backup-age-hours", type=int, default=26)
    for command in (install, upgrade):
        command.add_argument(
            "--operator-reference", type=operator_reference,
            help="Change or ticket reference that BReg and Coordinator record, as a keyed hash, with a package "
            "activation. Needed only when the command activates a package.",
        )
    restore = commands.add_parser("adopt-restored", help="Adopt a restored copy after permanently fencing the source.")
    restore.add_argument("--confirm-original-fenced", action="store_true", required=True)
    origin = restore.add_mutually_exclusive_group(required=True)
    origin.add_argument(
        "--backup-receipt", type=Path,
        help="Receipt of the backup bundle that was restored. The restored database must match it.",
    )
    origin.add_argument(
        "--physical-copy", action="store_true",
        help="The database is a physical copy: a base backup, point-in-time recovery, storage snapshot or promoted "
        "standby. It has no receipt, and its claim is always adopted again before BReg serves. Not run on a "
        "Kubernetes cluster by the project yet: rehearse it first.",
    )
    restore.add_argument(
        "--confirm-messages-settled", action="store_true",
        help="States that the messages that waited in the backup are marked and settled. Required when the values "
        "serve Messaging, because it sends the ones that still wait.",
    )
    args = parser.parse_args()
    explicit = (args.namespace, args.release, args.database_id, args.values, args.chart)
    if args.bundle and any(value is not None for value in explicit):
        parser.error("Use --bundle or explicit namespace, release, database ID, chart and values.")
    if args.bundle and args.action not in ("install", "status", "stop"):
        parser.error(
            "A bundle covers initial install, exact reopen, status and stop. For other operations, use the ordinary operator path."
        )
    if args.bundle and not DIGEST.fullmatch(f"sha256:{args.bundle_manifest_sha256}"):
        parser.error("Supply the reviewed bundle manifest SHA-256 with --bundle-manifest-sha256.")
    if not args.bundle and args.bundle_manifest_sha256 is not None:
        parser.error("--bundle-manifest-sha256 requires --bundle.")
    if args.action == "upgrade" and args.max_backup_age_hours < 1:
        parser.error("Supply a positive backup window.")

    try:
        with contextlib.ExitStack() as cleanup:
            if args.bundle:
                snapshot = cleanup.enter_context(tempfile.TemporaryDirectory(prefix="registry-stack-helm-inputs-"))
                bind_service_bundle(args, Path(snapshot))
            else:
                args.chart = args.chart or CHART
            if not all(isinstance(item, str) and item for item in (args.namespace, args.release, args.database_id)):
                parser.error("Supply the Kubernetes namespace, Helm release and BReg database ID.")
            if not DNS_LABEL.fullmatch(args.namespace) or not DNS_LABEL.fullmatch(args.release) or len(args.release) > 53:
                parser.error("Use a Kubernetes namespace and a valid Helm release name.")
            chart_exists = args.chart.is_dir() or (args.chart.is_file() and args.chart.suffix == ".tgz")
            if not args.values or not args.values.is_file() or not chart_exists or not 1 <= args.timeout <= 3600:
                parser.error("Supply a values file, chart directory or archive, and timeout between 1 and 3600 seconds.")
            run_operation(args)
    except KeyError as error:
        # Installation checks the values file on load, so a missing key comes
        # from what Helm, Kubernetes, the upgrade record or BReg returned.
        parser.exit(1, (
            f"registry-stack: Missing key {error} in the Helm release values, a Kubernetes object, the upgrade "
            "record or a BReg report. "
            "Inspect them before retrying.\n"
        ))
    except (OperationError, OSError, TypeError, AttributeError) as error:
        parser.exit(1, f"registry-stack: {error}\n")


def run_operation(args):
    installation = Installation(args)
    # stop reads the release's recorded values, so it also serves a release without BReg.
    if args.action != "stop":
        installation.require_staged_package()
    with installation.lock():
        installation.require_settled_release()
        if getattr(args, "bundle_review", None) is not None and args.action in ("status", "stop"):
            installation.check_serving_render()
        if args.action == "status":
            if installation.coordinator_database_id:
                installation.require_reviewed_revision(installation.releases())
            status, digest = installation.job("status")
            verify_active(status, digest, args.database_id)
            report = {"helm": installation.releases(), "database": status}
            if installation.coordinator_database_id:
                report["coordinator"] = installation.coordinator_status()
            print(json.dumps(report, indent=2))
        elif args.action == "claim-status":
            report, _ = installation.job("claim-status")
            print(json.dumps(report, indent=2))
        elif args.action == "stop":
            installation.stop()
            print(
                "Serving workloads are stopped. Helm keeps the release stopped until install, with the same values, or "
                "upgrade reopens it. If you restore the database, use adopt-restored instead."
            )
        elif args.action == "adopt-restored":
            print(json.dumps(installation.adopt(), indent=2))
        elif (result := installation.apply()) is not None:
            print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
