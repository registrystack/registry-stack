#!/usr/bin/env python3
"""Render a BReg service project for review and installation with the reference Helm chart."""

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path, PurePosixPath

from stack_operator import (
    BREG_JOB_TEMPLATE, BUNDLE_OPERATIONS, CHART, COORDINATOR_BUNDLE_OPERATIONS,
    COORDINATOR_JOB_TEMPLATE, DIGEST, OperationError, bundle_operation_values,
    bundle_release_renders, coordinator_operation_values, coordinator_workflow_digest,
    release_values, require_supported_bundle_workloads,
)
from state_bundle import DNS_LABEL, BundleError, file_hashes

PRODUCTS = {"breg", "casework", "coordinator", "evidence"}
DEPLOY = Path(__file__).resolve().parent


def checked_command(command, label, data=None):
    try:
        result = subprocess.run(command, input=data, capture_output=True, text=True, timeout=120, check=False)
    except FileNotFoundError as error:
        raise BundleError(f"Required command is unavailable: {Path(command[0]).name}.") from error
    except subprocess.TimeoutExpired as error:
        raise BundleError(f"{label} timed out.") from error
    if result.returncode:
        # The tools inspect operator files. Their error output can include values.
        raise BundleError(f"{label} failed (exit {result.returncode}). Check the supplied inputs with that tool.")
    return result.stdout


def json_object(value, label):
    if not isinstance(value, dict):
        raise BundleError(f"{label} must be a JSON object.")
    return value


def read_json(text, label):
    try:
        return json_object(json.loads(text), label)
    except ValueError as error:
        raise BundleError(f"{label} is not valid JSON.") from error


def write_json(path, data):
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def enable_workloads(values, plan, *, coordinator=False):
    products = [item["product"] for item in plan["products"]]
    require_supported_bundle_workloads(values, products, coordinator=coordinator)
    declared = set()
    for product in products:
        if product not in PRODUCTS:
            raise BundleError(f"The reference Helm chart has no workload for {product}.")
        if product in declared:
            raise BundleError(f"The reference Helm chart serves one {product} project per release.")
        declared.add(product)
    if coordinator and "coordinator" not in declared:
        raise BundleError("Supply --coordinator-runtime only for a declared Coordinator.")
    if "breg" not in declared or not plan.get("ui"):
        raise BundleError("Declare a BReg project and a UI in service.yaml for this Helm bundle.")
    for product in sorted(PRODUCTS | {"appKit"}):
        settings = values.get(product, {})
        if settings.get("ingress", {}).get("enabled"):
            raise BundleError(f"Use session.ingress for the public service. Remove {product}.ingress from the settings.")
        if product not in declared and settings.get("enabled"):
            raise BundleError(f"{product} is not declared in service.yaml. Disable it in the deployment settings.")
    for component in sorted(declared | {"session", "application"}):
        settings = json_object(values.get(component), f"Helm settings for {component}")
        if settings.get("enabled") is False or settings.get("serve") is False:
            raise BundleError(f"Helm settings disable {component}, which this service needs to serve.")
        settings.update(enabled=True, serve=True)
    if values["breg"].get("operation", {}).get("candidate"):
        raise BundleError("Remove breg.operation.candidate. A Helm service bundle covers the initial BReg package.")
    package = json_object(values["breg"].get("package"), "breg.package")
    if not package.get("existingClaim") or not DIGEST.fullmatch(str(package.get("expectedDigest", ""))):
        raise BundleError("Supply breg.package.existingClaim and the sealed breg.package.expectedDigest.")
    return release_values(values, serve=True)


def stage_application(args, stage, plan, declaration_digest, values):
    report = read_json(args.preview_report.read_text(encoding="utf-8"), "Preview export report")
    if report.get("status") != "exported" or report.get("declarationDigest") != declaration_digest:
        raise BundleError("Export the application again from this service.yaml with rstack dev export-preview.")
    application = stage / "application"
    if args.preview_bundle.is_symlink():
        raise BundleError("Supply the actual preview export directory.")
    shutil.copytree(args.preview_bundle, application, symlinks=True)
    hashes = file_hashes(application)
    pairs = sorted(hashes.items())
    # Same ordered path/hash pairs as rstack dev export-preview and the application host.
    digest = hashlib.sha256(json.dumps(pairs, ensure_ascii=False, separators=(",", ":")).encode()).hexdigest()
    if digest != report.get("bundleDigest") or sorted(hashes) != report.get("files"):
        raise BundleError("The application bundle digest or inventory differs from the preview export report.")
    manifest = (application / "manifest.json").read_bytes().decode("utf-8")
    metadata = read_json(manifest, "Preview manifest")
    service = plan.get("service") or {}
    if (metadata.get("declarationDigest") != declaration_digest
            or metadata.get("serviceId") != service.get("publicService")):
        raise BundleError("The preview manifest does not identify this service.yaml.")
    bundle = json_object(values["application"].get("bundle"), "application.bundle")
    functions = json_object(values.setdefault("functions", {}), "functions")
    for owner, key, expected in ((bundle, "expectedDigest", digest), (functions, "manifest", manifest)):
        if owner.get(key) not in (None, "", expected):
            raise BundleError(f"Remove the stale {key} from the settings. It comes from the checked application export.")
        owner[key] = expected
    return digest


def check_upstream_targets(yq, runtime, upstreams, has_functions):
    routes = read_json(checked_command(
        [yq, "eval", "-o=json", '{"modules": .modules, "pages": .pages, "functions": .functions}', str(runtime)],
        "Session route parsing with mikefarah yq v4",
    ), "Session routes")
    if bool(routes.get("functions")) != has_functions:
        raise BundleError("The Session runtime's functions must match service.yaml.")
    configured = {upstream["cluster"]: upstream for upstream in upstreams}
    if len(configured) != len(upstreams):
        raise BundleError("Give each session.upstreams entry a distinct cluster.")
    targets = [(module["upstream"]["cluster"], module["product"])
               for module in routes.get("modules") or [] if module.get("product")]
    targets += [(page["upstream"]["cluster"], "pages") for page in routes.get("pages") or []]
    if has_functions:
        targets.append(("functions", "functions"))
    for cluster, target in targets:
        if target not in {"breg", "casework", "coordinator", "pages", "functions"}:
            raise BundleError(f"The Helm Session relay has no target for {target}.")
        if configured.get(cluster, {}).get("target") != target:
            raise BundleError(f"Session upstream {cluster} must target {target}.")
    if has_functions and configured["functions"]["listenPort"] != 8300:
        raise BundleError("Set the Session functions upstream listenPort to the chart's function relay port, 8300.")


def stage_session(args, stage, values, has_functions):
    rstack = [args.rstack_bin, "--format", "json"]
    if has_functions:
        checked_command([
            *rstack, "service", "session-functions", "--service", str(args.service),
            "--session", str(args.session_runtime), "--identity", str(args.identity_receipt), "--check",
        ], "Session functions check")

    session = values["session"]
    gateway = json_object(session.get("gateway"), "session.gateway")
    origin = values["application"].get("publicOrigin")
    if not isinstance(origin, str) or not origin:
        raise BundleError("Supply application.publicOrigin for the public service.")
    command = [
        sys.executable, "-B", "-I", str(DEPLOY / "one_host_config.py"),
        "--session-bin", args.session_bin, "--source", str(args.session_runtime),
        "--identity-receipt", str(args.identity_receipt), "--public-origin", origin,
        "--listen", f"127.0.0.1:{gateway.get('listenPort', 8443)}", "--output", str(stage / "config"),
    ]
    for upstream in session.get("upstreams", []):
        if upstream.get("target") != "functions":
            command += ["--upstream", f"{upstream['cluster']}=127.0.0.1:{upstream['listenPort']}"]
    if has_functions:
        command.append("--chart-functions-door")
    if session.get("reviewDoor", {}).get("enabled"):
        command.append("--chart-review-door")
    if gateway.get("tls", {}).get("secretName"):
        command += ["--tls-certificate", "/run/tls/app.crt", "--tls-key", "/run/tls/app.key"]
    checked_command(command, "Session runtime and gateway generation")
    check_upstream_targets(args.yq_bin, stage / "config/session.yaml", session.get("upstreams", []), has_functions)

    config_maps = {}
    for binding, file in ((session.get("runtimeConfig"), "session.yaml"), (gateway.get("config"), "envoy.json")):
        binding = json_object(binding, f"ConfigMap binding for {file}")
        name = binding.get("configMapName")
        if not isinstance(name, str) or not name:
            raise BundleError(f"Supply the ConfigMap name for {file} in the Helm settings.")
        key = binding.get("key", file)
        data = config_maps.setdefault(name, {})
        if key in data:
            raise BundleError(f"Use different Session and gateway keys in the shared ConfigMap {name}.")
        data[key] = (stage / "config" / file).read_text(encoding="utf-8")
    write_json(stage / "configmaps.json", {
        "apiVersion": "v1", "kind": "List", "items": [
            {"apiVersion": "v1", "kind": "ConfigMap", "immutable": True,
             "metadata": {"name": name, "namespace": args.namespace}, "data": data}
            for name, data in sorted(config_maps.items())
        ],
    })


def stage_coordinator(path, yq, stage, values):
    runtime = path.read_text(encoding="utf-8")
    deployment = read_json(checked_command(
        [yq, "eval", "-o=json", ".deployment", "-"], "Coordinator deployment parsing", data=runtime,
    ), "Coordinator deployment")
    database_id = deployment.get("databaseId")
    if not isinstance(database_id, str) or not database_id:
        raise BundleError("Declare the Coordinator deployment.databaseId.")
    digest = coordinator_workflow_digest(deployment)
    settings = values["coordinator"]
    package = json_object(settings.get("package"), "Coordinator package")
    if not package.get("existingClaim"):
        raise BundleError("Supply the Coordinator workflow package claim.")
    if package.get("expectedDigest") not in (None, "", digest):
        raise BundleError("The Coordinator chart package digest differs from the runtime's workflow set digest.")
    package["expectedDigest"] = digest
    mount = PurePosixPath("/var/lib/registry-coordinator/package")
    workflows = json_object(deployment.get("workflows"), "Coordinator workflows")
    for workflow in workflows.values():
        package_pin = json_object(workflow, "Coordinator workflow").get("package")
        source = json_object(package_pin, "Coordinator workflow package").get("root")
        if not isinstance(source, str):
            raise BundleError("Declare each Coordinator workflow root inside its package mount.")
        source = PurePosixPath(source)
        if ".." in source.parts or not source.is_relative_to(mount):
            raise BundleError("Declare each Coordinator workflow root inside its package mount.")
    config = json_object(settings.get("runtimeConfig"), "Coordinator runtimeConfig")
    name = config.get("configMapName")
    key = config.get("key", "runtime.yaml")
    if not isinstance(name, str) or not name or not isinstance(key, str) or not key:
        raise BundleError("Supply the Coordinator runtime ConfigMap name and key in Helm settings.")
    maps_path = stage / "configmaps.json"
    maps = read_json(maps_path.read_text(encoding="utf-8"), "Bundle ConfigMaps")
    if any(item["metadata"]["name"] == name for item in maps["items"]):
        raise BundleError("Use a separate immutable ConfigMap for Coordinator runtime inputs.")
    maps["items"].append({
        "apiVersion": "v1", "kind": "ConfigMap", "immutable": True,
        "metadata": {"name": name, "namespace": maps["items"][0]["metadata"]["namespace"]},
        "data": {key: runtime},
    })
    write_json(maps_path, maps)
    return database_id


def render_chart(args, stage, values):
    shutil.copytree(CHART, stage / "chart", ignore=shutil.ignore_patterns("tests"))
    metadata = stage / "chart/Chart.yaml"
    chart_metadata = read_json(checked_command(
        [args.yq_bin, "eval", "-o=json", ".", str(metadata)], "Helm chart metadata conversion",
    ), "Helm chart metadata")
    # JSON is valid YAML. Keep the reviewed metadata readable with Python's
    # standard library so the operator can stamp the chart without a YAML tool.
    write_json(metadata, chart_metadata)
    write_json(stage / "values.json", values)
    helm = [args.helm_bin, "template", args.release, str(stage / "chart"), "--namespace", args.namespace, "-f", "-"]
    for file, workload_values in bundle_release_renders(values).items():
        manifest = checked_command(helm, f"Helm rendering of {file}", data=json.dumps(workload_values))
        (stage / file).write_text(manifest, encoding="utf-8")
    operations = stage / "operations"
    operations.mkdir()
    for kind in BUNDLE_OPERATIONS:
        operation = bundle_operation_values(values, kind, args.database_id)
        manifest = checked_command(
            [*helm, "--show-only", BREG_JOB_TEMPLATE],
            f"Helm rendering of the BReg {kind} Job", data=json.dumps(operation),
        )
        (operations / f"breg-{kind}.yaml").write_text(manifest, encoding="utf-8")
    if values.get("coordinator", {}).get("enabled"):
        for kind in COORDINATOR_BUNDLE_OPERATIONS:
            operation = coordinator_operation_values(values, kind)
            manifest = checked_command(
                [*helm, "--show-only", COORDINATOR_JOB_TEMPLATE],
                f"Helm rendering of the Coordinator {kind} Job", data=json.dumps(operation),
            )
            (operations / f"coordinator-{kind}.yaml").write_text(manifest, encoding="utf-8")


def generate(args, stage):
    plan = read_json(checked_command(
        [args.rstack_bin, "--format", "json", "service", "plan", str(args.service)], "rstack service plan",
    ), "Service plan")
    declaration_digest = plan.get("deploymentDeclarationDigest")
    if not isinstance(declaration_digest, str) or not re.fullmatch(r"[0-9a-f]{64}", declaration_digest):
        raise BundleError("The service plan has no valid deploymentDeclarationDigest. "
                          "Use rstack from the same verified source as this generator.")
    values = enable_workloads(
        read_json(args.values.read_text(encoding="utf-8"), "Helm settings"),
        plan, coordinator=args.coordinator_runtime is not None,
    )
    digest = stage_application(args, stage, plan, declaration_digest, values)
    stage_session(args, stage, values, bool(plan.get("functions")))
    coordinator = {}
    if args.coordinator_runtime is not None:
        coordinator["coordinatorDatabaseId"] = stage_coordinator(args.coordinator_runtime, args.yq_bin, stage, values)
    render_chart(args, stage, values)
    write_json(stage / "bundle.json", {
        "version": 1, "serviceId": plan["service"]["publicService"], "declarationDigest": declaration_digest,
        "applicationBundleDigest": digest, "namespace": args.namespace, "release": args.release,
        "databaseId": args.database_id, **coordinator, "files": file_hashes(stage),
    })


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("service", "values", "session-runtime", "identity-receipt", "preview-bundle", "preview-report", "output"):
        parser.add_argument(f"--{option}", type=Path, required=True)
    parser.add_argument("--coordinator-runtime", type=Path, help="Reviewed Coordinator runtime file for a declared workload.")
    parser.add_argument("--namespace", required=True)
    parser.add_argument("--release", required=True)
    parser.add_argument("--database-id", required=True)
    parser.add_argument("--rstack-bin", default="rstack")
    parser.add_argument("--session-bin", default="registry-session")
    parser.add_argument("--helm-bin", default=os.environ.get("REGISTRY_STACK_HELM", "helm"))
    parser.add_argument("--yq-bin", default="yq", help="mikefarah yq v4 executable.")
    args = parser.parse_args()
    if not DNS_LABEL.fullmatch(args.namespace) or not DNS_LABEL.fullmatch(args.release) or len(args.release) > 53:
        parser.error("Use a Kubernetes namespace and a valid Helm release name.")
    output = args.output.absolute()
    if output.exists() or output.is_symlink():
        parser.error("The output already exists. Choose a new bundle directory.")
    if any(output.resolve().is_relative_to(root.resolve()) for root in (args.preview_bundle, CHART)):
        parser.error("Choose an output outside the application export and chart directories.")
    try:
        with tempfile.TemporaryDirectory(prefix=".helm-service-", dir=output.parent) as scratch:
            stage = Path(scratch) / "bundle"
            stage.mkdir(mode=0o700)
            generate(args, stage)
            manifest_sha256 = hashlib.sha256((stage / "bundle.json").read_bytes()).hexdigest()
            # Reserve the name before the atomic rename so concurrent renders cannot replace a bundle.
            output.mkdir(mode=0o700)
            try:
                stage.rename(output)
            except OSError:
                output.rmdir()
                raise
    except (BundleError, OperationError, OSError, KeyError, TypeError, AttributeError, UnicodeError) as error:
        parser.exit(1, f"Helm service bundle: {error}\n")
    print(f"Wrote Helm service bundle to {output}.")
    print(f"Bundle manifest SHA-256 {manifest_sha256}")


if __name__ == "__main__":
    main()
