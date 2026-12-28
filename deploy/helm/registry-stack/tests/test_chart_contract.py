"""Structured contract tests for the Registry Stack Helm chart.

Each test renders the chart with Helm, converts the manifests to JSON with
mikefarah yq v4, and asserts on individual workloads. Run through
chart-contract.sh, which passes HELM_BIN and checks that both tools exist.
"""

import hashlib
import ipaddress
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

CHART = Path(__file__).resolve().parent.parent
FIXTURE = CHART / "tests" / "fixtures" / "complete.yaml"
EXTENSIONS = CHART / "tests" / "fixtures" / "extensions.yaml"
ONE_HOST = CHART / "tests" / "fixtures" / "one-host.yaml"
CASEWORK_SENDER = CHART / "tests" / "fixtures" / "casework-sender.yaml"
WORKFLOW = CHART / "tests" / "fixtures" / "workflow.yaml"
DOCUMENTS = CHART / "tests" / "fixtures" / "documents.yaml"
NAMESPACE = "registry-pilot"
RELEASE = "pilot"

DIGEST_A = "sha256:" + "a" * 64
NO_SERVE = [
    "--set", "breg.serve=false",
    "--set", "appKit.serve=false",
    "--set", "casework.serve=false",
    "--set", "evidence.serve=false",
]
BREG_JOB = "templates/breg-operation-job.yaml"
CASEWORK_JOB = "templates/casework-operation-job.yaml"
EVIDENCE_JOB = "templates/evidence-operation-job.yaml"
FUNCTIONS_JOB = "templates/functions-operation-job.yaml"

HELM = ""
YQ = ""


def setUpModule():
    """Fail loudly when a required tool is missing."""
    global HELM, YQ
    helm = os.environ.get("HELM_BIN", "helm")
    yq = os.environ.get("YQ_BIN", "yq")
    resolved_helm = shutil.which(helm)
    resolved_yq = shutil.which(yq)
    if resolved_helm is None:
        raise RuntimeError(f"helm not found ({helm}). Set HELM_BIN to a Helm 4 binary.")
    if resolved_yq is None:
        raise RuntimeError(f"yq not found ({yq}). Install mikefarah yq v4.")
    version = subprocess.run(
        [resolved_yq, "--version"], capture_output=True, text=True, check=True
    ).stdout
    if "mikefarah" not in version:
        raise RuntimeError(f"{resolved_yq} is not mikefarah yq v4: {version.strip()}")
    HELM, YQ = resolved_helm, resolved_yq


def run(command, *, check=False, **kwargs):
    return subprocess.run(command, capture_output=True, text=True, check=check, **kwargs)


def helm_template(args, show_only=None, values=(FIXTURE,), release=RELEASE, namespace=NAMESPACE):
    command = [HELM, "template", release, str(CHART), "--namespace", namespace]
    for path in values:
        command += ["--values", str(path)]
    command += list(args)
    if show_only:
        command += ["--show-only", show_only]
    return run(command)


def render(args=(), show_only=None, **kwargs):
    """Render the chart and return its manifests as a list of dicts."""
    result = helm_template(args, show_only, **kwargs)
    if result.returncode != 0:
        raise AssertionError(f"helm template failed:\n{result.stderr}")
    converted = run([YQ, "-o=json", "-I=0", "."], input=result.stdout)
    if converted.returncode != 0:
        raise AssertionError(f"yq failed:\n{converted.stderr}")
    docs = [json.loads(line) for line in converted.stdout.splitlines() if line.strip()]
    return [doc for doc in docs if doc is not None]


def operation(product, name, kind, *extra):
    return [
        "--set", f"{product}.operation.enabled=true",
        "--set-string", f"{product}.operation.name={name}",
        "--set-string", f"{product}.operation.kind={kind}",
        *extra,
    ]


def render_operation(show_only, product, name, kind, *extra):
    return render(NO_SERVE + operation(product, name, kind, *extra), show_only)


def of_kind(docs, kind):
    return [doc for doc in docs if doc["kind"] == kind]


def named(docs, kind, name):
    matches = [doc for doc in of_kind(docs, kind) if doc["metadata"]["name"] == name]
    if len(matches) != 1:
        raise AssertionError(f"expected one {kind} named {name}, found {len(matches)}")
    return matches[0]


def pod_spec(workload):
    return workload["spec"]["template"]["spec"]


def pod_labels(workload):
    return workload["spec"]["template"]["metadata"]["labels"]


def containers(workload):
    return pod_spec(workload)["containers"]


def init_containers(workload):
    return pod_spec(workload).get("initContainers", [])


def container(workload, name):
    matches = [c for c in containers(workload) if c["name"] == name]
    if len(matches) != 1:
        raise AssertionError(f"expected one container {name}")
    return matches[0]


def volumes(workload):
    return {v["name"]: v for v in pod_spec(workload)["volumes"]}


def mounts(c):
    return {m["name"]: m for m in c.get("volumeMounts", [])}


def writable(c):
    return {m["name"] for m in c.get("volumeMounts", []) if not m.get("readOnly", False)}


def env(c):
    return {e["name"]: e.get("value") for e in c.get("env", [])}


def claims(workload):
    return {
        v["name"]: v["persistentVolumeClaim"]["claimName"]
        for v in pod_spec(workload)["volumes"]
        if "persistentVolumeClaim" in v
    }


def secret_names(workload):
    return {
        v["secret"]["secretName"] for v in pod_spec(workload)["volumes"] if "secret" in v
    }


def find_keys(value, key):
    """Yield every value stored under `key` anywhere in a JSON structure."""
    if isinstance(value, dict):
        for k, v in value.items():
            if k == key:
                yield v
            yield from find_keys(v, key)
    elif isinstance(value, list):
        for item in value:
            yield from find_keys(item, key)


def cron_job(cron):
    """The Job a CronJob creates, shaped so the workload helpers read it."""
    return {"metadata": cron["metadata"], "spec": cron["spec"]["jobTemplate"]["spec"]}


def workloads(docs):
    return (
        of_kind(docs, "Deployment")
        + of_kind(docs, "Job")
        + [cron_job(cron) for cron in of_kind(docs, "CronJob")]
    )


# yq reads the rendered octal literal 0444 as the decimal number 444.
class Invariants:
    """Per-workload security assertions shared by every render."""

    # Writable mounts a workload may declare, by volume name.
    STAGING = {
        "runtime-private", "secret-private", "config-private",
        "compiled-authority-private", "proxy-config-private", "proxy-secret-private",
        "tls-private", "client-key-private",
    }
    READ_ONLY_CLAIMS = {"package", "candidate", "bundle", "runtime-inputs"}

    def check(self, test, docs, label):
        for workload in workloads(docs):
            name = f"{label}: {workload['metadata']['name']}"
            self.pod(test, workload, name)
            self.volumes(test, workload, name)
            self.writes(test, workload, name)
        for policy in of_kind(docs, "NetworkPolicy"):
            self.policy(test, policy, docs, f"{label}: {policy['metadata']['name']}")
        self.resources(test, docs, label)

    def resources(self, test, docs, label):
        for kind in ("Secret", "PersistentVolumeClaim", "ServiceAccount"):
            test.assertEqual(of_kind(docs, kind), [], f"{label}: chart must not render {kind}")
        test.assertEqual([], list(find_keys(docs, "fsGroup")), f"{label}: fsGroup is set")
        for annotations in find_keys(docs, "annotations"):
            test.assertFalse(
                [k for k in annotations if k.startswith("helm.sh/hook")],
                f"{label}: helm hook annotation",
            )

    def pod(self, test, workload, name):
        spec = pod_spec(workload)
        test.assertIs(spec.get("automountServiceAccountToken"), False, f"{name}: service-account token")
        for flag in ("hostNetwork", "hostPID", "hostIPC"):
            test.assertFalse(spec.get(flag), f"{name}: {flag}")
        context = spec.get("securityContext", {})
        test.assertIs(context.get("runAsNonRoot"), True, f"{name}: pod runAsNonRoot")
        if "runAsUser" in context:
            test.assertGreaterEqual(context["runAsUser"], 1, f"{name}: pod runAsUser")
        test.assertEqual(
            context.get("seccompProfile"), {"type": "RuntimeDefault"}, f"{name}: seccomp"
        )
        for c in containers(workload) + init_containers(workload):
            cname = f"{name}/{c['name']}"
            sc = c.get("securityContext", {})
            test.assertIs(sc.get("allowPrivilegeEscalation"), False, f"{cname}: privilege escalation")
            test.assertEqual(sc.get("capabilities", {}).get("drop"), ["ALL"], f"{cname}: capabilities")
            test.assertIs(sc.get("readOnlyRootFilesystem"), True, f"{cname}: read-only root")
            test.assertIs(sc.get("runAsNonRoot"), True, f"{cname}: runAsNonRoot")
            test.assertGreaterEqual(sc.get("runAsUser", 0), 1, f"{cname}: runAsUser")
            test.assertNotIn("privileged", sc, f"{cname}: privileged")
            test.assertRegex(c["image"], r"@sha256:[0-9a-f]{64}$", f"{cname}: image digest")

    def volumes(self, test, workload, name):
        spec = pod_spec(workload)
        for vol in spec["volumes"]:
            vname = f"{name}/{vol['name']}"
            test.assertNotIn("hostPath", vol, f"{vname}: hostPath")
            if "emptyDir" in vol:
                test.assertEqual(vol["emptyDir"].get("medium"), "Memory", f"{vname}: emptyDir medium")
            if "secret" in vol:
                test.assertEqual(vol["secret"].get("defaultMode"), 444, f"{vname}: secret mode")
            if "configMap" in vol:
                test.assertEqual(vol["configMap"].get("defaultMode"), 444, f"{vname}: configMap mode")
            if "persistentVolumeClaim" in vol and vol["name"] in self.READ_ONLY_CLAIMS:
                test.assertIs(vol["persistentVolumeClaim"].get("readOnly"), True, f"{vname}: claim read-only")
        # Secret and ConfigMap projections are staged by init containers only.
        projected = {v["name"] for v in spec["volumes"] if "secret" in v or "configMap" in v}
        for c in containers(workload):
            test.assertEqual(
                projected & set(mounts(c)), set(),
                f"{name}/{c['name']}: mounts a projected volume directly",
            )
        for c in init_containers(workload):
            for mount in c.get("volumeMounts", []):
                if mount["name"] in projected:
                    test.assertIs(mount.get("readOnly"), True, f"{name}/{c['name']}: source mount")

    def writes(self, test, workload, name):
        activating = workload["metadata"]["labels"].get("registry.stack/operation") == "authority-activate"
        sizes = {v["name"]: v for v in pod_spec(workload)["volumes"]}
        for c in init_containers(workload):
            # The status extract step writes the in-memory extract the
            # reconcile container reads.
            allowed = self.STAGING | ({"extract"} if c["name"] == "status-extract" else set())
            test.assertTrue(
                writable(c) <= allowed, f"{name}/{c['name']}: unexpected writable {writable(c)}"
            )
        for c in containers(workload):
            allowed = {"audit", "tmp"} | ({"authority"} if activating else set())
            if c["name"] == "transit-proxy":
                allowed = {"transit-socket"}
            if c["name"] == "reconcile":
                allowed = allowed | {"extract"}
            test.assertTrue(
                writable(c) <= allowed, f"{name}/{c['name']}: unexpected writable {writable(c)}"
            )
            for volume in writable(c) & {"tmp", "extract"}:
                test.assertIn("sizeLimit", sizes[volume]["emptyDir"], f"{name}: {volume} needs a size limit")

    def policy(self, test, policy, docs, name):
        spec = policy["spec"]
        test.assertEqual(spec["policyTypes"], ["Ingress", "Egress"], f"{name}: policyTypes")
        selector = spec["podSelector"]["matchLabels"]
        test.assertTrue(selector, f"{name}: empty pod selector")
        selected = [w for w in workloads(docs) if selector.items() <= pod_labels(w).items()]
        test.assertTrue(selected, f"{name}: selects no workload in this render")
        operation_policy = "registrystack.org/operation-id" in selector
        if operation_policy:
            test.assertEqual(spec["ingress"], [], f"{name}: operation ingress must be empty")
        for rule in spec["ingress"]:
            test.assertEqual(len(rule["ports"]), 1, f"{name}: ingress ports")
            test.assertEqual(rule["ports"][0]["protocol"], "TCP", f"{name}: ingress protocol")
            test.assertTrue(rule["from"], f"{name}: ingress peers")
            for peer in rule["from"]:
                test.assertTrue(peer, f"{name}: empty ingress peer admits everything")
        for rule in spec["egress"]:
            test.assertTrue(rule.get("to"), f"{name}: egress rule without peers")
            test.assertTrue(rule.get("ports"), f"{name}: egress rule without ports")
            for peer in rule["to"]:
                test.assertTrue(peer, f"{name}: empty egress peer")


INVARIANTS = Invariants()


class ChartTest(unittest.TestCase):
    def assert_invariants(self, docs, label):
        INVARIANTS.check(self, docs, label)

    def assert_refused(self, args, *fragments, values=(FIXTURE,), namespace=NAMESPACE):
        """The render must fail with every fragment in Helm's error output."""
        result = helm_template(args, values=values, namespace=namespace)
        self.assertNotEqual(result.returncode, 0, f"render succeeded for {args}")
        self.assertTrue(result.stderr.strip(), "failure printed nothing")
        for fragment in fragments:
            self.assertIn(fragment, result.stderr, f"{args}: wrong error")


class LintTest(ChartTest):
    def test_lint_passes_with_the_fixture(self):
        result = run([HELM, "lint", str(CHART), "--values", str(FIXTURE)])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


class ServiceRuntimeTest(ChartTest):
    PRODUCTS = ("breg", "casework", "coordinator", "messaging", "evidence")
    IMAGE = "registry.example/service-runtime"
    DECLARATION = "c" * 64

    def args(self, products=PRODUCTS):
        return ["--set-string", f"serviceRuntime.repository={self.IMAGE}",
                "--set-string", "serviceRuntime.digest=sha256:" + "b" * 64,
                "--set-string", "serviceRuntime.declarationDigest=" + self.DECLARATION,
                "--set-json", "serviceRuntime.products=" + json.dumps(products)]

    def test_breg_example_stages_then_previews_one_private_workload(self):
        values = (CHART / "examples" / "breg-service-values.yaml",)
        selection = self.args(["breg"])
        self.assertEqual(render(values=values), [])
        self.assertEqual(render(selection, values=values), [])
        preview = ["--set", "breg.serve=true"]
        docs = render(selection + preview, values=values)
        self.assertCountEqual([doc["kind"] for doc in docs], ["Deployment", "Service", "NetworkPolicy"])
        self.assert_invariants(docs, "BReg example")
        name = "pilot-registry-stack-breg"
        selected = container(named(docs, "Deployment", name), "breg")
        self.assertEqual(selected["args"], ["breg", "--runtime-config", "/etc/breg-runtime/runtime.yaml"])
        self.assertEqual(selected["image"], self.IMAGE + "@sha256:" + "b" * 64)
        native = container(named(render(preview, values=values), "Deployment", name), "breg")
        self.assertEqual(native["args"], selected["args"][1:])
        self.assertNotEqual(native["image"], selected["image"])

    def test_transit_examples_limit_both_ends_to_the_reviewed_pods(self):
        ingress = CHART / "examples" / "transit-ingress.yaml"
        source = CHART / "examples" / "transit-egress-values.yaml"
        result = run([YQ, "-o=json", ".", str(ingress)])
        self.assertEqual(result.returncode, 0, result.stderr)
        policy = json.loads(result.stdout)
        self.assertEqual((policy["apiVersion"], policy["kind"]), ("networking.k8s.io/v1", "NetworkPolicy"))
        self.assertEqual(policy["metadata"]["namespace"], "signing")
        target = {"matchLabels": {"app.kubernetes.io/name": "transit"}}
        port = [{"protocol": "TCP", "port": 8200}]
        for selection in ([], self.args()):
            docs = render(selection, values=(FIXTURE, WORKFLOW, source))
            evidence = named(docs, "Deployment", "pilot-registry-stack-evidence")
            peer = {
                "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": NAMESPACE}},
                "podSelector": evidence["spec"]["selector"],
            }
            self.assertEqual(policy["spec"], {
                "podSelector": target, "policyTypes": ["Ingress"],
                "ingress": [{"from": [peer], "ports": port}],
            })
            egress = {"to": [{
                "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "signing"}},
                "podSelector": target,
            }], "ports": port}
            for product in self.PRODUCTS:
                network = named(docs, "NetworkPolicy", "pilot-registry-stack-" + product)
                self.assertEqual(egress in network["spec"]["egress"], product == "evidence")

    def test_removed_product_requires_stopping_and_disabling_it(self):
        selection = self.args(["breg", "evidence"])
        self.assert_refused(selection, "serviceRuntime.products", "casework.serve=false", "casework.enabled=false")
        self.assert_refused(selection + ["--set", "casework.enabled=false"], "casework")
        docs = render(selection + ["--set", "casework.serve=false,casework.enabled=false"])
        self.assertFalse(any(doc["metadata"]["name"].endswith("-casework") for doc in docs))

    def test_common_runtime_changes_only_product_image_and_arguments(self):
        baseline = render(values=(FIXTURE, WORKFLOW))
        docs = render(self.args(), values=(FIXTURE, WORKFLOW))
        self.assert_invariants(docs, "common runtime")
        for product in self.PRODUCTS:
            name = f"pilot-registry-stack-{product}"
            original = container(named(baseline, "Deployment", name), product)
            selected = container(named(docs, "Deployment", name), product)
            self.assertEqual(selected["image"], self.IMAGE + "@sha256:" + "b" * 64)
            original["image"] = selected["image"]
            runtime = original["args"][original["args"].index("--runtime-config") + 1]
            original["args"] = [product, "--runtime-config", runtime]
        # The signing proxy, volumes, role boundaries, probes and networks are unchanged.
        self.assertEqual(docs, baseline)

    def test_rejects_stale_assignments_and_bad_pins(self):
        for change, problem in (
            (["--set-string", "serviceRuntime.digest=sha256:" + "0" * 64], "serviceRuntime"),
            (["--set-string", "serviceRuntime.digest=sha256:" + "a" * 63], "digest"),
            (["--set-string", "serviceRuntime.declarationDigest=" + "A" * 64], "declarationDigest"),
            (["--set-string", "serviceRuntime.declarationDigest=" + "0" * 64], "serviceRuntime"),
            (["--set-string", "serviceRuntime.repository=registry.example/runtime:latest"], "serviceRuntime"),
            (["--set", "serviceRuntime.compact=true"], "serviceRuntime"),
            (["--set-json", 'serviceRuntime.products=["breg"]'], "serviceRuntime.products"),
            (["--set", "casework.runtimeSecrets.secretName=breg-runtime-inputs"], "secret"),
            (["--set", "evidence.transitProxy.secrets.secretName=breg-runtime-inputs"], "secret"),
            (["--set", "appKit.secrets.secretName=breg-runtime-inputs"], "secret"),
            (["--set", "evidence.credentialStatus.reconcile.privateJwkSecretName=breg-runtime-inputs"], "secret"),
        ):
            with self.subTest(change=change):
                self.assert_refused(self.args() + change, problem, values=(FIXTURE, WORKFLOW))

    def test_serving_application_requires_the_export_even_without_a_functions_upstream(self):
        pages = [{"cluster": "pages", "target": "pages", "listenPort": 8200}]
        self.assert_refused(self.args(["breg"]) + [
            "--set-string", "functions.manifest=", "--set-json", "session.upstreams=" + json.dumps(pages),
        ], "functions.manifest", values=(ONE_HOST,))

    def test_stopped_transit_and_disabled_ingress_need_no_tls_or_signing_secret(self):
        args = self.args(["breg", "casework", "evidence"])
        empty = ["--set-string", "evidence.transitProxy.secrets.secretName="]
        self.assert_refused(args + empty, "transitProxy")
        render(args + empty + ["--set", "evidence.serve=false,evidence.ingress.enabled=false",
                               "--set-string", "evidence.ingress.tls.secretName="])
        render(args + ["--set", "evidence.serve=false,evidence.transitProxy.secrets=null"])
        render(args + ["--set", "breg.ingress.enabled=false,breg.ingress.tls.secretName=breg-runtime-inputs"])

    def test_database_secrets_stay_separate_with_or_without_a_common_image(self):
        functions = provision_values()
        manifest = json.loads(functions["manifest"])
        manifest["declarationDigest"] = self.DECLARATION
        functions["manifest"] = json.dumps(manifest)
        for selection in ([], self.args(["breg", "casework", "evidence"])):
            args = selection + ["--set-json", "functions=" + json.dumps(functions)] + PROVISION_KEYS
            render(args)
            for change in (
                "breg.runtimeSecrets.secretName=functions-provided",
                "casework.migrationSecrets.secretName=functions-admin",
                "evidence.transitProxy.secrets.secretName=ledger-credentials",
                "breg.ingress.tls.secretName=ledger-credentials",
                "global.imagePullSecrets[0].name=functions-admin",
            ):
                with self.subTest(common=bool(selection), change=change):
                    self.assert_refused(args + ["--set-string", change], "separate secret")

    def test_native_connection_alone_cannot_alias_pull_or_extension_secrets(self):
        for name in ("intake-client", "service-tls", "pull-token"):
            with self.subTest(name=name):
                functions = provision_values(report_only=True)
                functions["connections"]["ledger"] = dict(functions["connections"]["ledger"], secretName=name)
                self.assert_refused(["--set-json", "functions=" + json.dumps(functions),
                                     "--set-string", "global.imagePullSecrets[0].name=pull-token"],
                                    "separate secret", values=(EXTENSIONS,), namespace="pilot-extensions")

    def test_native_store_or_provisioning_alone_cannot_alias_a_product_secret(self):
        args = ["--set-string", "functions.provided.host=database.example.test"]
        render(args + PROVISION_KEYS, values=(ONE_HOST,))
        self.assert_refused(args + PROVISION_KEYS + ["--set", "breg.runtimeSecrets.secretName=functions-admin"],
                            "separate secret", values=(ONE_HOST,))
        store = with_store({"manifest": '{"serviceId":"store-only","functions":[{"id":"register-business"}]}'})
        args += ["--set-json", "functions.manifest=" + json.dumps(store["manifest"])]
        render(args + ["--set", "functions.provided.secretName=store-credentials"], values=(ONE_HOST,))
        self.assert_refused(args + ["--set", "functions.provided.secretName=session-runtime-inputs"],
                            "separate secret", values=(ONE_HOST,))

    def test_same_role_can_share_ingress_tls_or_a_mapped_connection_secret(self):
        functions = provision_values()
        manifest = json.loads(functions["manifest"])
        manifest["declarationDigest"] = self.DECLARATION
        functions["manifest"] = json.dumps(manifest)
        functions["connections"]["accounts"] = dict(functions["connections"]["ledger"], database="accounts")
        render(self.args(["breg", "casework", "evidence"]) + [
            "--set-json", "functions=" + json.dumps(functions),
            "--set", "casework.ingress.tls.secretName=breg-api-tls",
        ])

    def test_function_deployment_is_separate_and_checks_the_same_declaration(self):
        args = self.args(["breg"])
        self.assert_refused(args, "declarationDigest", values=(ONE_HOST,))
        manifest = {"connections": {}, "declarationDigest": self.DECLARATION,
                    "functions": [{"id": "register-business", "entry": "functions/register-business.mjs"}]}
        deployed = ["--set-json", "functions.manifest=" + json.dumps(json.dumps(manifest))]
        docs = render(args + deployed, values=(ONE_HOST,))
        self.assert_invariants(docs, "common runtime with Functions")
        app = named(docs, "Deployment", "pilot-registry-stack-application")
        host = container(app, "application")
        self.assertNotIn(self.IMAGE, host["image"])
        self.assertEqual(env(host)["REGISTRY_FUNCTIONS_DECLARATION_SHA256"], self.DECLARATION)
        self.assertEqual(env(host)["REGISTRY_FUNCTIONS_LISTEN"], "127.0.0.1:8300")
        self.assertEqual(set(mounts(host)), {"bundle"})
        # Rolling product images back to native leaves the entire Functions pod unchanged.
        native = render(deployed, values=(ONE_HOST,))
        self.assertEqual(named(native, "Deployment", "pilot-registry-stack-application"), app)

    def test_native_functions_refuse_an_invalid_present_declaration_digest(self):
        for digest in (None, False, [], "", "a" * 63, "B" * 64, "0" * 64, "sha256:" + self.DECLARATION):
            with self.subTest(digest=digest):
                manifest = {"functions": [{"id": "register-business"}], "declarationDigest": digest}
                self.assert_refused(["--set-json", "functions.manifest=" + json.dumps(json.dumps(manifest))],
                                    "declarationDigest", values=(ONE_HOST,))

    def test_protects_session_and_functions_while_stopped(self):
        functions = provision_values()
        args = self.args(["breg"]) + ["--set", "application.serve=false", "--set", "session.serve=false"]
        self.assert_refused(args + provision_args(), "declarationDigest", values=(ONE_HOST,))
        manifest = json.loads(functions["manifest"])
        manifest["declarationDigest"] = self.DECLARATION
        functions["manifest"] = json.dumps(manifest)
        args += ["--set-json", "functions=" + json.dumps(functions)] + PROVISION_KEYS
        render(args, values=(ONE_HOST,))
        for change, problem in (
            ("breg.runtimeSecrets.secretName=functions-admin", "secret"),
            ("breg.runtimeSecrets.secretName=functions-provided", "secret"),
            ("breg.runtimeSecrets.secretName=session-gateway-tls", "secret"),
            ("breg.audit.existingClaim=session-audit", "storage claim"),
        ):
            with self.subTest(change=change):
                self.assert_refused(args + ["--set", change], problem, values=(ONE_HOST,))

    def test_operations_use_native_images(self):
        args = self.args(["breg", "casework", "evidence"]) + NO_SERVE
        docs = render(args + ["--set", "appKit.enabled=false"] + operation("breg", "review", "verify"))
        job, = of_kind(docs, "Job")
        self.assertTrue(containers(job)[0]["image"].startswith("ghcr.io/registrystack/breg@"))


class ServingTest(ChartTest):
    @classmethod
    def setUpClass(cls):
        cls.docs = render()

    def test_shared_invariants(self):
        self.assert_invariants(self.docs, "serving")

    def test_resource_inventory(self):
        self.assertEqual(
            sorted((d["kind"], d["metadata"]["name"]) for d in self.docs),
            sorted(
                (kind, f"pilot-registry-stack-{part}")
                for kind in ("Deployment", "Service", "Ingress", "NetworkPolicy")
                for part in ("breg", "app-kit", "casework", "evidence")
            ),
        )
        for doc in self.docs:
            self.assertEqual(doc["metadata"]["namespace"], NAMESPACE)

    def test_deployments_run_one_recreated_replica(self):
        for deployment in of_kind(self.docs, "Deployment"):
            self.assertEqual(deployment["spec"]["replicas"], 1)
            self.assertEqual(deployment["spec"]["strategy"], {"type": "Recreate"})

    def test_images_are_pinned_per_container(self):
        expected = {
            "breg": {"breg": "ghcr.io/registrystack/breg@sha256:" + "a" * 64},
            "app-kit": {"app-kit": "registry.example/app-kit@sha256:" + "b" * 64},
            "casework": {"casework": "ghcr.io/registrystack/casework@sha256:" + "e" * 64},
            "evidence": {
                "evidence": "ghcr.io/registrystack/evidence@sha256:" + "1" * 64,
                "transit-proxy": "hashicorp/vault@sha256:" + "3" * 64,
            },
        }
        for part, images in expected.items():
            deployment = named(self.docs, "Deployment", f"pilot-registry-stack-{part}")
            self.assertEqual({c["name"]: c["image"] for c in containers(deployment)}, images)
            for init in init_containers(deployment):
                self.assertTrue(init["image"].startswith("docker.io/library/busybox@sha256:"))

    def test_probes(self):
        expected = {
            "breg": ("/ready", "/health"),
            "casework": ("/ready", "/health"),
            "evidence": ("/ready", "/health"),
        }
        for part, (ready, live) in expected.items():
            c = container(named(self.docs, "Deployment", f"pilot-registry-stack-{part}"), part)
            self.assertEqual(c["readinessProbe"]["httpGet"]["path"], ready)
            self.assertEqual(c["livenessProbe"]["httpGet"]["path"], live)
        kit = container(named(self.docs, "Deployment", "pilot-registry-stack-app-kit"), "app-kit")
        self.assertEqual(kit["readinessProbe"]["httpGet"]["path"], "/health")
        self.assertEqual(
            kit["readinessProbe"]["httpGet"]["httpHeaders"],
            [{"name": "Host", "value": "registry.example"}],
        )
        self.assertNotIn("livenessProbe", kit)

    def test_no_private_ca_variables_by_default(self):
        for deployment in of_kind(self.docs, "Deployment"):
            for c in containers(deployment):
                self.assertFalse({"SSL_CERT_FILE", "NODE_EXTRA_CA_CERTS"} & set(env(c)))

    def test_breg_storage_and_inputs(self):
        breg = named(self.docs, "Deployment", "pilot-registry-stack-breg")
        self.assertEqual(claims(breg), {"package": "breg-package", "audit": "breg-audit"})
        self.assertEqual(
            {k: v["mountPath"] for k, v in mounts(container(breg, "breg")).items()},
            {
                "runtime-private": "/etc/breg-runtime",
                "secret-private": "/etc/breg-secrets",
                "package": "/var/lib/breg/package",
                "audit": "/var/log/breg",
            },
        )
        self.assertEqual(secret_names(breg), {"breg-runtime-inputs"})
        self.assertEqual(breg["spec"]["template"]["metadata"]["annotations"],
                         {"registrystack.org/package-digest": "sha256:" + "d" * 64})
        self.assertEqual(
            pod_spec(breg)["hostAliases"],
            [{"ip": "192.0.2.11", "hostnames": ["issuer.test", "source.test"]}],
        )

    def test_casework_storage_and_inputs(self):
        casework = named(self.docs, "Deployment", "pilot-registry-stack-casework")
        self.assertEqual(claims(casework), {"package": "casework-package", "audit": "casework-audit"})
        self.assertEqual(secret_names(casework), {"casework-runtime-inputs"})

    def test_app_kit_staging_and_scratch_space(self):
        kit = named(self.docs, "Deployment", "pilot-registry-stack-app-kit")
        context = pod_spec(kit)["securityContext"]
        self.assertEqual((context["runAsUser"], context["runAsGroup"]), (1000, 1000))
        self.assertEqual(secret_names(kit), {"app-kit-secrets"})
        main = container(kit, "app-kit")
        self.assertEqual(env(main), {"APPKIT_HOST_CONFIG": "/etc/registry-app-kit/config/host.json"})
        self.assertEqual(
            {k: v["mountPath"] for k, v in mounts(main).items() if k != "tmp"},
            {"config-private": "/etc/registry-app-kit/config", "secret-private": "/etc/registry-app-kit/secrets"},
        )
        self.assertEqual(mounts(main)["tmp"]["mountPath"], "/tmp")
        self.assertEqual(volumes(kit)["tmp"]["emptyDir"], {"medium": "Memory", "sizeLimit": "64Mi"})
        staging = init_containers(kit)[0]
        self.assertIn("chmod 0400", staging["args"][0])
        self.assertIn('target="/work/secrets/private/', staging["args"][0])
        self.assertEqual(
            pod_spec(kit)["hostAliases"], [{"ip": "192.0.2.12", "hostnames": ["api.test"]}]
        )

    def test_evidence_runs_the_transit_proxy_with_scoped_inputs(self):
        evidence = named(self.docs, "Deployment", "pilot-registry-stack-evidence")
        self.assertEqual(
            claims(evidence),
            {
                "bundle": "evidence-bundle",
                "runtime-inputs": "evidence-runtime-files",
                "audit": "evidence-audit",
                "authority": "evidence-authority",
            },
        )
        self.assertEqual(
            secret_names(evidence), {"evidence-runtime-inputs", "evidence-transit-proxy-inputs"}
        )
        self.assertEqual(
            evidence["spec"]["template"]["metadata"]["annotations"],
            {"registrystack.org/package-digest": "sha256:" + "2" * 64},
        )
        main = mounts(container(evidence, "evidence"))
        self.assertIn("transit-socket", main)
        self.assertTrue(main["authority"]["readOnly"])
        self.assertTrue(main["transit-socket"]["readOnly"])
        self.assertFalse({"proxy-secret-private", "proxy-secret-source", "proxy-config-private"} & set(main))
        proxy = mounts(container(evidence, "transit-proxy"))
        self.assertEqual(set(proxy), {"proxy-config-private", "proxy-secret-private", "transit-socket"})
        self.assertEqual(proxy["proxy-secret-private"]["mountPath"], "/run/secrets/registry-evidence-transit-proxy")

    def test_database_client_label_marks_exactly_the_postgresql_workloads(self):
        label = "registrystack.org/database-client"
        clients = {"breg", "casework", "app-kit"}
        for deployment in of_kind(self.docs, "Deployment"):
            name = deployment["metadata"]["name"]
            expected = name.removeprefix("pilot-registry-stack-") in clients
            self.assertEqual(label in pod_labels(deployment), expected, name)
            if expected:
                self.assertEqual(pod_labels(deployment)[label], "true", name)

    def test_services_are_cluster_ip(self):
        for service in of_kind(self.docs, "Service"):
            self.assertEqual(service["spec"]["type"], "ClusterIP", service["metadata"]["name"])

    def test_ingress_hosts_and_tls(self):
        expected = {
            "breg": ("api.registry.example", "breg-api-tls"),
            "app-kit": ("registry.example", "app-kit-tls"),
            "casework": ("casework.registry.example", "casework-api-tls"),
            "evidence": ("evidence.registry.example", "evidence-api-tls"),
        }
        for part, (host, secret) in expected.items():
            ingress = named(self.docs, "Ingress", f"pilot-registry-stack-{part}")
            self.assertEqual(ingress["spec"]["tls"], [{"hosts": [host], "secretName": secret}])
            self.assertEqual([r["host"] for r in ingress["spec"]["rules"]], [host])

    def test_serving_network_policies(self):
        ingress_system = {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "ingress-system"}}}
        breg = named(self.docs, "NetworkPolicy", "pilot-registry-stack-breg")["spec"]
        self.assertEqual(
            breg["ingress"],
            [{
                "from": [
                    ingress_system,
                    {
                        "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "trusted-extension"}},
                        "podSelector": {"matchLabels": {"app.kubernetes.io/part-of": "registry-extension"}},
                    },
                ],
                "ports": [{"protocol": "TCP", "port": 8080}],
            }],
        )
        dns = {
            "to": [{
                "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
                "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}},
            }],
            "ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}],
        }
        self.assertEqual(
            breg["egress"],
            [dns, {"to": [{"ipBlock": {"cidr": "192.0.2.0/24"}}], "ports": [{"port": 5432, "protocol": "TCP"}]}],
        )
        for part, port in (("app-kit", 3100), ("casework", 8100), ("evidence", 8080)):
            spec = named(self.docs, "NetworkPolicy", f"pilot-registry-stack-{part}")["spec"]
            self.assertEqual(
                spec["ingress"], [{"from": [ingress_system], "ports": [{"protocol": "TCP", "port": port}]}]
            )
            self.assertEqual(spec["egress"][0], dns)

    def test_private_ca_keys_reach_serving_containers(self):
        docs = render(["--set-string", "casework.caBundleKey=private-ca.pem",
                       "--set-string", "breg.caBundleKey=private-ca.pem",
                       "--set-string", "appKit.caBundleKey=private-ca.pem"])
        expected = {
            ("breg", "breg"): ("SSL_CERT_FILE", "/etc/breg-secrets/private-ca.pem"),
            ("casework", "casework"): ("SSL_CERT_FILE", "/etc/registry-casework/secrets/private-ca.pem"),
            ("app-kit", "app-kit"): ("NODE_EXTRA_CA_CERTS", "/etc/registry-app-kit/secrets/private-ca.pem"),
        }
        for (part, name), (variable, path) in expected.items():
            c = container(named(docs, "Deployment", f"pilot-registry-stack-{part}"), name)
            self.assertEqual(env(c)[variable], path)

    def test_app_kit_liveness_and_private_host(self):
        docs = render(["--set-string", "appKit.probes.livenessPath=/live"],
                      "templates/app-kit-deployment.yaml")
        kit = container(named(docs, "Deployment", "pilot-registry-stack-app-kit"), "app-kit")
        self.assertEqual(kit["livenessProbe"]["httpGet"]["path"], "/live")
        docs = render(["--set", "appKit.ingress.enabled=false",
                       "--set-string", "appKit.probes.host=private.staff.example:4430"],
                      "templates/app-kit-deployment.yaml")
        kit = container(named(docs, "Deployment", "pilot-registry-stack-app-kit"), "app-kit")
        self.assertEqual(
            kit["readinessProbe"]["httpGet"]["httpHeaders"],
            [{"name": "Host", "value": "private.staff.example:4430"}],
        )


class InactiveTest(ChartTest):
    def test_inactive_release_renders_nothing(self):
        result = helm_template(NO_SERVE + ["--set", "appKit.enabled=false"])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "")


class BregOperationTest(ChartTest):
    def render(self, kind, *extra, name=None):
        docs = render(
            NO_SERVE + ["--set", "appKit.enabled=false"]
            + operation("breg", name or f"{kind}-001", kind, *extra),
            BREG_JOB,
        )
        self.assert_invariants(docs, f"breg {kind}")
        return docs

    ARGS = {
        "verify": ["verify", "--runtime-config", "/etc/breg-runtime/runtime.yaml"],
        "doctor": ["doctor", "--runtime-config", "/etc/breg-runtime/runtime.yaml"],
        "status": ["status", "--runtime-config", "/etc/breg-runtime/runtime.yaml"],
        "plan": ["plan", "--runtime-config", "/etc/breg-runtime/runtime.yaml",
                 "--package", "/var/lib/breg/package", "--expected-digest", "sha256:" + "d" * 64],
        "apply-initial": ["apply", "--initial", "--runtime-config", "/etc/breg-runtime/runtime.yaml",
                          "--package", "/var/lib/breg/package", "--expected-digest", "sha256:" + "d" * 64],
        "claim-status": ["instance-claim", "status", "--runtime-config", "/etc/breg-runtime/runtime.yaml"],
        "claim-adopt": ["instance-claim", "adopt", "--acknowledge-original-retired",
                        "--runtime-config", "/etc/breg-runtime/runtime.yaml"],
        "reconcile": ["migration", "reconcile", "--runtime-config", "/etc/breg-runtime/runtime.yaml",
                      "--package", "/var/lib/breg/package",
                      "--operator-reference", "helm-read-only-inspection"],
    }

    def test_every_kind_runs_the_exact_command(self):
        for kind, args in self.ARGS.items():
            with self.subTest(kind=kind):
                job = named(self.render(kind), "Job", f"pilot-registry-stack-breg-{kind}-001")
                c = container(job, "bregctl")
                self.assertEqual(c["command"], ["/usr/local/bin/bregctl"])
                self.assertEqual(c["args"], ["--format", "json", *args])
                self.assertEqual(env(c)["REGISTRY_STACK_OPERATION_KIND"], kind)
                labels = job["metadata"]["labels"]
                self.assertEqual(labels["registry.stack/operation"], kind)
                self.assertEqual(labels["registrystack.org/operation-id"], f"{kind}-001")
                self.assertEqual(
                    job["metadata"]["annotations"]["registrystack.org/package-digest"],
                    "sha256:" + "d" * 64,
                )
                self.assertEqual(claims(job), {"package": "breg-package", "audit": "breg-audit"})
                self.assertEqual(
                    secret_names(job), {"breg-runtime-inputs", "breg-migration-inputs"}
                )
                self.assertEqual(
                    pod_spec(job)["hostAliases"],
                    [{"ip": "192.0.2.11", "hostnames": ["issuer.test", "source.test"]}],
                )

    def test_operation_policy_selects_only_its_job(self):
        docs = self.render("apply-initial", name="activate-001")
        policy = named(docs, "NetworkPolicy", "pilot-registry-stack-breg-activate-001")
        self.assertEqual(
            policy["spec"]["podSelector"]["matchLabels"]["registrystack.org/operation-id"],
            "activate-001",
        )
        self.assertIn(
            {"to": [{"ipBlock": {"cidr": "192.0.2.0/24"}}], "ports": [{"port": 5432, "protocol": "TCP"}]},
            policy["spec"]["egress"],
        )

    def test_job_pod_carries_the_database_client_label(self):
        job = named(self.render("verify"), "Job", "pilot-registry-stack-breg-verify-001")
        self.assertEqual(pod_labels(job)["registrystack.org/database-client"], "true")

    def test_claim_adopt_alone_acknowledges_retirement(self):
        for kind, args in self.ARGS.items():
            self.assertEqual("--acknowledge-original-retired" in args, kind == "claim-adopt", kind)

    def test_private_ca_reaches_the_operation(self):
        job = named(
            self.render("verify", "--set-string", "breg.caBundleKey=private-ca.pem"),
            "Job", "pilot-registry-stack-breg-verify-001",
        )
        self.assertEqual(env(container(job, "bregctl"))["SSL_CERT_FILE"], "/etc/breg-secrets/private-ca.pem")

    def test_successor_apply_binds_the_candidate(self):
        docs = self.render(
            "apply-successor",
            "--set-string", "breg.operation.candidate.existingClaim=successor-package",
            "--set-string", f"breg.operation.candidate.expectedDigest={DIGEST_A}",
        )
        job = named(docs, "Job", "pilot-registry-stack-breg-apply-successor-001")
        c = container(job, "bregctl")
        self.assertEqual(
            c["args"],
            ["--format", "json", "apply", "--runtime-config", "/etc/breg-runtime/runtime.yaml",
             "--package", "/var/lib/breg/candidate", "--expected-digest", DIGEST_A],
        )
        self.assertEqual(
            claims(job),
            {"package": "breg-package", "candidate": "successor-package", "audit": "breg-audit"},
        )
        self.assertEqual(mounts(c)["candidate"]["mountPath"], "/var/lib/breg/candidate")
        self.assertEqual(
            job["metadata"]["annotations"]["registrystack.org/package-digest"], DIGEST_A
        )

    def test_successor_apply_needs_a_candidate(self):
        self.assert_refused(
            NO_SERVE + operation("breg", "missing-candidate", "apply-successor"),
            "A successor apply needs the candidate package claim and digest",
        )

    def test_reviewed_database_id_reaches_plan_and_initial_apply(self):
        for kind in ("plan", "apply-initial", "status", "doctor"):
            with self.subTest(kind=kind):
                docs = self.render(kind, "--set-string", "breg.operation.expectedDatabaseId=reviewed-database")
                job = named(docs, "Job", f"pilot-registry-stack-breg-{kind}-001")
                args = container(job, "bregctl")["args"]
                flag = "--expected-database-id"
                if kind in ("plan", "apply-initial"):
                    self.assertEqual(args[args.index(flag) + 1], "reviewed-database")
                else:
                    self.assertNotIn(flag, args)

    def test_operator_reference_reaches_apply_only(self):
        for kind in ("apply-initial", "apply-successor"):
            with self.subTest(kind=kind):
                extra = ["--set-string", "breg.operation.operatorReference=CHANGE-9012"]
                if kind == "apply-successor":
                    extra += [
                        "--set-string", "breg.operation.candidate.existingClaim=successor-package",
                        "--set-string", f"breg.operation.candidate.expectedDigest={DIGEST_A}",
                    ]
                args = container(
                    named(self.render(kind, *extra), "Job", f"pilot-registry-stack-breg-{kind}-001"),
                    "bregctl",
                )["args"]
                position = args.index("--operator-reference")
                self.assertEqual(args[position + 1], "CHANGE-9012")
        for kind in ("verify", "doctor", "status", "plan", "claim-status", "claim-adopt"):
            with self.subTest(kind=kind):
                args = container(
                    named(
                        self.render(kind, "--set-string", "breg.operation.operatorReference=CHANGE-9012"),
                        "Job", f"pilot-registry-stack-breg-{kind}-001",
                    ),
                    "bregctl",
                )["args"]
                self.assertNotIn("--operator-reference", args)
        # Reconcile keeps its fixed read-only reference whatever the value says.
        args = container(
            named(
                self.render("reconcile", "--set-string", "breg.operation.operatorReference=CHANGE-9012"),
                "Job", "pilot-registry-stack-breg-reconcile-001",
            ),
            "bregctl",
        )["args"]
        self.assertEqual(args[args.index("--operator-reference") + 1], "helm-read-only-inspection")

    def test_no_operator_reference_by_default(self):
        args = container(
            named(self.render("apply-initial"), "Job", "pilot-registry-stack-breg-apply-initial-001"),
            "bregctl",
        )["args"]
        self.assertNotIn("--operator-reference", args)


class CaseworkOperationTest(ChartTest):
    def render(self, kind, *extra):
        docs = render_operation(CASEWORK_JOB, "casework", f"{kind}-001", kind, *extra)
        self.assert_invariants(docs, f"casework {kind}")
        return named(docs, "Job", f"pilot-registry-stack-casework-{kind}-001")

    def test_job_pod_carries_the_database_client_label(self):
        job = self.render("plan")
        self.assertEqual(pod_labels(job)["registrystack.org/database-client"], "true")

    def test_plan(self):
        job = self.render("plan")
        c = container(job, "caseworkctl")
        self.assertEqual(c["command"], ["/usr/local/bin/caseworkctl"])
        self.assertEqual(c["args"], ["--format", "json", "plan", "--runtime-config", "/etc/registry-casework/runtime.yaml"])
        self.assertEqual(job["metadata"]["labels"]["registry.stack/operation"], "plan")
        self.assertEqual(job["metadata"]["labels"]["registrystack.org/operation-id"], "plan-001")
        self.assertTrue(
            job["metadata"]["annotations"]["registrystack.org/package-digest"].startswith("sha256:")
        )
        self.assertEqual(secret_names(job), {"casework-runtime-inputs"})
        runtime = mounts(c)["runtime-private"]
        self.assertEqual(
            (runtime["mountPath"], runtime["subPath"]),
            ("/etc/registry-casework/runtime.yaml", "private/runtime.yaml"),
        )

    def test_apply_receives_the_migration_secret_and_references(self):
        job = self.render(
            "apply",
            "--set-string", "casework.operation.operatorReference=CHANGE-1234",
            "--set-json", 'casework.operation.backupReferences=["backup-before-activation"]',
        )
        args = container(job, "caseworkctl")["args"]
        self.assertEqual(args[2], "apply")
        self.assertEqual(args[args.index("--operator-reference") + 1], "CHANGE-1234")
        self.assertEqual(args[args.index("--backup-reference") + 1], "backup-before-activation")
        self.assertEqual(secret_names(job), {"casework-runtime-inputs", "casework-migration-inputs"})

    def test_doctor_uses_the_private_ca(self):
        job = self.render("doctor", "--set-string", "casework.caBundleKey=private-ca.pem")
        c = container(job, "caseworkctl")
        self.assertEqual(c["args"][2], "doctor")
        self.assertEqual(env(c)["SSL_CERT_FILE"], "/etc/registry-casework/secrets/private-ca.pem")
        self.assertEqual(secret_names(job), {"casework-runtime-inputs"})


class EvidenceOperationTest(ChartTest):
    def render(self, kind, *extra):
        docs = render_operation(EVIDENCE_JOB, "evidence", f"{kind}-001", kind, *extra)
        self.assert_invariants(docs, f"evidence {kind}")
        return named(docs, "Job", f"pilot-registry-stack-evidence-{kind}-001")

    def test_job_pod_has_no_database_client_label(self):
        job = self.render("check")
        self.assertNotIn("registrystack.org/database-client", pod_labels(job))

    def test_check(self):
        job = self.render("check")
        c = container(job, "evidence")
        self.assertEqual(c["command"], ["/usr/local/bin/evidence"])
        self.assertEqual(c["args"], ["check", "--runtime-config", "/etc/registry-evidence/runtime.yaml", "--format", "json"])
        self.assertEqual(job["metadata"]["labels"]["registrystack.org/operation-id"], "check-001")
        self.assertEqual(
            job["metadata"]["annotations"]["registrystack.org/package-digest"], "sha256:" + "2" * 64
        )
        self.assertEqual(secret_names(job), set())
        self.assertEqual(claims(job), {"bundle": "evidence-bundle", "runtime-inputs": "evidence-runtime-files", "authority": "evidence-authority"})
        self.assertEqual(writable(c), set())

    def test_authority_activate(self):
        job = self.render(
            "authority-activate", "--set-string", "evidence.operation.operatorReference=CHANGE-5678"
        )
        c = container(job, "evidence")
        self.assertEqual(
            c["args"],
            ["authority", "activate", "--runtime-config", "/etc/registry-evidence/runtime.yaml",
             "--document", "/etc/registry-evidence/compiled-authority.yaml",
             "--operator-reference", "CHANGE-5678"],
        )
        self.assertEqual(secret_names(job), {"evidence-activation-inputs"})
        self.assertEqual(claims(job), {"bundle": "evidence-bundle", "audit": "evidence-audit", "authority": "evidence-authority"})
        self.assertEqual(writable(c), {"audit", "authority"})

    def test_authority_history(self):
        job = self.render("authority-history")
        c = container(job, "evidence")
        self.assertEqual(c["args"], ["authority", "history", "--runtime-config", "/etc/registry-evidence/runtime.yaml"])
        self.assertEqual(claims(job), {"authority": "evidence-authority"})
        self.assertEqual(secret_names(job), set())
        self.assertEqual(writable(c), set())
        self.assertTrue(volumes(job)["authority"]["persistentVolumeClaim"]["readOnly"])


class OperationRetryTest(ChartTest):
    """A failed operation is never retried by Kubernetes, and cleanup finds Job and policy."""

    KINDS = (("breg", BREG_JOB, "apply-initial"), ("casework", CASEWORK_JOB, "apply"), ("evidence", EVIDENCE_JOB, "check"))

    def test_every_operation_job_runs_once(self):
        for product, show_only, kind in self.KINDS:
            with self.subTest(product=product):
                docs = render_operation(show_only, product, "retry-001", kind)
                self.assertEqual(of_kind(docs, "Job")[0]["spec"]["backoffLimit"], 0)

    def test_backoff_limit_is_not_a_value(self):
        for product, _, _ in self.KINDS:
            with self.subTest(product=product):
                self.assert_refused(
                    ["--set", f"{product}.operation.backoffLimit=0"],
                    f"at '/{product}/operation'", "backoffLimit",
                )
        self.assert_refused(
            ["--set", "functions.provided.operation.backoffLimit=0"],
            "at '/functions/provided/operation'", "backoffLimit",
        )

    def test_provisioning_runs_once_and_cleanup_selects_all_three_resources(self):
        docs = render_one_host(provision_args(), FUNCTIONS_JOB)
        self.assert_invariants(docs, "provision")
        job, = of_kind(docs, "Job")
        self.assertEqual(job["spec"]["backoffLimit"], 0)
        self.assertEqual(pod_spec(job)["restartPolicy"], "Never")
        for kind in ("Job", "NetworkPolicy", "ConfigMap"):
            resource, = of_kind(docs, kind)
            labels = resource["metadata"]["labels"]
            self.assertEqual(labels["registrystack.org/operation-id"], "provision-001")
            self.assertEqual(labels["app.kubernetes.io/component"], "functions-operation")

    def test_cleanup_selector_matches_job_and_policy(self):
        """The README deletes by these two labels. Keep both resources carrying them."""
        for product, show_only, kind in self.KINDS:
            with self.subTest(product=product):
                docs = render_operation(show_only, product, "cleanup-001", kind)
                selector = {
                    "registrystack.org/operation-id": "cleanup-001",
                    "app.kubernetes.io/component": f"{product}-operation",
                }
                for resource in ("Job", "NetworkPolicy"):
                    labels = of_kind(docs, resource)[0]["metadata"]["labels"]
                    for key, value in selector.items():
                        self.assertEqual(labels.get(key), value, f"{product} {resource} {key}")


class ExtensionTest(ChartTest):
    @classmethod
    def setUpClass(cls):
        cls.docs = render(values=(EXTENSIONS,), namespace="pilot-extensions")

    def test_inventory_and_hardening(self):
        self.assertEqual(
            sorted(d["kind"] for d in self.docs),
            ["Deployment", "Ingress", "NetworkPolicy", "Service"],
        )
        deployment = named(self.docs, "Deployment", "extension-intake")
        pod = pod_spec(deployment)
        self.assertIs(pod["automountServiceAccountToken"], False)
        for c in pod["containers"]:
            self.assertIs(c["securityContext"]["readOnlyRootFilesystem"], True)
            self.assertIs(c["securityContext"]["allowPrivilegeEscalation"], False)
            self.assertEqual(c["securityContext"]["capabilities"]["drop"], ["ALL"])
            self.assertIn("PUBLIC_PATH", env(c))
            self.assertNotIn("5432", json.dumps(c))
        self.assertEqual(volumes(deployment)["temp"]["emptyDir"]["sizeLimit"], "32Mi")
        self.assertEqual(secret_names(deployment), {"intake-client"})
        for doc in self.docs:
            self.assertEqual(doc["metadata"]["namespace"], "pilot-extensions")
        self.assertEqual(named(self.docs, "Service", "extension-intake")["spec"]["type"], "ClusterIP")
        self.assertNotIn("registrystack.org/database-client", pod_labels(deployment))

    def test_ingress_path_is_exact(self):
        ingress = named(self.docs, "Ingress", "extension-intake")
        paths = ingress["spec"]["rules"][0]["http"]["paths"]
        self.assertEqual([(p["path"], p["pathType"]) for p in paths], [("/extensions/intake", "Exact")])

    def test_policy_has_no_egress_without_configuration(self):
        policy = named(self.docs, "NetworkPolicy", "extension-intake")
        self.assertEqual(policy["spec"]["egress"], [])
        self.assertEqual(policy["spec"]["policyTypes"], ["Ingress", "Egress"])

    def test_namespace_must_match(self):
        self.assert_refused([], values=(EXTENSIONS,), namespace=NAMESPACE)

    def test_core_modules_are_refused(self):
        self.assert_refused([], values=(EXTENSIONS, FIXTURE), namespace="pilot-extensions")

    def test_unbounded_pod_selector_is_refused(self):
        self.assert_refused(
            ["--set-json", 'extensions.endpoints.intake.egress=[{"to":{"podSelector":{}},"ports":[{"port":443}]}]'],
            "/extensions/endpoints/intake/egress/0/to",
            values=(EXTENSIONS,), namespace="pilot-extensions",
        )

    def test_all_address_blocks_are_refused(self):
        for cidrs in (["0.0.0.0/0"], ["::/0"], ["0.0.0.0/1", "128.0.0.0/1"], ["0.0.0.0/00"]):
            with self.subTest(cidrs=cidrs):
                egress = [{"to": {"ipBlock": {"cidr": c}}, "ports": [{"port": 443}]} for c in cidrs]
                self.assert_refused(
                    ["--set-json", "extensions.endpoints.intake.egress=" + json.dumps(egress)],
                    "/extensions/endpoints/intake/egress",
                    values=(EXTENSIONS,), namespace="pilot-extensions",
                )

    def test_ipv4_mapped_blocks_are_refused(self):
        # Every spelling of a block inside ::ffff:0:0/96 is refused, so an
        # IPv4 range is always reviewed in its dotted form.
        for cidr in (
            "::ffff:0.0.0.0/96", "::ffff:0:0/96", "0:0:0:0:0:ffff:0:0/96", "::FFFF:0:0/96",
            "::ffff:10.0.0.0/104", "::ffff:203.0.113.7/128", "::ffff:c000:200/120",
            "0::ffff:0:0/96", "::0:ffff:0:0/96", "0:0:0:0::ffff:0:0/96", "0:0:0:0:0:ffff::/96",
            "0000:0000:0000:0000:0000:FfFf:0000:0000/96",
        ):
            with self.subTest(cidr=cidr):
                egress = [{"to": {"ipBlock": {"cidr": cidr}}, "ports": [{"port": 443}]}]
                self.assert_refused(
                    ["--set-json", "extensions.endpoints.intake.egress=" + json.dumps(egress)],
                    "at '/extensions/endpoints/intake/egress/0/to/ipBlock/cidr'",
                    "IPv4-mapped", "dotted IPv4 form",
                    values=(EXTENSIONS,), namespace="pilot-extensions",
                )
        egress = [
            {"to": {"ipBlock": {"cidr": "198.51.100.0/24"}}, "ports": [{"port": 443}]},
            {"to": {"ipBlock": {"cidr": "::ffff:198.51.100.0/120"}}, "ports": [{"port": 443}]},
        ]
        self.assert_refused(
            ["--set-json", "extensions.endpoints.intake.egress=" + json.dumps(egress)],
            "at '/extensions/endpoints/intake/egress/1/to/ipBlock/cidr'",
            values=(EXTENSIONS,), namespace="pilot-extensions",
        )

    def test_bounded_blocks_are_accepted(self):
        # The last four are IPv6 blocks near, but outside, ::ffff:0:0/96.
        for cidr in (
            "198.51.100.0/24", "203.0.113.7/32", "10.0.0.0/8", "2001:db8::/32", "0.0.0.0/8",
            "::fffe:0:0/96", "::1:ffff:0:0/96", "::ffff:0/112", "2001:db8::ffff:0:0/96",
        ):
            with self.subTest(cidr=cidr):
                egress = [{"to": {"ipBlock": {"cidr": cidr}}, "ports": [{"port": 443}]}]
                result = helm_template(
                    ["--set-json", "extensions.endpoints.intake.egress=" + json.dumps(egress)],
                    values=(EXTENSIONS,), namespace="pilot-extensions",
                )
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_selector_peers_are_rendered(self):
        peer = {
            "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "directory"}},
            "podSelector": {"matchLabels": {"app.kubernetes.io/name": "breg"}},
        }
        egress = [{"to": peer, "ports": [{"port": 8080, "protocol": "TCP"}]}]
        docs = render(
            ["--set-json", "extensions.endpoints.intake.egress=" + json.dumps(egress)],
            values=(EXTENSIONS,), namespace="pilot-extensions",
        )
        policy = named(docs, "NetworkPolicy", "extension-intake")
        self.assertEqual(policy["spec"]["egress"], [{"to": [peer], "ports": egress[0]["ports"]}])


class SchemaRefusalTest(ChartTest):
    """Each refusal names the values path and the rule that failed."""

    def test_digests_must_be_sha256(self):
        self.assert_refused(["--set-string", "breg.image.digest=latest"], "at '/breg/image/digest'", "does not match pattern")
        self.assert_refused(["--set-string", "casework.image.digest=latest"], "at '/casework/image/digest'")
        self.assert_refused(["--set-string", "evidence.image.digest=latest"], "at '/evidence/image/digest'")
        self.assert_refused(
            ["--set-string", "breg.package.expectedDigest=sha256:ABC"], "at '/breg/package/expectedDigest'"
        )

    def test_image_repository_refuses_tags(self):
        for product in ("breg", "appKit", "casework", "evidence"):
            self.assert_refused(
                ["--set-string", f"{product}.image.repository=ghcr.io/registrystack/{product}:v0.46.0"],
                f"at '/{product}/image/repository'", "does not match pattern",
            )
        self.assert_refused(
            ["--set-string", "staging.image.repository=busybox:1.37"], "at '/staging/image/repository'"
        )
        self.assert_refused(
            ["--set-string", "breg.image.repository=localhost:5000/team/breg:1"],
            "at '/breg/image/repository'",
        )

    def test_image_repository_accepts_registries_with_ports(self):
        for repository in ("localhost:5000/breg", "registry.example:5443/team/breg", "ghcr.io/registrystack/breg", "busybox"):
            with self.subTest(repository=repository):
                result = helm_template(["--set-string", f"breg.image.repository={repository}"])
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_unknown_operations_are_refused(self):
        for product in ("breg", "casework", "evidence"):
            self.assert_refused(
                ["--set-string", f"{product}.operation.kind=arbitrary-command"],
                f"at '/{product}/operation/kind'", "value must be one of",
            )

    def test_serving_needs_the_component_enabled(self):
        for product in ("breg", "casework", "evidence", "appKit"):
            self.assert_refused(
                ["--set", f"{product}.enabled=false", "--set", f"{product}.serve=true"],
                f"at '/{product}/enabled'", "value must be true",
            )

    def test_operations_refuse_a_serving_workload(self):
        cases = {
            "breg": "verify",
            "casework": "plan",
            "evidence": "check",
        }
        for product, kind in cases.items():
            with self.subTest(product=product):
                self.assert_refused(
                    operation(product, "beside-serving", kind),
                    f"at '/{product}/serve'", "value must be false",
                )

    def test_services_are_cluster_ip_only(self):
        for product in ("breg", "appKit", "casework", "evidence"):
            for service_type in ("NodePort", "LoadBalancer"):
                with self.subTest(product=product, type=service_type):
                    self.assert_refused(
                        ["--set-string", f"{product}.service.type={service_type}"],
                        f"at '/{product}/service/type'", "value must be 'ClusterIP'",
                    )

    def test_casework_apply_needs_its_migration_secret(self):
        self.assert_refused(
            NO_SERVE + operation("casework", "apply-no-migration", "apply")
            + ["--set-string", "casework.migrationSecrets.secretName="],
            "at '/casework/migrationSecrets/secretName'",
        )

    def test_app_kit_refuses_root(self):
        self.assert_refused(
            ["--set", "appKit.securityContext.runAsUser=0"],
            "at '/appKit/securityContext/runAsUser'", "minimum",
        )

    def test_evidence_serving_needs_the_transit_proxy(self):
        self.assert_refused(
            ["--set", "evidence.transitProxy.enabled=false"],
            "Evidence cannot serve without the Transit proxy",
            "evidence.transitProxy.enabled=true",
        )

    def test_evidence_activation_needs_its_secret(self):
        self.assert_refused(
            NO_SERVE + operation("evidence", "activate-no-secret", "authority-activate")
            + ["--set-string", "evidence.activationSecrets.secretName="],
            "at '/evidence/activationSecrets/secretName'",
        )

    def test_host_aliases_need_hostnames(self):
        self.assert_refused(
            ["--set-json", 'breg.hostAliases=[{"ip":"192.0.2.11","hostnames":[]}]'],
            "at '/breg/hostAliases/0/hostnames'", "minItems",
        )

    def test_breg_package_subpath_requires_a_relative_directory(self):
        for path in ("/sealed", "../sealed", "sealed/../other", "sealed//current"):
            with self.subTest(path=path):
                self.assert_refused(["--set-string", f"breg.package.subPath={path}"], "breg/package/subPath")

    def test_operator_reference_is_bounded(self):
        for product in ("breg", "casework", "evidence"):
            self.assert_refused(
                ["--set-string", f"{product}.operation.operatorReference={'x' * 257}"],
                f"at '/{product}/operation/operatorReference'", "maxLength",
            )


def render_one_host(args=(), show_only=None):
    return render(args, show_only, values=(ONE_HOST,))


def relay_config(c):
    """The inline Envoy configuration a relay container receives."""
    args = c["args"]
    return json.loads(args[args.index("--config-yaml") + 1])


def relay_routes(config):
    """Each relay listener as (address, port) -> (cluster address, port)."""
    clusters = {}
    for cluster in config["static_resources"]["clusters"]:
        endpoint = cluster["load_assignment"]["endpoints"][0]["lb_endpoints"][0]["endpoint"]
        address = endpoint["address"]["socket_address"]
        clusters[cluster["name"]] = (address["address"], address["port_value"])
    routes = {}
    for listener in config["static_resources"]["listeners"]:
        address = listener["address"]["socket_address"]
        typed = listener["filter_chains"][0]["filters"][0]["typed_config"]
        if "cluster" in typed:
            routes[(address["address"], address["port_value"])] = clusters[typed["cluster"]]
    return routes


PROVISION_KEYS = [
    "--set-string", "functions.provided.operation.name=provision-001",
    "--set-string", "functions.provided.operation.adminSecretName=functions-admin",
]


def connection_manifest():
    # Replace the connection fixture's all-zero placeholder for deployment.
    manifest = json.loads(FunctionsConnectionsTest.MANIFEST.read_text())
    manifest["declarationDigest"] = "d" * 64
    return manifest


def provision_values(report_only=False):
    manifest = connection_manifest()
    mappings = dict(FunctionsConnectionsTest.MAPPINGS)
    server = {"host": "database.example.test", "port": 5544}
    if not report_only:
        server.update(secretName="functions-provided", caBundleKey="roots.pem")
        for name in ("sales", "accounts"):
            manifest["connections"][name] = {"kind": "postgres"}
            mappings[name] = {"provided": True}
    return {"manifest": json.dumps(manifest), "connections": mappings, "provided": server}


def provision_args():
    return ["--set-json", f"functions={json.dumps(provision_values())}", *PROVISION_KEYS]


def with_store(functions):
    """The same values with a service store declared in the manifest."""
    manifest = json.loads(functions["manifest"])
    manifest["store"] = {"collections": ["leases"]}
    manifest["functions"][0]["store"] = ["leases"]
    return dict(functions, manifest=json.dumps(manifest))


def run_staging(script, sources):
    """Run a staging init script on local directories and list the files it wrote."""
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "staging").mkdir()
        for name in sources:
            path = root / "staging" / name
            path.parent.mkdir(exist_ok=True)
            path.write_text("synthetic")
        local = re.sub(r"/(staging|work)\b", lambda match: str(root / match.group(1)), script)
        result = run(["sh", "-ec", local])
        if result.returncode != 0:
            raise AssertionError(f"staging failed:\n{result.stderr}")
        work = root / "work"
        return sorted(str(path.relative_to(work)) for path in work.rglob("*") if path.is_file())


class FunctionsConnectionsTest(ChartTest):
    MANIFEST = CHART.parents[1] / "examples/business-registration/tests/connections-manifest.json"
    MAPPINGS = {
        "ledger": {"host": "10.205.14.21", "port": 5432, "database": "ledger",
                   "secretName": "ledger-credentials"},
        "unused-tcp": {"host": "10.205.14.20", "port": 80},
    }

    def arguments(self, mappings):
        return ["--set-json", "functions.manifest=" + json.dumps(json.dumps(connection_manifest())),
                "--set-json", f"functions.connections={json.dumps(mappings)}"]

    def handler_inputs(self, keys, secret="handler-inputs", *, databases=False):
        functions = with_store(provision_values()) if databases else {"manifest": '{"functions":[]}'}
        manifest = json.loads(functions["manifest"])
        manifest["declarationDigest"] = ServiceRuntimeTest.DECLARATION
        if not manifest["functions"]:
            manifest["functions"].append({"id": "register-business"})
        manifest["functions"][0]["secrets"] = keys
        manifest["functions"].append({"id": "notify", "secrets": ["sms-key"] if keys else []})
        functions.update(manifest=json.dumps(manifest), secretName=secret)
        return ["--set-json", f"functions={json.dumps(functions)}"]

    def test_handler_secret_projects_only_the_union_and_stages_private_files(self):
        for databases in (False, True):
            with self.subTest(databases=databases):
                args = self.handler_inputs(["sms-key", "mail-key"], databases=databases)
                if databases:
                    args += ServiceRuntimeTest().args(["breg"])
                docs = render_one_host(args)
                app = named(docs, "Deployment", "pilot-registry-stack-application")
                self.assert_credential_staging(app, connections=databases)
                sources = volumes(app)["connection-credential-source"]["projected"]["sources"]
                handlers = [s["secret"] for s in sources if s["secret"]["name"] == "handler-inputs"]
                self.assertEqual(handlers, [{"name": "handler-inputs", "items": [
                    {"key": "mail-key", "path": "handlers/mail-key"},
                    {"key": "sms-key", "path": "handlers/sms-key"},
                ]}])
                paths = [item["path"] for s in sources for item in s["secret"]["items"]]
                self.assertEqual("connection-ledger" in paths, databases)
                self.assertEqual("service-store" in paths, databases)
                stage, = init_containers(app)
                self.assertNotIn("sms-key", stage["args"][0])
                self.assertEqual(run_staging(stage["args"][0], paths + ["unlisted"]),
                                 sorted("private/" + Path(p).name for p in paths))
                self.assertEqual(json.dumps(docs).count("handler-inputs"), 1)
                self.assertNotIn("secretKeyRef", json.dumps(app))
                self.assertNotIn("envFrom", json.dumps(app))

    def test_handler_secret_requires_declared_non_reserved_keys_and_a_separate_source(self):
        for keys, secret in (([], "handler-inputs"), (["mail-key"], "")):
            self.assert_refused(self.handler_inputs(keys, secret), "functions.secretName", values=(ONE_HOST,))
        for keys in (None, "mail-key", [1], ["a" * 64], ["key", "key"], ["../key"], ["foo;bar"],
                     ["connection-ledger"], ["service-store"], ["service-store-ca"]):
            with self.subTest(keys=keys):
                self.assert_refused(self.handler_inputs(keys), "functions.manifest", "secrets", values=(ONE_HOST,))

    def test_handler_secret_refuses_a_workload_alias_without_the_common_image(self):
        for secret in ("breg-runtime-inputs", "session-runtime-inputs", "functions-provided", "ledger-credentials"):
            with self.subTest(secret=secret):
                self.assert_refused(self.handler_inputs(["mail-key"], secret, databases=True), "separate secret",
                                    values=(ONE_HOST,))
        self.assert_refused(self.handler_inputs(["mail-key"], "functions-admin", databases=True) + PROVISION_KEYS,
                            "separate secret", values=(ONE_HOST,))
        self.assert_refused(self.handler_inputs(["mail-key"]) + [
            "--set-string", "global.imagePullSecrets[0].name=handler-inputs",
        ], "separate secret", values=(ONE_HOST,))

    def test_handler_secret_cannot_alias_extension_credentials_or_tls_in_the_same_namespace(self):
        for name in ("intake-client", "service-tls"):
            with self.subTest(name=name):
                self.assert_refused(self.handler_inputs(["mail-key"], name), "separate secret",
                                    values=(EXTENSIONS,), namespace="pilot-extensions")

    def test_handler_secret_stays_out_of_the_provisioning_job(self):
        args = self.handler_inputs(["mail-key"], databases=True) + PROVISION_KEYS
        job = named(self.operation_docs(args), "Job", self.PROVISION_NAME)
        self.assert_inputs(job, [("functions-provided", key) for key in
                                 ("connection-accounts", "connection-sales", "service-store", "roots.pem")])

    def test_connection_mapping_refusals(self):
        cases = [
            ({"ledger": self.MAPPINGS["ledger"]}, "functions.connections.unused-tcp", "missing"),
            (dict(self.MAPPINGS, extra=self.MAPPINGS["unused-tcp"]), "functions.connections.extra", "undeclared"),
            (dict(self.MAPPINGS, ledger=dict(self.MAPPINGS["ledger"], migrations="no")), "migrations", ""),
            (dict(self.MAPPINGS, ledger={"host": "10.205.14.21", "port": 5432}), "functions.connections.ledger", "database"),
            (dict(self.MAPPINGS, **{"unused-tcp": dict(self.MAPPINGS["unused-tcp"], secretName="extra")}),
             "functions.connections.unused-tcp", "secretName"),
            (dict(self.MAPPINGS, **{"unused-tcp": dict(self.MAPPINGS["unused-tcp"], host="169.254.169.254")}),
             "functions.connections.unused-tcp.host", ""),
        ]
        for mappings, path, message in cases:
            with self.subTest(path=path, message=message):
                result = helm_template(self.arguments(mappings), values=(ONE_HOST,))
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(path, result.stderr)
                self.assertIn(message, result.stderr)

    def test_reserved_destination_literals(self):
        literals = json.loads(self.MANIFEST.with_name("connection-literals.json").read_text())
        for host in literals["refused"]:
            with self.subTest(host=host):
                result = helm_template(self.arguments(dict(self.MAPPINGS, **{
                    "unused-tcp": dict(self.MAPPINGS["unused-tcp"], host=host),
                })), values=(ONE_HOST,))
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("functions.connections.unused-tcp.host", result.stderr)
        for host in literals["allowed"]:
            with self.subTest(host=host):
                result = helm_template(self.arguments(dict(self.MAPPINGS, **{
                    "unused-tcp": dict(self.MAPPINGS["unused-tcp"], host=host),
                })), values=(ONE_HOST,))
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_mapping_names_end_in_a_letter_or_digit(self):
        for name, valid in (("a", True), ("a" + "-" * 28 + "9", True), ("a" + "-" * 29, False)):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp:
                manifest = Path(tmp) / "manifest.json"
                manifest.write_text(json.dumps({"functions": [{}], "connections": {name: {"kind": "tcp"}}}))
                result = helm_template([
                    "--set-file", f"functions.manifest={manifest}",
                    "--set-json", f"functions.connections={json.dumps({name: self.MAPPINGS['unused-tcp']})}",
                ], values=(ONE_HOST,))
                if valid:
                    self.assertEqual(result.returncode, 0, result.stderr)
                else:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("functions/connections", result.stderr)

    def addresses(self, docs):
        app = named(docs, "Deployment", "pilot-registry-stack-application")
        config_name = next(volume["configMap"]["name"] for volume in pod_spec(app)["volumes"]
                           if volume["name"] == "connections")
        config = named(docs, "ConfigMap", config_name)
        return config_name, {name: json.loads(value) for name, value in config["data"].items()}

    def test_retargeting_never_selects_the_old_relay(self):
        old = render_one_host(self.arguments(self.MAPPINGS))
        new = render_one_host(self.arguments(dict(self.MAPPINGS, ledger=dict(
            self.MAPPINGS["ledger"], host="10.205.14.22",
        ))))
        self.assert_retargeted(old, new)
        self.assertEqual(self.addresses(new)[1]["unused-tcp.json"], self.addresses(old)[1]["unused-tcp.json"])

    def assert_retargeted(self, old, new):
        old_config, old_addresses = self.addresses(old)
        new_config, new_addresses = self.addresses(new)
        old_name = old_addresses["ledger.json"]["host"]
        new_name = new_addresses["ledger.json"]["host"]
        self.assertNotEqual(new_name, old_name)
        self.assertNotEqual(new_config, old_config)
        old_labels = pod_labels(named(old, "Deployment", old_name))
        new_relay = named(new, "Deployment", new_name)
        new_labels = pod_labels(new_relay)
        service = named(new, "Service", new_name)
        selector = service["spec"]["selector"]
        self.assertEqual(selector, self.relay_selector(new_relay))
        self.assertFalse(all(old_labels.get(key) == value for key, value in selector.items()))
        app_policy = named(new, "NetworkPolicy", "pilot-registry-stack-application")["spec"]
        self.assertFalse(any(rule_may_admit(rule, old_labels, direction="egress")
                             for rule in app_policy["egress"]))
        self.assertTrue(any(rule_may_admit(rule, new_labels, direction="egress")
                            for rule in app_policy["egress"]))

    def test_dns_relay_has_one_target_and_denies_metadata_ranges(self):
        mappings = dict(self.MAPPINGS, **{
            "unused-tcp": {"host": "mainframe.example.test", "port": 3270},
        })
        docs = render_one_host(self.arguments(mappings))
        name = self.addresses(docs)[1]["unused-tcp.json"]["host"]
        spec = named(docs, "NetworkPolicy", name)["spec"]
        exclusions = {peer["ipBlock"]["cidr"]: peer["ipBlock"]["except"] for peer in spec["egress"][1]["to"]}
        self.assertIn("169.254.0.0/16", exclusions["0.0.0.0/0"])
        self.assertIn("168.63.129.16/32", exclusions["0.0.0.0/0"])
        self.assertIn("fd00:ec2::/32", exclusions["::/0"])
        self.assertIn("::fffe:0:0/95", exclusions["::/0"])
        self.assertIn("::/96", exclusions["::/0"])
        self.assertIn("::ffff:0:0:0/96", exclusions["::/0"])
        self.assertEqual(spec["egress"][1]["ports"], [{"protocol": "TCP", "port": 3270}])
        relay = container(named(docs, "Deployment", name), "relay")
        config = relay_config(relay)
        cluster, = config["static_resources"]["clusters"]
        self.assertEqual(cluster["type"], "STRICT_DNS")
        self.assertEqual(relay_routes(config), {("0.0.0.0", 15432): ("mainframe.example.test", 3270)})

    def assert_credential_staging(self, app, *, connections=True):
        if connections:
            self.assertEqual(mounts(container(app, "application"))["connections"]["mountPath"],
                             "/run/connections/functions")
        else:
            self.assertNotIn("connections", mounts(container(app, "application")))
        credentials = mounts(container(app, "application"))["connection-credentials"]
        self.assertEqual(credentials, {"name": "connection-credentials", "mountPath": "/run/secrets/functions",
                                       "subPath": "private", "readOnly": True})
        self.assertFalse({"connection-credentials", "connection-credential-source"}
                         & mounts(container(app, "relay")).keys())
        self.assertNotIn("connection-credential-source", mounts(container(app, "application")))
        staging, = init_containers(app)
        self.assertEqual(staging["name"], "stage-connection-credentials")
        self.assertEqual(staging["securityContext"]["runAsUser"], pod_spec(app)["securityContext"]["runAsUser"])
        self.assertTrue(mounts(staging)["connection-credential-source"]["readOnly"])
        self.assertIn('chmod 0400 "$target"', staging["args"][0])
        self.assertEqual(volumes(app)["connection-credentials"]["emptyDir"], {"medium": "Memory"})

    def test_relay_per_mapping_and_no_direct_application_egress(self):
        docs = render_one_host(self.arguments(self.MAPPINGS))
        host = "pilot-registry-stack-application"
        app_policy = named(docs, "NetworkPolicy", host)["spec"]
        _, config = self.addresses(docs)
        app = named(docs, "Deployment", host)
        self.assertEqual(set(config), {"ledger.json", "unused-tcp.json"})
        self.assert_credential_staging(app)
        projection = volumes(app)["connection-credential-source"]["projected"]
        self.assertEqual(projection["sources"], [{"secret": {"name": "ledger-credentials",
                         "items": [{"key": "credentials.json", "path": "connection-ledger"}]}}])
        for name, mapping in self.MAPPINGS.items():
            with self.subTest(name=name):
                relay_name = config[f"{name}.json"]["host"]
                relay = named(docs, "Deployment", relay_name)
                service = named(docs, "Service", relay_name)
                policy = named(docs, "NetworkPolicy", relay_name)["spec"]
                address = config[f"{name}.json"]
                self.assertEqual(address["host"], relay_name)
                self.assertEqual(service["spec"]["ports"][0]["port"], address["port"])
                selector = self.relay_selector(relay)
                self.assertEqual(service["spec"]["selector"], selector)
                self.assertEqual(service["spec"]["clusterIP"], "None")
                self.assertEqual(policy["podSelector"]["matchLabels"], selector)
                self.assertEqual(relay_routes(relay_config(container(relay, "relay"))), {
                    ("0.0.0.0", address["port"]): (mapping["host"], mapping["port"]),
                })
                self.assertEqual(policy["egress"], [{
                    "to": [{"ipBlock": {"cidr": mapping["host"] + "/32"}}],
                    "ports": [{"protocol": "TCP", "port": mapping["port"]}],
                }])
                self.assertIn({
                    "to": [{"podSelector": {"matchLabels": selector}}],
                    "ports": [{"protocol": "TCP", "port": address["port"]}],
                }, app_policy["egress"])
        self.assertFalse(any("ipBlock" in peer for rule in app_policy["egress"] for peer in rule["to"]))

    COMPOSE_RENDERER = CHART.parents[1] / "examples/business-registration/render-connections.py"

    def migration_cases(self):
        return json.loads(self.MANIFEST.with_name("connection-migrations.json").read_text())

    def manifest_with(self, connections, *, keep_function_refs=False):
        manifest = connection_manifest()
        if not keep_function_refs:
            for function in manifest["functions"]:
                function["connections"] = []
        manifest["connections"] = connections
        return manifest

    def mappings_for(self, connections):
        mappings = dict(self.MAPPINGS)
        if "plain" in connections:
            mappings["plain"] = dict(self.MAPPINGS["ledger"], database="plain", secretName="plain-credentials")
        return mappings

    def helm_with_manifest(self, manifest, mappings):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "manifest.json"
            path.write_text(json.dumps(manifest))
            return helm_template([
                "--set-file", f"functions.manifest={path}",
                "--set-json", f"functions.connections={json.dumps(mappings)}",
            ], values=(ONE_HOST,))

    def compose_with_manifest(self, manifest, mappings):
        compose_mappings = {}
        for name, mapping in mappings.items():
            entry = {"host": mapping["host"], "port": mapping["port"]}
            if "database" in mapping:
                entry["database"] = mapping["database"]
            if "secretName" in mapping:
                entry["credentialRef"] = f"secret:file/{mapping['secretName']}"
            if "caBundleKey" in mapping:
                entry["caBundleRef"] = f"secret:file/{mapping['caBundleKey']}"
            compose_mappings[name] = entry
        env = dict(os.environ)
        yq_dir = str(Path(YQ).parent)
        env["PATH"] = yq_dir + os.pathsep + env.get("PATH", "")
        with tempfile.TemporaryDirectory() as tmp:
            manifest_path = Path(tmp) / "manifest.json"
            manifest_path.write_text(json.dumps(manifest))
            mapping_path = Path(tmp) / "connections.yaml"
            mapping_path.write_text(json.dumps({
                "apiVersion": "id.registrystack.org/formats/platform/connections/v1alpha1",
                "kind": "PlatformConnectionsConfig",
                "connections": compose_mappings,
            }))
            result = run([
                sys.executable, "-B", str(self.COMPOSE_RENDERER),
                "--manifest", str(manifest_path), "--mapping", str(mapping_path),
                "--credential-directory", str(Path(tmp) / "credentials"),
                "--mapping-directory", str(Path(tmp) / "mappings"),
            ], env=env)
            configs = {}
            if result.returncode == 0:
                for name, config in json.loads(result.stdout)["configs"].items():
                    path = Path(config["file"].replace("$$", "$"))
                    self.assertEqual(path.parent, Path(tmp) / "mappings")
                    configs[name] = json.loads(path.read_text(encoding="utf-8"))
            return result, configs

    def test_accepts_postgres_migrations_descriptor_without_emitting_metadata(self):
        baseline_docs = render_one_host(self.arguments(self.MAPPINGS))
        _, baseline_config = self.addresses(baseline_docs)
        for case in self.migration_cases()["valid"]:
            label = case["label"]
            connections = case["connections"]
            mappings = self.mappings_for(connections)
            with self.subTest(label=label):
                manifest = self.manifest_with(connections, keep_function_refs=True)
                helm_result = self.helm_with_manifest(manifest, mappings)
                compose_result, compose_configs = self.compose_with_manifest(manifest, mappings)
                self.assertEqual(helm_result.returncode, 0, helm_result.stderr)
                self.assertEqual(compose_result.returncode, 0, compose_result.stderr)
                parsed = subprocess.run(
                    [YQ, "eval-all", "-o=json", "[.]", "-"],
                    input=helm_result.stdout, capture_output=True, text=True, check=True,
                )
                docs = [doc for doc in json.loads(parsed.stdout) if doc]
                _, helm_config = self.addresses(docs)
                self.assertEqual(helm_config["ledger.json"], baseline_config["ledger.json"])
                self.assertEqual(helm_config["unused-tcp.json"], baseline_config["unused-tcp.json"])
                for name in mappings:
                    helm_entry = helm_config[f"{name}.json"]
                    compose_entry = compose_configs[f"connection-{name}"]
                    expected_keys = {"kind", "host", "port", "database", "serverName"} if connections[name]["kind"] == "postgres" else {"kind", "host", "port"}
                    self.assertEqual(set(helm_entry), expected_keys)
                    self.assertEqual(set(compose_entry), expected_keys)
                    self.assertEqual(helm_entry["kind"], compose_entry["kind"])
                    self.assertEqual(helm_entry["port"], compose_entry["port"])
                    self.assertEqual(helm_entry.get("database"), compose_entry.get("database"))
                    self.assertEqual(helm_entry.get("serverName"), compose_entry.get("serverName"))
                self.assertNotIn("migrations", helm_result.stdout)
                self.assertNotIn("0000_bootstrap.sql", helm_result.stdout)
                self.assertNotIn("migrations", compose_result.stdout)
                self.assertNotIn("0000_bootstrap.sql", compose_result.stdout)

    def test_requires_deployment_mapping_when_postgres_declares_migrations(self):
        for files in self.migration_cases()["missingMappingFiles"]:
            with self.subTest(files=files):
                manifest = self.manifest_with({
                    "ledger": {
                        "kind": "postgres",
                        "migrations": {"directory": "migrations/ledger", "files": files},
                    },
                    "unused-tcp": {"kind": "tcp"},
                }, keep_function_refs=True)
                partial = {"unused-tcp": self.MAPPINGS["unused-tcp"]}
                helm_result = self.helm_with_manifest(manifest, partial)
                compose_result, _ = self.compose_with_manifest(manifest, partial)
                self.assertNotEqual(helm_result.returncode, 0)
                self.assertIn("functions.connections.ledger", helm_result.stderr)
                self.assertIn("missing", helm_result.stderr)
                self.assertNotEqual(compose_result.returncode, 0)
                self.assertIn("connections.ledger", compose_result.stderr)
                self.assertIn("missing", compose_result.stderr)

    def test_refuses_invalid_manifest_connection_and_migration_descriptors_and_agrees_with_compose(self):
        for case in self.migration_cases()["refused"]:
            label = case["label"]
            expected = case["expected"]
            with self.subTest(label=label):
                manifest = self.manifest_with(case["connections"])
                helm_result = self.helm_with_manifest(manifest, self.MAPPINGS)
                compose_result, _ = self.compose_with_manifest(manifest, self.MAPPINGS)
                self.assertNotEqual(helm_result.returncode, 0, f"Helm accepted {label}")
                self.assertNotEqual(compose_result.returncode, 0, f"Compose accepted {label}")
                self.assertIn(expected, helm_result.stderr)
                self.assertIn(expected, compose_result.stderr)
                self.assertEqual(compose_result.stdout, "")

    def test_connections_configmap_name_rotates_past_legacy_format_and_stays_deterministic(self):
        first_docs = render_one_host(self.arguments(self.MAPPINGS))
        second_docs = render_one_host(self.arguments(self.MAPPINGS))
        first_name, _ = self.addresses(first_docs)
        second_name, _ = self.addresses(second_docs)
        self.assertEqual(first_name, second_name)

        app_name = "pilot-registry-stack-application"
        legacy_payload = json.dumps(
            {"application": app_name, "mappings": self.MAPPINGS},
            sort_keys=True, separators=(",", ":"),
        )
        legacy_revision = hashlib.sha256(legacy_payload.encode()).hexdigest()[:16]
        legacy_name = f"{app_name[:34].rstrip('-')}-connections-{legacy_revision}"
        self.assertNotEqual(first_name, legacy_name)

        configmap = named(first_docs, "ConfigMap", first_name)
        self.assertIs(configmap.get("immutable"), True)
        expected_payload = json.dumps(
            {"application": app_name, "data": configmap["data"], "mappings": self.MAPPINGS},
            sort_keys=True, separators=(",", ":"),
        )
        expected_revision = hashlib.sha256(expected_payload.encode()).hexdigest()[:16]
        expected_name = f"{app_name[:34].rstrip('-')}-connections-{expected_revision}"
        self.assertEqual(first_name, expected_name)

        app = named(first_docs, "Deployment", app_name)
        self.assertEqual(volumes(app)["connections"]["configMap"]["name"], expected_name)

        with_ca = dict(self.MAPPINGS, ledger=dict(self.MAPPINGS["ledger"], caBundleKey="ledger-ca.pem"))
        rotated_docs = render_one_host(self.arguments(with_ca))
        rotated_name, _ = self.addresses(rotated_docs)
        self.assertNotEqual(rotated_name, first_name)
        self.assertEqual(
            volumes(named(rotated_docs, "Deployment", app_name))["connections"]["configMap"]["name"],
            rotated_name,
        )

    def parse_manifests(self, output):
        parsed = run([YQ, "eval-all", "-o=json", "[.]", "-"], input=output, check=True)
        return [doc for doc in json.loads(parsed.stdout) if doc]

    def relay_service_name(self, docs, name):
        matches = [
            doc["metadata"]["name"]
            for doc in of_kind(docs, "Service")
            if doc["spec"]["selector"].get("registrystack.org/connection") == name
        ]
        self.assertEqual(len(matches), 1, f"expected one relay Service for {name}")
        return matches[0]

    def relay_selector(self, relay):
        labels = pod_labels(relay).copy()
        labels.pop("registrystack.org/database-client", None)
        self.assertEqual(relay["spec"]["selector"], {"matchLabels": labels})
        return labels

    PROVIDED = {"host": MAPPINGS["ledger"]["host"], "secretName": "functions-provided"}

    def render_provided(self, *names, service_id=None, **server):
        manifest = self.manifest_with({name: {"kind": "postgres"} for name in names})
        if service_id is not None:
            manifest["serviceId"] = service_id
        mappings = {name: {"provided": True} for name in names}
        provided = {**self.PROVIDED, **server}
        functions = {"manifest": json.dumps(manifest), "connections": mappings, "provided": provided}
        docs = render_one_host(["--set-json", f"functions={json.dumps(functions)}"])
        INVARIANTS.resources(self, docs, "provided connections")
        self.assert_credential_staging(named(docs, "Deployment", "pilot-registry-stack-application"))
        return docs

    def test_provided_mapping_renders_the_relay_policy_and_host_input_of_the_provided_server(self):
        host = self.MAPPINGS["ledger"]["host"]
        docs = self.render_provided("ledger", port=5544)
        name = self.relay_service_name(docs, "ledger")
        self.assertEqual(self.addresses(docs)[1]["ledger.json"], {
            "kind": "postgres", "host": name, "port": 15432,
            "database": "db_register_business_ledger_4f7fb122dfd15006", "serverName": host,
        })
        relay = named(docs, "Deployment", name)
        selector = self.relay_selector(relay)
        service = named(docs, "Service", name)["spec"]
        self.assertEqual(service["clusterIP"], "None")
        self.assertEqual(service["selector"], selector)
        self.assertEqual(service["ports"][0]["port"], 15432)
        self.assertEqual(relay_routes(relay_config(container(relay, "relay"))), {
            (str(ipaddress.IPv4Address(0)), 15432): (host, 5544),
        })
        policy = named(docs, "NetworkPolicy", name)["spec"]
        app = named(docs, "Deployment", "pilot-registry-stack-application")
        self.assertEqual(policy["podSelector"], relay["spec"]["selector"])
        self.assertEqual(policy["ingress"], [{
            "from": [{"podSelector": app["spec"]["selector"]}],
            "ports": [{"protocol": "TCP", "port": 15432}],
        }])
        self.assertEqual(policy["egress"], [{
            "to": [{"ipBlock": {"cidr": host + "/32"}}],
            "ports": [{"protocol": "TCP", "port": 5544}],
        }])

    def test_provided_database_names_match_the_shared_vectors(self):
        vectors = json.loads(self.MANIFEST.with_name("connection-names.json").read_text())
        compared_long_id = False
        for vector in vectors:
            name, service_id = vector["connection"], vector["serviceId"]
            if name == "_store":
                continue
            with self.subTest(service_id=service_id, connection=name):
                docs = self.render_provided(name, service_id=service_id)
                self.assertEqual(self.addresses(docs)[1][f"{name}.json"]["database"], vector["database"])
                compared_long_id |= len(service_id.encode()) == 64
        self.assertTrue(compared_long_id, "expected a vector with a 64-byte service id")

    def test_provided_credential_is_projected_by_connection_key_from_the_one_secret(self):
        docs = self.render_provided("ledger", "plain")
        app = named(docs, "Deployment", "pilot-registry-stack-application")
        projection = volumes(app)["connection-credential-source"]["projected"]
        self.assertCountEqual([
            (source["secret"]["name"], item["key"], item["path"])
            for source in projection["sources"] for item in source["secret"]["items"]
        ], [
            ("functions-provided", "connection-ledger", "connection-ledger"),
            ("functions-provided", "connection-plain", "connection-plain"),
        ])
        for name in ("ledger", "plain"):
            relay = named(docs, "Deployment", self.relay_service_name(docs, name))
            self.assertNotIn("volumes", pod_spec(relay))

    def test_provided_ca_key_reaches_the_host_as_caBundleFile(self):
        docs = self.render_provided("ledger", caBundleKey="db-ca.pem")
        app = named(docs, "Deployment", "pilot-registry-stack-application")
        projection = volumes(app)["connection-credential-source"]["projected"]
        self.assertEqual(projection["sources"], [{"secret": {"name": "functions-provided", "items": [
            {"key": "connection-ledger", "path": "connection-ledger"},
            {"key": "db-ca.pem", "path": "connection-ledger-ca.pem"},
        ]}}])
        self.assertEqual(self.addresses(docs)[1]["ledger.json"]["caBundleFile"],
                         "/run/secrets/functions/connection-ledger-ca.pem")

    def test_provided_mapping_refusals(self):
        cases = [
            ("unused-tcp", {"provided": True}, "for postgres connections only."),
            ("ledger", {"provided": False}, "write boolean true, or omit provided for a mapped connection."),
            ("ledger", {"provided": True, **self.MAPPINGS["ledger"]}, "cannot be combined with other fields."),
        ]
        for name, mapping, message in cases:
            with self.subTest(name=name, message=message):
                args = self.arguments({**self.MAPPINGS, name: mapping})
                args += ["--set-json", f"functions.provided={json.dumps(self.PROVIDED)}"]
                self.assert_refused(args, f"functions.connections.{name}.provided: {message}", values=(ONE_HOST,))

    def test_provided_block_refusals(self):
        manifest = self.manifest_with({"ledger": {"kind": "postgres"}})
        missing_id = manifest.copy()
        del missing_id["serviceId"]
        id_message = ("functions.manifest: serviceId is missing or is not a service id. "
                      "A provided connection takes its database name from it.")
        cases = [
            (missing_id, {}, id_message),
            (dict(manifest, serviceId="a" * 65), {}, id_message),
            (manifest, {"host": ""},
             "functions.provided.host: name the PostgreSQL server that holds provided databases."),
            (manifest, {"host": "localhost"},
             "functions.provided.host: use a destination outside loopback, link-local and metadata ranges."),
            (manifest, {"secretName": ""},
             "functions.provided.secretName: name the Kubernetes Secret that holds connection-<name> "
             "for each provided connection."),
            (manifest, {"caBundleKey": "connection-ledger"},
             "functions.provided.caBundleKey: use a key that does not start with connection-."),
        ]
        for bundle, overrides, message in cases:
            with self.subTest(service_id=bundle.get("serviceId"), overrides=overrides):
                functions = {"manifest": json.dumps(bundle), "connections": {"ledger": {"provided": True}},
                             "provided": {**self.PROVIDED, **overrides}}
                self.assert_refused(["--set-json", f"functions={json.dumps(functions)}"], message, values=(ONE_HOST,))

        # Stage a CA without a provided mapping to isolate the Secret requirement for the CA.
        args = self.arguments(self.MAPPINGS)
        with self.subTest(staged="missing Secret"):
            self.assert_refused(args + ["--set-string", "functions.provided.caBundleKey=db-ca.pem"],
                                "functions.provided.secretName: name the Kubernetes Secret that holds "
                                "functions.provided.caBundleKey.", values=(ONE_HOST,))
        with self.subTest(staged="valid"):
            staged = dict(self.PROVIDED, caBundleKey="db-ca.pem", port=5544)
            docs = render_one_host(args + ["--set-json", f"functions.provided={json.dumps(staged)}"])
            INVARIANTS.resources(self, docs, "staged provided server")
            self.assert_credential_staging(named(docs, "Deployment", "pilot-registry-stack-application"))
            self.assertEqual(docs, render_one_host(args))

    def test_changing_the_provided_server_never_selects_the_old_relay(self):
        old = self.render_provided("ledger")
        app = "pilot-registry-stack-application"
        digest = "registrystack.org/functions-connections-digest"
        old_annotations = named(old, "Deployment", app)["spec"]["template"]["metadata"]["annotations"]
        for change in ({"host": self.MAPPINGS["unused-tcp"]["host"]}, {"port": 5544}):
            with self.subTest(change=change):
                new = self.render_provided("ledger", **change)
                self.assert_retargeted(old, new)
                annotations = named(new, "Deployment", app)["spec"]["template"]["metadata"]["annotations"]
                self.assertNotEqual(annotations[digest], old_annotations[digest])

    def store_functions(self, *names, service_id=None, **server):
        manifest = self.manifest_with({name: {"kind": "postgres"} for name in names})
        if service_id is not None:
            manifest["serviceId"] = service_id
        functions = {"manifest": json.dumps(manifest), "connections": {name: {"provided": True} for name in names},
                     "provided": {**self.PROVIDED, **server}}
        return with_store(functions)

    def render_store(self, *names, service_id=None, **server):
        functions = self.store_functions(*names, service_id=service_id, **server)
        docs = render_one_host(["--set-json", f"functions={json.dumps(functions)}"])
        INVARIANTS.resources(self, docs, "service store")
        self.assert_credential_staging(named(docs, "Deployment", "pilot-registry-stack-application"))
        return docs

    def store_service_name(self, docs):
        matches = [doc["metadata"]["name"] for doc in of_kind(docs, "Service")
                   if doc["spec"]["selector"].get("registrystack.org/store") == "true"]
        self.assertEqual(len(matches), 1, "expected one relay Service for the service store")
        return matches[0]

    def test_declared_store_renders_its_relay_policy_host_input_and_credential(self):
        host = self.MAPPINGS["ledger"]["host"]
        docs = self.render_store(port=5544, caBundleKey="db-ca.pem")
        name = self.store_service_name(docs)
        self.assertRegex(name, r"^pilot-registry-stack-service-store-[0-9a-f]{16}$")
        self.assertEqual(self.addresses(docs)[1], {"service-store": {
            "kind": "postgres", "host": name, "port": 15432,
            "database": "db_register_business__store_afca41e4b3cbbdad", "serverName": host,
            "caBundleFile": "/run/secrets/functions/service-store-ca.pem",
        }})
        relay = named(docs, "Deployment", name)
        selector = self.relay_selector(relay)
        self.assertEqual(selector, {
            "app.kubernetes.io/name": "registry-stack", "app.kubernetes.io/instance": "pilot",
            "app.kubernetes.io/component": "connection", "registrystack.org/store": "true",
            "registrystack.org/connection-revision": name.rsplit("-", 1)[1],
        })
        self.assertEqual(pod_labels(relay)["registrystack.org/database-client"], "true")
        self.assertNotIn("volumes", pod_spec(relay))
        service = named(docs, "Service", name)["spec"]
        self.assertEqual((service["clusterIP"], service["selector"]), ("None", selector))
        self.assertEqual(relay_routes(relay_config(container(relay, "relay"))), {("0.0.0.0", 15432): (host, 5544)})
        app = named(docs, "Deployment", "pilot-registry-stack-application")
        policy = named(docs, "NetworkPolicy", name)["spec"]
        self.assertEqual(policy["podSelector"]["matchLabels"], selector)
        self.assertEqual(policy["ingress"], [{
            "from": [{"podSelector": app["spec"]["selector"]}],
            "ports": [{"protocol": "TCP", "port": 15432}],
        }])
        self.assertEqual(policy["egress"], [{
            "to": [{"ipBlock": {"cidr": host + "/32"}}],
            "ports": [{"protocol": "TCP", "port": 5544}],
        }])
        app_policy = named(docs, "NetworkPolicy", "pilot-registry-stack-application")["spec"]
        self.assertIn({"to": [{"podSelector": {"matchLabels": selector}}],
                       "ports": [{"protocol": "TCP", "port": 15432}]}, app_policy["egress"])
        projection = volumes(app)["connection-credential-source"]["projected"]
        self.assertEqual(projection["sources"], [{"secret": {"name": "functions-provided", "items": [
            {"key": "service-store", "path": "service-store"},
            {"key": "db-ca.pem", "path": "service-store-ca.pem"},
        ]}}])
        staging, = init_containers(app)
        self.assertEqual(run_staging(staging["args"][0], ["service-store", "service-store-ca.pem"]),
                         ["private/service-store", "private/service-store-ca.pem"])

    def test_store_and_connections_named_store_and_service_store_coexist(self):
        docs = self.render_store("store", "service-store")
        _, config = self.addresses(docs)
        self.assertEqual(set(config), {"store.json", "service-store.json", "service-store"})
        store = self.store_service_name(docs)
        relays = {store, self.relay_service_name(docs, "store"), self.relay_service_name(docs, "service-store")}
        self.assertEqual(len(relays), 3)
        self.assertEqual({config[key]["host"] for key in config}, relays)
        self.assertNotIn("registrystack.org/connection", named(docs, "Service", store)["spec"]["selector"])
        self.assertEqual(len({config[key]["database"] for key in config}), 3)
        app = named(docs, "Deployment", "pilot-registry-stack-application")
        projection = volumes(app)["connection-credential-source"]["projected"]
        self.assertCountEqual([(item["key"], item["path"]) for source in projection["sources"]
                               for item in source["secret"]["items"]], [
            ("connection-store", "connection-store"),
            ("connection-service-store", "connection-service-store"),
            ("service-store", "service-store"),
        ])
        staging, = init_containers(app)
        self.assertEqual(run_staging(staging["args"][0], ["connection-store", "connection-service-store", "service-store"]),
                         ["private/connection-service-store", "private/connection-store", "private/service-store"])

    def test_store_database_names_match_the_shared_vectors(self):
        vectors = [vector for vector in json.loads(self.MANIFEST.with_name("connection-names.json").read_text())
                   if vector["connection"] == "_store"]
        self.assertTrue(vectors)
        for vector in vectors:
            with self.subTest(service_id=vector["serviceId"]):
                docs = self.render_store(service_id=vector["serviceId"])
                self.assertEqual(self.addresses(docs)[1]["service-store"]["database"], vector["database"])

    def test_absent_store_renders_no_store_resource(self):
        _, release = self.release(PROVISION_KEYS)
        self.assertNotIn("service-store", release)
        self.assertNotIn("registrystack.org/store", release)
        self.assertNotIn("--store", release)

    def test_changing_the_provided_server_never_selects_the_old_store_relay(self):
        old = self.render_store()
        old_labels = pod_labels(named(old, "Deployment", self.store_service_name(old)))
        new = self.render_store(port=5544)
        new_labels = pod_labels(named(new, "Deployment", self.store_service_name(new)))
        selector = named(new, "Service", self.store_service_name(new))["spec"]["selector"]
        self.assertFalse(all(old_labels.get(key) == value for key, value in selector.items()))
        app_policy = named(new, "NetworkPolicy", "pilot-registry-stack-application")["spec"]
        self.assertFalse(any(rule_may_admit(rule, old_labels, direction="egress") for rule in app_policy["egress"]))
        self.assertTrue(any(rule_may_admit(rule, new_labels, direction="egress") for rule in app_policy["egress"]))
        digest = "registrystack.org/functions-connections-digest"
        app = "pilot-registry-stack-application"
        self.assertNotEqual(named(new, "Deployment", app)["spec"]["template"]["metadata"]["annotations"][digest],
                            named(old, "Deployment", app)["spec"]["template"]["metadata"]["annotations"][digest])

    def test_store_refusals_name_the_store_and_the_setting(self):
        cases = [
            ({"host": ""}, "store: the service store needs functions.provided.host. "
                           "Name the PostgreSQL server that holds provided databases."),
            ({"secretName": ""}, "store: the service store needs functions.provided.secretName. "
                                 "Name the Kubernetes Secret that holds the service-store key."),
            ({"caBundleKey": "service-store"}, "functions.provided.caBundleKey: use a separate Secret key "
                                               "for the CA bundle, not service-store."),
        ]
        for overrides, message in cases:
            with self.subTest(overrides=overrides):
                functions = self.store_functions(**overrides)
                self.assert_refused(["--set-json", f"functions={json.dumps(functions)}"], message, values=(ONE_HOST,))
                with self.subTest(operation=True):
                    self.assert_refused(["--set-json", f"functions={json.dumps(functions)}", *PROVISION_KEYS],
                                        message, values=(ONE_HOST,))
        # Without a declared store, service-store is an ordinary CA key.
        self.render_provided("ledger", caBundleKey="service-store")
        manifest = json.loads(self.store_functions()["manifest"])
        for store in ({"collections": "leases"}, {"collections": [], "extra": True}, ["leases"]):
            with self.subTest(store=store):
                functions = dict(self.store_functions(), manifest=json.dumps(dict(manifest, store=store)))
                self.assert_refused(["--set-json", f"functions={json.dumps(functions)}"],
                                    "functions.manifest store must be an object with a collections array.",
                                    values=(ONE_HOST,))
        del manifest["serviceId"]
        functions = dict(self.store_functions(), manifest=json.dumps(manifest))
        self.assert_refused(["--set-json", f"functions={json.dumps(functions)}"],
                            "functions.manifest: serviceId is missing or is not a service id. "
                            "The service store takes its database name from it.", values=(ONE_HOST,))

    def test_postgres_relays_are_database_clients_and_tcp_relays_are_not(self):
        label = "registrystack.org/database-client"
        docs = render_one_host(self.arguments(self.MAPPINGS))
        mapped = named(docs, "Deployment", self.relay_service_name(docs, "ledger"))
        tcp = named(docs, "Deployment", self.relay_service_name(docs, "unused-tcp"))
        # Upgrades must preserve the immutable Deployment selector, including its revision.
        self.assertEqual(json.dumps(mapped["spec"]["selector"], separators=(",", ":")).encode(), (
            b'{"matchLabels":{"app.kubernetes.io/name":"registry-stack","app.kubernetes.io/instance":"pilot",'
            b'"app.kubernetes.io/component":"connection","registrystack.org/connection":"ledger",'
            b'"registrystack.org/connection-revision":"0a15d45a01560467"}}'
        ))
        self.assertNotIn(label, pod_labels(tcp))
        with self.subTest(mapping="mapped"):
            self.assertEqual(pod_labels(mapped).get(label), "true")
        with self.subTest(mapping="provided"):
            docs = self.render_provided("ledger")
            relay = named(docs, "Deployment", self.relay_service_name(docs, "ledger"))
            self.assertEqual(pod_labels(relay).get(label), "true")

    def test_postgres_server_name_and_optional_ca_bundle_staging(self):
        ledger_host = self.MAPPINGS["ledger"]["host"]
        baseline_docs = render_one_host(self.arguments(self.MAPPINGS))
        baseline_config_name, baseline_config = self.addresses(baseline_docs)
        baseline_app = named(baseline_docs, "Deployment", "pilot-registry-stack-application")
        self.assertEqual(baseline_config["ledger.json"], {
            "kind": "postgres", "host": self.relay_service_name(baseline_docs, "ledger"),
            "port": 15432, "database": "ledger", "serverName": ledger_host,
        })
        self.assertNotIn("caBundleFile", baseline_config["ledger.json"])
        self.assertEqual(baseline_config["unused-tcp.json"], {
            "kind": "tcp", "host": self.relay_service_name(baseline_docs, "unused-tcp"), "port": 15432,
        })
        self.assertFalse({"SSL_CERT_FILE", "NODE_EXTRA_CA_CERTS"} & set(env(container(baseline_app, "application"))))

        migrated = self.migration_cases()["valid"][0]["connections"]
        kind_only = {name: {"kind": spec["kind"]} for name, spec in migrated.items()}
        for label, connections in (("without-migrations", kind_only), ("with-migrations", migrated)):
            with self.subTest(label=label):
                manifest = self.manifest_with(connections, keep_function_refs=True)
                mappings = self.mappings_for(connections)
                mappings["ledger"] = dict(mappings["ledger"], caBundleKey="ledger-ca.pem")
                helm_result = self.helm_with_manifest(manifest, mappings)
                compose_result, compose_configs = self.compose_with_manifest(manifest, mappings)
                self.assertEqual(helm_result.returncode, 0, helm_result.stderr)
                self.assertEqual(compose_result.returncode, 0, compose_result.stderr)
                docs = self.parse_manifests(helm_result.stdout)
                config_name, config = self.addresses(docs)
                self.assertNotEqual(config_name, baseline_config_name)
                ledger_relay = self.relay_service_name(docs, "ledger")
                self.assertEqual(config["ledger.json"], {
                    "kind": "postgres", "host": ledger_relay, "port": 15432,
                    "database": "ledger", "serverName": ledger_host,
                    "caBundleFile": "/run/secrets/functions/connection-ledger-ca.pem",
                })
                self.assertEqual(config["plain.json"], {
                    "kind": "postgres", "host": self.relay_service_name(docs, "plain"), "port": 15432,
                    "database": "plain", "serverName": ledger_host,
                })
                self.assertEqual(config["unused-tcp.json"], {
                    "kind": "tcp", "host": self.relay_service_name(docs, "unused-tcp"), "port": 15432,
                })
                for name in mappings:
                    compose_entry = compose_configs[f"connection-{name}"]
                    self.assertEqual(set(config[f"{name}.json"]), set(compose_entry))
                    for field in ("kind", "port", "database", "serverName", "caBundleFile"):
                        self.assertEqual(config[f"{name}.json"].get(field), compose_entry.get(field))
                app = named(docs, "Deployment", "pilot-registry-stack-application")
                self.assertNotEqual(
                    app["spec"]["template"]["metadata"]["annotations"]["registrystack.org/functions-connections-digest"],
                    baseline_app["spec"]["template"]["metadata"]["annotations"]["registrystack.org/functions-connections-digest"],
                )
                self.assertFalse({"SSL_CERT_FILE", "NODE_EXTRA_CA_CERTS"} & set(env(container(app, "application"))))
                self.assertEqual(mounts(container(app, "application"))["connection-credentials"], {
                    "name": "connection-credentials", "mountPath": "/run/secrets/functions",
                    "subPath": "private", "readOnly": True,
                })
                self.assertNotIn("connection-credential-source", mounts(container(app, "application")))
                self.assertFalse({"connection-credentials", "connection-credential-source"}
                                 & set(mounts(container(app, "relay"))))
                staging, = init_containers(app)
                self.assertEqual(staging["name"], "stage-connection-credentials")
                self.assertTrue(mounts(staging)["connection-credential-source"]["readOnly"])
                projection = volumes(app)["connection-credential-source"]["projected"]
                self.assertEqual(projection["sources"], [
                    {"secret": {"name": "ledger-credentials", "items": [
                        {"key": "credentials.json", "path": "connection-ledger"},
                        {"key": "ledger-ca.pem", "path": "connection-ledger-ca.pem"},
                    ]}},
                    {"secret": {"name": "plain-credentials", "items": [
                        {"key": "credentials.json", "path": "connection-plain"},
                    ]}},
                ])
                relay_deployment = named(docs, "Deployment", ledger_relay)
                self.assertNotIn("volumes", pod_spec(relay_deployment))

    def test_postgres_dns_and_ipv6_preserve_original_server_name_and_relay_policy(self):
        pg_dns_host, tcp_dns_host = json.loads(
            run([YQ, "-o=json", ".breg.hostAliases[0].hostnames", str(FIXTURE)], check=True).stdout
        )
        dns_mappings = {
            "ledger": dict(self.MAPPINGS["ledger"], host=pg_dns_host, caBundleKey="db-ca.pem"),
            "unused-tcp": dict(self.MAPPINGS["unused-tcp"], host=tcp_dns_host),
        }
        docs = render_one_host(self.arguments(dns_mappings))
        _, config = self.addresses(docs)
        ledger_relay = self.relay_service_name(docs, "ledger")
        self.assertEqual(config["ledger.json"], {
            "kind": "postgres", "host": ledger_relay, "port": 15432,
            "database": "ledger", "serverName": pg_dns_host,
            "caBundleFile": "/run/secrets/functions/connection-ledger-ca.pem",
        })
        self.assertEqual(config["unused-tcp.json"], {
            "kind": "tcp", "host": self.relay_service_name(docs, "unused-tcp"), "port": 15432,
        })
        cluster, = relay_config(container(named(docs, "Deployment", ledger_relay), "relay"))["static_resources"]["clusters"]
        self.assertEqual(cluster["type"], "STRICT_DNS")
        self.assertEqual(relay_routes(relay_config(container(named(docs, "Deployment", ledger_relay), "relay"))), {
            (str(ipaddress.IPv4Address(0)), 15432): (pg_dns_host, self.MAPPINGS["ledger"]["port"]),
        })

        literals = json.loads(self.MANIFEST.with_name("connection-literals.json").read_text())
        ipv6_host = next(host for host in literals["allowed"] if ":" in host)
        ipv6_mappings = dict(self.MAPPINGS, ledger=dict(self.MAPPINGS["ledger"], host=ipv6_host))
        docs = render_one_host(self.arguments(ipv6_mappings))
        _, config = self.addresses(docs)
        ipv6_relay = self.relay_service_name(docs, "ledger")
        self.assertEqual(config["ledger.json"], {
            "kind": "postgres", "host": ipv6_relay, "port": 15432,
            "database": "ledger", "serverName": ipv6_host,
        })
        policy = named(docs, "NetworkPolicy", ipv6_relay)["spec"]
        self.assertEqual(policy["egress"], [{
            "to": [{"ipBlock": {"cidr": f"{ipv6_host}/128"}}],
            "ports": [{"protocol": "TCP", "port": self.MAPPINGS["ledger"]["port"]}],
        }])

    def test_ca_bundle_key_refusals_and_no_verification_bypass(self):
        migrated_manifest = self.manifest_with(self.migration_cases()["valid"][1]["connections"], keep_function_refs=True)
        for label, manifest in (("without-migrations", None), ("with-migrations", migrated_manifest)):
            with self.subTest(label=label, kind="tcp"):
                mappings = dict(self.MAPPINGS, **{"unused-tcp": dict(self.MAPPINGS["unused-tcp"], caBundleKey="canary-ca.pem")})
                result = (
                    self.helm_with_manifest(manifest, mappings)
                    if manifest is not None
                    else helm_template(self.arguments(mappings), values=(ONE_HOST,))
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("functions.connections.unused-tcp.caBundleKey: for postgres connections only.", result.stderr)
                self.assertNotIn("canary-ca.pem", result.stderr)

        malformed = [
            "", ".", "..", "../ca.pem", "sub/ca.pem", "secret:file/ca.pem",
            "ca pem", "a" * 254, 123, True,
        ]
        for value in malformed:
            with self.subTest(malformed=value):
                mappings = dict(self.MAPPINGS, ledger=dict(self.MAPPINGS["ledger"], caBundleKey=value))
                result = helm_template(self.arguments(mappings), values=(ONE_HOST,))
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("caBundleKey", result.stderr)

        result = helm_template(
            self.arguments(dict(self.MAPPINGS, ledger=dict(self.MAPPINGS["ledger"], caBundleKey="credentials.json"))),
            values=(ONE_HOST,),
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("functions.connections.ledger.caBundleKey", result.stderr)
        self.assertIn("credentials.json", result.stderr)

        no_secret = dict(self.MAPPINGS["ledger"], caBundleKey="ledger-ca.pem")
        no_secret.pop("secretName")
        result = helm_template(self.arguments(dict(self.MAPPINGS, ledger=no_secret)), values=(ONE_HOST,))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("functions.connections.ledger.secretName", result.stderr)

        for key in ("caBundleRef", "caBundleFile", "serverName", "insecure", "tlsVerify", "skipTlsVerify", "sslmode"):
            with self.subTest(unknown_key=key):
                mappings = dict(self.MAPPINGS, ledger=dict(self.MAPPINGS["ledger"], **{key: "synthetic-canary"}))
                result = helm_template(self.arguments(mappings), values=(ONE_HOST,))
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(key, result.stderr)

    PROVISION_NAME = "pilot-registry-stack-functions-provision-001"
    PRODUCTS = (FIXTURE, WORKFLOW, DOCUMENTS)
    INACTIVE = NO_SERVE + ["--set", "coordinator.serve=false,messaging.serve=false,documents.serve=false"]

    def operation_docs(self, args=None, values=(ONE_HOST,)):
        docs = render(provision_args() if args is None else args, FUNCTIONS_JOB, values=values)
        self.assert_invariants(docs, "provision")
        return docs

    def release(self, keys=(), extra=()):
        args = ["--set-json", f"functions={json.dumps(provision_values())}", *keys, *extra]
        result = helm_template(args, values=(ONE_HOST,))
        self.assertEqual(result.returncode, 0, result.stderr)
        docs = self.parse_manifests(result.stdout)
        INVARIANTS.resources(self, docs, "provided release")
        app = named(docs, "Deployment", "pilot-registry-stack-application")
        self.assert_credential_staging(app)
        if keys:
            operation_docs = [d for d in docs if d["metadata"]["name"] == self.PROVISION_NAME]
            self.assert_invariants(operation_docs, "provision alongside serving resources")
            self.assertCountEqual([d["kind"] for d in operation_docs], ["ConfigMap", "NetworkPolicy", "Job"])
        return docs, result.stdout

    def test_release_with_provided_connections_renders_no_job(self):
        docs, _ = self.release()
        self.assertEqual(of_kind(docs, "Job"), [])

    def test_release_references_no_administrator_secret(self):
        _, release = self.release()
        self.assertNotIn("functions-admin", release)
        self.assertNotIn("admin-database-url", release)

    def test_operation_keys_change_no_serving_resource(self):
        _, release = self.release()
        _, combined = self.release(PROVISION_KEYS)
        # Compare Helm's original bytes, preserving comments, order and whitespace.
        parts = combined.split("---\n")
        source = f"# Source: registry-stack/{FUNCTIONS_JOB}\n"
        self.assertEqual(sum(part.startswith(source) for part in parts), 3)
        self.assertEqual("---\n".join(part for part in parts if not part.startswith(source)), release)

    def test_provisioning_operation_renders_job_policy_and_manifest_only(self):
        docs = self.operation_docs()
        self.assertCountEqual([(d["kind"], d["metadata"]["name"]) for d in docs],
                              [(kind, self.PROVISION_NAME) for kind in ("Job", "NetworkPolicy", "ConfigMap")])
        config = named(docs, "ConfigMap", self.PROVISION_NAME)
        self.assertEqual(config["data"], {"manifest.json": provision_values()["manifest"]})
        job = named(docs, "Job", self.PROVISION_NAME)
        self.assertEqual(job["metadata"]["labels"]["registry.stack/operation"], "provision")
        self.assertEqual(pod_labels(job)["registrystack.org/database-client"], "true")
        self.assertEqual(job["spec"]["activeDeadlineSeconds"], 600)
        self.assertEqual(job["spec"]["ttlSecondsAfterFinished"], 86400)
        long_name = "p" * 53
        docs = self.operation_docs(provision_args() + ["--set-string", f"fullnameOverride={long_name}"])
        for doc in docs:
            name = doc["metadata"]["name"]
            self.assertLessEqual(len(name), 63)
            self.assertTrue(name.endswith("-functions-provision-001"))

    def test_provisioning_job_runs_the_hosted_entry_with_provided_names_in_order(self):
        tool, = containers(named(self.operation_docs(), "Job", self.PROVISION_NAME))
        self.assertEqual(tool["command"], ["/usr/local/bin/bregctl"])
        self.assertEqual(tool["args"], [
            "rstack-dev", "hosted-service-provision", "--manifest", "/run/provision/manifest.json",
            "--provided", "accounts", "--provided", "sales",
            "--admin-url-file", "/run/provision/secrets/admin-database-url",
            "--ca-file", "/run/provision/secrets/ca.pem",
            "--credential-directory", "/run/provision/secrets/credentials", "--format", "json",
        ])

    def assert_inputs(self, job, expected):
        stage, = init_containers(job)
        tool, = containers(job)
        for c in (stage, tool):
            self.assertFalse(c.get("env"))
            self.assertFalse(c.get("envFrom"))
        self.assertTrue(stage["image"].startswith("docker.io/library/busybox@sha256:"))
        self.assertIn("chmod 0400", stage["args"][0])
        self.assertFalse(writable(tool))
        self.assertEqual(set(mounts(tool)), writable(stage))
        paths = {mount["mountPath"] for mount in mounts(tool).values()}
        self.assertIn(paths, ({"/run/provision"}, {"/run/provision/manifest.json", "/run/provision/secrets"}))
        self.assertEqual(set(mounts(stage)), set(volumes(job)))
        inputs = []
        for name, volume in volumes(job).items():
            if name in writable(stage):
                self.assertEqual(volume["emptyDir"]["medium"], "Memory")
                continue
            self.assertTrue(mounts(stage)[name]["readOnly"])
            for source in volume.get("projected", {}).get("sources", [volume]):
                if "configMap" in source:
                    config = source["configMap"]
                    self.assertEqual(config["name"], self.PROVISION_NAME)
                    if "items" in config:
                        self.assertEqual([item["key"] for item in config["items"]], ["manifest.json"])
                    inputs.append((self.PROVISION_NAME, "manifest.json"))
                else:
                    secret = source["secret"]
                    self.assertTrue(secret["items"])
                    for item in secret["items"]:
                        inputs.append((secret.get("secretName", secret.get("name")), item["key"]))
        self.assertCountEqual(inputs, [(self.PROVISION_NAME, "manifest.json"), ("functions-admin", "admin-database-url"),
                                       *expected])

    def test_provisioning_job_mounts_only_the_admin_url_the_ca_and_provided_credentials(self):
        job = named(self.operation_docs(), "Job", self.PROVISION_NAME)
        self.assert_inputs(job, [("functions-provided", key)
                                 for key in ("connection-accounts", "connection-sales", "roots.pem")])

    def test_provisioning_job_policy_admits_only_dns_and_the_provided_server(self):
        literals = json.loads(self.MANIFEST.with_name("connection-literals.json").read_text())
        ipv6 = next(host for host in literals["allowed"] if ":" in host)
        ipv4 = self.MAPPINGS["ledger"]["host"]
        resolver = ["--set-string", "application.networkPolicy.dns.namespaceSelector.matchLabels.dns=namespace",
                    "--set-string", "application.networkPolicy.dns.podSelector.matchLabels.dns=resolver"]
        for host in ("database.example.test", ipv4, ipv6):
            with self.subTest(host=host):
                args = provision_args() + resolver + ["--set-string", f"functions.provided.host={host}"]
                policy = named(self.operation_docs(args), "NetworkPolicy", self.PROVISION_NAME)["spec"]
                selector = policy["podSelector"]["matchLabels"]
                self.assertEqual(selector["app.kubernetes.io/component"], "functions-operation")
                self.assertEqual(selector["registrystack.org/operation-id"], "provision-001")
                self.assertEqual(policy["ingress"], [])
                if host in (ipv4, ipv6):
                    self.assertEqual(policy["egress"], [{
                        "to": [{"ipBlock": {"cidr": host + ("/32" if host == ipv4 else "/128")}}],
                        "ports": [{"protocol": "TCP", "port": 5544}],
                    }])
                else:
                    docs, _ = self.release(extra=resolver)
                    relay = named(docs, "NetworkPolicy", self.relay_service_name(docs, "accounts"))
                    self.assertEqual(policy["egress"], relay["spec"]["egress"])
                    dns, server = policy["egress"]
                    self.assertEqual(rule_port_numbers(dns), {53})
                    self.assertEqual(server["ports"], [{"protocol": "TCP", "port": 5544}])

    def test_provisioning_job_without_provided_connections_only_reports(self):
        functions = provision_values(report_only=True)
        docs = self.operation_docs(["--set-json", f"functions={json.dumps(functions)}", *PROVISION_KEYS])
        job = named(docs, "Job", self.PROVISION_NAME)
        self.assert_inputs(job, [])
        tool, = containers(job)
        self.assertEqual(tool["args"], [
            "rstack-dev", "hosted-service-provision", "--manifest", "/run/provision/manifest.json",
            "--admin-url-file", "/run/provision/secrets/admin-database-url", "--format", "json",
        ])

    def test_provisioning_job_passes_store_and_stages_its_credential(self):
        args = ["--set-json", f"functions={json.dumps(with_store(provision_values()))}", *PROVISION_KEYS]
        job = named(self.operation_docs(args), "Job", self.PROVISION_NAME)
        tool, = containers(job)
        self.assertEqual(tool["args"], [
            "rstack-dev", "hosted-service-provision", "--manifest", "/run/provision/manifest.json",
            "--provided", "accounts", "--provided", "sales", "--store",
            "--admin-url-file", "/run/provision/secrets/admin-database-url",
            "--ca-file", "/run/provision/secrets/ca.pem",
            "--credential-directory", "/run/provision/secrets/credentials", "--format", "json",
        ])
        self.assert_inputs(job, [("functions-provided", key) for key in
                                 ("connection-accounts", "connection-sales", "service-store", "roots.pem")])
        stage, = init_containers(job)
        self.assertEqual(run_staging(stage["args"][0], [
            "manifest.json", "admin-database-url", "ca.pem", "connection-accounts", "connection-sales", "service-store",
        ]), ["private/manifest.json", "private/secrets/admin-database-url", "private/secrets/ca.pem",
             "private/secrets/credentials/connection-accounts", "private/secrets/credentials/connection-sales",
             "private/secrets/credentials/service-store"])

    def test_provisioning_job_with_a_store_and_no_provided_connection(self):
        functions = provision_values(report_only=True)
        functions["provided"] = dict(functions["provided"], secretName="functions-provided")
        args = ["--set-json", f"functions={json.dumps(with_store(functions))}", *PROVISION_KEYS]
        job = named(self.operation_docs(args), "Job", self.PROVISION_NAME)
        tool, = containers(job)
        self.assertEqual(tool["args"], [
            "rstack-dev", "hosted-service-provision", "--manifest", "/run/provision/manifest.json", "--store",
            "--admin-url-file", "/run/provision/secrets/admin-database-url",
            "--credential-directory", "/run/provision/secrets/credentials", "--format", "json",
        ])
        self.assert_inputs(job, [("functions-provided", "service-store")])
        stage, = init_containers(job)
        self.assertEqual(run_staging(stage["args"][0], ["manifest.json", "admin-database-url", "service-store"]),
                         ["private/manifest.json", "private/secrets/admin-database-url",
                          "private/secrets/credentials/service-store"])

    def test_provisioning_job_uses_the_first_enabled_product_image_and_tool(self):
        args = self.INACTIVE + provision_args()
        for product, digit in (("breg", "a"), ("casework", "e"), ("coordinator", "8"),
                               ("messaging", "4"), ("documents", "6")):
            with self.subTest(product=product):
                settings = {
                    "nodeSelector": {"pool": product}, "tolerations": [{"key": product}],
                    "affinity": {"podAffinity": {}},
                }
                if product in ("breg", "casework"):
                    settings["hostAliases"] = [{"ip": self.MAPPINGS["ledger"]["host"], "hostnames": [product]}]
                overrides = ["--set", f"{product}.image.pullPolicy=Always",
                             "--set-string", f"{product}.resources.requests.cpu=42m"]
                for key, value in settings.items():
                    overrides += ["--set-json", f"{product}.{key}={json.dumps(value)}"]
                docs = self.operation_docs(args + overrides, self.PRODUCTS)
                job = named(docs, "Job", self.PROVISION_NAME)
                for key, value in settings.items():
                    self.assertEqual(pod_spec(job)[key], value)
                tool, = containers(job)
                self.assertEqual(tool["imagePullPolicy"], "Always")
                self.assertEqual(tool["resources"]["requests"]["cpu"], "42m")
                self.assertEqual(tool["image"], f"ghcr.io/registrystack/{product}@sha256:{digit * 64}")
                self.assertEqual(tool["command"], [f"/usr/local/bin/{product}ctl"])
            args += ["--set", f"{product}.enabled=false"]

    def test_provisioning_operation_refusals(self):
        args = ["--set-json", f"functions={json.dumps(provision_values())}"]
        together = "functions.provided.operation: set name and adminSecretName together."
        for keys in (PROVISION_KEYS[:2], PROVISION_KEYS[2:]):
            with self.subTest(keys=keys):
                self.assert_refused(args + keys, together, values=(ONE_HOST,))
        with self.subTest(secret="provided"):
            self.assert_refused(
                provision_args() + ["--set-string", "functions.provided.secretName=functions-admin"],
                "functions.provided.operation.adminSecretName: use a Secret other than functions.provided.secretName. "
                "The function host mounts keys of that one.", values=(ONE_HOST,),
            )
        with self.subTest(secret="mapped"):
            self.assert_refused(
                provision_args() + ["--set-string", "functions.connections.ledger.secretName=functions-admin"],
                "functions.connections.ledger.secretName: this is the administrator Secret of the provisioning "
                "operation. Use another Secret.", values=(ONE_HOST,),
            )
        with self.subTest(product="none"):
            self.assert_refused(
                provision_args() + NO_SERVE + ["--set", "breg.enabled=false,casework.enabled=false"],
                "functions.provided.operation: the provisioning Job runs in a product image and no product "
                "is enabled. Apply the printed script instead.",
            )


class OneHostInputsTest(unittest.TestCase):
    def test_cluster_delivers_call_context_key_only_to_session(self):
        script = (CHART / "tests" / "cluster" / "run-one-host.sh").read_text()
        commands = script.replace("\\\n", "").splitlines()
        session = next(line for line in commands if "create secret generic session-runtime-inputs " in line)
        for name in ("registrar-client", "audit-key", "admin-client", "call-context.jwk"):
            self.assertIn(f'--from-file="$REFERENCE_CONFIG/session/secrets/{name}"', session)
        self.assertIn('--from-file=https-ca.pem="$REFERENCE_CONFIG/trust/https-ca.pem"', session)
        self.assertEqual(script.count("call-context.jwk"), 1)


class OneHostTest(ChartTest):
    """Session, its gateway and the page and function host on the chart."""

    SESSION = "pilot-registry-stack-session"
    APPLICATION = "pilot-registry-stack-application"
    PROXY = "pilot-registry-stack-function-egress"
    BREG = "pilot-registry-stack-breg"
    SVC = ".registry-pilot.svc.cluster.local"

    @classmethod
    def setUpClass(cls):
        cls.docs = render_one_host()

    def selector(self, component):
        return {"matchLabels": {
            "app.kubernetes.io/name": "registry-stack",
            "app.kubernetes.io/instance": RELEASE,
            "app.kubernetes.io/component": component,
        }}

    def test_page_only_host_refuses_a_function_upstream(self):
        manifest = json.dumps({"functions": []})
        self.assert_refused(
            ["--set-json", f"functions.manifest={json.dumps(manifest)}"],
            "needs declared functions", values=(ONE_HOST,),
        )

    def test_lint_passes(self):
        result = run([HELM, "lint", str(CHART), "--values", str(ONE_HOST)])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_shared_invariants(self):
        self.assert_invariants(self.docs, "one host")

    def test_resource_inventory(self):
        proxy = named(self.docs, "Deployment", self.PROXY)
        proxy_config = next(v["configMap"]["name"] for v in pod_spec(proxy)["volumes"] if v["name"] == "config")
        self.assertEqual(
            sorted((d["kind"], d["metadata"]["name"]) for d in self.docs),
            sorted(
                [(kind, self.SESSION) for kind in ("Deployment", "Service", "Ingress", "NetworkPolicy")]
                + [(kind, self.APPLICATION) for kind in ("Deployment", "Service", "NetworkPolicy")]
                + [(kind, self.PROXY) for kind in ("Deployment", "Service", "NetworkPolicy")]
                + [("ConfigMap", proxy_config)]
                + [(kind, self.BREG) for kind in ("Deployment", "Service", "NetworkPolicy")]
            ),
        )

    def test_egress_proxy_has_its_own_policy(self):
        name = self.PROXY
        proxy = named(self.docs, "Deployment", name)
        service = named(self.docs, "Service", name)["spec"]
        policy = named(self.docs, "NetworkPolicy", name)["spec"]
        self.assertEqual(service["selector"], pod_labels(proxy))
        self.assertEqual(policy["podSelector"]["matchLabels"], pod_labels(proxy))
        self.assertEqual(policy["policyTypes"], ["Ingress", "Egress"])
        self.assertEqual(policy["ingress"], [{
            "from": [{"podSelector": self.selector("application")}],
            "ports": [{"protocol": "TCP", "port": 3128}],
        }])
        dns, outbound = policy["egress"]
        self.assertEqual(rule_port_numbers(dns), {53})
        self.assertEqual(rule_port_numbers(outbound), {80, 443})
        block = outbound["to"][0]["ipBlock"]
        self.assertEqual(block["cidr"], "0.0.0.0/0")
        for cidr in ("10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "168.63.129.16/32",
                     "172.16.0.0/12", "192.168.0.0/16", "203.0.113.0/24"):
            self.assertIn(cidr, block["except"])
        self.assertEqual(env(container(named(self.docs, "Deployment", self.APPLICATION), "application"))[
            "REGISTRY_FUNCTIONS_EGRESS_PROXY"], f"http://{name}:3128")
        config_name = next(v["configMap"]["name"] for v in pod_spec(proxy)["volumes"] if v["name"] == "config")
        config = named(self.docs, "ConfigMap", config_name)
        self.assertTrue(config["immutable"])
        self.assertIn("acl cluster_dst dst 10.42.0.0/16 10.43.0.0/16 203.0.113.0/24", config["data"]["egress.conf"])
        self.assertIn("http_access deny cluster_dst", config["data"]["egress.conf"])
        self.assertNotIn("function_host", config["data"]["egress.conf"])
        proxy_container = container(proxy, "proxy")
        self.assertNotIn("REGISTRY_FUNCTIONS_PRIVATE_DESTINATION", env(proxy_container))
        self.assertEqual(proxy_container["image"], "ubuntu/squid@sha256:6a097f68bae708cedbabd6188d68c7e2e7a38cedd05a176e1cc0ba29e3bbe029")
        self.assertEqual(proxy_container["imagePullPolicy"], "IfNotPresent")

    def test_standalone_chart_copy_renders_the_proxy(self):
        with tempfile.TemporaryDirectory() as directory:
            chart = Path(directory) / "registry-stack"
            shutil.copytree(CHART, chart, symlinks=True)
            result = run([HELM, "template", RELEASE, str(chart), "--namespace", NAMESPACE,
                          "--values", str(chart / ONE_HOST.relative_to(CHART))])
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(f"name: {self.PROXY}", result.stdout)

    def test_chart_proxy_inputs_match_the_compose_sources(self):
        recipe = CHART.parents[1] / "examples" / "business-registration"
        for name in ("egress.conf", "egress.sh"):
            with self.subTest(name=name):
                packaged = CHART / "files" / name
                self.assertFalse(packaged.is_symlink())
                self.assertEqual(packaged.read_bytes(), (recipe / name).read_bytes())

    def test_proxy_image_can_use_a_digest_pinned_mirror(self):
        docs = render_one_host([
            "--set-string", "application.egressProxy.image.repository=registry.example:5000/mirror/squid",
            "--set-string", f"application.egressProxy.image.digest={DIGEST_A}",
            "--set-string", "application.egressProxy.image.pullPolicy=Always",
        ])
        proxy = container(named(docs, "Deployment", self.PROXY), "proxy")
        self.assertEqual(proxy["image"], f"registry.example:5000/mirror/squid@{DIGEST_A}")
        self.assertEqual(proxy["imagePullPolicy"], "Always")

    def test_proxy_takes_its_own_placement_and_resources(self):
        default = {"requests": {"cpu": "25m", "memory": "32Mi"}, "limits": {"cpu": "250m", "memory": "128Mi"}}
        proxy = named(self.docs, "Deployment", self.PROXY)
        self.assertEqual(container(proxy, "proxy")["resources"], default)
        self.assertFalse({"nodeSelector", "affinity", "tolerations"} & set(pod_spec(proxy)))

        # A restricted node pool: a label to select, a taint to tolerate and an affinity rule.
        pool = {
            "nodeSelector": {"pool": "restricted"},
            "tolerations": [{"key": "pool", "operator": "Equal", "value": "restricted", "effect": "NoSchedule"}],
            "affinity": {"nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": {"nodeSelectorTerms": [
                {"matchExpressions": [{"key": "zone", "operator": "In", "values": ["a"]}]}]}}},
        }
        resources = {"requests": {"cpu": "100m", "memory": "128Mi"}, "limits": {"cpu": "1", "memory": "512Mi"}}
        docs = render_one_host(
            ["--set-json", f"application.egressProxy.resources={json.dumps(resources)}"]
            + [arg for key, value in pool.items()
               for arg in ("--set-json", f"application.egressProxy.{key}={json.dumps(value)}")])
        placed = named(docs, "Deployment", self.PROXY)
        self.assertEqual({key: pod_spec(placed)[key] for key in pool}, pool)
        self.assertEqual(container(placed, "proxy")["resources"], resources)
        # Nothing else in the release changes.
        self.assertEqual([d for d in docs if d != placed], [d for d in self.docs if d != proxy])

        docs = render_one_host(["--set-json", f"application.relay.resources={json.dumps(resources)}"])
        self.assertEqual(container(named(docs, "Deployment", self.PROXY), "proxy")["resources"], default)
        self.assertEqual(container(named(docs, "Deployment", self.APPLICATION), "relay")["resources"], resources)

    def test_proxy_image_refuses_tags_and_unpinned_digests(self):
        for override in ("repository=registry.example/mirror/squid:latest", "digest=latest", "digest="):
            with self.subTest(override=override):
                self.assert_refused(
                    ["--set-string", f"application.egressProxy.image.{override}"],
                    "/application/egressProxy/image/",
                    values=(ONE_HOST,),
                )

    def test_proxy_staging_uses_the_configured_image_pull_secret(self):
        docs = render_one_host([
            "--set-string", "staging.image.repository=registry.example/private/staging",
            "--set-string", "global.imagePullSecrets[0].name=fixture-pull",
        ])
        proxy = named(docs, "Deployment", self.PROXY)
        staging, = init_containers(proxy)
        self.assertTrue(staging["image"].startswith("registry.example/private/staging@"))
        self.assertEqual(pod_spec(proxy).get("imagePullSecrets"), [{"name": "fixture-pull"}])

    def test_long_releases_have_distinct_resource_names_in_one_namespace(self):
        def identities(release):
            docs = render(values=(ONE_HOST,), release=release)
            proxy, = [d for d in of_kind(docs, "Deployment")
                      if pod_labels(d)["app.kubernetes.io/component"] == "function-egress"]
            application, = [d for d in of_kind(docs, "Deployment")
                            if pod_labels(d)["app.kubernetes.io/component"] == "application"]
            proxy_name = proxy["metadata"]["name"]
            self.assertLessEqual(len(proxy_name), 63)
            service = named(docs, "Service", proxy_name)
            policy = named(docs, "NetworkPolicy", proxy_name)
            config_name, = [v["configMap"]["name"] for v in pod_spec(proxy)["volumes"] if v["name"] == "config"]
            self.assertLessEqual(len(config_name), 63)
            config = named(docs, "ConfigMap", config_name)
            self.assertEqual(env(container(application, "application"))["REGISTRY_FUNCTIONS_EGRESS_PROXY"],
                             f"http://{proxy_name}:3128")
            return {(d["kind"], d["metadata"]["name"]) for d in (proxy, service, policy, config)}

        for position in (47, 48, 53):
            with self.subTest(position=position):
                prefix = "r" * (position - 1)
                suffix = "z" * (53 - position)
                self.assertEqual(identities(f"{prefix}a{suffix}") & identities(f"{prefix}b{suffix}"), set())

    def test_products_door_refuses_bracketed_ipv6(self):
        result = helm_template(
            ["--set-string", "application.productsDoorHost=[::1]"], values=(ONE_HOST,))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("use a name or an IPv4 address", result.stderr)

    def test_products_door_override_keeps_the_local_proxy_exemption(self):
        for host in ("session.example.test", "10.43.0.25"):
            with self.subTest(host=host):
                docs = render_one_host(["--set-string", f"application.productsDoorHost={host}"])
                app = named(docs, "Deployment", self.APPLICATION)
                self.assertEqual(env(container(app, "application"))["REGISTRY_FUNCTIONS_PRODUCTS_URL"], "127.0.0.1:8130")
                self.assertEqual(relay_routes(relay_config(container(app, "relay")))[("127.0.0.1", 8130)], (host, 8130))

    def test_function_egress_requires_cluster_ranges_and_dns(self):
        for args, remedy in (
            (["--set-json", "application.networkPolicy.clusterCidrs=[]"], "clusterCidrs"),
            (["--set", "application.networkPolicy.dns.enabled=false"], "dns.enabled=true"),
        ):
            with self.subTest(args=args):
                result = helm_template(args, values=(ONE_HOST,))
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(remedy, result.stderr)

    def test_components_are_off_by_default(self):
        docs = render(NO_SERVE + ["--set", "appKit.enabled=false"])
        self.assertEqual(docs, [])
        docs = render_one_host(["--set", "session.serve=false", "--set", "application.serve=false"])
        self.assertEqual({d["metadata"]["name"] for d in docs}, {self.BREG})

    def test_session_pod_runs_session_gateway_and_relay(self):
        session = named(self.docs, "Deployment", self.SESSION)
        self.assertEqual(session["spec"]["replicas"], 1)
        self.assertEqual(session["spec"]["strategy"], {"type": "Recreate"})
        envoy = "docker.io/envoyproxy/envoy@sha256:1fde8efee875e4e4f6a39a90fe49d9338e1caacce5762034ef9fb4bbb9ad6aed"
        image = "ghcr.io/registrystack/registry-session@sha256:" + "5" * 64
        self.assertEqual(
            {c["name"]: c["image"] for c in containers(session)},
            {"session": image, "gateway": envoy, "relay": envoy},
        )
        main = container(session, "session")
        self.assertEqual(main["args"], ["--runtime-config", "/etc/registry-session/runtime.yaml",
                                        "--posture", "production"])
        self.assertEqual(
            {k: v["mountPath"] for k, v in mounts(main).items()},
            {"runtime-private": "/etc/registry-session", "secret-private": "/run/session-secrets",
             "audit": "/var/lib/session"},
        )
        self.assertNotIn("ports", main)
        gateway = container(session, "gateway")
        self.assertEqual(gateway["command"], ["envoy", "--disable-hot-restart"])
        self.assertEqual(gateway["args"], ["-c", "/etc/registry-gateway/envoy.json"])
        self.assertEqual(
            {k: v["mountPath"] for k, v in mounts(gateway).items()},
            {"config-private": "/etc/registry-gateway", "tls-private": "/run/tls"},
        )
        self.assertNotIn("ports", gateway)
        self.assertEqual(claims(session), {"audit": "session-audit"})
        self.assertEqual(secret_names(session), {"session-runtime-inputs", "session-gateway-tls"})

    def test_database_client_label_marks_exactly_the_postgresql_workloads(self):
        label = "registrystack.org/database-client"
        clients = {self.BREG, self.SESSION}
        for deployment in of_kind(self.docs, "Deployment"):
            name = deployment["metadata"]["name"]
            self.assertEqual(pod_labels(deployment).get(label), "true" if name in clients else None, name)

    def test_session_database_egress_is_only_the_configured_dependency_egress(self):
        fixture = json.loads(run([YQ, "-o=json", ".", str(ONE_HOST)], check=True).stdout)
        [issuer] = fixture["session"]["networkPolicy"]["dependencyEgress"]
        [database] = fixture["breg"]["networkPolicy"]["dependencyEgress"]
        docs = render_one_host(["--set-json", f"session.networkPolicy.dependencyEgress={json.dumps([issuer, database])}"])
        session = named(docs, "Deployment", self.SESSION)
        self.assertEqual(session["spec"]["replicas"], 1)
        self.assertEqual(session["spec"]["strategy"], {"type": "Recreate"})
        self.assertFalse(of_kind(docs, "StatefulSet") or of_kind(docs, "PodDisruptionBudget"))
        before = named(self.docs, "NetworkPolicy", self.SESSION)["spec"]["egress"]
        after = named(docs, "NetworkPolicy", self.SESSION)["spec"]["egress"]
        self.assertEqual(before[-1], {**issuer, "to": [issuer["to"]]})
        self.assertNotIn(database["ports"][0]["port"], {port["port"] for rule in before for port in rule["ports"]})
        self.assertEqual(after, before + [{**database, "to": [database["to"]]}])

    def test_generated_files_are_checked_before_serving(self):
        session = named(self.docs, "Deployment", self.SESSION)
        inits = {c["name"]: c for c in init_containers(session)}
        self.assertEqual(list(inits), ["stage-runtime-inputs", "check-runtime", "verify-gateway"])
        image = "ghcr.io/registrystack/registry-session@sha256:" + "5" * 64
        runtime = ["--runtime-config", "/etc/registry-session/runtime.yaml"]
        self.assertEqual(inits["check-runtime"]["image"], image)
        self.assertEqual(inits["check-runtime"]["args"],
                         runtime + ["check", "--posture", "production", "--deny-warnings"])
        self.assertEqual(inits["verify-gateway"]["args"], runtime + [
            "gateway", "envoy", "--posture", "production",
            "--verify-assembled", "/etc/registry-gateway/envoy.json", "--functions-door-port", "8130"])
        for name in ("check-runtime", "verify-gateway"):
            self.assertEqual(writable(inits[name]), set(), name)
            self.assertNotIn("secret-private", mounts(inits[name]), name)
        staging = inits["stage-runtime-inputs"]["args"][0]
        for line in ("/work/runtime/private/runtime.yaml", "/work/gateway/private/envoy.json",
                     'target="/work/secrets/private/', 'target="/work/tls/private/'):
            self.assertIn(line, staging)

    def test_relay_maps_loopback_upstreams_to_services(self):
        session = named(self.docs, "Deployment", self.SESSION)
        relay = container(session, "relay")
        self.assertEqual(relay["command"], ["envoy", "--disable-hot-restart"])
        self.assertEqual(
            relay_routes(relay_config(relay)),
            {
                ("0.0.0.0", 8080): ("127.0.0.1", 8443),
                ("127.0.0.1", 8100): (self.BREG + self.SVC, 8080),
                ("127.0.0.1", 8200): (self.APPLICATION + self.SVC, 9200),
                ("127.0.0.1", 8300): (self.APPLICATION + self.SVC, 9300),
            },
        )
        self.assertEqual([(p["name"], p["containerPort"]) for p in relay["ports"]],
                         [("http", 8080), ("health", 8081)])

    def test_coordinator_route_uses_loopback_and_scoped_network_policy(self):
        # Helm replaces a list passed with --set, so supply the whole list.
        upstreams = [
            {"cluster": "registry", "listenPort": 8100, "target": "breg"},
            {"cluster": "pages", "listenPort": 8200, "target": "pages"},
            {"cluster": "functions", "listenPort": 8300, "target": "functions"},
            {"cluster": "workflows", "listenPort": 8510, "target": "coordinator"},
        ]
        args = [
            "--set", "coordinator.ingress.enabled=false",
            "--set-json", "session.upstreams=" + json.dumps(upstreams),
        ]
        values = (FIXTURE, WORKFLOW, ONE_HOST)
        docs = render(args, values=values)
        coordinator = "pilot-registry-stack-coordinator"
        session = named(docs, "Deployment", self.SESSION)
        routes = relay_routes(relay_config(container(session, "relay")))
        self.assertEqual(routes[("127.0.0.1", 8510)], (coordinator + self.SVC, 8108))
        self.assertNotIn(("0.0.0.0", 8510), routes)
        ingress = named(docs, "NetworkPolicy", coordinator)["spec"]["ingress"]
        self.assertIn({"podSelector": self.selector("session")}, ingress[0]["from"])
        self.assertEqual(rule_port_numbers(ingress[0]), {8108})
        egress = named(docs, "NetworkPolicy", self.SESSION)["spec"]["egress"]
        self.assertIn({
            "to": [{"podSelector": self.selector("coordinator")}],
            "ports": [{"protocol": "TCP", "port": 8108}],
        }, egress)
        refused = helm_template(args + ["--set", "coordinator.serve=false"], values=values)
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("targets coordinator, which this release does not serve", refused.stderr)

    def test_an_unrouted_coordinator_changes_only_the_policies_of_products_it_calls(self):
        # A project that serves Coordinator but routes no Session upstream to
        # it renders every other component exactly as a project without
        # Coordinator does: the route alone opens Session to Coordinator.
        # The products Coordinator calls admit it as a client whatever Session
        # routes, so exactly their NetworkPolicies differ.
        values = (FIXTURE, WORKFLOW, ONE_HOST)
        base = ["--set", "coordinator.ingress.enabled=false"]
        called = {("NetworkPolicy", f"pilot-registry-stack-{product}")
                  for product in ("breg", "casework", "messaging")}

        def others(args):
            result = helm_template(base + args, values=values)
            self.assertEqual(result.returncode, 0, result.stderr)
            documents = {}
            for text in result.stdout.split("\n---\n"):
                kind = re.search(r"^kind: (\S+)$", text, re.MULTILINE)
                name = re.search(r"^metadata:\n(?:  .*\n)*?  name: (\S+)$", text, re.MULTILINE)
                if kind is None or name is None or "coordinator" in name.group(1):
                    continue
                self.assertNotIn((kind.group(1), name.group(1)), documents)
                documents[(kind.group(1), name.group(1))] = text
            return documents

        unrouted = others([])
        absent = others(["--set", "coordinator.enabled=false", "--set", "coordinator.serve=false"])
        self.assertIn(("Deployment", self.SESSION), unrouted)
        self.assertEqual(sorted(unrouted), sorted(absent))
        changed = {key for key, text in unrouted.items() if text != absent[key]}
        self.assertEqual(changed, called)
        docs = render(base, values=values)

        def admitted(name):
            policy = named(docs, "NetworkPolicy", name)
            return [peer for rule in policy["spec"]["ingress"] for peer in rule.get("from", [])]

        for _, name in called:
            with self.subTest(policy=name):
                self.assertIn({"podSelector": self.selector("coordinator")}, admitted(name))
        self.assertNotIn({"podSelector": self.selector("session")},
                         admitted("pilot-registry-stack-coordinator"))

    def test_coordinator_gets_the_time_to_finish_its_calls(self):
        deployment = "pilot-registry-stack-coordinator"

        def period(*args):
            docs = render(args, values=(FIXTURE, WORKFLOW, ONE_HOST))
            workload = named(docs, "Deployment", deployment)
            return pod_spec(workload)["terminationGracePeriodSeconds"]

        self.assertEqual(period(), 31)
        self.assertEqual(period("--set", "coordinator.terminationGracePeriodSeconds=141"), 141)
        refused = helm_template(
            ["--set", "coordinator.terminationGracePeriodSeconds=24"],
            values=(FIXTURE, WORKFLOW, ONE_HOST))
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("terminationGracePeriodSeconds", refused.stderr)

    def test_coordinator_route_requires_both_network_policies(self):
        for component in ("session", "coordinator"):
            with self.subTest(component=component):
                result = helm_template([
                    "--set-json", 'session.upstreams=[{"cluster":"workflow","listenPort":8510,"target":"coordinator"}]',
                    "--set", "application.enabled=false",
                    "--set", "application.serve=false",
                    "--set", f"{component}.networkPolicy.enabled=false",
                ], values=(FIXTURE, WORKFLOW, ONE_HOST))
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(f"{component}.networkPolicy.enabled", result.stderr)

    def test_coordinator_initial_job_uses_guard_and_separate_migration_inputs(self):
        docs = render(
            ["--set", "coordinator.serve=false",
             *operation("coordinator", "review-apply-initial", "apply-initial",
                        "--set-string", "coordinator.operation.operatorReference=CHANGE-1")],
            "templates/coordinator-operation-job.yaml",
            values=(FIXTURE, WORKFLOW),
        )
        job = of_kind(docs, "Job")[0]
        self.assertEqual(container(job, "coordinatorctl")["args"][-4:],
                         ["apply", "--initial-only", "--operator-reference", "CHANGE-1"])
        self.assertNotIn("ttlSecondsAfterFinished", job["spec"])
        volumes = pod_spec(job)["volumes"]
        self.assertIn("coordinator-migration-inputs",
                      [v.get("secret", {}).get("secretName") for v in volumes])

    def test_session_health_reaches_only_the_health_routes(self):
        session = named(self.docs, "Deployment", self.SESSION)
        config = relay_config(container(session, "relay"))
        health = [listener for listener in config["static_resources"]["listeners"]
                  if listener["name"] == "health"][0]
        manager = health["filter_chains"][0]["filters"][0]["typed_config"]
        routes = manager["route_config"]["virtual_hosts"][0]["routes"]
        self.assertEqual([r["match"] for r in routes],
                         [{"path": "/readyz"}, {"path": "/healthz"}, {"prefix": "/"}])
        self.assertEqual(routes[0]["route"]["cluster"], "session_check")
        self.assertEqual(routes[2]["direct_response"], {"status": 404})
        check = [c for c in config["static_resources"]["clusters"] if c["name"] == "session_check"][0]
        address = check["load_assignment"]["endpoints"][0]["lb_endpoints"][0]["endpoint"]["address"]
        self.assertEqual(address["socket_address"], {"address": "127.0.0.1", "port_value": 8121})
        probe = container(session, "session")["readinessProbe"]["httpGet"]
        self.assertEqual((probe["path"], probe["port"]), ("/readyz", 8081))

    def test_session_service_and_ingress_expose_only_the_relay(self):
        service = named(self.docs, "Service", self.SESSION)
        self.assertEqual(service["spec"]["type"], "ClusterIP")
        self.assertEqual(service["spec"]["ports"],
                         [{"name": "http", "port": 8080, "targetPort": "http", "protocol": "TCP"},
                          {"name": "functions-door", "port": 8130, "targetPort": 8130, "protocol": "TCP"}])
        ingress = named(self.docs, "Ingress", self.SESSION)
        self.assertEqual(ingress["spec"]["tls"], [{"hosts": ["apply.registry.example"], "secretName": "apply-tls"}])

    def test_application_runs_the_checked_bundle_behind_its_relay(self):
        app = named(self.docs, "Deployment", self.APPLICATION)
        context = pod_spec(app)["securityContext"]
        self.assertEqual((context["runAsUser"], context["runAsGroup"]), (1000, 1000))
        host = container(app, "application")
        self.assertEqual(host["image"], "registry.example/business-registration-host@sha256:" + "6" * 64)
        fixture = json.loads(run([YQ, "-o=json", ".", str(ONE_HOST)], check=True).stdout)
        manifest = fixture["functions"]["manifest"].encode()
        self.assertEqual(env(host), {"REGISTRY_FUNCTIONS_BUNDLE": "/run/bundle",
                                     "REGISTRY_FUNCTIONS_BUNDLE_SHA256": "7" * 64,
                                     "REGISTRY_FUNCTIONS_MANIFEST_SHA256": hashlib.sha256(manifest).hexdigest(),
                                     "REGISTRY_FUNCTIONS_LISTEN": "127.0.0.1:8300",
                                     "REGISTRY_FUNCTIONS_PRODUCTS_URL": "127.0.0.1:8130",
                                     "REGISTRY_FUNCTIONS_EGRESS_PROXY": f"http://{self.PROXY}:3128",
                                     "REGISTRY_FUNCTIONS_PUBLIC_ORIGIN": "https://apply.registry.example"})
        self.assertEqual({k: v["mountPath"] for k, v in mounts(host).items()}, {"bundle": "/run/bundle"})
        self.assertTrue(mounts(host)["bundle"]["readOnly"])
        self.assertEqual(claims(app), {"bundle": "business-bundle"})
        self.assertEqual(init_containers(app), [])
        self.assertEqual(pod_labels(app).get("registrystack.org/database-client"), None)
        self.assertEqual(relay_routes(relay_config(container(app, "relay"))), {
            ("0.0.0.0", 9200): ("127.0.0.1", 8200),
            ("0.0.0.0", 9300): ("127.0.0.1", 8300),
            ("127.0.0.1", 8130): (self.SESSION + self.SVC, 8130),
        })
        probe = host["readinessProbe"]["httpGet"]
        self.assertEqual((probe["path"], probe["port"]), ("/", 9200))
        self.assertEqual(
            sorted(p["port"] for p in named(self.docs, "Service", self.APPLICATION)["spec"]["ports"]),
            [9200, 9300],
        )

    def test_network_policies_admit_only_the_one_host_paths(self):
        dns = {
            "to": [{
                "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
                "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}},
            }],
            "ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}],
        }
        session = named(self.docs, "NetworkPolicy", self.SESSION)["spec"]
        self.assertEqual(session["ingress"], [{
            "from": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "ingress-system"}}}],
            "ports": [{"protocol": "TCP", "port": 8080}],
        }, {
            "from": [{"podSelector": self.selector("application")}],
            "ports": [{"protocol": "TCP", "port": 8130}],
        }])
        self.assertEqual(session["egress"], [
            dns,
            {"to": [{"podSelector": self.selector("breg")}], "ports": [{"protocol": "TCP", "port": 8080}]},
            {"to": [{"podSelector": self.selector("application")}],
             "ports": [{"protocol": "TCP", "port": 9200}, {"protocol": "TCP", "port": 9300}]},
            {"to": [{"ipBlock": {"cidr": "203.0.113.10/32"}}], "ports": [{"protocol": "TCP", "port": 443}]},
        ])
        application = named(self.docs, "NetworkPolicy", self.APPLICATION)["spec"]
        self.assertEqual(application["ingress"], [
            {"from": [{"podSelector": self.selector("session")}], "ports": [{"protocol": "TCP", "port": 9200}]},
            {"from": [{"podSelector": self.selector("session")}], "ports": [{"protocol": "TCP", "port": 9300}]},
        ])
        self.assertEqual(application["egress"], [
            dns,
            {"to": [{"podSelector": self.selector("session")}], "ports": [{"protocol": "TCP", "port": 8130}]},
            {"to": [{"podSelector": self.selector("function-egress")}],
             "ports": [{"protocol": "TCP", "port": 3128}]},
        ])
        breg = named(self.docs, "NetworkPolicy", self.BREG)["spec"]
        self.assertEqual(breg["ingress"], [{
            "from": [{"podSelector": self.selector("session")}],
            "ports": [{"protocol": "TCP", "port": 8080}],
        }])

    def test_application_dns_policy_honors_the_configured_resolver_selectors(self):
        namespace_selector = {"matchLabels": {"dns": "namespace"}}
        pod_selector = {"matchLabels": {"dns": "resolver"}}
        docs = render_one_host([
            "--set-json", f"application.networkPolicy.dns.namespaceSelector={json.dumps(namespace_selector)}",
            "--set-json", f"application.networkPolicy.dns.podSelector={json.dumps(pod_selector)}",
        ])
        egress = named(docs, "NetworkPolicy", self.APPLICATION)["spec"]["egress"]
        dns_rules = [rule for rule in egress if 53 in rule_port_numbers(rule)]
        self.assertEqual(len(dns_rules), 1)
        rule, = dns_rules
        self.assertEqual(rule["ports"], [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}])
        peer, = rule["to"]
        self.assertEqual(set(peer), {"namespaceSelector", "podSelector"})
        for key, selector in (("namespaceSelector", namespace_selector), ("podSelector", pod_selector)):
            self.assertEqual(peer[key]["matchLabels"]["dns"], selector["matchLabels"]["dns"])

    def test_private_ca_reaches_session(self):
        docs = render_one_host(["--set-string", "session.caBundleKey=https-ca.pem"],
                               "templates/session-deployment.yaml")
        main = container(named(docs, "Deployment", self.SESSION), "session")
        self.assertEqual(env(main), {"SSL_CERT_FILE": "/run/session-secrets/https-ca.pem"})

    def test_gateway_without_tls_stages_no_tls(self):
        docs = render_one_host(["--set-string", "session.gateway.tls.secretName="],
                               "templates/session-deployment.yaml")
        session = named(docs, "Deployment", self.SESSION)
        self.assertNotIn("tls-private", volumes(session))
        self.assertEqual(secret_names(session), {"session-runtime-inputs"})
        self.assertNotIn("/work/tls", init_containers(session)[0]["args"][0])

    def test_page_only_recipe_renders_as_a_standalone_release(self):
        guide = (CHART.parents[1] / "README.md").read_text()
        section = guide.split("## Serve a signed-in page without service functions", 1)[1]
        example = section.split("## Serve a service project through Session", 1)[0].split("```json\n", 1)[1]
        values = json.loads(example.split("```", 1)[0]
                            .replace("<session digest>", "5" * 64)
                            .replace("<host digest>", "6" * 64)
                            .replace("<bundle digest>", "7" * 64))
        values["functions"] = {"manifest": json.dumps({"functions": []})}
        with tempfile_values(values) as path:
            docs = render(values=(path,))
        deployments = of_kind(docs, "Deployment")
        self.assertEqual({d["metadata"]["name"] for d in deployments}, {self.SESSION, self.APPLICATION})
        relay = container(named(docs, "Deployment", self.SESSION), "relay")
        routes = relay_routes(relay_config(relay))
        target = (self.APPLICATION + self.SVC, 9200)
        self.assertEqual(routes[("127.0.0.1", 8200)], target)
        self.assertEqual(routes[("127.0.0.1", 8201)], target)

    def test_page_only_application_does_not_require_a_functions_door(self):
        manifest = json.dumps({"functions": [], "declarationDigest": ServiceRuntimeTest.DECLARATION})
        upstreams = [
            {"cluster": "registry", "listenPort": 8100, "target": "breg"},
            {"cluster": "pages", "listenPort": 8200, "target": "pages"},
        ]
        docs = render_one_host([
            "--set-json", f"functions.manifest={json.dumps(manifest)}",
            "--set-json", f"session.upstreams={json.dumps(upstreams)}",
            "--set", "application.networkPolicy.dns.enabled=false",
        ])
        session = named(docs, "Deployment", self.SESSION)
        init = {c["name"]: c for c in init_containers(session)}
        self.assertNotIn("--functions-door-port", init["verify-gateway"]["args"])
        self.assertNotIn("/gateway/internalDoors/functions", init["stage-runtime-inputs"]["args"][0])
        self.assertEqual([port["name"] for port in named(docs, "Service", self.SESSION)["spec"]["ports"]], ["http"])
        application = named(docs, "Deployment", self.APPLICATION)
        self.assertNotIn("REGISTRY_FUNCTIONS_DECLARATION_SHA256", env(container(application, "application")))
        self.assertEqual(relay_routes(relay_config(container(application, "relay"))),
                         {("0.0.0.0", 9200): ("127.0.0.1", 8200)})
        service = named(docs, "Service", self.APPLICATION)
        self.assertEqual([port["name"] for port in service["spec"]["ports"]], ["pages"])
        policy = named(docs, "NetworkPolicy", self.APPLICATION)
        self.assertEqual(policy["spec"]["egress"], [])
        self.assertEqual([rule_port_numbers(rule) for rule in policy["spec"]["ingress"]], [{9200}])
        self.assertFalse(any(d.get("metadata", {}).get("labels", {}).get("app.kubernetes.io/component")
                             == "function-egress" for d in docs))
        session_ingress = named(docs, "NetworkPolicy", self.SESSION)["spec"]["ingress"]
        for rule in session_ingress:
            ports = rule_port_numbers(rule)
            self.assertIsNotNone(ports)
            self.assertNotIn(8130, ports)

    def test_upstreams_need_their_target_served(self):
        self.assert_refused(["--set", "breg.serve=false"], "session.upstreams", "breg",
                            values=(ONE_HOST,))
        self.assert_refused(["--set", "application.serve=false"], "session.upstreams", "pages",
                            values=(ONE_HOST,))

    def test_functions_door_port_cannot_be_reused_on_session_loopback(self):
        changes = [
            ("session.gateway.listenPort=8130", "session.gateway.listenPort"),
            ("session.checkPort=8130", "session.checkPort"),
            ("session.upstreams[0].listenPort=8130", "session.upstreams"),
        ]
        for change, location in changes:
            with self.subTest(change=change):
                # --set-json preserves all the fields of the upstream fixture.
                if change.startswith("session.upstreams"):
                    upstreams = [{"cluster": "registry", "listenPort": 8130, "target": "breg"}]
                    args = ["--set-json", "session.upstreams=" + json.dumps(upstreams)]
                else:
                    args = ["--set", change]
                result = helm_template(args, values=(ONE_HOST,))
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(location, result.stderr)
                self.assertIn("functions door port (8130)", result.stderr)

    def test_application_needs_session_served(self):
        self.assert_refused(["--set", "session.serve=false"],
                            "application", "Session", values=(ONE_HOST,))

    def test_schema_refuses_incomplete_one_host_values(self):
        for args, fragment in (
            (["--set-string", "session.image.digest="], "digest"),
            (["--set-string", "envoy.image.repository=envoyproxy/envoy:v1"], "repository"),
            (["--set-string", "session.runtimeConfig.configMapName="], "configMapName"),
            (["--set-string", "application.bundle.expectedDigest=sha256:" + "7" * 64], "expectedDigest"),
            (["--set", "session.enabled=false"], "enabled"),
            (["--set", "session.upstreams[0].target=evidence"], "target"),
            (["--set", "session.upstreams[0].listenPort=8121"], "reuses loopback port 8121"),
            (["--set", "session.upstreams[1].listenPort=8100"], "reuses loopback port 8100"),
            (["--set", "session.upstreams[0].listenPort=8080"], "listenPort"),
        ):
            with self.subTest(args=args):
                self.assert_refused(args, fragment, values=(ONE_HOST,))

    def test_cluster_run_probes_policy_from_an_unadmitted_pod(self):
        script = (CHART / "tests" / "cluster" / "run-one-host.sh").read_text()
        self.assertIn('reaches "$session_ip" 8130', script)
        self.assertIn('run session-door-probe', script)
        self.assertIn('sh -ec', script)
        self.assertIn('probe "$session_ip" 8130 8131\n', script)
        self.assertIn('for port in "$@"; do', script)
        self.assertNotIn("for port in 8121 8124", script)

    def test_cluster_run_proves_isolation_between_the_application_and_casework_doors(self):
        script = (CHART / "tests" / "cluster" / "run-one-host.sh").read_text()
        self.assertIn("--chart-functions-door --chart-review-door", script)
        self.assertIn("reviewDoor: {enabled: true}", script)
        self.assertIn('reaches "$session_ip" 8130', script)
        self.assertIn('if reaches "$session_ip" 8131', script)
        self.assertIn('casework_reaches "$session_ip" 8131 ||', script)
        self.assertIn('if casework_reaches "$session_ip" 8130', script)

    def test_cluster_run_proves_named_function_connections(self):
        cluster = CHART / "tests" / "cluster"
        script = (cluster / "run-one-host.sh").read_text()
        browser = (cluster / "browser.mjs").read_text()
        self.assertIn('node "$here/prepare-connections.mjs"', script)
        self.assertIn('create secret generic chart-connection', script)
        self.assertIn('ledger: {host: $postgres, port: 5432', script)
        self.assertIn('issuer: {host: $edge, port: 9443}', script)
        self.assertIn('if reaches "$postgres_ip" 5432', script)
        self.assertIn('/api/functions/register-business?connections-proof=1', browser)
        for result in ('postgresTls', 'wrongIdentityRefused', 'tcpTls'):
            self.assertIn(result + ': true', browser)

    def test_cluster_run_waits_for_coredns_and_reports_why_pods_did_not_start(self):
        script = (CHART / "tests" / "cluster" / "run-one-host.sh").read_text()
        created, rest = script.split("phase 'create the cluster on the issuer and database networks'", 1)[1].split(
            "phase 'generate the Helm service bundle'", 1
        )
        # The CoreDNS pod appears only after k3s deploys it; kubectl wait with a selector fails at once before then.
        self.assertIn("get pods -l k8s-app=kube-dns -o name", created)
        self.assertLess(created.index("-o name"), created.index("wait --for=condition=Ready pod -l k8s-app=kube-dns"))
        self.assertIn("refuse 'The cluster did not start CoreDNS.'", created)
        cleanup = script.split("cleanup() {", 1)[1].split("\n}", 1)[0]
        failure = cleanup.split("if ((status != 0))", 1)[1].split("fi\n", 1)[0]
        failure = "\n".join(line for line in failure.splitlines() if not line.lstrip().startswith("#"))
        self.assertIn("get events --all-namespaces", failure)
        self.assertIn(".state.waiting.reason", failure)
        # No logs, termination messages or Secret content, and waiting reasons without their messages.
        for leak in ("logs", "terminated", ".message", "secret"):
            self.assertNotIn(leak, failure)

    def test_cluster_run_provisions_journal_before_install(self):
        script = (CHART / "tests" / "cluster" / "run-one-host.sh").read_text()
        setup, install = script.split("phase 'install with the operator'", 1)
        functions = setup.split("functions: {", 1)[1].split("application: {", 1)[0]
        self.assertIn("journal: {provided: true}", functions)
        self.assertIn(
            'provided: {host: $postgres, secretName: "functions-provided", caBundleKey: "postgres-ca.pem"}',
            functions,
        )
        provision = setup[setup.index('"$artifacts/rstack" service provision'):]
        self.assertIn('--manifest "$helm_bundle/application/manifest.json"', provision)
        self.assertIn('--provided journal --print-sql --credential-directory "$scratch/credentials"', provision)
        self.assertIn('create secret generic functions-provided', provision)
        self.assertIn('--from-file="$scratch/credentials/"', provision)
        self.assertIn('--from-file=postgres-ca.pem="$REFERENCE_CONFIG/trust/postgres-ca.pem"', provision)
        self.assertIn('create secret generic functions-database-admin', provision)
        self.assertIn('--from-file="$secrets/admin-database-url"', provision)
        self.assertNotIn("--from-literal", provision)
        self.assertIn('provision_journal provision-001 created "$helm_bundle/values.json"', provision)
        self.assertIn('--values "$values"', provision)
        self.assertIn('functions.provided.operation.name="$operation"', provision)
        self.assertIn("functions.provided.operation.adminSecretName=functions-database-admin", provision)
        self.assertIn("--show-only " + FUNCTIONS_JOB, provision)
        self.assertLess(provision.index("apply -f"), provision.index("wait --for=condition=complete"))
        self.assertIn('logs "$job"', provision)
        self.assertIn('.status == "complete"', provision)
        for step in ("role.function", "database.create"):
            self.assertIn(f'.step == "{step}" and .outcome == $expected', provision)
        self.assertNotIn("functions.provided.operation.", install.split("phase ", 1)[0])

    def test_cluster_run_reads_back_the_migrated_journal_row(self):
        script = (CHART / "tests" / "cluster" / "run-one-host.sh").read_text()
        before, after = script.split('node "$here/browser.mjs"', 1)
        provision = before.split("phase 'provision the journal", 1)[1].split("phase ", 1)[0]
        suffix = hashlib.sha256(b"register-business/journal").hexdigest()[:16]
        self.assertIn(f"journal_database=db_register_business_journal_{suffix}", provision)
        self.assertIn(f"journal_role=rw_register_business_journal_{suffix}", provision)
        self.assertIn('--dbname "$journal_database"', after)
        self.assertIn("SELECT role_name, database_name, id FROM public.connection_proof", after)
        self.assertIn('[[ "$journal_row" == "$journal_role|$journal_database|"*', after)

    def test_cluster_run_retries_without_replacing_the_journal_row(self):
        script = (CHART / "tests" / "cluster" / "run-one-host.sh").read_text()
        journey = script.split('node "$here/browser.mjs"', 1)[1]
        self.assertIn('provision_journal provision-002 present "$helm_bundle/values.json"', journey)
        read, retry = journey.split('provision_journal provision-002', 1)
        self.assertIn('journal_row=$(read_journal_row)', read)
        self.assertIn('check_journal_row', retry.split("phase ", 1)[0])
        self.assertIn('read_journal_row | grep -Fx "$journal_row"', read)

    def test_cluster_run_requires_the_expected_journal_login_refusals(self):
        script = (CHART / "tests" / "cluster" / "run-one-host.sh").read_text()
        journey = script.split('provision_journal provision-002', 1)[1].split('provision_journal provision-004', 1)[0]
        self.assertIn("expect_journal_refusal() {", journey)
        helper = journey.split("expect_journal_refusal() {", 1)[1].split("\n}", 1)[0]
        self.assertIn('$scratch/credentials/connection-journal:/run/connection-journal:ro', helper)
        self.assertIn('readFileSync("/run/connection-journal"', helper)
        self.assertIn('readFileSync("/run/postgres-ca.pem"', helper)
        self.assertIn("rejectUnauthorized: true", helper)
        self.assertIn("await assert.rejects(client.connect(), { code })", helper)
        self.assertIn('>/dev/null 2>&1', helper)
        before, after = journey.split("provision_journal provision-003", 1)
        for database in ("business", "postgres", "chart_connection"):
            self.assertIn(f"expect_journal_refusal {database} 28000", before)
        self.assertIn('expect_journal_refusal "$journal_database" 28P01', after)

    def test_cluster_run_rotates_only_the_journal_then_proves_a_second_write(self):
        script = (CHART / "tests" / "cluster" / "run-one-host.sh").read_text()
        journey = script.split('provision_journal provision-002', 1)[1].split('provision_journal provision-004', 1)[0]
        steps = (
            '--provided journal --print-sql --credential-directory "$scratch/rotated"',
            'rotated_journal="$scratch/rotated/connection-journal"',
            'patch secret functions-provided --type=merge --patch-file=/dev/stdin',
            'check_serving_logs',
            'provision_journal provision-003 present "$helm_bundle/values.json"',
            'rollout restart "$application_deployment"',
            'rollout status "$application_deployment"',
            'expect_journal_refusal "$journal_database" 28P01',
            'registrar.app("/api/functions/register-business?connections-proof=1"',
            'assert.equal(response.status, 200)',
            'check_journal_row',
            'read_journal_row | grep -Fxv "$journal_row"',
            'check_serving_logs',
        )
        remaining = journey
        for step in steps:
            self.assertIn(step, remaining)
            remaining = remaining.split(step, 1)[1]
        self.assertIn('application_deployment="deployment/$release-registry-stack-application"', journey)
        self.assertIn('method: "POST"', journey)
        self.assertIn('"Idempotency-Key": randomUUID()', journey)
        self.assertIn('postgresTls: true, wrongIdentityRefused: true, tcpTls: true', journey)
        patch = journey.split("""jq -n --rawfile journal "$rotated_journal" '""", 1)[1].split("'", 1)[0]
        result = run(["jq", "-n", "--rawfile", "journal", "/dev/stdin", patch], input="fixture", check=True)
        self.assertEqual(json.loads(result.stdout), {"data": {"connection-journal": "Zml4dHVyZQ=="}})

    def test_cluster_run_maps_the_journal_back_to_its_own_database(self):
        script = (CHART / "tests" / "cluster" / "run-one-host.sh").read_text()
        self.assertIn('provision_journal provision-004 retained -', script)
        mapping, after = script.split('provision_journal provision-004 retained -', 1)
        self.assertIn('provision_journal provision-002', mapping)
        self.assertIn('check_journal_row', after.split("phase ", 1)[0])
        transform = mapping.split("""jq --arg database "$journal_database" '""", 1)[1].split("'", 1)[0]
        functions = provision_values(report_only=True)
        manifest = json.loads(functions["manifest"])
        manifest["connections"]["journal"] = {"kind": "postgres"}
        functions["manifest"] = json.dumps(manifest)
        functions["connections"]["journal"] = {"provided": True}
        functions["provided"].update(secretName="functions-provided", caBundleKey="roots.pem")
        mapped = run(["jq", "--arg", "database", "db_example", transform],
                     input=json.dumps({"functions": functions}), check=True)
        journal = json.loads(mapped.stdout)["functions"]["connections"]["journal"]
        self.assertEqual(journal["database"], "db_example")
        for key in ("host", "port", "caBundleKey"):
            self.assertEqual(journal[key], functions["provided"][key])
        self.assertNotIn("provided", journal)
        job = run([HELM, "template", "operation", str(CHART), "--values", str(ONE_HOST),
                   "--values", "-", *PROVISION_KEYS, "--show-only", FUNCTIONS_JOB],
                  input=mapped.stdout, check=True)
        self.assertNotIn("--provided", job.stdout)
        self.assertNotIn("--credential-directory", job.stdout)

    def test_cluster_journal_report_requires_present_objects_or_named_retention(self):
        script = (CHART / "tests" / "cluster" / "run-one-host.sh").read_text()
        self.assertIn("check_journal_report() {", script)
        helper = script.split("check_journal_report() {", 1)[1].split("\n}", 1)[0]
        identity = dict(connection="journal", database="db_example", role="rw_example")
        statements = [dict(step=step, outcome="present") for step in ("role.function", "database.create")]
        retry = dict(status="complete", databases=[dict(identity, statements=statements)])
        code = "platform.provision.database-retained"
        retained = dict(status="complete", databases=[], retained=[identity],
                        diagnostics=[dict(code=code, severity="warning")])
        warning = f'warning: connection journal is no longer provided. Its database "db_example" is kept. ({code})\n'

        def check(outcome, report, expected, prefix=""):
            result = run(["bash", "-euo", "pipefail", "-c",
                          'journal_database=db_example\njournal_role=rw_example\n' + helper,
                          "check", outcome, "/dev/stdin"], input=prefix + json.dumps(report, indent=2))
            self.assertEqual(result.returncode == 0, expected)
            self.assertFalse(bool(result.stdout or result.stderr))

        check("present", retry, True)
        for statement in statements:
            statement["outcome"] = "created"
            check("present", retry, False)
            statement["outcome"] = "present"
        check("retained", retained, True, warning)
        check("retained", retained, False)
        check("retained", dict(retained, retained=[]), False, warning)
        check("retained", dict(retained, diagnostics=[]), False, warning)

    def test_cluster_connection_logs_are_checked_without_disclosing_values(self):
        script = (CHART / "tests" / "cluster" / "run-one-host.sh").read_text()
        self.assertIn("check_connection_log() {", script)
        helper = script.split("check_connection_log() {", 1)[1].split("\n}", 1)[0]
        self.assertIn('logs "$job" --all-containers', script)
        self.assertIn('app.kubernetes.io/component in (application,connection)', script)
        self.assertIn('--tail=-1', script)
        cleanup = script.split('cleanup() {', 1)[1].split('\n}', 1)[0]
        self.assertNotIn('kubectl -n "$namespace" logs', cleanup)
        self.assertNotIn('describe pods', cleanup)
        with tempfile.TemporaryDirectory() as directory:
            scratch = Path(directory)
            (scratch / "credentials").mkdir()
            admin = "postgresql://test:admin-marker@example.invalid/test"
            (scratch / "admin-database-url").write_text(admin)
            (scratch / "connection-credentials.json").write_text(json.dumps({"password": "mapped-marker@:/%"}))
            (scratch / "credentials/connection-journal").write_text(json.dumps({"password": "journal-marker"}))
            setup = 'scratch=$2\nsecrets=$2\n'

            def check_logs(values):
                for index, value in enumerate(values):
                    with self.subTest(case=index):
                        result = run(["bash", "-euo", "pipefail", "-c", setup + helper, "check", "/dev/null", directory],
                                     input="first line\n" + value + "\nlast line\n")
                        self.assertEqual(result.returncode == 0, index == 0)
                        self.assertFalse(bool(result.stdout or result.stderr))

            markers = ("", admin, "admin-marker", "mapped-marker@:/%", "mapped-marker%40%3A%2F%25", "journal-marker")
            check_logs(markers)
            (scratch / "rotated").mkdir()
            (scratch / "rotated/connection-journal").write_text(json.dumps({"password": "rotated-marker"}))
            setup += 'rotated_journal=$2/rotated/connection-journal\n'
            check_logs((*markers, "rotated-marker"))

    def test_cluster_run_checks_the_application_pod_connection_files(self):
        script = (CHART / "tests" / "cluster" / "run-one-host.sh").read_text()
        serving = script.split("phase 'status, stop and reopen with the operator'", 1)[1]
        self.assertIn('app.kubernetes.io/component=application', serving)
        self.assertIn('.spec | tostring | contains("functions-database-admin") | not', serving)
        self.assertIn('exec "$application_pod" -c application', serving)
        self.assertIn('readdirSync("/run/secrets/functions").sort()', serving)
        for name in ("journal", "ledger"):
            self.assertIn(f'"connection-{name}", "connection-{name}-ca.pem"', serving)

    def test_cluster_connection_proof_uses_one_argument_postgres_and_tcp_only_ca(self):
        cluster = CHART / "tests" / "cluster"
        proof = (cluster / "connection-proof.ts").read_text()
        prepare = (cluster / "prepare-connections.mjs").read_text()
        browser = (cluster / "browser.mjs").read_text()
        proof_code = "\n".join(line for line in proof.splitlines() if not line.lstrip().startswith("//"))
        prepare_code = "\n".join(line for line in prepare.splitlines() if not line.lstrip().startswith("//"))

        for result in ("postgresTls", "wrongIdentityRefused", "tcpTls"):
            self.assertTrue(
                f"{result}: true" in browser,
                f"browser.mjs must assert {result}: true.",
            )
            self.assertTrue(
                result in proof_code,
                f"connection-proof.ts must report {result}.",
            )

        self.assertTrue(
            bool(re.search(
                r"import\s+type\s*\{[^}]*\bPostgresConnection\b[^}]*\}\s*from\s*['\"]@registrystack/client/functions['\"]",
                proof_code,
            )) and bool(re.search(
                r"import\s+type\s*\{[^}]*\bTcpConnection\b[^}]*\}\s*from\s*['\"]@registrystack/client/functions['\"]",
                proof_code,
            )),
            "connection-proof.ts must import PostgresConnection and TcpConnection from @registrystack/client/functions.",
        )
        self.assertTrue(
            bool(re.search(r"\bpostgres\(\s*ledger\s*\)", proof_code)),
            "connection-proof.ts must call one-argument postgres(ledger) with the supplied connection.",
        )
        self.assertFalse(
            bool(re.search(r"\bpostgres\([^)]*,", proof_code)),
            "connection-proof.ts must not pass a second options argument to postgres().",
        )
        self.assertFalse(
            "new URL(ledger)" in proof_code,
            "connection-proof.ts must not parse ledger as a URL string.",
        )
        self.assertTrue(
            "ledger.host === issuer.host" in proof_code or "issuer.host === ledger.host" in proof_code,
            "connection-proof.ts must verify ledger and issuer use separate endpoints.",
        )
        self.assertTrue(
            all(token in proof_code for token in ("pg_stat_ssl", "current_user", "current_database()", ".end(")),
            "connection-proof.ts must verify encrypted session identity and tear down the client.",
        )
        self.assertTrue(
            bool(re.search(
                r"import\s*\{[^}]*\bcheckServerIdentity\b[^}]*\}\s*from\s*['\"]node:tls['\"]",
                proof_code,
            )),
            "connection-proof.ts must import checkServerIdentity from node:tls for the wrong-name probe.",
        )
        self.assertTrue(
            bool(re.search(r"\bcheckServerIdentity\(\s*['\"][^'\"]+\.example\.test['\"]", proof_code)),
            "connection-proof.ts must probe a nonmatching reserved example hostname via checkServerIdentity.",
        )
        self.assertTrue(
            "...ledger.ssl" in proof_code and "ERR_TLS_CERT_ALTNAME_INVALID" in proof_code,
            "connection-proof.ts must keep ledger.ssl verification on the wrong-name probe and check ERR_TLS_CERT_ALTNAME_INVALID.",
        )
        self.assertFalse(
            bool(re.search(r"rejectUnauthorized\s*:\s*false", proof_code)),
            "connection-proof.ts must not disable TLS certificate verification.",
        )
        self.assertFalse(
            "upstreamCa" in prepare_code or "upstreamCa" in proof_code,
            "Cluster connection proof must not embed a shared upstreamCa.",
        )
        self.assertTrue(
            "const tcpIssuerCa = " in prepare_code,
            "prepare-connections.mjs must name the staged CA explicitly for the TCP issuer probe.",
        )
        self.assertEqual(
            proof_code.count("tcpIssuerCa"),
            1,
            "connection-proof.ts must reference tcpIssuerCa only in the TCP issuer probe.",
        )
        tcp_connect = re.search(r"\bconnect\(\{[^}]*\}\)", proof_code, re.S)
        self.assertIsNotNone(tcp_connect, "connection-proof.ts must open the issuer TLS socket with connect().")
        tcp_block = tcp_connect.group(0)
        self.assertTrue(
            bool(re.search(r"\bca\s*:\s*tcpIssuerCa\b", tcp_block))
            and bool(re.search(r"\brejectUnauthorized\s*:\s*true\b", tcp_block))
            and "issuer.host" in tcp_block,
            "connection-proof.ts must pass tcpIssuerCa only to the TCP issuer connect() call with rejectUnauthorized: true.",
        )

    def test_cluster_run_wires_postgres_connection_ca_san_and_driver(self):
        script = (CHART / "tests" / "cluster" / "run-one-host.sh").read_text()
        script_code = "\n".join(line for line in script.splitlines() if not line.lstrip().startswith("#"))

        with self.subTest("ledger caBundleKey and matching secret key"):
            ledger_match = re.search(
                r'\bledger:\s*\{[^}]*\bcaBundleKey:\s*"([^"]+)"',
                script_code,
            )
            self.assertIsNotNone(
                ledger_match,
                "run-one-host.sh must set functions.connections.ledger.caBundleKey.",
            )
            ca_key = ledger_match.group(1)
            self.assertNotEqual(
                ca_key,
                "credentials.json",
                "functions.connections.ledger.caBundleKey must not reuse credentials.json.",
            )
            secret_match = re.search(
                r"create secret generic chart-connection(?:[^\n]*\\\n)*[^\n]*",
                script_code,
            )
            self.assertIsNotNone(
                secret_match,
                "run-one-host.sh must create secret chart-connection.",
            )
            self.assertTrue(
                f"--from-file={ca_key}=" in secret_match.group(0),
                f"chart-connection secret must provide --from-file={ca_key}= matching ledger.caBundleKey.",
            )

        with self.subTest("postgres cert IP SAN alongside DNS:postgres"):
            self.assertTrue(
                bool(re.search(r"(?:DNS:postgres[^\n]*IP:|IP:[^\n]*DNS:postgres)", script_code)),
                "run-one-host.sh must include the mapped IP SAN alongside DNS:postgres on the PostgreSQL certificate.",
            )

        with self.subTest("postgres@3.4.9 driver pin"):
            self.assertTrue(
                "postgres@3.4.9" in script_code and "postgres@3.4.8" not in script_code,
                "run-one-host.sh must pin postgres@3.4.9 rather than postgres@3.4.8.",
            )

    def test_cluster_run_drives_current_source_context_through_the_review_service(self):
        cluster = CHART / "tests" / "cluster"
        script = (cluster / "run-one-host.sh").read_text()
        self.assertIn('node "$here/prepare-review.mjs"', script)
        self.assertIn('caseworkctl" provider pair', script)
        self.assertIn('"$release-registry-stack-session:8131"', script)
        self.assertIn('record.action === "source-swap"', script)
        self.assertIn('unauthenticatedRead: 403', script)
        self.assertIn('review.body.context.projection.display', (cluster / "browser.mjs").read_text())

    def test_cluster_issuer_generation_uses_the_artifact_casework_cli(self):
        script = (CHART / "tests" / "cluster" / "run-one-host.sh").read_text()
        before_generation, generation = script.split('"$artifacts/rstack" identity generate thunderid', 1)
        self.assertIn('--casework-project "$REFERENCE_CONFIG/casework/project"', generation)
        self.assertIn('export RSTACK_CASEWORKCTL_BIN="$artifacts/caseworkctl"\n', before_generation)

    def test_cluster_run_merges_the_issuer_deployment_with_the_recipe_step(self):
        """The cluster run writes ThunderID's deployment file as the Compose recipe does."""
        script = (CHART / "tests" / "cluster" / "run-one-host.sh").read_text()
        self.assertIn('node "$recipe/merge-thunderid-deployment.mjs" "$yaml" '
                      '"$REFERENCE_CONFIG/thunderid/bootstrap.yaml" \\\n'
                      '  "$generated/deployment.yaml" "$REFERENCE_CONFIG/thunderid/deployment.yaml"\n',
                      script)
        self.assertNotIn("...base.server", script)

    def test_cluster_run_reaches_the_session_store_through_existing_inputs(self):
        """Session reaches the Compose database as Casework does, from its one runtime secret."""
        script = (CHART / "tests" / "cluster" / "run-one-host.sh").read_text()
        session = script.split("    session: {\n", 1)[1].split("    functions: {\n", 1)[0]
        self.assertIn('hostAliases: [issuer, {ip: $postgres, hostnames: ["postgres"]}],', session)
        self.assertIn("networkPolicy: {dependencyEgress: [egress($postgres; 5432), egress($edge; 9443)]}", session)
        self.assertNotIn("migrationSecrets", session)
        secret = script.split("create secret generic session-runtime-inputs \\\n", 1)[1].split("\nkubectl ", 1)[0]
        for name in ("migration-database-url", "runtime-database-url", "database-ca", "sealing-key"):
            self.assertIn(f'--from-file="$REFERENCE_CONFIG/session/secrets/{name}"', secret)
        self.assertEqual(script.count("create secret generic session-"), 2)


# Session's check listeners: cookie, machine, pass and review. Each binds
# loopback in the Session Pod and answers only the gateway beside it.
CHECK_PORTS = frozenset({8121, 8123, 8124, 8125})
# The gateway's internal door for the function host, a port of the Session Pod.
FUNCTIONS_DOOR = 8130
LOOPBACK = frozenset({"127.0.0.1", "::1", "localhost"})


def all_containers(workload):
    return containers(workload) + init_containers(workload)


def container_ports(workload):
    """Every declared container port of a workload as (name, number)."""
    return [(p.get("name"), p["containerPort"])
            for c in all_containers(workload) for p in c.get("ports", [])]


def service_target_ports(service, docs):
    """The Pod port numbers one Service port list can reach, by service port."""
    named_ports = {}
    for workload in workloads(docs):
        for name, number in container_ports(workload):
            if name:
                named_ports.setdefault(name, set()).add(number)
    result = {}
    for port in service["spec"]["ports"]:
        target = port.get("targetPort", port["port"])
        result[port["port"]] = named_ports.get(target, set()) if isinstance(target, str) else {target}
    return result


def selector_admits(selector, labels):
    """Whether a label selector can select an object with these labels."""
    if selector.get("matchExpressions"):
        return True
    return all(labels.get(k) == v for k, v in selector.get("matchLabels", {}).items())


def peer_may_select(peer, labels, namespace=NAMESPACE):
    """Whether a NetworkPolicy peer can select a Pod of the release namespace."""
    if "ipBlock" in peer:
        return False
    if "namespaceSelector" in peer and not selector_admits(
            peer["namespaceSelector"], {"kubernetes.io/metadata.name": namespace}):
        return False
    return "podSelector" not in peer or selector_admits(peer["podSelector"], labels)


def rule_peers(rule, direction):
    return rule.get("from" if direction == "ingress" else "to") or []


def rule_may_admit(rule, labels, direction="ingress"):
    peers = rule_peers(rule, direction)
    return not peers or any(peer_may_select(peer, labels) for peer in peers)


def rule_port_numbers(rule):
    """The ports a rule names, or None when it admits every port."""
    ports = rule.get("ports") or []
    if not ports:
        return None
    numbers = set()
    for entry in ports:
        port = entry.get("port")
        if port is None or isinstance(port, str):
            return None
        numbers.update(range(port, entry.get("endPort", port) + 1))
    return numbers


def relay_configs(docs):
    """Each inline Envoy configuration in a rendered Deployment."""
    for workload in of_kind(docs, "Deployment"):
        for c in all_containers(workload):
            if "--config-yaml" in c.get("args", []):
                yield f"{workload['metadata']['name']}/{c['name']}", relay_config(c)


def cluster_addresses(config):
    result = {}
    for cluster in config["static_resources"].get("clusters", []):
        for group in cluster.get("load_assignment", {}).get("endpoints", []):
            for endpoint in group.get("lb_endpoints", []):
                address = endpoint["endpoint"]["address"]["socket_address"]
                result.setdefault(cluster["name"], []).append(
                    (address["address"], address["port_value"]))
    return result


def listener_targets(listener):
    """Each (route match or None, cluster name) a listener forwards to."""
    for chain in listener.get("filter_chains", []):
        for f in chain.get("filters", []):
            typed = f.get("typed_config", {})
            if "cluster" in typed:
                yield None, typed["cluster"]
            for host in typed.get("route_config", {}).get("virtual_hosts", []):
                for route in host.get("routes", []):
                    cluster = route.get("route", {}).get("cluster")
                    if cluster:
                        yield route.get("match"), cluster


class OneHostDoorTest(ChartTest):
    """Session's check listeners stay private, and the function host reaches
    products only through the gateway's internal door on the Session Pod."""

    SESSION = OneHostTest.SESSION
    APPLICATION = OneHostTest.APPLICATION
    BREG = OneHostTest.BREG
    SVC = OneHostTest.SVC
    HEALTH_ROUTES = ({"path": "/readyz"}, {"path": "/healthz"})

    @classmethod
    def setUpClass(cls):
        cls.docs = render_one_host()
        cls.renders = {
            "one host": cls.docs,
            "one host with Casework review door": render(("--set", "session.reviewDoor.enabled=true"), values=(FIXTURE, ONE_HOST)),
            "complete": render(),
            "workflow": render(values=(FIXTURE, WORKFLOW)),
        }

    def labels(self, name):
        return pod_labels(named(self.docs, "Deployment", name))

    def policy(self, name):
        return named(self.docs, "NetworkPolicy", name)["spec"]

    def is_application_peer(self, peer):
        """A peer that selects exactly the application Pods of this release."""
        if set(peer) != {"podSelector"}:
            return False
        labels = peer["podSelector"].get("matchLabels", {})
        return (not peer["podSelector"].get("matchExpressions")
                and labels.get("app.kubernetes.io/component") == "application"
                and labels.get("app.kubernetes.io/instance") == RELEASE)

    def is_session_peer(self, peer):
        if set(peer) != {"podSelector"}:
            return False
        labels = peer["podSelector"].get("matchLabels", {})
        return (labels.get("app.kubernetes.io/component") == "session"
                and labels.get("app.kubernetes.io/instance") == RELEASE)

    # C1: the check listeners are reachable only on the Session Pod's loopback.

    def test_check_ports_are_no_service_port(self):
        for label, docs in self.renders.items():
            for service in of_kind(docs, "Service"):
                for port, targets in service_target_ports(service, docs).items():
                    with self.subTest(render=label, service=service["metadata"]["name"], port=port):
                        self.assertNotIn(port, CHECK_PORTS)
                        self.assertEqual(targets & CHECK_PORTS, set())

    def test_check_ports_are_no_container_port(self):
        for label, docs in self.renders.items():
            for workload in workloads(docs):
                with self.subTest(render=label, workload=workload["metadata"]["name"]):
                    self.assertEqual({n for _, n in container_ports(workload)} & CHECK_PORTS, set())

    def test_no_network_policy_admits_a_check_port(self):
        for label, docs in self.renders.items():
            for policy in of_kind(docs, "NetworkPolicy"):
                for rule in policy["spec"].get("ingress", []):
                    with self.subTest(render=label, policy=policy["metadata"]["name"], rule=rule):
                        self.assertEqual((rule_port_numbers(rule) or set()) & CHECK_PORTS, set())

    def test_no_relay_carries_a_pod_address_to_a_check_listener(self):
        """Only the health listener's /readyz and /healthz reach a check port."""
        for label, docs in self.renders.items():
            for where, config in relay_configs(docs):
                clusters = cluster_addresses(config)
                for listener in config["static_resources"].get("listeners", []):
                    address = listener["address"]["socket_address"]
                    if address["address"] in LOOPBACK:
                        continue
                    with self.subTest(render=label, relay=where, listener=listener.get("name")):
                        self.assertNotIn(address["port_value"], CHECK_PORTS)
                        for match, cluster in listener_targets(listener):
                            if listener.get("name") == "health" and match in self.HEALTH_ROUTES:
                                continue
                            for host, port in clusters.get(cluster, []):
                                self.assertFalse(
                                    host in LOOPBACK and port in CHECK_PORTS,
                                    f"{match} routes to check listener {host}:{port}")

    # C2: the functions door admits only the application Pod, which reaches
    # nothing else.

    def test_functions_door_requires_session_network_policy(self):
        self.assert_refused(
            ("--set", "session.networkPolicy.enabled=false"),
            "session.networkPolicy.enabled", values=(ONE_HOST,))

    def test_functions_door_requires_the_application_network_policy(self):
        self.assert_refused(("--set", "application.networkPolicy.enabled=false"),
                            "application.networkPolicy.enabled", values=(ONE_HOST,))

    def test_session_service_carries_the_functions_door(self):
        service = named(self.docs, "Service", self.SESSION)
        door = [port for port, targets in service_target_ports(service, self.docs).items()
                if FUNCTIONS_DOOR in targets]
        self.assertEqual(len(door), 1, f"no Session Service port reaches {FUNCTIONS_DOOR}")
        ingress = named(self.docs, "Ingress", self.SESSION)
        names = {p["name"] for p in service["spec"]["ports"] if p["port"] in door}
        for backend in find_keys(ingress, "service"):
            port = backend.get("port", {})
            self.assertNotIn(port.get("number"), door)
            self.assertNotIn(port.get("name"), names)

    def test_session_policy_admits_the_functions_door_only_from_the_application(self):
        rules = [rule for rule in self.policy(self.SESSION)["ingress"]
                 if (ports := rule_port_numbers(rule)) is None or FUNCTIONS_DOOR in ports]
        self.assertTrue(rules, f"no Session ingress rule admits port {FUNCTIONS_DOOR}")
        for rule in rules:
            with self.subTest(rule=rule):
                self.assertEqual(rule_port_numbers(rule), {FUNCTIONS_DOOR})
                self.assertTrue(rule_peers(rule, "ingress"))
                for peer in rule_peers(rule, "ingress"):
                    self.assertTrue(self.is_application_peer(peer), peer)

    def test_session_policy_admits_the_application_to_no_other_port(self):
        application = self.labels(self.APPLICATION)
        for rule in self.policy(self.SESSION)["ingress"]:
            if rule_may_admit(rule, application):
                with self.subTest(rule=rule):
                    self.assertEqual(rule_port_numbers(rule), {FUNCTIONS_DOOR})

    def test_application_egress_is_dns_proxy_and_the_functions_door(self):
        door = []
        for rule in self.policy(self.APPLICATION)["egress"]:
            with self.subTest(rule=rule):
                peers = rule_peers(rule, "egress")
                self.assertTrue(peers, "an egress rule with no peer reaches everything")
                if all(self.is_session_peer(peer) for peer in peers):
                    self.assertEqual(rule_port_numbers(rule), {FUNCTIONS_DOOR})
                    door.append(rule)
                elif rule_port_numbers(rule) == {3128}:
                    self.assertEqual(peers, [{
                        "podSelector": {"matchLabels": {
                            "app.kubernetes.io/name": "registry-stack",
                            "app.kubernetes.io/instance": RELEASE,
                            "app.kubernetes.io/component": "function-egress",
                        }},
                    }])
                else:
                    self.assertEqual(rule_port_numbers(rule), {53}, "the only other permitted egress is DNS")
                    for peer in peers:
                        self.assertIn("namespaceSelector", peer)
                        self.assertFalse(peer_may_select(peer, self.labels(self.BREG)), peer)
        self.assertEqual(len(door), 1, f"no egress rule to the Session Pod on {FUNCTIONS_DOOR}")

    def test_breg_admits_no_application_traffic(self):
        application = self.labels(self.APPLICATION)
        for rule in self.policy(self.BREG)["ingress"]:
            with self.subTest(rule=rule):
                self.assertFalse(rule_may_admit(rule, application))

    def test_application_reaches_products_only_through_the_functions_door(self):
        app = named(self.docs, "Deployment", self.APPLICATION)
        for c in all_containers(app):
            for value in env(c).values():
                self.assertNotIn(self.BREG, value or "", c["name"])
        service = named(self.docs, "Service", self.SESSION)
        door = {(self.SESSION + self.SVC, port)
                for port, targets in service_target_ports(service, self.docs).items()
                if FUNCTIONS_DOOR in targets}
        for where, config in relay_configs([app]):
            for cluster, addresses in cluster_addresses(config).items():
                for address in addresses:
                    if address[0] in LOOPBACK:
                        continue
                    with self.subTest(relay=where, cluster=cluster):
                        self.assertIn(address, door, "the relay's only way out is the door")


class CaseworkReviewDoorTest(ChartTest):
    VALUES = (FIXTURE, ONE_HOST)
    ENABLE_REVIEW = ("--set", "session.reviewDoor.enabled=true")
    SESSION = OneHostTest.SESSION
    CASEWORK = "pilot-registry-stack-casework"
    REVIEW_DOOR = 8131

    def test_review_door_is_off_by_default(self):
        docs = render(values=self.VALUES)
        ports = named(docs, "Service", self.SESSION)["spec"]["ports"]
        self.assertNotIn(self.REVIEW_DOOR, [port["port"] for port in ports])

    def test_casework_uses_the_fixture_issuer_and_database_aliases(self):
        aliases = [{"ip": "192.0.2.5", "hostnames": ["identity.example.test"]},
                   {"ip": "192.0.2.6", "hostnames": ["postgres"]}]
        docs = render(self.ENABLE_REVIEW + ("--set-json", "casework.hostAliases=" + json.dumps(aliases)),
                      values=self.VALUES)
        spec = named(docs, "Deployment", self.CASEWORK)["spec"]["template"]["spec"]
        self.assertEqual(spec["hostAliases"], aliases)

    def test_review_door_is_private_to_casework(self):
        docs = render(self.ENABLE_REVIEW, values=self.VALUES)
        self.assert_invariants(docs, "Casework review door")
        session = named(docs, "Service", self.SESSION)
        ports = service_target_ports(session, docs)
        self.assertEqual(ports[self.REVIEW_DOOR], {self.REVIEW_DOOR})
        labels = pod_labels(named(docs, "Deployment", self.CASEWORK))
        ingress = named(docs, "NetworkPolicy", self.SESSION)["spec"]["ingress"]
        rules = [rule for rule in ingress if rule_may_admit(rule, labels)]
        self.assertEqual([rule_port_numbers(rule) for rule in rules], [{self.REVIEW_DOOR}])
        self.assertEqual([rule for rule in ingress if self.REVIEW_DOOR in rule_port_numbers(rule)], rules)
        peer, = rule_peers(rules[0], "ingress")
        self.assertEqual(set(peer), {"podSelector"})
        self.assertEqual(peer["podSelector"]["matchLabels"]["app.kubernetes.io/component"], "casework")
        self.assertEqual(peer["podSelector"]["matchLabels"]["app.kubernetes.io/instance"], RELEASE)
        casework = named(docs, "NetworkPolicy", self.CASEWORK)["spec"]
        session_labels = pod_labels(named(docs, "Deployment", self.SESSION))
        session_egress = [rule for rule in casework["egress"]
                          if rule_may_admit(rule, session_labels, direction="egress")]
        self.assertEqual([rule_port_numbers(rule) for rule in session_egress if 53 not in rule_port_numbers(rule)],
                         [{self.REVIEW_DOOR}])
        public = named(docs, "Ingress", self.SESSION)
        for backend in find_keys(public, "service"):
            self.assertNotIn(backend.get("port", {}), ({"number": self.REVIEW_DOOR}, {"name": "review-door"}))

    def test_review_door_keeps_runtime_check_and_gateway_verification(self):
        docs = render(self.ENABLE_REVIEW, values=self.VALUES)
        session = named(docs, "Deployment", self.SESSION)["spec"]["template"]["spec"]
        casework = named(docs, "Deployment", self.CASEWORK)["spec"]["template"]["spec"]
        self.assertFalse(session.get("hostNetwork", False))
        self.assertFalse(casework.get("hostNetwork", False))
        init = {container["name"]: container["args"] for container in session["initContainers"]}
        self.assertEqual(init["check-runtime"][-4:], ["check", "--posture", "production", "--deny-warnings"])
        self.assertIn("--verify-assembled", init["verify-gateway"])

    def test_gateway_verifier_checks_the_service_ports_for_both_doors(self):
        for args, sections in (((), {"functions-door": 8130}),
                               (self.ENABLE_REVIEW, {"functions-door": 8130, "review-door": 8131})):
            with self.subTest(args=args):
                docs = render(args, values=self.VALUES)
                service = named(docs, "Service", self.SESSION)
                deployment = named(docs, "Deployment", self.SESSION)
                verify = next(item["args"] for item in init_containers(deployment)
                              if item["name"] == "verify-gateway")
                for name, port in sections.items():
                    target = next(item["targetPort"] for item in service["spec"]["ports"] if item["name"] == name)
                    self.assertEqual(target, port)
                    flag = "--" + name + "-port"
                    self.assertIn(flag, verify)
                    self.assertEqual(verify[verify.index(flag) + 1], str(target))
                if "review-door" not in sections:
                    self.assertNotIn("--review-door-port", verify)

    def test_review_door_accepts_only_the_two_expected_door_warnings(self):
        docs = render(self.ENABLE_REVIEW, values=self.VALUES)
        session = named(docs, "Deployment", self.SESSION)
        init = {item["name"]: item for item in init_containers(session)}
        check = init["check-runtime"]
        self.assertIn("--deny-warnings", check["args"])
        self.assertTrue(mounts(check)["runtime-private"]["readOnly"])
        staging = init["stage-runtime-inputs"]["args"][0]
        match = re.search(r"/work/runtime/private/check-acceptances\.yaml <<'YAML'\n(.*?)\nYAML\n",
                          staging, re.DOTALL)
        self.assertIsNotNone(match, staging)
        converted = subprocess.run([YQ, "-o=json"], input=match[1], text=True, capture_output=True, check=True)
        acceptance = json.loads(converted.stdout)
        self.assertEqual(acceptance["kind"], "PlatformCheckAcceptances")
        self.assertEqual(
            {(item["code"], item["scope"]["file"], item["scope"]["path"])
             for item in acceptance["acceptances"]},
            {("platform.session-runtime.internal-door-unspecified", "runtime.yaml", "/gateway/internalDoors/functions"),
             ("platform.session-runtime.review-door-unspecified", "runtime.yaml", "/gateway/internalDoors/review")},
        )
        for item in acceptance["acceptances"]:
            self.assertIn("NetworkPolicy", item["reason"])

    def test_review_door_refuses_a_reused_listener(self):
        cases = (
            ("--set", "session.gateway.listenPort=8131"),
            ("--set-json", 'session.upstreams=[{"cluster":"registry","listenPort":8131,"target":"breg"}]'),
        )
        for args in cases:
            with self.subTest(args=args):
                self.assert_refused(self.ENABLE_REVIEW + args, "review door port (8131)", values=self.VALUES)

    def test_review_door_refuses_missing_policies_or_casework(self):
        for setting in ("session.networkPolicy.enabled", "casework.networkPolicy.enabled", "casework.serve"):
            with self.subTest(setting=setting):
                self.assert_refused(self.ENABLE_REVIEW + ("--set", f"{setting}=false"),
                                    setting, values=self.VALUES)

    def test_chart_refuses_the_sender_slot(self):
        self.assert_refused((), "session.caseworkSender", "sourceReads",
                            values=(*self.VALUES, CASEWORK_SENDER))


class WorkflowModulesTest(ChartTest):
    """Coordinator and Messaging serving beside BReg and Casework."""

    VALUES = (FIXTURE, WORKFLOW)
    COORDINATOR = "pilot-registry-stack-coordinator"
    MESSAGING = "pilot-registry-stack-messaging"
    EXPECTED = {
        "coordinator": {
            "image": "ghcr.io/registrystack/coordinator@sha256:" + "8" * 64,
            "args": ["--runtime-config", "/etc/registry-coordinator/runtime.yaml"],
            "port": 8108,
            "mounts": {
                "runtime-private": "/etc/registry-coordinator/runtime.yaml",
                "secret-private": "/etc/registry-coordinator/secrets",
                "package": "/var/lib/registry-coordinator/package",
                "audit": "/var/lib/registry-coordinator/audit",
            },
        },
        "messaging": {
            "image": "ghcr.io/registrystack/messaging@sha256:" + "4" * 64,
            "args": ["--runtime-config", "/etc/registry-messaging/runtime.yaml", "serve"],
            "port": 8107,
            "mounts": {
                "runtime-private": "/etc/registry-messaging/runtime.yaml",
                "secret-private": "/etc/registry-messaging/secrets",
                "package": "/var/lib/registry-messaging/package",
                "audit": "/var/lib/registry-messaging/audit",
            },
        },
    }

    @classmethod
    def setUpClass(cls):
        cls.docs = render(values=cls.VALUES)

    def peer(self, component):
        return {"podSelector": {"matchLabels": {
            "app.kubernetes.io/name": "registry-stack",
            "app.kubernetes.io/instance": RELEASE,
            "app.kubernetes.io/component": component,
        }}}

    def ingress_ports(self, name):
        """Each ingress rule of a component's policy as (port, peers)."""
        policy = named(self.docs, "NetworkPolicy", f"pilot-registry-stack-{name}")
        return [(rule["ports"][0]["port"], rule["from"]) for rule in policy["spec"]["ingress"]]

    def egress_to(self, name, component):
        policy = named(self.docs, "NetworkPolicy", f"pilot-registry-stack-{name}")
        return [rule["ports"] for rule in policy["spec"]["egress"] if rule["to"] == [self.peer(component)]]

    def test_lint_and_invariants(self):
        command = [HELM, "lint", str(CHART)]
        for path in self.VALUES:
            command += ["--values", str(path)]
        result = run(command)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assert_invariants(self.docs, "workflow")

    def test_modules_are_off_by_default(self):
        names = {d["metadata"]["name"] for d in render()}
        self.assertNotIn(self.COORDINATOR, names)
        self.assertNotIn(self.MESSAGING, names)

    def test_resource_inventory(self):
        found = sorted((d["kind"], d["metadata"]["name"]) for d in self.docs
                       if d["metadata"]["name"] in (self.COORDINATOR, self.MESSAGING))
        self.assertEqual(found, sorted(
            [(kind, self.COORDINATOR) for kind in ("Deployment", "Service", "Ingress", "NetworkPolicy")]
            + [(kind, self.MESSAGING) for kind in ("Deployment", "Service", "NetworkPolicy")]
        ))

    def test_serving_pods(self):
        for part, expected in self.EXPECTED.items():
            with self.subTest(part=part):
                deployment = named(self.docs, "Deployment", f"pilot-registry-stack-{part}")
                self.assertEqual(deployment["spec"]["replicas"], 1)
                self.assertEqual(deployment["spec"]["strategy"], {"type": "Recreate"})
                self.assertEqual(pod_labels(deployment)["registrystack.org/database-client"], "true")
                [main] = containers(deployment)
                self.assertEqual((main["name"], main["image"], main["args"]), (part, expected["image"], expected["args"]))
                self.assertEqual(main["ports"], [{"name": "http", "containerPort": expected["port"], "protocol": "TCP"}])
                self.assertEqual(main["livenessProbe"]["httpGet"], {"path": "/health", "port": "http"})
                self.assertEqual(main["readinessProbe"]["httpGet"], {"path": "/ready", "port": "http"})
                self.assertEqual({k: v["mountPath"] for k, v in mounts(main).items()}, expected["mounts"])
                self.assertEqual(writable(main), {"audit"})
                self.assertEqual(claims(deployment), {"package": f"{part}-package", "audit": f"{part}-audit"})
                service = named(self.docs, "Service", f"pilot-registry-stack-{part}")
                self.assertEqual(service["spec"]["type"], "ClusterIP")
                self.assertEqual(service["spec"]["ports"][0]["port"], expected["port"])
        coordinator = container(named(self.docs, "Deployment", self.COORDINATOR), "coordinator")
        self.assertEqual(env(coordinator), {"SSL_CERT_FILE": "/etc/registry-coordinator/secrets/https-ca.pem"})

    def test_workflow_paths_are_admitted(self):
        ingress_system = {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "ingress-system"}}}
        # Coordinator: the listed peers and Casework's completion hook.
        self.assertEqual(self.ingress_ports("coordinator"), [(8108, [ingress_system, self.peer("casework")])])
        # Messaging: only Coordinator sends notices.
        self.assertEqual(self.ingress_ports("messaging"), [(8107, [self.peer("coordinator")])])
        # BReg and Casework admit Coordinator beside their listed peers.
        self.assertIn(self.peer("coordinator"), self.ingress_ports("breg")[0][1])
        self.assertIn(self.peer("coordinator"), self.ingress_ports("casework")[0][1])
        # Coordinator reaches each served product at its Pod port.
        for component, port in (("breg", 8080), ("casework", 8100), ("messaging", 8107)):
            self.assertEqual(self.egress_to("coordinator", component), [[{"protocol": "TCP", "port": port}]])
        self.assertEqual(self.egress_to("casework", "coordinator"), [[{"protocol": "TCP", "port": 8108}]])

    def test_without_coordinator_nothing_is_admitted_for_it(self):
        docs = render(["--set", "coordinator.serve=false"], values=self.VALUES)
        for name in ("breg", "casework", "messaging"):
            policy = named(docs, "NetworkPolicy", f"pilot-registry-stack-{name}")
            self.assertNotIn(self.peer("coordinator"), [p for r in policy["spec"]["ingress"] for p in r["from"]])

    def operation(self, product, kind, *extra):
        args = ["--set", f"{product}.serve=false", *operation(product, "op1", kind), *extra]
        return render(args, f"templates/{product}-operation-job.yaml", values=self.VALUES)

    def test_operations(self):
        cases = {
            ("messaging", "plan"): ["/usr/local/bin/messagingctl", "plan", "--runtime-config",
                                    "/etc/registry-messaging/runtime.yaml", "--format", "json"],
            ("messaging", "status"): ["/usr/local/bin/messagingctl", "status", "--runtime-config",
                                      "/etc/registry-messaging/runtime.yaml", "--format", "json"],
            ("messaging", "apply"): ["/usr/local/bin/messagingctl", "apply", "--runtime-config",
                                     "/etc/registry-messaging/runtime.yaml", "--format", "json",
                                     "--operator-reference", "CHANGE-1"],
            ("coordinator", "plan"): ["/usr/local/bin/coordinatorctl", "--format", "json", "--runtime-config",
                                      "/etc/registry-coordinator/runtime.yaml", "plan"],
            ("coordinator", "doctor"): ["/usr/local/bin/coordinatorctl", "--format", "json", "--runtime-config",
                                        "/etc/registry-coordinator/runtime.yaml", "doctor"],
            ("coordinator", "deployment-status"): ["/usr/local/bin/coordinatorctl", "--format", "json",
                                                   "--runtime-config", "/etc/registry-coordinator/runtime.yaml",
                                                   "deployment-status"],
            ("coordinator", "apply"): ["/usr/local/bin/coordinatorctl", "--format", "json", "--runtime-config",
                                       "/etc/registry-coordinator/runtime.yaml", "apply",
                                       "--operator-reference", "CHANGE-1"],
        }
        for (product, kind), argv in cases.items():
            with self.subTest(product=product, kind=kind):
                extra = ["--set-string", f"{product}.operation.operatorReference=CHANGE-1"]
                docs = self.operation(product, kind, *extra)
                self.assert_invariants(docs, f"{product} {kind}")
                job = named(docs, "Job", f"pilot-registry-stack-{product}-op1")
                [main] = containers(job)
                self.assertEqual(main["command"] + main["args"], argv)
                self.assertEqual(pod_labels(job)["registrystack.org/database-client"], "true")
                migration = f"{product}-migration-inputs"
                self.assertEqual(migration in secret_names(job), kind == "apply")
                named(docs, "NetworkPolicy", f"pilot-registry-stack-{product}-op1")
        # A Coordinator apply without an operator reference records none.
        job = named(self.operation("coordinator", "apply"), "Job", "pilot-registry-stack-coordinator-op1")
        [main] = containers(job)
        self.assertNotIn("--operator-reference", main["args"])

    def test_refusals(self):
        cases = [
            (["--set-string", "coordinator.image.digest="], "/coordinator"),
            (["--set-string", "messaging.package.existingClaim="], "/messaging"),
            (["--set", "messaging.operation.enabled=true", "--set-string", "messaging.operation.name=op1"],
             "/messaging"),
            (["--set", "coordinator.serve=false", "--set", "coordinator.operation.enabled=true",
              "--set-string", "coordinator.operation.name=op1",
              "--set-string", "coordinator.operation.kind=provision"], "/coordinator"),
            (["--set", "messaging.serve=false", "--set", "messaging.operation.enabled=true",
              "--set-string", "messaging.operation.name=op1", "--set-string", "messaging.migrationSecrets.secretName=",
              "--set-string", "messaging.operation.kind=apply"], "/messaging"),
        ]
        for args, fragment in cases:
            with self.subTest(args=args):
                self.assert_refused(args, fragment, values=self.VALUES)


class DocumentsModuleTest(ChartTest):
    """The Document Store serving beside BReg and Casework, and its operation Jobs."""

    VALUES = (FIXTURE, DOCUMENTS)
    NAME = "pilot-registry-stack-documents"
    JOB = "templates/documents-operation-job.yaml"
    IMAGE = "ghcr.io/registrystack/documents@sha256:" + "6" * 64
    RUNTIME = "/etc/registry-documents/runtime.yaml"

    @classmethod
    def setUpClass(cls):
        cls.docs = render(values=cls.VALUES)

    def documents(self, docs):
        return [d for d in docs if d["metadata"]["name"].startswith(self.NAME)]

    def operation(self, kind, *extra):
        args = ["--set", "documents.serve=false", *operation("documents", "op1", kind), *extra]
        return render(args, self.JOB, values=self.VALUES)

    def test_lint_and_invariants(self):
        result = run([HELM, "lint", str(CHART), "--values", str(FIXTURE), "--values", str(DOCUMENTS)])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assert_invariants(self.docs, "documents")

    def test_off_by_default_and_adds_nothing_else(self):
        self.assertEqual(self.documents(render()), [])
        self.assertEqual(helm_template((), values=()).stdout.strip(), "")
        # Enabling the Document Store leaves every other resource as it was.
        others = [d for d in self.docs if not d["metadata"]["name"].startswith(self.NAME)]
        self.assertEqual(others, render())

    def test_resource_inventory(self):
        self.assertEqual(
            sorted((d["kind"], d["metadata"]["name"]) for d in self.documents(self.docs)),
            sorted((kind, self.NAME) for kind in ("Deployment", "Ingress", "NetworkPolicy", "Service")),
        )

    def test_renders_without_the_other_products(self):
        staging = ["--set-string", "staging.image.repository=docker.io/library/busybox",
                   "--set-string", f"staging.image.digest={DIGEST_A}"]
        docs = render(staging, values=(DOCUMENTS,))
        self.assert_invariants(docs, "documents alone")
        self.assertEqual(docs, self.documents(docs))
        self.assertEqual(len(of_kind(docs, "Deployment")), 1)

    def test_serving_pod(self):
        deployment = named(self.docs, "Deployment", self.NAME)
        self.assertEqual(deployment["spec"]["replicas"], 1)
        self.assertEqual(deployment["spec"]["strategy"], {"type": "Recreate"})
        self.assertEqual(pod_labels(deployment)["registrystack.org/database-client"], "true")
        self.assertEqual(deployment["metadata"]["annotations"]["registrystack.org/package-digest"], "sha256:" + "7" * 64)
        [main] = containers(deployment)
        self.assertEqual((main["name"], main["image"]), ("documents", self.IMAGE))
        self.assertNotIn("command", main)
        self.assertEqual(main["args"], ["--runtime-config", self.RUNTIME, "serve"])
        self.assertEqual(main["ports"], [{"name": "http", "containerPort": 8116, "protocol": "TCP"}])
        self.assertEqual(main["livenessProbe"]["httpGet"], {"path": "/health", "port": "http"})
        self.assertEqual(main["readinessProbe"]["httpGet"], {"path": "/ready", "port": "http"})
        self.assertEqual({k: v["mountPath"] for k, v in mounts(main).items()}, {
            "runtime-private": self.RUNTIME,
            "secret-private": "/etc/registry-documents/secrets",
            "package": "/var/lib/registry-documents/package",
            "audit": "/var/lib/registry-documents/audit",
        })
        self.assertEqual(writable(main), {"audit"})
        self.assertEqual(claims(deployment), {"package": "documents-package", "audit": "documents-audit"})
        self.assertEqual(env(main), {"SSL_CERT_FILE": "/etc/registry-documents/secrets/https-ca.pem"})
        # Serving never receives the migration credential.
        self.assertEqual(secret_names(deployment), {"documents-runtime-inputs"})

    def test_no_private_ca_by_default(self):
        docs = render(["--set-string", "documents.caBundleKey="], values=self.VALUES)
        self.assertNotIn("env", container(named(docs, "Deployment", self.NAME), "documents"))

    def test_service_and_ingress(self):
        service = named(self.docs, "Service", self.NAME)
        self.assertEqual(service["spec"]["type"], "ClusterIP")
        self.assertEqual(service["spec"]["ports"], [{"name": "http", "port": 8116, "targetPort": "http", "protocol": "TCP"}])
        ingress = named(self.docs, "Ingress", self.NAME)
        self.assertEqual(ingress["spec"]["tls"], [{"hosts": ["documents.registry.example"], "secretName": "documents-tls"}])
        [rule] = ingress["spec"]["rules"]
        self.assertEqual(rule["host"], "documents.registry.example")
        self.assertEqual(rule["http"]["paths"][0]["backend"]["service"], {"name": self.NAME, "port": {"name": "http"}})
        docs = render(["--set", "documents.ingress.enabled=false"], values=self.VALUES)
        self.assertEqual(of_kind(self.documents(docs), "Ingress"), [])

    def test_network_policy_admits_only_listed_peers_and_dependencies(self):
        spec = named(self.docs, "NetworkPolicy", self.NAME)["spec"]
        ingress_system = {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "ingress-system"}}}
        self.assertEqual(spec["ingress"], [{"from": [ingress_system], "ports": [{"protocol": "TCP", "port": 8116}]}])
        self.assertEqual([rule["to"] for rule in spec["egress"]], [
            [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
              "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}}}],
            [{"ipBlock": {"cidr": "198.51.100.0/24"}}],
            [{"ipBlock": {"cidr": "203.0.113.40/32"}}],
        ])
        docs = render(["--set-json", "documents.networkPolicy.ingress=[]"], values=self.VALUES)
        self.assertEqual(named(docs, "NetworkPolicy", self.NAME)["spec"]["ingress"], [])

    def test_no_chart_workload_reaches_it(self):
        # Coordinator calls the products it serves beside, but not the Document Store.
        docs = render(values=(FIXTURE, WORKFLOW, DOCUMENTS))
        self.assert_invariants(docs, "documents with workflow")
        port = {"protocol": "TCP", "port": 8116}
        for policy in of_kind(docs, "NetworkPolicy"):
            if policy["metadata"]["name"] != self.NAME:
                self.assertNotIn([port], [rule["ports"] for rule in policy["spec"]["egress"]], policy["metadata"]["name"])
        peers = [peer for rule in named(docs, "NetworkPolicy", self.NAME)["spec"]["ingress"] for peer in rule["from"]]
        self.assertEqual([peer for peer in peers if "podSelector" in peer], [])

    def test_operations(self):
        base = ["/usr/local/bin/documentsctl"]
        cases = {
            "plan": base + ["plan", "--runtime-config", self.RUNTIME, "--format", "json"],
            "status": base + ["status", "--runtime-config", self.RUNTIME, "--format", "json"],
            "apply": base + ["apply", "--runtime-config", self.RUNTIME, "--format", "json",
                             "--operator-reference", "CHANGE-1", "--backup", "snapshot-1", "--backup", "snapshot-2"],
        }
        for kind, argv in cases.items():
            with self.subTest(kind=kind):
                docs = self.operation(
                    kind, "--set-string", "documents.operation.operatorReference=CHANGE-1",
                    "--set-json", 'documents.operation.backupReferences=["snapshot-1","snapshot-2"]',
                )
                self.assert_invariants(docs, f"documents {kind}")
                job = named(docs, "Job", "pilot-registry-stack-documents-op1")
                self.assertEqual(job["spec"]["backoffLimit"], 0)
                [main] = containers(job)
                self.assertEqual(main["image"], self.IMAGE)
                self.assertEqual(main["command"] + main["args"], argv)
                self.assertEqual(env(main), {
                    "REGISTRY_STACK_OPERATION_KIND": kind,
                    "SSL_CERT_FILE": "/etc/registry-documents/secrets/https-ca.pem",
                })
                self.assertEqual(writable(main), {"audit"})
                self.assertEqual(pod_labels(job)["registrystack.org/database-client"], "true")
                expected = {"documents-runtime-inputs"} | ({"documents-migration-inputs"} if kind == "apply" else set())
                self.assertEqual(secret_names(job), expected)
                policy = named(docs, "NetworkPolicy", "pilot-registry-stack-documents-op1")
                self.assertEqual(policy["spec"]["ingress"], [])
                self.assertEqual(len(policy["spec"]["egress"]), 3)

    def test_apply_without_references_passes_none(self):
        [main] = containers(named(self.operation("apply"), "Job", "pilot-registry-stack-documents-op1"))
        self.assertEqual(main["args"], ["apply", "--runtime-config", self.RUNTIME, "--format", "json"])

    def test_operation_renders_no_serving_resources(self):
        docs = render(["--set", "documents.serve=false", *operation("documents", "op1", "plan")], values=self.VALUES)
        self.assertEqual(
            sorted((d["kind"], d["metadata"]["name"]) for d in self.documents(docs)),
            [("Job", "pilot-registry-stack-documents-op1"), ("NetworkPolicy", "pilot-registry-stack-documents-op1")],
        )

    def test_cleanup_selector_matches_job_and_policy(self):
        docs = self.operation("apply")
        for resource in ("Job", "NetworkPolicy"):
            labels = of_kind(docs, resource)[0]["metadata"]["labels"]
            self.assertEqual(labels["registrystack.org/operation-id"], "op1")
            self.assertEqual(labels["app.kubernetes.io/component"], "documents-operation")

    def test_refusals(self):
        op = ["--set", "documents.serve=false", "--set", "documents.operation.enabled=true",
              "--set-string", "documents.operation.name=op1"]
        cases = [
            (operation("documents", "op1", "plan"), "at '/documents/serve'"),
            (["--set", "documents.enabled=false"], "at '/documents/enabled'"),
            (["--set-string", "documents.image.digest="], "/documents"),
            (["--set-string", "documents.image.digest=latest"], "at '/documents/image/digest'"),
            (["--set-string", "documents.image.repository=ghcr.io/registrystack/documents:v1"],
             "at '/documents/image/repository'"),
            (["--set-string", "documents.package.existingClaim="], "/documents"),
            (["--set-string", "documents.package.expectedDigest=sha256:ABC"], "at '/documents/package/expectedDigest'"),
            (["--set-string", "documents.audit.mountPath=/tmp"], "at '/documents/audit/mountPath'"),
            (["--set-string", "documents.service.type=NodePort"], "/documents/service"),
            (["--set", "documents.operation.backoffLimit=0"], "backoffLimit"),
            (["--set", "documents.serve=false", "--set", "documents.operation.enabled=true"], "/documents"),
            (op + ["--set-string", "documents.operation.kind=verification"], "at '/documents/operation/kind'"),
            (op + ["--set-string", "documents.operation.kind=apply", "--set-string", "documents.migrationSecrets.secretName="],
             "/documents"),
            (op + ["--set-string", f"documents.operation.operatorReference={'x' * 257}"],
             "at '/documents/operation/operatorReference'"),
        ]
        for args, fragment in cases:
            with self.subTest(args=args):
                self.assert_refused(args, fragment, values=self.VALUES)


class OperatorValues(ChartTest):
    """The operator module and the one-host values, with Session and the host enabled."""

    def setUp(self):
        import sys
        import tempfile
        from types import SimpleNamespace

        sys.path.insert(0, str(CHART.parent.parent))
        self.addCleanup(sys.path.remove, str(CHART.parent.parent))
        import stack_operator

        self.operator = stack_operator
        converted = run([YQ, "-o=json", ".", str(ONE_HOST)])
        self.assertEqual(converted.returncode, 0, converted.stderr)
        self.target = json.loads(converted.stdout)
        self.assertTrue(self.target["session"]["enabled"] and self.target["application"]["enabled"])
        # Operation Jobs also mount the migration Secret, which serving values may omit.
        self.target["breg"].setdefault("migrationSecrets", {"secretName": "pilot-migration-v1"})
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        values = Path(directory.name) / "values.json"
        values.write_text(json.dumps(self.target))
        self.args = SimpleNamespace(
            namespace=NAMESPACE, release=RELEASE, kube_context="contract", kubectl_bin="kubectl",
            helm_bin=HELM, chart=CHART, values=values, timeout=60, operator_reference="CHANGE-1",
        )



class OperatorRenderTest(OperatorValues):
    """The operator's own values render with Session and the host enabled."""

    def test_reviewed_coordinator_job_names_fit_the_kubernetes_label_limit(self):
        review = self.args.values.parent
        operation_dir = review / "operations"
        operation_dir.mkdir()
        self.args.bundle_review = review
        self.args.bundle_manifest_sha256 = "a" * 64
        initial_names = set()
        for release in (RELEASE, "a" * 52 + "b", "a" * 52 + "c"):
            self.args.release = release
            installation = self.installation()
            for kind in self.operator.COORDINATOR_BUNDLE_OPERATIONS:
                with self.subTest(release=release, kind=kind):
                    # The bundle renders the activation with the placeholder
                    # the operator replaces.
                    reference = ["--set-string", "coordinator.operation.operatorReference="
                                 + self.operator.BUNDLE_CHANGE_REFERENCE] if kind == "apply-initial" else []
                    result = helm_template(
                        ["--set", "coordinator.serve=false",
                         "--set", "coordinator.networkPolicy.enabled=true",
                         *operation("coordinator", "review-" + kind, kind, *reference)],
                        "templates/coordinator-operation-job.yaml",
                        values=(FIXTURE, WORKFLOW), release=release,
                    )
                    self.assertEqual(result.returncode, 0, result.stderr)
                    (operation_dir / f"coordinator-{kind}.yaml").write_text(result.stdout)
                    job, policy, _ = installation.render_job(kind, product="coordinator")
                    name = job["metadata"]["name"]
                    self.assertRegex(name, r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$")
                    self.assertLessEqual(len(name), 63)
                    self.assertEqual(policy["metadata"]["name"], name)
                    operation_id = job["metadata"]["labels"][self.operator.OPERATION_ID]
                    self.assertEqual(
                        policy["spec"]["podSelector"]["matchLabels"][self.operator.OPERATION_ID],
                        operation_id,
                    )
                    if kind == "apply-initial":
                        retry, _, _ = installation.render_job(kind, product="coordinator")
                        self.assertEqual(retry["metadata"]["name"], name)
                        initial_names.add(name)
        self.assertEqual(len(initial_names), 3)

    def installation(self):
        installation = self.operator.Installation(self.args)

        def kubectl(*args, data=None, timeout=60, retry=True):
            # Stands in for "kubectl create --dry-run=client -o json".
            self.assertEqual(args[:2], ("create", "--dry-run=client"))
            converted = run([YQ, "-o=json", "-I=0", "."], input=data)
            self.assertEqual(converted.returncode, 0, converted.stderr)
            return converted.stdout

        installation.kubectl = kubectl
        return installation

    def test_every_operation_job_renders(self):
        digest = self.target["breg"]["package"]["expectedDigest"]
        for kind in ("status", "doctor", "plan", "claim-status", "claim-adopt", "apply-initial"):
            with self.subTest(kind=kind):
                job, _, rendered = self.installation().render_job(kind)
                self.assertEqual(rendered, digest)
                self.assertEqual(job["kind"], "Job")

    def test_breg_package_subpath_is_shared_by_serving_and_initial_apply(self):
        self.target["breg"]["package"]["subPath"] = "sealed/current"
        self.args.values.write_text(json.dumps(self.target))
        deployment = named(render_one_host(["--set-string", "breg.package.subPath=sealed/current"]),
                           "Deployment", "pilot-registry-stack-breg")
        job, _, _ = self.installation().render_job("apply-initial")
        for workload in (deployment, job):
            mounts = pod_spec(workload)["containers"][0]["volumeMounts"]
            package = next(mount for mount in mounts if mount["name"] == "package")
            self.assertEqual(package["subPath"], "sealed/current")
            self.assertTrue(package["readOnly"])

    def test_successor_jobs_render_the_candidate_on_the_active_runtime(self):
        # Helm records the active release; the values file stages the successor
        # with its own package and runtime, as the upgrade command reads them.
        deployed = self.operator.release_values(self.target, serve=True)["breg"]
        deployed["package"]["subPath"] = "sealed/current"
        active_runtime = deployed["runtimeConfig"]["configMapName"]
        active_claim = deployed["package"]["existingClaim"]
        candidate = "sha256:" + "c" * 64
        self.target["breg"]["package"] = {
            **self.target["breg"]["package"], "existingClaim": "candidate-package", "expectedDigest": candidate,
            "subPath": "sealed/next",
        }
        self.target["breg"]["runtimeConfig"] = {**self.target["breg"]["runtimeConfig"], "configMapName": "staged-runtime"}
        self.args.values.write_text(json.dumps(self.target))
        overrides = self.operator.successor_job_values(deployed, self.target["breg"]["package"])
        for kind in ("plan", "apply-successor"):
            with self.subTest(kind=kind):
                job, _, rendered = self.installation().render_job(kind, overrides)
                self.assertEqual(rendered, candidate)
                pod = job["spec"]["template"]["spec"]
                command = pod["containers"][0]["args"]
                mounts = {mount["name"]: mount for mount in pod["containers"][0]["volumeMounts"]}
                self.assertEqual(mounts["package"]["subPath"], "sealed/current")
                self.assertEqual(mounts["candidate"]["subPath"], "sealed/next")
                self.assertEqual(command[command.index("--expected-digest") + 1], candidate)
                self.assertEqual(command[command.index("--package") + 1], "/var/lib/breg/candidate")
                volumes = {volume["name"]: volume for volume in pod["volumes"]}
                self.assertEqual(volumes["runtime-source"]["configMap"]["name"], active_runtime)
                self.assertEqual(volumes["package"]["persistentVolumeClaim"]["claimName"], active_claim)
                self.assertEqual(volumes["candidate"]["persistentVolumeClaim"]["claimName"], "candidate-package")
        written = {"configMapName": "active-runtime-for-target", "key": "runtime.yaml"}
        self.target["breg"].setdefault("operation", {})["activeRuntimeConfig"] = written
        self.args.values.write_text(json.dumps(self.target))
        overrides = self.operator.successor_job_values(deployed, self.target["breg"]["package"], written)
        for kind in ("plan", "apply-successor"):
            with self.subTest(kind=kind, runtime="written for the target release"):
                job, _, _ = self.installation().render_job(kind, overrides)
                volumes = {volume["name"]: volume for volume in job["spec"]["template"]["spec"]["volumes"]}
                self.assertEqual(volumes["runtime-source"]["configMap"]["name"], "active-runtime-for-target")
                self.assertEqual(volumes["package"]["persistentVolumeClaim"]["claimName"], active_claim)

    def test_every_release_state_renders(self):
        serving = self.operator.release_values(self.target, serve=True)
        states = {
            "stopped": self.operator.release_values(self.target, serve=False),
            "front off": self.operator.without_front(serving),
            "serving": serving,
        }
        for label, values in states.items():
            with self.subTest(state=label), tempfile_values(values) as path:
                result = helm_template((), values=(path,))
                self.assertEqual(result.returncode, 0, result.stderr)


class OperatorCommandTest(OperatorValues):
    """install, status, claim-status, stop and reopen run their own code paths against the real chart.

    upgrade and adopt-restored run only as far as their serving render check,
    which refuses before any Job, apply or checkpoint.

    A fake cluster answers kubectl and Helm's release store. Every Job render
    and every release apply goes through the chart with ``helm template``, so
    a values set the chart refuses fails the command as it would on a cluster.
    """

    DATABASE_ID = "directory-db"
    COMPLETE = {"conditions": [{"type": "Complete", "status": "True"}]}

    def setUp(self):
        super().setUp()
        self.digest = self.target["breg"]["package"]["expectedDigest"]
        self.release = None  # The values Helm records, once a release exists.
        self.active = None  # The package digest the BReg ledger reports as active.
        self.jobs = {}  # Job name to operation kind, in creation order.
        self.applied = []  # The (BReg, Session, host) serve flags of each release apply.
        self.review_ports = []
        self.checkpoints = []  # Upgrade checkpoints the operator created.
        self.lease = None  # The operator's Lease, as the API server holds it.

    def helm(self, args, data):
        command = args[5]
        if command == "template":
            return run(args, input=data)
        if command == "upgrade":
            # stop applies the chart it was given; install applies its own copy.
            chart = args[8]
            self.assertEqual(args[6:10], ["--install", RELEASE, chart, "-f"])
            self.assertEqual(chart == str(CHART), self.action == "stop")
            rendered = run([HELM, "template", RELEASE, chart, "--namespace", NAMESPACE, "-f", "-"], input=data)
            if rendered.returncode == 0:
                self.release = json.loads(data)
                self.applied.append(tuple(
                    self.release.get(module, {}).get("serve") for module in ("breg", "session", "application")
                ))
                review_port_query = (
                    'select(.kind == "Service" and .metadata.labels."app.kubernetes.io/component" == "session")'
                    ' | .spec.ports[] | select(.name == "review-door") | .port'
                )
                ports = run([YQ, '-o=json', '-I=0', review_port_query], input=rendered.stdout)
                self.assertEqual(ports.returncode, 0, ports.stderr)
                self.review_ports.append(ports.stdout.strip())
            return rendered
        if command == "list":
            return json.dumps([{"name": RELEASE, "status": "deployed"}] if self.release else [])
        if command == "get":
            self.assertEqual(args[6:8], ["values", RELEASE])
            return json.dumps(self.release)
        raise AssertionError(f"Unexpected Helm command {command}")

    def report(self, kind):
        if kind == "plan":
            initial = self.active is None
            return {
                "ok": True, "command": "plan", "packageDigest": self.digest, "roleMode": "split",
                "pending": initial, "activation": "initial" if initial else "none", "activePackageDigest": self.active,
                "resumesActivationId": None, "requiredBackups": [],
            }
        if kind == "apply-initial":
            self.active = self.digest
            return {"ok": True, "command": "apply", "packageDigest": self.digest}
        if kind == "status":
            return {
                "ok": True, "command": "status", "databaseId": self.DATABASE_ID, "activePackageDigest": self.active,
                "activationId": "contract-activation", "roleMode": "split", "maintenanceStatus": "ready",
                "maintenanceTargetPackageDigest": None,
            }
        if kind == "claim-status":
            return {"ok": True, "command": "claim-status", "instanceClaim": {"claim": "contract", "matches": True}}
        return {"ok": True, "command": kind}

    def kubectl(self, args, data):
        match args:
            case ["create", "--dry-run=client", "-f", "-", "-o", "json"]:
                return run([YQ, "-o=json", "-I=0", "."], input=data)
            case ["create", "-f", "-", "-o", "json"]:
                created = json.loads(data)
                created["metadata"]["uid"] = f"uid-{len(self.jobs)}"
                if created["kind"] == "ConfigMap":
                    self.checkpoints.append(created)
                if created["kind"] == "Job":
                    self.jobs[created["metadata"]["name"]] = created["metadata"]["labels"]["registry.stack/operation"]
                if created["kind"] == "Lease":
                    self.assertIsNone(self.lease)
                    created["metadata"]["resourceVersion"] = "1"
                    self.lease = created
                return json.dumps(created)
            case ["get", "lease", name, "--ignore-not-found", "-o", "json"]:
                self.assertEqual(name, f"{RELEASE}-operator-lock")
                return json.dumps(self.lease) if self.lease else ""
            case ["replace", "-f", "-", "-o", "json"]:
                # Optimistic concurrency: a replace must carry the version it read.
                replaced = json.loads(data)
                self.assertEqual(replaced["kind"], "Lease")
                self.assertEqual(replaced["metadata"]["resourceVersion"], self.lease["metadata"]["resourceVersion"])
                replaced["metadata"]["resourceVersion"] = str(int(replaced["metadata"]["resourceVersion"]) + 1)
                self.lease = replaced
                return json.dumps(replaced)
            case ["delete", "--raw", path, "-f", "-"] if "/leases/" in path:
                preconditions = json.loads(data)["preconditions"]
                self.assertEqual(preconditions["uid"], self.lease["metadata"]["uid"])
                self.lease = None
                return ""
            case ["create", "-f", "-", "-o", "name"] | ["patch", *_] | ["delete", *_]:
                return ""
            case ["get", "job", name, "-o", "json"]:
                self.assertIn(name, self.jobs)
                return json.dumps({"status": self.COMPLETE})
            case ["get", "jobs", "-l", selector, "-o", "json"]:
                # Every Job this fake creates completes at once, so an earlier
                # run's operation Jobs are all finished when a command starts.
                self.assertIn(self.operator.OPERATION_COMPONENTS, selector)
                return json.dumps({"items": [
                    {"metadata": {"name": name}, "status": self.COMPLETE} for name in self.jobs
                ]})
            case ["get", "networkpolicies", "-l", _, "-o", "json"]:
                return json.dumps({"items": []})
            case ["logs", job, "--container", "bregctl"]:
                return json.dumps(self.report(self.jobs[job.removeprefix("job/")]))
            case ["get", "pods" | "deployments" | "replicasets", "-l", *_]:
                return json.dumps({"items": []})
            case ["get", "configmap", *_]:
                return ""
        raise AssertionError(f"Unexpected kubectl call {args}")

    def run_command(self, *command, refused=None):
        """Run stack_operator.main for one command and return its standard output.

        With refused, the command must exit 1 with that message instead.
        """
        import contextlib
        import io
        from unittest.mock import patch

        def command_output(args, label, data=None, timeout=60):
            if args[0] == HELM:
                result = self.helm(list(args), data)
            else:
                self.assertEqual(args[:5], ["kubectl", "--context", "contract", "--namespace", NAMESPACE])
                result = self.kubectl(list(args[5:]), data)
            if isinstance(result, str):
                return result
            if result.returncode:
                raise self.operator.CommandFailed(f"{label} failed: {result.stderr.strip()}", result.stderr)
            return result.stdout

        self.action = command[0]
        argv = [
            "stack_operator.py", "--kube-context", "contract", "--namespace", NAMESPACE, "--release", RELEASE,
            "--database-id", self.DATABASE_ID, "--values", str(self.args.values), "--chart", str(CHART),
            "--helm-bin", HELM, "--kubectl-bin", "kubectl", "--timeout", "60", *command,
        ]
        stdout, stderr = io.StringIO(), io.StringIO()
        with (
            patch.object(self.operator, "command_output", command_output), patch("sys.argv", argv),
            contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr),
        ):
            try:
                self.operator.main()
            except SystemExit as exit:
                if refused is None:
                    self.fail(f"{' '.join(command)} exited {exit.code}: {stderr.getvalue().strip()}")
                self.assertEqual(exit.code, 1)
                self.assertIn(refused, stderr.getvalue())
                self.assertIsNone(self.lease, "a refused command left its Lease")
                return stdout.getvalue()
        if refused is not None:
            self.fail(f"{' '.join(command)} did not refuse: {refused}")
        self.assertIsNone(self.lease, "a finished command left its Lease")
        return stdout.getvalue()

    def serving(self):
        self.release = self.operator.release_values(self.target, serve=True)
        self.active = self.digest

    def test_install(self):
        self.run_command("install", "--operator-reference", "CHANGE-1")
        self.assertEqual(list(self.jobs.values()), ["plan", "apply-initial", "status", "doctor"])
        # Held, then the products, then the front.
        self.assertEqual(self.applied, [(False, False, False), (True, False, False), (True, True, True)])

    def test_status(self):
        self.serving()
        output = json.loads(self.run_command("status"))
        self.assertEqual(output["database"]["activePackageDigest"], self.digest)
        self.assertEqual(list(self.jobs.values()), ["status"])

    def test_claim_status(self):
        self.serving()
        output = json.loads(self.run_command("claim-status"))
        self.assertTrue(output["instanceClaim"]["matches"])
        self.assertEqual(list(self.jobs.values()), ["claim-status"])

    def test_stop(self):
        self.serving()
        self.assertIn("Serving workloads are stopped", self.run_command("stop"))
        self.assertEqual(self.applied, [(True, False, False), (False, False, False)])

    def break_the_front(self):
        """Give two Session upstreams one loopback port, which only the serving render refuses."""
        self.target["session"]["upstreams"][1]["listenPort"] = self.target["session"]["upstreams"][0]["listenPort"]
        self.args.values.write_text(json.dumps(self.target))

    def assert_nothing_changed(self, release, active):
        self.assertEqual(self.jobs, {})
        self.assertEqual(self.applied, [])
        self.assertEqual(self.release, release)
        self.assertEqual(self.active, active)
        self.assertEqual(self.checkpoints, [])

    def test_install_refuses_a_front_the_chart_refuses_before_any_change(self):
        self.break_the_front()
        self.run_command("install", "--operator-reference", "CHANGE-1", refused="reuses loopback port 8100")
        self.assert_nothing_changed(None, None)

    def test_reopen_refuses_a_front_the_chart_refuses_before_any_change(self):
        # A stopped release renders no front, so Helm recorded the broken one.
        self.break_the_front()
        self.serving()
        self.release = stopped = self.operator.release_values(self.target, serve=False)
        self.run_command("install", refused="reuses loopback port 8100")
        self.assert_nothing_changed(stopped, self.digest)

    def test_upgrade_refuses_a_front_the_chart_refuses_before_any_change(self):
        self.serving()
        serving = self.release
        self.target["breg"]["package"] = {
            **self.target["breg"]["package"], "existingClaim": "candidate-package", "expectedDigest": "sha256:" + "c" * 64,
        }
        self.break_the_front()
        receipt = self.args.values.with_name("receipt.json")
        receipt.write_text("{}")
        self.run_command(
            "upgrade", "--backup-receipt", str(receipt), "--operator-reference", "CHANGE-2",
            refused="reuses loopback port 8100",
        )
        self.assert_nothing_changed(serving, self.digest)

    def test_adopt_restored_refuses_a_front_the_chart_refuses_before_any_change(self):
        self.break_the_front()
        receipt = self.args.values.with_name("receipt.json")
        receipt.write_text("{}")
        self.run_command(
            "adopt-restored", "--backup-receipt", str(receipt), "--confirm-original-fenced",
            refused="reuses loopback port 8100",
        )
        self.assert_nothing_changed(None, None)

    def test_reopen_after_stop(self):
        # OPERATIONS.md reopens a stopped release by running install again.
        self.serving()
        self.release = self.operator.release_values(self.target, serve=False)
        self.run_command("install")
        self.assertEqual(list(self.jobs.values()), ["plan", "status", "doctor"])
        self.assertEqual(self.applied, [(True, False, False), (True, True, True)])

    def test_review_door_tracks_install_stop_and_reopen(self):
        self.target["session"]["reviewDoor"] = {"enabled": True}
        self.target["casework"] = json.loads(run([YQ, "-o=json", ".casework", str(FIXTURE)], check=True).stdout)
        self.args.values.write_text(json.dumps(self.target))
        self.run_command("install", "--operator-reference", "CHANGE-1")
        self.assertEqual(self.review_ports, ["", "", "8131"])
        self.run_command("stop")
        self.assertEqual(self.review_ports[-2:], ["", ""])
        self.assertEqual(self.release["session"]["reviewDoor"], {"enabled": True})
        self.run_command("install")
        self.assertEqual(self.review_ports[-2:], ["", "8131"])


class OneTimeJobExampleTest(ChartTest):
    """The one-time Job of deploy/OPERATIONS.md, compared with the Job the chart renders."""

    GUIDE = CHART.parents[1] / "OPERATIONS.md"
    CATALOG = CHART.parents[2] / "crates" / "registry-cli-docs" / "catalog.json"
    TOOLS = {"breg": "bregctl", "messaging": "messagingctl"}
    # Stands in for k3s: converts the manifests as kubectl does, refuses empty
    # input, keeps what the example creates and records every call.
    K3S = r"""#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >> "$RECORD/calls"
case "$*" in
  "kubectl create --dry-run=client -f - -o json") "$YQ" "$CONVERT" -o=json | grep . ;;
  "kubectl create -f -") cat > "$RECORD/created.json" && [[ -s "$RECORD/created.json" ]] ;;
  *" get job "*) printf '%s' "$CONDITIONS" ;;
esac
"""
    # kubectl prints the objects one after the other, or as one List.
    CONVERSIONS = {
        "objects": ["eval", "."],
        "list": ["eval-all", '[.] | {"apiVersion": "v1", "kind": "List", "items": .}'],
    }

    def setUp(self):
        guide = self.GUIDE.read_text(encoding="utf-8")
        self.section = guide.split("### Restore a physical copy\n", 1)[1].split("\n### ", 1)[0]
        blocks = [block for block in re.findall(r"^```bash\n(.*?)^```$", self.section, re.M | re.S)
                  if "one_time_job() {" in block]
        self.assertEqual(len(blocks), 1, "the page needs one one-time Job example")
        self.example = blocks[0]
        self.uses = [
            (product, name, shlex.split(command))
            for product, name, command in re.findall(
                r"one_time_job (breg|messaging) (\S+) ([^`\n]+)", self.section)
        ]

    def run_example(self, product, name, command, conversion="objects", conditions="Complete",
                    base=(FIXTURE, WORKFLOW), overrides=None):
        """Run the example as the page shows it and return what it created and called."""
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        record = Path(directory.name)
        # The reader keeps Coordinator and Messaging off until BReg is adopted.
        layer = record / "overrides.json"
        layer.write_text(json.dumps(
            overrides or {"coordinator": {"serve": False}, "messaging": {"serve": False}}))
        self.values = (*base, layer)
        k3s = record / "k3s"
        k3s.write_text(self.K3S.replace('"$CONVERT"', shlex.join(self.CONVERSIONS[conversion])))
        k3s.chmod(0o755)
        script = self.example
        for shown, local in (
            ("/usr/local/lib/registry-stack/helm ", shlex.quote(HELM) + " "),
            ("VALUES=/srv/registry-directory/inputs/values.json\n",
             "VALUES=" + ",".join(map(str, self.values)) + "\n"),
        ):
            self.assertEqual(script.count(shown), 1, shown)
            script = script.replace(shown, local)
        result = run(
            ["bash", "-c", script + '\none_time_job "$@"\n', "example", product, name, *command],
            cwd=CHART.parents[2],
            env={"PATH": f"{record}:{os.environ['PATH']}", "HOME": str(record), "RECORD": str(record),
                 "YQ": YQ, "CONDITIONS": conditions},
        )
        created = run(["jq", "-s", "."], input=(record / "created.json").read_text(), check=True)
        return result, json.loads(created.stdout), (record / "calls").read_text().splitlines()

    def chart_job(self, product, name):
        """What the chart itself renders for the operator's release and namespace."""
        return render(
            NO_SERVE + ["--set", "session.serve=false", "--set", "application.serve=false"]
            + operation(product, name, "status"),
            f"templates/{product}-operation-job.yaml",
            values=self.values, release="directory", namespace="directory",
        )

    def test_the_example_changes_only_the_command_and_one_volume(self):
        commands = {
            "breg": ["history", "erase", "--request-file", "/etc/breg-secrets/erase-001.json", "--apply"],
            "messaging": ["messages", "settle", "message with spaces", "--outcome", "sent"],
        }
        for product, command in commands.items():
            for conversion in self.CONVERSIONS:
                with self.subTest(product=product, conversion=conversion):
                    result, created, _ = self.run_example(product, "once-001", command, conversion)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    expected = self.chart_job(product, "once-001")
                    job = named(expected, "Job", f"directory-registry-stack-{product}-once-001")
                    args = container(job, self.TOOLS[product])["args"]
                    at = args.index("status")
                    args[at:at + 1] = command
                    if product == "breg":
                        source = volumes(job)["migration-secret-source"]
                        self.assertEqual(source.pop("secret"),
                                         {"secretName": "breg-migration-inputs", "defaultMode": 444})
                        source["projected"] = {"defaultMode": 444, "sources": [
                            {"secret": {"name": "breg-migration-inputs"}},
                            {"secret": {"name": "directory-one-time", "optional": True}},
                        ]}
                    self.assertEqual(created, expected)
                    self.assert_invariants(created, f"{product} one-time Job")

    def test_the_example_renders_from_values_that_serve_session_and_the_page_host(self):
        result, created, _ = self.run_example(
            "breg", "once-001", ["hook", "list"], base=(ONE_HOST,),
            overrides={"breg": {"migrationSecrets": {"secretName": "breg-migration-v1"}}},
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("hook", container(of_kind(created, "Job")[0], "bregctl")["args"])

    def test_the_example_waits_for_its_job_and_shows_the_report(self):
        for conditions, code in (("SuccessCriteriaMet Complete", 0), ("FailureTarget Failed", 1)):
            with self.subTest(conditions=conditions):
                result, created, calls = self.run_example(
                    "breg", "hooks-001", ["hook", "list"], conditions=conditions)
                self.assertEqual(result.returncode, code, result.stderr)
                job = of_kind(created, "Job")[0]["metadata"]["name"]
                policy = of_kind(created, "NetworkPolicy")[0]["metadata"]["name"]
                self.assertEqual(calls[2:], [
                    f"kubectl -n directory get job {job} -o jsonpath={{.status.conditions[*].type}}",
                    f"kubectl -n directory logs job/{job} --all-containers",
                    f"kubectl -n directory delete networkpolicy {policy} --ignore-not-found",
                ])

    def test_every_one_time_job_on_the_page_renders_and_names_a_real_command(self):
        commands = {}

        def collect(node):
            if isinstance(node, dict):
                if "invocation" in node:
                    commands[node["invocation"]] = {
                        option["display"].split()[0] for option in node.get("options", [])}
                for value in node.values():
                    collect(value)
            elif isinstance(node, list):
                for value in node:
                    collect(value)

        collect(json.loads(self.CATALOG.read_text(encoding="utf-8")))
        self.assertTrue(self.uses)
        names = [name for _, name, _ in self.uses]
        self.assertEqual(len(names), len(set(names)), "each Job on the page needs its own name")
        for product, name, command in self.uses:
            with self.subTest(name=name):
                words = [word for word in command if not word.startswith("-")][:2]
                self.assertEqual(command[:2], words)
                options = commands[" ".join([self.TOOLS[product], *words])]
                self.assertIn("--runtime-config", options)
                used = {word for word in command if word.startswith("--")}
                self.assertLessEqual(used, options)
                result, _, _ = self.run_example(product, name, command)
                self.assertEqual(result.returncode, 0, result.stderr)
                if "--request-file" in command:
                    request = Path(command[command.index("--request-file") + 1])
                    job = named(self.chart_job(product, name), "Job", f"directory-registry-stack-{product}-{name}")
                    mount = mounts(container(job, self.TOOLS[product]))["secret-private"]
                    self.assertEqual(str(request.parent), mount["mountPath"])
                    self.assertRegex(
                        self.section,
                        rf"create secret generic directory-one-time --from-file=/\S*/{re.escape(request.name)}\n")

    def test_the_page_repeats_what_it_can_before_breg_serves(self):
        adopt = self.section.index("adopt-restored --confirm-original-fenced --physical-copy")
        steps = {" ".join(command[:2]): self.section.index(f"{name} {command[0]}")
                 for _, name, command in reversed(self.uses)}
        for before in ("history erase", "hook list", "hook discard", "external-projection purge",
                       "messages park-restored"):
            self.assertLess(steps[before], adopt, before)
        # Adoption holds the Record timers, so their state shows only after it.
        self.assertGreater(steps["timer status"], adopt)


class EvidenceStatusReconcileTest(ChartTest):
    """The scheduled credential status reconciliation beside Evidence."""

    NAME = "pilot-registry-stack-evidence-status-reconcile"
    SCHEDULE = ["--set-string", "evidence.credentialStatus.reconcile.schedule=17 3 * * *"]
    EXTRACT = "/run/registry-status-extract/extract.jsonl"

    @classmethod
    def setUpClass(cls):
        cls.docs = render(cls.SCHEDULE)
        cls.cron = named(cls.docs, "CronJob", cls.NAME)
        cls.job = cron_job(cls.cron)
        cls.extract = [c for c in init_containers(cls.job) if c["name"] == "status-extract"][0]
        cls.reconcile = container(cls.job, "reconcile")

    def test_off_by_default_and_without_a_schedule(self):
        self.assertEqual(render(values=()), [])
        self.assertEqual(of_kind(render(), "CronJob"), [])
        disabled = render(
            self.SCHEDULE + ["--set", "evidence.enabled=false", "--set", "evidence.serve=false"]
        )
        self.assertEqual(of_kind(disabled, "CronJob"), [])

    def test_scheduled_render_keeps_the_chart_invariants(self):
        self.assert_invariants(self.docs, "status-reconcile")

    def test_one_run_at_a_time_and_no_retry(self):
        spec = self.cron["spec"]
        self.assertEqual(spec["schedule"], "17 3 * * *")
        self.assertEqual(spec["concurrencyPolicy"], "Forbid")
        self.assertEqual(self.job["spec"]["backoffLimit"], 0)
        # A hung run ends, so Forbid never holds back every later run.
        self.assertEqual(self.job["spec"]["activeDeadlineSeconds"], 3600)
        self.assertEqual(pod_spec(self.job)["restartPolicy"], "Never")
        self.assertIs(pod_spec(self.job)["automountServiceAccountToken"], False)

    def test_extract_stays_in_one_memory_volume_both_steps_share(self):
        self.assertEqual(
            volumes(self.job)["extract"]["emptyDir"], {"medium": "Memory", "sizeLimit": "64Mi"}
        )
        path = "/run/registry-status-extract"
        self.assertEqual(mounts(self.extract)["extract"]["mountPath"], path)
        self.assertEqual(mounts(self.reconcile)["extract"]["mountPath"], path)

    def test_extract_step_runs_bregctl_with_a_private_key_jwt(self):
        self.assertEqual(self.extract["image"], "ghcr.io/registrystack/breg@sha256:" + "a" * 64)
        self.assertEqual(self.extract["command"], ["/usr/local/bin/bregctl"])
        self.assertEqual(
            self.extract["args"],
            [
                "data", "status-extract",
                "--package", "/var/lib/breg/package",
                "--breg-url", "https://api.registry.example",
                "--token-endpoint", "https://issuer.registry.example/oauth2/token",
                "--client-id", "evidence-status-reconcile",
                "--issuer", "https://issuer.registry.example",
                "--resource", "https://api.registry.example",
                "--scope", "registry.licence.export",
                "--client-key-file", "/run/secrets/status-extract/private.jwk",
                "--record-type", "licence",
                "--profile", "status-export",
                "--field", "licence_number",
                "--status-field", "licence_status",
                "--publisher", "https://api.registry.example/registry",
                "--mapping", "licence-status",
                "--output", self.EXTRACT,
            ],
        )
        self.assertEqual(mounts(self.extract)["package"]["mountPath"], "/var/lib/breg/package")
        self.assertIs(mounts(self.extract)["package"]["readOnly"], True)
        self.assertEqual(claims(self.job)["package"], "breg-package")

    def test_reconcile_step_runs_evidence_on_the_extract(self):
        self.assertEqual(self.reconcile["image"], "ghcr.io/registrystack/evidence@sha256:" + "1" * 64)
        self.assertEqual(self.reconcile["command"], ["/usr/local/bin/evidence"])
        self.assertEqual(
            self.reconcile["args"],
            [
                "credential-status", "reconcile",
                "--runtime-config", "/etc/registry-evidence/runtime.yaml",
                "--requirement", "licence-status",
                "--extract", self.EXTRACT,
            ],
        )
        self.assertEqual(
            {m: mounts(self.reconcile)[m]["mountPath"] for m in mounts(self.reconcile)},
            {
                "runtime-private": "/etc/registry-evidence/runtime.yaml",
                "secret-private": "/run/secrets/registry-evidence",
                "bundle": "/etc/registry-evidence/bundle",
                "audit": "/var/lib/registry-evidence/audit",
                "extract": "/run/registry-status-extract",
            },
        )

    def test_client_key_and_evidence_secrets_never_meet(self):
        sources = {
            name: v["secret"]["secretName"] for name, v in volumes(self.job).items() if "secret" in v
        }
        self.assertEqual(
            sorted(sources.values()), ["evidence-runtime-inputs", "evidence-status-reconcile-jwk"]
        )
        self.assertEqual(
            volumes(self.job)[
                next(n for n, s in sources.items() if s == "evidence-status-reconcile-jwk")
            ]["secret"]["items"],
            [{"key": "private.jwk", "path": "private.jwk"}],
        )

        def reach(secret):
            """The Secret volume and every volume a staging step copies it into."""
            volume = next(n for n, s in sources.items() if s == secret)
            staged = set()
            for c in init_containers(self.job):
                if volume in mounts(c):
                    staged |= writable(c)
            return {volume} | staged

        key = reach("evidence-status-reconcile-jwk")
        runtime = reach("evidence-runtime-inputs")
        self.assertEqual(key & runtime, set())
        for c in init_containers(self.job) + containers(self.job):
            self.assertFalse(
                set(mounts(c)) & key and set(mounts(c)) & runtime,
                f"{c['name']} sees both the client key and the Evidence secrets",
            )
        self.assertTrue(set(mounts(self.extract)) & key)
        self.assertFalse(set(mounts(self.extract)) & runtime)
        self.assertTrue(set(mounts(self.reconcile)) & runtime)
        self.assertFalse(set(mounts(self.reconcile)) & key)

    def test_a_private_ca_reaches_the_extract_step_only(self):
        for c in init_containers(self.job) + containers(self.job):
            self.assertNotIn("SSL_CERT_FILE", env(c), c["name"])
        docs = render(
            self.SCHEDULE
            + ["--set-string", "evidence.credentialStatus.reconcile.caBundleKey=private-ca.pem"]
        )
        job = cron_job(named(docs, "CronJob", self.NAME))
        self.assertEqual(
            volumes(job)["client-key-source"]["secret"]["items"],
            [{"key": "private.jwk", "path": "private.jwk"}, {"key": "private-ca.pem", "path": "ca.pem"}],
        )
        stage = [c for c in init_containers(job) if c["name"] == "stage-client-key"][0]
        self.assertIn(
            "cp /staging/client-key/ca.pem /work/client-key/private/ca.pem", stage["args"][0]
        )
        extract = [c for c in init_containers(job) if c["name"] == "status-extract"][0]
        self.assertEqual(env(extract)["SSL_CERT_FILE"], "/run/secrets/status-extract/ca.pem")
        for c in init_containers(job) + containers(job):
            if c["name"] != "status-extract":
                self.assertNotIn("SSL_CERT_FILE", env(c), c["name"])

    def test_no_container_takes_an_access_token_file(self):
        for c in init_containers(self.job) + containers(self.job):
            self.assertNotIn("--access-token-file", c.get("command", []) + c.get("args", []))
            self.assertNotIn("--access-token-file", json.dumps(c))

    def test_network_policy_admits_dns_evidence_dependencies_and_breg_only(self):
        policy = named(self.docs, "NetworkPolicy", self.NAME)["spec"]
        self.assertEqual(
            policy["podSelector"]["matchLabels"]["app.kubernetes.io/component"],
            "evidence-status-reconcile",
        )
        self.assertEqual(pod_labels(self.job)["app.kubernetes.io/component"], "evidence-status-reconcile")
        self.assertEqual(policy["ingress"], [])
        peers = [(rule["to"], rule["ports"]) for rule in policy["egress"]]
        self.assertEqual(len(peers), 3)
        self.assertEqual(peers[0][1], [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}])
        self.assertEqual(
            peers[1:],
            [
                ([{"ipBlock": {"cidr": "203.0.113.0/25"}}], [{"protocol": "TCP", "port": 443}]),
                ([{"ipBlock": {"cidr": "203.0.113.250/32"}}], [{"protocol": "TCP", "port": 443}]),
            ],
        )
        open_policy = render(self.SCHEDULE + ["--set", "evidence.networkPolicy.enabled=false"])
        self.assertEqual(
            [p for p in of_kind(open_policy, "NetworkPolicy") if p["metadata"]["name"] == self.NAME], []
        )

    def test_status_database_egress_is_an_ordinary_dependency_peer(self):
        database = {"to": {"ipBlock": {"cidr": "10.20.0.5/32"}}, "ports": [{"protocol": "TCP", "port": 5432}]}
        docs = render(
            self.SCHEDULE + ["--set-json", f"evidence.networkPolicy.dependencyEgress=[{json.dumps(database)}]"]
        )
        expected = {"to": [database["to"]], "ports": database["ports"]}
        for name in ("pilot-registry-stack-evidence", self.NAME):
            self.assertIn(expected, named(docs, "NetworkPolicy", name)["spec"]["egress"], name)

    def test_schema_refuses_inline_secrets_and_an_incomplete_block(self):
        prefix = "evidence.credentialStatus.reconcile"
        self.assert_refused(
            self.SCHEDULE + ["--set-string", f"{prefix}.privateJwk=eyJrdHkiOiJPS1AifQ"], "privateJwk"
        )
        self.assert_refused(
            self.SCHEDULE + ["--set-string", f"{prefix}.privateJwkSecretName="], "privateJwkSecretName"
        )
        self.assert_refused(self.SCHEDULE + ["--set-json", f"{prefix}.fields=[]"], "fields")
        self.assert_refused(self.SCHEDULE + ["--set-json", f"{prefix}.scopes=[]"], "scopes")
        self.assert_refused(self.SCHEDULE + ["--set-string", f"{prefix}.requirement="], "requirement")
        self.assert_refused(
            self.SCHEDULE + ["--set-string", f"{prefix}.bregUrl=http://pilot-registry-stack-breg:8080"],
            "bregUrl",
        )
        self.assert_refused(
            self.SCHEDULE + ["--set", "breg.enabled=false", "--set", "breg.serve=false",
                             "--set-string", "breg.package.existingClaim="],
            "/breg/package/existingClaim",
        )


class EvidenceOid4vpChartTest(unittest.TestCase):
    """Contract tests for the opt-in Evidence OpenID4VP verifier workload."""

    def base_values(self):
        return {
            "staging": {
                "image": {
                    "repository": "busybox",
                    "digest": DIGEST_A,
                }
            },
            "evidenceOid4vp": {
                "enabled": True,
                "serve": True,
                "image": {
                    "repository": "ghcr.io/registrystack/evidence-oid4vp",
                    "digest": "sha256:" + "9" * 64,
                },
                "runtimeConfig": {
                    "configMapName": "evidence-oid4vp-runtime",
                    "key": "runtime.yaml",
                },
                "runtimeSecrets": {
                    "secretName": "evidence-oid4vp-secrets",
                },
                "audit": {
                    "existingClaim": "evidence-oid4vp-audit",
                },
                "ingress": {
                    "enabled": True,
                    "className": "traefik",
                    "host": "verifier.registry.example",
                    "tls": {"secretName": "evidence-oid4vp-tls"},
                },
                "networkPolicy": {
                    "ingress": [
                        {
                            "namespaceSelector": {
                                "matchLabels": {
                                    "kubernetes.io/metadata.name": "ingress-system"
                                }
                            }
                        }
                    ],
                    "serviceCallers": [
                        {
                            "podSelector": {
                                "matchLabels": {
                                    "app.kubernetes.io/component": "permits-portal"
                                }
                            }
                        }
                    ],
                    "dependencyEgress": [
                        {
                            "to": {"ipBlock": {"cidr": "203.0.113.10/32"}},
                            "ports": [{"protocol": "TCP", "port": 443}],
                        }
                    ],
                },
            },
        }

    def test_evidence_oid4vp_is_off_by_default(self):
        docs = render(values=())
        self.assertEqual(docs, [])
        complete_docs = render()
        self.assertFalse(
            any("evidence-oid4vp" in doc["metadata"]["name"] for doc in complete_docs)
        )

    def test_evidence_oid4vp_deployment_service_ingress_and_network_policy(self):
        with tempfile_values(self.base_values()) as values_path:
            docs = render(values=(values_path,))
        Invariants().check(self, docs, "evidence-oid4vp")

        deployment = named(docs, "Deployment", "pilot-registry-stack-evidence-oid4vp")
        self.assertEqual(deployment["spec"]["replicas"], 1)
        self.assertEqual(deployment["spec"]["strategy"]["type"], "Recreate")
        self.assertEqual(claims(deployment), {"audit": "evidence-oid4vp-audit"})
        self.assertEqual(secret_names(deployment), {"evidence-oid4vp-secrets"})

        main = container(deployment, "evidence-oid4vp")
        self.assertEqual(
            main["args"],
            ["serve", "--runtime-config", "/etc/registry-evidence-oid4vp/runtime.yaml"],
        )
        self.assertEqual(
            main["ports"],
            [{"name": "http", "containerPort": 8095, "protocol": "TCP"}],
        )
        self.assertEqual(main["livenessProbe"]["httpGet"], {"path": "/health", "port": "http"})
        self.assertEqual(main["readinessProbe"]["httpGet"], {"path": "/ready", "port": "http"})
        main_mounts = mounts(main)
        self.assertEqual(
            main_mounts["runtime-private"]["mountPath"],
            "/etc/registry-evidence-oid4vp/runtime.yaml",
        )
        self.assertTrue(main_mounts["runtime-private"]["readOnly"])
        self.assertEqual(
            main_mounts["secret-private"]["mountPath"],
            "/run/secrets/evidence-oid4vp",
        )
        self.assertTrue(main_mounts["secret-private"]["readOnly"])
        self.assertEqual(
            main_mounts["audit"]["mountPath"],
            "/var/lib/registry-evidence-oid4vp",
        )
        self.assertEqual(writable(main), {"audit"})

        service = named(docs, "Service", "pilot-registry-stack-evidence-oid4vp")
        self.assertEqual(service["spec"]["type"], "ClusterIP")
        self.assertEqual(
            service["spec"]["ports"],
            [{"name": "http", "port": 8095, "targetPort": "http", "protocol": "TCP"}],
        )

        ingress = named(docs, "Ingress", "pilot-registry-stack-evidence-oid4vp")
        self.assertEqual(
            ingress["spec"]["tls"],
            [{"hosts": ["verifier.registry.example"], "secretName": "evidence-oid4vp-tls"}],
        )
        paths = [
            (entry["path"], entry["pathType"])
            for entry in ingress["spec"]["rules"][0]["http"]["paths"]
        ]
        self.assertEqual(
            paths,
            [
                ("/v1/requests", "Prefix"),
                ("/v1/responses", "Prefix"),
                ("/.well-known/did.json", "Exact"),
                ("/v1/jwks", "Exact"),
            ],
        )

        policy = named(docs, "NetworkPolicy", "pilot-registry-stack-evidence-oid4vp")["spec"]
        self.assertEqual(policy["policyTypes"], ["Ingress", "Egress"])
        self.assertEqual(
            policy["ingress"],
            [
                {
                    "from": [
                        {
                            "namespaceSelector": {
                                "matchLabels": {
                                    "kubernetes.io/metadata.name": "ingress-system"
                                }
                            }
                        },
                        {
                            "podSelector": {
                                "matchLabels": {
                                    "app.kubernetes.io/component": "permits-portal"
                                }
                            }
                        },
                    ],
                    "ports": [{"protocol": "TCP", "port": 8095}],
                }
            ],
        )
        self.assertEqual(
            policy["egress"][1],
            {
                "to": [{"ipBlock": {"cidr": "203.0.113.10/32"}}],
                "ports": [{"protocol": "TCP", "port": 443}],
            },
        )

    def test_evidence_oid4vp_optional_ca_bundle_and_ingress_toggles(self):
        values = self.base_values()
        values["evidenceOid4vp"]["caBundleKey"] = "issuer-ca.pem"
        values["evidenceOid4vp"]["ingress"]["exposeDidDocument"] = False
        values["evidenceOid4vp"]["ingress"]["exposeJwks"] = False
        with tempfile_values(values) as values_path:
            docs = render(values=(values_path,))
        deployment = named(docs, "Deployment", "pilot-registry-stack-evidence-oid4vp")
        main = container(deployment, "evidence-oid4vp")
        self.assertEqual(
            env(main).get("SSL_CERT_FILE"),
            "/run/secrets/evidence-oid4vp/issuer-ca.pem",
        )
        ingress = named(docs, "Ingress", "pilot-registry-stack-evidence-oid4vp")
        paths = [
            (entry["path"], entry["pathType"])
            for entry in ingress["spec"]["rules"][0]["http"]["paths"]
        ]
        self.assertEqual(
            paths,
            [
                ("/v1/requests", "Prefix"),
                ("/v1/responses", "Prefix"),
            ],
        )

    def test_evidence_oid4vp_and_evidence_wire_mutual_network_policy(self):
        values = self.base_values()
        with tempfile_values(values) as values_path:
            docs = render(values=(FIXTURE, values_path))
        Invariants().check(self, docs, "evidence-and-oid4vp")

        oid4vp_policy = named(docs, "NetworkPolicy", "pilot-registry-stack-evidence-oid4vp")["spec"]
        evidence_selector = {
            "podSelector": {
                "matchLabels": {
                    "app.kubernetes.io/name": "registry-stack",
                    "app.kubernetes.io/instance": RELEASE,
                    "app.kubernetes.io/component": "evidence",
                }
            }
        }
        self.assertIn(evidence_selector, oid4vp_policy["ingress"][0]["from"])

        evidence_policy = named(docs, "NetworkPolicy", "pilot-registry-stack-evidence")["spec"]
        oid4vp_egress = {
            "to": [
                {
                    "podSelector": {
                        "matchLabels": {
                            "app.kubernetes.io/name": "registry-stack",
                            "app.kubernetes.io/instance": RELEASE,
                            "app.kubernetes.io/component": "evidence-oid4vp",
                        }
                    }
                }
            ],
            "ports": [{"protocol": "TCP", "port": 8095}],
        }
        self.assertIn(oid4vp_egress, evidence_policy["egress"])

    def test_evidence_oid4vp_schema_rejects_inline_secrets_and_incomplete_serving(self):
        values = self.base_values()
        values["evidenceOid4vp"]["runtimeSecrets"]["inlineKey"] = "not-allowed"
        with tempfile_values(values) as values_path:
            result = helm_template((), values=(values_path,))
        self.assertNotEqual(result.returncode, 0)

        values = self.base_values()
        values["evidenceOid4vp"]["enabled"] = False
        with tempfile_values(values) as values_path:
            result = helm_template((), values=(values_path,))
        self.assertNotEqual(result.returncode, 0)

        values = self.base_values()
        values["evidenceOid4vp"]["runtimeSecrets"]["secretName"] = ""
        with tempfile_values(values) as values_path:
            result = helm_template((), values=(values_path,))
        self.assertNotEqual(result.returncode, 0)


class tempfile_values:
    """A JSON values file for one render."""

    def __init__(self, values):
        import tempfile

        self.file = tempfile.NamedTemporaryFile("w", suffix=".json")
        json.dump(values, self.file)
        self.file.flush()

    def __enter__(self):
        return Path(self.file.name)

    def __exit__(self, *exc):
        self.file.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
