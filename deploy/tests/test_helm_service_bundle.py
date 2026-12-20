import hashlib
import json
import os
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path
from unittest.mock import patch

from test_one_host_config import COMPOSE_SESSION, FAKE_SESSION

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from helm_service_bundle import BundleError, check_exported_functions, check_upstream_targets

DEPLOY = Path(__file__).resolve().parents[1]
SCRIPT = DEPLOY / "helm_service_bundle.py"
REFERENCE = DEPLOY.parent / "products/platform/examples/service-previews/business-registration/service.yaml"
SERVICE = "register-business"
PACKAGE = "sha256:" + "a" * 64
RUNTIME = "registry.example:5000/registry-service-runtime@sha256:" + "b" * 64

FAKE_TOOL = textwrap.dedent("""\
    #!/usr/bin/env python3
    import json, os, pathlib, sys

    tool = pathlib.Path(sys.argv[0]).name
    args = sys.argv[1:]
    with open(os.environ["HELM_BUNDLE_TEST_LOG"], "a") as log:
        values = json.load(sys.stdin) if tool == "helm" else None
        print(json.dumps([tool, args, values]), file=log)
    if tool == "helm":
        if os.environ.get("HELM_BUNDLE_TEST_REFUSE") == "helm":
            print("private-fixture-value", file=sys.stderr)
            sys.exit(1)
        print("apiVersion: v1\\nkind: List\\nitems: []")
    elif tool == "yq" and pathlib.Path(args[-1]).name == "Chart.yaml":
        print(json.dumps({"apiVersion": "v2", "name": "registry-stack", "version": "0.1.0"}))
    elif tool == "yq" and ".deployment" in args:
        print(json.dumps(json.load(sys.stdin)["deployment"]))
    elif tool == "yq":
        print(json.dumps({
            "modules": [{"id": "businesses", "product": "breg", "upstream": {"cluster": "registry"}}],
            "pages": [{"upstream": {"cluster": "pages"}}],
            "functions": {"serviceId": "register-business"},
        }))
    elif "plan" in args:
        print(pathlib.Path(os.environ["HELM_BUNDLE_TEST_PLAN"]).read_text())
    elif "access-report" in args:
        print(pathlib.Path(os.environ["HELM_BUNDLE_TEST_PLAN"]).with_name("access.json").read_text())
    elif "session-functions" in args and "--check" in args:
        if os.environ.get("HELM_BUNDLE_TEST_REFUSE") == "session":
            sys.exit(1)
        print('{"ok": true}')
    else:
        sys.exit(1)
""")


def unsupported_bundle_message(product):
    """Coordinator needs its reviewed runtime. The others need the ordinary procedure."""
    if product == "coordinator":
        return ("Reviewed Helm service bundles include coordinator only with its reviewed runtime. "
                "Pass --coordinator-runtime with the reviewed Coordinator runtime.yaml to helm_service_bundle.py.")
    return f"Reviewed Helm service bundles do not support {product}."


def sha256(data):
    return hashlib.sha256(data).hexdigest()


class HelmServiceBundleTest(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(prefix="helm-service-bundle-test-")
        self.addCleanup(scratch.cleanup)
        self.scratch = Path(scratch.name)
        self.output = self.scratch / "output"
        self.log = self.scratch / "tool-calls.jsonl"
        self.service = self.scratch / "service.yaml"
        self.plan = self.scratch / "plan.json"
        self.values_file = self.scratch / "settings.json"
        self.identity = self.scratch / "identity.json"
        self.bundle = self.scratch / "preview"
        self.report = self.scratch / "preview-report.json"
        self.service.write_bytes(REFERENCE.read_bytes())
        self.identity.write_text('{"privateFixture": "private-fixture-value"}', encoding="utf-8")
        self.declaration_digest = sha256(self.service.read_bytes())
        self.products = [
            {"id": "businesses", "product": "breg", "project": "/opaque/project"},
            {"id": "review", "product": "casework", "project": "/opaque/review"},
        ]
        self.write_plan()
        self.values = {
            "breg": {"package": {"expectedDigest": PACKAGE, "existingClaim": "breg-package"}},
            "casework": {"enabled": True, "serve": True},
            "session": {
                "runtimeConfig": {"configMapName": "front"},
                "gateway": {"config": {"configMapName": "front"}, "tls": {"secretName": "gateway-tls"}},
                "upstreams": [
                    {"cluster": "registry", "listenPort": 8100, "target": "breg"},
                    {"cluster": "pages", "listenPort": 8200, "target": "pages"},
                    {"cluster": "functions", "listenPort": 8300, "target": "functions"},
                ],
            },
            "application": {
                "publicOrigin": "https://127.0.0.1:8443",
                "bundle": {"existingClaim": "application-bundle"},
            },
        }
        self.bundle.mkdir()
        (self.bundle / "web").mkdir()
        (self.bundle / "web/index.html").write_text("<h1>Register a business</h1>", encoding="utf-8")
        (self.bundle / "functions").mkdir()
        (self.bundle / f"functions/{SERVICE}.mjs").write_text("export default () => {}", encoding="utf-8")
        (self.bundle / "manifest.json").write_text(json.dumps({
            "serviceId": SERVICE, "declarationDigest": self.declaration_digest,
            "functions": [{"id": SERVICE, "entry": f"functions/{SERVICE}.mjs",
                           "secrets": [], "timeoutSeconds": 10, "bodyBytes": 1048576,
                           "concurrency": {"perCaller": 8, "total": 32}}],
            "functionProducts": {SERVICE: ["businesses"]},
            "staticOutput": "web",
        }), encoding="utf-8")
        self.access = self.scratch / "access.json"
        self.access.write_text(json.dumps({
            "reportVersion": 1, "declarationDigest": "sha256:" + self.declaration_digest,
            "identities": [], "functions": [{"id": SERVICE, "limits": {
                "timeoutSeconds": 10, "bodyBytes": 1048576, "perCaller": 8, "total": 32,
            }}],
        }), encoding="utf-8")
        (self.bundle / "access-report.json").write_bytes(self.access.read_bytes())
        self.write_preview_report()
        for name, source in (("rstack", FAKE_TOOL), ("helm", FAKE_TOOL), ("yq", FAKE_TOOL),
                             ("registry-session", FAKE_SESSION)):
            executable = self.scratch / name
            executable.write_text(source, encoding="utf-8")
            executable.chmod(0o755)

    def write_preview_report(self):
        pairs = sorted(
            (path.relative_to(self.bundle).as_posix(), sha256(path.read_bytes()))
            for path in self.bundle.rglob("*") if path.is_file()
        )
        self.preview_digest = sha256(json.dumps(pairs, separators=(",", ":")).encode())
        self.report.write_text(json.dumps({
            "status": "exported", "bundleDigest": self.preview_digest,
            "declarationDigest": self.declaration_digest, "files": [name for name, _ in pairs],
        }), encoding="utf-8")

    def write_plan(self, *, deployment_digest=None, ui_output="dist"):
        self.plan.write_text(json.dumps({
            "service": {"publicService": SERVICE, "manifest": "manifest.yaml"},
            "ui": {"project": "web", "output": ui_output},
            "deploymentDeclarationDigest": self.declaration_digest if deployment_digest is None else deployment_digest,
            "products": self.products, "functions": {SERVICE: f"functions/{SERVICE}/index.ts"},
            "functionAccess": {SERVICE: {"asCaller": ["businesses"], "secrets": [], "connections": []}},
        }), encoding="utf-8")

    def generate(self, *, refuse=None, coordinator=None, image=None):
        self.values_file.write_text(json.dumps(self.values), encoding="utf-8")
        env = {**os.environ, "HELM_BUNDLE_TEST_LOG": str(self.log),
               "HELM_BUNDLE_TEST_PLAN": str(self.plan), "FAKE_SESSION_LOG": str(self.scratch / "session-log")}
        env.pop("FAKE_SESSION_REFUSE", None)
        if refuse:
            env["HELM_BUNDLE_TEST_REFUSE"] = refuse
        return subprocess.run([
            sys.executable, "-B", str(SCRIPT),
            "--service", str(self.service), "--values", str(self.values_file),
            "--session-runtime", str(COMPOSE_SESSION), "--identity-receipt", str(self.identity),
            "--preview-bundle", str(self.bundle), "--preview-report", str(self.report),
            "--namespace", "directory", "--release", "registry", "--database-id", "businesses",
            "--output", str(self.output), "--rstack-bin", str(self.scratch / "rstack"),
            "--session-bin", str(self.scratch / "registry-session"), "--helm-bin", str(self.scratch / "helm"),
            "--yq-bin", str(self.scratch / "yq"),
            *(["--coordinator-runtime", str(coordinator)] if coordinator else []),
            *(["--service-runtime-image", image] if image is not None else []),
        ], env=env, capture_output=True, text=True, check=False)

    def test_service_runtime_pins_the_compiled_inventory_and_bundle(self):
        result = self.generate(image=RUNTIME)
        self.assertEqual(result.returncode, 0, result.stderr)
        values = json.loads((self.output / "values.json").read_text())
        self.assertEqual(values["serviceRuntime"], {
            "products": ["breg", "casework"], "declarationDigest": self.declaration_digest,
            "repository": RUNTIME.split("@")[0], "digest": RUNTIME.split("@")[1],
        })
        self.assertEqual(json.loads(values["functions"]["manifest"])["declarationDigest"], self.declaration_digest)
        manifest = json.loads((self.output / "bundle.json").read_text())
        self.assertEqual(manifest["files"]["values.json"], sha256((self.output / "values.json").read_bytes()))
        self.assertNotIn("dev.yaml", self.log.read_text())

    def test_service_runtime_rejects_a_second_inventory_or_mutable_image(self):
        for image in ("repo/name:latest", RUNTIME.replace("runtime@", "runtime:tag@"),
                      RUNTIME.split("@")[0] + "@sha256:" + "0" * 64, "https://" + RUNTIME):
            with self.subTest(image=image):
                self.assert_rejected("digest-pinned", image=image)
        self.values["serviceRuntime"] = {"products": ["breg"]}
        self.assert_rejected("Remove serviceRuntime")
        self.assert_rejected("Remove serviceRuntime", image=RUNTIME)

    def test_service_runtime_refuses_rehashed_functions_with_different_grants(self):
        path = self.bundle / "manifest.json"
        original = json.loads(path.read_text())
        for changes in (
            {"functions": []}, {"functions": original["functions"] * 2},
            {"functionProducts": {SERVICE: ["review"]}},
            {"functionServiceProducts": {SERVICE: {"role": "machine", "products": ["review"]}}},
            {"functions": [dict(original["functions"][0], secrets=["extra"])]},
            {"connections": {"extra": {"kind": "postgres"}}},
            {"store": {"collections": ["extra"]}},
            {"functions": [dict(original["functions"][0], timeoutSeconds=0)]},
            {"functions": [dict(original["functions"][0], bodyBytes=None)]},
            {"functions": [dict(original["functions"][0], concurrency={"perCaller": 2, "total": 1})]},
        ):
            with self.subTest(changes=changes):
                path.write_text(json.dumps({**original, **changes}))
                self.write_preview_report()
                self.assert_rejected("Functions", image=RUNTIME)

    def test_native_rollback_keeps_the_compiled_function_grants_and_limits(self):
        path = self.bundle / "manifest.json"
        original = json.loads(path.read_text())
        for changes in (
            {"functionProducts": {SERVICE: ["businesses", "review"]}},
            {"functions": [dict(original["functions"][0], timeoutSeconds=11)]},
        ):
            with self.subTest(changes=changes):
                path.write_text(json.dumps({**original, **changes}))
                self.write_preview_report()
                self.assert_rejected("Functions")

    def test_service_runtime_matches_effective_limits_even_after_rehashing_the_export(self):
        path = self.bundle / "manifest.json"
        original = json.loads(path.read_text())
        stream = {"idleSeconds": 2, "maximumSeconds": 900, "productCalls": False}
        for changes in (
            {"timeoutSeconds": 11}, {"bodyBytes": 512}, {"concurrency": {"perCaller": 9, "total": 32}},
            {"concurrency": {"perCaller": 8, "total": 33}}, {"stream": stream},
        ):
            with self.subTest(changes=changes):
                item = dict(original["functions"][0], **changes)
                path.write_text(json.dumps({**original, "functions": [item]}))
                self.write_preview_report()
                self.assert_rejected("Functions", image=RUNTIME)

        # Rehashing the bundled report to agree with a changed manifest is insufficient.
        report = json.loads(self.access.read_text())
        report["functions"][0]["limits"]["stream"] = stream
        (self.bundle / "access-report.json").write_text(json.dumps(report))
        self.write_preview_report()
        self.assert_rejected("Functions", image=RUNTIME)
        self.access.write_text(json.dumps(report))
        result = self.generate(image=RUNTIME)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_service_runtime_refuses_an_access_report_from_a_different_declaration(self):
        report = json.loads(self.access.read_text())
        report["declarationDigest"] = "sha256:" + "f" * 64
        self.access.write_text(json.dumps(report))
        (self.bundle / "access-report.json").write_bytes(self.access.read_bytes())
        self.write_preview_report()
        self.assert_rejected("Functions", image=RUNTIME)

    def test_service_runtime_checks_the_node_hosts_function_limits(self):
        manifest = json.loads((self.bundle / "manifest.json").read_text())
        plan = json.loads(self.plan.read_text())
        item = manifest["functions"][0]
        stream = {"idleSeconds": 2, "maximumSeconds": 900, "productCalls": False}
        check_exported_functions(plan, {**manifest, "functions": [
            dict(item, concurrency={"perCaller": 64, "total": 256}, timeoutSeconds=900,
                 bodyBytes=8 * 1024 * 1024, stream=stream),
        ]}, {})
        for changes in (
            {"timeoutSeconds": 901}, {"bodyBytes": 8 * 1024 * 1024 + 1},
            {"concurrency": {"perCaller": 65, "total": 256}},
            {"concurrency": {"perCaller": 64, "total": 257}},
            {"stream": None}, {"stream": dict(stream, ignored=False)},
            {"stream": dict(stream, idleSeconds=0)}, {"stream": dict(stream, idleSeconds=True)},
            {"stream": dict(stream, maximumSeconds=9)}, {"stream": dict(stream, maximumSeconds=901)},
            {"stream": dict(stream, productCalls="false")},
        ):
            with self.subTest(changes=changes), self.assertRaisesRegex(BundleError, "Functions"):
                check_exported_functions(plan, {**manifest, "functions": [{**item, **changes}]}, {})

    def test_service_runtime_binds_store_and_packaged_migrations(self):
        path = self.bundle / "manifest.json"
        manifest = json.loads(path.read_text())
        source = self.scratch / "sql"
        source.mkdir()
        package = self.bundle / "migrations/ledger"
        package.mkdir(parents=True)
        migration = "0001_create.sql"
        (source / migration).write_text("SELECT 1;")
        (package / migration).write_text("SELECT 2;")
        plan = json.loads(self.plan.read_text())
        plan["connections"] = {"ledger": {"kind": "postgres",
                               "migrations": {"directory": str(source), "files": [migration]}}}
        plan["store"] = ["receipts"]
        plan["functionAccess"][SERVICE].update(connections=["ledger"], store=["receipts"])
        self.plan.write_text(json.dumps(plan))
        manifest["connections"] = {"ledger": {"kind": "postgres",
                                   "migrations": {"directory": "migrations/ledger", "files": [migration]}}}
        manifest["store"] = {"collections": ["receipts"]}
        manifest["functions"][0].update(connections=[{"name": "ledger", "kind": "postgres"}], store=["receipts"])
        path.write_text(json.dumps(manifest))
        self.write_preview_report()
        self.assert_rejected("Functions", image=RUNTIME)
        (package / migration).write_text("SELECT 1;")
        manifest["functions"][0]["connections"][0]["kind"] = "tcp"
        path.write_text(json.dumps(manifest))
        self.write_preview_report()
        self.assert_rejected("Functions", image=RUNTIME)
        manifest["functions"][0]["connections"][0]["kind"] = "postgres"
        path.write_text(json.dumps(manifest))
        self.write_preview_report()
        result = self.generate(image=RUNTIME)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_service_runtime_backend_values_come_from_the_plan(self):
        def render(image=RUNTIME):
            return subprocess.run([
                sys.executable, "-B", str(DEPLOY / "helm_runtime_values.py"),
                "--service", str(self.service),
                *(["--service-runtime-image", image] if image is not None else []),
                "--rstack-bin", str(self.scratch / "rstack"),
            ], env={**os.environ, "HELM_BUNDLE_TEST_LOG": str(self.log), "HELM_BUNDLE_TEST_PLAN": str(self.plan)},
               capture_output=True, text=True, check=False)

        self.assertIn("helm_service_bundle.py", render().stderr)
        self.assertIn("helm_service_bundle.py", render(None).stderr)
        products = ["breg", "casework", "coordinator", "messaging", "evidence"]
        for extra, problem in ((["breg"], "one breg"), (["documents"], "documents"), ([], None)):
            self.plan.write_text(json.dumps({
                "products": [{"product": name} for name in products + extra],
                "deploymentDeclarationDigest": self.declaration_digest, "functions": {},
            }))
            result = render()
            native = render(None)
            if problem:
                for refused in (result, native):
                    self.assertNotEqual(refused.returncode, 0)
                    self.assertIn(problem, refused.stderr)
                    self.assertEqual(refused.stdout, "")
            else:
                self.assertEqual(result.returncode, 0, result.stderr)
                values = json.loads(result.stdout)
                self.assertEqual(sorted(values), sorted([*products, "serviceRuntime"]))
                self.assertEqual(values["serviceRuntime"]["products"], sorted(products))
                for name in products:
                    self.assertEqual(values[name], {"enabled": True})
                self.assertEqual(native.returncode, 0, native.stderr)
                del values["serviceRuntime"]
                self.assertEqual(json.loads(native.stdout), values)

    def test_materializes_the_checked_application_and_separates_breg_operations(self):
        result = self.generate()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue((self.output / "chart/Chart.yaml").is_file())
        values = json.loads((self.output / "values.json").read_text())
        self.assertTrue(values["breg"]["serve"])
        self.assertTrue(values["casework"]["serve"])
        self.assertTrue(values["session"]["serve"])
        self.assertTrue(values["application"]["serve"])
        self.assertFalse(values["breg"]["operation"]["enabled"])
        self.assertEqual(values["application"]["bundle"]["expectedDigest"], self.preview_digest)
        self.assertEqual(values["functions"]["manifest"], (self.bundle / "manifest.json").read_text())
        self.assertEqual((self.output / "application/manifest.json").read_bytes(),
                         (self.bundle / "manifest.json").read_bytes())
        configmaps = json.loads((self.output / "configmaps.json").read_text())
        self.assertEqual(configmaps["kind"], "List")
        front, = configmaps["items"]
        self.assertEqual(front["metadata"], {"name": "front", "namespace": "directory"})
        self.assertTrue(front["immutable"])
        self.assertEqual(set(front["data"]), {"session.yaml", "envoy.json"})
        self.assertIn("0.0.0.0:8130", front["data"]["session.yaml"])
        self.assertTrue((self.output / "workloads.yaml").is_file())
        self.assertTrue((self.output / "operations/breg-plan.yaml").is_file())
        self.assertTrue((self.output / "operations/breg-apply-initial.yaml").is_file())
        metadata = json.loads((self.output / "bundle.json").read_text())
        self.assertEqual(metadata["databaseId"], "businesses")
        self.assertEqual(metadata["declarationDigest"], self.declaration_digest)
        self.assertEqual(metadata["files"]["values.json"], sha256((self.output / "values.json").read_bytes()))
        self.assertFalse(any(b"private-fixture-value" in path.read_bytes()
                             for path in self.output.rglob("*") if path.is_file()))

        calls = [json.loads(line) for line in self.log.read_text().splitlines()]
        self.assertTrue(any(tool == "rstack" and "session-functions" in args and "--check" in args
                            for tool, args, _ in calls))
        jobs = [v for tool, args, v in calls if tool == "helm" and "--show-only" in args]
        self.assertEqual([v["breg"]["operation"]["kind"] for v in jobs], ["plan", "apply-initial", "status", "doctor"])
        for job in jobs:
            self.assertFalse(job["breg"]["serve"])
            self.assertFalse(job["session"]["serve"])
            self.assertFalse(job["application"]["serve"])
            self.assertEqual(job["breg"]["package"]["expectedDigest"], PACKAGE)
        self.assertEqual([job["breg"]["operation"]["expectedDatabaseId"] for job in jobs[:2]],
                         ["businesses", "businesses"])
        self.assertTrue((self.output / "workloads-without-front.yaml").is_file())
        self.assertTrue((self.output / "workloads-stopped.yaml").is_file())

    def assert_rejected(self, message, **kwargs):
        result = self.generate(**kwargs)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(message, result.stderr)
        self.assertNotIn("private-fixture-value", result.stderr)
        self.assertFalse(self.output.exists())

    def test_accepts_the_deployment_export_when_the_source_declares_a_development_ui(self):
        source = self.service.read_bytes().replace(
            b"  output: dist\n",
            b"  output: dist\n  dev:\n    command: [node, dev.cjs]\n    url: http://127.0.0.1:5173/staff/\n",
        )
        self.service.write_bytes(source)
        self.assertNotEqual(sha256(source), self.declaration_digest)

        result = self.generate()
        self.assertEqual(result.returncode, 0, result.stderr)
        metadata = json.loads((self.output / "bundle.json").read_text())
        self.assertEqual(metadata["declarationDigest"], self.declaration_digest)
        self.assertEqual(metadata["applicationBundleDigest"], self.preview_digest)
        self.assertEqual((self.output / "application/access-report.json").read_bytes(),
                         (self.bundle / "access-report.json").read_bytes())

    def test_refuses_an_export_after_the_deployed_declaration_changes(self):
        source = self.service.read_bytes().replace(b"  output: dist\n", b"  output: built\n")
        self.service.write_bytes(source)
        self.write_plan(deployment_digest=sha256(source), ui_output="built")
        self.assert_rejected("Export the application again from this service.yaml")

    def test_refuses_a_plan_without_a_checked_deployment_digest(self):
        plan = json.loads(self.plan.read_text())
        for name, digest in [("missing", None), ("malformed", "sha256:" + self.declaration_digest)]:
            with self.subTest(name=name):
                self.output = self.scratch / name
                if digest is None:
                    plan.pop("deploymentDeclarationDigest")
                else:
                    plan["deploymentDeclarationDigest"] = digest
                self.plan.write_text(json.dumps(plan), encoding="utf-8")
                self.assert_rejected("deploymentDeclarationDigest")

    def test_requires_the_report_to_list_the_exact_export_inventory(self):
        report = json.loads(self.report.read_text())
        report["files"].remove("access-report.json")
        self.report.write_text(json.dumps(report), encoding="utf-8")
        self.assert_rejected("bundle digest or inventory")

    def test_requires_the_manifest_to_identify_the_planned_service(self):
        path = self.bundle / "manifest.json"
        manifest = json.loads(path.read_text())
        manifest["serviceId"] = "another-service"
        path.write_text(json.dumps(manifest), encoding="utf-8")
        self.write_preview_report()
        self.assert_rejected("preview manifest does not identify this service.yaml")

    def test_refuses_a_modified_application_file(self):
        (self.bundle / "web/index.html").write_text("Modified", encoding="utf-8")
        self.assert_rejected("bundle digest")

    def test_refuses_a_session_that_does_not_match_the_service_and_identity(self):
        self.assert_rejected("Session functions", refuse="session")

    def test_refuses_an_enabled_product_absent_from_the_service(self):
        self.products.pop()
        self.write_plan()
        self.assert_rejected("casework is not declared in service.yaml")

    def test_native_and_common_bundles_require_one_unambiguous_inventory(self):
        self.products = []
        self.write_plan()
        for image in (None, RUNTIME):
            self.assert_rejected("Declare at least one product in service.yaml", image=image)
        self.products = [{"id": name, "product": "breg"} for name in ("a", "b")]
        self.write_plan()
        for image in (None, RUNTIME):
            self.assert_rejected("one breg project per release", image=image)

    def test_refuses_an_unsupported_product_instead_of_omitting_it(self):
        self.products.append({"id": "scheduling", "product": "scheduling", "project": "/opaque/other"})
        self.write_plan()
        self.assert_rejected("scheduling")

    def test_refuses_coordinator_messaging_and_documents_without_a_reviewed_shutdown(self):
        baseline = self.products
        for product in ("coordinator", "messaging", "documents", "evidenceOid4vp"):
            message = unsupported_bundle_message(product)
            self.values[product] = {"enabled": True, "serve": True}
            self.output = self.scratch / f"declared-{product}"
            self.products = [*baseline, {"id": product, "product": product, "project": "/opaque/workflow"}]
            self.write_plan()
            with self.subTest(product=product, source="service declaration"):
                self.assert_rejected(message)
            self.products = baseline
            self.write_plan()
            self.output = self.scratch / f"enabled-{product}"
            with self.subTest(product=product, source="deployment values"):
                self.assert_rejected(message)
            del self.values[product]

    def test_coordinator_bundle_reviews_private_stages_runtime_and_operations(self):
        self.products.append({"id": "workflow", "product": "coordinator", "project": "/opaque/workflow"})
        self.write_plan()
        pin = "sha256:" + "b" * 64
        digest = "sha256:" + sha256(json.dumps([pin], separators=(",", ":")).encode())
        self.values["coordinator"] = {
            "package": {"existingClaim": "workflows"},
            "runtimeConfig": {"configMapName": "coordinator-runtime"},
        }
        runtime = self.scratch / "coordinator.json"
        runtime.write_text(json.dumps({"deployment": {
            "databaseId": "workflows-db",
            "workflows": {
                "workflow": {
                    "package": {"root": "/var/lib/registry-coordinator/package/workflow", "expectedDigest": pin},
                },
            },
        }}))
        result = self.generate(coordinator=runtime)
        self.assertEqual(result.returncode, 0, result.stderr)
        values = json.loads((self.output / "values.json").read_text())
        self.assertEqual(values["coordinator"]["package"]["expectedDigest"], digest)
        manifest = json.loads((self.output / "bundle.json").read_text())
        self.assertEqual(manifest["coordinatorDatabaseId"], "workflows-db")
        self.assertIn("workloads-without-coordinator.yaml", manifest["files"])
        self.assertTrue({
            "operations/coordinator-plan.yaml", "operations/coordinator-apply-initial.yaml",
            "operations/coordinator-deployment-status.yaml",
        } <= manifest["files"].keys())
        calls = [json.loads(line) for line in self.log.read_text().splitlines()]
        operations = {v["coordinator"]["operation"]["kind"]: v["coordinator"]["operation"]
                      for tool, args, v in calls
                      if tool == "helm" and "templates/coordinator-operation-job.yaml" in args}
        # Only the activation carries a reference: the placeholder the operator replaces.
        self.assertEqual({kind: operation.get("operatorReference") for kind, operation in operations.items()},
                         {"plan": None, "apply-initial": "reviewed-change-reference", "deployment-status": None})
        maps = json.loads((self.output / "configmaps.json").read_text())
        coordinator = next(item for item in maps["items"]
                           if item["metadata"]["name"] == "coordinator-runtime")
        self.assertTrue(coordinator["immutable"])
        self.assertEqual(coordinator["data"], {"runtime.yaml": runtime.read_text()})

    def test_refuses_product_ingress_for_a_session_service(self):
        self.values["breg"]["ingress"] = {"enabled": True}
        self.assert_rejected("breg.ingress")

    def test_validates_coordinator_route_target(self):
        runtime = {"modules": [
            {"id": "workflows", "product": "coordinator", "audience": "https://api.example/workflows",
             "upstream": {"cluster": "workflows"}},
        ]}
        upstream = {"cluster": "workflows", "listenPort": 8510, "target": "coordinator"}
        with patch("helm_service_bundle.checked_command", return_value=json.dumps(runtime)):
            check_upstream_targets("yq", "session.yaml", [upstream], False)
            with self.assertRaisesRegex(BundleError, "Session upstream workflows must target coordinator"):
                check_upstream_targets("yq", "session.yaml", [dict(upstream, target="breg")], False)

    def test_refuses_a_session_relay_targeting_a_different_product(self):
        self.values["session"]["upstreams"][0]["target"] = "casework"
        self.assert_rejected("Session upstream registry must target breg")

    def test_helm_refusal_leaves_no_publishable_bundle_and_hides_tool_output(self):
        self.assert_rejected("Helm", refuse="helm")

    def test_leaves_existing_output_intact(self):
        self.output.mkdir()
        (self.output / "keep").write_text("Existing", encoding="utf-8")
        result = self.generate()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("already exists", result.stderr)
        self.assertEqual((self.output / "keep").read_text(), "Existing")
        self.assertFalse(self.log.exists())

    def operator(self, *extra):
        result = self.generate()
        self.assertEqual(result.returncode, 0, result.stderr)
        kubectl = self.scratch / "kubectl"
        kubectl.write_text("#!/bin/sh\nexit 10\n", encoding="utf-8")
        kubectl.chmod(0o755)
        digest = sha256((self.output / "bundle.json").read_bytes())
        return [sys.executable, "-B", str(DEPLOY / "stack_operator.py"), "--kube-context", "test-context",
                "--kubectl-bin", str(kubectl), "--bundle", str(self.output),
                "--bundle-manifest-sha256", digest, *extra, "install"]

    def operator_with_reviewed_input(self, file, update):
        command = self.operator()
        input_path = self.output / file
        document = json.loads(input_path.read_text())
        update(document)
        input_path.write_text(json.dumps(document), encoding="utf-8")
        manifest_path = self.output / "bundle.json"
        manifest = json.loads(manifest_path.read_text())
        manifest["files"][file] = sha256(input_path.read_bytes())
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
        command[command.index("--bundle-manifest-sha256") + 1] = sha256(manifest_path.read_bytes())
        return command

    def test_operator_refuses_changed_bundle_bytes_before_accessing_kubernetes(self):
        command = self.operator()
        with (self.output / "values.json").open("a", encoding="utf-8") as values:
            values.write("\n")
        result = subprocess.run(command, capture_output=True, text=True, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("file hashes differ", result.stderr)
        self.assertNotIn("Lease", result.stderr)

    def test_operator_refuses_reviewed_coordinator_messaging_and_documents_values_before_accessing_kubernetes(self):
        for product in ("coordinator", "messaging", "documents", "evidenceOid4vp"):
            self.output = self.scratch / product
            operator = self.operator_with_reviewed_input(
                "values.json", lambda values: values.update({product: {"enabled": True, "serve": True}}),
            )
            kubectl = self.scratch / "kubectl"
            kubectl.write_text('#!/bin/sh\ntouch "$0.called"\nexit 10\n', encoding="utf-8")
            actions = ("install", "stop") if product == "evidenceOid4vp" else ("install", "status", "stop")
            for action in actions:
                with self.subTest(product=product, action=action):
                    result = subprocess.run([*operator[:-1], action], capture_output=True, text=True, check=False)
                    self.assertEqual(result.returncode, 1)
                    self.assertIn(unsupported_bundle_message(product), result.stderr)
                    self.assertFalse((self.scratch / "kubectl.called").exists())

    def test_existing_bundle_status_can_review_a_legacy_workload_without_reapplying_it(self):
        for key, value in (
            ("functions", {"provided": {"operation": {"name": "old", "adminSecretName": "admin"}}}),
            ("evidenceOid4vp", {"enabled": True, "serve": True}),
        ):
            with self.subTest(workload=key):
                self.output = self.scratch / key
                operator = self.operator_with_reviewed_input(
                    "values.json", lambda values: values.setdefault(key, {}).update(value),
                )
                result = subprocess.run([*operator[:-1], "status"], capture_output=True, text=True, check=False)
                self.assertIn("Cannot acquire Lease registry-operator-lock", result.stderr)
                result = subprocess.run([*operator[:-1], "stop"], capture_output=True, text=True, check=False)
                self.assertIn("separate shutdown", result.stderr)
                self.assertNotIn("Lease", result.stderr)

    def test_bundle_and_operator_refuse_functions_admin_job_in_serving_values(self):
        functions = {"provided": {"operation": {"name": "provision-001", "adminSecretName": "admin-db"}}}
        self.values["functions"] = functions
        self.assert_rejected("functions.provided.operation", image=RUNTIME)
        del self.values["functions"]
        operator = self.operator_with_reviewed_input("values.json", lambda v: v["functions"].update(functions))
        result = subprocess.run([*operator[:-1], "stop"], capture_output=True, text=True, check=False)
        self.assertIn("functions.provided.operation", result.stderr)

    def test_operator_refuses_operations_the_bundle_does_not_review(self):
        operator = self.operator()[:-1]
        for action in (
            ["upgrade", "--backup-receipt", "receipt.json"],
            ["adopt-restored", "--confirm-original-fenced", "--backup-receipt", "receipt.json"],
        ):
            with self.subTest(action=action[0]):
                command = operator + action
                result = subprocess.run(command, capture_output=True, text=True, check=False)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("use the ordinary operator path", result.stderr)
                self.assertNotIn("Lease", result.stderr)

    def test_operator_uses_the_reviewed_target(self):
        result = subprocess.run(self.operator(), capture_output=True, text=True, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Cannot acquire Lease registry-operator-lock", result.stderr)

    def test_operator_does_not_allow_the_reviewed_target_to_be_overridden(self):
        result = subprocess.run(self.operator("--namespace", "other"), capture_output=True, text=True, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Use --bundle or explicit", result.stderr)
        self.assertNotIn("Lease", result.stderr)

    def test_operator_refuses_a_change_to_the_reviewed_manifest(self):
        command = self.operator()
        manifest_path = self.output / "bundle.json"
        manifest = json.loads(manifest_path.read_text())
        manifest["namespace"] = "other"
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
        result = subprocess.run(command, capture_output=True, text=True, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("differs from the reviewed SHA-256", result.stderr)
        self.assertNotIn("Lease", result.stderr)

    def test_operator_refuses_a_reviewed_configmap_without_a_usable_name(self):
        command = self.operator_with_reviewed_input(
            "configmaps.json", lambda value: value["items"][0]["metadata"].update(name="Bad_Name"),
        )
        result = subprocess.run(command, capture_output=True, text=True, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("immutable ConfigMaps", result.stderr)
        self.assertNotIn("Lease", result.stderr)

    def test_operator_refuses_duplicate_reviewed_configmap_targets(self):
        command = self.operator_with_reviewed_input(
            "configmaps.json", lambda value: value["items"].append(dict(value["items"][0])),
        )
        result = subprocess.run(command, capture_output=True, text=True, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("immutable ConfigMaps", result.stderr)
        self.assertNotIn("Lease", result.stderr)

    def test_operator_accepts_the_chart_dns_name_shape_for_a_reviewed_configmap(self):
        command = self.operator_with_reviewed_input(
            "configmaps.json", lambda value: value["items"][0]["metadata"].update(name="front.runtime"),
        )
        result = subprocess.run(command, capture_output=True, text=True, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Cannot acquire Lease", result.stderr)

    def test_operator_does_not_stage_configmaps_before_install_preflights_pass(self):
        helm = self.scratch / "operator-helm"
        # Only the release state read succeeds: no release exists yet.
        helm.write_text('#!/bin/sh\n[ "$5" = list ] && echo "[]" && exit 0\nexit 10\n', encoding="utf-8")
        helm.chmod(0o755)
        command = self.operator("--helm-bin", str(helm))
        kubectl = self.scratch / "kubectl"
        kubectl.write_text(textwrap.dedent("""\
            #!/usr/bin/env python3
            import json, pathlib, sys

            args = sys.argv[1:]
            lease = pathlib.Path(__file__).with_name("lease.json")
            if args[:4] != ["--context", "test-context", "--namespace", "directory"]:
                sys.exit(10)
            if args[4] in ("create", "replace") and args[5:7] == ["-f", "-"]:
                body = json.load(sys.stdin)
                if body["kind"] == "Lease":
                    version = int(json.loads(lease.read_text())["metadata"]["resourceVersion"]) if lease.exists() else 0
                    body["metadata"].update(uid="fixture-lease", resourceVersion=str(version + 1))
                    lease.write_text(json.dumps(body))
                    print(json.dumps(body))
                elif args[4] == "create":
                    pathlib.Path(__file__).with_name("staged.json").write_text(json.dumps(body))
                    body["metadata"]["uid"] = "fixture-map"
                    print(json.dumps(body))
                else:
                    sys.exit(20)
            elif args[4] == "apply":
                pathlib.Path(__file__).with_name("staged.json").write_text(sys.stdin.read())
            elif args[4] == "get" and args[5] in ("jobs", "networkpolicies"):
                print('{"items":[]}')
            elif args[4] == "get" and args[5] == "lease":
                if lease.exists():
                    print(lease.read_text())
            elif args[4] == "get":
                pass
            elif args[4] != "delete":
                sys.exit(20)
        """), encoding="utf-8")
        result = subprocess.run(command, capture_output=True, text=True, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Helm refused the reviewed inputs for workloads.yaml", result.stderr)
        self.assertFalse((self.scratch / "staged.json").exists())


if __name__ == "__main__":
    unittest.main()
