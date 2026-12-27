#!/usr/bin/env python3
"""Contract tests for the ThunderID K3s reference integration."""

from __future__ import annotations

import hashlib
import json
import pathlib
import re
import shutil
import subprocess
import tempfile
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[1]
ENVOY = "docker.io/envoyproxy/envoy@sha256:1fde8efee875e4e4f6a39a90fe49d9338e1caacce5762034ef9fb4bbb9ad6aed"


class ReferenceIdentityContract(unittest.TestCase):
    def test_release_pin_matches_the_chart_lock(self) -> None:
        lock = json.loads((ROOT / "chart-lock.json").read_text())
        pin_path = ROOT.parents[1] / "crates/registry-thunderid-tooling/thunderid-version.json"
        pin = json.loads(pin_path.read_text())
        self.assertEqual(lock["chart"]["version"], "1.0.3")
        self.assertEqual(lock["image"]["version"], pin["version"])
        self.assertEqual(
            lock["chart"]["digest"],
            "sha256:664333847cedad62c8d9911b54a36f79a2ce3e567edc6fb8d790e8d488f11895",
        )
        self.assertEqual(
            lock["image"]["digest"],
            "sha256:61bbc3b6b3d1a45d2cdc8017fe6832e9f4c5ce41a488f79d6c86c3d06dc3eec6",
        )
        self.assertEqual(
            pin["image"],
            f"{lock['image']['reference']}:{lock['image']['version']}@{lock['image']['digest']}",
        )
        self.assertEqual(lock["source"]["commit"], pin["source"]["commit"])
        self.assertEqual(
            lock["source"]["commit"], "4781138cc2fad783db6a5287358a5aed4987eb53"
        )

    def test_reference_values_use_existing_secrets_and_durable_state(self) -> None:
        values = (ROOT / "values.reference.yaml").read_text()
        self.assertIn("digest: sha256:61bbc3b6", values)
        self.assertIn("sslmode: verify-full", values)
        self.assertEqual(values.count("name: registry-identity-postgres"), 4)
        self.assertNotIn("password: ", values)
        self.assertIn("name: registry-identity-admin", values)
        self.assertIn("secretName: registry-identity-fixture-credentials", values)
        self.assertIn("size: 16Mi", values)
        self.assertIn("storageClass: local-path", values)

    def test_database_tls_verifies_the_postgres_identity(self) -> None:
        values = (ROOT / "values.reference.yaml").read_text()
        self.assertEqual(values.count("sslmode: verify-full"), 4)
        self.assertIn("name: PGSSLROOTCERT", values)
        self.assertIn("/opt/thunderid/config/resources/postgres-ca.pem", values)
        self.assertIn("name: registry-identity-material", values)
        self.assertNotIn("sslmode: require", values)
        self.assertNotIn("sslmode: disable", values)

    def test_runbook_limits_database_connections_to_the_identity_role(self) -> None:
        values = (ROOT / "values.reference.yaml").read_text()
        databases = set(re.findall(r"^\s+name: (thunderid_\w+)$", values, re.MULTILINE))
        roles = set(re.findall(r"^\s+username: (\w+)$", values, re.MULTILINE))
        self.assertEqual(len(databases), 4)
        self.assertEqual(roles, {"registry_identity"})
        runbook = (ROOT / "README.md").read_text()

        def named(statement: str) -> set[str]:
            match = re.search(rf"^{statement} (.+?) (?:FROM PUBLIC|TO registry_identity);$", runbook, re.MULTILINE)
            self.assertIsNotNone(match, statement)
            return {name.strip() for name in match.group(1).split(",")}

        self.assertEqual(named("REVOKE ALL ON DATABASE"), databases)
        self.assertEqual(named("GRANT CONNECT ON DATABASE"), databases)
        self.assertIn("Repeat the `REVOKE` and\n`GRANT` from the prerequisites on the restored databases.", runbook)

    def test_runbook_requires_a_ca_signed_end_entity_issuer_certificate(self) -> None:
        runbook = (ROOT / "README.md").read_text()
        self.assertIn("CA:FALSE", runbook)
        self.assertIn("serverAuth", runbook)
        self.assertIn("pure CA certificate", runbook)
        self.assertIn("qualification-root-ca.pem", runbook)

    def test_runbook_creates_every_helm_pull_destination_first(self) -> None:
        runbook = (ROOT / "README.md").read_text()
        pulls = list(re.finditer(r"helm pull .*?--destination (\S+)", runbook, re.DOTALL))
        self.assertTrue(pulls)
        for pull in pulls:
            before = runbook[: pull.start()]
            self.assertRegex(before, rf"install -d -m 0700 {re.escape(pull.group(1))}\n", pull.group(1))

    def test_runbook_rejects_line_terminated_secret_files(self) -> None:
        runbook = (ROOT / "README.md").read_text()
        self.assertIn("must not contain a trailing newline", runbook)
        self.assertIn("HTML password input", runbook)

    def test_browser_fixture_is_exact_and_synthetic(self) -> None:
        deployment = (ROOT / "identity-deployment.yaml").read_text()
        self.assertIn("id: app-kit", deployment)
        self.assertIn(
            "https://app.registry-qualification.test/auth/callback", deployment
        )
        self.assertIn("secret:env/APP_KIT_CLIENT_SECRET", deployment)
        self.assertIn("id: qualification-officer", deployment)
        self.assertIn("secret:env/QUALIFICATION_OFFICER_PASSWORD", deployment)
        service = (ROOT / "service.yaml").read_text()
        for role in ("directory-edit-service", "directory-editor"):
            self.assertIn(f"roles: [{role}]", deployment)
            self.assertIn(f"  {role}:", service)
        self.assertEqual(service.count("breg: [directory-editor]"), 2)
        self.assertEqual(deployment.count("roles: [directory-editor]"), 2)
        self.assertNotIn("grants:", deployment)
        self.assertNotIn("registry_purpose:", deployment)
        self.assertIn("jurisdiction: zone-a", deployment)
        for attribute in (
            "registry_principal",
            "registry_purpose",
            "registry_actor_kind",
            "jurisdiction",
        ):
            self.assertIn(f"- {attribute}", deployment)
        self.assertNotIn("password:", deployment)

        augmentation = (ROOT / "augment-app-kit-resources.mjs").read_text()
        self.assertIn("registry_role", augmentation)
        self.assertIn("contact-editor", augmentation)
        self.assertIn("registry_scopes", augmentation)
        self.assertIn("registry:directory:write", augmentation)
        self.assertIn("expected exactly", augmentation)

    def test_browser_driver_pins_private_tls_and_checks_access_boundary(self) -> None:
        driver = (ROOT / "browser-login.mjs").read_text()
        self.assertIn("APPKIT_EXPECTED_ISSUER", driver)
        self.assertIn("APPKIT_TLS_SPKI", driver)
        self.assertIn("--ignore-certificate-errors-spki-list=", driver)
        self.assertIn("APPKIT_PROXY_SERVER", driver)
        self.assertIn("APPKIT_HOST_RESOLVER_RULES", driver)
        self.assertIn('fetch("/api/model")', driver)
        self.assertIn("anonymousModelStatus !== 401", driver)
        self.assertIn("authenticatedModelStatus !== 200", driver)
        self.assertIn("session.authenticated !== true", driver)
        self.assertIn("session.role !== expectedRole", driver)
        self.assertNotIn("App Kit session has no display name", driver)
        self.assertIn("OIDC sign-in did not complete the App Kit callback", driver)
        self.assertNotIn("page.url()", driver)
        self.assertNotIn('locator("body")', driver)
        self.assertNotIn("{ cause: error }", driver)

    def test_browser_driver_can_prove_restored_records_and_row_boundary(self) -> None:
        driver = (ROOT / "browser-login.mjs").read_text()
        self.assertIn("APPKIT_RETAINED_RECORD_IDS", driver)
        self.assertIn("/api/entities/contact/records/", driver)
        self.assertIn('fetch("/api/entities/contact/records")', driver)
        self.assertIn('fetch("/api/tasks"', driver)
        self.assertIn('send("zone-a"', driver)
        self.assertIn('send("zone-b"', driver)
        self.assertIn("journey.deniedStatus !== 403", driver)
        self.assertIn("cross-jurisdiction write denied with 403", driver)
        self.assertNotIn("response.text()", driver)

    def test_default_bootstrap_precedes_declarative_resources(self) -> None:
        values = (ROOT / "values.bootstrap-defaults.yaml").read_text()
        self.assertIn("enabled: false", values)
        self.assertIn("application: mutable", values)
        self.assertIn("resource: mutable", values)
        self.assertIn("name: registry-identity-postgres-ca", values)
        runbook = (ROOT / "README.md").read_text()
        install = runbook[runbook.index("helm install thunderid") :]
        self.assertIn(
            "--values deploy/identity/values.bootstrap-defaults.yaml", install
        )

    def test_restored_state_never_reruns_setup(self) -> None:
        create = (ROOT / "values.restore-create.yaml").read_text()
        serving = (ROOT / "values.restored-state.yaml").read_text()
        self.assertIn("replicaCount: 0", create)
        self.assertIn("enabled: false", create)
        self.assertIn("enabled: false", serving)
        self.assertIn("restoreExistingState: true", create)
        self.assertIn("restoreExistingState: true", serving)
        self.assertNotIn("replicaCount", serving)
        runbook = (ROOT / "README.md").read_text()
        self.assertIn("Keep `setup.sh` and the fresh schema Job disabled", runbook)
        self.assertIn("against restored state", runbook)
        self.assertIn("prepare-restored-state-chart.sh", runbook)
        self.assertIn("values.restore-create.yaml", runbook)
        self.assertIn("values.restored-state.yaml", runbook)

    def test_restored_state_chart_mounts_claims_without_setup_job(self) -> None:
        preparer = (ROOT / "prepare-restored-state-chart.sh").read_text()
        self.assertIn("set -euo pipefail", preparer)
        self.assertIn("restoreExistingState", preparer)
        self.assertIn("expected exactly three setup-gated state mounts", preparer)
        self.assertIn("setup Job condition changed unexpectedly", preparer)
        self.assertNotIn("rm ", preparer)

    def test_material_preparation_uses_augmented_app_kit_resources(self) -> None:
        preparer = (ROOT / "prepare-material.sh").read_text()
        self.assertIn("resources.app-kit.yaml", preparer)
        self.assertIn('--from-file="resources=', preparer)
        self.assertNotIn("rg ", preparer)

    def test_runbook_names_external_postgres_schema_prerequisite(self) -> None:
        runbook = (ROOT / "README.md").read_text()
        for database in (
            "configdb",
            "runtime_transient",
            "entitydb",
            "runtime_persistent",
        ):
            self.assertIn(f"backend/dbscripts/{database}/postgres.sql", runbook)
        self.assertIn("4781138cc2fad783db6a5287358a5aed4987eb53", runbook)

    def test_schema_one_shot_uses_upstream_setup_bundle_while_non_serving(self) -> None:
        job = (ROOT / "schema-bootstrap-job.yaml").read_text()
        self.assertIn('registry.stack/bootstrap-requires-serving-replicas: "0"', job)
        self.assertIn("@sha256:61bbc3b6", job)
        self.assertIn('command: ["./setup.sh"]', job)
        self.assertIn("initContainers:", job)
        self.assertIn("wait-for-postgres", job)
        self.assertIn("/dev/tcp/registry-postgres.directory.svc.cluster.local/5432", job)
        self.assertIn("/opt/thunderid/bootstrap/70-registry-agent-type.yaml", job)
        self.assertIn("/opt/thunderid/bootstrap/80-registry-agent.yaml", job)
        self.assertIn("subPath: agent.yaml", job)
        self.assertNotRegex(job, r"subPath: [0-9a-f]{8}-[0-9a-f-]{27}")
        self.assertNotIn("bootstrap --defaults", job)
        self.assertIn("secretKeyRef:", job)
        self.assertNotIn("value: registry-identity", job)

    def test_chart_preparer_verifies_upstream_before_narrow_patch(self) -> None:
        preparer = (ROOT / "prepare-restricted-chart.sh").read_text()
        self.assertIn("set -euo pipefail", preparer)
        self.assertIn("f80ffaf4da42a9580503410140f2c24d0d7ef8225c270a2a5845256c898edaad", preparer)
        self.assertIn("expected exactly two lowercase capability entries", preparer)
        self.assertIn("- ALL", preparer)
        self.assertNotIn("rm ", preparer)
        self.assertNotIn("rg ", preparer)

    def test_qualification_script_never_prints_bearer_or_password(self) -> None:
        script = (ROOT / "qualify-oidc.sh").read_text()
        driver = (ROOT / "qualify-oidc.mjs").read_text()
        self.assertIn("set -euo pipefail", script)
        self.assertIn("oauth2/token", driver)
        self.assertIn(".well-known/openid-configuration", driver)
        self.assertIn("IDENTITY_CONNECT_ADDRESS", driver)
        self.assertIn("IDENTITY_CONNECT_PORT", driver)
        self.assertIn("options.lookup", driver)
        self.assertIn('createHash("sha256")', driver)
        self.assertIn("signing JWK thumbprint=", driver)
        self.assertNotIn("set -x", script)
        self.assertNotIn("echo $", script)
        self.assertNotIn("console.log(accessToken", driver)

    def test_public_files_name_no_lab_infrastructure(self) -> None:
        banned = ("registry-k3s-proof", "beta-58", "OrbStack", "private lab", "App Kit v0.44")
        for path in ROOT.iterdir():
            if path.is_file():
                text = path.read_text()
                for name in banned:
                    self.assertNotIn(name, text, f"{name} appears in {path.name}")

    def test_runbook_uses_the_main_guide_commands(self) -> None:
        runbook = (ROOT / "README.md").read_text()
        self.assertIn("sudo k3s kubectl", runbook)
        self.assertIn("/usr/local/lib/registry-stack/helm", runbook)
        self.assertIn("KUBECONFIG=/etc/rancher/k3s/k3s.yaml", runbook)
        for line in runbook.splitlines():
            self.assertFalse(line.startswith("helm "), line)
            self.assertFalse(line.startswith("sudo -n k3s"), line)

    def test_runbook_says_what_to_remove_before_a_pilot(self) -> None:
        runbook = (ROOT / "README.md").read_text()
        self.assertIn("Before a pilot", runbook)
        self.assertIn("qualification-officer", runbook[runbook.index("Before a pilot") :])
        self.assertIn("QUALIFICATION_OFFICER_PASSWORD", runbook[runbook.index("Before a pilot") :])

    def test_network_policy_admits_the_ingress_only_to_the_front_gateway(self) -> None:
        # Registry Stack Pods reach ThunderID through its HTTPS origin at the
        # ingress, and the chart does not label Pods with part-of, so a rule
        # for them would match nothing.
        policy = (ROOT / "network-policy.yaml").read_text()
        documents = policy.split("\n---\n")
        self.assertEqual(len(documents), 2)
        provider, front = documents
        # ThunderID's Pods: only the front gateway's Pods, only on 8090.
        self.assertIn("name: thunderid-ingress", provider)
        self.assertIn("policyTypes:\n    - Ingress\n", provider)
        self.assertIn("operator: NotIn\n        values:\n          - thunderid-front", provider)
        self.assertIn("from:\n        - podSelector:\n            matchLabels:\n"
                      "              app.kubernetes.io/name: thunderid-front", provider)
        self.assertEqual(provider.count("port: 8090"), 1)
        self.assertNotIn("traefik", provider)
        self.assertNotIn("namespaceSelector", provider)
        # The front gateway's Pods: the ingress controller on 8080; out to DNS and ThunderID only.
        self.assertIn("name: thunderid-front", front)
        self.assertIn("policyTypes:\n    - Ingress\n    - Egress\n", front)
        self.assertIn("app.kubernetes.io/name: traefik", front)
        self.assertEqual(front.count("port: 8080"), 1)
        self.assertEqual(front.count("port: 8090"), 1)
        self.assertEqual(front.count("port: 53"), 2)
        for text in documents:
            self.assertIn("namespace: registry-identity-qualification", text)
            self.assertIn("kind: NetworkPolicy", text)
            self.assertNotIn("part-of", text)
            self.assertNotIn("ipBlock", text)
        runbook = (ROOT / "README.md").read_text()
        self.assertIn("identity-k8s-material/manifests/network-policy.yaml", runbook)
        self.assertNotIn("Registry Stack Pods in\nthe `directory` namespace", runbook)

    def test_ingress_routes_to_the_front_gateway(self) -> None:
        edge = (ROOT / "edge.yaml").read_text()
        self.assertIn("name: thunderid-front\n                port:\n                  number: 8080", edge)
        self.assertNotIn("thunderid-service", edge)
        self.assertNotIn("8090", edge)

    def test_front_gateway_runs_the_generated_file_unedited(self) -> None:
        text = (ROOT / "front-gateway.yaml").read_text()
        deployment, service, alias = text.split("\n---\n")
        self.assertIn("kind: Deployment", deployment)
        self.assertIn(f"image: {ENVOY}", deployment)
        self.assertIn('command: ["envoy", "--disable-hot-restart", "--config-path", "/etc/envoy/envoy.yaml"]',
                      deployment)
        # The generated file is mounted read-only from the ConfigMap prepare-material.sh writes.
        self.assertIn("name: thunderid-front-gateway\n", deployment)
        self.assertIn("mountPath: /etc/envoy\n              readOnly: true", deployment)
        self.assertIn("registrystack.org/front-gateway-sha256: unset", deployment)
        for field in ("runAsNonRoot: true", "allowPrivilegeEscalation: false",
                      "readOnlyRootFilesystem: true", "automountServiceAccountToken: false",
                      "type: RuntimeDefault", "- ALL"):
            self.assertIn(field, deployment)
        self.assertIn("tcpSocket:\n              port: http", deployment)
        self.assertIn("kind: Service", service)
        self.assertIn("name: thunderid-front\n", service)
        self.assertIn("port: 8080", service)
        # The generated file names its provider thunderid:8090; this alias
        # points that name at the chart's Service.
        self.assertIn("name: thunderid\n", alias)
        self.assertIn("type: ExternalName", alias)
        self.assertIn(
            "externalName: thunderid-service.registry-identity-qualification.svc.cluster.local", alias
        )

    def test_runbook_applies_the_front_gateway_with_the_ingress(self) -> None:
        runbook = (ROOT / "README.md").read_text()
        self.assertNotIn("This kit does not run it yet", runbook)
        before_pilot = runbook[runbook.index("## Before a pilot") :]
        before_pilot = before_pilot[: before_pilot.index("\n## ", 1)]
        self.assertNotIn("front-gateway", before_pilot)
        self.assertIn(
            "People cannot change their own user record through the identity provider's "
            "self-service API. Administrators manage it.",
            runbook.replace("\n", " "),
        )
        front = "kubectl apply -f /absolute/private/identity-k8s-material/manifests/front-gateway.yaml"
        edge = "kubectl apply -f /absolute/private/identity-k8s-material/manifests/edge.yaml"
        self.assertEqual(runbook.count(front), 2)
        for position in (0, 1):
            starts = [i for i in range(len(runbook)) if runbook.startswith(front, i)]
            ends = [i for i in range(len(runbook)) if runbook.startswith(edge, i)]
            self.assertLess(starts[position], ends[position])
        self.assertIn("rollout status deployment/thunderid-front", runbook)

    def test_postgres_network_policy_admits_only_the_identity_namespace(self) -> None:
        policy = (ROOT / "postgres-network-policy.yaml").read_text()
        self.assertIn("kind: NetworkPolicy", policy)
        self.assertIn("namespace: directory", policy)
        self.assertIn("app.kubernetes.io/name: registry-postgres", policy)
        self.assertIn("policyTypes:\n    - Ingress", policy)
        self.assertIn("kubernetes.io/metadata.name: registry-identity-qualification", policy)
        self.assertEqual(policy.count("port: 5432"), 1)
        self.assertNotIn("ipBlock", policy)
        runbook = (ROOT / "README.md").read_text()
        self.assertEqual(runbook.count("manifests/postgres-network-policy.yaml"), 2)

    def test_runbook_creates_the_restricted_identity_namespace(self) -> None:
        runbook = (ROOT / "README.md").read_text()
        self.assertIn('sudo k3s kubectl create namespace "$IDENTITY_NAMESPACE"', runbook)
        self.assertIn("pod-security.kubernetes.io/enforce=restricted", runbook)
        self.assertLess(
            runbook.index("kubectl create namespace"),
            runbook.index("kubectl apply -f /absolute/private/identity-k8s-material/"),
        )

    def test_runbook_gives_identity_database_commands(self) -> None:
        runbook = (ROOT / "README.md").read_text()
        self.assertIn("/opt/thunderid/dbscripts/$db/postgres.sql", runbook)
        self.assertIn("k3s ctr run", runbook)
        self.assertIn("--entrypoint cat", runbook)
        self.assertIn("exec -i registry-postgres-0 -c postgres", runbook)
        self.assertIn("local peer", runbook)
        self.assertIn("CREATE ROLE registry_identity LOGIN", runbook)
        for database in (
            "thunderid_config",
            "thunderid_runtime_transient",
            "thunderid_entity",
            "thunderid_runtime_persistent",
        ):
            self.assertIn(f"CREATE DATABASE {database} OWNER registry_identity;", runbook)
        self.assertIn("SET ROLE registry_identity;", runbook)

    def test_runbook_follows_the_receipt_and_any_project(self) -> None:
        runbook = (ROOT / "README.md").read_text()
        self.assertIn("sessionApps", runbook)
        self.assertIn("front-gateway/envoy.yaml", runbook)
        self.assertIn("Session, gateway and application input contract", runbook)
        self.assertIn("values.deployment.yaml", runbook)
        self.assertIn("requiredEnvironment", runbook)
        self.assertIn("zero machine clients", runbook)
        self.assertIn("/absolute/private/identity-k8s-material/manifests/schema-bootstrap-job.yaml", runbook)
        self.assertIn("/absolute/private/identity-k8s-material/manifests/edge.yaml", runbook)
        self.assertNotIn("kubectl apply -f deploy/identity/", runbook)

    def test_runbook_rewrites_the_chart_runtime_roots_for_the_host(self) -> None:
        runbook = (ROOT / "README.md").read_text()
        self.assertIn("s|/var/lib/breg/package|", runbook)
        self.assertIn("s|/etc/breg-secrets|", runbook)
        self.assertIn("breg.runtime.package-root-unavailable", runbook)

    def test_runbook_warns_check_is_weaker_than_generate(self) -> None:
        runbook = (ROOT / "README.md").read_text()
        self.assertIn("`client-not-admitted`", runbook)
        self.assertIn("`actor-kind-mismatch`", runbook)

    def test_runbook_waits_for_https_discovery_not_only_rollout(self) -> None:
        runbook = (ROOT / "README.md").read_text()
        self.assertIn('"$IDENTITY_ISSUER/.well-known/openid-configuration"', runbook)
        self.assertIn("rollout status", runbook)

    def test_dead_post_renderer_is_not_referenced(self) -> None:
        for path in ROOT.iterdir():
            if path.is_file() and path.suffix in {".md", ".py", ".sh", ".yaml"}:
                self.assertNotIn("post-render-restricted", path.read_text())


class PreparerScripts(unittest.TestCase):
    def setUp(self) -> None:
        self.scratch = pathlib.Path(tempfile.mkdtemp(prefix="identity-prep-"))
        self.addCleanup(shutil.rmtree, self.scratch, ignore_errors=True)
        self.bin = self.scratch / "bin"
        self.bin.mkdir()
        self.log = self.scratch / "kubectl.log"
        fake = self.bin / "kubectl"
        fake.write_text(
            '#!/usr/bin/env bash\nprintf \'%s\\n\' "$*" >>"$FAKE_KUBECTL_LOG"\n'
            "printf 'kind: Fake\\n'\n"
        )
        fake.chmod(0o755)
        (self.bin / "node").symlink_to(shutil.which("node"))

    def run_script(self, name, *args, path=None, extra_env=None):
        env = {
            "PATH": path or f"{self.bin}:/usr/bin:/bin",
            "FAKE_KUBECTL_LOG": str(self.log),
            **(extra_env or {}),
        }
        return subprocess.run(
            [shutil.which("bash"), str(ROOT / name), *map(str, args)],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    APP_KIT_ENVIRONMENT = ["APP_KIT_CLIENT_SECRET", "QUALIFICATION_OFFICER_PASSWORD"]

    def generated(
        self,
        agents=1,
        app_kit=True,
        issuer="https://identity.registry-qualification.test",
        environment=None,
    ):
        root = self.scratch / "generated"
        (root / "resources").mkdir(parents=True)
        (root / "registry-schema" / "agents").mkdir(parents=True)
        receipt = {
            "issuer": issuer,
            "requiredEnvironment": self.APP_KIT_ENVIRONMENT if environment is None else environment,
        }
        (root / "identity-receipt.json").write_text(json.dumps(receipt))
        (root / "resources" / "resources.yaml").write_text("generated: true\n")
        if app_kit:
            (root / "resources" / "resources.app-kit.yaml").write_text("a: b\n")
        (root / "registry-schema" / "agent-type.yaml").write_text("a: b\n")
        (root / "front-gateway").mkdir()
        (root / "front-gateway" / "envoy.yaml").write_text("static_resources: {}\n")
        for number in range(agents):
            (root / "registry-schema" / "agents" / f"0000000{number}-agent.yaml").write_text("a: b\n")
        ca = self.scratch / "ca.pem"
        ca.write_text("ca")
        return root, ca

    def test_material_is_prepared_with_fixed_agent_key_and_ca_configmap(self) -> None:
        root, ca = self.generated()
        out = self.scratch / "out"
        result = self.run_script("prepare-material.sh", root, ca, out)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            sorted(p.name for p in out.iterdir()),
            ["agent-type.yaml", "agents.yaml", "front-gateway-config.yaml", "helm", "manifests",
             "material.yaml", "postgres-ca.yaml"],
        )
        calls = self.log.read_text()
        self.assertIn(
            f"create configmap thunderid-front-gateway --namespace registry-identity-qualification "
            f"--from-file=envoy.yaml={root}/front-gateway/envoy.yaml",
            calls,
        )
        self.assertIn("create configmap registry-identity-postgres-ca", calls)
        self.assertIn("--from-file=agent.yaml=", calls)
        self.assertEqual([p.name for p in self.scratch.glob("out.partial.*")], [])

    def test_missing_front_gateway_is_refused(self) -> None:
        root, ca = self.generated()
        (root / "front-gateway" / "envoy.yaml").unlink()
        out = self.scratch / "out"
        result = self.run_script("prepare-material.sh", root, ca, out)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("front-gateway/envoy.yaml is absent", result.stderr)
        self.assertFalse(out.exists())

    def test_prepares_multiple_agents_without_staging_their_private_keys(self) -> None:
        root, ca = self.generated(agents=2)
        (root / "secrets").mkdir()
        (root / "secrets" / "signing-test.jwk").write_text("synthetic private-key canary")
        out = self.scratch / "out"
        result = self.run_script("prepare-material.sh", root, ca, out)
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = self.log.read_text()
        self.assertIn("--from-file=agent.yaml=", calls)
        self.assertIn("--from-file=agent-2.yaml=", calls)
        self.assertNotIn("signing-test.jwk", calls)
        job = (out / "manifests" / "schema-bootstrap-job.yaml").read_text()
        self.assertIn("subPath: agent.yaml", job)
        self.assertIn("subPath: agent-2.yaml", job)
        self.assertFalse((out / "secrets").exists())

    def test_default_render_reproduces_the_kit_manifests(self) -> None:
        root, ca = self.generated()
        out = self.scratch / "out"
        result = self.run_script("prepare-material.sh", root, ca, out)
        self.assertEqual(result.returncode, 0, result.stderr)
        for name in ("edge.yaml", "network-policy.yaml", "postgres-network-policy.yaml", "schema-bootstrap-job.yaml"):
            self.assertEqual((out / "manifests" / name).read_text(), (ROOT / name).read_text(), name)
        # The front gateway differs from the kit only in the generated file's digest.
        digest = hashlib.sha256(b"static_resources: {}\n").hexdigest()
        self.assertEqual(
            (out / "manifests" / "front-gateway.yaml").read_text(),
            (ROOT / "front-gateway.yaml").read_text().replace(
                "registrystack.org/front-gateway-sha256: unset",
                f'registrystack.org/front-gateway-sha256: "{digest}"',
            ),
        )
        values = (out / "helm" / "values.deployment.yaml").read_text()
        self.assertEqual(values.count('- name: "APP_KIT_CLIENT_SECRET"'), 2)
        self.assertEqual(values.count('secretKey: "qualification-officer-password"'), 2)
        self.assertIn('issuer: "https://identity.registry-qualification.test"', values)
        self.assertEqual(values.count('hostname: "registry-postgres.directory.svc.cluster.local"'), 4)
        self.assertIn('identifier: "registry-identity-qualification"', values)

    def test_session_only_project_follows_its_receipt(self) -> None:
        root, ca = self.generated(
            agents=0,
            app_kit=False,
            issuer="https://identity.example",
            environment=["REGISTRAR_CLIENT_SECRET", "REGISTRAR_PASSWORD", "SECOND_REGISTRAR_PASSWORD"],
        )
        out = self.scratch / "out"
        result = self.run_script(
            "prepare-material.sh",
            root,
            ca,
            out,
            extra_env={
                "IDENTITY_NAMESPACE": "business-identity",
                "IDENTITY_CREDENTIALS_SECRET": "business-identity-credentials",
                "POSTGRES_NAMESPACE": "registry-data",
                "POSTGRES_HOST": "postgres.registry-data.svc.cluster.local",
            },
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("no machine client", result.stdout)
        self.assertEqual(
            sorted(p.name for p in out.iterdir()),
            ["front-gateway-config.yaml", "helm", "manifests", "material.yaml", "postgres-ca.yaml"],
        )
        self.assertEqual(
            sorted(p.name for p in (out / "manifests").iterdir()),
            ["edge.yaml", "front-gateway.yaml", "network-policy.yaml", "postgres-network-policy.yaml"],
        )
        front = (out / "manifests" / "front-gateway.yaml").read_text()
        self.assertIn(
            "externalName: thunderid-service.business-identity.svc.cluster.local", front
        )
        calls = self.log.read_text()
        self.assertIn(f"resources={root}/resources/resources.yaml", calls)
        self.assertIn("--namespace business-identity", calls)
        self.assertNotIn("registry-identity-qualification", calls)
        values = (out / "helm" / "values.deployment.yaml").read_text()
        for name in ("REGISTRAR_CLIENT_SECRET", "REGISTRAR_PASSWORD", "SECOND_REGISTRAR_PASSWORD"):
            self.assertEqual(values.count(f'- name: "{name}"'), 2)
        self.assertEqual(values.count('secretKey: "second-registrar-password"'), 2)
        self.assertEqual(values.count('secretName: "business-identity-credentials"'), 6)
        self.assertNotIn("APP_KIT", values)
        self.assertIn('publicUrl: "https://identity.example"', values)
        self.assertEqual(values.count('hostname: "postgres.registry-data.svc.cluster.local"'), 4)
        edge = (out / "manifests" / "edge.yaml").read_text()
        self.assertEqual(edge.count("identity.example\n"), 2)
        self.assertIn("namespace: business-identity\n", edge)
        database_policy = (out / "manifests" / "postgres-network-policy.yaml").read_text()
        self.assertIn("namespace: registry-data\n", database_policy)
        self.assertIn("kubernetes.io/metadata.name: business-identity\n", database_policy)
        for path in (out / "manifests").iterdir():
            self.assertNotIn("registry-qualification", path.read_text(), path.name)

    def test_schema_job_names_only_the_receipt_environment(self) -> None:
        root, ca = self.generated(environment=["OPERATOR_PASSWORD"])
        out = self.scratch / "out"
        result = self.run_script("prepare-material.sh", root, ca, out)
        self.assertEqual(result.returncode, 0, result.stderr)
        job = (out / "manifests" / "schema-bootstrap-job.yaml").read_text()
        self.assertIn("- name: OPERATOR_PASSWORD\n", job)
        self.assertIn("key: operator-password\n", job)
        self.assertNotIn("APP_KIT_CLIENT_SECRET", job)
        self.assertNotIn("QUALIFICATION_OFFICER_PASSWORD", job)

    def test_empty_environment_writes_empty_lists(self) -> None:
        root, ca = self.generated(environment=[])
        out = self.scratch / "out"
        result = self.run_script("prepare-material.sh", root, ca, out)
        self.assertEqual(result.returncode, 0, result.stderr)
        values = (out / "helm" / "values.deployment.yaml").read_text()
        self.assertEqual(values.count("secretEnv: []"), 2)

    def test_unsafe_receipt_values_are_refused(self) -> None:
        for issuer, environment, message in (
            ("https://identity.example/realm", ["A"], "issuer must be an HTTPS origin"),
            ("http://identity.example", ["A"], "issuer must be an HTTPS origin"),
            ("https://identity.example", ["bad name"], "unsupported environment name"),
        ):
            with self.subTest(issuer=issuer, environment=environment):
                scratch = self.scratch / "generated"
                if scratch.exists():
                    shutil.rmtree(scratch)
                root, ca = self.generated(issuer=issuer, environment=environment)
                out = self.scratch / "out"
                result = self.run_script("prepare-material.sh", root, ca, out)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stderr)
                self.assertFalse(out.exists())

    def test_unsafe_names_are_refused(self) -> None:
        root, ca = self.generated()
        out = self.scratch / "out"
        result = self.run_script(
            "prepare-material.sh", root, ca, out, extra_env={"IDENTITY_NAMESPACE": "Bad_Namespace"}
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("IDENTITY_NAMESPACE", result.stderr)
        self.assertFalse(out.exists())

    def fake_chart(self, gates=3):
        chart = self.scratch / "chart"
        (chart / "templates").mkdir(parents=True, exist_ok=True)
        (chart / "Chart.yaml").write_text("name: thunderid\n")
        gate = "{{- if .Values.setup.enabled }}\n"
        (chart / "templates" / "thunderid-deployment.yaml").write_text(gate * 2)
        (chart / "templates" / "pvc.yaml").write_text(gate * (gates - 2))
        (chart / "templates" / "setup-job.yaml").write_text(gate)
        return chart

    def test_restored_state_chart_is_moved_into_place_only_on_success(self) -> None:
        chart = self.fake_chart(gates=2)
        out = self.scratch / "restored"
        failed = self.run_script("prepare-restored-state-chart.sh", chart, out)
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn("expected exactly three", failed.stderr)
        self.assertFalse(out.exists())
        chart = self.fake_chart(gates=3)
        ok = self.run_script("prepare-restored-state-chart.sh", chart, out)
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertIn(
            "restoreExistingState",
            (out / "templates" / "pvc.yaml").read_text(),
        )

    def test_missing_grep_is_reported_as_a_missing_tool(self) -> None:
        chart = self.fake_chart()
        tools = self.scratch / "tools"
        tools.mkdir()
        for tool in ("mktemp", "cp", "mv", "perl", "wc", "tr", "dirname", "chmod"):
            (tools / tool).symlink_to(shutil.which(tool))
        result = self.run_script(
            "prepare-restored-state-chart.sh", chart, self.scratch / "x", path=str(tools)
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("grep is required", result.stderr)

    def test_grep_failure_while_checking_the_setup_job_stops_the_preparer(self) -> None:
        chart = self.fake_chart()
        grep = self.bin / "grep"
        grep.write_text(
            "#!/usr/bin/env bash\n"
            'if [[ "$1" == "-c" && "${*: -1}" == *setup-job.yaml ]]; then exit 2; fi\n'
            f'exec {shutil.which("grep")} "$@"\n'
        )
        grep.chmod(0o755)
        out = self.scratch / "restored"
        result = self.run_script("prepare-restored-state-chart.sh", chart, out)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("grep failed on", result.stderr)
        self.assertFalse(out.exists())


if __name__ == "__main__":
    unittest.main()
