"""Check the reference's published listeners and private service boundaries."""

import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


EXAMPLE = Path(__file__).resolve().parents[1]
DOCKER = shutil.which("docker")
SESSION_DIGEST = "sha256:" + "a" * 64


class HostImageContext(unittest.TestCase):
    def test_final_host_stage_runs_node_without_a_shell(self):
        stages = (EXAMPLE / "Dockerfile").read_text().split("\nFROM ")
        final = stages[-1].splitlines()
        self.assertEqual("scratch", final[0])
        self.assertIn("USER 65532", final)
        self.assertIn(
            'ENTRYPOINT ["/usr/local/bin/node", "--import", "/app/egress-fetch.mjs", "/app/host.mjs"]',
            final,
        )
        self.assertIn("CMD []", final)
        self.assertFalse(any("function-node.sh" in line for line in final))

    def test_host_build_version_is_copied_into_the_filesystem_without_oci_env(self):
        stages = (EXAMPLE / "Dockerfile").read_text().split("\nFROM ")
        self.assertIn("ARG FUNCTIONS_HOST_VERSION=development", stages[0].splitlines())
        self.assertIn("COPY --from=dependencies /app/VERSION ./VERSION", stages[-1].splitlines())
        self.assertNotIn("FUNCTIONS_HOST_VERSION", stages[-1])
        self.assertNotIn("REGISTRY_FUNCTIONS_VERSION", stages[-1])

    @staticmethod
    def _copy_sources(lines):
        return [
            source
            for line in lines
            if line.startswith("COPY ") and not line.startswith("COPY --from=")
            for source in line.split()[1:-1]
            if not source.startswith("--chmod=")
        ]

    def test_copy_sources_keeps_each_file_after_chmod(self):
        sources = self._copy_sources(["COPY --chmod=0444 host.mjs store.mjs ./"])
        self.assertEqual(sources, ["host.mjs", "store.mjs"])

    def test_host_image_context_includes_every_copy_input(self):
        ignore = (EXAMPLE / ".dockerignore").read_text(encoding="utf-8").splitlines()
        dockerfile = (EXAMPLE / "Dockerfile").read_text(encoding="utf-8").splitlines()
        for source in self._copy_sources(dockerfile):
            with self.subTest(source=source):
                self.assertIn("!" + source, ignore)
                self.assertTrue((EXAMPLE / source).is_file(), f"COPY input {source} must exist")

    def test_dockerfile_and_dockerignore_package_migrations_and_store_modules(self):
        ignore = (EXAMPLE / ".dockerignore").read_text(encoding="utf-8").splitlines()
        final_stage = (EXAMPLE / "Dockerfile").read_text(encoding="utf-8").split("\nFROM ")[-1].splitlines()
        for module in ("migrations.mjs", "store.mjs"):
            with self.subTest(module=module):
                self.assertIn(module, self._copy_sources(final_stage))
                self.assertIn("!" + module, ignore)


class PostgresAuthentication(unittest.TestCase):
    def test_function_roles_may_authenticate_only_to_function_databases(self):
        lines = (EXAMPLE / "pg_hba.conf").read_text(encoding="utf-8").splitlines()
        rules = [line.partition("#")[0].split() for line in lines]
        self.assertEqual([rule for rule in rules if rule], [
            ["local", "all", "all", "peer"],
            ["local", "replication", "postgres", "peer"],
            ["hostssl", "/^db_", "/^rw_", "all", "scram-sha-256"],
            ["hostssl", "all", "/^rw_", "all", "reject"],
            ["hostssl", "all", "all", "0.0.0.0/0", "scram-sha-256"],
            ["hostssl", "all", "all", "::/0", "scram-sha-256"],
        ])

    def test_only_the_local_superuser_may_copy_the_cluster(self):
        lines = (EXAMPLE / "pg_hba.conf").read_text(encoding="utf-8").splitlines()
        rules = [line.partition("#")[0].split() for line in lines]
        self.assertEqual([rule for rule in rules if "replication" in rule], [["local", "replication", "postgres", "peer"]])


class PostgresInitialization(unittest.TestCase):
    """Run init-postgres.sh against a stand-in psql and its own password directory."""

    PASSWORDS = ("thunderid-password", "session-migration-password", "session-runtime-password")
    VARIABLES = ("THUNDERID_DB_PASSWORD", "SESSION_MIGRATION_DB_PASSWORD", "SESSION_RUNTIME_DB_PASSWORD")
    PSQL = "\n".join([
        "#!/usr/bin/env bash",
        "set -euo pipefail",
        'printf "%s\\n" "$*" >>"$PSQL_RECORD/calls"',
        'if [[ ! -e "$PSQL_RECORD/sql" ]]; then',
        '  cat >"$PSQL_RECORD/sql"',
        "  for name in " + " ".join(VARIABLES) + "; do",
        '    printf "%s" "${!name-}" >"$PSQL_RECORD/$name"',
        "  done",
        "fi",
        "",
    ])

    def run_init(self, passwords):
        scratch = Path(self.enterContext(tempfile.TemporaryDirectory()))
        inputs, record, bin_dir = scratch / "postgres", scratch / "record", scratch / "bin"
        for directory in (inputs, record, bin_dir):
            directory.mkdir()
        for name, value in passwords.items():
            (inputs / name).write_text(value)
        psql = bin_dir / "psql"
        psql.write_text(self.PSQL)
        psql.chmod(0o700)
        script = scratch / "init-postgres.sh"
        script.write_text((EXAMPLE / "init-postgres.sh").read_text().replace("/run/postgres", str(inputs)))
        env = dict(os.environ, PATH=f"{bin_dir}{os.pathsep}{os.environ['PATH']}", PSQL_RECORD=str(record))
        result = subprocess.run(["bash", str(script)], env=env, stdin=subprocess.DEVNULL,
                                capture_output=True, text=True, check=False)
        return result, inputs, record

    def fixture(self):
        return {name: f"synthetic-{index}" for index, name in enumerate(self.PASSWORDS)}

    def test_session_gets_its_own_database_owned_by_migration_and_only_connect_for_runtime(self):
        result, inputs, record = self.run_init(self.fixture())
        self.assertEqual(result.returncode, 0, result.stderr)
        sql = (record / "sql").read_text().splitlines()
        self.assertEqual("SET log_min_error_statement = panic;", sql[0])
        self.assertEqual([line for line in sql if "session" in line.lower()], [
            "\\getenv session_migration_password SESSION_MIGRATION_DB_PASSWORD",
            "\\getenv session_runtime_password SESSION_RUNTIME_DB_PASSWORD",
            "CREATE ROLE session_migration LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE "
            "PASSWORD :'session_migration_password';",
            "CREATE ROLE session_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE "
            "PASSWORD :'session_runtime_password';",
            "CREATE DATABASE session OWNER session_migration;",
            "REVOKE CONNECT ON DATABASE session FROM PUBLIC;",
            "GRANT CONNECT ON DATABASE session TO session_runtime;",
        ])
        for file, variable in zip(self.PASSWORDS, self.VARIABLES, strict=True):
            with self.subTest(variable=variable):
                self.assertTrue((record / variable).read_text() == (inputs / file).read_text(),
                                f"psql must read {variable} from {file}")

    def test_a_missing_or_empty_password_file_stops_before_psql(self):
        for name in self.PASSWORDS:
            label = {
                "thunderid-password": "ThunderID database password",
                "session-migration-password": "Session migration database password",
                "session-runtime-password": "Session runtime database password",
            }[name]
            with self.subTest(name=name, case="empty"):
                result, inputs, record = self.run_init({**self.fixture(), name: ""})
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stderr, f"Provide the {label} in {inputs / name}.\n")
                self.assertFalse((record / "calls").exists())
            with self.subTest(name=name, case="missing"):
                passwords = self.fixture()
                del passwords[name]
                result, inputs, record = self.run_init(passwords)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(f"{inputs / name}: No such file or directory", result.stderr)
                self.assertFalse((record / "calls").exists())


@unittest.skipUnless(DOCKER, "Docker Compose is needed to render the reference")
class ComposeReference(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if subprocess.run([DOCKER, "compose", "version"], capture_output=True, check=False).returncode:
            raise unittest.SkipTest("The Docker Compose plugin is unavailable")
        cls.compose = cls.render()
        cls.services = cls.compose["services"]

    @staticmethod
    def run_config(*overlays, session_digest=SESSION_DIGEST):
        env = dict(os.environ, REFERENCE_CONFIG="/reference/config", REFERENCE_ARTIFACTS="/reference/bin",
                   REGISTRY_FUNCTIONS_BUNDLE="/reference/bundle", REGISTRY_FUNCTIONS_BUNDLE_SHA256="0" * 64,
                   REFERENCE_COORDINATOR_DIGEST="sha256:" + "b" * 64)
        env.pop("REFERENCE_SESSION_IMAGE", None)
        env.pop("REFERENCE_SESSION_DIGEST", None)
        if session_digest is not None:
            env["REFERENCE_SESSION_DIGEST"] = session_digest
        files = [arg for path in ("compose.yaml", *overlays) for arg in ("-f", str(EXAMPLE / path))]
        return subprocess.run(
            [DOCKER, "compose", *files, "--profile", "setup", "config", "--format", "json"],
            env=env, capture_output=True, text=True,
            check=False,
        )

    @classmethod
    def render(cls, *overlays, session_digest=SESSION_DIGEST):
        rendered = cls.run_config(*overlays, session_digest=session_digest)
        if rendered.returncode:
            raise AssertionError(rendered.stderr)
        return json.loads(rendered.stdout)

    def test_session_runs_the_published_image_by_digest_without_a_binary_mount(self):
        session = self.services["session"]
        self.assertEqual(session["image"], "ghcr.io/registrystack/registry-session@" + SESSION_DIGEST)
        self.assertIsNone(session.get("entrypoint"))
        self.assertEqual(session["working_dir"], "/")
        self.assertNotIn("/opt/native/registry-session", {mount["target"] for mount in session["volumes"]})
        self.assertNotIn("coordinator", self.services)

    def test_session_image_has_no_floating_tag_default(self):
        unset = self.run_config(session_digest=None)
        self.assertNotEqual(0, unset.returncode)
        self.assertIn("REFERENCE_SESSION_DIGEST", unset.stderr)
        self.assertIn("verified release manifest", unset.stderr)
        # A tag supplied in place of the digest renders only behind "@", where
        # Docker refuses it as an invalid reference instead of resolving it.
        tag = self.render(session_digest="v0.52.0")["services"]["session"]["image"]
        self.assertEqual("ghcr.io/registrystack/registry-session@v0.52.0", tag)

    def test_local_overlay_uses_the_staged_session_executable(self):
        session = self.render("compose.local.yaml")["services"]["session"]
        self.assertTrue(session["image"].startswith("ubuntu:24.04@sha256:"))
        self.assertEqual(session["entrypoint"], ["/opt/native/registry-session"])
        binary = next(mount for mount in session["volumes"] if mount["target"] == "/opt/native/registry-session")
        self.assertEqual(binary["source"], "/reference/bin/registry-session")
        self.assertTrue(binary["read_only"])

    def test_claim_provider_is_opt_in_and_only_publishes_loopback(self):
        self.assertNotIn("claimant-provider", self.services)
        services = self.render("tests/claim-provider.compose.yaml")["services"]
        provider = services["claimant-provider"]
        self.assertEqual(
            [(row["host_ip"], row["published"], row["target"]) for row in provider["ports"]],
            [("127.0.0.1", "9543", 9543)],
        )
        self.assertEqual(set(provider["networks"]), {"ingress", "issuer-front", "identity-backend"})
        for service in ("thunderid", "thunderid-setup"):
            database = next(row for row in services[service]["volumes"] if row["target"] == "/opt/thunderid/database")
            self.assertEqual((database["type"], database["source"]), ("volume", "claim-issuer-db"))
        self.assertEqual(services["breg"], self.services["breg"])

    def test_only_the_loopback_edge_publishes_ports(self):
        bindings = {name: service["ports"] for name, service in self.services.items() if service.get("ports")}
        self.assertEqual(list(bindings), ["edge"])
        self.assertEqual(
            {(row["host_ip"], row["published"], row["target"]) for row in bindings["edge"]},
            {("127.0.0.1", "8443", 8080), ("127.0.0.1", "9443", 9443)},
        )

    def test_credential_endpoints_and_plaintext_hops_are_separate(self):
        self.assertEqual(self.services["gateway"]["network_mode"], "service:edge")
        self.assertEqual(self.services["session"]["network_mode"], "service:edge")
        self.assertEqual(self.services["application"]["network_mode"], "service:function-relay")
        self.assertEqual(self.services["breg"]["network_mode"], "service:upstreams")
        backend = set(self.services["thunderid"]["networks"])
        self.assertTrue(backend.isdisjoint(self.services["upstreams"]["networks"]))
        self.assertTrue(backend.isdisjoint(self.services["edge"]["networks"]))
        self.assertTrue(set(self.services["identity-gateway"]["networks"]).isdisjoint(
            self.services["upstreams"]["networks"]
        ))
        self.assertEqual(set(self.services["postgres"]["networks"]),
                         {"database", "identity-database", "session-database"})
        self.assertEqual(set(self.compose["volumes"]), {"issuer-certs", "issuer-secrets", "postgres-data"})

    def test_session_reaches_postgres_only_on_its_own_internal_network(self):
        # Session shares the edge's namespace, so the edge joins Session's
        # database network, never the products' one.
        self.assertTrue(self.compose["networks"]["session-database"]["internal"])
        members = {name for name, service in self.services.items()
                   if "session-database" in service.get("networks", {})}
        self.assertEqual(members, {"edge", "postgres"})
        self.assertEqual(set(self.services["edge"]["networks"]),
                         {"ingress", "issuer", "issuer-front", "session-database"})
        self.assertEqual(self.services["session"]["network_mode"], "service:edge")
        self.assertNotIn("networks", self.services["session"])

    def test_the_function_host_runs_outside_the_products_namespace(self):
        # Only BReg and the platform's issuer check share the products' loopback.
        members = {name for name, service in self.services.items()
                   if service.get("network_mode") == "service:upstreams"}
        self.assertEqual(members, {"breg", "issuer-ready"})
        relay = self.services["function-relay"]
        self.assertNotIn("network_mode", relay)
        self.assertEqual(set(relay["networks"]), {"function-egress"})
        self.assertEqual(relay["command"], ["-c", "/run/reference/function-relay.yaml"])
        self.assertEqual({mount["target"] for mount in relay["volumes"]},
                         {"/run/reference/function-relay.yaml", "/run/relay", "/run/registry/doors/functions"})

    def test_checked_snapshot_and_bundle_are_read_only_in_consumers(self):
        gateway = self.services["gateway"]
        self.assertEqual(gateway["depends_on"]["gateway-check"]["condition"], "service_completed_successfully")
        self.assertEqual(gateway["command"], ["-c", "/run/gateway/envoy.json"])
        self.assertEqual(self.services["gateway-check"]["command"][-2:], [
            "/run/gateway-input/envoy.json", "/run/gateway",
        ])
        self.assertEqual(self.services["gateway-check"]["network_mode"], "none")
        checked = next(mount for mount in gateway["volumes"] if mount["target"] == "/run/gateway")
        self.assertEqual(checked["source"], "/reference/config/gateway-checked")
        self.assertTrue(checked["read_only"])
        app = self.services["application"]
        volumes = {mount["target"]: mount for mount in app["volumes"]}
        self.assertEqual(set(volumes), {"/run/bundle", "/run/registry/functions"})
        self.assertTrue(volumes["/run/bundle"]["read_only"])
        self.assertFalse(volumes["/run/registry/functions"].get("read_only", False))
        self.assertEqual(volumes["/run/registry/functions"]["source"], "/reference/config/functions")
        self.assertEqual(app["environment"]["REGISTRY_FUNCTIONS_LISTEN"], "unix:/run/registry/functions/host.sock")
        self.assertEqual(app["environment"]["REGISTRY_FUNCTIONS_BUNDLE_SHA256"], "0" * 64)
        # The image holds the host and its locked dependencies. Every function comes from the bundle.
        self.assertNotIn("additional_contexts", app["build"])

    def test_the_coordinator_overlay_has_no_reference_host_key_and_uses_the_public_edge(self):
        services = self.render("coordinator/compose.yaml")["services"]
        app = services["application"]
        self.assertNotIn("FUNCTION_HOST_KEY_FILE", app["environment"])
        self.assertEqual({mount["target"] for mount in app["volumes"]}, {"/run/bundle", "/run/registry/functions"})
        self.assertEqual(app["network_mode"], "service:function-relay")
        self.assertEqual(services["coordinator"]["network_mode"], "service:upstreams")
        self.assertEqual(services["session"]["network_mode"], "service:edge")
        holders = {name for name, service in services.items()
                   if any(mount["target"] == "/run/machine-edge" for mount in service.get("volumes", []))}
        self.assertEqual(holders, {"edge", "upstreams"})

    def test_the_machine_door_proof_runs_once_in_the_products_namespace(self):
        probe = self.render("coordinator/compose.yaml")["services"]["machine-door-proof"]
        self.assertEqual(probe["profiles"], ["setup"])
        self.assertEqual(probe["network_mode"], "service:upstreams")
        self.assertEqual(probe["entrypoint"], ["node", "/run/reference/machine-door-proof.mjs"])
        self.assertTrue(probe["read_only"])
        self.assertEqual(probe["cap_drop"], ["ALL"])
        self.assertIn("no-new-privileges:true", probe["security_opt"])
        self.assertEqual({mount["target"] for mount in probe["volumes"]},
                         {"/run/reference/machine-door-proof.mjs", "/run/proof/coordinator.jwk",
                          "/run/proof/default-caller.jwk", "/run/trust"})
        self.assertTrue(all(mount.get("read_only") for mount in probe["volumes"]))
        self.assertEqual(probe["environment"], {"NODE_EXTRA_CA_CERTS": "/run/trust/https-ca.pem"})

    def test_one_shots_keep_bootstrap_authority_out_of_serving_mounts(self):
        for name in ("breg-admin", "thunderid-setup"):
            self.assertEqual(self.services[name]["profiles"], ["setup"])
        boot = self.services["thunderid-setup"]["volumes"]
        serve = self.services["thunderid"]["volumes"]
        self.assertTrue(any("bootstrap-secrets" in mount["source"] for mount in boot))
        self.assertFalse(any("bootstrap-secrets" in mount["source"] for mount in serve))
        self.assertFalse(any("/config/resources" in mount["target"] for mount in boot))
        self.assertFalse(any("/breg/admin" in mount["source"] for mount in self.services["breg"]["volumes"]))

    def test_only_issuer_setup_writes_signing_material(self):
        def issuer_volumes(name):
            return {mount["source"]: mount.get("read_only", False)
                    for mount in self.services[name]["volumes"] if mount["type"] == "volume"}
        self.assertEqual(issuer_volumes("thunderid"), {"issuer-certs": True, "issuer-secrets": True})
        self.assertEqual(issuer_volumes("thunderid-setup"), {"issuer-certs": False, "issuer-secrets": False})

    def test_every_service_refuses_new_privileges(self):
        for name, service in self.services.items():
            self.assertIn("no-new-privileges:true", service.get("security_opt", []), name)

    def test_every_service_with_a_database_waits_until_it_is_healthy(self):
        # Each of them stops when it starts before PostgreSQL answers, as in a
        # restore that starts the whole host at once.
        for name in ("breg", "session", "thunderid"):
            with self.subTest(service=name):
                waits = self.services[name].get("depends_on", {})
                self.assertEqual(waits.get("postgres", {}).get("condition"), "service_healthy")

    def test_breg_waits_for_the_issuer_from_its_own_namespace(self):
        readiness = self.services["issuer-ready"]
        self.assertEqual(readiness["network_mode"], self.services["breg"]["network_mode"])
        self.assertEqual(
            self.services["breg"]["depends_on"]["issuer-ready"]["condition"], "service_completed_successfully"
        )
        self.assertTrue(all(mount["read_only"] for mount in readiness["volumes"]))

    def test_browser_registrars_have_separate_passwords_for_the_supported_office(self):
        users = (EXAMPLE / "identity-deployment.yaml").read_text().split("\nusers:\n", 1)[1]
        first, second = users.split("  - id: reference-registrar-two\n")
        self.assertIn("secret:env/REGISTRAR_PASSWORD", first)
        self.assertIn("registry_office: central", first)
        self.assertIn("secret:env/SECOND_REGISTRAR_PASSWORD", second)
        self.assertIn("registry_office: central", second)

    def test_connections_overlay_mounts_postgres_ca_bundle_read_only_only_on_application(self):
        spec = importlib.util.spec_from_file_location(
            "connections_fixture", EXAMPLE / "tests" / "test_connections.py",
        )
        connections_fixture = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(connections_fixture)
        ledger = dict(connections_fixture.MAPPINGS["ledger"], caBundleRef="secret:file/ledger-ca.pem")
        mappings = dict(connections_fixture.MAPPINGS, ledger=ledger)
        with tempfile.TemporaryDirectory() as tmp:
            mapping = Path(tmp) / "connections.yaml"
            mapping.write_text(json.dumps({
                "apiVersion": "id.registrystack.org/formats/platform/connections/v1alpha1",
                "kind": "PlatformConnectionsConfig",
                "connections": mappings,
            }))
            rendered = subprocess.run([
                "python3", "-B", str(EXAMPLE / "render-connections.py"),
                "--manifest", str(connections_fixture.MANIFEST),
                "--mapping", str(mapping),
                "--credential-directory", "/reference/credentials",
                "--mapping-directory", str(Path(tmp) / "connection-mappings"),
            ], capture_output=True, text=True, check=False)
            self.assertEqual(rendered.returncode, 0, rendered.stderr)
            overlay = Path(tmp) / "connections.compose.json"
            overlay.write_text(rendered.stdout)
            merged = self.render(overlay)
            # Compose mounts each mapping from its file into the read-only application.
            documents = {
                name: json.loads(Path(merged["configs"][name]["file"]).read_text())
                for name in ("connection-ledger", "connection-unused-tcp")
            }
        app = merged["services"]["application"]
        mounts = {mount["target"]: mount for mount in app["volumes"]}
        self.assertEqual(mounts["/run/secrets/functions/connection-ledger"]["source"], "/reference/credentials/ledger-db")
        self.assertTrue(mounts["/run/secrets/functions/connection-ledger"]["read_only"])
        ca_mount = mounts["/run/secrets/functions/connection-ledger-ca.pem"]
        self.assertEqual(ca_mount["source"], "/reference/credentials/ledger-ca.pem")
        self.assertTrue(ca_mount["read_only"])
        self.assertFalse(ca_mount.get("bind", {}).get("create_host_path", False))
        for relay_name in ("connection-ledger", "connection-unused-tcp"):
            self.assertFalse(merged["services"][relay_name].get("volumes"))
        self.assertEqual(documents["connection-ledger"], {
            "kind": "postgres", "host": "connection-ledger", "port": 15432,
            "database": "ledger", "serverName": ledger["host"],
            "caBundleFile": "/run/secrets/functions/connection-ledger-ca.pem",
        })
        self.assertEqual(documents["connection-unused-tcp"], {
            "kind": "tcp", "host": "connection-unused-tcp", "port": 15432,
        })
