"""Exercise the operator-facing Compose connection renderer."""

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import tempfile
import unittest
from unittest import mock
from urllib.parse import urlparse


RECIPE = Path(__file__).resolve().parents[1]
MANIFEST = RECIPE / "tests" / "connections-manifest.json"
LITERALS = json.loads(MANIFEST.with_name("connection-literals.json").read_text())
MIGRATIONS = json.loads(MANIFEST.with_name("connection-migrations.json").read_text())
NAME_VECTORS = json.loads(MANIFEST.with_name("connection-names.json").read_text())
MAPPINGS = {
    "ledger": {"host": "10.205.14.21", "port": 5432, "database": "ledger",
               "credentialRef": "secret:file/ledger-db"},
    "unused-tcp": {"host": "10.205.14.20", "port": 80},
}
# Shared expected vectors from connection-names.json (review-service/ledger,
# review-service/store, 64-byte/30-byte maximum, and service-a/ledger); do not
# duplicate name derivation here.
PROVIDED_NAME_VECTORS = tuple(
    (vector["serviceId"], vector["connection"], vector["database"], vector["role"])
    for vector in (NAME_VECTORS[0], NAME_VECTORS[3])
)
STORE_NAME_VECTOR = (
    NAME_VECTORS[2]["serviceId"],
    NAME_VECTORS[2]["connection"],
    NAME_VECTORS[2]["database"],
    NAME_VECTORS[2]["role"],
)
RENAMED_SERVICE_VECTOR = (
    NAME_VECTORS[7]["serviceId"],
    NAME_VECTORS[7]["connection"],
    NAME_VECTORS[7]["database"],
    NAME_VECTORS[7]["role"],
)
SERVICE_STORE_VECTOR = (
    NAME_VECTORS[1]["serviceId"],
    NAME_VECTORS[1]["connection"],
    NAME_VECTORS[1]["database"],
    NAME_VECTORS[1]["role"],
)
SERVICE_STORE = "service-store"
ADMIN_CANARY = "SYNTHETIC-CANARY-ADMIN-URL-DO-NOT-READ"
ADMIN_REFUSAL = (
    "store: the service store needs the administrator database setting. Add "
    "connections-admin/admin-database-url to REFERENCE_CONFIG, or to the parent of "
    "--credential-directory when REFERENCE_CONFIG is not exported, then render again."
)
PROVISION_SERVICE = "connections-provision"
ADMIN_URL_SOURCE = "${REFERENCE_CONFIG}/connections-admin/admin-database-url"
POSTGRES_CA_SOURCE = "${REFERENCE_CONFIG}/trust/postgres-ca.pem"
BREGCTL_SOURCE = "${REFERENCE_ARTIFACTS}/bregctl"
MANIFEST_SOURCE = "${REGISTRY_FUNCTIONS_BUNDLE}/manifest.json"
NATIVE_USER = "${REFERENCE_UID:-1000}:${REFERENCE_GID:-1000}"
MAPPING_REFUSAL = (
    "Set --mapping-directory to an absolute directory for the connection mapping files, "
    "or export REFERENCE_CONFIG to write them to its connection-mappings directory."
)
# The render helpers' default: the renderer's own --mapping-directory.
OWN_MAPPINGS = object()


def load_renderer():
    spec = importlib.util.spec_from_file_location("render_connections", RECIPE / "render-connections.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ConnectionsTest(unittest.TestCase):
    def setUp(self):
        # Mapping files outlive each render so a test can read what Compose mounts.
        mappings = tempfile.TemporaryDirectory()
        self.addCleanup(mappings.cleanup)
        self.mapping_directory = Path(mappings.name) / "connection-mappings"

    def render(self, mappings, manifest=None, *, credential_directory=None, reference_config=None,
               mapping_directory=OWN_MAPPINGS):
        return self.render_yaml(json.dumps({
            "apiVersion": "id.registrystack.org/formats/platform/connections/v1alpha1",
            "kind": "PlatformConnectionsConfig",
            "connections": mappings,
        }), manifest, credential_directory=credential_directory, reference_config=reference_config,
            mapping_directory=mapping_directory)

    def render_yaml(self, source, manifest=None, *, credential_directory=None, reference_config=None,
                    mapping_directory=OWN_MAPPINGS):
        # The renderer reads REFERENCE_CONFIG, so never inherit the caller's.
        env = {key: value for key, value in os.environ.items() if key != "REFERENCE_CONFIG"}
        if reference_config is not None:
            env["REFERENCE_CONFIG"] = str(reference_config)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "connections.yaml"
            path.write_text(source)
            manifest_path = MANIFEST
            if manifest is not None:
                manifest_path = Path(tmp) / "manifest.json"
                manifest_path.write_text(json.dumps(manifest))
            if mapping_directory is OWN_MAPPINGS:
                mapping_directory = self.mapping_directory
            placement = [] if mapping_directory is None else ["--mapping-directory", str(mapping_directory)]
            return subprocess.run([
                "python3", "-B", str(RECIPE / "render-connections.py"),
                "--manifest", str(manifest_path), "--mapping", str(path),
                "--credential-directory", str(credential_directory or tmp), *placement,
            ], capture_output=True, text=True, env=env, check=False)

    def mapping(self, overlay, relay):
        # Compose reads each mapping from a file: the application is read-only.
        source = overlay["configs"][relay]
        self.assertEqual(set(source), {"file"})
        return json.loads(Path(source["file"].replace("$$", "$")).read_text())

    def test_missing_declared_mapping_including_unused_name(self):
        result = self.render({"ledger": MAPPINGS["ledger"]})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("connections.unused-tcp", result.stderr)
        self.assertIn("missing", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_mapping_for_undeclared_connection(self):
        result = self.render(dict(MAPPINGS, extra=MAPPINGS["unused-tcp"]))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("connections.extra", result.stderr)
        self.assertIn("undeclared", result.stderr)

    def test_mapping_names_end_in_a_letter_or_digit(self):
        for name, valid in (("a", True), ("a" + "-" * 28 + "9", True), ("a" + "-" * 29, False)):
            with self.subTest(name=name):
                manifest = {"functions": [], "connections": {name: {"kind": "tcp"}}}
                result = self.render({name: MAPPINGS["unused-tcp"]}, manifest)
                if valid:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn(f"connection-{name}", json.loads(result.stdout)["services"])
                else:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertEqual(result.stdout, "")

    def test_mapping_refuses_unknown_and_wrong_kind_fields(self):
        for key in ("password", "migrations", "database", "credentialRef"):
            with self.subTest(key=key):
                result = self.render(dict(MAPPINGS, **{
                    "unused-tcp": dict(MAPPINGS["unused-tcp"], **{key: "synthetic-canary"}),
                }))
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(f"connections.unused-tcp.{key}", result.stderr)
                self.assertNotIn("synthetic-canary", result.stderr)

    def test_refuses_duplicate_and_indirect_yaml_entries(self):
        envelope = (
            "apiVersion: id.registrystack.org/formats/platform/connections/v1alpha1\n"
            "kind: PlatformConnectionsConfig\n"
        )
        for suffix, message in [
            ("connections: {}\nconnections: {}\n", "duplicate mapping key"),
            ("connections: &duplicate {ledger: *duplicate}\n", "valid YAML document"),
            ("connections: &anchor {}\n", "without anchors or aliases"),
            ("connections: {}\n---\nconnections: {}\n", "one valid YAML document"),
        ]:
            with self.subTest(message=message):
                result = self.render_yaml(envelope + suffix)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stderr)
                self.assertEqual(result.stdout, "")

    def test_metadata_is_not_a_relay_target(self):
        result = self.render(dict(MAPPINGS, **{
            "unused-tcp": dict(MAPPINGS["unused-tcp"], host="metadata.google.internal"),
        }))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("connections.unused-tcp.host", result.stderr)

    def test_reserved_destination_literals(self):
        for host in LITERALS["refused"] + LITERALS["composeBridge"]:
            with self.subTest(host=host):
                result = self.render(dict(MAPPINGS, **{
                    "unused-tcp": dict(MAPPINGS["unused-tcp"], host=host),
                }))
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("connections.unused-tcp.host", result.stderr)
        for host in LITERALS["allowed"]:
            with self.subTest(host=host):
                result = self.render(dict(MAPPINGS, **{
                    "unused-tcp": dict(MAPPINGS["unused-tcp"], host=host),
                }))
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_one_fixed_relay_per_mapping_and_only_the_host_mounts_credentials(self):
        result = self.render(MAPPINGS)
        self.assertEqual(result.returncode, 0, result.stderr)
        compose = json.loads(result.stdout)
        services = compose["services"]
        self.assertEqual(set(services), {"application", "connection-ledger", "connection-unused-tcp"})
        application = services["application"]
        self.assertNotIn("networks", application)
        self.assertEqual({config["target"] for config in application["configs"]}, {
            "/run/connections/functions/ledger.json", "/run/connections/functions/unused-tcp.json",
        })
        credential, = application["volumes"]
        self.assertEqual(credential["target"], "/run/secrets/functions/connection-ledger")
        self.assertTrue(credential["read_only"])
        self.assertFalse(credential["bind"]["create_host_path"])
        for name, mapping in MAPPINGS.items():
            with self.subTest(name=name):
                relay = services[f"connection-{name}"]
                self.assertEqual(set(relay["networks"]), {"function-egress", f"connection-{name}-out"})
                self.assertFalse(relay.get("ports"))
                self.assertFalse(relay.get("volumes"))
                self.assertEqual(relay["cap_drop"], ["ALL"])
                # Envoy refuses --log-level=warning: the level is its own argument, as in the chart.
                self.assertEqual(relay["command"][:2], ["--log-level", "warning"])
                config = self.envoy_static_resources(relay)
                listener, = config["listeners"]
                self.assertEqual(listener["address"]["socket_address"]["address"],
                                 relay["networks"]["function-egress"]["ipv4_address"])
                cluster, = config["clusters"]
                endpoint, = cluster["load_assignment"]["endpoints"][0]["lb_endpoints"]
                self.assertEqual(endpoint["endpoint"]["address"]["socket_address"], {
                    "address": mapping["host"], "port_value": mapping["port"],
                })

    def manifest_with(self, connections, *, keep_function_refs=False, service_id=None, function_refs=None):
        manifest = json.loads(MANIFEST.read_text())
        if service_id is not None:
            manifest["serviceId"] = service_id
        if function_refs is not None:
            for function in manifest["functions"]:
                function["connections"] = list(function_refs)
        elif not keep_function_refs:
            for function in manifest["functions"]:
                function["connections"] = []
        manifest["connections"] = connections
        return manifest

    def mappings_for(self, connections):
        mappings = dict(MAPPINGS)
        if "plain" in connections:
            mappings["plain"] = dict(MAPPINGS["ledger"], database="plain", credentialRef="secret:file/plain-db")
        return mappings

    def test_accepts_postgres_migrations_descriptor_without_emitting_metadata(self):
        baseline = self.render(MAPPINGS)
        self.assertEqual(baseline.returncode, 0, baseline.stderr)
        baseline_overlay = json.loads(baseline.stdout)

        for case in MIGRATIONS["valid"]:
            label = case["label"]
            connections = case["connections"]
            mappings = self.mappings_for(connections)
            with self.subTest(label=label):
                result = self.render(mappings, self.manifest_with(connections, keep_function_refs=True))
                self.assertEqual(result.returncode, 0, result.stderr)
                overlay = json.loads(result.stdout)
                self.assertEqual(
                    self.mapping(overlay, "connection-ledger"),
                    self.mapping(baseline_overlay, "connection-ledger"),
                )
                self.assertEqual(
                    self.mapping(overlay, "connection-ledger"),
                    {
                        "kind": "postgres", "host": "connection-ledger", "port": 15432,
                        "database": "ledger", "serverName": MAPPINGS["ledger"]["host"],
                    },
                )
                self.assertEqual(
                    self.mapping(overlay, "connection-unused-tcp"),
                    {"kind": "tcp", "host": "connection-unused-tcp", "port": 15432},
                )
                self.assertNotIn("migrations", result.stdout)
                self.assertNotIn("0000_bootstrap.sql", result.stdout)

    def test_requires_deployment_mapping_when_postgres_declares_migrations(self):
        for files in MIGRATIONS["missingMappingFiles"]:
            with self.subTest(files=files):
                manifest = self.manifest_with({
                    "ledger": {
                        "kind": "postgres",
                        "migrations": {"directory": "migrations/ledger", "files": files},
                    },
                    "unused-tcp": {"kind": "tcp"},
                }, keep_function_refs=True)
                result = self.render({"unused-tcp": MAPPINGS["unused-tcp"]}, manifest)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("connections.ledger", result.stderr)
                self.assertIn("missing", result.stderr)
                self.assertEqual(result.stdout, "")

    def test_refuses_invalid_manifest_connection_and_migration_descriptors(self):
        for case in MIGRATIONS["refused"]:
            label = case["label"]
            with self.subTest(label=label):
                result = self.render(MAPPINGS, self.manifest_with(case["connections"]))
                self.assertNotEqual(result.returncode, 0, f"{label} was accepted")
                self.assertIn(case["expected"], result.stderr)
                self.assertEqual(result.stdout, "")

    def test_postgres_server_name_and_optional_ca_bundle_mount(self):
        ledger_host = MAPPINGS["ledger"]["host"]
        ipv6_host = next(host for host in LITERALS["allowed"] if ":" in host)
        migrated_manifest = self.manifest_with(MIGRATIONS["valid"][0]["connections"], keep_function_refs=True)
        for label, manifest in (("without-migrations", None), ("with-migrations", migrated_manifest)):
            for host in (ledger_host, ipv6_host):
                with self.subTest(label=label, host=host, ca="absent"):
                    mappings = self.mappings_for(manifest["connections"]) if manifest else dict(MAPPINGS)
                    mappings["ledger"] = dict(mappings["ledger"], host=host)
                    result = self.render(mappings, manifest)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    overlay = json.loads(result.stdout)
                    ledger = self.mapping(overlay, "connection-ledger")
                    self.assertEqual(ledger, {
                        "kind": "postgres", "host": "connection-ledger", "port": 15432,
                        "database": "ledger", "serverName": host,
                    })
                    self.assertNotIn("caBundleFile", ledger)
                    tcp = self.mapping(overlay, "connection-unused-tcp")
                    self.assertEqual(tcp, {"kind": "tcp", "host": "connection-unused-tcp", "port": 15432})
                    targets = [mount["target"] for mount in overlay["services"]["application"]["volumes"]]
                    self.assertNotIn("/run/secrets/functions/connection-ledger-ca.pem", targets)
                    self.assertFalse(overlay["services"]["connection-ledger"].get("volumes"))

            with self.subTest(label=label, ca="present"):
                mappings = self.mappings_for(manifest["connections"]) if manifest else dict(MAPPINGS)
                mappings["ledger"] = dict(mappings["ledger"], caBundleRef="secret:file/ledger-ca.pem")
                with tempfile.TemporaryDirectory() as tmp:
                    cred_dir = Path(tmp) / "creds$dir"
                    cred_dir.mkdir()
                    # Plant a canary file to prove the renderer never reads CA bytes.
                    (cred_dir / "ledger-ca.pem").write_text("CANARY-CA-BYTES-DO-NOT-READ\n")
                    result = self.render(mappings, manifest, credential_directory=cred_dir)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertNotIn("CANARY-CA-BYTES-DO-NOT-READ", result.stdout + result.stderr)
                    overlay = json.loads(result.stdout)
                    ledger = self.mapping(overlay, "connection-ledger")
                    self.assertEqual(ledger, {
                        "kind": "postgres", "host": "connection-ledger", "port": 15432,
                        "database": "ledger", "serverName": ledger_host,
                        "caBundleFile": "/run/secrets/functions/connection-ledger-ca.pem",
                    })
                    if "plain" in mappings:
                        plain = self.mapping(overlay, "connection-plain")
                        self.assertNotIn("caBundleFile", plain)
                        self.assertEqual(plain["serverName"], ledger_host)
                    mounts = {m["target"]: m for m in overlay["services"]["application"]["volumes"]}
                    self.assertEqual(mounts["/run/secrets/functions/connection-ledger-ca.pem"], {
                        "type": "bind",
                        "source": str(cred_dir / "ledger-ca.pem").replace("$", "$$"),
                        "target": "/run/secrets/functions/connection-ledger-ca.pem",
                        "read_only": True,
                        "bind": {"create_host_path": False},
                    })
                    self.assertFalse(overlay["services"]["connection-ledger"].get("volumes"))

    def test_dns_postgres_sets_original_host_as_server_name_and_pins_relay_address(self):
        renderer = load_renderer()
        issuer_url = subprocess.run(
            ["yq", "-r", ".issuer.id", str(RECIPE / "session.yaml")],
            capture_output=True, text=True, check=True,
        ).stdout.strip()
        pg_dns_host = urlparse(issuer_url).hostname
        tcp_dns_host = f"tcp.{pg_dns_host}"
        ledger_ip = MAPPINGS["ledger"]["host"]
        tcp_ip = MAPPINGS["unused-tcp"]["host"]
        dns_table = {
            pg_dns_host: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ledger_ip, 0))],
            tcp_dns_host: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (tcp_ip, 0))],
        }
        migrated_manifest = self.manifest_with(MIGRATIONS["valid"][1]["connections"], keep_function_refs=True)
        with mock.patch.object(renderer.socket, "getaddrinfo", side_effect=lambda h, *a, **kw: dns_table[h]):
            for label, manifest in (("without-migrations", json.loads(MANIFEST.read_text())), ("with-migrations", migrated_manifest)):
                for ca_ref in (None, "secret:file/ledger-ca.pem"):
                    with self.subTest(label=label, ca_ref=ca_ref):
                        ledger_map = dict(MAPPINGS["ledger"], host=pg_dns_host)
                        if ca_ref is not None:
                            ledger_map["caBundleRef"] = ca_ref
                        mappings = {
                            "ledger": ledger_map,
                            "unused-tcp": dict(MAPPINGS["unused-tcp"], host=tcp_dns_host),
                        }
                        overlay = renderer.compose_overlay(manifest, "0" * 64, mappings, Path("/synthetic/creds"),
                                                           self.mapping_directory)
                        ledger = self.mapping(overlay, "connection-ledger")
                        expected = {
                            "kind": "postgres", "host": "connection-ledger", "port": 15432,
                            "database": "ledger", "serverName": pg_dns_host,
                        }
                        if ca_ref is not None:
                            expected["caBundleFile"] = "/run/secrets/functions/connection-ledger-ca.pem"
                        self.assertEqual(ledger, expected)
                        tcp = self.mapping(overlay, "connection-unused-tcp")
                        self.assertEqual(tcp, {"kind": "tcp", "host": "connection-unused-tcp", "port": 15432})
                        cluster, = self.envoy_static_resources(overlay["services"]["connection-ledger"])["clusters"]
                        endpoint, = cluster["load_assignment"]["endpoints"][0]["lb_endpoints"]
                        self.assertEqual(endpoint["endpoint"]["address"]["socket_address"], {
                            "address": ledger_ip, "port_value": MAPPINGS["ledger"]["port"],
                        })

    def test_ca_bundle_ref_refusals_and_no_verification_bypass(self):
        migrated_manifest = self.manifest_with(MIGRATIONS["valid"][1]["connections"], keep_function_refs=True)
        for label, manifest in (("without-migrations", None), ("with-migrations", migrated_manifest)):
            for value in ("secret:file/canary-ca.pem", "synthetic-canary"):
                with self.subTest(label=label, kind="tcp", value=value):
                    result = self.render(dict(MAPPINGS, **{
                        "unused-tcp": dict(MAPPINGS["unused-tcp"], caBundleRef=value),
                    }), manifest)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("connections.unused-tcp.caBundleRef: for postgres connections only.", result.stderr)
                    self.assertNotIn("canary", result.stderr)
                    self.assertEqual(result.stdout, "")

        malformed = [
            "", 123, "/etc/ssl/canary.pem", "canary.pem", "secret:env/CANARY_CA",
            "secret:file/", "secret:file/../canary.pem", "secret:file/sub/canary.pem",
            "secret:file/.canary.pem", "secret:file/Canary.pem", "secret:file/1canary.pem",
            "secret:file/canary.pem\n", "secret:file/" + "a" * 129,
        ]
        for value in malformed:
            with self.subTest(malformed=value):
                result = self.render(dict(MAPPINGS, ledger=dict(MAPPINGS["ledger"], caBundleRef=value)))
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("connections.ledger.caBundleRef", result.stderr)
                self.assertIn("secret:file/name", result.stderr)
                self.assertNotIn("canary", result.stderr.lower())
                self.assertEqual(result.stdout, "")

        for key in ("serverName", "caBundleFile", "caBundleKey", "insecure", "skipTlsVerify", "tlsVerify", "sslmode"):
            with self.subTest(unknown_key=key):
                result = self.render(dict(MAPPINGS, ledger=dict(MAPPINGS["ledger"], **{key: "synthetic-canary"})))
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(f"connections.ledger.{key}: unknown field.", result.stderr)
                self.assertNotIn("synthetic-canary", result.stderr)
                self.assertEqual(result.stdout, "")

        for dropped in ("database", "credentialRef"):
            with self.subTest(missing_required=dropped):
                incomplete = dict(MAPPINGS["ledger"], caBundleRef="secret:file/ledger-ca.pem")
                incomplete.pop(dropped)
                result = self.render(dict(MAPPINGS, ledger=incomplete))
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(f"connections.ledger.{dropped}: required field.", result.stderr)
                self.assertEqual(result.stdout, "")

    def mapping_files(self, directory):
        return {path.name: path.read_bytes() for path in directory.iterdir()}

    def test_delivers_each_mapping_as_an_immutable_file(self):
        result = self.render(MAPPINGS)
        self.assertEqual(result.returncode, 0, result.stderr)
        overlay = json.loads(result.stdout)
        self.assertEqual(stat.S_IMODE(self.mapping_directory.lstat().st_mode), 0o700)
        paths = {}
        for relay in ("connection-ledger", "connection-unused-tcp"):
            path = Path(overlay["configs"][relay]["file"])
            data = path.read_bytes()
            # A content-addressed name: a changed mapping never rewrites a mounted file.
            self.assertEqual(path, self.mapping_directory / f"{relay}.{hashlib.sha256(data).hexdigest()}.json")
            self.assertTrue(stat.S_ISREG(path.lstat().st_mode))
            self.assertEqual(stat.S_IMODE(path.lstat().st_mode), 0o644)
            paths[relay] = path
        self.assertEqual(set(self.mapping_files(self.mapping_directory)), {path.name for path in paths.values()})
        self.assertEqual(
            [entry["target"] for entry in overlay["services"]["application"]["configs"]],
            ["/run/connections/functions/ledger.json", "/run/connections/functions/unused-tcp.json"],
        )

        inodes = {path.name: (path.stat().st_ino, path.stat().st_mtime_ns) for path in self.mapping_directory.iterdir()}
        again = self.render(MAPPINGS)
        self.assertEqual(again.returncode, 0, again.stderr)
        self.assertEqual(json.loads(again.stdout)["configs"], overlay["configs"])
        self.assertEqual(
            {path.name: (path.stat().st_ino, path.stat().st_mtime_ns) for path in self.mapping_directory.iterdir()}, inodes,
        )

        before = self.mapping_files(self.mapping_directory)
        changed = self.render(dict(MAPPINGS, ledger=dict(MAPPINGS["ledger"], database="ledger-next")))
        self.assertEqual(changed.returncode, 0, changed.stderr)
        moved = json.loads(changed.stdout)
        self.assertEqual(self.mapping(moved, "connection-ledger")["database"], "ledger-next")
        self.assertNotEqual(Path(moved["configs"]["connection-ledger"]["file"]), paths["connection-ledger"])
        self.assertEqual(Path(moved["configs"]["connection-unused-tcp"]["file"]), paths["connection-unused-tcp"])
        after = self.mapping_files(self.mapping_directory)
        self.assertEqual({name: after[name] for name in before}, before)
        self.assertEqual(len(after), 3)

    def test_writes_a_mapping_only_through_a_temporary_it_created(self):
        renderer = load_renderer()
        document = b'{"kind": "tcp"}'
        name = f"connection-x.{hashlib.sha256(document).hexdigest()}.json"
        self.mapping_directory.mkdir(mode=0o700)
        partial = self.mapping_directory / f".{name}.{'0' * 16}"
        with mock.patch.object(renderer.secrets, "token_hex", return_value="0" * 16):
            # Another writer's file under the same temporary name stays untouched.
            partial.write_bytes(b"not ours")
            with self.assertRaises(renderer.InvalidInput) as taken:
                renderer.write_mappings(self.mapping_directory, {name: document})
            self.assertEqual(str(taken.exception),
                             f"Cannot write {name}. Check the connection mapping directory and its permissions.")
            self.assertEqual(self.mapping_files(self.mapping_directory), {partial.name: b"not ours"})
            partial.unlink()
            # A failure after creating the temporary still removes it.
            with mock.patch.object(renderer.os, "link", side_effect=OSError("synthetic")):
                with self.assertRaises(renderer.InvalidInput) as failed:
                    renderer.write_mappings(self.mapping_directory, {name: document})
            self.assertEqual(str(failed.exception),
                             f"Cannot write {name}. Check the connection mapping directory and its permissions.")
            self.assertEqual(self.mapping_files(self.mapping_directory), {})
            renderer.write_mappings(self.mapping_directory, {name: document})
        self.assertEqual(self.mapping_files(self.mapping_directory), {name: document})

    def test_mapping_directory_defaults_to_the_deployment_root(self):
        with self.subTest(case="exported"), tempfile.TemporaryDirectory() as tmp:
            reference = Path(tmp) / "reference"
            reference.mkdir()
            result = self.render(MAPPINGS, credential_directory=Path(tmp) / "creds",
                                 reference_config=reference, mapping_directory=None)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(Path(json.loads(result.stdout)["configs"]["connection-ledger"]["file"]).parent,
                             reference / "connection-mappings")
            self.assertEqual([path.name for path in Path(tmp).iterdir()], ["reference"])

        with self.subTest(case="documented-layout"), tempfile.TemporaryDirectory() as tmp:
            config = Path(tmp) / "config"
            config.mkdir(mode=0o755)
            result = self.render(MAPPINGS, credential_directory=config / "connection-credentials", mapping_directory=None)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(Path(json.loads(result.stdout)["configs"]["connection-ledger"]["file"]).parent,
                             config / "connection-mappings")

        # A credential directory in a shared parent such as /tmp names no deployment root.
        # The guide keeps REFERENCE_CONFIG at 0700, so a parent its group can write is no
        # deployment root either.
        for label, mode in (("shared-parent", 0o1777), ("group-writable-parent", 0o770)):
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                shared = Path(tmp) / "shared"
                shared.mkdir()
                shared.chmod(mode)
                result = self.render(MAPPINGS, credential_directory=shared / "creds", mapping_directory=None)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")
                self.assertEqual(result.stderr, f"render-connections: {MAPPING_REFUSAL}\n")
                self.assertEqual(list(shared.iterdir()), [])

    def test_refuses_an_unsafe_mapping_directory_or_file(self):
        def refused(result, message):
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, "")
            self.assertEqual(result.stderr, f"render-connections: {message}\n")

        with self.subTest(case="relative"):
            refused(self.render(MAPPINGS, mapping_directory="connection-mappings"), MAPPING_REFUSAL)

        with self.subTest(case="credential-directory"), tempfile.TemporaryDirectory() as tmp:
            cred_dir = Path(tmp) / "creds"
            for directory in (cred_dir, cred_dir / "mappings"):
                refused(self.render(MAPPINGS, credential_directory=cred_dir, mapping_directory=directory),
                        "Keep the connection mapping files out of the credential directory.")
            self.assertFalse(cred_dir.exists())

        unsafe = "The connection mapping directory must be a directory you own that only you can write, not a link."
        with self.subTest(case="link"), tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "target"
            target.mkdir()
            (Path(tmp) / "link").symlink_to(target)
            refused(self.render(MAPPINGS, mapping_directory=Path(tmp) / "link"), unsafe)
            self.assertEqual(list(target.iterdir()), [])

        for label, mode in (("shared", 0o777), ("group-writable", 0o770)):
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                shared = Path(tmp) / "mappings"
                shared.mkdir()
                shared.chmod(mode)
                refused(self.render(MAPPINGS, mapping_directory=shared), unsafe)
                self.assertEqual(list(shared.iterdir()), [])

        # An existing directory the renderer cannot list is refused before any file is written.
        for label, mode in (("unreadable", 0o000), ("write-only", 0o300)):
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                closed = Path(tmp) / "mappings"
                closed.mkdir(mode=0o700)
                closed.chmod(mode)
                try:
                    refused(self.render(MAPPINGS, mapping_directory=closed),
                            "Cannot open the connection mapping directory. Check its permissions.")
                    self.assertEqual(stat.S_IMODE(closed.lstat().st_mode), mode)
                finally:
                    closed.chmod(0o700)
                self.assertEqual(list(closed.iterdir()), [])

        first = self.render(MAPPINGS)
        self.assertEqual(first.returncode, 0, first.stderr)
        ledger = Path(json.loads(first.stdout)["configs"]["connection-ledger"]["file"])
        original = ledger.read_bytes()
        conflict = f"Cannot keep {ledger.name}: the connection mapping directory holds other content under that name."
        with self.subTest(case="changed-file"):
            ledger.chmod(0o600)
            ledger.write_bytes(b"{}")
            refused(self.render(MAPPINGS), conflict)
            self.assertEqual(ledger.read_bytes(), b"{}")
        with self.subTest(case="linked-file"), tempfile.TemporaryDirectory() as tmp:
            outside = Path(tmp) / "outside.json"
            outside.write_bytes(original)
            ledger.unlink()
            ledger.symlink_to(outside)
            refused(self.render(MAPPINGS), conflict)
            self.assertTrue(ledger.is_symlink())
            self.assertEqual(outside.read_bytes(), original)

    def provided_manifest(self, connections, service_id=PROVIDED_NAME_VECTORS[0][0]):
        refs = [{"name": name, "kind": spec["kind"]} for name, spec in connections.items() if spec["kind"] == "postgres"]
        return self.manifest_with(connections, service_id=service_id, function_refs=refs)

    def connection_config(self, overlay, name):
        target = f"/run/connections/functions/{name}.json"
        matches = [entry for entry in overlay["services"]["application"]["configs"] if entry["target"] == target]
        self.assertEqual(len(matches), 1, f"expected one config mount for {target}")
        return self.mapping(overlay, matches[0]["source"])

    def envoy_static_resources(self, relay):
        command = relay["command"]
        for index, token in enumerate(command):
            if token == "--config-yaml" and index + 1 < len(command):
                return json.loads(command[index + 1])["static_resources"]
            if token.startswith("--config-yaml="):
                return json.loads(token.split("=", 1)[1])["static_resources"]
        raise AssertionError("relay command does not carry --config-yaml")

    def assert_relay(self, relay, *, networks, upstream, listen_port=15432, cluster_type=None):
        self.assertIsInstance(relay["networks"], dict)
        self.assertEqual(set(relay["networks"]), networks)
        front = relay["networks"]["function-egress"]["ipv4_address"]
        self.assertTrue(isinstance(front, str) and bool(front))
        self.assertFalse(relay.get("ports"))
        self.assertFalse(relay.get("volumes"))
        self.assertEqual(relay["cap_drop"], ["ALL"])
        self.assertTrue(relay.get("read_only"))
        resources = self.envoy_static_resources(relay)
        (listener,) = resources["listeners"]
        self.assertEqual(listener["address"]["socket_address"], {"address": front, "port_value": listen_port})
        (cluster,) = resources["clusters"]
        if cluster_type is not None:
            self.assertEqual(cluster["type"], cluster_type)
        (endpoint,) = cluster["load_assignment"]["endpoints"][0]["lb_endpoints"]
        self.assertEqual(endpoint["endpoint"]["address"]["socket_address"], upstream)
        return front

    _native_image_cache = None

    @classmethod
    def native_image(cls):
        if cls._native_image_cache is None:
            cls._native_image_cache = subprocess.run(
                ["yq", "-r", '.["x-native"].image', str(RECIPE / "compose.yaml")],
                capture_output=True, text=True, check=True,
            ).stdout.strip()
        return cls._native_image_cache

    def readonly_bind(self, source, target, *, escape_compose=False):
        value = str(source).replace("$", "$$") if escape_compose else str(source)
        return {
            "type": "bind",
            "source": value,
            "target": target,
            "read_only": True,
            "bind": {"create_host_path": False},
        }

    def assert_mounts(self, volumes, expected):
        self.assertEqual(len(volumes), len(expected), "unexpected duplicate or extra volume mounts")
        self.assertEqual({mount["target"]: mount for mount in volumes}, expected)

    def assert_no_secrets(self, text, secrets, context):
        for secret in secrets:
            self.assertFalse(secret in text, f"{context} must not emit sensitive credential bytes")

    def seed_credential(self, path, role, password, mode=0o600):
        content = json.dumps({"user": role, "password": password})
        path.write_text(content)
        path.chmod(mode)
        return content

    def expected_removal_warning(self, name, database, role):
        return (
            f"render-connections: warning: connection {name} is no longer provided. "
            f"Its database {database} and role {role} are kept in PostgreSQL. "
            "Nothing was dropped. Back up or drop the database yourself, then delete "
            f"connection-{name} from the credential directory to stop this warning."
        )

    def assert_provisioner(self, overlay, provided_names, cred_dir, *, store=False):
        services = overlay["services"]
        self.assertIn(PROVISION_SERVICE, services)
        provisioner = services[PROVISION_SERVICE]
        image = provisioner.get("image", "")
        self.assertIsNotNone(re.fullmatch(r"[^@\s]+@sha256:[a-f0-9]{64}", image))
        self.assertEqual(image, self.native_image())
        self.assertEqual(provisioner.get("user"), NATIVE_USER)
        self.assertTrue(provisioner.get("read_only"))
        self.assertEqual(provisioner.get("cap_drop"), ["ALL"])
        self.assertEqual(provisioner.get("security_opt"), ["no-new-privileges:true"])
        self.assertEqual(provisioner.get("networks"), ["database"])
        self.assertNotIn("ports", provisioner)
        self.assertNotIn("network_mode", provisioner)
        self.assertNotIn("profiles", provisioner)
        self.assertEqual(provisioner.get("restart"), "no")
        self.assertEqual(provisioner.get("depends_on"), {"postgres": {"condition": "service_healthy"}})
        self.assertEqual(provisioner.get("entrypoint"), ["/opt/native/bregctl"])

        expected_command = [
            "rstack-dev", "hosted-service-provision",
            "--manifest", "/run/provision/manifest.json",
        ]
        for name in sorted(provided_names):
            expected_command.extend(["--provided", name])
        if store:
            expected_command.append("--store")
        expected_command.extend([
            "--admin-url-file", "/run/provision/admin-database-url",
            "--ca-file", "/run/provision/postgres-ca.pem",
            "--credential-directory", "/run/provision/credentials",
        ])
        self.assertEqual(provisioner.get("command"), expected_command)

        expected_mounts = {
            "/opt/native/bregctl": self.readonly_bind(BREGCTL_SOURCE, "/opt/native/bregctl"),
            "/run/provision/manifest.json": self.readonly_bind(MANIFEST_SOURCE, "/run/provision/manifest.json"),
            "/run/provision/admin-database-url": self.readonly_bind(ADMIN_URL_SOURCE, "/run/provision/admin-database-url"),
            "/run/provision/postgres-ca.pem": self.readonly_bind(POSTGRES_CA_SOURCE, "/run/provision/postgres-ca.pem"),
        }
        for name in sorted(provided_names):
            target = f"/run/provision/credentials/connection-{name}"
            expected_mounts[target] = self.readonly_bind(
                cred_dir / f"connection-{name}", target, escape_compose=True,
            )
        if store:
            target = f"/run/provision/credentials/{SERVICE_STORE}"
            expected_mounts[target] = self.readonly_bind(cred_dir / SERVICE_STORE, target, escape_compose=True)
        self.assert_mounts(provisioner.get("volumes", []), expected_mounts)
        return provisioner

    def assert_refused_without_side_effects(
        self, source, manifest, *, is_yaml=False, require_stderr=(), forbid_stderr=(), admin=False,
    ):
        with tempfile.TemporaryDirectory() as tmp:
            cred_dir = Path(tmp) / "creds"
            cred_dir.mkdir()
            if admin:
                self.stage_admin(Path(tmp))
            render_fn = self.render_yaml if is_yaml else self.render
            result = render_fn(source, manifest, credential_directory=cred_dir)
            self.assertNotEqual(result.returncode, 0, "expected renderer refusal")
            self.assertTrue(result.stdout == "", "refusal must not emit overlay stdout")
            self.assertTrue(bool(result.stderr.strip()), "refusal must write a diagnostic to stderr")
            for token in require_stderr:
                self.assertTrue(token in result.stderr, f"expected {token!r} in refusal stderr")
            for token in forbid_stderr:
                self.assertFalse(token in result.stderr, f"refusal stderr must not contain {token!r}")
            self.assertEqual(list(cred_dir.iterdir()), [], "refusal must not create credential files")
            self.assertFalse(self.mapping_directory.exists(), "refusal must not write mapping files")

    def test_provided_names_match_the_shared_vectors(self):
        renderer = load_renderer()
        derive = getattr(renderer, "postgres_names", None)
        self.assertTrue(
            callable(derive),
            "render-connections.py must expose postgres_names(service_id, connection) -> (database, role)",
        )
        self.assertEqual(len(NAME_VECTORS), 11)
        seen_pairs = set()
        seen_stems = set()
        saw_maximum = False
        saw_store = False
        for vector in NAME_VECTORS:
            self.assertEqual(set(vector), {"serviceId", "connection", "database", "role"})
            service_id = vector["serviceId"]
            connection = vector["connection"]
            expected_db = vector["database"]
            expected_role = vector["role"]
            pair = (service_id, connection)
            with self.subTest(service_id=service_id, connection=connection):
                self.assertNotIn(pair, seen_pairs)
                seen_pairs.add(pair)
                result = derive(service_id, connection)
                self.assertIsInstance(result, tuple)
                self.assertEqual(len(result), 2)
                database, role = result
                self.assertEqual(database, expected_db)
                self.assertEqual(role, expected_role)
                self.assertLessEqual(len(database.encode("utf-8")), 63)
                self.assertLessEqual(len(role.encode("utf-8")), 63)
                self.assertTrue(database.startswith("db_"))
                self.assertTrue(role.startswith("rw_"))
                stem = database[3:]
                self.assertEqual(stem, role[3:])
                self.assertIsNotNone(re.fullmatch(r"[A-Za-z0-9_]+", database))
                self.assertIsNotNone(re.fullmatch(r"[A-Za-z0-9_]+", role))
                self.assertNotIn(stem, seen_stems)
                seen_stems.add(stem)
                if len(service_id) == 64 and len(connection) == 30:
                    self.assertEqual(len(database.encode("utf-8")), 63)
                    self.assertEqual(len(role.encode("utf-8")), 63)
                    saw_maximum = True
                if connection == "_store":
                    saw_store = True
        self.assertTrue(saw_maximum)
        self.assertTrue(saw_store)

    def test_provided_postgres_with_mapped_tcp_renders_provisioner_relay_and_tls(self):
        canary_secret = "SYNTHETIC-CANARY-CREDENTIAL-DO-NOT-EMIT"
        ledger_vec = PROVIDED_NAME_VECTORS[0]
        max_vec = PROVIDED_NAME_VECTORS[1]
        cases = (
            ("single-ledger", ledger_vec[0], (ledger_vec[1:],), False),
            ("single-ledger-migrated", ledger_vec[0], (ledger_vec[1:],), True),
            ("max-length-names", max_vec[0], (max_vec[1:],), False),
            ("multi-unsorted-provided", ledger_vec[0], (STORE_NAME_VECTOR[1:], ledger_vec[1:]), False),
        )
        for label, service_id, provided_entries, with_migrations in cases:
            with self.subTest(case=label):
                connections = {}
                mappings = {}
                for pg_name, _db, _role in provided_entries:
                    pg_spec = {"kind": "postgres"}
                    if with_migrations:
                        pg_spec["migrations"] = {"directory": f"migrations/{pg_name}", "files": ["0001_init.sql"]}
                    connections[pg_name] = pg_spec
                    mappings[pg_name] = {"provided": True}
                connections["unused-tcp"] = {"kind": "tcp"}
                mappings["unused-tcp"] = MAPPINGS["unused-tcp"]
                manifest = self.provided_manifest(connections, service_id)

                with tempfile.TemporaryDirectory() as tmp:
                    cred_dir = Path(tmp) / "creds"
                    cred_dir.mkdir()
                    seeded = {}
                    for pg_name, _db, expected_role in provided_entries:
                        cred_path = cred_dir / f"connection-{pg_name}"
                        seeded[pg_name] = (cred_path, self.seed_credential(cred_path, expected_role, canary_secret))

                    result = self.render(mappings, manifest, credential_directory=cred_dir)
                    self.assertEqual(result.returncode, 0, "expected provided postgres render to succeed")
                    self.assert_no_secrets(result.stdout + result.stderr, (canary_secret,), "provided render output")
                    for pg_name, (cred_path, expected_text) in seeded.items():
                        self.assertTrue(cred_path.read_text() == expected_text, "pre-existing credential file must remain unchanged")
                        self.assertEqual(stat.S_IMODE(cred_path.stat().st_mode) & 0o077, 0)
                    if with_migrations:
                        self.assertFalse(
                            "migrations" in result.stdout or "0001_init.sql" in result.stdout,
                            "migrations metadata must not appear in overlay",
                        )

                    overlay = json.loads(result.stdout)
                    services = overlay["services"]
                    provided_names = [pg_name for pg_name, _db, _role in provided_entries]
                    pg_relays = [f"connection-{pg_name}" for pg_name in provided_names]
                    tcp_relay_name = "connection-unused-tcp"
                    self.assertEqual(
                        set(services),
                        {"application", PROVISION_SERVICE, tcp_relay_name, *pg_relays},
                    )
                    self.assertEqual(set(overlay["networks"]), {f"{tcp_relay_name}-out"})

                    application = services["application"]
                    self.assertNotIn("networks", application)
                    expected_depends = {
                        PROVISION_SERVICE: {"condition": "service_completed_successfully"},
                        tcp_relay_name: {"condition": "service_started"},
                    }
                    expected_app_mounts = {}
                    fronts = []
                    for pg_name, expected_db, _role in provided_entries:
                        pg_relay_name = f"connection-{pg_name}"
                        ca_target = f"/run/secrets/functions/{pg_relay_name}-ca.pem"
                        cred_target = f"/run/secrets/functions/{pg_relay_name}"
                        self.assertEqual(self.connection_config(overlay, pg_name), {
                            "kind": "postgres", "host": pg_relay_name, "port": 15432,
                            "database": expected_db, "serverName": "postgres", "caBundleFile": ca_target,
                        })
                        expected_depends[pg_relay_name] = {"condition": "service_started"}
                        expected_app_mounts[cred_target] = self.readonly_bind(
                            cred_dir / pg_relay_name, cred_target, escape_compose=True,
                        )
                        expected_app_mounts[ca_target] = self.readonly_bind(POSTGRES_CA_SOURCE, ca_target)
                        fronts.append(self.assert_relay(
                            services[pg_relay_name],
                            networks={"function-egress", "database"},
                            upstream={"address": "postgres", "port_value": 5432},
                            cluster_type="STRICT_DNS",
                        ))

                    self.assertEqual(self.connection_config(overlay, "unused-tcp"), {
                        "kind": "tcp", "host": tcp_relay_name, "port": 15432,
                    })
                    self.assertEqual(application["depends_on"], expected_depends)
                    self.assert_mounts(application["volumes"], expected_app_mounts)
                    self.assert_provisioner(overlay, provided_names, cred_dir)

                    fronts.append(self.assert_relay(
                        services[tcp_relay_name],
                        networks={"function-egress", f"{tcp_relay_name}-out"},
                        upstream={"address": MAPPINGS["unused-tcp"]["host"], "port_value": MAPPINGS["unused-tcp"]["port"]},
                        cluster_type="STATIC",
                    ))
                    self.assertEqual(len(fronts), len(set(fronts)))

    def test_provisioner_alone_mounts_the_administrator_url(self):
        service_id, pg_name, _db, role = PROVIDED_NAME_VECTORS[0]
        manifest = self.provided_manifest({
            pg_name: {"kind": "postgres"},
            "plain": {"kind": "postgres"},
            "unused-tcp": {"kind": "tcp"},
        }, service_id)
        mappings = {
            pg_name: {"provided": True},
            "plain": dict(MAPPINGS["ledger"], database="plain", credentialRef="secret:file/plain-db", caBundleRef="secret:file/plain-ca.pem"),
            "unused-tcp": MAPPINGS["unused-tcp"],
        }
        with tempfile.TemporaryDirectory() as tmp:
            cred_dir = Path(tmp) / "creds"
            cred_dir.mkdir()
            self.seed_credential(cred_dir / f"connection-{pg_name}", role, "SYNTHETIC-CANARY-ADMIN-ISOLATION")
            result = self.render(mappings, manifest, credential_directory=cred_dir)
            self.assertEqual(result.returncode, 0, "expected mixed provided and mapped render to succeed")
            overlay = json.loads(result.stdout)
            provisioner = self.assert_provisioner(overlay, (pg_name,), cred_dir)
            self.assertIn("--admin-url-file", provisioner["command"])
            self.assertFalse(provisioner.get("environment"))
            for name, service in overlay["services"].items():
                if name == PROVISION_SERVICE:
                    continue
                serialized = json.dumps(service)
                self.assertNotIn("admin-database-url", serialized)
                self.assertNotIn("connections-admin", serialized)
            configs_text = json.dumps(overlay["configs"])
            self.assertNotIn("admin-database-url", configs_text)
            self.assertNotIn("connections-admin", configs_text)

        mapped_only = self.render(MAPPINGS)
        self.assertEqual(mapped_only.returncode, 0, mapped_only.stderr)
        self.assertNotIn("admin-database-url", mapped_only.stdout)
        self.assertNotIn("connections-admin", mapped_only.stdout)

    def test_provisioner_mounts_only_provided_credentials_read_only(self):
        service_id, ledger_name, _ledger_db, ledger_role = PROVIDED_NAME_VECTORS[0]
        _store_service, store_name, _store_db, store_role = STORE_NAME_VECTOR
        manifest = self.provided_manifest({
            store_name: {"kind": "postgres"},
            ledger_name: {"kind": "postgres"},
            "plain": {"kind": "postgres"},
            "unused-tcp": {"kind": "tcp"},
        }, service_id)
        mappings = {
            store_name: {"provided": True},
            ledger_name: {"provided": True},
            "plain": dict(
                MAPPINGS["ledger"], database="plain",
                credentialRef="secret:file/plain-db", caBundleRef="secret:file/plain-ca.pem",
            ),
            "unused-tcp": MAPPINGS["unused-tcp"],
        }
        with tempfile.TemporaryDirectory() as tmp:
            cred_dir = Path(tmp) / "creds$dir"
            cred_dir.mkdir()
            self.seed_credential(cred_dir / f"connection-{ledger_name}", ledger_role, "SYNTHETIC-CANARY-LEDGER")
            self.seed_credential(cred_dir / f"connection-{store_name}", store_role, "SYNTHETIC-CANARY-STORE")
            (cred_dir / "plain-db").write_text("SYNTHETIC-CANARY-PLAIN-DB\n")
            (cred_dir / "plain-ca.pem").write_text("SYNTHETIC-CANARY-PLAIN-CA\n")
            (cred_dir / "unrelated-secret").write_text("SYNTHETIC-CANARY-UNRELATED\n")

            result = self.render(mappings, manifest, credential_directory=cred_dir)
            self.assertEqual(result.returncode, 0, "expected mixed multi-provided render to succeed")
            self.assert_no_secrets(
                result.stdout + result.stderr,
                (
                    "SYNTHETIC-CANARY-LEDGER",
                    "SYNTHETIC-CANARY-STORE",
                    "SYNTHETIC-CANARY-PLAIN-DB",
                    "SYNTHETIC-CANARY-PLAIN-CA",
                    "SYNTHETIC-CANARY-UNRELATED",
                ),
                "mixed multi-provided render",
            )
            overlay = json.loads(result.stdout)
            provisioner = self.assert_provisioner(overlay, (store_name, ledger_name), cred_dir)
            provisioner_text = json.dumps(provisioner)
            for forbidden in ("plain-db", "plain-ca.pem", "unrelated-secret", "connection-unused-tcp"):
                self.assertNotIn(forbidden, provisioner_text)
            for mount in provisioner["volumes"]:
                self.assertNotEqual(mount["source"], str(cred_dir).replace("$", "$$"))
                self.assertTrue(mount["read_only"])
                self.assertFalse(mount["bind"]["create_host_path"])
            for relay_name in (f"connection-{ledger_name}", f"connection-{store_name}", "connection-plain", "connection-unused-tcp"):
                self.assertFalse(overlay["services"][relay_name].get("volumes"))
            self.assert_mounts(overlay["services"]["application"]["volumes"], {
                f"/run/secrets/functions/connection-{ledger_name}": self.readonly_bind(
                    cred_dir / f"connection-{ledger_name}", f"/run/secrets/functions/connection-{ledger_name}", escape_compose=True,
                ),
                f"/run/secrets/functions/connection-{ledger_name}-ca.pem": self.readonly_bind(
                    POSTGRES_CA_SOURCE, f"/run/secrets/functions/connection-{ledger_name}-ca.pem",
                ),
                f"/run/secrets/functions/connection-{store_name}": self.readonly_bind(
                    cred_dir / f"connection-{store_name}", f"/run/secrets/functions/connection-{store_name}", escape_compose=True,
                ),
                f"/run/secrets/functions/connection-{store_name}-ca.pem": self.readonly_bind(
                    POSTGRES_CA_SOURCE, f"/run/secrets/functions/connection-{store_name}-ca.pem",
                ),
                "/run/secrets/functions/connection-plain": self.readonly_bind(
                    cred_dir / "plain-db", "/run/secrets/functions/connection-plain", escape_compose=True,
                ),
                "/run/secrets/functions/connection-plain-ca.pem": self.readonly_bind(
                    cred_dir / "plain-ca.pem", "/run/secrets/functions/connection-plain-ca.pem", escape_compose=True,
                ),
            })

    def test_application_starts_only_after_the_provisioner_completes(self):
        service_id, ledger_name, _ledger_db, ledger_role = PROVIDED_NAME_VECTORS[0]
        _store_service, store_name, _store_db, store_role = STORE_NAME_VECTOR
        cases = (
            ("provided-only", {ledger_name: {"kind": "postgres"}}, {ledger_name: {"provided": True}}, (ledger_name,)),
            (
                "multi-provided-with-tcp",
                {store_name: {"kind": "postgres"}, ledger_name: {"kind": "postgres"}, "unused-tcp": {"kind": "tcp"}},
                {store_name: {"provided": True}, ledger_name: {"provided": True}, "unused-tcp": MAPPINGS["unused-tcp"]},
                (store_name, ledger_name),
            ),
        )
        roles = {ledger_name: ledger_role, store_name: store_role}
        for label, connections, mappings, provided_names in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                cred_dir = Path(tmp) / "creds"
                cred_dir.mkdir()
                for name in provided_names:
                    self.seed_credential(cred_dir / f"connection-{name}", roles[name], "SYNTHETIC-CANARY-ORDER")
                manifest = self.provided_manifest(connections, service_id)
                result = self.render(mappings, manifest, credential_directory=cred_dir)
                self.assertEqual(result.returncode, 0, "expected provided render to succeed")
                overlay = json.loads(result.stdout)
                services = overlay["services"]
                provisioner = self.assert_provisioner(overlay, provided_names, cred_dir)
                self.assertEqual(provisioner["depends_on"], {"postgres": {"condition": "service_healthy"}})
                self.assertEqual(provisioner["restart"], "no")
                self.assertNotIn("profiles", provisioner)
                depends_on = services["application"]["depends_on"]
                expected_depends = {
                    PROVISION_SERVICE: {"condition": "service_completed_successfully"},
                    **{f"connection-{name}": {"condition": "service_started"} for name in connections},
                }
                self.assertEqual(depends_on, expected_depends)
                self.assertEqual(
                    [name for name, dep in depends_on.items() if dep.get("condition") == "service_completed_successfully"],
                    [PROVISION_SERVICE],
                )
                for name in connections:
                    self.assertEqual(
                        services[f"connection-{name}"].get("depends_on"),
                        {PROVISION_SERVICE: {"condition": "service_completed_successfully"}},
                    )

    def test_provided_only_render_creates_private_credential_directory(self):
        manifest = self.provided_manifest({"ledger": MIGRATIONS["valid"][0]["connections"]["ledger"]})
        mappings = {"ledger": {"provided": True}}
        with tempfile.TemporaryDirectory() as tmp:
            cred_dir = Path(tmp) / "connection-credentials"
            first = self.render(mappings, manifest, credential_directory=cred_dir)
            self.assertEqual(first.returncode, 0, first.stderr)
            self.assertEqual(stat.S_IMODE(cred_dir.stat().st_mode), 0o700)
            credential = cred_dir / "connection-ledger"
            self.assertEqual(stat.S_IMODE(credential.stat().st_mode), 0o600)
            original = credential.read_bytes()

            second = self.render(mappings, manifest, credential_directory=cred_dir)
            self.assertEqual(second.returncode, 0, second.stderr)
            self.assertTrue(credential.read_bytes() == original, "repeat render must preserve the credential")

    def test_provided_render_requires_existing_credential_directory_parent(self):
        manifest = self.provided_manifest({"ledger": {"kind": "postgres"}})
        with tempfile.TemporaryDirectory() as tmp:
            cred_dir = Path(tmp) / "missing" / "creds"
            result = self.render({"ledger": {"provided": True}}, manifest, credential_directory=cred_dir)
            self.assertEqual(result.returncode, 1)
            self.assertEqual(result.stdout, "")
            self.assertIn("Check the parent directory and its permissions.", result.stderr)
            self.assertFalse(cred_dir.parent.exists())

    def test_provided_postgres_creates_owner_only_credential_file_once_when_absent(self):
        service_id, pg_name, _expected_db, expected_role = PROVIDED_NAME_VECTORS[0]
        manifest = self.provided_manifest({pg_name: {"kind": "postgres"}, "unused-tcp": {"kind": "tcp"}}, service_id)
        mappings = {pg_name: {"provided": True}, "unused-tcp": MAPPINGS["unused-tcp"]}
        with tempfile.TemporaryDirectory() as tmp:
            cred_dir = Path(tmp) / "creds"
            cred_dir.mkdir()
            cred_dir.chmod(0o750)
            first = self.render(mappings, manifest, credential_directory=cred_dir)
            self.assertEqual(first.returncode, 0, "expected initial provided render to succeed")
            self.assertEqual(stat.S_IMODE(cred_dir.stat().st_mode), 0o750)
            cred_path = cred_dir / f"connection-{pg_name}"
            self.assertTrue(cred_path.exists(), "expected credential file for provided postgres")
            self.assertFalse((cred_dir / "connection-unused-tcp").exists(), "mapped tcp sibling must not create a credential file")
            st = cred_path.lstat()
            self.assertTrue(stat.S_ISREG(st.st_mode), "credential file must be a regular file")
            self.assertEqual(stat.S_IMODE(st.st_mode) & 0o077, 0)
            self.assertNotEqual(stat.S_IMODE(st.st_mode) & 0o400, 0)
            first_bytes = cred_path.read_bytes()
            try:
                credential = json.loads(first_bytes.decode("utf-8"))
            except (UnicodeError, json.JSONDecodeError):
                self.fail("generated credential file must contain valid UTF-8 JSON")
            self.assertTrue(isinstance(credential, dict), "generated credential file must contain a JSON object")
            self.assertEqual(set(credential), {"user", "password"})
            self.assertEqual(credential["user"], expected_role)
            password = credential["password"]
            self.assertTrue(
                isinstance(password, str) and len(password) >= 32,
                "generated password must be a string of at least 32 characters",
            )
            self.assertFalse(
                password in first.stdout or password in first.stderr,
                "generated password leaked into initial renderer output",
            )

            second = self.render(mappings, manifest, credential_directory=cred_dir)
            self.assertEqual(second.returncode, 0, "expected repeat provided render to succeed")
            self.assertTrue(cred_path.read_bytes() == first_bytes, "repeat render must preserve existing credential file")
            self.assertFalse(
                password in second.stdout or password in second.stderr,
                "generated password leaked into repeat renderer output",
            )

    def test_refuses_a_generated_credential_that_is_a_link_or_group_readable(self):
        service_id, ledger_name, _db, ledger_role = PROVIDED_NAME_VECTORS[0]
        manifest = self.provided_manifest({
            "alpha": {"kind": "postgres"},
            ledger_name: {"kind": "postgres"},
            "store": {"kind": "postgres"},
            "unused-tcp": {"kind": "tcp"},
        }, service_id)
        mappings = {
            "alpha": {"provided": True},
            ledger_name: {"provided": True},
            "store": {"provided": True},
            "unused-tcp": MAPPINGS["unused-tcp"],
        }
        expected_error = (
            f"connections.{ledger_name}: the generated credential file "
            f"connection-{ledger_name} must be a regular file readable only by its owner."
        )
        canary = "SYNTHETIC-CANARY-PERM-REFUSAL"
        cases = (
            ("symlink-to-regular", "symlink", None),
            ("dangling-symlink", "dangling", None),
            ("directory", "dir", None),
            ("group-readable-0640", "mode", 0o640),
            ("other-readable-0604", "mode", 0o604),
            ("world-readable-0644", "mode", 0o644),
            ("group-writable-0620", "mode", 0o620),
            ("other-exec-0601", "mode", 0o601),
        )
        for label, kind, mode in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                tmp_path = Path(tmp)
                cred_dir = tmp_path / "creds"
                cred_dir.mkdir()
                cred_path = cred_dir / f"connection-{ledger_name}"
                seeded = None
                if kind == "symlink":
                    target = tmp_path / "external-cred"
                    seeded = self.seed_credential(target, ledger_role, canary, mode=0o600)
                    cred_path.symlink_to(target)
                elif kind == "dangling":
                    cred_path.symlink_to(tmp_path / "missing-cred")
                elif kind == "dir":
                    cred_path.mkdir(mode=0o700)
                else:
                    seeded = self.seed_credential(cred_path, ledger_role, canary, mode=mode)

                result = self.render(mappings, manifest, credential_directory=cred_dir)
                self.assertNotEqual(result.returncode, 0, f"{label} must be refused")
                self.assertEqual(result.stdout, "")
                self.assertIn(expected_error, result.stderr)
                self.assert_no_secrets(result.stdout + result.stderr, (canary,), f"{label} refusal")
                self.assertEqual(list(cred_dir.iterdir()), [cred_path], "refusal must not create sibling or temporary files")
                if kind in ("symlink", "dangling"):
                    self.assertTrue(cred_path.is_symlink())
                elif kind == "dir":
                    self.assertTrue(cred_path.is_dir())
                else:
                    self.assertTrue(cred_path.read_text() == seeded, "refused credential file must remain unchanged")
                    self.assertEqual(stat.S_IMODE(cred_path.lstat().st_mode), mode)

    def test_refuses_a_mapped_reference_to_a_generated_credential(self):
        service_id, ledger_name, _db, _role = PROVIDED_NAME_VECTORS[0]
        manifest = self.provided_manifest({
            "alpha": {"kind": "postgres"},
            ledger_name: {"kind": "postgres"},
            "plain": {"kind": "postgres"},
            "unused-tcp": {"kind": "tcp"},
        }, service_id)
        for field in ("credentialRef", "caBundleRef"):
            with self.subTest(field=field):
                plain = dict(MAPPINGS["ledger"], database="plain", credentialRef="secret:file/plain-db")
                plain[field] = f"secret:file/connection-{ledger_name}"
                mappings = {
                    "alpha": {"provided": True},
                    ledger_name: {"provided": True},
                    "plain": plain,
                    "unused-tcp": MAPPINGS["unused-tcp"],
                }
                expected = (
                    f"connections.plain.{field}: connection-{ledger_name} is the generated "
                    f"credential of the provided connection {ledger_name}. Use another file name."
                )
                self.assert_refused_without_side_effects(mappings, manifest, require_stderr=(expected,))

        with self.subTest(case="mapped-only-allows-connection-prefix"):
            mapped_manifest = self.provided_manifest({
                ledger_name: {"kind": "postgres"},
                "plain": {"kind": "postgres"},
                "unused-tcp": {"kind": "tcp"},
            }, service_id)
            mapped_only = self.render({
                ledger_name: MAPPINGS["ledger"],
                "plain": dict(
                    MAPPINGS["ledger"], database="plain",
                    credentialRef=f"secret:file/connection-{ledger_name}",
                    caBundleRef="secret:file/connection-other",
                ),
                "unused-tcp": MAPPINGS["unused-tcp"],
            }, mapped_manifest)
            self.assertEqual(mapped_only.returncode, 0, mapped_only.stderr)

    def test_mapped_only_connections_emit_no_provisioning_service_or_credential_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            cred_dir = Path(tmp) / "creds"
            result = self.render(MAPPINGS, credential_directory=cred_dir)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse(cred_dir.exists())

        migrated_manifest = self.manifest_with(MIGRATIONS["valid"][1]["connections"], keep_function_refs=True)
        for label, manifest in (("without-migrations", None), ("with-migrations", migrated_manifest)):
            with self.subTest(label=label), tempfile.TemporaryDirectory() as tmp:
                cred_dir = Path(tmp) / "creds"
                cred_dir.mkdir()
                result = self.render(MAPPINGS, manifest, credential_directory=cred_dir)
                self.assertEqual(result.returncode, 0, "expected mapped-only render to succeed")
                services = json.loads(result.stdout)["services"]
                self.assertEqual(set(services), {"application", "connection-ledger", "connection-unused-tcp"})
                for name in MAPPINGS:
                    self.assertNotIn("depends_on", services[f"connection-{name}"])
                self.assertEqual(
                    services["application"]["depends_on"],
                    {
                        "connection-ledger": {"condition": "service_started"},
                        "connection-unused-tcp": {"condition": "service_started"},
                    },
                )
                for service in services.values():
                    self.assertNotIn("database", set(service.get("networks", ())))
                self.assertEqual(list(cred_dir.iterdir()), [])

    def test_removed_provided_connection_warns_and_names_the_kept_database(self):
        service_id, ledger_name, ledger_db, ledger_role = PROVIDED_NAME_VECTORS[0]
        _store_service, store_name, _store_db, store_role = STORE_NAME_VECTOR
        _renamed_service, _renamed_conn, renamed_db, renamed_role = RENAMED_SERVICE_VECTOR

        with self.subTest(case="removed-after-service-rename"), tempfile.TemporaryDirectory() as tmp:
            cred_dir = Path(tmp) / "creds"
            cred_dir.mkdir()
            canary_store = "SYNTHETIC-CANARY-STORE-KEEP"
            canary_old = "SYNTHETIC-CANARY-REMOVED-OLD"
            self.seed_credential(cred_dir / f"connection-{store_name}", store_role, canary_store)
            old_path = cred_dir / "connection-old-ledger"
            old_text = self.seed_credential(old_path, renamed_role, canary_old)

            manifest = self.provided_manifest({store_name: {"kind": "postgres"}, "unused-tcp": {"kind": "tcp"}}, service_id)
            mappings = {store_name: {"provided": True}, "unused-tcp": MAPPINGS["unused-tcp"]}
            result = self.render(mappings, manifest, credential_directory=cred_dir)
            self.assertEqual(result.returncode, 0, "expected render with leftover credential to succeed")
            overlay = json.loads(result.stdout)
            self.assert_provisioner(overlay, (store_name,), cred_dir)
            self.assertIn(self.expected_removal_warning("old-ledger", renamed_db, renamed_role), result.stderr)
            self.assert_no_secrets(result.stdout + result.stderr, (canary_store, canary_old), "removed connection render")
            self.assertTrue(old_path.read_text() == old_text, "leftover credential file must remain untouched")
            self.assertEqual(sorted(p.name for p in cred_dir.iterdir()), ["connection-old-ledger", f"connection-{store_name}"])

        with self.subTest(case="switched-to-mapped-and-ignores-non-matching-files"), tempfile.TemporaryDirectory() as tmp:
            cred_dir = Path(tmp) / "creds"
            cred_dir.mkdir()
            canaries = (
                "SYNTHETIC-CANARY-ACTIVE-STORE",
                "SYNTHETIC-CANARY-SWITCHED-LEDGER",
                "SYNTHETIC-CANARY-REFERENCED-PLAIN",
                "SYNTHETIC-CANARY-CUSTOM-USER",
                "SYNTHETIC-CANARY-EXTERNAL-FILE",
            )
            self.seed_credential(cred_dir / f"connection-{store_name}", store_role, canaries[0])
            ledger_path = cred_dir / f"connection-{ledger_name}"
            ledger_text = self.seed_credential(ledger_path, ledger_role, canaries[1])
            self.seed_credential(cred_dir / "connection-plain", store_role, canaries[2])
            self.seed_credential(cred_dir / "connection-custom", "manual_app_role", canaries[3])
            (cred_dir / "connection-linked").symlink_to(ledger_path)
            self.seed_credential(cred_dir / "external-ledger", ledger_role, canaries[4])

            manifest = self.provided_manifest({
                store_name: {"kind": "postgres"},
                ledger_name: {"kind": "postgres"},
                "plain": {"kind": "postgres"},
                "unused-tcp": {"kind": "tcp"},
            }, service_id)
            mappings = {
                store_name: {"provided": True},
                ledger_name: dict(MAPPINGS["ledger"], credentialRef="secret:file/external-ledger"),
                "plain": dict(MAPPINGS["ledger"], database="plain", credentialRef="secret:file/connection-plain"),
                "unused-tcp": MAPPINGS["unused-tcp"],
            }
            before_names = sorted(p.name for p in cred_dir.iterdir())
            result = self.render(mappings, manifest, credential_directory=cred_dir)
            self.assertEqual(result.returncode, 0, "expected render after switching connection to mapped to succeed")
            overlay = json.loads(result.stdout)
            self.assert_provisioner(overlay, (store_name,), cred_dir)
            self.assertIn(self.expected_removal_warning(ledger_name, ledger_db, ledger_role), result.stderr)
            for ignored in ("connection-store", "connection-plain", "connection-custom", "connection-linked", "external-ledger"):
                self.assertNotIn(ignored, result.stderr)
            self.assert_no_secrets(result.stdout + result.stderr, canaries, "switched-to-mapped render")
            self.assertTrue(ledger_path.read_text() == ledger_text, "leftover credential file must remain untouched")
            self.assertEqual(sorted(p.name for p in cred_dir.iterdir()), before_names)

    def test_last_provided_connection_removed_still_warns_with_no_provisioner_rendered(self):
        _service_id, ledger_name, ledger_db, ledger_role = PROVIDED_NAME_VECTORS[0]
        _renamed_service, _renamed_conn, renamed_db, renamed_role = RENAMED_SERVICE_VECTOR

        with self.subTest(case="switched-to-mapped-only"), tempfile.TemporaryDirectory() as tmp:
            cred_dir = Path(tmp) / "creds"
            cred_dir.mkdir()
            canary = "SYNTHETIC-CANARY-LAST-SWITCHED"
            leftover = cred_dir / f"connection-{ledger_name}"
            leftover_text = self.seed_credential(leftover, ledger_role, canary)
            result = self.render(MAPPINGS, None, credential_directory=cred_dir)
            self.assertEqual(result.returncode, 0, result.stderr)
            overlay = json.loads(result.stdout)
            self.assertEqual(set(overlay["services"]), {"application", "connection-ledger", "connection-unused-tcp"})
            self.assertNotIn(PROVISION_SERVICE, overlay["services"])
            self.assertNotIn("admin-database-url", result.stdout)
            for service in overlay["services"].values():
                self.assertNotIn("database", set(service.get("networks", ())))
            self.assertIn(self.expected_removal_warning(ledger_name, ledger_db, ledger_role), result.stderr)
            self.assert_no_secrets(result.stdout + result.stderr, (canary,), "last-provided switched render")
            self.assertTrue(leftover.read_text() == leftover_text, "leftover credential file must remain untouched")
            self.assertEqual(list(cred_dir.iterdir()), [leftover])

        with self.subTest(case="all-connections-removed"), tempfile.TemporaryDirectory() as tmp:
            cred_dir = Path(tmp) / "creds"
            cred_dir.mkdir()
            canary = "SYNTHETIC-CANARY-LAST-EMPTY"
            leftover = cred_dir / f"connection-{ledger_name}"
            leftover_text = self.seed_credential(leftover, renamed_role, canary)
            result = self.render({}, self.manifest_with({}), credential_directory=cred_dir)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout), {})
            self.assertIn(self.expected_removal_warning(ledger_name, renamed_db, renamed_role), result.stderr)
            self.assert_no_secrets(result.stdout + result.stderr, (canary,), "all-connections-removed render")
            self.assertTrue(leftover.read_text() == leftover_text, "leftover credential file must remain untouched")
            self.assertEqual(list(cred_dir.iterdir()), [leftover])

    def test_no_output_contains_a_generated_or_existing_password(self):
        service_id, ledger_name, _ledger_db, ledger_role = PROVIDED_NAME_VECTORS[0]
        _store_service, store_name, _store_db, store_role = STORE_NAME_VECTOR
        _renamed_service, _renamed_conn, _renamed_db, renamed_role = RENAMED_SERVICE_VECTOR
        manifest = self.provided_manifest({
            store_name: {"kind": "postgres"},
            ledger_name: {"kind": "postgres"},
            "plain": {"kind": "postgres"},
            "unused-tcp": {"kind": "tcp"},
        }, service_id)
        mappings = {
            store_name: {"provided": True},
            ledger_name: {"provided": True},
            "plain": dict(
                MAPPINGS["ledger"], database="plain",
                credentialRef="secret:file/plain-db", caBundleRef="secret:file/plain-ca.pem",
            ),
            "unused-tcp": MAPPINGS["unused-tcp"],
        }
        existing_canary = "SYNTHETIC-CANARY-EXISTING-PROVIDED-01"
        removed_canary = "SYNTHETIC-CANARY-REMOVED-PROVIDED-02"
        mapped_canary = "SYNTHETIC-CANARY-MAPPED-CREDENTIAL-03"
        ca_canary = "SYNTHETIC-CANARY-MAPPED-CA-BYTES-04"
        with tempfile.TemporaryDirectory() as tmp:
            cred_dir = Path(tmp) / "creds"
            cred_dir.mkdir()
            ledger_path = cred_dir / f"connection-{ledger_name}"
            self.seed_credential(ledger_path, ledger_role, existing_canary)
            self.seed_credential(cred_dir / "connection-old", renamed_role, removed_canary)
            self.seed_credential(cred_dir / "plain-db", "mapped_user", mapped_canary)
            (cred_dir / "plain-ca.pem").write_text(ca_canary + "\n")

            first = self.render(mappings, manifest, credential_directory=cred_dir)
            self.assertEqual(first.returncode, 0, "expected initial render to succeed")
            store_path = cred_dir / f"connection-{store_name}"
            self.assertTrue(store_path.exists(), "expected generated credential file for absent provided connection")
            store_text = store_path.read_text()
            generated = json.loads(store_text)
            self.assertEqual(set(generated), {"user", "password"})
            self.assertEqual(generated["user"], store_role)
            generated_password = generated["password"]
            self.assertTrue(
                isinstance(generated_password, str) and bool(re.fullmatch(r"[A-Za-z0-9_-]{43,128}", generated_password)),
                "generated password must match the 43-to-128 URL-safe base64 format",
            )
            self.assertIn("connection old is no longer provided", first.stderr)
            secrets = (generated_password, store_text, existing_canary, removed_canary, mapped_canary, ca_canary)
            self.assert_no_secrets(first.stdout + first.stderr, secrets, "initial provided render")

            second = self.render(mappings, manifest, credential_directory=cred_dir)
            self.assertEqual(second.returncode, 0, "expected repeat render to succeed")
            self.assertTrue(store_path.read_text() == store_text, "repeat render must preserve generated credential")
            self.assert_no_secrets(second.stdout + second.stderr, secrets, "repeat provided render")

            ledger_path.chmod(0o640)
            refused = self.render(mappings, manifest, credential_directory=cred_dir)
            self.assertNotEqual(refused.returncode, 0, "group-readable credential must be refused")
            self.assertEqual(refused.stdout, "")
            self.assertIn("must be a regular file readable only by its owner", refused.stderr)
            self.assert_no_secrets(refused.stdout + refused.stderr, secrets, "permission refusal output")

    def test_refuses_invalid_provided_values_before_side_effects(self):
        solo_manifest = self.provided_manifest({"ledger": {"kind": "postgres"}, "unused-tcp": {"kind": "tcp"}})
        sibling_manifest = self.provided_manifest({
            "alpha": {"kind": "postgres"}, "ledger": {"kind": "postgres"}, "unused-tcp": {"kind": "tcp"},
        })
        cases = (
            ("false", False, True),
            ("null", None, False),
            ("string-true", "true", True),
            ("string-false", "false", True),
            ("string-canary", "synthetic-canary", True),
            ("int-one", 1, True),
            ("int-zero", 0, True),
            ("float", 1.5, False),
        )
        variants = (
            ("solo", solo_manifest, {"unused-tcp": MAPPINGS["unused-tcp"]}),
            ("after-valid-provided", sibling_manifest, {"alpha": {"provided": True}, "unused-tcp": MAPPINGS["unused-tcp"]}),
        )
        for label, value, expect_path in cases:
            for variant, manifest, base in variants:
                with self.subTest(case=label, variant=variant):
                    self.assert_refused_without_side_effects(
                        dict(base, ledger={"provided": value}),
                        manifest,
                        require_stderr=("connections.ledger",) if expect_path else (),
                        forbid_stderr=("connections.ledger.provided: unknown field", "synthetic-canary"),
                    )

    def test_refuses_provided_alongside_other_keys_before_side_effects(self):
        manifest = self.provided_manifest({
            "alpha": {"kind": "postgres"}, "ledger": {"kind": "postgres"}, "unused-tcp": {"kind": "tcp"},
        })
        cases = (
            ("full-postgres", {"provided": True, **MAPPINGS["ledger"]}),
            ("false-with-postgres", {"provided": False, **MAPPINGS["ledger"]}),
            ("host", {"provided": True, "host": MAPPINGS["ledger"]["host"]}),
            ("port", {"provided": True, "port": 5432}),
            ("database", {"provided": True, "database": "synthetic-canary"}),
            ("credentialRef", {"provided": True, "credentialRef": "secret:file/synthetic-canary"}),
            ("caBundleRef", {"provided": True, "caBundleRef": "secret:file/synthetic-canary-ca.pem"}),
            ("unknown-key", {"provided": True, "extra": "synthetic-canary"}),
        )
        for label, bad_ledger in cases:
            with self.subTest(case=label):
                self.assert_refused_without_side_effects(
                    {"alpha": {"provided": True}, "ledger": bad_ledger, "unused-tcp": MAPPINGS["unused-tcp"]},
                    manifest,
                    require_stderr=("connections.ledger",),
                    forbid_stderr=("connections.ledger.provided: unknown field", "synthetic-canary"),
                )

    def test_refuses_provided_on_tcp_before_side_effects(self):
        manifest = self.provided_manifest({"ledger": {"kind": "postgres"}, "unused-tcp": {"kind": "tcp"}})
        for label, ledger_mapping in (
            ("mapped-postgres-sibling", MAPPINGS["ledger"]),
            ("provided-postgres-sibling", {"provided": True}),
        ):
            with self.subTest(case=label):
                self.assert_refused_without_side_effects(
                    {"ledger": ledger_mapping, "unused-tcp": {"provided": True}},
                    manifest,
                    require_stderr=("connections.unused-tcp",),
                )

    def test_refuses_provided_for_undeclared_connection_before_side_effects(self):
        manifest = self.provided_manifest({"ledger": {"kind": "postgres"}, "unused-tcp": {"kind": "tcp"}})
        self.assert_refused_without_side_effects(
            {"ledger": {"provided": True}, "unused-tcp": MAPPINGS["unused-tcp"], "zzz-extra": {"provided": True}},
            manifest,
            require_stderr=("connections.zzz-extra", "undeclared"),
        )

    def test_refuses_missing_mappings_with_provided_sibling_before_side_effects(self):
        two_conn = self.provided_manifest({"ledger": {"kind": "postgres"}, "unused-tcp": {"kind": "tcp"}})
        migrated = self.provided_manifest({
            "ledger": {"kind": "postgres", "migrations": {"directory": "migrations/ledger", "files": ["0001_init.sql"]}},
            "unused-tcp": {"kind": "tcp"},
        })
        three_conn = self.provided_manifest({
            "alpha": {"kind": "postgres"}, "ledger": {"kind": "postgres"}, "unused-tcp": {"kind": "tcp"},
        })
        cases = (
            ("omitted-postgres", two_conn, {"unused-tcp": MAPPINGS["unused-tcp"]}, ("connections.ledger", "missing")),
            ("omitted-migrated-postgres", migrated, {"unused-tcp": MAPPINGS["unused-tcp"]}, ("connections.ledger", "missing")),
            ("omitted-tcp-after-provided", two_conn, {"ledger": {"provided": True}}, ("connections.unused-tcp", "missing")),
            ("omitted-postgres-after-provided", three_conn, {"alpha": {"provided": True}, "unused-tcp": MAPPINGS["unused-tcp"]}, ("connections.ledger", "missing")),
            ("empty-postgres-object-after-provided", three_conn, {"alpha": {"provided": True}, "ledger": {}, "unused-tcp": MAPPINGS["unused-tcp"]}, ("connections.ledger",)),
        )
        for label, manifest, mappings, expected in cases:
            with self.subTest(case=label):
                self.assert_refused_without_side_effects(mappings, manifest, require_stderr=expected)

    def test_refuses_duplicate_yaml_keys_for_provided_before_side_effects(self):
        manifest = self.provided_manifest({
            "alpha": {"kind": "postgres"}, "ledger": {"kind": "postgres"}, "unused-tcp": {"kind": "tcp"},
        })
        envelope = (
            "apiVersion: id.registrystack.org/formats/platform/connections/v1alpha1\n"
            "kind: PlatformConnectionsConfig\n"
            "connections:\n"
            "  alpha:\n"
            "    provided: true\n"
            f"  unused-tcp: {{host: {MAPPINGS['unused-tcp']['host']}, port: {MAPPINGS['unused-tcp']['port']}}}\n"
        )
        cases = (
            ("duplicate-provided-true", "  ledger:\n    provided: true\n    provided: true\n"),
            ("duplicate-provided-false-true", "  ledger:\n    provided: false\n    provided: true\n"),
            ("duplicate-connection-key", "  ledger:\n    provided: true\n  ledger:\n    provided: true\n"),
        )
        for label, suffix in cases:
            with self.subTest(case=label):
                self.assert_refused_without_side_effects(
                    envelope + suffix, manifest, is_yaml=True, require_stderr=("duplicate mapping key",),
                )

    def test_refuses_boolean_values_in_mapped_fields_and_values(self):
        manifest = self.provided_manifest({"ledger": {"kind": "postgres"}, "unused-tcp": {"kind": "tcp"}})
        for value in (True, False):
            for field in ("host", "port", "database", "credentialRef", "caBundleRef"):
                with self.subTest(connection="ledger", field=field, value=value):
                    self.assert_refused_without_side_effects(
                        {"ledger": dict(MAPPINGS["ledger"], **{field: value}), "unused-tcp": MAPPINGS["unused-tcp"]},
                        manifest,
                        require_stderr=(f"connections.ledger.{field}",),
                    )
            for field in ("host", "port", "caBundleRef"):
                with self.subTest(connection="unused-tcp", field=field, value=value):
                    self.assert_refused_without_side_effects(
                        {"ledger": MAPPINGS["ledger"], "unused-tcp": dict(MAPPINGS["unused-tcp"], **{field: value})},
                        manifest,
                        require_stderr=(f"connections.unused-tcp.{field}",),
                    )
            with self.subTest(connection="unused-tcp", field="provided", value=value):
                self.assert_refused_without_side_effects(
                    {"ledger": MAPPINGS["ledger"], "unused-tcp": {"provided": value}},
                    manifest,
                    require_stderr=("connections.unused-tcp.provided",),
                )
            for name in ("ledger", "unused-tcp"):
                with self.subTest(whole_connection=name, value=value):
                    self.assert_refused_without_side_effects(
                        dict(MAPPINGS, **{name: value}),
                        manifest,
                        require_stderr=(f"connections.{name}",),
                    )

    def test_refuses_boolean_yaml_keys_and_aliases_for_provided(self):
        envelope = (
            "apiVersion: id.registrystack.org/formats/platform/connections/v1alpha1\n"
            "kind: PlatformConnectionsConfig\n"
        )
        for key in ("true", "false"):
            with self.subTest(boolean_key=key):
                manifest = self.manifest_with({key: {"kind": "tcp"}})
                source = (
                    envelope
                    + "connections:\n"
                    + f"  {key}:\n"
                    + f"    host: {MAPPINGS['unused-tcp']['host']}\n"
                    + f"    port: {MAPPINGS['unused-tcp']['port']}\n"
                )
                self.assert_refused_without_side_effects(source, manifest, is_yaml=True)
            with self.subTest(connections_scalar=key):
                self.assert_refused_without_side_effects(
                    envelope + f"connections: {key}\n",
                    None,
                    is_yaml=True,
                    require_stderr=("connections must be an object",),
                )

        manifest = self.provided_manifest({
            "alpha": {"kind": "postgres"}, "ledger": {"kind": "postgres"}, "unused-tcp": {"kind": "tcp"},
        })
        alias_source = (
            envelope
            + "connections:\n"
            + "  alpha: &provided_pg\n"
            + "    provided: true\n"
            + "  ledger: *provided_pg\n"
            + f"  unused-tcp: {{host: {MAPPINGS['unused-tcp']['host']}, port: {MAPPINGS['unused-tcp']['port']}}}\n"
        )
        self.assert_refused_without_side_effects(
            alias_source, manifest, is_yaml=True, require_stderr=("without anchors or aliases",),
        )
        yes_source = (
            envelope
            + "connections:\n"
            + "  alpha:\n"
            + "    provided: true\n"
            + "  ledger:\n"
            + "    provided: yes\n"
            + f"  unused-tcp: {{host: {MAPPINGS['unused-tcp']['host']}, port: {MAPPINGS['unused-tcp']['port']}}}\n"
        )
        self.assert_refused_without_side_effects(
            yes_source,
            manifest,
            is_yaml=True,
            require_stderr=("connections.ledger.provided",),
            forbid_stderr=("connections.ledger.provided: unknown field",),
        )

    def test_validates_mapped_siblings_and_skips_dns_for_provided(self):
        manifest = self.provided_manifest({
            "alpha": {"kind": "postgres"}, "ledger": {"kind": "postgres"}, "unused-tcp": {"kind": "tcp"},
        })
        sibling_cases = (
            ("tcp-bool-port-true", {"unused-tcp": dict(MAPPINGS["unused-tcp"], port=True)}, "connections.unused-tcp.port"),
            ("tcp-bool-port-false", {"unused-tcp": dict(MAPPINGS["unused-tcp"], port=False)}, "connections.unused-tcp.port"),
            ("tcp-bool-host", {"unused-tcp": dict(MAPPINGS["unused-tcp"], host=True)}, "connections.unused-tcp.host"),
            ("tcp-loopback-host", {"unused-tcp": dict(MAPPINGS["unused-tcp"], host="127.0.0.1")}, "connections.unused-tcp.host"),
            ("pg-bool-port", {"ledger": dict(MAPPINGS["ledger"], port=True)}, "connections.ledger.port"),
            ("pg-bool-database", {"ledger": dict(MAPPINGS["ledger"], database=False)}, "connections.ledger.database"),
            ("pg-bool-credential", {"ledger": dict(MAPPINGS["ledger"], credentialRef=True)}, "connections.ledger.credentialRef"),
            ("pg-bool-ca", {"ledger": dict(MAPPINGS["ledger"], caBundleRef=False)}, "connections.ledger.caBundleRef"),
        )
        base = {"alpha": {"provided": True}, "ledger": MAPPINGS["ledger"], "unused-tcp": MAPPINGS["unused-tcp"]}
        for label, override, expected_path in sibling_cases:
            with self.subTest(case=label):
                self.assert_refused_without_side_effects(
                    dict(base, **override),
                    manifest,
                    require_stderr=(expected_path,),
                )

        renderer = load_renderer()
        with mock.patch.object(renderer.socket, "getaddrinfo", side_effect=AssertionError("unexpected DNS lookup")) as lookup:
            with self.assertRaises(renderer.InvalidInput) as bad_provided:
                renderer.compose_overlay(
                    manifest,
                    "0" * 64,
                    {"alpha": {"provided": True}, "ledger": {"provided": False}, "unused-tcp": MAPPINGS["unused-tcp"]},
                    Path("/synthetic/creds"),
                )
            self.assertIn("connections.ledger", str(bad_provided.exception))
            with self.assertRaises(renderer.InvalidInput) as bad_tcp:
                renderer.compose_overlay(
                    self.provided_manifest({"ledger": {"kind": "postgres"}, "unused-tcp": {"kind": "tcp"}}),
                    "0" * 64,
                    {"ledger": {"provided": True}, "unused-tcp": dict(MAPPINGS["unused-tcp"], port=True)},
                    Path("/synthetic/creds"),
                )
            self.assertIn("connections.unused-tcp.port", str(bad_tcp.exception))
            lookup.assert_not_called()

    def store_manifest(self, connections, service_id=SERVICE_STORE_VECTOR[0]):
        manifest = self.provided_manifest(connections, service_id)
        manifest["store"] = {"collections": ["leases"]}
        for function in manifest["functions"]:
            function["store"] = ["leases"]
        return manifest

    def stage_admin(self, root, mode=0o600):
        path = root / "connections-admin" / "admin-database-url"
        path.parent.mkdir(mode=0o700)
        path.write_text(ADMIN_CANARY)
        path.chmod(mode)
        return path

    def config_at(self, overlay, target):
        matches = [entry for entry in overlay["services"]["application"]["configs"] if entry["target"] == target]
        self.assertEqual(len(matches), 1, f"expected one config mount for {target}")
        return self.mapping(overlay, matches[0]["source"])

    def expected_store_warning(self, database, role):
        return (
            "render-connections: warning: the service store is no longer declared. "
            f"Its database {database} and role {role} are kept in PostgreSQL. "
            "Nothing was dropped. Back up or drop the database yourself, then delete "
            "service-store from the credential directory to stop this warning."
        )

    def test_store_and_connections_named_store_and_service_store_render_without_a_clash(self):
        service_id, _store_part, store_db, store_role = SERVICE_STORE_VECTOR
        derive = load_renderer().postgres_names
        manifest = self.store_manifest({"store": {"kind": "postgres"}, "service-store": {"kind": "postgres"}}, service_id)
        mappings = {"store": {"provided": True}, "service-store": {"provided": True}}
        with tempfile.TemporaryDirectory() as tmp:
            cred_dir = Path(tmp) / "creds"
            self.stage_admin(Path(tmp))
            result = self.render(mappings, manifest, credential_directory=cred_dir)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stderr, "")
            files = {
                "connection-store": derive(service_id, "store")[1],
                "connection-service-store": derive(service_id, "service-store")[1],
                SERVICE_STORE: store_role,
            }
            self.assertEqual(sorted(path.name for path in cred_dir.iterdir()), sorted(files))
            passwords = []
            for filename, role in files.items():
                path = cred_dir / filename
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
                credential = json.loads(path.read_text())
                self.assertEqual(set(credential), {"user", "password"})
                self.assertEqual(credential["user"], role)
                self.assertRegex(credential["password"], r"^[A-Za-z0-9_-]{43}$")
                passwords.append(credential["password"])
            self.assertEqual(len(set(files.values())), 3)
            self.assert_no_secrets(result.stdout + result.stderr, passwords, "store render")

            overlay = json.loads(result.stdout)
            services = overlay["services"]
            relays = ("connection-store", "connection-service-store", SERVICE_STORE)
            self.assertEqual(set(services), {"application", PROVISION_SERVICE, *relays})
            self.assertEqual(overlay["networks"], {})
            self.assert_provisioner(overlay, ("store", "service-store"), cred_dir, store=True)

            for name, relay, database in (
                ("store", "connection-store", derive(service_id, "store")[0]),
                ("service-store", "connection-service-store", derive(service_id, "service-store")[0]),
            ):
                self.assertEqual(self.connection_config(overlay, name), {
                    "kind": "postgres", "host": relay, "port": 15432, "database": database,
                    "serverName": "postgres", "caBundleFile": f"/run/secrets/functions/{relay}-ca.pem",
                })
            self.assertEqual(self.config_at(overlay, f"/run/connections/functions/{SERVICE_STORE}"), {
                "kind": "postgres", "host": SERVICE_STORE, "port": 15432, "database": store_db,
                "serverName": "postgres", "caBundleFile": f"/run/secrets/functions/{SERVICE_STORE}-ca.pem",
            })
            self.assertEqual(len(overlay["configs"]), 3)

            application = services["application"]
            self.assertEqual(application["depends_on"], {
                PROVISION_SERVICE: {"condition": "service_completed_successfully"},
                **{relay: {"condition": "service_started"} for relay in relays},
            })
            expected_mounts = {}
            for relay in relays:
                target = f"/run/secrets/functions/{relay}"
                expected_mounts[target] = self.readonly_bind(cred_dir / relay, target, escape_compose=True)
                expected_mounts[f"{target}-ca.pem"] = self.readonly_bind(POSTGRES_CA_SOURCE, f"{target}-ca.pem")
            self.assert_mounts(application["volumes"], expected_mounts)

            fronts = []
            for relay in relays:
                fronts.append(self.assert_relay(
                    services[relay], networks={"function-egress", "database"},
                    upstream={"address": "postgres", "port_value": 5432}, cluster_type="STRICT_DNS",
                ))
                self.assertEqual(services[relay]["depends_on"], {
                    PROVISION_SERVICE: {"condition": "service_completed_successfully"},
                })
            self.assertEqual(len(set(fronts)), 3)
            self.assertNotIn("registrystack.org/connection", result.stdout)

            before = {path.name: path.read_bytes() for path in cred_dir.iterdir()}
            again = self.render(mappings, manifest, credential_directory=cred_dir)
            self.assertEqual(again.returncode, 0, again.stderr)
            self.assertEqual(again.stdout, result.stdout)
            self.assertEqual({path.name: path.read_bytes() for path in cred_dir.iterdir()}, before)

    def test_store_without_connections_renders_the_store_alone(self):
        service_id, _store_part, store_db, store_role = SERVICE_STORE_VECTOR
        manifest = self.store_manifest({}, service_id)
        with tempfile.TemporaryDirectory() as tmp:
            cred_dir = Path(tmp) / "creds"
            self.stage_admin(Path(tmp))
            result = self.render({}, manifest, credential_directory=cred_dir)
            self.assertEqual(result.returncode, 0, result.stderr)
            overlay = json.loads(result.stdout)
            self.assertEqual(set(overlay["services"]), {"application", PROVISION_SERVICE, SERVICE_STORE})
            self.assert_provisioner(overlay, (), cred_dir, store=True)
            self.assertEqual(self.config_at(overlay, f"/run/connections/functions/{SERVICE_STORE}")["database"], store_db)
            self.assertEqual(json.loads((cred_dir / SERVICE_STORE).read_text())["user"], store_role)
            self.assertEqual(stat.S_IMODE(cred_dir.stat().st_mode), 0o700)

    def test_store_takes_one_of_the_eleven_relay_places(self):
        def tcp(count):
            return (
                {f"tcp-{index}": {"kind": "tcp"} for index in range(count)},
                {f"tcp-{index}": {"host": f"10.205.14.{20 + index}", "port": 80} for index in range(count)},
            )

        connections, mappings = tcp(11)
        self.assert_refused_without_side_effects(
            mappings, self.store_manifest(connections),
            require_stderr=("The reference Compose bridge has room for at most 11 connection relays, "
                            "and the service store takes one of them.",),
        )
        result = self.render(mappings, self.manifest_with(connections))
        self.assertEqual(result.returncode, 0, result.stderr)
        connections, mappings = tcp(12)
        result = self.render(mappings, self.manifest_with(connections))
        self.assertIn("The reference Compose bridge has room for at most 11 connection relays.", result.stderr)
        self.assertNotIn("service store", result.stderr)

        connections, mappings = tcp(10)
        with tempfile.TemporaryDirectory() as tmp:
            self.stage_admin(Path(tmp))
            result = self.render(mappings, self.store_manifest(connections), credential_directory=Path(tmp) / "creds")
            self.assertEqual(result.returncode, 0, result.stderr)
            services = json.loads(result.stdout)["services"]
            fronts = {services[name]["networks"]["function-egress"]["ipv4_address"]
                      for name in (SERVICE_STORE, *(f"connection-{name}" for name in connections))}
            self.assertEqual(len(fronts), 11)

    def test_undeclared_store_warns_and_names_the_kept_database(self):
        service_id, _store_part, store_db, store_role = SERVICE_STORE_VECTOR
        _service, ledger_name, _ledger_db, ledger_role = PROVIDED_NAME_VECTORS[0]
        canary = "SYNTHETIC-CANARY-UNDECLARED-STORE"
        warning = self.expected_store_warning(store_db, store_role)
        cases = (
            ("store-removed-ledger-provided",
             self.provided_manifest({ledger_name: {"kind": "postgres"}}, service_id), {ledger_name: {"provided": True}}, True),
            ("nothing-declared", self.manifest_with({}), {}, True),
            ("store-declared", self.store_manifest({}, service_id), {}, False),
        )
        for label, manifest, mappings, warns in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                cred_dir = Path(tmp) / "creds"
                cred_dir.mkdir()
                self.stage_admin(Path(tmp))
                if mappings:
                    self.seed_credential(cred_dir / f"connection-{ledger_name}", ledger_role, "SYNTHETIC-CANARY-LEDGER")
                path = cred_dir / SERVICE_STORE
                text = self.seed_credential(path, store_role, canary)
                result = self.render(mappings, manifest, credential_directory=cred_dir)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(warning in result.stderr, warns)
                self.assertNotIn("connection service-store", result.stderr)
                self.assert_no_secrets(result.stdout + result.stderr, (canary,), "undeclared store render")
                self.assertTrue(path.read_text() == text, "kept store credential must remain untouched")

        with self.subTest(case="foreign-user-is-not-a-store"), tempfile.TemporaryDirectory() as tmp:
            cred_dir = Path(tmp) / "creds"
            cred_dir.mkdir()
            self.seed_credential(cred_dir / SERVICE_STORE, "manual_app_role", canary)
            result = self.render({}, self.manifest_with({}), credential_directory=cred_dir)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stderr, "")

    def test_store_credential_follows_the_generated_credential_rules(self):
        service_id, _store_part, _store_db, store_role = SERVICE_STORE_VECTOR
        manifest = self.store_manifest({"plain": {"kind": "postgres"}}, service_id)
        for field in ("credentialRef", "caBundleRef"):
            with self.subTest(field=field):
                plain = dict(MAPPINGS["ledger"], database="plain", credentialRef="secret:file/plain-db")
                plain[field] = f"secret:file/{SERVICE_STORE}"
                self.assert_refused_without_side_effects(
                    {"plain": plain}, manifest,
                    require_stderr=(f"connections.plain.{field}: service-store is the generated credential "
                                    "of the service store. Use another file name.",),
                    admin=True,
                )
        with self.subTest(case="undeclared-store-allows-the-name"):
            plain = dict(MAPPINGS["ledger"], database="plain", credentialRef=f"secret:file/{SERVICE_STORE}")
            result = self.render({"plain": plain}, self.provided_manifest({"plain": {"kind": "postgres"}}, service_id))
            self.assertEqual(result.returncode, 0, result.stderr)
        with self.subTest(case="group-readable"), tempfile.TemporaryDirectory() as tmp:
            cred_dir = Path(tmp) / "creds"
            cred_dir.mkdir()
            self.stage_admin(Path(tmp))
            path = cred_dir / SERVICE_STORE
            text = self.seed_credential(path, store_role, "SYNTHETIC-CANARY-GROUP", mode=0o640)
            result = self.render({}, self.store_manifest({}, service_id), credential_directory=cred_dir)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, "")
            self.assertIn("store: the generated credential file service-store must be a regular file readable only by its owner.",
                          result.stderr)
            self.assertNotIn("SYNTHETIC-CANARY-GROUP", result.stderr)
            self.assertTrue(path.read_text() == text)

    def test_store_needs_the_administrator_database_setting(self):
        manifest = self.store_manifest({"ledger": {"kind": "postgres"}})
        mappings = {"ledger": {"provided": True}}

        def render(tmp, *, sibling, exported):
            root = Path(tmp)
            cred_dir = root / "config" / "creds"
            cred_dir.parent.mkdir()
            if sibling:
                # Unreadable: the renderer checks presence and never reads the file.
                self.stage_admin(cred_dir.parent, mode=0o000)
            reference = None
            if exported is not None:
                reference = root / "exported"
                reference.mkdir()
                if exported:
                    self.stage_admin(reference, mode=0o000)
            return self.render(mappings, manifest, credential_directory=cred_dir, reference_config=reference), cred_dir

        cases = (
            ("unset-layout-missing", False, None, False),
            ("unset-layout-present", True, None, True),
            ("exported-present", False, True, True),
            ("exported-wins-over-layout", True, False, False),
        )
        for label, sibling, exported, accepted in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                result, cred_dir = render(tmp, sibling=sibling, exported=exported)
                self.assertNotIn(ADMIN_CANARY, result.stdout + result.stderr)
                if accepted:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn(SERVICE_STORE, json.loads(result.stdout)["services"])
                else:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertEqual(result.stdout, "")
                    self.assertEqual(result.stderr, f"render-connections: {ADMIN_REFUSAL}\n")
                    self.assertFalse(cred_dir.exists(), "refusal must not create the credential directory")

        with self.subTest(case="provided-connection-without-store-is-unchanged"), tempfile.TemporaryDirectory() as tmp:
            result = self.render(mappings, self.provided_manifest({"ledger": {"kind": "postgres"}}),
                                 credential_directory=Path(tmp) / "creds")
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_refuses_a_store_with_no_collections_as_the_host_does(self):
        # The host reads no collections as no store and refuses the manifest, and rstack service
        # check refuses the empty list in service.yaml, so the renderer provisions nothing for it.
        manifest = self.manifest_with({})
        manifest["store"] = {"collections": []}
        self.assert_refused_without_side_effects(
            {}, manifest,
            require_stderr=("The preview manifest store lists no collections. Leave store out, or list the collections its functions use.",),
        )

    def test_refuses_an_invalid_store_declaration(self):
        for label, store in (("null", None), ("list", ["leases"]), ("no-collections", {}),
                             ("collections-not-array", {"collections": "leases"}), ("extra-key", {"collections": ["leases"], "x": 1})):
            with self.subTest(case=label):
                manifest = self.manifest_with({})
                manifest["store"] = store
                self.assert_refused_without_side_effects(
                    {}, manifest, require_stderr=("The preview manifest store must be an object with a collections array.",),
                )
