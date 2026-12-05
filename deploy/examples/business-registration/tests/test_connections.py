"""Exercise the operator-facing Compose connection renderer."""

import json
from pathlib import Path
import subprocess
import tempfile
import unittest


RECIPE = Path(__file__).resolve().parents[1]
MANIFEST = RECIPE / "tests" / "connections-manifest.json"
LITERALS = json.loads(MANIFEST.with_name("connection-literals.json").read_text())
MAPPINGS = {
    "ledger": {"host": "10.205.14.21", "port": 5432, "database": "ledger",
               "credentialRef": "secret:file/ledger-db"},
    "unused-tcp": {"host": "10.205.14.20", "port": 80},
}


class ConnectionsTest(unittest.TestCase):
    def render(self, mappings, manifest=None):
        return self.render_yaml(json.dumps({
            "apiVersion": "id.registrystack.org/formats/platform/connections/v1alpha1",
            "kind": "PlatformConnectionsConfig",
            "connections": mappings,
        }), manifest)

    def render_yaml(self, source, manifest=None):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "connections.yaml"
            path.write_text(source)
            manifest_path = MANIFEST
            if manifest is not None:
                manifest_path = Path(tmp) / "manifest.json"
                manifest_path.write_text(json.dumps(manifest))
            return subprocess.run([
                "python3", "-B", str(RECIPE / "render-connections.py"),
                "--manifest", str(manifest_path), "--mapping", str(path),
                "--credential-directory", tmp,
            ], capture_output=True, text=True)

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
                config = json.loads(relay["command"][2])["static_resources"]
                listener, = config["listeners"]
                self.assertEqual(listener["address"]["socket_address"]["address"],
                                 relay["networks"]["function-egress"]["ipv4_address"])
                cluster, = config["clusters"]
                endpoint, = cluster["load_assignment"]["endpoints"][0]["lb_endpoints"]
                self.assertEqual(endpoint["endpoint"]["address"]["socket_address"], {
                    "address": mapping["host"], "port_value": mapping["port"],
                })
