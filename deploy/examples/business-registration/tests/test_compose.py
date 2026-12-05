"""Check the reference's published listeners and private service boundaries."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import unittest


EXAMPLE = Path(__file__).resolve().parents[1]
DOCKER = shutil.which("docker")
SESSION_DIGEST = "sha256:" + "a" * 64


class HostImageContext(unittest.TestCase):
    def test_host_image_context_includes_every_copy_input(self):
        ignore = (EXAMPLE / ".dockerignore").read_text().splitlines()
        dockerfile = (EXAMPLE / "Dockerfile").read_text().splitlines()
        for line in dockerfile:
            if line.startswith("COPY "):
                for source in line.split()[1:-1]:
                    with self.subTest(source=source):
                        self.assertIn("!" + source, ignore)


@unittest.skipUnless(DOCKER, "Docker Compose is needed to render the reference")
class ComposeReference(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if subprocess.run([DOCKER, "compose", "version"], capture_output=True).returncode:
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
        self.assertEqual(set(self.services["postgres"]["networks"]), {"database", "identity-database"})
        self.assertEqual(set(self.compose["volumes"]), {"issuer-certs", "issuer-secrets", "postgres-data"})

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
                         {"/run/reference/function-relay.yaml", "/run/relay", "/run/registry/functions", "/run/registry/doors"})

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
        self.assertEqual([mount["target"] for mount in app["volumes"]], ["/run/bundle"])
        self.assertTrue(app["volumes"][0]["read_only"])
        self.assertEqual(app["environment"]["REGISTRY_FUNCTIONS_BUNDLE_SHA256"], "0" * 64)
        # The image holds the host and its locked dependencies. Every function comes from the bundle.
        self.assertNotIn("additional_contexts", app["build"])

    def test_the_coordinator_overlay_gives_the_function_host_its_key_file(self):
        self.assertNotIn("FUNCTION_HOST_KEY_FILE", self.services["application"]["environment"])
        services = self.render("coordinator/compose.yaml")["services"]
        app = services["application"]
        # The environment names the file. The key itself stays out of it.
        self.assertEqual(app["environment"]["FUNCTION_HOST_KEY_FILE"], "/run/function-host/key")
        key = next(mount for mount in app["volumes"] if mount["target"] == "/run/function-host")
        self.assertEqual(key["source"], "/reference/config/coordinator/function-host")
        self.assertTrue(key["read_only"])
        self.assertEqual(app["network_mode"], "service:function-relay")
        # The Coordinator reaches the host's Coordinator listener through the products' relay.
        self.assertEqual(services["coordinator"]["network_mode"], "service:upstreams")
        self.assertNotIn("/reference/config/coordinator/function-host",
                         {mount["source"] for mount in services["coordinator"]["volumes"]})

    def test_the_coordinator_readiness_probe_runs_once_in_the_products_namespace(self):
        probe = self.render("coordinator/compose.yaml")["services"]["function-host-ready"]
        self.assertEqual(probe["profiles"], ["setup"])
        self.assertEqual(probe["network_mode"], "service:upstreams")
        self.assertEqual(probe["entrypoint"], ["node", "/run/reference/function-host-ready.mjs"])
        self.assertTrue(probe["read_only"])
        self.assertEqual(probe["cap_drop"], ["ALL"])
        self.assertIn("no-new-privileges:true", probe["security_opt"])
        # It holds no key: the check is a call the listener refuses.
        self.assertEqual([(mount["source"], mount["target"], mount.get("read_only", False)) for mount in probe["volumes"]],
                         [(str(EXAMPLE / "coordinator" / "function-host-ready.mjs"), "/run/reference/function-host-ready.mjs", True)])
        self.assertNotIn("environment", probe)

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
