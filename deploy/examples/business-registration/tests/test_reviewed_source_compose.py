"""Check the reviewed-source overlay keeps the reference host's boundaries."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import unittest


RECIPE = Path(__file__).resolve().parents[1]
DOCKER = shutil.which("docker")
FILES = ("compose.yaml", "compose.local.yaml", "casework/compose.yaml", "reviewed-source/compose.yaml")
PRODUCTS = ("breg", "casework")
# Compose interpolates the base file before the overlay drops the function
# host, so the runner names its business inputs with these placeholders.
UNUSED_BUSINESS_INPUTS = {"REGISTRY_FUNCTIONS_BUNDLE": "/nonexistent/unused", "REGISTRY_FUNCTIONS_BUNDLE_SHA256": "unused"}


@unittest.skipUnless(DOCKER, "Docker Compose is needed to render the reference")
class ReviewedSourceOverlay(unittest.TestCase):
    @staticmethod
    def render(**extra):
        env = dict(os.environ, REFERENCE_CONFIG="/reference/config", REFERENCE_ARTIFACTS="/reference/bin",
                   REFERENCE_SESSION_DIGEST="sha256:" + "0" * 64, **UNUSED_BUSINESS_INPUTS, **extra)
        for name in ("REFERENCE_APP_PORT", "REFERENCE_ISSUER_PORT", "COMPOSE_PROFILES"):
            if name not in extra:
                env.pop(name, None)
        files = [arg for path in FILES for arg in ("-f", str(RECIPE / path))]
        rendered = subprocess.run([DOCKER, "compose", "--env-file", "/dev/null", *files, "config", "--format", "json"],
                                  env=env, capture_output=True, text=True, check=False)
        if rendered.returncode:
            raise AssertionError(rendered.stderr)
        return json.loads(rendered.stdout)["services"]

    def test_runs_breg_and_casework_without_the_function_host(self):
        services = self.render()
        self.assertNotIn("application", services)
        for product in PRODUCTS:
            self.assertIn(product, services)
        for absent in ("coordinator", "notifications", "mail-relay", "intake"):
            self.assertNotIn(absent, services)
        # No machine client runs here, so neither does their relay.
        setup = self.render(COMPOSE_PROFILES="setup")
        for absent in ("backend-relay", "casework-seed"):
            self.assertNotIn(absent, setup)

    def test_only_the_loopback_edge_publishes_on_the_chosen_ports(self):
        services = self.render(REFERENCE_APP_PORT="18443", REFERENCE_ISSUER_PORT="19443")
        bindings = {name: service["ports"] for name, service in services.items() if service.get("ports")}
        self.assertEqual(list(bindings), ["edge"])
        self.assertEqual({(row["host_ip"], row["published"], row["target"]) for row in bindings["edge"]},
                         {("127.0.0.1", "18443", 8080), ("127.0.0.1", "19443", 9443)})

    def test_session_shares_the_edge_namespace_with_the_gateway(self):
        services = self.render()
        for name in ("session", "gateway"):
            self.assertEqual(services[name]["network_mode"], "service:edge", name)
        session = next(mount for mount in services["session"]["volumes"]
                       if mount["target"] == "/run/reference/session.yaml")
        self.assertEqual(session["source"], "/reference/config/session.yaml")

    def test_adopter_code_runs_outside_the_products_namespace(self):
        services = self.render(COMPOSE_PROFILES="setup")
        members = {name for name, service in services.items() if service.get("network_mode") == "service:upstreams"}
        self.assertEqual(members, {"breg", "issuer-ready"})
        members = {name for name, service in services.items() if service.get("network_mode") == "service:casework-relay"}
        self.assertEqual(members, {"casework"})
        holders = {name for name, service in services.items()
                   if any(mount["source"] == "/reference/config/doors/review" for mount in service.get("volumes", []))}
        self.assertEqual(holders, {"gateway", "casework-relay"})
        self.assertEqual(set(services["casework-relay"]["networks"]), {"database", "issuer"})
        self.assertEqual(services["desk"]["network_mode"], "service:function-relay")
        relay = services["function-relay"]
        self.assertEqual(relay["network_mode"], "none")
        self.assertNotIn("networks", relay)

    def test_products_serve_in_production_posture_without_admin_inputs(self):
        services = self.render()
        for product in PRODUCTS:
            service = services[product]
            command = service["command"]
            self.assertEqual(command[command.index("--posture") + 1], "production", product)
            self.assertTrue(service["read_only"], product)
            sources = [mount["source"] for mount in service["volumes"]]
            self.assertFalse(any(source.endswith("/admin") for source in sources), product)

    def test_gateway_check_exports_the_registry_route(self):
        check = self.render()["gateway-check"]
        self.assertEqual(check["command"][-1], "registry")
        self.assertEqual(check["network_mode"], "none")


if __name__ == "__main__":
    unittest.main()
