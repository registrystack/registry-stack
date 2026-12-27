"""Check the reviewed-notice overlay keeps the reference host's boundaries."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import unittest


RECIPE = Path(__file__).resolve().parents[1]
DOCKER = shutil.which("docker")
FILES = ("compose.yaml", "compose.local.yaml", "casework/compose.yaml", "reviewed-notice/compose.yaml")
PRODUCTS = ("breg", "casework", "coordinator", "messaging")
# Compose interpolates the base file before the overlay drops the function
# host, so the runner names its business inputs with these placeholders.
UNUSED_BUSINESS_INPUTS = {"REGISTRY_FUNCTIONS_BUNDLE": "/nonexistent/unused", "REGISTRY_FUNCTIONS_BUNDLE_SHA256": "unused"}


@unittest.skipUnless(DOCKER, "Docker Compose is needed to render the reference")
class ReviewedNoticeOverlay(unittest.TestCase):
    @staticmethod
    def render(files=FILES, **extra):
        env = dict(os.environ, REFERENCE_CONFIG="/reference/config", REFERENCE_ARTIFACTS="/reference/bin",
                   REFERENCE_SESSION_DIGEST="sha256:" + "0" * 64, **UNUSED_BUSINESS_INPUTS, **extra)
        for name in ("REFERENCE_APP_PORT", "REFERENCE_ISSUER_PORT", "COMPOSE_PROFILES"):
            if name not in extra:
                env.pop(name, None)
        arguments = [arg for path in files for arg in ("-f", str(RECIPE / path))]
        rendered = subprocess.run([DOCKER, "compose", "--env-file", "/dev/null", *arguments, "config", "--format", "json"],
                                  env=env, capture_output=True, text=True, check=False)
        if rendered.returncode:
            raise AssertionError(rendered.stderr)
        return json.loads(rendered.stdout)["services"]

    def test_runs_no_business_registration_function_host(self):
        services = self.render()
        self.assertNotIn("application", services)
        for product in PRODUCTS:
            self.assertIn(product, services)

    def test_only_the_loopback_edge_publishes_on_the_chosen_ports(self):
        services = self.render(REFERENCE_APP_PORT="18443", REFERENCE_ISSUER_PORT="19443")
        bindings = {name: service["ports"] for name, service in services.items() if service.get("ports")}
        self.assertEqual(list(bindings), ["edge"])
        self.assertEqual({(row["host_ip"], row["published"], row["target"]) for row in bindings["edge"]},
                         {("127.0.0.1", "18443", 8080), ("127.0.0.1", "19443", 9443)})

    def test_products_serve_in_production_posture_on_the_private_namespace(self):
        services = self.render()
        for product in (*PRODUCTS, "mail-relay"):
            service = services[product]
            self.assertEqual(service["network_mode"], "service:upstreams", product)
            self.assertTrue(service["read_only"], product)
            self.assertEqual(service["cap_drop"], ["ALL"], product)
        for product in PRODUCTS:
            command = services[product]["command"]
            self.assertEqual(command[command.index("--posture") + 1], "production", product)

    def test_adopter_code_runs_outside_the_products_namespace(self):
        services = self.render(COMPOSE_PROFILES="setup")
        members = {name for name, service in services.items() if service.get("network_mode") == "service:upstreams"}
        self.assertEqual(members, {*PRODUCTS, "mail-relay", "issuer-ready"})
        self.assertEqual(services["desk"]["network_mode"], "service:function-relay")
        relay = services["function-relay"]
        self.assertEqual(relay["network_mode"], "none")
        self.assertNotIn("networks", relay)
        config = next(mount for mount in relay["volumes"] if mount["target"] == "/run/reference/function-relay.yaml")
        self.assertEqual(config["source"], "/reference/config/casework/function-relay.yaml")
        # The intake backend fetches its tokens from the issuer, so it runs in
        # the machine clients' namespace, apart from the desk.
        self.assertEqual(services["intake"]["network_mode"], "service:backend-relay")
        backend = services["backend-relay"]
        self.assertEqual(list(backend["networks"]), ["issuer"])
        config = next(mount for mount in backend["volumes"] if mount["target"] == "/run/reference/backend-relay.yaml")
        self.assertEqual(config["source"], "/reference/config/casework/backend-relay.yaml")

    def test_admin_tools_and_the_intake_backend_run_only_in_setup(self):
        services = self.render(COMPOSE_PROFILES="setup")
        for name in ("breg-admin", "casework-admin", "coordinator-admin", "messaging-admin", "intake"):
            self.assertEqual(services[name]["profiles"], ["setup"], name)
        serving = self.render()
        for name in ("coordinator-admin", "messaging-admin", "intake"):
            self.assertNotIn(name, serving)
        for product in PRODUCTS:
            sources = [mount["source"] for mount in serving[product]["volumes"]]
            self.assertFalse(any(source.endswith("/admin") for source in sources), product)

    def test_the_mail_sink_listens_only_on_private_loopback(self):
        relay = self.render()["mail-relay"]
        self.assertEqual(relay["environment"]["MP_SMTP_BIND_ADDR"], "127.0.0.1:1025")
        self.assertEqual(relay["environment"]["MP_UI_BIND_ADDR"], "127.0.0.1:8025")

    def test_gateway_check_exports_the_applications_route(self):
        check = self.render()["gateway-check"]
        self.assertEqual(check["command"][-1], "applications")
        self.assertEqual(check["network_mode"], "none")


@unittest.skipUnless(DOCKER, "Docker Compose is needed to render the reference")
class CompactOverlay(unittest.TestCase):
    """One container serves the four products; everything else stays as it was."""

    IMAGE = "sha256:" + "a" * 64

    def render(self, **extra):
        return ReviewedNoticeOverlay.render((*FILES, "reviewed-notice/compose.compact.yaml"),
                                            **{"REFERENCE_COMPACT_IMAGE": self.IMAGE, **extra})

    def test_one_service_replaces_the_four_and_changes_no_other(self):
        native = ReviewedNoticeOverlay.render(COMPOSE_PROFILES="setup")
        compact = self.render(COMPOSE_PROFILES="setup")
        self.assertEqual(set(compact), set(native) - set(PRODUCTS) | {"compact"})
        for name in set(native) - set(PRODUCTS):
            self.assertEqual(compact[name], native[name], name)

    def test_no_service_still_refers_to_a_replaced_product(self):
        for name, service in self.render(COMPOSE_PROFILES="setup").items():
            referenced = set(service.get("depends_on") or {})
            referenced.add((service.get("network_mode") or "").removeprefix("service:"))
            self.assertFalse(referenced & set(PRODUCTS), name)

    def test_keeps_the_start_conditions_of_the_products_it_replaces(self):
        native = ReviewedNoticeOverlay.render()
        expected = {}
        for product in PRODUCTS:
            expected.update(native[product]["depends_on"])
        compact = self.render()["compact"]
        self.assertEqual(compact["depends_on"], expected)
        self.assertEqual(compact["environment"], native["breg"]["environment"])
        self.assertEqual(compact["network_mode"], "service:upstreams")

    def test_serves_every_product_from_its_own_runtime_file_in_production(self):
        compact = self.render()["compact"]
        self.assertEqual(compact["image"], self.IMAGE)
        self.assertEqual(compact["pull_policy"], "never")
        self.assertIsNone(compact.get("entrypoint"))
        command = compact["command"]
        self.assertEqual(command[:5], ["--posture", "production", "/run/compact/reviewed-notice-service/service.yaml",
                                       "--workspace-root", "/run/compact"])
        runtimes = [arg for product in PRODUCTS for arg in ("--runtime", product, f"/run/{product}/runtime.yaml")]
        self.assertEqual(command[5:], runtimes)

    def test_mounts_only_runtime_inputs_and_writes_only_audit(self):
        compact = self.render()["compact"]
        mounts = {mount["target"]: mount for mount in compact["volumes"]}
        expected = {"/run/compact": "compact/workspace", "/run/trust": "trust"}
        for product in PRODUCTS:
            expected[f"/run/{product}"] = f"{product}/runtime"
            expected[f"/var/lib/{product}"] = f"{product}/audit"
        self.assertEqual({target: mount["source"] for target, mount in mounts.items()},
                         {target: "/reference/config/" + source for target, source in expected.items()})
        writable = {target for target, mount in mounts.items() if not mount.get("read_only")}
        self.assertEqual(writable, {f"/var/lib/{product}" for product in PRODUCTS})
        self.assertNotIn("secrets", compact)
        self.assertNotIn("env_file", compact)

    def test_is_hardened_like_the_products_it_replaces(self):
        native = ReviewedNoticeOverlay.render()["breg"]
        compact = self.render()["compact"]
        for key in ("user", "read_only", "cap_drop", "security_opt"):
            self.assertEqual(compact[key], native[key], key)
        for key in ("privileged", "cap_add", "ports", "devices"):
            self.assertNotIn(key, compact, key)

    def test_restarts_on_failure_and_may_drain_longer_than_the_host_needs(self):
        compact = self.render()["compact"]
        self.assertEqual(compact["restart"], "on-failure")
        self.assertEqual(compact["stop_grace_period"], "1m30s")

    def test_the_operator_can_change_the_memory_limit(self):
        gibibyte = 1024 ** 3
        self.assertEqual(int(self.render()["compact"]["mem_limit"]), gibibyte)
        raised = self.render(REFERENCE_COMPACT_MEMORY_LIMIT="3g")["compact"]
        self.assertEqual(int(raised["mem_limit"]), 3 * gibibyte)

    def test_requires_a_named_image(self):
        with self.assertRaisesRegex(AssertionError, "REFERENCE_COMPACT_IMAGE"):
            self.render(REFERENCE_COMPACT_IMAGE="")


if __name__ == "__main__":
    unittest.main()
