"""Check the Casework overlay retains the reference host's private hops."""

from pathlib import Path
import json
import os
import subprocess
import unittest


RECIPE = Path(__file__).resolve().parents[1]


def render():
    rendered = subprocess.run(
        ["docker", "compose", "--env-file", "/dev/null", "-f", str(RECIPE / "compose.yaml"),
         "-f", str(RECIPE / "compose.local.yaml"), "-f", str(RECIPE / "casework/compose.yaml"),
         "--profile", "setup", "config", "--format", "json"],
        env=dict(os.environ, REFERENCE_CONFIG="/reference/config", REFERENCE_ARTIFACTS="/reference/bin",
                 REFERENCE_SESSION_DIGEST="sha256:" + "0" * 64,
                 REGISTRY_FUNCTIONS_BUNDLE="/reference/bundle", REGISTRY_FUNCTIONS_BUNDLE_SHA256="0" * 64),
        capture_output=True, check=True, text=True,
    )
    return json.loads(rendered.stdout)["services"]


class CaseworkOverlay(unittest.TestCase):
    def test_the_backend_relay_runs_the_base_relay_image(self):
        # The base file holds the one Envoy pin. The overlay extends its relay.
        overlay = (RECIPE / "casework/compose.yaml").read_text()
        self.assertFalse("envoyproxy/envoy" in overlay, "the Casework overlay pins its own Envoy image")
        services = render()
        self.assertEqual(services["backend-relay"]["image"], services["function-relay"]["image"])
        self.assertEqual(services["backend-relay"]["entrypoint"], services["function-relay"]["entrypoint"])

    def test_only_edge_publishes_and_provisioning_is_separate(self):
        services = render()
        self.assertEqual(services["session"]["entrypoint"], ["/opt/native/registry-session"])
        self.assertIn("/opt/native/registry-session",
                      [mount["target"] for mount in services["session"]["volumes"]])
        self.assertEqual([name for name, service in services.items() if service.get("ports")], ["edge"])
        self.assertEqual(services["casework"]["network_mode"], "service:upstreams")
        self.assertEqual(services["casework-admin"]["profiles"], ["setup"])
        self.assertTrue(all("/casework/admin" not in mount["source"]
                            for mount in services["casework"]["volumes"]))
        self.assertEqual(services["casework-seed"]["profiles"], ["setup"])
        self.assertTrue(all(mount["read_only"] for mount in services["casework-seed"]["volumes"]))
        self.assertEqual(services["gateway-check"]["network_mode"], "none")
        # The seeding client stands in for an institution's backend. It fetches
        # its token from the issuer, so it runs in the machine clients'
        # namespace, apart from the function host and the products' loopback.
        members = {name for name, service in services.items() if service.get("network_mode") == "service:upstreams"}
        self.assertEqual(members, {"breg", "casework", "issuer-ready"})
        self.assertEqual(services["casework-seed"]["network_mode"], "service:backend-relay")
        self.assertEqual(services["application"]["network_mode"], "service:function-relay")
        relay = services["function-relay"]
        self.assertNotIn("network_mode", relay)
        self.assertEqual(set(relay["networks"]), {"function-egress"})
        config = next(mount for mount in relay["volumes"] if mount["target"] == "/run/reference/function-relay.yaml")
        self.assertEqual(config["source"], "/reference/config/casework/function-relay.yaml")
        backend = services["backend-relay"]
        self.assertEqual(list(backend["networks"]), ["issuer"])
        self.assertTrue(backend["read_only"])
        self.assertEqual(backend["cap_drop"], ["ALL"])
        self.assertEqual({(mount["target"], mount["source"], mount.get("read_only", False))
                          for mount in backend["volumes"]}, {
            ("/run/reference/backend-relay.yaml", "/reference/config/casework/backend-relay.yaml", True),
            ("/run/products-relay", "/reference/config/products-relay", True),
        })


if __name__ == "__main__":
    unittest.main()
