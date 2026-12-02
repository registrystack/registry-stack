"""Check the Casework overlay retains the reference host's private hops."""

from pathlib import Path
import json
import os
import subprocess
import unittest


RECIPE = Path(__file__).resolve().parents[1]


class CaseworkOverlay(unittest.TestCase):
    def test_only_edge_publishes_and_provisioning_is_separate(self):
        rendered = subprocess.run(
            ["docker", "compose", "-f", str(RECIPE / "compose.yaml"), "-f",
             str(RECIPE / "casework/compose.yaml"), "--profile", "setup", "config", "--format", "json"],
            env=dict(os.environ, REFERENCE_CONFIG="/reference/config", REFERENCE_ARTIFACTS="/reference/bin",
                     BUSINESS_BUNDLE="/reference/bundle", BUSINESS_BUNDLE_SHA256="0" * 64,
                     REFERENCE_HOST_CLIENT="/reference/host-client"),
            capture_output=True, check=True, text=True,
        )
        services = json.loads(rendered.stdout)["services"]
        self.assertEqual([name for name, service in services.items() if service.get("ports")], ["edge"])
        self.assertEqual(services["casework"]["network_mode"], "service:upstreams")
        self.assertEqual(services["casework-admin"]["profiles"], ["setup"])
        self.assertTrue(all("/casework/admin" not in mount["source"]
                            for mount in services["casework"]["volumes"]))
        self.assertEqual(services["casework-seed"]["profiles"], ["setup"])
        self.assertTrue(all(mount["read_only"] for mount in services["casework-seed"]["volumes"]))
        self.assertEqual(services["gateway-check"]["network_mode"], "none")


if __name__ == "__main__":
    unittest.main()
