"""Check the function host's namespace shares no network in any composition.

Function code is adopter code. Its namespace holds no network, or only
networks no other namespace joins, so it reaches no product, database,
Session listener or issuer backend except through owner-only relay sockets.
"""

import json
import os
from pathlib import Path
import shutil
import subprocess
import unittest


RECIPE = Path(__file__).resolve().parents[1]
CANDIDATE = RECIPE.parents[2] / "release" / "scripts"
DOCKER = shutil.which("docker")
# Without Docker Compose the check skips. The reference-host CI job sets
# REFERENCE_COMPOSE_REQUIRED, and then a missing Compose fails it instead.
REQUIRED = bool(os.environ.get("REFERENCE_COMPOSE_REQUIRED"))

BASE = RECIPE / "compose.yaml"
LOCAL = RECIPE / "compose.local.yaml"
CASEWORK = RECIPE / "casework" / "compose.yaml"
COORDINATOR = RECIPE / "coordinator" / "compose.yaml"
COORDINATOR_LOCAL = RECIPE / "coordinator" / "compose.local.yaml"
REVIEWED_NOTICE = RECIPE / "reviewed-notice" / "compose.yaml"
REVIEWED_SOURCE = RECIPE / "reviewed-source" / "compose.yaml"
BROWSER_EDGE = RECIPE / "tests" / "browser-edge.compose.yaml"
CANDIDATE_HOST = CANDIDATE / "candidate-host.compose.yaml"
CANDIDATE_CASEWORK = CANDIDATE / "candidate-host-casework.compose.yaml"
CANDIDATE_WORKFLOW = CANDIDATE / "candidate-host-workflow.compose.yaml"

# Each composition in the order its runner merges the files.
COMPOSITIONS = {
    "breg": (BASE, LOCAL, BROWSER_EDGE),
    "casework": (BASE, LOCAL, CASEWORK, BROWSER_EDGE),
    "coordinator": (BASE, LOCAL, COORDINATOR, COORDINATOR_LOCAL, BROWSER_EDGE),
    "breg candidate": (BASE, CANDIDATE_HOST, BROWSER_EDGE),
    "casework candidate": (BASE, CASEWORK, CANDIDATE_HOST, CANDIDATE_CASEWORK, BROWSER_EDGE),
    "coordinator candidate": (BASE, COORDINATOR, CANDIDATE_HOST, BROWSER_EDGE),
    "reviewed-notice": (BASE, LOCAL, CASEWORK, REVIEWED_NOTICE),
    "reviewed-notice candidate": (BASE, CANDIDATE_HOST, CASEWORK, CANDIDATE_CASEWORK, REVIEWED_NOTICE,
                                  CANDIDATE_WORKFLOW),
    "reviewed-source": (BASE, LOCAL, CASEWORK, REVIEWED_SOURCE),
    "reviewed-source candidate": (BASE, CANDIDATE_HOST, CASEWORK, CANDIDATE_CASEWORK, REVIEWED_SOURCE),
}

# The function host's namespace holds the host and its relay. Where an
# overlay drops the host, the fixed desk page stands in for it.
NAMESPACE_MEMBERS = {"application", "function-relay", "desk"}
# The namespace the base file gives the host, for overlays that drop it.
DEFAULT_OWNER = "function-relay"
# The function relay reads one of these. The Node relay tests check each
# one's routes out of the host against function-host-routes.mjs.
RELAY_CONFIGS = {str(RECIPE / "function-relay.yaml"), "/reference/config/casework/function-relay.yaml"}
RELAY_SOCKETS = Path("/reference/config/relay")


class FunctionHostNetwork(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        missing = None
        if not DOCKER:
            missing = "Docker Compose is needed to render the reference"
        elif subprocess.run([DOCKER, "compose", "version"], capture_output=True).returncode:
            missing = "The Docker Compose plugin is unavailable"
        if missing and REQUIRED:
            raise AssertionError(missing + ", and REFERENCE_COMPOSE_REQUIRED is set")
        if missing:
            raise unittest.SkipTest(missing)
        cls.rendered = {name: cls.render(files) for name, files in COMPOSITIONS.items()}

    @staticmethod
    def render(files):
        env = dict(os.environ, REFERENCE_CONFIG="/reference/config", REFERENCE_ARTIFACTS="/reference/bin",
                   REFERENCE_SESSION_DIGEST="sha256:" + "a" * 64, REFERENCE_COORDINATOR_DIGEST="sha256:" + "b" * 64,
                   BUSINESS_BUNDLE="/reference/bundle", BUSINESS_BUNDLE_SHA256="0" * 64,
                   REFERENCE_HOST="/reference/host", CANDIDATE_BREG_ADMIN_DIR="/reference/config/breg/admin")
        for name in ("SESSION", "BREG", "CASEWORK", "COORDINATOR", "MESSAGING"):
            env[f"CANDIDATE_{name}_IMAGE"] = f"registry.invalid/{name.lower()}@sha256:" + "c" * 64
        for name in ("COMPOSE_PROFILES", "COMPOSE_FILE", "COMPOSE_PROJECT_NAME"):
            env.pop(name, None)
        args = [arg for path in files for arg in ("-f", str(path))]
        rendered = subprocess.run(
            [DOCKER, "compose", "--env-file", "/dev/null", *args, "--profile", "setup", "config", "--format", "json"],
            env=env, capture_output=True, text=True,
        )
        if rendered.returncode:
            raise AssertionError(rendered.stderr)
        return json.loads(rendered.stdout)["services"]

    @staticmethod
    def owner(services):
        application = services.get("application")
        if application is None:
            return DEFAULT_OWNER
        mode = application.get("network_mode", "")
        return mode.removeprefix("service:") if mode.startswith("service:") else "application"

    def test_every_compose_file_is_checked(self):
        files = {*RECIPE.rglob("compose*.yaml"), *RECIPE.rglob("*.compose.yaml"),
                 *CANDIDATE.glob("candidate-host*.compose.yaml")}
        files = {path for path in files if "node_modules" not in path.parts}
        checked = {path for composition in COMPOSITIONS.values() for path in composition}
        self.assertEqual(files - checked, set())

    def test_the_function_host_namespace_joins_no_shared_network(self):
        for name, services in self.rendered.items():
            with self.subTest(composition=name):
                owner = self.owner(services)
                self.assertIn(owner, services)
                mode = services[owner].get("network_mode")
                if mode is not None:
                    self.assertEqual(mode, "none")
                    continue
                for network in services[owner].get("networks") or {}:
                    members = {member for member, service in services.items()
                               if network in (service.get("networks") or {})}
                    self.assertEqual(members, {owner}, f"{owner} shares the {network} network")

    def test_only_the_host_and_its_relay_share_the_namespace(self):
        for name, services in self.rendered.items():
            with self.subTest(composition=name):
                owner = self.owner(services)
                members = {member for member, service in services.items()
                           if service.get("network_mode") == f"service:{owner}"}
                self.assertLessEqual(members | {owner}, NAMESPACE_MEMBERS)

    def test_the_host_leaves_its_namespace_only_through_a_checked_relay(self):
        for name, services in self.rendered.items():
            with self.subTest(composition=name):
                config = next(mount for mount in services["function-relay"]["volumes"]
                              if mount["target"] == "/run/reference/function-relay.yaml")
                self.assertIn(config["source"], RELAY_CONFIGS)
                for member in NAMESPACE_MEMBERS - {"function-relay"}:
                    for mount in services.get(member, {}).get("volumes", []):
                        source = Path(mount["source"])
                        self.assertFalse(source == RELAY_SOCKETS or RELAY_SOCKETS in source.parents,
                                         f"{member} mounts the relay sockets")


if __name__ == "__main__":
    unittest.main()
