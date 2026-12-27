"""Exercise the gateway one-shot with a stand-in for the Session CLI."""

import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest


EXAMPLE = Path(__file__).resolve().parents[1]


class GatewayCheck(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.input = self.root / "envoy.json"
        self.input.write_bytes(b'{"candidate":true}\n')
        self.output = self.root / "checked"
        self.output.mkdir()
        self.installed = self.output / "envoy.json"
        self.installed.write_bytes(b'{"previous":true}\n')
        self.session = self.root / "registry-session"
        self.session.write_text("""#!/usr/bin/env python3
import os
from pathlib import Path
import sys

root = Path(__file__).parent
runtime = root / "session.yaml"
identity = root / "identity-receipt.json"
assert sys.argv[1:3] == ["--runtime-config", str(runtime)]
args = sys.argv[3:]
if args[0] == "check":
    assert args == [
        "check", "--posture", "production", "--deny-warnings", "--identity-receipt", str(identity),
    ]
    sys.exit(0)

assert args[:5] == ["gateway", "envoy", "--posture", "production", "--verify-assembled"]
assert args[6] == "--route-inventory-out"
assert args[8:] == ["--checked-route", os.environ["EXPECTED_ROUTE"]]
staged, inventory = Path(args[5]), Path(args[7])
source = root / "envoy.json"
assert staged != source and staged.read_bytes() == source.read_bytes()
assert staged.parent == inventory.parent and not inventory.exists()
outcome = os.environ["EXPORT_OUTCOME"]
if outcome == "refused":
    sys.exit(1)
if outcome == "accepted":
    inventory.write_text("{}")
    source.write_text("changed after staging")
""")
        self.session.chmod(0o700)

    def run_check(self, outcome, *route):
        return subprocess.run(
            ["bash", str(EXAMPLE / "check-gateway.sh"), str(self.session),
             str(self.root), str(self.input), str(self.output), *route],
            capture_output=True, text=True,
            env=dict(os.environ, EXPORT_OUTCOME=outcome, EXPECTED_ROUTE=route[0] if route else "businesses"),
            check=False,
        )

    def test_installs_exact_bytes_checked_by_strict_export(self):
        original = self.input.read_bytes()
        result = self.run_check("accepted")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotEqual(self.input.read_bytes(), original)
        self.assertEqual(self.installed.read_bytes(), original)
        self.assertEqual(list(self.output.iterdir()), [self.installed])

    def test_refuses_a_directory_where_the_gateway_file_goes(self):
        self.installed.unlink()
        self.installed.mkdir()
        result = self.run_check("accepted")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("is a directory", result.stderr)
        self.assertEqual(list(self.installed.iterdir()), [])
        self.assertEqual(list(self.output.iterdir()), [self.installed])

    def test_checks_the_named_route_when_the_profile_names_one(self):
        original = self.input.read_bytes()
        result = self.run_check("accepted", "applications")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.installed.read_bytes(), original)

    def test_retains_installed_bytes_when_strict_export_refuses(self):
        result = self.run_check("refused")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(self.installed.read_bytes(), b'{"previous":true}\n')
        self.assertEqual(list(self.output.iterdir()), [self.installed])

    def test_requires_export_output_before_installing(self):
        result = self.run_check("no-inventory")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("route inventory", result.stderr)
        self.assertEqual(self.installed.read_bytes(), b'{"previous":true}\n')
        self.assertEqual(list(self.output.iterdir()), [self.installed])
