"""Check the Coordinator overlay's prepared inputs for the machine signing key."""

import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path


EXAMPLE = Path(__file__).resolve().parents[1]
NODE = shutil.which("node")
DIGEST = "sha256:" + "c" * 64


@unittest.skipUnless(NODE, "Node.js is needed to prepare the Coordinator inputs")
class CoordinatorPrepare(unittest.TestCase):
    def test_only_coordinator_inputs_hold_the_owner_only_machine_key(self):
        with tempfile.TemporaryDirectory(prefix="reference-coordinator-") as scratch:
            root = Path(scratch)
            (root / "breg" / "admin" / "secrets").mkdir(parents=True)
            (root / "breg" / "admin" / "secrets" / "admin-database-url").write_text("postgresql://synthetic\n")
            (root / "trust").mkdir()
            (root / "trust" / "postgres-ca.pem").write_text("synthetic CA\n")
            (root / "coordinator").mkdir()
            key = root / "coordinator" / "machine-client.jwk"
            key.write_text("synthetic private JWK")
            result = subprocess.run([NODE, str(EXAMPLE / "coordinator" / "prepare.mjs"), str(root), DIGEST],
                                    capture_output=True, text=True, check=False)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout + result.stderr, "")

            for area in ("runtime", "admin"):
                secrets = root / "coordinator" / area / "secrets"
                signer = secrets / "machine-client.jwk"
                self.assertEqual(stat.S_IMODE(secrets.stat().st_mode), 0o700)
                self.assertEqual(stat.S_IMODE(signer.stat().st_mode), 0o600)
                self.assertEqual(signer.read_bytes(), key.read_bytes())
            self.assertFalse((root / "coordinator" / "function-host").exists())
            self.assertFalse(list(root.rglob("function-host-key")))


if __name__ == "__main__":
    unittest.main()
