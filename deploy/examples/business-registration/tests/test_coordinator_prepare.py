"""Check the Coordinator overlay's prepared inputs for the function host key."""

import re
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
    def test_the_host_and_the_coordinator_share_one_owner_only_function_host_key(self):
        with tempfile.TemporaryDirectory(prefix="reference-coordinator-") as scratch:
            root = Path(scratch)
            (root / "breg" / "admin" / "secrets").mkdir(parents=True)
            (root / "breg" / "admin" / "secrets" / "admin-database-url").write_text("postgresql://synthetic\n")
            (root / "trust").mkdir()
            (root / "trust" / "postgres-ca.pem").write_text("synthetic CA\n")
            result = subprocess.run([NODE, str(EXAMPLE / "coordinator" / "prepare.mjs"), str(root), DIGEST],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout + result.stderr, "")

            host = root / "coordinator" / "function-host"
            key = host / "key"
            runtime = root / "coordinator" / "runtime" / "secrets" / "function-host-key"
            self.assertEqual(stat.S_IMODE(host.stat().st_mode), 0o700)
            for path in (key, runtime):
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600, path.name)
            # The pattern both function hosts accept: 32 to 256 URL-safe characters.
            self.assertRegex(key.read_text(), re.compile(r"\A[A-Za-z0-9_-]{43}\Z"))
            self.assertEqual(runtime.read_bytes(), key.read_bytes())
            # Only the serving Coordinator holds it: setup runs no service function.
            self.assertFalse((root / "coordinator" / "admin" / "secrets" / "function-host-key").exists())


if __name__ == "__main__":
    unittest.main()
