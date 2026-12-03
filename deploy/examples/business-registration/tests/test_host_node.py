"""Run the Node reference host's own tests from the deployment suite."""

import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


EXAMPLE = Path(__file__).resolve().parents[1]
# The host tests take the binding from the client source, as the generated host client bundles it.
HOLDER_MODULE = EXAMPLE.parents[2] / "clients" / "typescript" / "holder-function.ts"
NODE = shutil.which("node")
NPM = shutil.which("npm")


@unittest.skipUnless(NODE and NPM, "Node.js and npm are needed to test the reference host")
class ReferenceHost(unittest.TestCase):
    def test_host_node_suite_passes(self):
        # Install the locked dependencies in a scratch copy so the recipe stays unchanged.
        with tempfile.TemporaryDirectory(prefix="reference-host-") as scratch:
            work = Path(scratch)
            for name in ("package.json", "package-lock.json", "host.mjs"):
                shutil.copy2(EXAMPLE / name, work / name)
            shutil.copytree(EXAMPLE / "tests", work / "tests")
            for command in (
                [NPM, "ci", "--ignore-scripts", "--no-audit", "--no-fund"],
                [NPM, "test"],
            ):
                result = subprocess.run(
                    command, cwd=work, capture_output=True, text=True,
                    env=dict(os.environ, REFERENCE_HOLDER_MODULE=str(HOLDER_MODULE)),
                )
                self.assertEqual(
                    result.returncode, 0, f"{' '.join(command[1:])} failed:\n{result.stdout}\n{result.stderr}"
                )


if __name__ == "__main__":
    unittest.main()
