"""Run the Node reference host's own tests from the deployment suite."""

import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


EXAMPLE = Path(__file__).resolve().parents[1]
NODE = shutil.which("node")
NPM = shutil.which("npm")
# The service function tests build a preview bundle with the client package's own preview
# build, so they need it installed and built: `npm ci` and `npm run build` in clients/typescript.
# REFERENCE_CLIENT_PACKAGE names another such package, and then the tests must run.
REQUIRED = bool(os.environ.get("REFERENCE_CLIENT_PACKAGE"))
CLIENT = Path(os.environ.get("REFERENCE_CLIENT_PACKAGE") or EXAMPLE.parents[2] / "clients" / "typescript")
CLIENT_READY = (CLIENT / "node_modules" / "esbuild").is_dir() and (CLIENT / "dist" / "generate-project.js").is_file()


@unittest.skipUnless(NODE and NPM, "Node.js and npm are needed to test the reference host")
class ReferenceHost(unittest.TestCase):
    def run_suite(self, script, env):
        # Install the locked dependencies in a scratch copy so the recipe stays unchanged.
        with tempfile.TemporaryDirectory(prefix="reference-host-") as scratch:
            work = Path(scratch)
            for name in ("package.json", "package-lock.json", "host.mjs"):
                shutil.copy2(EXAMPLE / name, work / name)
            shutil.copytree(EXAMPLE / "tests", work / "tests")
            for command in (
                [NPM, "ci", "--ignore-scripts", "--no-audit", "--no-fund"],
                [NPM, "run", script],
            ):
                result = subprocess.run(command, cwd=work, capture_output=True, text=True, env=env)
                self.assertEqual(
                    result.returncode, 0, f"{' '.join(command[1:])} failed:\n{result.stdout}\n{result.stderr}"
                )

    def test_host_node_suite_passes(self):
        self.run_suite("test", dict(os.environ))

    @unittest.skipUnless(CLIENT_READY or REQUIRED, "Install and build clients/typescript to run the service function tests")
    def test_service_functions_run_unchanged_and_match_rstack_dev(self):
        self.assertTrue(CLIENT_READY, "REFERENCE_CLIENT_PACKAGE names a client package that is not installed and built")
        self.run_suite("test:functions", dict(os.environ, REFERENCE_CLIENT_PACKAGE=str(CLIENT)))


if __name__ == "__main__":
    unittest.main()
