"""Run the Node reference host's own tests from the deployment suite."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


EXAMPLE = Path(__file__).resolve().parents[1]
NODE = shutil.which("node")
NPM = shutil.which("npm")
# The service function tests build a preview bundle with the client package's own preview
# build, so they need it installed and built: `npm ci` and `npm run build` in clients/typescript.
# REFERENCE_CLIENT_PACKAGE names another such package, and then the tests must run: a missing
# Node.js or npm fails them.
REQUIRED = bool(os.environ.get("REFERENCE_CLIENT_PACKAGE"))
CLIENT = Path(os.environ.get("REFERENCE_CLIENT_PACKAGE") or EXAMPLE.parents[2] / "clients" / "typescript")
CLIENT_READY = (CLIENT / "node_modules" / "esbuild").is_dir() and (CLIENT / "dist" / "generate-project.js").is_file()


class ReferenceHost(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if NODE and NPM:
            return
        missing = "Node.js and npm are needed to test the reference host"
        if REQUIRED:
            raise AssertionError(missing + ", and REFERENCE_CLIENT_PACKAGE is set")
        raise unittest.SkipTest(missing)

    def run_suite(self, script, env):
        # Install the locked dependencies in a scratch copy so the recipe stays unchanged.
        with tempfile.TemporaryDirectory(prefix="reference-host-") as scratch:
            source_root = EXAMPLE.parents[2]
            root = Path(scratch)
            work = root / EXAMPLE.relative_to(source_root)
            work.mkdir(parents=True)
            for shared_fixture in (
                Path("clients/typescript/preview/tests/route-parity-fixtures.mjs"),
                Path("clients/typescript/functions/store.ts"),
                Path("crates/registry-session/tests/fixtures/function-problem-markers.json"),
            ):
                (root / shared_fixture).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(source_root / shared_fixture, root / shared_fixture)
            for name in ("package.json", "package-lock.json", "host.mjs", "migrations.mjs", "store.mjs", "static-types.json",
                         "egress-fetch.mjs"):
                shutil.copy2(EXAMPLE / name, work / name)
            shutil.copytree(EXAMPLE / "tests", work / "tests")
            for command in (
                [NPM, "ci", "--ignore-scripts", "--no-audit", "--no-fund"],
                [NPM, "run", script],
            ):
                result = subprocess.run(command, cwd=work, capture_output=True, text=True, env=env, check=False)
                self.assertEqual(
                    result.returncode, 0, f"{' '.join(command[1:])} failed:\n{result.stdout}\n{result.stderr}"
                )

    def test_host_node_suite_passes(self):
        self.run_suite("test", dict(os.environ))

    @unittest.skipUnless(CLIENT_READY or REQUIRED, "Install and build clients/typescript to run the service function tests")
    def test_service_functions_run_unchanged_and_match_rstack_dev(self):
        self.assertTrue(CLIENT_READY, "REFERENCE_CLIENT_PACKAGE names a client package that is not installed and built")
        self.run_suite("test:functions", dict(os.environ, REFERENCE_CLIENT_PACKAGE=str(CLIENT)))


class RequiredRun(unittest.TestCase):
    def test_a_required_run_fails_without_node_or_npm(self):
        # The host tests run in a child whose empty PATH finds neither tool.
        env = dict(os.environ, PATH="", REFERENCE_CLIENT_PACKAGE=str(CLIENT))
        result = subprocess.run(
            [sys.executable, "-B", "-m", "unittest", "test_host_node.ReferenceHost"],
            cwd=Path(__file__).parent, env=env, capture_output=True, text=True,
            check=False,
        )
        self.assertNotEqual(result.returncode, 0, result.stderr)
        self.assertIn("Node.js and npm are needed to test the reference host, and REFERENCE_CLIENT_PACKAGE is set",
                      result.stderr)
        self.assertNotIn("skipped", result.stderr)


class HostProductionDependencies(unittest.TestCase):
    def test_production_dependency_graph_includes_pg_without_dev_dependencies(self):
        manifest = json.loads((EXAMPLE / "package.json").read_text(encoding="utf-8"))
        lockfile = json.loads((EXAMPLE / "package-lock.json").read_text(encoding="utf-8"))
        packages = lockfile["packages"]
        root = packages[""]

        self.assertIn("pg", manifest.get("dependencies", {}))
        self.assertNotIn("pg", manifest.get("devDependencies", {}))
        self.assertIn("pg", root.get("dependencies", {}))
        self.assertNotIn("pg", root.get("devDependencies", {}))
        self.assertEqual(root["dependencies"]["pg"], manifest["dependencies"]["pg"])

        visited = set()
        pending = ["pg"]
        missing = []
        dev_only = []
        while pending:
            name = pending.pop()
            if name in visited:
                continue
            visited.add(name)
            entry = packages.get(f"node_modules/{name}")
            if entry is None:
                missing.append(name)
                continue
            if entry.get("dev"):
                dev_only.append(name)
            pending.extend(entry.get("dependencies", ()))

        self.assertEqual(sorted(missing), [], "locked manifest is missing required pg runtime dependencies")
        self.assertEqual(sorted(dev_only), [], "pg and its required runtime dependencies must not be marked dev")


if __name__ == "__main__":
    unittest.main()
