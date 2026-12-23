# SPDX-License-Identifier: Apache-2.0
"""Exercise the development bridge with a disposable, product-free service."""

from contextlib import closing
from hashlib import sha256
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import secrets
import shlex
import shutil
import socket
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import functions_host


ROOT = Path(__file__).resolve().parents[2]
PERMIT = ROOT / "products/platform/examples/service-previews/permit-review"
NAME = "digest-application"


def executable(path, body):
    path.parent.mkdir(exist_ok=True)
    path.write_text("#!/bin/sh\n" + body)
    path.chmod(0o700)


class FunctionsHostTest(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        project = Path(scratch.name)
        self.service = project / "service.yaml"
        self.service.write_text(
            json.dumps(
                {
                    "apiVersion": "id.registrystack.org/formats/rstack/service/v1alpha1",
                    "kind": "RStackService",
                    "service": {
                        "publicService": "review-a-permit",
                        "manifest": "manifest.yaml",
                    },
                    "functions": {NAME: {"callers": {"coordinator": {}}}},
                }
            )
        )
        source = Path("functions") / NAME
        shutil.copytree(PERMIT / source, project / source)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            self.port = sock.getsockname()[1]
        self.key = secrets.token_urlsafe(32).encode("ascii")

    def request(self, authorize):
        headers = {"content-type": "application/json"}
        if authorize:
            headers["authorization"] = b"Bearer " + self.key
        with closing(HTTPConnection("127.0.0.1", self.port, timeout=3)) as conn:
            body = {
                "applicationId": "permit",
                "revisionId": "1",
                "activity": "Repair",
                "site": "Dock",
            }
            conn.request("POST", f"/functions/{NAME}", json.dumps(body), headers)
            return conn.getresponse().status

    def test_fresh_build_matches_review_and_serves_only_authenticated_calls(self):
        with patch.dict(
            os.environ, {"NODE_OPTIONS": "--invalid-option", "PGHOST": "unused"}
        ):
            reviewed = functions_host.review(self.service, self.port)
            self.assertEqual(
                set(reviewed),
                {
                    "port",
                    "bundleDigest",
                    "declarationDigest",
                    "nodeDigest",
                    "scriptDigest",
                    "bridgeDigest",
                    "previewHostDigest",
                    "referenceHostDigest",
                },
            )
            self.assertEqual(reviewed["port"], self.port)
            for name in reviewed.keys() - {"port"}:
                self.assertRegex(reviewed[name], "^[0-9a-f]{64}$")
            self.assertEqual(
                reviewed["declarationDigest"],
                sha256(self.service.read_bytes()).hexdigest(),
            )
            with patch("subprocess.Popen", wraps=subprocess.Popen) as launches:
                with functions_host.start(
                    self.service, json.loads(json.dumps(reviewed)), self.key
                ) as child:
                    self.assertIsNone(child.poll())
                    self.assertTrue(child.stdin.closed)
                    self.assertEqual(os.fsencode(str(child.args)).count(self.key), 0)
                    env = launches.call_args.kwargs["env"]
                    self.assertTrue(launches.call_args.kwargs["start_new_session"])
                    self.assertEqual(set(env), {"HOME", "TMPDIR", "PATH"})
                    root = Path(env["HOME"])
                    self.assertEqual(root.stat().st_mode & 0o777, 0o700)
                    self.assertEqual(self.request(False), 401)
                    self.assertEqual(self.request(True), 200)
            self.assertEqual(child.returncode, 0)
            self.assertFalse(root.exists())

    def test_drift_stops_before_serve(self):
        reviewed = functions_host.review(self.service, self.port)
        with patch("functions_host.serve") as serve:
            for name in (
                "nodeDigest",
                "scriptDigest",
                "bundleDigest",
                "bridgeDigest",
                "previewHostDigest",
                "referenceHostDigest",
            ):
                with (
                    self.subTest(field=name),
                    self.assertRaisesRegex(RuntimeError, "changed"),
                ):
                    with functions_host.start(
                        self.service, {**reviewed, name: "0" * 64}, self.key
                    ):
                        self.fail("started after a digest mismatch")
            self.service.write_bytes(self.service.read_bytes() + b"\n")
            with self.assertRaisesRegex(RuntimeError, "changed"):
                with functions_host.start(self.service, reviewed, self.key):
                    self.fail("started after a declaration edit")
            serve.assert_not_called()

    def test_review_does_not_mix_two_versions_of_the_declaration(self):
        build = subprocess.run

        def after_hash(*args, **kwargs):
            self.service.write_bytes(self.service.read_bytes() + b"\n")
            return build(*args, **kwargs)

        with patch("subprocess.run", side_effect=after_hash):
            with self.assertRaisesRegex(RuntimeError, "changed"):
                functions_host.review(self.service, self.port)

    def test_modified_code_or_extra_function_fails_without_echoing_inputs(self):
        code = self.service.parent / "functions" / NAME / "digest.ts"
        code.write_text("throw new Error('private-source-marker')")
        for declaration in (self.service, PERMIT / "service.yaml"):
            with self.assertRaisesRegex(RuntimeError, "build") as refused:
                functions_host.review(declaration, self.port)
            self.assertNotIn("private-source-marker", str(refused.exception))
            self.assertNotIn(str(declaration), str(refused.exception))

    def test_occupied_port_is_not_readiness(self):
        reviewed = functions_host.review(self.service, self.port)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", self.port))
            sock.listen()
            with self.assertRaisesRegex(RuntimeError, "start"):
                with functions_host.start(self.service, reviewed, self.key):
                    self.fail("accepted another listener")

    def test_version_manager_shim_resolves_to_the_node_that_runs(self):
        with patch.dict(os.environ):
            os.environ.pop("NODE_OPTIONS", None)
            node = Path(
                subprocess.check_output(
                    ["node", "-p", "process.execPath"], text=True
                ).strip()
            )
        shims = self.service.parent / "shims"
        home = self.service.parent / "home"
        # A shim finds its installations through the caller's HOME.
        executable(
            shims / "node",
            f'[ "$HOME" = {shlex.quote(str(home))} ] || exit 1\n'
            f'exec {shlex.quote(str(node))} "$@"\n',
        )
        with patch.dict(os.environ, {"HOME": str(home), "PATH": str(shims)}):
            reviewed = functions_host.review(self.service, self.port)
            self.assertEqual(
                reviewed["nodeDigest"], sha256(node.read_bytes()).hexdigest()
            )
            with functions_host.start(self.service, reviewed, self.key):
                self.assertEqual(self.request(True), 200)

    def serve_stand_in(self, body):
        """Serve with a child that never handles SIGTERM, so its stop is unclean."""
        root = self.service.parent / "runtime"
        executable(root / "node", body + "exec /bin/sleep 60\n")
        env = {"HOME": str(root), "TMPDIR": str(root), "PATH": str(root)}
        plan = {"bundleDigest": "0" * 64, "port": self.port}
        return functions_host.serve(root, plan, self.key, env)

    def test_failed_start_is_reported_while_the_child_is_still_running(self):
        # The child closes its pipe well before it exits, as Node does when it
        # cannot bind and the supervisor looks before the exit is visible.
        with self.assertRaisesRegex(RuntimeError, "failed to start"):
            with self.serve_stand_in("exec >&-\n"):
                self.fail("accepted a child that never became ready")

    def test_unclean_stop_is_reported_only_without_an_earlier_failure(self):
        with self.assertRaisesRegex(RuntimeError, "did not stop cleanly"):
            with self.serve_stand_in("echo ready\n"):
                pass
        with self.assertRaisesRegex(ValueError, "original"):
            with self.serve_stand_in("echo ready\n"):
                raise ValueError("original")


if __name__ == "__main__":
    unittest.main()
