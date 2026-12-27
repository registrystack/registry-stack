# SPDX-License-Identifier: Apache-2.0
"""Exercise the local candidate verifier with real, digest-bound OCI blobs."""

import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "release/scripts/verify-service-runtime-image.py"
NAME = "registry-service-runtime"
VERSION = "1.2.3"
REVISION = "a" * 40


class ServingImageGuideTests(unittest.TestCase):
    def test_select_only_the_expected_repository_and_digest(self):
        guide = (ROOT / "release/SERVICE-RUNTIME.md").read_text()
        self.assertIn("## Use a numbered release", guide)
        script = guide.split("## Use a numbered release", 1)[1].split("```bash\n", 1)[1].split("```", 1)[0]
        repository = f"ghcr.io/registrystack/{NAME}"
        digest = "sha256:" + "a" * 64
        item = {"name": NAME, "final_ref": f"{repository}:v0.61.0", "digest": digest}
        for entries in ([item], [], [item, item], [dict(item, final_ref="other:v0.61.0")],
                        [dict(item, digest="sha256:" + "0" * 64)], [dict(item, digest="bad")],
                        [dict(item, digest=None)], [dict(item, digest=digest + "\n")]):
            with self.subTest(entries=entries):
                result = subprocess.run(
                    ["bash", "-c", script],
                    env={**os.environ, "tag": "v0.61.0", "manifest": "/dev/stdin"},
                    input=json.dumps({"images": entries}), capture_output=True, text=True,
                    check=False,
                )
                if entries == [item]:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(result.stdout.strip(), f"{repository}@{digest}")
                else:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("invalid serving image", result.stderr)


class ServiceRuntimeImageTests(unittest.TestCase):
    name = NAME
    usage = "Usage:"

    def setUp(self):
        self.binary = f"usr/local/bin/{self.name}"
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.blobs = self.root / "blobs/sha256"
        self.blobs.mkdir(parents=True)
        self.metadata = self.root / "metadata.json"
        self.files = {
            self.binary: b"candidate",
            **{
                f"licenses/{self.name}/{name}": (ROOT / name).read_bytes()
                for name in ("LICENSE", "THIRD_PARTY_NOTICES")
            },
        }
        self.config = {
            "Labels": {
                "org.opencontainers.image.source": "https://github.com/registrystack/registry-stack",
                "org.opencontainers.image.version": VERSION,
                "org.opencontainers.image.revision": REVISION,
                "org.registrystack.runtime.uid": "65532",
                "org.registrystack.runtime.gid": "65532",
            },
            "User": "65532",
            "Entrypoint": [f"/{self.binary}"],
            "WorkingDir": f"/var/lib/{self.name}",
            "Env": [
                "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                "SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt",
            ],
        }

    def blob(self, data):
        value = data if isinstance(data, bytes) else json.dumps(data).encode()
        digest = hashlib.sha256(value).hexdigest()
        (self.blobs / digest).write_bytes(value)
        return {"digest": f"sha256:{digest}", "size": len(value)}

    def build(self, *, reverse_ids=False, state_mode=0o700):
        layer = io.BytesIO()
        with tarfile.open(fileobj=layer, mode="w:gz") as archive:
            state = tarfile.TarInfo(f"var/lib/{self.name}")
            state.type = tarfile.DIRTYPE
            state.uid = state.gid = 65532
            state.mode = state_mode
            archive.addfile(state)
            for filename, contents in self.files.items():
                info = tarfile.TarInfo(filename)
                info.mode = 0o755 if filename == self.binary else 0o644
                info.size = len(contents)
                archive.addfile(info, io.BytesIO(contents))
        descriptor = self.blob(layer.getvalue())
        self.layer = self.blobs / descriptor["digest"][7:]
        empty = self.blob(bytes(1024))
        uncompressed = gzip.decompress(layer.getvalue())
        diff_ids = [
            empty["digest"],
            f"sha256:{hashlib.sha256(uncompressed).hexdigest()}",
        ]
        if reverse_ids:
            diff_ids.reverse()
        config = self.blob(
            {
                "os": "linux",
                "architecture": "amd64",
                "config": self.config,
                "rootfs": {"type": "layers", "diff_ids": diff_ids},
            }
        )
        self.image_id = config["digest"]
        manifest = self.blob({"config": config, "layers": [empty, descriptor]})
        self.application_id = manifest["digest"]
        manifest["mediaType"] = "application/vnd.oci.image.manifest.v1+json"
        (self.root / "index.json").write_text(json.dumps({"manifests": [manifest]}))
        self.metadata.write_text(
            json.dumps(
                {
                    "containerimage.digest": manifest["digest"],
                    "containerimage.config.digest": self.image_id,
                }
            )
        )

    def verify(self, *options, engine_id=""):
        return subprocess.run(
            [
                sys.executable,
                str(SCRIPT),
                *(("--name", self.name) if self.name != NAME else ()),
                "--layout",
                str(self.root),
                "--metadata",
                str(self.metadata),
                "--version",
                VERSION,
                "--revision",
                REVISION,
                "--binary-sha256",
                hashlib.sha256(b"candidate").hexdigest(),
                *options,
            ],
            env={**os.environ, "PATH": str(self.root), "SMOKE_ID": engine_id},
            capture_output=True,
            text=True,
            check=False,
        )

    def test_valid_layout_and_smoke_use_immutable_engine_identity(self):
        self.build()
        docker = self.root / "docker"
        docker.write_text(
            f"#!{sys.executable}\n"
            "import json, os, sys, tarfile\n"
            "wanted = os.environ['SMOKE_ID']\n"
            "args = sys.argv[1:]\n"
            "if 'load' in args:\n"
            "    with tarfile.open(fileobj=sys.stdin.buffer, mode='r|') as tar:\n"
            "        members = {m.name: tar.extractfile(m).read() for m in tar}\n"
            "        assert 'manifest.json' in members and 'oci-layout' in members\n"
            "        application, = json.loads(members['index.json'])['manifests']\n"
            f"        assert application['digest'] == '{self.application_id}' and 'annotations' not in application\n"
            "    sys.exit(0)\n"
            "if 'inspect' in args:\n"
            "    sys.exit(0 if args[-1] == wanted else 1)\n"
            "assert args[0] == 'run' and '--pull=never' in args and wanted in args\n"
            "cmd = args[args.index(wanted)+1:]\n"
            "if cmd == ['--version']:\n"
            f"    print('{self.name} {VERSION}')\n"
            "elif cmd and cmd[0] in ['breg','casework','coordinator','messaging','evidence']:\n"
            "    print(cmd[0], file=sys.stderr)\n"
            "    sys.exit(1)\n"
            "elif cmd == ['/missing/service.yaml']:\n"
            "    print('registry-compact stopped: no such file', file=sys.stderr)\n"
            "    sys.exit(1)\n"
            "else:\n"
            f"    print('{self.usage}', file=sys.stderr)\n"
            "    sys.exit(2)\n"
        )
        docker.chmod(0o755)
        for identity in (self.application_id, self.image_id, "unknown"):
            with self.subTest(identity=identity):
                result = self.verify("--smoke", engine_id=identity)
                if identity == "unknown":
                    self.assertNotEqual(0, result.returncode)
                    self.assertIn("verified identity", result.stderr)
                else:
                    self.assertEqual(0, result.returncode, result.stderr)
                    self.assertIn(self.image_id, result.stdout)

    def test_requires_one_staged_executable_checksum(self):
        self.build()
        digest = hashlib.sha256(b"candidate").hexdigest()
        for value in ("", f"{digest}\n{digest}", "z" * 64):
            with self.subTest(value=value):
                result = self.verify("--binary-sha256", value, "--smoke")
                self.assertEqual(1, result.returncode)
                self.assertIn("expected one staged executable SHA-256", result.stderr)

    def test_rejects_repacked_binary_extra_tool_and_missing_notice(self):
        original = self.files.copy()
        for path, data in (
            (self.binary, b"other"),
            ("usr/local/bin/bregctl", b"tool"),
            (f"licenses/{self.name}/LICENSE", None),
        ):
            with self.subTest(path=path):
                self.files = original.copy()
                if data is None:
                    del self.files[path]
                else:
                    self.files[path] = data
                self.build()
                result = self.verify()
                self.assertEqual(1, result.returncode)
                self.assertIn(path, result.stderr)

    def test_rejects_wrong_user_default_product_and_wrong_entrypoint(self):
        for key, value in (
            ("User", "0"),
            ("Cmd", ["breg"]),
            ("Entrypoint", ["/bin/sh"]),
            ("WorkingDir", "/tmp"),
            ("Healthcheck", {"Test": ["CMD", "/bin/sh"]}),
            ("Env", [*self.config["Env"], "LD_PRELOAD=/tmp/lib.so"]),
        ):
            with self.subTest(key=key):
                original = self.config.copy()
                self.config[key] = value
                self.build()
                result = self.verify()
                self.assertEqual(1, result.returncode)
                self.assertIn(key, result.stderr)
                self.config = original

    def test_rejects_state_exposure_and_baked_configuration(self):
        self.build(state_mode=0o755)
        result = self.verify()
        self.assertEqual(1, result.returncode)
        self.assertIn(f"var/lib/{self.name}", result.stderr)
        for path in (f"var/lib/{self.name}/data", f"etc/{self.name}/runtime.yaml"):
            with self.subTest(path=path):
                self.files[path] = b"fixture"
                self.build()
                result = self.verify()
                self.assertEqual(1, result.returncode)
                self.assertIn(path, result.stderr)
                del self.files[path]

    def test_rejects_reordered_uncompressed_diff_ids_before_loading(self):
        self.build(reverse_ids=True)
        result = self.verify("--smoke")
        self.assertEqual(1, result.returncode)
        self.assertIn("diff_ids", result.stderr)

    def test_rejects_contradictory_build_metadata(self):
        self.build()
        metadata = json.loads(self.metadata.read_text())
        metadata["containerimage.config.digest"] = "sha256:" + "0" * 64
        self.metadata.write_text(json.dumps(metadata))
        result = self.verify()
        self.assertEqual(1, result.returncode)
        self.assertIn("config digest", result.stderr)

    def test_rejects_unbound_manifest_and_changed_layer_bytes(self):
        self.build()
        self.metadata.write_text(
            json.dumps({"containerimage.digest": "sha256:" + "1" * 64})
        )
        result = self.verify()
        self.assertEqual(1, result.returncode)
        self.assertIn("digest", result.stderr)
        self.build()
        self.layer.write_bytes(b"corrupt")
        result = self.verify()
        self.assertEqual(1, result.returncode)
        self.assertIn("digest mismatch", result.stderr)


class CompactImageTests(ServiceRuntimeImageTests):
    """The compact image has the same layout, under its own name."""

    name = "registry-compact"
    usage = "registry-compact stopped: name one service.yaml (see --help)"

    def test_the_two_images_are_not_interchangeable(self):
        self.build()
        self.assertEqual(0, self.verify().returncode)
        result = self.verify("--name", NAME)
        self.assertEqual(1, result.returncode)
        self.assertIn("Entrypoint", result.stderr)


if __name__ == "__main__":
    unittest.main()
