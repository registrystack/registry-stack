# SPDX-License-Identifier: Apache-2.0
"""Exercise the local candidate verifier with real, digest-bound OCI blobs."""

import gzip
import hashlib
from importlib import import_module
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "release/scripts/verify-service-runtime-image.py"
NAME = "registry-service-runtime"
VERSION = "0.62.0"  # Four-product launcher fixture.
REVISION = "a" * 40


sys.path.insert(0, str(SCRIPT.parent))


class StandardServiceTests(unittest.TestCase):
    def test_release_cutover_preserves_native_assets_and_replaces_product_images(self):
        import release_candidate as candidate
        import nightly_release as nightly
        from release_roster import SERVICE_COMMANDS

        merge = import_module("merge-release-binary-shards")
        old = {
            "breg", "breg-mcp", "breg-review", "casework", "discovery", "documents",
            "evidence", "evidence-oid4vci", "evidence-oid4vp", "functions-host",
            "messaging", "registry-compact", "registry-render", "registry-service-runtime",
            "registry-session", "scheduling",
        }
        pair = {NAME, "registry-service-tools"}
        standard = pair | {"registry-session", "registry-compact", "functions-host"}
        self.assertEqual(candidate._candidate_image_names("0.62.99"), old | {"coordinator"})
        for version in ("0.63.0", "0.64.0"):
            self.assertEqual(candidate._candidate_image_names(version), standard)
        self.assertEqual(candidate._security_evidence_required_files(standard)
                         - candidate._security_evidence_required_files(old), {
            "image-sbom/registry-service-tools.spdx.json", "syft/registry-service-tools.syft.json",
            "grype/registry-service-tools.grype.json",
        })
        flow_assets = {
            f"{binary}-vVERSION-{suffix}": "binary"
            for binary in ("flow", "flow-host", "flow-runtime")
            for suffix in ("linux-amd64", "linux-arm64", "macos-arm64.tar.gz")
        }
        for channel in (False, True):
            def assets(version):
                return {name.replace(version, "VERSION"): kind for name, kind in
                        candidate._release_payload_inventory(version, nightly=channel).items()}
            self.assertTrue(flow_assets.keys().isdisjoint(assets("0.62.99")))
            self.assertTrue(flow_assets.items() <= assets("0.63.0").items())
            self.assertEqual(assets("0.63.0"), assets("0.64.0"))
            tag = f"v0.63.0-nightly.20261229.{REVISION}" if channel else None
            shards, images = merge.rosters("0.63.0", tag)
            # Every selector needs a binary that the release build stages.
            commands = set().union(*SERVICE_COMMANDS.values())
            for command in commands | pair:
                asset = dict(images)[command]
                self.assertEqual(1, sum(group.count(asset) for group in shards.values()))
            for binary in commands:
                self.assertEqual(dict(images)[binary], f"{binary}-{tag or 'v0.63.0'}-linux-amd64")
        for version in ("0.63.0", "0.64.0"):
            tag = f"v{version}-nightly.20261229.{REVISION}"
            roster = nightly.current_roster(version, tag)
            frozen = nightly.frozen_roster(nightly.V2_11_ROSTER_PROFILE, tag)
            renamed = {"breg-mcp": "registry-mcp", "breg-review": "confirmation"}
            def rename(asset):
                stem, separator, rest = asset.partition(f"-{tag}")
                return renamed.get(stem, stem) + separator + rest
            expected = {rename(name) for name in frozen["payloads"]}
            expected.update(name.replace("vVERSION", tag) for name in flow_assets)
            broken = dict(roster, payloads=sorted(expected - {f"flow-host-{tag}-linux-amd64"}))
            with self.assertRaisesRegex(nightly.NightlyError, "frozen profile"):
                nightly.validate_v2_roster(broken, tag)
            self.assertEqual(roster["payloads"], sorted(expected))
            self.assertEqual(roster["installers"], sorted(map(rename, frozen["installers"])))
            self.assertEqual(set(roster["images"]), pair)
            self.assertEqual(roster["profile"], "registry-stack.nightly-roster.v2.16")
            self.assertEqual(roster, nightly.validate_v2_roster(roster, tag))
            self.assertEqual(roster["images"], nightly.image_names(version))
            self.assertTrue(pair.isdisjoint(nightly.historical_image_names(version)))

    def test_dockerfile_layers_follow_the_service_command_order(self):
        from release_roster import SERVICE_COMMANDS

        for name, role in ((NAME, "-standard"), ("registry-service-tools", "")):
            recipe = (ROOT / f"release/docker/Dockerfile.{name}{role}").read_text()
            commands = [line.split()[-1] for line in recipe.splitlines()
                        if line.startswith("COPY ") and "/usr/local/bin/" in line]
            self.assertEqual(commands, [f"/usr/local/bin/{cmd}" for cmd in (name, *SERVICE_COMMANDS[name])])

    def test_standard_commands_match_the_two_selector_roles(self):
        from release_roster import SERVICE_COMMANDS

        self.assertEqual(
            SERVICE_COMMANDS[NAME],
            ("breg", "casework", "documents", "evidence", "flow-host", "notifications", "booking",
             "discovery", "registry-document-generation", "registry-mcp", "confirmation",
             "evidence-oid4vci", "evidence-oid4vp"),
        )
        self.assertEqual(
            SERVICE_COMMANDS["registry-service-tools"],
            ("bregctl", "caseworkctl", "documentsctl", "evidencectl", "notificationsctl",
             "bookingctl", "evidence", "flow", "flow-host", "flow-runtime", "discoveryctl",
             "registry-document-generation"),
        )

    def standard_layout(self, name=NAME, version="0.63.0"):
        # Extend the real OCI fixture with the recipe's final per-command COPY layers.
        from release_roster import SERVICE_COMMANDS

        image = ServiceRuntimeImageTests()
        image.name = name
        image.setUp()
        self.addCleanup(image.doCleanups)
        image.config["Labels"]["org.opencontainers.image.version"] = version
        del image.files[image.binary]
        image.build()
        document = json.loads((image.blobs / image.application_id[7:]).read_text())
        config = json.loads((image.blobs / image.image_id[7:]).read_text())
        image.sums = image.root / "SHA256SUMS"
        checksums = []
        for command in (name, *SERVICE_COMMANDS[name]):
            payload = b"candidate" if command == name else command.encode()
            checksums.append(f"{hashlib.sha256(payload).hexdigest()}  {command}\n")
            raw = io.BytesIO()
            with tarfile.open(fileobj=raw, mode="w") as archive:
                entry = tarfile.TarInfo(f"usr/local/bin/{command}")
                entry.size = len(payload)
                entry.mode = 0o755
                archive.addfile(entry, io.BytesIO(payload))
            config["rootfs"]["diff_ids"].append("sha256:" + hashlib.sha256(raw.getvalue()).hexdigest())
            document["layers"].append(image.blob(gzip.compress(raw.getvalue())))
        image.sums.write_text("".join(checksums))
        document["config"] = image.blob(config)
        image.image_id = document["config"]["digest"]
        media_type = "application/vnd.oci.image.manifest.v1+json"
        document.update(schemaVersion=2, mediaType=media_type)
        manifest = image.blob(document)
        image.application_id = manifest["digest"]
        manifest["mediaType"] = media_type
        (image.root / "index.json").write_text(json.dumps({"manifests": [manifest]}))
        image.metadata.write_text(json.dumps({
            "containerimage.digest": image.application_id, "containerimage.config.digest": image.image_id,
        }))
        image.layers = document["layers"]
        return image

    def test_standard_images_require_all_staged_hashes_before_execution(self):
        for name in (NAME, "registry-service-tools"):
            image = self.standard_layout(name)
            options = ("--version", "0.63.0", "--checksums", str(image.sums))
            result = image.verify(*options)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("require the merged", image.verify("--version", "0.63.0").stderr)
            original = image.sums.read_text()
            image.sums.write_text(original + original)
            self.assertIn("duplicate", image.verify(*options).stderr)
            image.sums.write_text(original.replace(hashlib.sha256(b"evidence").hexdigest(), "0" * 64))
            self.assertIn("differs from staged", image.verify(*options).stderr)
            image.sums.write_text(original.splitlines(keepends=True)[0])
            self.assertNotEqual(image.verify(*options).returncode, 0)

    def test_readiness_uses_only_the_verified_standard_runtime(self):
        image = self.standard_layout()
        verify = import_module("verify-service-runtime-image")
        command = [str(SCRIPT), "--layout", str(image.root), "--metadata", str(image.metadata),
                   "--version", "0.63.0", "--revision", REVISION, "--checksums", str(image.sums),
                   "--binary-sha256", hashlib.sha256(b"candidate").hexdigest(), "--smoke", "--ready",
                   "--rstack", "bin/rstack", "--postgres-bin-dir", "pg/bin"]
        with (mock.patch.object(sys, "argv", command),
              mock.patch.object(verify, "smoke", return_value=image.application_id),
              mock.patch.object(import_module("build-single-product-image"), "build"),
              mock.patch.object(subprocess, "run") as run):
            with mock.patch.object(sys, "stdout", io.StringIO()) as output:
                self.assertEqual(0, verify.main())
                self.assertIn(image.application_id, output.getvalue())
            run.assert_called_once_with([
                sys.executable, str(SCRIPT.with_name("smoke-service-runtime.py")),
                "--image", image.application_id, "--bin-dir", str(image.sums.parent),
                "--rstack", "bin/rstack", "--postgres-bin-dir", "pg/bin",
            ], check=True)
            run.reset_mock()
            image.sums.write_text(image.sums.read_text().replace("  casework\n", "  other\n"))
            with mock.patch.object(sys, "stderr", io.StringIO()) as errors:
                self.assertEqual(1, verify.main())
                self.assertIn("casework", errors.getvalue())
            run.assert_not_called()

    def test_readiness_rejects_unverified_roles_and_missing_inputs(self):
        options = ("--ready", "--rstack", "bin/rstack", "--postgres-bin-dir", "pg/bin")
        image = self.standard_layout()
        for flags in (options, ("--smoke", "--ready"), ("--smoke", "--ready", "--rstack", "rstack")):
            result = image.verify("--version", "0.63.0", *flags)
            self.assertIn("--ready requires", result.stderr)
        for role, version in ((NAME, "0.62.0"), ("registry-service-tools", "0.63.0")):
            result = self.standard_layout(role, version).verify("--version", version, "--smoke", *options)
            self.assertIn("--ready requires", result.stderr)

    def test_derivation_rejects_a_release_that_predates_the_standard_runtime(self):
        single = import_module("build-single-product-image")
        image = self.standard_layout(version="0.62.99")
        with self.assertRaisesRegex(ValueError, "predates"):
            single.build(image.root, image.application_id, "booking", image.root / "early", run=False)

    def test_single_product_fetches_only_verified_base_and_selected_executable(self):
        single = import_module("build-single-product-image")
        image = self.standard_layout()
        layout = image.root / "download"
        (layout / "blobs/sha256").mkdir(parents=True)
        requested = []

        def crane(args, stdout, check):
            self.assertTrue(check)
            self.assertEqual(args[0], "crane")
            repo, digest = args[2].split("@")
            self.assertEqual(repo, single.REPOSITORY)
            requested.append(digest)
            stdout.write((image.blobs / digest[7:]).read_bytes())

        target = image.root / "one"
        with mock.patch.object(subprocess, "run", crane):
            single.build(layout, image.application_id, "casework", target, run=False, fetch=True)
        chosen = [image.layers[i]["digest"] for i in (0, 1, 4)]
        self.assertEqual(requested, [image.application_id, image.image_id, *chosen])
        context = single.layouts.manifest_context(target)
        self.assertEqual(context["ordered_layer_digests"], chosen)
        binary = single.layouts.verified_digest_blob(target, context["config_digest"])
        config = json.loads(binary.read_text())["config"]
        self.assertEqual(config["Entrypoint"], ["/usr/local/bin/casework"])
        self.assertEqual(config["User"], "65532")
        self.assertEqual(config["Labels"]["org.registrystack.derived-from"],
                         f"{single.REPOSITORY}@{image.application_id}")
        (layout / "blobs/sha256" / chosen[-1][7:]).write_bytes(b"tampered")
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            single.build(layout, image.application_id, "casework", image.root / "bad", run=False)
        tools = self.standard_layout("registry-service-tools")
        with self.assertRaisesRegex(ValueError, "serving image"):
            single.build(tools.root, tools.application_id, "casework", image.root / "bad", run=False)

    def test_flow_host_is_the_only_flow_serving_layer_and_all_three_tools_are_bound(self):
        from release_roster import SERVICE_COMMANDS, SERVICE_TOOLS

        commands = {"flow", "flow-host", "flow-runtime"}
        self.assertEqual(commands.intersection(SERVICE_COMMANDS[NAME]), {"flow-host"})
        self.assertEqual(commands.intersection(SERVICE_COMMANDS[SERVICE_TOOLS]), commands)
        single = import_module("build-single-product-image")
        image = self.standard_layout()
        target = image.root / "host"
        single.build(image.root, image.application_id, "flow-host", target, run=False)
        context = single.layouts.manifest_context(target)
        config = json.loads(single.layouts.verified_digest_blob(target, context["config_digest"]).read_text())
        self.assertEqual(config["config"]["Entrypoint"], ["/usr/local/bin/flow-host"])
        self.assertEqual(len(context["ordered_layer_digests"]), 3)
        for name in (NAME, SERVICE_TOOLS):
            image = self.standard_layout(name)
            image.sums.write_text(image.sums.read_text().replace("  flow-host\n", "  other\n"))
            result = image.verify("--version", "0.63.0", "--checksums", str(image.sums))
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("flow-host", result.stderr)

    def test_native_service_smoke_distinguishes_serving_from_operator_commands(self):
        from additional_installers import typst_pin
        import nightly_release
        from release_roster import SERVICE_COMMANDS, SERVICE_TOOLS

        verify = import_module("verify-service-runtime-image")
        generation = "registry-document-generation"
        for name in (NAME, SERVICE_TOOLS, "flow-host", "discovery", generation):
            image = self.standard_layout(SERVICE_TOOLS if name == SERVICE_TOOLS else NAME)
            commands = SERVICE_COMMANDS.get(name, ())
            observed = []

            def docker(argv, **kwargs):
                if argv[1] == "image":
                    return subprocess.CompletedProcess(argv, 0)
                args = argv[argv.index(image.application_id) + 1:]
                observed.append(args)
                if commands and (not args or args[0] not in commands) and args != ["--version"]:
                    return subprocess.CompletedProcess(argv, 2, "", "Choices: " + ", ".join(commands))
                if args[-1:] == ["--version"]:
                    binary = args[0] if len(args) > 1 else name
                    identity = (nightly_release.expected_binary_version(binary, version)
                                if "-nightly." in version else version)
                    suffix = f" (typst {typst_pin()})" if binary == generation else ""
                    return subprocess.CompletedProcess(argv, 0, f"{binary} {identity}{suffix}\n", "")
                if args[-3:] == ["serve", "--runtime-config", "/missing.yaml"] and (
                    name == generation or args[0] == generation
                ):
                    return subprocess.CompletedProcess(argv, 20, "", f"{generation}: runtime-invalid: missing")
                if args[-1:] == ["__worker"]:
                    return subprocess.CompletedProcess(argv, 11, "", f"{generation} worker: cannot read request")
                if args[-2:] == ["migrate", "--help"]:
                    return subprocess.CompletedProcess(argv, 0, "Usage: migrate", "")
                if args == ["flow"]:
                    return subprocess.CompletedProcess(argv, 2, "", "Usage: flow")
                return subprocess.CompletedProcess(argv, 1, "", "missing file")

            for version in ("0.63.0", f"0.64.0-nightly.20261229.{REVISION}"):
                with mock.patch.object(subprocess, "run", docker):
                    verify.smoke(name, image.blobs / image.application_id[7:], "manifest",
                                 image.blobs / image.image_id[7:], [], version, commands)
            if name == SERVICE_TOOLS:
                for command in ("flow-host", "flow-runtime"):
                    self.assertIn([command, "migrate", "--help"], observed)
            if name in (NAME, "discovery"):
                prefix = ["discovery"] if name == NAME else []
                self.assertIn(prefix + ["--runtime-config", "/missing.yaml"], observed)
            if name in (NAME, generation):
                prefix = [generation] if name == NAME else []
                self.assertIn(prefix + ["serve", "--runtime-config", "/missing.yaml"], observed)
                self.assertIn(prefix + ["__worker"], observed)
            if name in (NAME, "flow-host"):
                prefix = ["flow-host"] if name == NAME else []
                self.assertIn(prefix + ["--installation", "/missing.yaml", "--runtime",
                                        "/missing.yaml", "serve"], observed)
                if name == NAME:
                    for service in ("registry-mcp", "confirmation"):
                        self.assertIn([service, "--runtime-config", "/missing.yaml", "serve"], observed)
                    for service in ("evidence-oid4vci", "evidence-oid4vp"):
                        self.assertIn([service, "serve", "--runtime-config", "/missing.yaml"], observed)
                    self.assertIn(["flow"], observed)
                    self.assertIn(["flow-runtime"], observed)

    def test_new_serving_products_derive_their_native_entrypoint(self):
        single = import_module("build-single-product-image")
        image = self.standard_layout()
        for product in ("discovery", "registry-document-generation"):
            target = image.root / product
            single.build(image.root, image.application_id, product, target, run=False)
            context = single.layouts.manifest_context(target)
            config = json.loads(single.layouts.verified_digest_blob(target, context["config_digest"]).read_text())
            self.assertEqual(config["config"]["Entrypoint"], [f"/usr/local/bin/{product}"])
            self.assertEqual(len(context["ordered_layer_digests"]), 3)

    def test_single_product_rejects_mutable_and_foreign_references(self):
        for image in (f"ghcr.io/registrystack/{NAME}:latest",
                      "example.invalid/runtime@sha256:" + "a" * 64,
                      f"ghcr.io/registrystack/{NAME}@sha256:" + "0" * 64):
            result = subprocess.run(
                [sys.executable, str(SCRIPT.with_name("build-single-product-image.py")), "breg",
                 "--image", image, "--output", "unused"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(result.returncode, 2)
            self.assertIn("use the verified", result.stderr)


class ServingImageGuideTests(unittest.TestCase):
    def test_flow_rollout_preserves_approval_and_separates_credentials(self):
        guide = (ROOT / "release/SERVICE-RUNTIME.md").read_text()
        self.assertIn("## Deploy Flow", guide)
        section = guide.split("## Deploy Flow", 1)[1].split("\n## ", 1)[0]
        script = "\n".join(chunk.split("```", 1)[0] for chunk in section.split("```bash\n")[1:])
        runs = subprocess.run(
            ["bash", "-eu", "-c", 'docker() { printf "%s\\n" "$*"; }\n' + script],
            env={"PATH": os.environ["PATH"], "FLOW_NETWORK": "private", "FLOW_DIR": "/office",
                 "FLOW_ALIAS": "office-renewal",
                 "TOOLS_IMAGE": "tools", "runtime_image": "runtime",
                 "APPROVED_PLAN": "reviewed", "OPERATOR": "ops"},
            check=True, capture_output=True, text=True,
        ).stdout.splitlines()
        steps = [("flow-host", "check"), ("flow-runtime", "check"), ("flow-host", "migrate"),
                 ("flow-host", "plan"), ("flow-host", "apply"), ("flow-host", "serve")]
        self.assertEqual(len(runs), len(steps))
        for (command, step), run in zip(steps, runs, strict=True):
            self.assertIn(step, run.split())
            self.assertIn("runtime flow-host" if step == "serve" else f"tools {command}", run)
            self.assertEqual("--network-alias office-renewal" in run, step == "serve")
            self.assertEqual("--network none" in run, step == "check")
            self.assertEqual("/office/admin" in run, step in {"migrate", "apply"})
            self.assertEqual("/office/worker" in run, step in {"plan", "serve"})
            self.assertEqual("/office/audit" in run, step in {"apply", "serve"})
            self.assertIn("--read-only", run)
            self.assertIn("--tmpfs /tmp:", run)
            if step == "apply":
                self.assertIn("--approved-plan reviewed --operator ops", run)

    def test_flow_uses_the_installed_host_in_production(self):
        guide = (ROOT / "release/SERVICE-RUNTIME.md").read_text()
        command = next(line for line in guide.splitlines() if line.startswith("| Flow ("))
        self.assertIn("flow-host --posture production --installation", command)
        self.assertIn("--runtime /run/flow/runtime.yaml serve", command)
        notes = (ROOT / "release/notes/v0.63.0.md").read_text()
        self.assertIn("rstack install flow", notes)
        self.assertNotIn("Flow stays development-only", notes)

    def test_tools_must_be_verified_in_the_same_release(self):
        guide = (ROOT / "release/SERVICE-RUNTIME.md").read_text()
        script = guide.split("## Use a numbered release", 1)[1].split("```bash\n", 2)[2].split("```", 1)[0]
        repo = "ghcr.io/registrystack/registry-service-tools"
        digest = "sha256:" + "b" * 64
        item = {"name": "registry-service-tools", "final_ref": f"{repo}:v0.64.0", "digest": digest}
        for entries in ([item], [], [item, item], [dict(item, final_ref=f"{repo}:v0.63.0")],
                        [dict(item, digest=digest + "\n")], [dict(item, digest="sha256:" + "0" * 64)]):
            result = subprocess.run(
                ["bash", "-eu", "-c", script + '\necho "$TOOLS_IMAGE"'],
                env={**os.environ, "tag": "v0.64.0", "manifest": "/dev/stdin"},
                input=json.dumps({"images": entries}), capture_output=True, text=True, check=False,
            )
            if entries == [item]:
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.strip(), f"{repo}@{digest}")
            else:
                self.assertNotEqual(result.returncode, 0)

    def test_download_comparison_counts_each_layer_once(self):
        guide = (ROOT / "release/SERVICE-RUNTIME.md").read_text()
        script = guide.split("## Compare downloads", 1)[1].split("```bash\n", 1)[1].split("```", 1)[0]
        with tempfile.TemporaryDirectory() as work:
            for directory, layer_sets in (("old", ["ab"]), ("new", ["ac", "cd"])):
                root = Path(work) / directory
                root.mkdir()
                for names in layer_sets:
                    layers = [{"digest": key, "size": 1} for key in names]
                    (root / f"{names}.json").write_text(json.dumps({"layers": layers}))
            result = subprocess.run(["bash", "-eu", "-c", script], cwd=work, check=True,
                                    capture_output=True, text=True)
            self.assertEqual(json.loads(result.stdout), {"cold_bytes": 3, "update_bytes": 2})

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
            "elif cmd and cmd[0] in ['breg','casework','messaging','evidence']:\n"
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
