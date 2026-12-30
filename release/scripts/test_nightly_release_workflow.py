"""Hold the nightly source, publication and recipe trust boundaries."""

import re
import tomllib
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]


class NightlyWorkflowTest(unittest.TestCase):
    def setUp(self):
        self.text = (ROOT / ".github/workflows/nightly-release.yml").read_text()
        self.workflow = yaml.safe_load(self.text)
        self.jobs = self.workflow["jobs"]

    def test_only_main_scheduler_or_manual_selection(self):
        trigger = self.workflow.get("on", self.workflow.get(True))
        self.assertEqual(set(trigger), {"schedule", "workflow_dispatch"})
        self.assertEqual(set(trigger["workflow_dispatch"]), {"inputs"})
        self.assertEqual(self.workflow["concurrency"]["cancel-in-progress"], False)
        self.assertIn("nightly_release.py plan", self.text)
        self.assertIn("wait-for-ci", self.text)
        self.assertEqual(self.jobs["select"]["outputs"]["skip"], "${{ steps.plan.outputs.skip }}")
        self.assertEqual(self.jobs["protected-ci"]["if"], "needs.select.outputs.skip != 'true'")
        for job in ("linux", "macos", "arm64"):
            self.assertIn("protected-ci", self.jobs[job]["needs"])

    def test_all_platforms_and_scans_precede_attestation(self):
        self.assertEqual(
            set(self.jobs["prepare"]["needs"]),
            {"select", "macos", "arm64", "images", "scan"},
        )
        self.assertEqual(set(self.jobs["attest"]["needs"]), {"select", "prepare"})
        self.assertEqual(
            set(self.jobs["publish"]["needs"]), {"select", "images", "attest"}
        )
        self.assertEqual(
            self.jobs["linux"]["strategy"]["matrix"]["group"],
            ["core", "breg", "casework", "booking", "notifications"],
        )
        self.assertEqual(
            self.jobs["macos"]["strategy"]["matrix"]["group"],
            ["core", "breg", "bregctl", "casework", "booking"],
        )

    def test_privileges_are_isolated_and_authentication_precedes_promotion(self):
        self.assertEqual(self.workflow["permissions"], {"contents": "read"})
        writers = {
            name
            for name, job in self.jobs.items()
            if job.get("permissions", {}).get("contents") == "write"
        }
        oidc = {
            name
            for name, job in self.jobs.items()
            if job.get("permissions", {}).get("id-token") == "write"
        }
        self.assertEqual(writers, {"publish"})
        self.assertEqual(oidc, {"attest"})
        self.assertEqual(
            self.jobs["scan"]["permissions"], {"contents": "read", "packages": "write"}
        )
        steps = self.jobs["publish"]["steps"]
        verify = next(
            i
            for i, step in enumerate(steps)
            if "gh attestation verify" in step.get("run", "")
        )
        promote = next(
            i
            for i, step in enumerate(steps)
            if "nightly_release.py publish" in step.get("run", "")
        )
        self.assertLess(verify, promote)
        for binding in (
            "--source-ref refs/heads/main",
            "--source-digest",
            "--signer-digest",
            "--signer-workflow",
            "--deny-self-hosted-runners",
        ):
            self.assertIn(binding, steps[verify]["run"])

    def test_tool_pins_match_numbered_release(self):
        release = yaml.safe_load(
            (ROOT / ".github/workflows/release-candidate.yml").read_text()
        )
        for key in (
            "RELEASE_BUILDER_IMAGE",
            "RELEASE_BUILDX_VERSION",
            "RELEASE_BUILDKIT_IMAGE",
        ):
            self.assertEqual(self.workflow["env"][key], release["env"][key])
        tools = (
            ROOT / "release/scripts/install-nightly-inspection-tools.sh"
        ).read_text()
        for name in ("SYFT", "GRYPE", "CRANE", "ORAS"):
            self.assertIn(release["env"][f"{name}_VERSION"], tools)
            self.assertIn(release["env"][f"{name}_LINUX_AMD64_SHA256"], tools)
        for job in self.jobs.values():
            for step in job["steps"]:
                if "uses" in step:
                    self.assertRegex(step["uses"], r"@[0-9a-f]{40}$")
                if step.get("uses", "").startswith("actions/checkout@"):
                    self.assertFalse(step["with"]["persist-credentials"])

    def test_linux_builds_reach_the_glibc_floor_through_one_toolchain(self):
        # Neither Linux job borrows a runner's glibc. Both link through the
        # shared Zig toolchain, and each cache is scoped to every file that
        # decides what that toolchain compiles and links.
        self.assertEqual(self.jobs["linux"]["runs-on"], "ubuntu-24.04")
        self.assertEqual(self.jobs["arm64"]["runs-on"], "ubuntu-24.04-arm")
        toolchain_inputs = (
            "'release/requirements/ziglang-0.12.1.txt', "
            "'release/glibc-floor.env', "
            "'release/scripts/zig-glibc-compiler', "
            "'release/scripts/zig-glibc-toolchain.sh') }}-"
        )
        prefixes = {
            "linux": (
                "nightly-linux-${{ matrix.group }}-"
                "${{ hashFiles('rust-toolchain.toml', "
                "'release/scripts/build-release-binaries.sh', "
                "'release/docker/Dockerfile.builder', " + toolchain_inputs
            ),
            "arm64": (
                "nightly-arm64-go-1.27.2-"
                "${{ hashFiles('rust-toolchain.toml', "
                "'release/scripts/build-nightly-linux-arm64.sh', " + toolchain_inputs
            ),
        }
        for job, prefix in prefixes.items():
            with self.subTest(job=job):
                cache = next(
                    step
                    for step in self.jobs[job]["steps"]
                    if step.get("uses", "").startswith("actions/cache@")
                )
                self.assertEqual(
                    cache["with"]["key"], prefix + "${{ hashFiles('Cargo.lock', 'crates/registry-flow/Cargo.lock') }}"
                )
                self.assertEqual(cache["with"]["restore-keys"].strip(), prefix)
        build = next(
            step["run"]
            for step in self.jobs["arm64"]["steps"]
            if step.get("name") == "Build locked native binaries"
        )
        self.assertIn("bash release/scripts/build-nightly-linux-arm64.sh", build)

    def test_arm64_build_selects_the_installed_toolchain_before_cargo(self):
        # Without an explicit selection, the first Cargo call makes rustup
        # reconcile rust-toolchain.toml's developer-only components, which
        # conflict with component shims already on the hosted ARM image.
        channel = tomllib.loads((ROOT / "rust-toolchain.toml").read_text())[
            "toolchain"
        ]["channel"]
        recipe = (ROOT / "release/scripts/build-nightly-linux-arm64.sh").read_text()
        install = recipe.index(
            f"rustup toolchain install {channel} --profile minimal "
            '--target "${target}"\n'
        )
        select = recipe.index(f"\nexport RUSTUP_TOOLCHAIN={channel}\n")
        first_cargo = re.search(r"^cargo ", recipe, re.MULTILINE)
        self.assertIsNotNone(first_cargo)
        self.assertLess(install, select)
        self.assertLess(select, first_cargo.start())

    def test_arm64_build_compiles_the_nightly_launcher(self):
        recipe = (ROOT / "release/scripts/build-nightly-linux-arm64.sh").read_text()
        self.assertIn('release_roster.py rstack-in-release "${version}"', recipe)
        self.assertIn(
            "cargo build --release --locked -p registry-rstack --bin rstack "
            '--target "${target}"',
            recipe,
        )

    def test_service_pair_verifies_the_merged_amd64_bytes_before_scanning(self):
        steps = self.jobs["images"]["steps"]
        build = next(s["run"] for s in steps if "build-release-image.sh" in s.get("run", ""))
        self.assertIn('if [[ "$name" == registry-service-runtime || "$name" == registry-service-tools ]]', build)
        self.assertLess(build.index("build-release-image.sh"), build.index("verify-service-runtime-image.py"))
        self.assertLess(build.index("verify-service-runtime-image.py"), build.index("containerimage.digest"))
        for flag in ('--name "$name"', '--revision "$SOURCE_SHA"', '--version "$NIGHTLY_VERSION"',
                     '--checksums dist/image-bin/SHA256SUMS', '--binary-sha256 "$binary_sha256"', '--smoke'):
            self.assertIn(flag, build)
        arm = "\n".join(step.get("run", "") for step in self.jobs["arm64-images"]["steps"])
        self.assertIn("registry-service-runtime|registry-service-tools) continue", arm)
        self.assertIn('for name in ${ARM64_IMAGE_NAMES}', arm)

    def test_arm64_images_are_opt_in_and_amd64_stays_the_default(self):
        trigger = self.workflow.get("on", self.workflow.get(True))
        inputs = trigger["workflow_dispatch"]["inputs"]
        self.assertEqual({"arm64_images"}, set(inputs))
        self.assertEqual("boolean", inputs["arm64_images"]["type"])
        self.assertIs(False, inputs["arm64_images"]["default"])
        self.assertIs(False, inputs["arm64_images"]["required"])
        # The input says when it does nothing, since the planner skips a commit
        # a nightly already published and refuses any ref but protected main.
        description = inputs["arm64_images"]["description"]
        self.assertIn("no nightly has published this commit", description)
        self.assertIn("protected main", description)
        # Only the opt-in job selects a non-default image platform. The image
        # job the scheduled run uses keeps the amd64 default.
        selecting = {
            name
            for name, job in self.jobs.items()
            if "RELEASE_IMAGE_PLATFORM" in str(job)
        }
        self.assertEqual({"arm64-images"}, selecting)
        self.assertNotIn("RELEASE_IMAGE_PLATFORM", str(self.jobs["images"]))
        # Images build natively per architecture, never through emulation.
        self.assertNotIn("qemu", self.text.lower())
        self.assertNotIn("binfmt", self.text.lower())

    def test_arm64_image_job_builds_native_layouts_outside_the_publication_path(self):
        job = self.jobs["arm64-images"]
        self.assertEqual("ubuntu-24.04-arm", job["runs-on"])
        self.assertIn("inputs.arm64_images", job["if"])
        self.assertIn("needs.select.outputs.arm64_images == 'true'", job["if"])
        self.assertEqual(self.jobs["select"]["outputs"]["arm64_images"], "${{ steps.plan.outputs.arm64_images }}")
        self.assertIn("needs.select.outputs.skip != 'true'", job["if"])
        self.assertEqual({"select", "arm64"}, set(job["needs"]))
        self.assertNotIn("permissions", job)
        for later in ("prepare", "attest", "publish"):
            self.assertNotIn("arm64-images", self.jobs[later]["needs"])
        text = str(job)
        self.assertIn("release/scripts/build-release-image.sh", text)
        self.assertIn("linux/arm64", text)
        self.assertIn("nightly-arm64-${{ github.run_id }}", text)
        # The layouts stay out of the artifacts the payload assembly downloads.
        uploads = [
            step["with"]["name"]
            for step in job["steps"]
            if step.get("uses", "").startswith("actions/upload-artifact@")
        ]
        self.assertEqual(
            ["arm64-image-layouts-${{ github.run_id }}-${{ github.run_attempt }}"],
            uploads,
        )

    def test_no_numbered_release_promotion_or_mutable_image_alias(self):
        self.assertNotIn("REGISTRY_RELEASE_TAG:", self.text)
        self.assertNotIn(":nightly", self.text)
        self.assertNotIn("npm publish", self.text)
        self.assertNotIn("pypi", self.text)
        self.assertIn(
            'nightly_release.py check-scan "reports/${name}.grype.json" \\\n'
            '              --baseline "release/security/${name}-advisory-baseline.json"',
            self.text,
        )
        self.assertIn("nightly_release.py smoke", self.text)

    def test_failed_publication_reuses_successful_producer_artifacts(self):
        def download_names(job):
            return [
                step["with"]["name"]
                for step in self.jobs[job]["steps"]
                if step.get("uses", "").startswith("actions/download-artifact@")
            ]

        self.assertEqual(
            download_names("attest"), ["${{ needs.prepare.outputs.public_artifact }}"]
        )
        self.assertEqual(
            download_names("publish"),
            [
                "${{ needs.attest.outputs.public_artifact }}",
                "${{ needs.images.outputs.canonical_artifact }}",
            ],
        )
        self.assertEqual(
            self.jobs["attest"]["outputs"]["public_artifact"],
            "${{ needs.prepare.outputs.public_artifact }}",
        )
        for job, output in (
            ("prepare", "public_artifact"),
            ("images", "canonical_artifact"),
        ):
            self.assertIn("github.run_attempt", self.jobs[job]["outputs"][output])


if __name__ == "__main__":
    unittest.main()
