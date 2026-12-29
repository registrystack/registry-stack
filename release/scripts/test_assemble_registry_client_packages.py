#!/usr/bin/env python3
from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
import tomllib
import unittest
from itertools import pairwise
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "release" / "scripts" / "assemble-registry-client-packages.py"


def load_module():
    spec = importlib.util.spec_from_file_location(
        "assemble_registry_client_packages", SCRIPT
    )
    if spec is None or spec.loader is None:
        raise ImportError(f"could not load module spec from {SCRIPT}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class AssembleClientPackagesTest(unittest.TestCase):
    def setUp(self) -> None:
        self.module = load_module()
        self.steps = self.candidate_plan(
            ROOT,
            "9.9.9",
            "darwin-arm64",
            "all",
            "maturin",
            Path("/work"),
            Path("/out"),
        )
        self.rendered = [step.render() for step in self.steps]

    def candidate_plan(self, *args, **kwargs):
        return self.module.plan(*args, include_render=True, **kwargs)

    def test_source_candidate_selects_the_versions_its_component_builds_produce(self) -> None:
        version = self.module.facade_version(ROOT)
        steps = self.candidate_plan(
            ROOT, version, "linux-x64-gnu", "python", "maturin",
            Path("/work"), Path("/out"), zig_python="/maturin/python",
            python_profile="ci", include_casework=True, include_messaging=True,
            include_scheduling=True,
        )
        assembly = steps[-1].argv
        wheel_tag = self.module.PLATFORMS["linux-x64-gnu"]["wheel_tag"]
        for product in self.module.PRODUCTS:
            with self.subTest(product=product):
                manifest = ROOT / "crates" / f"registry-{product}-client-py" / "pyproject.toml"
                project = tomllib.loads(manifest.read_text(encoding="utf-8"))["project"]
                wheel_name = f"{project['name'].replace('-', '_')}-{project['version']}-{wheel_tag}.whl"
                selected = Path(assembly[assembly.index(f"--{product}-wheel") + 1])
                self.assertEqual(selected.name, wheel_name)

    def test_current_cli_prefers_canonical_addons_and_opt_in_component_wheels(self):
        for include in (False, True):
            with self.subTest(include=include):
                command = [sys.executable, str(SCRIPT), "--version", "0.63.0",
                           "--napi-platform", "linux-x64-gnu", "--artifacts", "all",
                           "--maturin", "/maturin/maturin", "--zig-python", "/maturin/python",
                           "--include-notifications", "--include-booking", "--dry-run", "--output-dir", "/out"]
                if include:
                    command.append("--include-document-generation")
                result = subprocess.run(command, capture_output=True, text=True, check=False)
                self.assertEqual(result.returncode, 0, result.stderr)
                for product in ("booking", "notifications"):
                    self.assertIn(f"--{product}-wheel", result.stdout)
                    self.assertIn(f"{product}-client.linux-x64-gnu.node", result.stdout)
                for legacy in ("messaging", "scheduling", "render"):
                    self.assertNotIn(f"--{legacy}-wheel", result.stdout)
                for token in ("--include-document-generation", "--document-generation-wheel",
                              "registry_document_generation_client_native-", "document-generation-client.linux-x64-gnu.node"):
                    self.assertEqual(token in result.stdout, include, token)

    def test_wrong_generation_flags_are_refused_before_staging(self):
        for version, option, suggestion in (
            ("0.62.0", "booking", "scheduling"),
            ("0.63.0", "messaging", "notifications"),
            ("0.63.0", "render", "document-generation"),
        ):
            with self.subTest(version=version, option=option):
                result = subprocess.run([
                    sys.executable, str(SCRIPT), "--version", version,
                    "--artifacts", "node", "--dry-run", "--output-dir", "/out",
                    f"--include-{option}",
                ], capture_output=True, text=True, check=False)
                self.assertEqual(result.returncode, 2)
                self.assertIn(f"--include-{suggestion}", result.stderr)
                self.assertEqual(result.stdout, "")

    def test_default_roster_omits_held_document_generation_for_every_artifact_family(self) -> None:
        for artifacts in ("node", "python", "all"):
            with self.subTest(artifacts=artifacts):
                steps = self.module.plan(ROOT, "0.63.0", "darwin-arm64", artifacts, "maturin", Path("/work"), Path("/out"))
                self.assertTrue(steps)
                self.assertFalse(any("coordinator" in step.render() for step in steps))
                self.assertFalse(any("document-generation" in step.render() for step in steps))
                self.assertFalse(any("--include-render" in step.argv for step in steps))


    def test_documents_candidate_only_changes_node_assembly(self) -> None:
        args = (ROOT, "0.63.0", "darwin-arm64", "all", "maturin", Path("/work"), Path("/out"))
        default = self.module.plan(*args)
        self.assertFalse(any("documents-client" in step.render() or "--include-documents" in step.argv for step in default))
        candidate = self.module.plan(*args, include_documents=True)
        binding = next(step for step in candidate if "bind-optional-deps" in step.argv)
        self.assertIn("--include-documents", binding.argv)
        self.assertNotIn("--include-render", binding.argv)
        addon = "documents-client.darwin-arm64.node"
        self.assertTrue(any(step.argv[0] == "cp" and addon in step.render() for step in candidate))
        bundle = next(step for step in candidate if "--library-directory" in step.argv)
        self.assertIn(f"/work/node-root/npm/darwin-arm64/{addon}", bundle.argv)
        python = self.module.plan(*args[:3], "python", *args[4:])
        self.assertEqual(candidate[-len(python):], python)

    def test_the_checked_in_manifest_is_never_bound_in_place(self) -> None:
        facade_manifest = str(
            ROOT / "crates" / "registry-stack-client-node" / "package.json"
        )
        bind = [line for line in self.rendered if "bind-optional-deps" in line]
        self.assertEqual(1, len(bind))
        self.assertIn("/work/node-root/package.json", bind[0])
        self.assertNotIn(facade_manifest, bind[0])

    def test_the_root_package_is_packed_from_the_staged_copy(self) -> None:
        pack = [line for line in self.rendered if "npm pack" in line]
        self.assertEqual(2, len(pack))
        for line in pack:
            self.assertTrue(line.startswith("(cd /work/node-root && npm pack"), line)
            self.assertIn("--ignore-scripts", line)
            self.assertIn("--pack-destination /out", line)
        self.assertIn("./npm/darwin-arm64", pack[1])

    def test_the_staged_copy_is_recreated_on_every_run(self) -> None:
        removals = [
            index
            for index, line in enumerate(self.rendered)
            if "rm -rf /work/node-root)" in line
        ]
        self.assertEqual(1, len(removals), "the staged copy is not discarded")
        copies = [
            index
            for index, line in enumerate(self.rendered)
            if "cp -R" in line and "/work/node-root" in line
        ]
        self.assertTrue(copies, "nothing is copied into the staged copy")
        self.assertLess(removals[0], min(copies))

    def test_the_platform_package_receives_every_product_addon(self) -> None:
        for product in self.module.PRODUCTS:
            addon = (
                f"crates/registry-{product}-client-node/"
                f"{product}-client.darwin-arm64.node"
            )
            self.assertTrue(
                any(
                    addon in line and "/work/node-root/npm/darwin-arm64/" in line
                    for line in self.rendered
                ),
                f"{product} addon is not copied into the platform package",
            )

    def test_macos_platform_package_bundles_fips_dylibs_before_packing(self) -> None:
        bundle_index, bundle = next(
            (index, step)
            for index, step in enumerate(self.steps)
            if step.argv[0:2]
            == (
                "python3",
                str(ROOT / "release/scripts/bundle-client-macos-fips.py"),
            )
        )
        platform_directory = Path("/work/node-root/npm/darwin-arm64")
        self.assertIn(
            ("--library-directory", str(platform_directory)),
            tuple(pairwise(bundle.argv)),
        )
        self.assertIn(
            ("--library-root", str(ROOT / "target")),
            tuple(pairwise(bundle.argv)),
        )
        consumers = [
            Path(bundle.argv[index + 1])
            for index, argument in enumerate(bundle.argv)
            if argument == "--consumer"
        ]
        self.assertEqual(
            consumers,
            [
                platform_directory / f"{product}-client.darwin-arm64.node"
                for product in self.module.PRODUCTS
            ],
        )
        addon_copies = [
            index
            for index, step in enumerate(self.steps)
            if step.description.startswith("add the built ")
        ]
        pack_indices = [
            index
            for index, step in enumerate(self.steps)
            if step.argv[:2] == ("npm", "pack")
        ]
        self.assertLess(max(addon_copies), bundle_index)
        self.assertLess(bundle_index, min(pack_indices))

        manifest = json.loads(
            (
                ROOT
                / "crates/registry-stack-client-node/npm/darwin-arm64/package.json"
            ).read_text(encoding="utf-8")
        )
        self.assertIn("*.dylib", manifest["files"])

    def test_linux_packages_do_not_run_the_macos_bundler(self) -> None:
        steps = self.candidate_plan(
            ROOT,
            "9.9.9",
            "linux-x64-gnu",
            "all",
            "/maturin/maturin",
            Path("/work"),
            Path("/out"),
            "/maturin/python",
        )
        self.assertFalse(
            any(
                any(
                    argument.endswith("bundle-client-macos-fips.py")
                    for argument in step.argv
                )
                for step in steps
            )
        )
        assemble = next(
            step
            for step in steps
            if any(
                argument.endswith("assemble-registry-client-wheel.py")
                for argument in step.argv
            )
        )
        self.assertNotIn("--macos-library-root", assemble.argv)

    def test_the_product_wheels_are_rebuilt_from_an_empty_directory(self) -> None:
        removals = [
            index
            for index, line in enumerate(self.rendered)
            if "rm -rf /work/product-wheels)" in line
        ]
        self.assertEqual(1, len(removals), "the previous product wheels are kept")
        builds = [
            index
            for index, line in enumerate(self.rendered)
            if "maturin build" in line
        ]
        self.assertTrue(builds, "no product wheel is built")
        self.assertLess(removals[0], min(builds))

    def test_the_binding_wheels_are_built_before_the_public_wheel(self) -> None:
        builds = [
            index
            for index, line in enumerate(self.rendered)
            if "maturin build --release --locked" in line
        ]
        self.assertEqual(len(self.module.PRODUCTS), len(builds))
        assemble = next(
            index
            for index, line in enumerate(self.rendered)
            if "assemble-registry-client-wheel.py" in line
        )
        self.assertLess(max(builds), assemble)

    def test_the_public_wheel_reads_the_internal_breg_wheel_name(self) -> None:
        assemble = next(
            line
            for line in self.rendered
            if "assemble-registry-client-wheel.py" in line
        )
        self.assertIn(
            "--breg-wheel /work/product-wheels/"
            "registry_breg_client_native-9.9.9-cp311-abi3-macosx_11_0_arm64.whl",
            assemble,
        )
        for product in ("discovery", "evidence"):
            self.assertIn(
                f"--{product}-wheel /work/product-wheels/"
                f"registry_{product}_client-9.9.9-cp311-abi3-macosx_11_0_arm64.whl",
                assemble,
            )
        self.assertIn(
            "--casework-wheel /work/product-wheels/"
            "registry_casework_client_native-9.9.9-cp311-abi3-macosx_11_0_arm64.whl",
            assemble,
        )
        self.assertIn(
            "--notifications-wheel /work/product-wheels/"
            "registry_notifications_client_native-9.9.9-cp311-abi3-macosx_11_0_arm64.whl",
            assemble,
        )
        self.assertIn(
            "--booking-wheel /work/product-wheels/"
            "registry_booking_client_native-9.9.9-cp311-abi3-macosx_11_0_arm64.whl",
            assemble,
        )
        self.assertIn(f"--macos-library-root {ROOT / 'target'}", assemble)

    def test_ci_profile_only_changes_all_binding_build_profiles(self) -> None:
        for napi_platform in self.module.PLATFORMS:
            with self.subTest(platform=napi_platform):
                args = (
                    ROOT, "9.9.9", napi_platform, "all", "maturin",
                    Path("/work"), Path("/out"), "/maturin/python",
                )
                release = self.candidate_plan(*args)
                ci = self.candidate_plan(*args, python_profile="ci")
                self.assertEqual(len(release), len(ci))
                products = []
                for release_step, ci_step in zip(release, ci, strict=True):
                    if release_step.argv[:2] == ("maturin", "build"):
                        self.assertEqual(
                            ci_step.argv,
                            ("maturin", "build", "--profile", "ci", *release_step.argv[3:]),
                        )
                        self.assertEqual(ci_step.cwd, release_step.cwd)
                        products.append(ci_step.cwd.name)
                    elif release_step.argv[0].endswith("build-linux-python-client"):
                        profile_index = release_step.argv.index("--profile") + 1
                        self.assertEqual(release_step.argv[profile_index], "release")
                        expected = list(release_step.argv)
                        expected[profile_index] = "ci"
                        self.assertEqual(ci_step.argv, tuple(expected))
                        self.assertEqual(ci_step.cwd, release_step.cwd)
                        products.append(
                            release_step.argv[release_step.argv.index("--client") + 1]
                        )
                    else:
                        self.assertEqual(ci_step, release_step)
                expected_products = list(self.module.PRODUCTS)
                if napi_platform == "darwin-arm64":
                    expected_products = [
                        f"registry-{product}-client-py"
                        for product in self.module.PRODUCTS
                    ]
                self.assertEqual(products, expected_products)

    def test_source_integration_can_explicitly_include_unreleased_messaging(self) -> None:
        steps = self.candidate_plan(
            ROOT, "0.36.0", "linux-x64-gnu", "python", "maturin",
            Path("/work"), Path("/out"), zig_python="/maturin/python",
            python_profile="ci", include_messaging=True, include_scheduling=True,
        )
        self.assertEqual(len(self.module.PRODUCTS), sum(step.argv[0].endswith("build-linux-python-client") for step in steps))
        self.assertFalse(any("--coordinator-wheel" in step.argv for step in steps))
        self.assertIn("--include-messaging", steps[-1].argv)

    def test_source_integration_can_explicitly_include_unreleased_scheduling(self) -> None:
        steps = self.candidate_plan(
            ROOT, "0.39.0", "linux-x64-gnu", "python", "maturin",
            Path("/work"), Path("/out"), zig_python="/maturin/python",
            python_profile="ci", include_scheduling=True,
        )
        self.assertEqual(len(self.module.PRODUCTS), sum(step.argv[0].endswith("build-linux-python-client") for step in steps))
        self.assertFalse(any("--coordinator-wheel" in step.argv for step in steps))
        self.assertIn("--include-scheduling", steps[-1].argv)
        self.assertNotIn("--include-messaging", steps[-1].argv)

    def test_cli_ci_profile_is_explicit_and_rejects_unknown_profiles(self) -> None:
        command = [
            sys.executable, str(SCRIPT), "--output-dir", "/out",
            "--version", "0.42.0",
            "--napi-platform", "linux-x64-gnu", "--artifacts", "python", "--dry-run",
            "--include-casework", "--include-render", "--zig-python", "/maturin/python",
            "--maturin", "/maturin/maturin",
        ]
        result = subprocess.run(
            [*command, "--python-profile", "ci"], capture_output=True, text=True, check=True
        )
        self.assertEqual(result.stdout.count("build-linux-python-client"), len(self.module.PRODUCTS))
        self.assertEqual(result.stdout.count("--profile ci"), len(self.module.PRODUCTS))
        self.assertNotIn("--profile release", result.stdout)
        invalid = subprocess.run(
            [*command, "--python-profile", "dev"], capture_output=True, text=True,
            check=False,
        )
        self.assertEqual(invalid.returncode, 2)
        self.assertIn("invalid choice", invalid.stderr)

    def test_path_maturin_is_resolved_for_the_linux_helper(self) -> None:
        resolved = self.module.resolve_executable("python3")
        self.assertTrue(Path(resolved).is_absolute())
        self.assertEqual(Path(resolved), Path(sys.executable).resolve())
        with self.assertRaisesRegex(ValueError, "executable is not on PATH"):
            self.module.resolve_executable("definitely-not-a-registry-build-tool")

    def test_linux_wheels_use_the_canonical_zig_compiler_helper(self) -> None:
        steps = self.candidate_plan(
            ROOT,
            "9.9.9",
            "linux-x64-gnu",
            "python",
            "/maturin/maturin",
            Path("/work"),
            Path("/out"),
            "/maturin/python",
        )
        builds = [
            step
            for step in steps
            if step.argv[0].endswith("build-linux-python-client")
        ]
        self.assertEqual(len(builds), len(self.module.PRODUCTS))
        for product, step in zip(self.module.PRODUCTS, builds, strict=True):
            self.assertEqual(step.cwd, ROOT)
            self.assertIn(("--client", product), tuple(pairwise(step.argv)))
            self.assertIn("x86_64-unknown-linux-gnu", step.argv)
            self.assertIn("manylinux_2_17", step.argv)
            self.assertIn("/maturin/python", step.argv)
            self.assertNotIn("--zig", step.argv)

        with self.assertRaisesRegex(ValueError, "require --zig-python"):
            self.candidate_plan(
                ROOT,
                "9.9.9",
                "linux-x64-gnu",
                "python",
                "/maturin/maturin",
                Path("/work"),
                Path("/out"),
            )

    def test_each_platform_names_the_wheel_tag_its_release_matrix_builds(self) -> None:
        candidate = (
            ROOT / ".github" / "workflows" / "release-candidate.yml"
        ).read_text(encoding="utf-8")
        for entry in self.module.PLATFORMS.values():
            self.assertIn(f"registry_wheel_tag: {entry['wheel_tag']}", candidate)

    def test_the_artifact_selection_splits_the_two_halves(self) -> None:
        node_only = self.candidate_plan(
            ROOT, "9.9.9", "darwin-arm64", "node", "maturin", Path("/work"), Path("/out")
        )
        python_only = self.candidate_plan(
            ROOT,
            "9.9.9",
            "darwin-arm64",
            "python",
            "maturin",
            Path("/work"),
            Path("/out"),
        )
        self.assertFalse(any("maturin" in step.render() for step in node_only))
        self.assertFalse(any("npm pack" in step.render() for step in python_only))
        self.assertEqual(len(self.steps), len(node_only) + len(python_only))

    def test_the_dry_run_prints_the_recipe_and_touches_nothing(self) -> None:
        result = subprocess.run(
            [
                sys.executable,
                str(SCRIPT),
                "--output-dir",
                "/out",
                "--version",
                "0.42.0",
                "--napi-platform",
                "darwin-arm64",
                "--include-casework",
                "--include-render",
                "--dry-run",
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("npm pack --ignore-scripts", result.stdout)
        self.assertIn("assemble-registry-client-wheel.py", result.stdout)
        self.assertFalse(Path("/out").exists())

    def test_0_29_requires_explicit_casework_candidate_selection(self) -> None:
        args = (
            ROOT,
            "0.29.0",
            "darwin-arm64",
            "all",
            "maturin",
            Path("/work"),
            Path("/out"),
        )
        with self.assertRaisesRegex(ValueError, "explicit --include-casework"):
            self.candidate_plan(*args)

        with self.assertRaisesRegex(ValueError, "Messaging client"):
            self.candidate_plan(*args, include_casework=True)

    def test_pre_0_38_versions_require_their_release_tag(self) -> None:
        for version in ("0.30.0", "0.37.99"):
            with self.subTest(version=version), self.assertRaisesRegex(
                ValueError, "Messaging client"
            ):
                self.candidate_plan(
                    ROOT,
                    version,
                    "darwin-arm64",
                    "all",
                    "maturin",
                    Path("/work"),
                    Path("/out"),
                )

    def test_pre_0_40_versions_require_explicit_scheduling_selection(self) -> None:
        for version in ("0.38.0", "0.39.99"):
            with self.subTest(version=version), self.assertRaisesRegex(
                ValueError, "Scheduling client"
            ):
                self.candidate_plan(
                    ROOT,
                    version,
                    "darwin-arm64",
                    "all",
                    "maturin",
                    Path("/work"),
                    Path("/out"),
                )

    def test_an_unsupported_host_is_refused(self) -> None:
        self.assertNotIn(("Windows", "AMD64"), self.module.HOST_PLATFORMS)
        self.assertEqual(sorted(self.module.PLATFORMS), sorted(
            set(self.module.HOST_PLATFORMS.values())
        ))


if __name__ == "__main__":
    unittest.main()
