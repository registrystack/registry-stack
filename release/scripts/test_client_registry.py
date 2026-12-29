#!/usr/bin/env python3
from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import json
import shutil
import tarfile
import tempfile
import tomllib
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch


SCRIPT = Path(__file__).with_name("client_registry.py")


def load_module():
    spec = importlib.util.spec_from_file_location("client_registry", SCRIPT)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {SCRIPT}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def write_npm_package(
    path: Path,
    *,
    name: str,
    version: str,
    binary: str | tuple[str, ...] | None = None,
    optional_dependencies: dict[str, str] | None = None,
    facade_namespaces: tuple[str, ...] = (),
    exports: dict[str, str] | None = None,
) -> None:
    metadata: dict[str, object] = {"name": name, "version": version}
    if optional_dependencies is not None:
        metadata["optionalDependencies"] = optional_dependencies
    if exports is not None:
        metadata["exports"] = exports
    entries = {
        "package/package.json": json.dumps(metadata).encode(),
        "package/LICENSE": b"license\n",
    }
    if isinstance(binary, str):
        entries[f"package/{binary}"] = b"native\n"
    elif binary is not None:
        for item in binary:
            entries[f"package/{item}"] = b"native\n"
    for namespace in facade_namespaces:
        entries[f"package/{namespace}/client.js"] = b"module.exports = {};\n"
        entries[f"package/{namespace}/client.d.ts"] = b"export {};\n"
        entries[f"package/{namespace}/index.js"] = b"module.exports = {}\n"
        entries[f"package/{namespace}/index.d.ts"] = b"export {};\n"
    with tarfile.open(path, mode="w:gz") as archive:
        for member_name, payload in entries.items():
            info = tarfile.TarInfo(member_name)
            info.size = len(payload)
            archive.addfile(info, io.BytesIO(payload))


def write_wheel(
    path: Path,
    *,
    project: str = "registry-relay-client",
    namespaces: tuple[str, ...] = (),
    version: str = "1.2.3",
) -> None:
    with zipfile.ZipFile(path, mode="w") as archive:
        archive.writestr(
            f"registry_relay_client-{version}.dist-info/METADATA",
            f"Name: {project}\nVersion: {version}\n",
        )
        for namespace in namespaces:
            archive.writestr(f"registry_client/{namespace}/__init__.py", "")


class ClientRegistryTest(unittest.TestCase):
    def setUp(self) -> None:
        self.module = load_module()
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.directory = Path(self.temporary_directory.name)
        self.version = "0.38.0"
        self.client = "relay"
        self._write_distribution(self.client)

    def _write_distribution(
        self,
        client: str,
        *,
        include_casework: bool = False,
        include_messaging: bool = False,
        include_scheduling: bool = False,
        include_documents: bool = False,
    ) -> None:
        definition = self.module.client_definition(client, self.version)
        optional = {
            f"{definition.npm_root_package}-{platform}": self.version
            for platform, _binary in self.module.npm_platforms(
                client,
                self.version,
                include_casework=include_casework,
                include_messaging=include_messaging,
                include_scheduling=include_scheduling,
                include_documents=include_documents,
            )
        }
        for path, (platform, binary) in zip(
            self.module.npm_tarballs(self.directory, self.version, client)[:-1],
            self.module.npm_platforms(
                client,
                self.version,
                include_casework=include_casework,
                include_messaging=include_messaging,
                include_scheduling=include_scheduling,
                include_documents=include_documents,
            ),
            strict=True,
        ):
            write_npm_package(
                path,
                name=f"{definition.npm_root_package}-{platform}",
                version=self.version,
                binary=binary,
            )
        write_npm_package(
            self.module.npm_tarballs(self.directory, self.version, client)[-1],
            name=definition.npm_root_package,
            version=self.version,
            optional_dependencies=optional,
            facade_namespaces=(
                self.module.stack_node_namespaces(
                    self.version,
                    include_documents=include_documents,
                    include_casework=include_casework,
                    include_messaging=include_messaging,
                    include_scheduling=include_scheduling,
                )
                if client == "stack"
                else ()
            ),
        )
        for path in self.module.wheel_paths(self.directory, self.version, client):
            write_wheel(
                path,
                project=definition.pypi_project,
                namespaces=(
                    self.module.stack_python_namespaces(
                        self.version,
                        include_casework=include_casework,
                        include_messaging=include_messaging,
                        include_scheduling=include_scheduling,
                    )
                    if client == "stack"
                    else ()
                ),
                version=self.version,
            )

    def tearDown(self) -> None:
        self.temporary_directory.cleanup()

    def test_validates_closed_publishable_distribution(self) -> None:
        self.module.validate_distribution(self.directory, self.version, self.client)

    def test_validates_both_clients_independently(self) -> None:
        self._write_distribution("evidence")
        self._write_distribution("discovery")
        self.module.validate_distribution(self.directory, self.version, "discovery")
        self.module.validate_distribution(self.directory, self.version, "evidence")
        self.module.validate_distribution(self.directory, self.version, "relay")

    def test_validates_the_unified_distribution_with_all_native_bindings(self) -> None:
        self.version = "0.42.0"
        self._write_distribution("stack")
        self.module.validate_distribution(self.directory, self.version, "stack")
        platform = self.module.npm_tarballs(
            self.directory, self.version, "stack"
        )[0]
        _metadata, names = self.module.npm_package_metadata(platform)
        self.assertEqual(
            sorted(name for name in names if name.endswith(".node")),
            [
                "package/breg-client.darwin-arm64.node",
                "package/casework-client.darwin-arm64.node",
                "package/discovery-client.darwin-arm64.node",
                "package/evidence-client.darwin-arm64.node",
                "package/messaging-client.darwin-arm64.node",
                "package/scheduling-client.darwin-arm64.node",
            ],
        )

    def test_current_release_refuses_standalone_relay_packages(self) -> None:
        self.version = "0.39.0"
        with self.assertRaisesRegex(
            self.module.ClientRegistryError, "Relay client packages are retired"
        ):
            self.module.validate_distribution(self.directory, self.version, "relay")

    def test_published_0_29_validation_keeps_the_historical_roster(self) -> None:
        self.version = "0.29.0"
        self._write_distribution("stack")
        self.module.validate_distribution(self.directory, self.version, "stack")
        platform = self.module.npm_tarballs(
            self.directory, self.version, "stack"
        )[0]
        _metadata, names = self.module.npm_package_metadata(platform)
        native = sorted(name for name in names if name.endswith(".node"))
        self.assertNotIn("package/casework-client.darwin-arm64.node", native)
        wheel = self.module.wheel_paths(self.directory, self.version, "stack")[0]
        with zipfile.ZipFile(wheel) as archive:
            self.assertFalse(
                any(name.startswith("registry_client/casework/") for name in archive.namelist())
            )

    def test_current_and_historical_native_rosters_use_their_own_spellings(self):
        for version, send, reserve, document in (
            ("0.62.0", "messaging", "scheduling", "render"),
            ("0.63.0", "notifications", "booking", "document-generation"),
        ):
            with self.subTest(version=version):
                for reader, namespace in (
                    (self.module.stack_node_namespaces, "documentGeneration"),
                    (self.module.stack_python_namespaces, "document_generation"),
                ):
                    names = set(reader(version))
                    self.assertLessEqual({send, reserve}, names)
                    self.assertEqual(names & {"render", "documentGeneration", "document_generation"}, set())
                    self.assertEqual(set(reader(version, include_render=True)) - names,
                                     {"render" if document == "render" else namespace})
                self.assertIn(f"{document}-client", self.module.native_binary_stems(
                    "stack", version, include_render=True))

    def test_node_facade_staging_tracks_the_selected_product_roster(self) -> None:
        source = SCRIPT.parents[2] / "crates/registry-stack-client-node"
        for include_render in (False, True):
            with self.subTest(include_render=include_render):
                staged = self.directory / f"staged-{include_render}"
                shutil.copytree(source, staged, ignore=shutil.ignore_patterns("node_modules", "*.node"))
                package_json = staged / "package.json"
                version = json.loads(package_json.read_text())["version"]
                self.module.bind_optional_dependencies(package_json, version, "stack", include_render=include_render)
                before = {path.relative_to(staged): path.read_bytes() for path in staged.rglob("*") if path.is_file()}
                self.module.bind_optional_dependencies(package_json, version, "stack", include_render=include_render)
                self.assertEqual(before, {path.relative_to(staged): path.read_bytes() for path in staged.rglob("*") if path.is_file()})
                manifest = json.loads(package_json.read_text())
                self.assertEqual("document-generation" in manifest["files"], include_render)
                self.assertEqual("./document-generation" in manifest["exports"], include_render)
                self.assertEqual("exports.documentGeneration" in (staged / "index.js").read_text(), include_render)
                self.assertEqual("documentGeneration" in (staged / "index.d.ts").read_text(), include_render)
                loader = next(line for line in (staged / "native.js").read_text().splitlines()
                              if line.startswith("const PRODUCTS = "))
                self.assertEqual("document-generation" in loader, include_render)
                for platform in self.module.NPM_PLATFORM_NAMES:
                    index = (staged / "npm" / platform / "index.js").read_text()
                    self.assertEqual("documentGeneration:" in index, include_render)
                    self.assertEqual("document-generation-client." in index, include_render)
                    files = json.loads((staged / "npm" / platform / "package.json").read_text())["files"]
                    self.assertNotIn("*.node", files)
                    self.assertEqual(f"document-generation-client.{platform}.node" in files, include_render)
        self.assertIn("exports.documentGeneration", (source / "index.js").read_text())

    def test_default_node_archive_rejects_a_leaked_document_generation_export(self) -> None:
        self.version = "0.63.0"
        self._write_distribution("stack")
        root = self.module.npm_tarballs(self.directory, self.version, "stack")[-1]
        write_npm_package(
            root, name="@registrystack/client-node", version=self.version,
            optional_dependencies=self.module.expected_optional_dependencies("stack", self.version),
            facade_namespaces=self.module.stack_node_namespaces(self.version),
            exports={"./document-generation": "./document-generation/client.js"},
        )
        with self.assertRaisesRegex(self.module.ClientRegistryError, "document-generation"):
            self.module.validate_npm_packages(self.directory, self.version, "stack")

    def test_documents_is_a_node_only_candidate_until_its_own_release(self) -> None:
        self.version = "0.61.0"
        for version in ("0.57.0", self.version, "9.9.9"):
            self.assertNotIn("documents-client", self.module.native_binary_stems("stack", version))
        self._write_distribution("stack", include_documents=True)
        for platform, binaries in self.module.npm_platforms(
            "stack", self.version, include_documents=True
        ):
            self.assertIn(f"documents-client.{platform}.node", binaries)
        with contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(self.module.main([
                "validate-dist", "--directory", str(self.directory), "--version", self.version,
                "--client", "stack", "--include-documents",
            ]), 0)
        self.assertEqual(output.getvalue(), "validated\n")
        with self.assertRaisesRegex(self.module.ClientRegistryError, "wrong native payload"):
            self.module.validate_distribution(self.directory, self.version, "stack")
        with patch.object(self.module.release_roster, "DOCUMENTS_NODE_CLIENT_FIRST_RELEASE", (0, 62, 0)):
            self.assertNotIn("documents", self.module.stack_node_namespaces("0.61.99"))
            self.assertIn("documents", self.module.stack_node_namespaces("0.62.0"))
            self.assertNotIn("documents", self.module.stack_python_namespaces("0.62.0"))

    def test_documents_facade_must_match_the_selected_native_bindings(self) -> None:
        self.version = "0.61.0"
        root = self.module.npm_tarballs(self.directory, self.version, "stack")[-1]
        for include, error in (
            (True, "incomplete documents facade"),
            (False, "unexpectedly exposes the documents facade"),
        ):
            with self.subTest(include=include):
                self._write_distribution("stack", include_documents=include)
                write_npm_package(
                    root,
                    name="@registrystack/client-node",
                    version=self.version,
                    optional_dependencies=self.module.expected_optional_dependencies("stack", self.version),
                    facade_namespaces=self.module.stack_node_namespaces(
                        self.version, include_documents=not include
                    ),
                )
                with self.assertRaisesRegex(self.module.ClientRegistryError, error):
                    self.module.validate_npm_packages(
                        self.directory, self.version, "stack", include_documents=include
                    )

    def test_documents_facade_is_excluded_from_default_staging(self) -> None:
        source = SCRIPT.parents[2] / "crates/registry-stack-client-node"
        for include in (False, True):
            with self.subTest(include=include):
                staged = self.directory / f"documents-{include}"
                shutil.copytree(source, staged, ignore=shutil.ignore_patterns("node_modules", "*.node"))
                package_json = staged / "package.json"
                version = json.loads(package_json.read_text())["version"]
                flags = ["--include-documents"] if include else []
                with contextlib.redirect_stdout(io.StringIO()) as output:
                    self.assertEqual(self.module.main([
                        "bind-optional-deps", "--package-json", str(package_json),
                        "--version", version, "--client", "stack", *flags,
                    ]), 0)
                self.assertEqual(output.getvalue(), "bound\n")
                manifest = json.loads(package_json.read_text())
                self.assertEqual("documents" in manifest["files"], include)
                self.assertEqual("./documents" in manifest["exports"], include)
                self.assertEqual("exports.documents" in (staged / "index.js").read_text(), include)
                self.assertEqual("documents" in (staged / "index.d.ts").read_text(), include)
                for platform in self.module.NPM_PLATFORM_NAMES:
                    directory = staged / "npm" / platform
                    self.assertEqual("documents:" in (directory / "index.js").read_text(), include)
                    files = json.loads((directory / "package.json").read_text())["files"]
                    self.assertEqual(f"documents-client.{platform}.node" in files, include)

    def test_documents_namespace_is_never_part_of_python_wheels(self) -> None:
        version = "0.61.0"
        namespaces = self.module.stack_python_namespaces(version) + ("documents",)
        for path in self.module.wheel_paths(self.directory, version, "stack"):
            write_wheel(path, project="registry-stack-client", version=version, namespaces=namespaces)
        with self.assertRaisesRegex(self.module.ClientRegistryError, "unexpectedly contains the documents namespace"):
            self.module.validate_wheels(self.directory, version, "stack")

    def test_explicit_render_candidate_is_refused_by_publication_wheel_validation(self) -> None:
        version = "0.44.0"
        namespaces = self.module.stack_python_namespaces(version, include_render=True)
        for path in self.module.wheel_paths(self.directory, version, "stack"):
            write_wheel(path, project="registry-stack-client", version=version, namespaces=namespaces)
        self.module.validate_wheels(self.directory, version, "stack", include_render=True)
        with self.assertRaisesRegex(self.module.ClientRegistryError, "unexpectedly contains the render namespace"):
            self.module.validate_wheels(self.directory, version, "stack")

    def test_coordinator_namespace_is_historical_only(self) -> None:
        for reader in (self.module.stack_node_namespaces, self.module.stack_python_namespaces):
            self.assertIn("coordinator", reader("0.62.0"))
            self.assertEqual(set(reader("0.63.0")), {
                "breg", "casework", "discovery", "evidence", "notifications", "booking",
            })
            with self.assertRaisesRegex(self.module.ClientRegistryError, "retired"):
                reader("0.63.0", include_coordinator=True)

    def test_public_package_readers_reject_coordinator_on_the_wrong_side_of_retirement(self) -> None:
        for version in ("0.62.0", "0.63.0"):
            with self.subTest(version=version):
                self.version = version
                # Change only Coordinator, keeping all three product names in
                # the original release vocabulary on either side of v0.63.
                wrong = set(self.module.stack_node_namespaces(version)) ^ {"coordinator"}
                self._write_distribution("stack")
                self.module.validate_distribution(self.directory, version, "stack")
                write_npm_package(
                    self.module.npm_tarballs(self.directory, version, "stack")[-1],
                    name=self.module.client_definition("stack", version).npm_root_package,
                    version=version,
                    optional_dependencies=self.module.expected_optional_dependencies("stack", version),
                    facade_namespaces=tuple(sorted(wrong)),
                )
                with self.assertRaisesRegex(self.module.ClientRegistryError, "coordinator"):
                    self.module.validate_npm_packages(self.directory, version, "stack")
                write_wheel(
                    self.module.wheel_paths(self.directory, version, "stack")[0],
                    project="registry-stack-client", version=version,
                    namespaces=tuple(sorted(wrong)),
                )
                with self.assertRaisesRegex(self.module.ClientRegistryError, "coordinator"):
                    self.module.validate_wheels(self.directory, version, "stack")

    def test_early_coordinator_candidate_is_refused_by_historical_wheel_validation(self) -> None:
        version = "0.43.0"
        namespaces = self.module.stack_python_namespaces(version, include_coordinator=True)
        for path in self.module.wheel_paths(self.directory, version, "stack"):
            write_wheel(path, project="registry-stack-client", version=version, namespaces=namespaces)
        self.module.validate_wheels(self.directory, version, "stack", include_coordinator=True)
        with self.assertRaisesRegex(self.module.ClientRegistryError, "unexpectedly contains the coordinator namespace"):
            self.module.validate_wheels(self.directory, version, "stack")

    def test_messaging_joins_the_unified_clients_at_v0_38(self) -> None:
        self.assertNotIn(
            "messaging-client",
            self.module.native_binary_stems("stack", "0.37.99"),
        )
        self.assertNotIn(
            "messaging", self.module.stack_python_namespaces("0.37.99")
        )
        self.assertIn(
            "messaging-client",
            self.module.native_binary_stems("stack", "0.38.0"),
        )
        self.assertIn("messaging", self.module.stack_python_namespaces("0.38.0"))

    def test_local_messaging_integration_does_not_change_historical_validation(self) -> None:
        self.version = "0.36.0"
        self._write_distribution("stack", include_messaging=True)
        self.module.validate_distribution(
            self.directory, self.version, "stack", include_messaging=True,
        )
        with self.assertRaises(self.module.ClientRegistryError):
            self.module.validate_distribution(self.directory, self.version, "stack")
        with self.assertRaisesRegex(
            self.module.ClientRegistryError, "unexpectedly contains the messaging namespace"
        ):
            self.module.validate_wheels(self.directory, self.version, "stack")

    def test_scheduling_joins_the_unified_clients_at_v0_40(self) -> None:
        self.assertNotIn(
            "scheduling-client",
            self.module.native_binary_stems("stack", "0.39.99"),
        )
        self.assertNotIn(
            "scheduling", self.module.stack_python_namespaces("0.39.99")
        )
        self.assertIn(
            "scheduling-client",
            self.module.native_binary_stems("stack", "0.40.0"),
        )
        self.assertIn("scheduling", self.module.stack_python_namespaces("0.40.0"))

    def test_local_scheduling_integration_does_not_change_historical_validation(self) -> None:
        self.version = "0.39.0"
        self._write_distribution("stack", include_scheduling=True)
        self.module.validate_distribution(
            self.directory, self.version, "stack", include_scheduling=True,
        )
        with self.assertRaises(self.module.ClientRegistryError):
            self.module.validate_distribution(self.directory, self.version, "stack")
        with self.assertRaisesRegex(
            self.module.ClientRegistryError, "unexpectedly contains the scheduling namespace"
        ):
            self.module.validate_wheels(self.directory, self.version, "stack")
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = self.module.main(
                [
                    "validate-dist",
                    "--directory",
                    str(self.directory),
                    "--version",
                    self.version,
                    "--client",
                    "stack",
                    "--include-scheduling",
                ]
            )
        self.assertEqual(exit_code, 0)
        self.assertEqual(stdout.getvalue(), "validated\n")

    def test_v0_39_rejects_a_root_package_that_exposes_scheduling(self) -> None:
        self.version = "0.39.0"
        self._write_distribution("stack")
        definition = self.module.client_definition("stack", self.version)
        root = self.module.npm_tarballs(self.directory, self.version, "stack")[-1]
        write_npm_package(
            root,
            name=definition.npm_root_package,
            version=self.version,
            optional_dependencies=self.module.expected_optional_dependencies(
                "stack", self.version
            ),
            facade_namespaces=self.module.stack_python_namespaces(self.version)
            + ("scheduling",),
        )
        with self.assertRaisesRegex(
            self.module.ClientRegistryError,
            "unexpectedly exposes the scheduling facade",
        ):
            self.module.validate_npm_packages(
                self.directory, self.version, "stack"
            )

    def test_explicit_0_29_candidate_validation_includes_casework(self) -> None:
        self.version = "0.29.0"
        self._write_distribution("stack", include_casework=True)
        self.module.validate_distribution(
            self.directory,
            self.version,
            "stack",
            include_casework=True,
        )
        platform = self.module.npm_tarballs(
            self.directory, self.version, "stack"
        )[0]
        _metadata, names = self.module.npm_package_metadata(platform)
        self.assertIn("package/casework-client.darwin-arm64.node", names)
        with self.assertRaisesRegex(
            self.module.ClientRegistryError,
            "wrong native payload",
        ):
            self.module.validate_npm_packages(
                self.directory, self.version, "stack"
            )
        with self.assertRaisesRegex(
            self.module.ClientRegistryError,
            "unexpectedly contains the casework namespace",
        ):
            self.module.validate_wheels(self.directory, self.version, "stack")
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = self.module.main(
                [
                    "validate-dist",
                    "--directory",
                    str(self.directory),
                    "--version",
                    self.version,
                    "--client",
                    "stack",
                    "--include-casework",
                ]
            )
        self.assertEqual(exit_code, 0)
        self.assertEqual(stdout.getvalue(), "validated\n")

    def test_0_29_rejects_a_root_package_that_exposes_casework(self) -> None:
        self.version = "0.29.0"
        self._write_distribution("stack")
        definition = self.module.client_definition("stack", self.version)
        root = self.module.npm_tarballs(
            self.directory, self.version, "stack"
        )[-1]
        write_npm_package(
            root,
            name=definition.npm_root_package,
            version=self.version,
            optional_dependencies=self.module.expected_optional_dependencies(
                "stack", self.version
            ),
            facade_namespaces=("casework",),
        )
        with self.assertRaisesRegex(
            self.module.ClientRegistryError,
            "unexpectedly exposes the casework facade",
        ):
            self.module.validate_npm_packages(
                self.directory, self.version, "stack"
            )

    def test_selected_casework_requires_its_root_facade(self) -> None:
        self.version = "0.30.0"
        self._write_distribution("stack")
        definition = self.module.client_definition("stack", self.version)
        root = self.module.npm_tarballs(
            self.directory, self.version, "stack"
        )[-1]
        write_npm_package(
            root,
            name=definition.npm_root_package,
            version=self.version,
            optional_dependencies=self.module.expected_optional_dependencies(
                "stack", self.version
            ),
        )
        with self.assertRaisesRegex(
            self.module.ClientRegistryError,
            "incomplete casework facade",
        ):
            self.module.validate_npm_packages(
                self.directory, self.version, "stack"
            )

    def test_selected_messaging_requires_its_root_facade(self) -> None:
        self.version = "0.38.0"
        self._write_distribution("stack")
        definition = self.module.client_definition("stack", self.version)
        root = self.module.npm_tarballs(self.directory, self.version, "stack")[-1]
        write_npm_package(
            root,
            name=definition.npm_root_package,
            version=self.version,
            optional_dependencies=self.module.expected_optional_dependencies(
                "stack", self.version
            ),
            facade_namespaces=tuple(
                namespace
                for namespace in self.module.stack_python_namespaces(self.version)
                if namespace != "messaging"
            ),
        )
        with self.assertRaisesRegex(
            self.module.ClientRegistryError,
            "incomplete messaging facade",
        ):
            self.module.validate_npm_packages(
                self.directory, self.version, "stack"
            )

    def test_selected_scheduling_requires_its_root_facade(self) -> None:
        self.version = "0.40.0"
        self._write_distribution("stack")
        definition = self.module.client_definition("stack", self.version)
        root = self.module.npm_tarballs(self.directory, self.version, "stack")[-1]
        write_npm_package(
            root,
            name=definition.npm_root_package,
            version=self.version,
            optional_dependencies=self.module.expected_optional_dependencies(
                "stack", self.version
            ),
            facade_namespaces=tuple(
                namespace
                for namespace in self.module.stack_python_namespaces(self.version)
                if namespace != "scheduling"
            ),
        )
        with self.assertRaisesRegex(
            self.module.ClientRegistryError,
            "incomplete scheduling facade",
        ):
            self.module.validate_npm_packages(
                self.directory, self.version, "stack"
            )

    def test_rejects_a_unified_wheel_without_casework(self) -> None:
        self._write_distribution("stack")
        wheel = self.module.wheel_paths(self.directory, self.version, "stack")[0]
        write_wheel(
            wheel,
            project="registry-stack-client",
            namespaces=tuple(
                value
                for value in self.module.stack_python_namespaces(self.version)
                if value != "casework"
            ),
        )
        with self.assertRaisesRegex(
            self.module.ClientRegistryError,
            "has no casework namespace",
        ):
            self.module.validate_wheels(self.directory, self.version, "stack")

    def test_rejects_a_v0_38_unified_wheel_without_messaging(self) -> None:
        self.version = "0.38.0"
        self._write_distribution("stack")
        wheel = self.module.wheel_paths(self.directory, self.version, "stack")[0]
        write_wheel(
            wheel,
            project="registry-stack-client",
            namespaces=tuple(
                value
                for value in self.module.stack_python_namespaces(self.version)
                if value != "messaging"
            ),
            version=self.version,
        )
        with self.assertRaisesRegex(
            self.module.ClientRegistryError,
            "has no messaging namespace",
        ):
            self.module.validate_wheels(self.directory, self.version, "stack")

    def test_rejects_a_v0_40_unified_wheel_without_scheduling(self) -> None:
        self.version = "0.40.0"
        self._write_distribution("stack")
        wheel = self.module.wheel_paths(self.directory, self.version, "stack")[0]
        write_wheel(
            wheel,
            project="registry-stack-client",
            namespaces=tuple(
                value
                for value in self.module.stack_python_namespaces(self.version)
                if value != "scheduling"
            ),
            version=self.version,
        )
        with self.assertRaisesRegex(
            self.module.ClientRegistryError,
            "has no scheduling namespace",
        ):
            self.module.validate_wheels(self.directory, self.version, "stack")

    def test_public_linux_wheels_use_manylinux_tags(self) -> None:
        names = {
            path.name
            for path in self.module.wheel_paths(
                self.directory, self.version, self.client
            )
        }
        self.assertIn(
            "registry_relay_client-0.38.0-cp310-abi3-manylinux_2_17_x86_64.manylinux2014_x86_64.whl",
            names,
        )
        self.assertIn(
            "registry_relay_client-0.38.0-cp310-abi3-manylinux_2_17_aarch64.manylinux2014_aarch64.whl",
            names,
        )
        self.assertFalse(any("abi3-linux_" in name for name in names))

    def test_wheels_use_the_311_stable_abi_from_v0_41_0(self) -> None:
        for version, expected in (("0.40.0", "cp310-abi3"), ("0.41.0", "cp311-abi3")):
            with self.subTest(version=version):
                self.assertEqual(
                    [
                        f"registry_stack_client-{version}-{expected}-{platform}.whl"
                        for platform in self.module.WHEEL_PLATFORMS
                    ],
                    [
                        path.name
                        for path in self.module.wheel_paths(
                            self.directory, version, "stack"
                        )
                    ],
                )

    def test_rejects_root_package_with_a_native_binary(self) -> None:
        definition = self.module.client_definition(self.client)
        root = self.module.npm_tarballs(
            self.directory, self.version, self.client
        )[-1]
        write_npm_package(
            root,
            name=definition.npm_root_package,
            version=self.version,
            binary="relay-client.linux-x64-gnu.node",
            optional_dependencies={
                f"{definition.npm_root_package}-{platform}": self.version
                for platform, _binary in self.module.npm_platforms(
                    self.client, self.version
                )
            },
        )
        with self.assertRaisesRegex(
            self.module.ClientRegistryError,
            "must not contain a native binary",
        ):
            self.module.validate_npm_packages(
                self.directory, self.version, self.client
            )

    def test_rejects_wheel_metadata_for_another_project(self) -> None:
        wheel = self.module.wheel_paths(
            self.directory, self.version, self.client
        )[0]
        write_wheel(wheel, project="another-project")
        with self.assertRaisesRegex(
            self.module.ClientRegistryError,
            "wrong name or version",
        ):
            self.module.validate_wheels(self.directory, self.version, self.client)

    def test_npm_retry_accepts_only_exact_integrity(self) -> None:
        tarball = self.module.npm_tarballs(
            self.directory, self.version, self.client
        )[0]
        package, _names = self.module.npm_package_metadata(tarball)
        metadata = {
            "name": package["name"],
            "version": self.version,
            "dist": {"integrity": self.module.npm_integrity(tarball)},
        }
        self.assertEqual(
            "present", self.module.npm_registry_state(tarball, metadata)
        )
        metadata["dist"]["integrity"] = "sha512-different"
        with self.assertRaisesRegex(
            self.module.ClientRegistryError,
            "immutable",
        ):
            self.module.npm_registry_state(tarball, metadata)

    def test_pypi_retry_accepts_exact_partial_then_complete_state(self) -> None:
        definition = self.module.client_definition(self.client)
        wheels = self.module.wheel_paths(self.directory, self.version, self.client)
        entries = [
            {
                "filename": path.name,
                "digests": {"sha256": hashlib.sha256(path.read_bytes()).hexdigest()},
            }
            for path in wheels
        ]
        metadata = {
            "info": {
                "name": definition.pypi_project,
                "version": self.version,
            },
            "urls": entries[:1],
        }
        self.assertEqual(
            "partial",
            self.module.pypi_registry_state(
                wheels, self.version, metadata, self.client
            ),
        )
        metadata["urls"] = entries
        self.assertEqual(
            "present",
            self.module.pypi_registry_state(
                wheels, self.version, metadata, self.client
            ),
        )

    def test_pypi_retry_rejects_an_unexpected_or_changed_file(self) -> None:
        definition = self.module.client_definition(self.client)
        wheels = self.module.wheel_paths(self.directory, self.version, self.client)
        metadata = {
            "info": {
                "name": definition.pypi_project,
                "version": self.version,
            },
            "urls": [
                {
                    "filename": wheels[0].name,
                    "digests": {"sha256": "0" * 64},
                }
            ],
        }
        with self.assertRaisesRegex(
            self.module.ClientRegistryError,
            "immutable",
        ):
            self.module.pypi_registry_state(
                wheels, self.version, metadata, self.client
            )


class WebPackageTest(unittest.TestCase):
    def test_web_archive_has_exact_identity_and_excludes_source_fixtures(self) -> None:
        registry = load_module()
        version = "0.49.0"
        metadata = {
            "name": registry.WEB_NPM_NAME, "version": version, "license": "Apache-2.0",
            "types": "./dist/browser.d.ts", "bin": {"registry-generate": "./registry-generate.js"},
        }
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            path = directory / registry.web_npm_tarball(version)

            def write_archive(extra: str, *, omit: str | None = None) -> None:
                files = {
                    "package/package.json": json.dumps(metadata).encode(),
                    "package/LICENSE": b"", "package/README.md": b"",
                    "package/dist/browser.js": b"", "package/dist/browser.d.ts": b"",
                    "package/registry-generate.js": b"", "package/dist/generate-project.js": b"",
                    "package/dist/generate.js": b"", "package/dist/generate-service.js": b"",
                    extra: b"",
                }
                with tarfile.open(path, "w:gz") as archive:
                    for name, payload in files.items():
                        if name == omit:
                            continue
                        member = tarfile.TarInfo(name)
                        member.size = len(payload)
                        archive.addfile(member, io.BytesIO(payload))

            write_archive("package/dist/core.js")
            self.assertEqual(path, registry.validate_web_npm(directory, version))
            with self.assertRaisesRegex(registry.ClientRegistryError, "outside the release roster"):
                registry.validate_web_npm(directory, "0.48.0")
            write_archive("package/tests/fixtures/project.json")
            with self.assertRaisesRegex(registry.ClientRegistryError, "invalid web client payload"):
                registry.validate_web_npm(directory, version)
            for missing in ("package/registry-generate.js", "package/dist/generate-project.js"):
                with self.subTest(missing=missing):
                    write_archive("package/dist/core.js", omit=missing)
                    with self.assertRaisesRegex(registry.ClientRegistryError, "invalid web client payload"):
                        registry.validate_web_npm(directory, version)
            metadata["bin"] = {"registry-generate": "./dist/generate-project.js"}
            write_archive("package/dist/core.js")
            with self.assertRaisesRegex(registry.ClientRegistryError, "invalid web client metadata"):
                registry.validate_web_npm(directory, version)
            metadata["bin"] = {"registry-generate": "./registry-generate.js"}
            metadata["version"] = "0.48.0"
            write_archive("package/dist/core.js")
            with self.assertRaisesRegex(registry.ClientRegistryError, "invalid web client metadata"):
                registry.validate_web_npm(directory, version)

    def test_preview_source_directory_matches_the_release_roster(self) -> None:
        registry = load_module()
        root = SCRIPT.parents[2]
        version = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))[
            "workspace"]["package"]["version"]
        registry.check_web_npm_preview_directory(root / "clients/typescript/preview", version)

    def test_preview_source_directory_refuses_an_unlisted_or_missing_helper(self) -> None:
        registry = load_module()
        version = "0.61.0"
        with tempfile.TemporaryDirectory() as temporary:
            preview = Path(temporary)
            for name in registry.web_npm_preview_files(version):
                (preview / name).write_text("", encoding="utf-8")
            (preview / "README.md").write_text("", encoding="utf-8")
            (preview / "tests").mkdir()
            registry.check_web_npm_preview_directory(preview, version)
            (preview / "extra-helper.mjs").write_text("", encoding="utf-8")
            with self.assertRaisesRegex(
                registry.ClientRegistryError, r"not in the roster: extra-helper\.mjs;.*not on disk: none"
            ):
                registry.check_web_npm_preview_directory(preview, version)
            (preview / "extra-helper.mjs").unlink()
            (preview / "migrations.mjs").unlink()
            with self.assertRaisesRegex(
                registry.ClientRegistryError, r"not in the roster: none;.*not on disk: migrations\.mjs"
            ):
                registry.check_web_npm_preview_directory(preview, version)

    def test_preview_release_requires_only_the_shipped_helper_files(self) -> None:
        registry = load_module()
        metadata = {
            "name": registry.WEB_NPM_NAME, "license": "Apache-2.0",
            "types": "./dist/browser.d.ts",
            "bin": {"registry-generate": "./registry-generate.js", "registry-preview": "./preview/cli.mjs"},
        }
        base = {
            "package/LICENSE", "package/README.md", "package/package.json",
            "package/dist/browser.js", "package/dist/browser.d.ts",
            "package/registry-generate.js", "package/dist/generate-project.js",
            "package/dist/generate.js", "package/dist/generate-service.js",
        }
        original_helpers = {
            f"package/preview/{name}.mjs"
            for name in ("build", "cli", "config", "configure", "gateway", "host", "run")
        }
        current_helpers = original_helpers | {
            "package/preview/call-pass.mjs",
            "package/preview/function-identity.mjs",
            "package/preview/log.mjs",
            "package/preview/review-door.mjs",
        }
        session_preview_files = current_helpers | {
            "package/preview/application-ui.mjs",
            "package/preview/dev-ui.mjs",
            "package/preview/function-child.mjs",
            "package/preview/function-generation.mjs",
            "package/preview/session-gateway.mjs",
            "package/preview/static-files.mjs",
            "package/preview/static-types.json",
        }
        store_preview_files = session_preview_files | {"package/preview/migrations.mjs"}
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)

            def write_archive(path: Path, version: str, names: set[str]) -> None:
                manifest = json.dumps({**metadata, "version": version}).encode()
                with tarfile.open(path, "w:gz") as archive:
                    for name in sorted(names):
                        payload = manifest if name == "package/package.json" else b""
                        member = tarfile.TarInfo(name)
                        member.size = len(payload)
                        archive.addfile(member, io.BytesIO(payload))

            for version, helpers, missing in (
                ("0.50.0", original_helpers, "package/preview/run.mjs"),
                ("0.52.0", original_helpers, "package/preview/run.mjs"),
                ("0.53.0", current_helpers, "package/preview/log.mjs"),
                ("0.54.0", current_helpers, "package/preview/log.mjs"),
                ("0.55.0", session_preview_files, "package/preview/static-types.json"),
                ("0.55.1", session_preview_files, "package/preview/session-gateway.mjs"),
                ("0.59.0", session_preview_files, "package/preview/session-gateway.mjs"),
                ("0.60.0", store_preview_files, "package/preview/migrations.mjs"),
            ):
                path = directory / registry.web_npm_tarball(version)
                with self.subTest(version=version, payload="complete"):
                    write_archive(path, version, base | helpers)
                    self.assertEqual(path, registry.validate_web_npm(directory, version))
                for invalid in (
                    helpers - {missing},
                    helpers | {"package/preview/source-pair.mjs"},
                    helpers | {"package/preview/tests/test.mjs"},
                ):
                    with self.subTest(version=version, missing=helpers - invalid, extra=invalid - helpers):
                        write_archive(path, version, base | invalid)
                        with self.assertRaisesRegex(registry.ClientRegistryError, "invalid web client payload"):
                            registry.validate_web_npm(directory, version)

            previous_version = "0.54.0"
            previous_path = directory / registry.web_npm_tarball(previous_version)
            write_archive(previous_path, previous_version, base | session_preview_files)
            with self.assertRaisesRegex(registry.ClientRegistryError, "invalid web client payload"):
                registry.validate_web_npm(directory, previous_version)

            previous_version = "0.59.0"
            previous_path = directory / registry.web_npm_tarball(previous_version)
            write_archive(previous_path, previous_version, base | store_preview_files)
            with self.assertRaisesRegex(registry.ClientRegistryError, "invalid web client payload"):
                registry.validate_web_npm(directory, previous_version)


class BindOptionalDependenciesTest(unittest.TestCase):
    def setUp(self) -> None:
        self.module = load_module()
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary_directory.cleanup)
        self.directory = Path(self.temporary_directory.name)
        self.version = "0.38.0"
        self.client = "relay"
        self.definition = self.module.client_definition(self.client)
        self.package_json = self.directory / "package.json"
        self._write_manifest(
            name=self.definition.npm_root_package,
            version=self.version,
        )

    def _write_manifest(self, **fields: object) -> None:
        self.package_json.write_text(
            json.dumps(fields, indent=2) + "\n", encoding="utf-8"
        )

    def _read_manifest(self) -> dict:
        return json.loads(self.package_json.read_text(encoding="utf-8"))

    def _expected(self) -> dict[str, str]:
        return {
            f"{self.definition.npm_root_package}-{platform}": self.version
            for platform, _binary in self.module.npm_platforms(
                self.client, self.version
            )
        }

    def test_binds_every_platform_at_the_exact_version(self) -> None:
        self.module.bind_optional_dependencies(
            self.package_json, self.version, self.client
        )
        self.assertEqual(
            self._read_manifest()["optionalDependencies"], self._expected()
        )

    def test_binds_what_the_packed_root_package_is_validated_against(self) -> None:
        # The binding and the gate that proves it must not drift apart. Both
        # read one platform list, so a platform added to either is required by
        # the other in the same commit.
        self.module.bind_optional_dependencies(
            self.package_json, self.version, self.client
        )
        tarballs = self.module.npm_tarballs(
            self.directory, self.version, self.client
        )
        write_npm_package(
            tarballs[-1],
            name=self.definition.npm_root_package,
            version=self.version,
            optional_dependencies=self._read_manifest()["optionalDependencies"],
        )
        for path, (platform, binary) in zip(
            tarballs[:-1],
            self.module.npm_platforms(self.client, self.version),
            strict=True,
        ):
            write_npm_package(
                path,
                name=f"{self.definition.npm_root_package}-{platform}",
                version=self.version,
                binary=binary,
            )
        self.module.validate_npm_packages(self.directory, self.version, self.client)

    def test_repeats_byte_for_byte(self) -> None:
        self.module.bind_optional_dependencies(
            self.package_json, self.version, self.client
        )
        once = self.package_json.read_bytes()
        self.module.bind_optional_dependencies(
            self.package_json, self.version, self.client
        )
        self.assertEqual(self.package_json.read_bytes(), once)

    def test_keeps_every_other_manifest_field(self) -> None:
        self._write_manifest(
            name=self.definition.npm_root_package,
            version=self.version,
            files=["client.js"],
            devDependencies={"@napi-rs/cli": "3.8.2"},
        )
        self.module.bind_optional_dependencies(
            self.package_json, self.version, self.client
        )
        manifest = self._read_manifest()
        self.assertEqual(manifest["files"], ["client.js"])
        self.assertEqual(manifest["devDependencies"], {"@napi-rs/cli": "3.8.2"})

    def test_refuses_a_manifest_at_another_version(self) -> None:
        self._write_manifest(
            name=self.definition.npm_root_package,
            version="9.9.9",
        )
        with self.assertRaisesRegex(self.module.ClientRegistryError, "must identify"):
            self.module.bind_optional_dependencies(
                self.package_json, self.version, self.client
            )

    def test_refuses_a_manifest_for_another_client(self) -> None:
        self._write_manifest(
            name="@registrystack/evidence-client",
            version=self.version,
        )
        with self.assertRaisesRegex(self.module.ClientRegistryError, "must identify"):
            self.module.bind_optional_dependencies(
                self.package_json, self.version, self.client
            )

    def test_refuses_a_missing_manifest(self) -> None:
        with self.assertRaises(self.module.ClientRegistryError):
            self.module.bind_optional_dependencies(
                self.directory / "absent.json", self.version, self.client
            )

    def test_command_line_binds_the_manifest(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            exit_code = self.module.main(
                [
                    "bind-optional-deps",
                    "--package-json",
                    str(self.package_json),
                    "--version",
                    self.version,
                    "--client",
                    self.client,
                ]
            )
        self.assertEqual(exit_code, 0)
        self.assertEqual(stdout.getvalue(), "bound\n")
        self.assertEqual(
            self._read_manifest()["optionalDependencies"], self._expected()
        )


class BindStackCompatibilityMetadataTest(unittest.TestCase):
    def setUp(self) -> None:
        self.module = load_module()
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary_directory.cleanup)
        self.directory = Path(self.temporary_directory.name)
        self.version = "0.49.0-nightly.20261127.fixture"
        self.package_json = self.directory / "package.json"
        self.package_json.write_text(
            json.dumps(
                {"name": "@registrystack/client-node", "version": self.version},
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        self.compatibility = self.directory / "compatibility.json"
        metadata = json.loads(
            (
                Path(__file__).resolve().parents[2]
                / "crates/registry-stack-client/compatibility.json"
            ).read_text(encoding="utf-8")
        )
        self.original_baseline = metadata["namespaces"]
        self.compatibility.write_text(
            json.dumps(metadata, indent=2) + "\n", encoding="utf-8"
        )

    def test_binds_stack_compatibility_to_the_staged_package_version(self) -> None:
        self.module.bind_optional_dependencies(
            self.package_json, self.version, "stack"
        )

        metadata = json.loads(self.compatibility.read_text(encoding="utf-8"))
        self.assertEqual(metadata["sdkPackage"]["version"], self.version)
        self.assertEqual(metadata["namespaces"], self.original_baseline)

    def test_refuses_missing_stack_compatibility_metadata(self) -> None:
        self.compatibility.unlink()
        with self.assertRaisesRegex(
            self.module.ClientRegistryError, "compatibility metadata"
        ):
            self.module.bind_optional_dependencies(
                self.package_json, self.version, "stack"
            )


class CheckedInClientManifestTest(unittest.TestCase):
    def test_no_client_manifest_binds_platform_versions(self) -> None:
        # The regression the binding exists to prevent: a manifest naming its
        # own unpublished release leaves `npm ci` unsatisfiable on the default
        # branch from the moment that release publishes. The release binds
        # these when it packs the root package, so the tree carries none.
        repo = Path(__file__).resolve().parents[2]
        roots = {
            "discovery": repo / "crates/registry-discovery-client-node",
            "evidence": repo / "crates/registry-evidence-client-node",
            "casework": repo / "crates/registry-casework-client-node",
            "notifications": repo / "crates/registry-notifications-client-node",
            "booking": repo / "crates/registry-booking-client-node",
            "documents": repo / "crates/registry-documents-client-node",
            "document-generation": repo / "crates/registry-document-generation-client-node",
            "stack": repo / "crates/registry-stack-client-node",
        }
        for client, root in roots.items():
            with self.subTest(client=client):
                manifest = json.loads(
                    (root / "package.json").read_text(encoding="utf-8")
                )
                lock = json.loads(
                    (root / "package-lock.json").read_text(encoding="utf-8")
                )
                self.assertNotIn("optionalDependencies", manifest)
                self.assertNotIn("optionalDependencies", lock["packages"][""])


class ClientReadmeInstallTest(unittest.TestCase):
    """Every client crate README installs a package the release still ships."""

    def readmes(self) -> list[Path]:
        repo = Path(__file__).resolve().parents[2]
        found = sorted(
            path
            for pattern in ("*-client-node", "*-client-py")
            for path in (repo / "crates").glob(f"{pattern}/README.md")
        )
        # Seven products have both bindings. Document Store has Node only.
        # Include both unified facades.
        self.assertEqual(17, len(found), found)
        return found

    def test_install_lines_name_only_the_unified_packages(self) -> None:
        # Registry Stack publishes no product-specific client package after
        # v0.26.0, so an install line naming one sends a reader to a version
        # that will never exist. Install lines for third-party packages, such
        # as the Node type definitions, are outside this rule.
        for readme in self.readmes():
            text = readme.read_text(encoding="utf-8")
            for number, line in enumerate(text.splitlines(), start=1):
                stripped = line.strip()
                where = f"{readme.name}:{number}"
                if stripped.startswith("npm install ") and "@registrystack/" in stripped:
                    self.assertIn("@registrystack/client-node@", stripped, where)
                if stripped.startswith("python -m pip install ") and "registry-" in stripped:
                    self.assertIn("registry-stack-client==", stripped, where)

    def test_every_binding_readme_points_at_its_unified_namespace(self) -> None:
        expected = {
            "registry-breg-client-node": "@registrystack/client-node",
            "registry-discovery-client-node": "@registrystack/client-node",
            "registry-documents-client-node": "@registrystack/client-node",
            "registry-evidence-client-node": "@registrystack/client-node",
            "registry-notifications-client-node": "@registrystack/client-node",
            "registry-booking-client-node": "@registrystack/client-node",
            "registry-breg-client-py": "registry-stack-client",
            "registry-casework-client-py": "registry-stack-client",
            "registry-discovery-client-py": "registry-stack-client",
            "registry-evidence-client-py": "registry-stack-client",
            "registry-notifications-client-py": "registry-stack-client",
            "registry-booking-client-py": "registry-stack-client",
        }
        for readme in self.readmes():
            crate = readme.parent.name
            if crate not in expected:
                continue
            with self.subTest(crate=crate):
                text = readme.read_text(encoding="utf-8")
                self.assertIn(expected[crate], text)


if __name__ == "__main__":
    unittest.main()
