# SPDX-License-Identifier: Apache-2.0
"""Regression tests for the maintained Debian 13 image policy."""

from __future__ import annotations

import importlib.util
import os
import subprocess
import tempfile
import unittest
from pathlib import Path


SCRIPT = Path(__file__).with_name("check-debian13-images.py")
SPEC = importlib.util.spec_from_file_location("check_debian13_images", SCRIPT)
assert SPEC and SPEC.loader
POLICY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(POLICY)

BASE_NOSSL_IMAGES = (
    Path("release/docker/Dockerfile.evidence-oid4vp"),
    Path("release/docker/Dockerfile.registry-session"),
    Path("release/docker/Dockerfile.registry-service-runtime"),
    Path("release/docker/Dockerfile.registry-service-runtime-standard"),
    Path("release/docker/Dockerfile.registry-service-tools"),
    Path("release/docker/Dockerfile.registry-compact"),
    Path("release/docker/Dockerfile.documents"),
)
BASE_NOSSL = (
    "gcr.io/distroless/base-nossl-debian13:nonroot@sha256:"
    "a6d287ece9070d33e24682f426e24c95f3ee30ca5a5ffc0826d6be87aba0441b"
)


class DockerfileInstructionTests(unittest.TestCase):
    def test_comment_ending_in_escape_stops_at_its_own_line(self) -> None:
        source = (
            "FROM scratch\n"
            "  # A comment ending in a backslash \\\n"
            'LABEL greeting="hello"\n'
        )

        self.assertEqual(
            POLICY.normalized_instructions(source),
            ("FROM scratch", 'LABEL greeting="hello"'),
        )

    def test_continuation_skips_comments_and_keeps_inline_hash(self) -> None:
        source = (
            "FROM scratch\r\n"
            "RUN echo \\\r\n"
            "  # A comment inside the instruction\r\n"
            "  # Another comment ending in a backslash \\\r\n"
            "  'hello # world'\r\n"
            "RUN echo done\r\n"
        )

        self.assertEqual(
            POLICY.normalized_instructions(source),
            ("FROM scratch", "RUN echo 'hello # world'", "RUN echo done"),
        )

    def test_continuation_preserves_argument_text(self) -> None:
        source = (
            "FROM scratch\n"
            "RUN printf '%s' \"hell\\ \t\n"
            'o  world"\n'
        )

        self.assertEqual(
            POLICY.normalized_instructions(source),
            ("FROM scratch", "RUN printf '%s' \"hello  world\""),
        )

    def test_unsupported_active_parser_directives_are_rejected(self) -> None:
        for header in (
            "# syntax=docker/dockerfile:1\n",
            f"# syntax={POLICY.DOCKERFILE_FRONTEND}\n# EsCaPe = `\n",
        ):
            with self.subTest(header=header):
                with self.assertRaisesRegex(
                    ValueError, "unsupported Dockerfile parser directive"
                ):
                    POLICY.normalized_instructions(header + "FROM scratch\n")

    def test_directive_shaped_comment_after_a_blank_line_is_ignored(self) -> None:
        self.assertEqual(
            POLICY.normalized_instructions(
                f"# syntax={POLICY.DOCKERFILE_FRONTEND}\n\n"
                "# escape=`\n"
                "FROM scratch\n"
            ),
            ("FROM scratch",),
        )

    def test_double_backslash_ends_the_physical_instruction(self) -> None:
        source = "FROM scratch\nRUN echo hello\\\\\nRUN echo done\n"

        self.assertEqual(
            POLICY.normalized_instructions(source),
            ("FROM scratch", "RUN echo hello\\\\", "RUN echo done"),
        )

    def test_unsupported_line_endings_are_rejected(self) -> None:
        with self.assertRaisesRegex(ValueError, "unsupported carriage return"):
            POLICY.normalized_instructions("FROM scratch\rLABEL greeting=hello\r")

    def test_unterminated_continuation_is_rejected(self) -> None:
        with self.assertRaisesRegex(
            ValueError, "unterminated Dockerfile line continuation"
        ):
            POLICY.normalized_instructions("FROM scratch\nRUN echo hello \\\n")


class ReleaseImagePolicyTests(unittest.TestCase):
    def repository_copy(self, root: Path) -> None:
        for relative in POLICY.MAINTAINED_TEXT_PATHS:
            target = root / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(POLICY.ROOT.joinpath(relative).read_bytes())


    def test_official_runtime_images_are_required_maintained_surfaces(self) -> None:
        self.assertEqual(
            {
                Path("release/docker/Dockerfile.discovery"),
                Path("release/docker/Dockerfile.evidence"),
                Path("release/docker/Dockerfile.evidence-oid4vci"),
                Path("release/docker/Dockerfile.evidence-oid4vp"),
                Path("release/docker/Dockerfile.registry-document-generation"),
                Path("release/docker/Dockerfile.breg"),
                Path("release/docker/Dockerfile.breg-mcp"),
                Path("release/docker/Dockerfile.breg-review"),
                Path("release/docker/Dockerfile.casework"),
                Path("release/docker/Dockerfile.booking"),
                Path("release/docker/Dockerfile.notifications"),
                Path("release/docker/Dockerfile.registry-session"),
                Path("release/docker/Dockerfile.registry-service-runtime"),
                Path("release/docker/Dockerfile.registry-service-runtime-standard"),
                Path("release/docker/Dockerfile.registry-service-tools"),
                Path("release/docker/Dockerfile.registry-compact"),
                Path("release/docker/Dockerfile.adapter"),
                Path("release/docker/Dockerfile.documents"),
            },
            set(POLICY.DOCKERFILES),
        )
        self.assertEqual(
            {
                Path("release/docker/Dockerfile.discovery"),
                Path("release/docker/Dockerfile.evidence"),
                Path("release/docker/Dockerfile.evidence-oid4vci"),
                Path("release/docker/Dockerfile.evidence-oid4vp"),
                Path("release/docker/Dockerfile.registry-document-generation"),
                Path("release/docker/Dockerfile.breg"),
                Path("release/docker/Dockerfile.breg-mcp"),
                Path("release/docker/Dockerfile.breg-review"),
                Path("release/docker/Dockerfile.casework"),
                Path("release/docker/Dockerfile.booking"),
                Path("release/docker/Dockerfile.notifications"),
                Path("release/docker/Dockerfile.registry-session"),
                Path("release/docker/Dockerfile.registry-service-runtime"),
                Path("release/docker/Dockerfile.registry-service-runtime-standard"),
                Path("release/docker/Dockerfile.registry-service-tools"),
                Path("release/docker/Dockerfile.registry-compact"),
                Path("release/docker/Dockerfile.adapter"),
                Path("release/docker/Dockerfile.documents"),
            },
            set(POLICY.HTTP_PROBE_DOCKERFILES),
        )

    def test_session_image_runs_only_its_runtime_under_the_shared_contract(self) -> None:
        self.assertEqual(
            {
                "binary": "registry-session",
                "entrypoint": 'ENTRYPOINT ["/usr/local/bin/registry-session"]',
                "command": 'CMD ["--runtime-config", "/etc/registry-session/runtime.yaml"]',
            },
            POLICY.HTTP_PROBE_DOCKERFILES[Path("release/docker/Dockerfile.registry-session")],
        )

    def test_unrostered_release_dockerfile_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self.repository_copy(root)
            unexpected = root / "release/docker/Dockerfile.unreviewed"
            unexpected.write_text("FROM scratch\n", encoding="utf-8")

            failures = POLICY.check_repository(root)

            self.assertIn(
                "release Dockerfile policy does not cover files: "
                "release/docker/Dockerfile.unreviewed",
                failures,
            )

    def test_release_builder_pins_base_snapshot_and_native_tools(self) -> None:
        self.assertEqual(
            (Path("release/docker/Dockerfile.builder"),),
            POLICY.RUST_BUILDER_DOCKERFILES,
        )
        mutations = (
            (
                POLICY.DOCKERFILE_FRONTEND,
                "docker/dockerfile:1",
                "pinned Dockerfile frontend",
            ),
            (
                POLICY.RUST_BUILDER,
                "rust:1.95-trixie",
                "pinned Debian 13 Rust builder",
            ),
            (
                POLICY.RUST_BUILDER_SNAPSHOT,
                "latest",
                "dated Debian package snapshot",
            ),
            (
                POLICY.RUST_BUILDER_CMAKE,
                "cmake",
                "exact CMake build package",
            ),
            (
                POLICY.RUST_BUILDER_GO,
                "golang-go",
                "exact Go build package",
            ),
            (
                POLICY.RUST_BUILDER_LIBCLANG,
                "libclang-19-dev",
                "exact libclang build package",
            ),
            (
                POLICY.RUST_BUILDER_PROTOC,
                "protobuf-compiler",
                "exact protobuf build package",
            ),
            (
                POLICY.RUST_BUILDER_PIP,
                "python3-pip",
                "exact pip build package",
            ),
            (
                POLICY.RUST_BUILDER_ZIG_REQUIREMENTS,
                "release/requirements/ziglang.txt",
                "hash-pinned Zig requirements file",
            ),
            (
                POLICY.RUST_BUILDER_HASHED_INSTALL,
                "--no-deps",
                "hash-checked Python install",
            ),
        )
        for original, replacement, expected in mutations:
            with self.subTest(expected=expected):
                with tempfile.TemporaryDirectory() as temporary:
                    root = Path(temporary)
                    self.repository_copy(root)
                    dockerfile = root / "release/docker/Dockerfile.builder"
                    dockerfile.write_text(
                        dockerfile.read_text(encoding="utf-8").replace(
                            original, replacement, 1
                        ),
                        encoding="utf-8",
                    )

                    failures = POLICY.check_repository(root)

                    self.assertTrue(
                        any(
                            "Dockerfile.builder" in failure
                            and expected in failure
                            for failure in failures
                        ),
                        failures,
                    )

    def test_runtime_package_overlay_pins_exact_security_versions(self) -> None:
        self.assertEqual(
            Path("release/scripts/install-runtime-packages.sh"),
            POLICY.RUNTIME_PACKAGE_INSTALLER,
        )
        self.assertEqual(
            {
                "libc6": (
                    "2.41-12+deb13u6",
                    {
                        "amd64": "e9bb3497fa0def62266ef6300d07ce830ef52d52922352723417d3719ef87f0e",
                        "arm64": "ebcfd639bfc151e63d4826ea573aebc2a1cda2e0558b544fe712ea0fbd58ac30",
                    },
                ),
                "libssl3t64": (
                    "3.5.10-1~deb13u1",
                    {
                        "amd64": "0637cf06d62cb22ef7b285b2e9b43a2ad6c27efcd6cc477e4b17115ded573031",
                        "arm64": "4b4eaf64e5c5eccbbd561f30620f4e37e66b32de0cde5f90c7c44f5c2a42fc56",
                    },
                ),
                "zlib1g": (
                    "1:1.3.dfsg+really1.3.1-1+deb13u1",
                    {
                        "amd64": "8c27c342230503b73dfde629642c3b352e87b554e06d60cf58772f236a305ceb",
                        "arm64": "0e41b3d7ad8ad7fcd36dd4d61ca91a70018478fc4af652e044f4be770784ddff",
                    },
                ),
                "libzstd1": (
                    "1.5.7+dfsg-1+deb13u1",
                    {
                        "amd64": "23a6f8a774d5dceda5f759b4ecdcdd652dfbefbf8271912e6a7ab0ee3250dc75",
                        "arm64": "ab5ad90f986b315bfa12be50f438aa3453e32da3b29540844d2d847800d2ce08",
                    },
                ),
            },
            {
                name: (package["version"], package["sha256"])
                for name, package in POLICY.RUNTIME_PACKAGES.items()
            },
        )
        self.assertEqual(
            {
                "gcc-14-base": (
                    "14.2.0-19",
                    {
                        "amd64": "5b6825de4263824b78c4c51f6476414f3b4e89c2ab63e81dc8b9b5501e867cf6",
                        "arm64": "34ee90679b018c0e64234747a4c4c0ae6b7f63541115037465a8627c2dfbc594",
                    },
                ),
                "libgcc-s1": (
                    "14.2.0-19",
                    {
                        "amd64": "3c71917b490d1a17aed43196a2787a256ecf060526cdb20216a74bedc061b150",
                        "arm64": "1108bc87879833d6d9a145f22a4a15cddb34e065b4b5f4b97bee586adbac2851",
                    },
                ),
            },
            {
                name: (package["version"], package["sha256"])
                for name, package in POLICY.BASE_NOSSL_GCC_PACKAGES.items()
            },
        )
        self.assertIn(
            "ADD --checksum=sha256:"
            "0637cf06d62cb22ef7b285b2e9b43a2ad6c27efcd6cc477e4b17115ded573031 "
            "https://snapshot.debian.org/archive/debian-security/20261204T051318Z/"
            "pool/updates/main/o/openssl/libssl3t64_3.5.10-1~deb13u1_amd64.deb "
            "/workspace/runtime-packages/libssl3t64_3.5.10-1~deb13u1_amd64.deb",
            POLICY.RUNTIME_PACKAGE_ADDS,
        )
        # Debian package file names leave out the version's epoch.
        self.assertIn(
            "ADD --checksum=sha256:"
            "0e41b3d7ad8ad7fcd36dd4d61ca91a70018478fc4af652e044f4be770784ddff "
            "https://snapshot.debian.org/archive/debian-security/20261107T075304Z/"
            "pool/updates/main/z/zlib/zlib1g_1.3.dfsg+really1.3.1-1+deb13u1_arm64.deb "
            "/workspace/runtime-packages/zlib1g_1.3.dfsg+really1.3.1-1+deb13u1_arm64.deb",
            POLICY.RUNTIME_PACKAGE_ADDS,
        )
        self.assertEqual([], POLICY.check_repository())

    def test_runtime_package_overlay_is_fully_pinned(self) -> None:
        mutations = []
        packages = POLICY.RUNTIME_PACKAGES | POLICY.BASE_NOSSL_GCC_PACKAGES
        for name, package in packages.items():
            pinned = f"install_package {name} {package['version']}"
            mutations.append(
                (pinned, f"{pinned}+b1", f"exact fixed runtime {name} version")
            )
            for architecture in ("amd64", "arm64"):
                mutations.append(
                    (
                        package["sha256"][architecture],
                        "0" * 64,
                        f"{architecture} runtime {name} checksum",
                    )
                )
        for original, replacement, expected in mutations:
            with (
                self.subTest(expected=expected),
                tempfile.TemporaryDirectory() as temporary,
            ):
                root = Path(temporary)
                self.repository_copy(root)
                installer = root / POLICY.RUNTIME_PACKAGE_INSTALLER
                text = installer.read_text(encoding="utf-8")
                self.assertIn(original, text)
                installer.write_text(
                    text.replace(original, replacement, 1),
                    encoding="utf-8",
                )

                failures = POLICY.check_repository(root)

                self.assertTrue(
                    any(expected in failure for failure in failures), failures
                )

    def test_runtime_package_installer_requires_the_libssl3t64_checksum(self) -> None:
        for checksum in (
            "0637cf06d62cb22ef7b285b2e9b43a2ad6c27efcd6cc477e4b17115ded573031",
            "4b4eaf64e5c5eccbbd561f30620f4e37e66b32de0cde5f90c7c44f5c2a42fc56",
        ):
            with (
                self.subTest(checksum=checksum),
                tempfile.TemporaryDirectory() as temporary,
            ):
                root = Path(temporary)
                self.repository_copy(root)
                installer = root / "release/scripts/install-runtime-packages.sh"
                text = installer.read_text(encoding="utf-8")
                self.assertIn(checksum, text)
                installer.write_text(text.replace(checksum, ""), encoding="utf-8")

                failures = POLICY.check_repository(root)

                self.assertTrue(
                    any(
                        "install-runtime-packages.sh" in failure
                        and "runtime libssl3t64 checksum" in failure
                        for failure in failures
                    ),
                    failures,
                )

    def test_runtime_package_overlay_requires_complete_package_metadata(self) -> None:
        mutations = (
            ("sha256sum --check --strict", "sha256sum", "strict runtime package checksum check"),
            ("dpkg-deb --extract", "tar --extract", "runtime package extraction"),
            ("dpkg-deb --control", "true", "runtime package control extraction"),
            (
                'status.d/${package}.md5sums"',
                'status.d/${package}.stale-md5sums"',
                "runtime package file metadata",
            ),
            (
                'dpkg-deb --field "$archive" >"$runtime_root/var/lib/dpkg/status.d/${package}"',
                'dpkg-deb --field "$archive" >/dev/null',
                "runtime package metadata",
            ),
            ('dpkg-deb --field "$archive" Package', "printf libc6", "runtime package identity"),
            ('dpkg-deb --field "$archive" Version', "printf 0", "runtime package version identity"),
            ('dpkg-deb --field "$archive" Architecture', "printf amd64", "runtime package architecture identity"),
        )
        for original, replacement, expected in mutations:
            with (
                self.subTest(expected=expected),
                tempfile.TemporaryDirectory() as temporary,
            ):
                root = Path(temporary)
                self.repository_copy(root)
                installer = root / POLICY.RUNTIME_PACKAGE_INSTALLER
                text = installer.read_text(encoding="utf-8")
                self.assertIn(original, text)
                installer.write_text(
                    text.replace(original, replacement, 1),
                    encoding="utf-8",
                )

                failures = POLICY.check_repository(root)

                self.assertTrue(
                    any(expected in failure for failure in failures), failures
                )

    def test_runtime_package_installer_rejects_remote_package_sources(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self.repository_copy(root)
            installer = root / POLICY.RUNTIME_PACKAGE_INSTALLER
            installer.write_text(
                installer.read_text(encoding="utf-8")
                + "\ncurl https://packages.example.invalid/libc6.deb\n",
                encoding="utf-8",
            )

            failures = POLICY.check_repository(root)

            self.assertTrue(
                any(
                    "installer must not fetch remote sources" in failure
                    for failure in failures
                ),
                failures,
            )

    def test_runtime_package_installer_uses_each_exact_overlay(self) -> None:
        cc_packages = {"libc6", "libssl3t64", "zlib1g", "libzstd1"}
        base_nossl_packages = {"libc6", "gcc-14-base", "libgcc-s1"}
        packages = POLICY.RUNTIME_PACKAGES | POLICY.BASE_NOSSL_GCC_PACKAGES
        # Fake archives record the fields and pinned checksum that the tools
        # report for each architecture.
        fake_tools = {
            "dpkg": 'test "$1" = --print-architecture\nprintf "%s\\n" "$FAKE_ARCH"\n',
            "dpkg-deb": (
                'case "$1" in\n'
                "--field)\n"
                '\tcase "${3-}" in\n'
                '\tPackage) sed -n 1p "$2" ;;\n'
                '\tVersion) sed -n 2p "$2" ;;\n'
                '\tArchitecture) sed -n 3p "$2" ;;\n'
                '\t"") printf "Package: %s\\nVersion: %s\\nArchitecture: %s\\n" '
                '"$(sed -n 1p "$2")" "$(sed -n 2p "$2")" "$(sed -n 3p "$2")" ;;\n'
                "\t*) exit 2 ;;\n"
                "\tesac\n"
                "\t;;\n"
                '--control) mkdir -p "$3" && : >"$3/md5sums" ;;\n'
                '--extract) mkdir -p "$3" ;;\n'
                "*) exit 2 ;;\n"
                "esac\n"
            ),
            "sha256sum": (
                'test "$*" = "--check --strict"\n'
                "read -r checksum archive\n"
                'test "$checksum" = "$(sed -n 4p "$archive")"\n'
            ),
        }
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            fake_bin = base / "bin"
            fake_bin.mkdir()
            for tool, body in fake_tools.items():
                path = fake_bin / tool
                path.write_text(f"#!/bin/sh\nset -eu\n{body}", encoding="utf-8")
                path.chmod(0o755)
            package_dir = base / "runtime-packages"
            package_dir.mkdir()
            environment = os.environ.copy()
            environment["PATH"] = f"{fake_bin}{os.pathsep}{environment['PATH']}"
            installer = ["sh", str(POLICY.ROOT / POLICY.RUNTIME_PACKAGE_INSTALLER)]

            for architecture in ("amd64", "arm64"):
                environment["FAKE_ARCH"] = architecture
                for name, package in packages.items():
                    version = package["version"]
                    filename = f"{name}_{version.split(':')[-1]}_{architecture}.deb"
                    checksum = package["sha256"][architecture]
                    (package_dir / filename).write_text(
                        f"{name}\n{version}\n{architecture}\n{checksum}\n",
                        encoding="utf-8",
                    )
                for profile, expected in (
                    (None, cc_packages),
                    ("cc", cc_packages),
                    ("base-nossl", base_nossl_packages),
                ):
                    with self.subTest(architecture=architecture, profile=profile):
                        runtime_root = base / f"{architecture}-{profile}"
                        status = runtime_root / "var/lib/dpkg/status.d"
                        if profile is None:
                            status.mkdir(parents=True)
                            (status / "libzstd1").write_text(
                                "Package: libzstd1\nVersion: 1.5.7+dfsg-1\n",
                                encoding="utf-8",
                            )
                        result = subprocess.run(
                            [
                                *installer,
                                str(runtime_root),
                                str(package_dir),
                                *([profile] if profile else []),
                            ],
                            text=True,
                            capture_output=True,
                            check=False,
                            env=environment,
                        )
                        self.assertEqual(0, result.returncode, result.stderr)
                        self.assertEqual(
                            expected | {f"{name}.md5sums" for name in expected},
                            {path.name for path in status.iterdir()},
                        )
                        for name in expected:
                            version = packages[name]["version"]
                            self.assertEqual(
                                f"Package: {name}\nVersion: {version}\n"
                                f"Architecture: {architecture}\n",
                                (status / name).read_text(encoding="utf-8"),
                            )
            unknown_root = base / "unknown-root"
            result = subprocess.run(
                [*installer, str(unknown_root), str(package_dir), "typo"],
                text=True,
                capture_output=True,
                check=False,
                env=environment,
            )
            self.assertNotEqual(0, result.returncode)
            self.assertIn("unsupported runtime package profile", result.stderr)
            self.assertFalse(unknown_root.exists())

    def test_runtime_package_installer_usage_lists_explicit_profiles(self) -> None:
        result = subprocess.run(
            ["sh", str(POLICY.ROOT / POLICY.RUNTIME_PACKAGE_INSTALLER)],
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(2, result.returncode)
        self.assertIn("<runtime-root> <package-dir> [cc|base-nossl]", result.stderr)

    def test_base_nossl_is_bound_to_its_reviewed_images(self) -> None:
        for relative in POLICY.DOCKERFILES + POLICY.ADOPTER_DOCKERFILES:
            with self.subTest(relative=relative):
                text = (POLICY.ROOT / relative).read_text(encoding="utf-8")
                if relative in BASE_NOSSL_IMAGES:
                    self.assertIn(f"FROM {BASE_NOSSL} AS runtime", text)
                    self.assertIn(f"{POLICY.RUNTIME_PACKAGE_COMMAND} base-nossl", text)
                    for name in ("libssl3t64", "zlib1g", "libzstd1"):
                        self.assertNotIn(f"/{name}_", text)
                    for name in ("gcc-14-base", "libgcc-s1"):
                        for architecture in ("amd64", "arm64"):
                            self.assertIn(f"/{name}_14.2.0-19_{architecture}.deb", text)
                else:
                    self.assertNotIn(BASE_NOSSL, text)
                    self.assertNotIn(f"{POLICY.RUNTIME_PACKAGE_COMMAND} base-nossl", text)

    def test_base_nossl_images_reject_input_and_runtime_drift(self) -> None:
        cc_only_adds = tuple(
            next(add for add in POLICY.RUNTIME_PACKAGE_ADDS if f"/{name}_" in add)
            for name in ("libssl3t64", "zlib1g", "libzstd1")
        )
        for relative in BASE_NOSSL_IMAGES:
            source = (POLICY.ROOT / relative).read_text(encoding="utf-8")
            gcc_add = next(
                line
                for line in source.splitlines()
                if line.startswith("ADD ") and "/libgcc-s1_14.2.0-19_arm64.deb" in line
            )
            mutations = (
                (BASE_NOSSL, POLICY.DISTROLESS_RUNTIME, "non-root final runtime"),
                (f"{gcc_add}\n", "", "fixed runtime package input"),
                *(
                    (f"{gcc_add}\n", f"{gcc_add}\n{add}\n", "fixed runtime package input")
                    for add in cc_only_adds
                ),
                (
                    f"{POLICY.RUNTIME_PACKAGE_COMMAND} base-nossl",
                    POLICY.RUNTIME_PACKAGE_COMMAND,
                    "fixed runtime package overlay",
                ),
                ("chmod 0700", "chmod 0777", "fixed runtime preparation instructions"),
                (
                    "WORKDIR ",
                    "COPY --from=runtime-root /usr/lib/ /usr/lib/\nWORKDIR ",
                    "fixed runtime instructions",
                ),
            )
            for original, replacement, expected in mutations:
                with (
                    self.subTest(relative=relative, expected=expected),
                    tempfile.TemporaryDirectory() as temporary,
                ):
                    root = Path(temporary)
                    self.repository_copy(root)
                    self.assertIn(original, source)
                    (root / relative).write_text(
                        source.replace(original, replacement, 1), encoding="utf-8"
                    )
                    failures = POLICY.check_repository(root)
                    self.assertTrue(
                        any(
                            str(relative) in failure and expected in failure
                            for failure in failures
                        ),
                        failures,
                    )

    def test_base_nossl_images_bind_their_exposed_port(self) -> None:
        for relative, exposed in (
            (Path("release/docker/Dockerfile.documents"), "EXPOSE 8116"),
        ):
            self.assertEqual(exposed, POLICY.HTTP_PROBE_DOCKERFILES[relative]["expose"])
            source = (POLICY.ROOT / relative).read_text(encoding="utf-8")
            for replacement in ("", "EXPOSE 8080\n"):
                with (
                    self.subTest(relative=relative, replacement=replacement),
                    tempfile.TemporaryDirectory() as temporary,
                ):
                    root = Path(temporary)
                    self.repository_copy(root)
                    self.assertIn(f"{exposed}\n", source)
                    (root / relative).write_text(
                        source.replace(f"{exposed}\n", replacement, 1), encoding="utf-8"
                    )
                    failures = POLICY.check_repository(root)
                    self.assertTrue(
                        any(
                            str(relative) in failure
                            and "fixed runtime instructions" in failure
                            for failure in failures
                        ),
                        failures,
                    )
        session = POLICY.HTTP_PROBE_DOCKERFILES[Path("release/docker/Dockerfile.registry-session")]
        self.assertNotIn("expose", session)

    def test_release_images_pin_dated_runtime_package_inputs(self) -> None:
        relative = Path("release/docker/Dockerfile.evidence")
        for name, package in POLICY.RUNTIME_PACKAGES.items():
            for runtime_package_add in POLICY.RUNTIME_PACKAGE_ADDS:
                if f"/{name}_" not in runtime_package_add:
                    continue
                with (
                    self.subTest(runtime_package_add=runtime_package_add),
                    tempfile.TemporaryDirectory() as temporary,
                ):
                    root = Path(temporary)
                    self.repository_copy(root)
                    dockerfile = root / relative
                    dockerfile.write_text(
                        dockerfile.read_text(encoding="utf-8").replace(
                            runtime_package_add,
                            runtime_package_add.replace(
                                package["snapshot"], "latest"
                            ),
                            1,
                        ),
                        encoding="utf-8",
                    )

                    failures = POLICY.check_repository(root)

                    self.assertTrue(
                        any(
                            str(relative) in failure
                            and "fixed runtime package input" in failure
                            for failure in failures
                        ),
                        failures,
                    )

    def test_images_refuse_a_missing_security_package_input(self) -> None:
        discovery = (POLICY.ROOT / "release/docker/Dockerfile.discovery").read_text(
            encoding="utf-8"
        )
        security_adds = []
        for marker in (
            "/libssl3t64_3.5.10-1~deb13u1_",
            "/zlib1g_1.3.dfsg+really1.3.1-1+deb13u1_",
            "/libzstd1_1.5.7+dfsg-1+deb13u1_",
        ):
            package_adds = [
                line
                for line in discovery.splitlines()
                if line.startswith("ADD ") and marker in line
            ]
            self.assertEqual(2, len(package_adds), marker)
            security_adds += package_adds
        for relative in POLICY.DOCKERFILES + POLICY.ADOPTER_DOCKERFILES:
            if relative in BASE_NOSSL_IMAGES:
                continue
            for security_add in security_adds:
                with (
                    self.subTest(relative=relative, security_add=security_add),
                    tempfile.TemporaryDirectory() as temporary,
                ):
                    root = Path(temporary)
                    self.repository_copy(root)
                    dockerfile = root / relative
                    text = dockerfile.read_text(encoding="utf-8")
                    self.assertIn(f"{security_add}\n", text)
                    dockerfile.write_text(
                        text.replace(f"{security_add}\n", "", 1),
                        encoding="utf-8",
                    )

                    failures = POLICY.check_repository(root)

                    self.assertTrue(
                        any(
                            str(relative) in failure
                            and "fixed runtime package input" in failure
                            for failure in failures
                        ),
                        failures,
                    )

    def test_release_images_require_the_fixed_runtime_package_overlay(self) -> None:
        for relative in POLICY.DOCKERFILES:
            with (
                self.subTest(relative=relative),
                tempfile.TemporaryDirectory() as temporary,
            ):
                root = Path(temporary)
                self.repository_copy(root)
                dockerfile = root / relative
                dockerfile.write_text(
                    dockerfile.read_text(encoding="utf-8").replace(
                        POLICY.RUNTIME_PACKAGE_COMMAND,
                        "/bin/true",
                        1,
                    ),
                    encoding="utf-8",
                )

                failures = POLICY.check_repository(root)

                self.assertTrue(
                    any(
                        str(relative) in failure
                        and "fixed runtime package overlay" in failure
                        for failure in failures
                    ),
                    failures,
                )

    def test_adopter_images_keep_libc_root_owned_and_normalize_metadata(self) -> None:
        relative = Path("docker/Dockerfile")
        mutations = (
            (
                "chown -R 65532:65532 /workspace/runtime-root/var/lib/registry-evidence",
                "chown -R 65532:65532 /workspace/runtime-root",
                "must not make the complete libc root nonroot-owned",
            ),
            (
                POLICY.RUNTIME_ROOT_NORMALIZATION,
                "/bin/true",
                "each adopter runtime must normalize fixed runtime package metadata",
            ),
        )
        for original, replacement, expected in mutations:
            with (
                self.subTest(expected=expected),
                tempfile.TemporaryDirectory() as temporary,
            ):
                root = Path(temporary)
                self.repository_copy(root)
                dockerfile = root / relative
                dockerfile.write_text(
                    dockerfile.read_text(encoding="utf-8").replace(
                        original, replacement, 1
                    ),
                    encoding="utf-8",
                )

                failures = POLICY.check_repository(root)

                self.assertTrue(
                    any(expected in failure for failure in failures), failures
                )

    def test_http_probed_images_bind_fixed_config_and_entrypoint(self) -> None:
        # A service that reads no environment variable binds its configuration
        # through the command; one that declares an environment binds it there.
        wrong = {
            "environment": "ENV WRONG_CONFIG=/tmp/config.yaml",
            "command": 'CMD ["--runtime", "/tmp/runtime.yaml"]',
            "entrypoint": 'ENTRYPOINT ["/usr/local/bin/other"]',
        }
        for relative, contract in POLICY.HTTP_PROBE_DOCKERFILES.items():
            key = "environment" if "environment" in contract else "command"
            if relative in (
                Path("release/docker/Dockerfile.registry-service-runtime"),
                Path("release/docker/Dockerfile.registry-service-runtime-standard"),
                Path("release/docker/Dockerfile.registry-service-tools"),
                Path("release/docker/Dockerfile.registry-compact"),
            ):
                self.assertNotIn("command", contract)
                key = "entrypoint"
            with self.subTest(relative=relative, key=key):
                with tempfile.TemporaryDirectory() as temporary:
                    root = Path(temporary)
                    self.repository_copy(root)
                    dockerfile = root / relative
                    dockerfile.write_text(
                        dockerfile.read_text(encoding="utf-8").replace(
                            contract[key],
                            wrong[key],
                        ),
                        encoding="utf-8",
                    )
                    failures = POLICY.check_repository(root)
                    self.assertTrue(
                        any(
                            str(relative) in failure
                            and f"fixed {contract['binary']} {key}" in failure
                            for failure in failures
                        ),
                        failures,
                    )

    def test_stateful_images_carry_their_operator_tool_beside_the_runtime(
        self,
    ) -> None:
        self.assertEqual(
            {
                Path("release/docker/Dockerfile.breg"): "bregctl",
                Path("release/docker/Dockerfile.casework"): "caseworkctl",
                Path("release/docker/Dockerfile.booking"): "bookingctl",
                Path("release/docker/Dockerfile.notifications"): "notificationsctl",
                Path("release/docker/Dockerfile.adapter"): "adapterctl",
                Path("release/docker/Dockerfile.documents"): "documentsctl",
            },
            {
                relative: contract["tool"]
                for relative, contract in POLICY.HTTP_PROBE_DOCKERFILES.items()
                if "tool" in contract
            },
        )
        self.assertEqual([], POLICY.check_repository())

    def test_operator_tool_install_is_required_and_normalized(self) -> None:
        for relative, contract in POLICY.HTTP_PROBE_DOCKERFILES.items():
            if "tool" not in contract:
                continue
            tool = contract["tool"]
            command = (
                f"install -m 0755 /workspace/image-bin/{tool} "
                f"/workspace/runtime-root/usr/local/bin/{tool}"
            )
            install = f"    && {command} \\\n"
            normalization = f"    && {POLICY.RUNTIME_ROOT_NORMALIZATION}\n"
            mutations = {
                "missing": lambda text: text.replace(install, ""),
                "after normalization": lambda text: text.replace(
                    install, ""
                ).replace(
                    normalization,
                    normalization.rstrip("\n") + f" \\\n    && {command}\n",
                ),
            }
            for case, mutate in mutations.items():
                with self.subTest(relative=relative, case=case):
                    with tempfile.TemporaryDirectory() as temporary:
                        root = Path(temporary)
                        self.repository_copy(root)
                        dockerfile = root / relative
                        text = dockerfile.read_text(encoding="utf-8")
                        self.assertIn(install, text)
                        mutated = mutate(text)
                        self.assertNotEqual(text, mutated)
                        dockerfile.write_text(mutated, encoding="utf-8")
                        failures = POLICY.check_repository(root)
                        self.assertTrue(
                            any(
                                str(relative) in failure and tool in failure
                                for failure in failures
                            ),
                            failures,
                        )

    def test_operator_tools_cannot_be_optional(self) -> None:
        for relative, contract in POLICY.HTTP_PROBE_DOCKERFILES.items():
            if "tool" not in contract:
                continue
            with self.subTest(relative=relative):
                with tempfile.TemporaryDirectory() as temporary:
                    root = Path(temporary)
                    self.repository_copy(root)
                    dockerfile = root / relative
                    tool = contract["tool"]
                    command = (
                        f"install -m 0755 /workspace/image-bin/{tool} "
                        f"/workspace/runtime-root/usr/local/bin/{tool}"
                    )
                    text = dockerfile.read_text(encoding="utf-8")
                    mutated = text.replace(
                        f"    && {command} \\\n",
                        f"    && if [ -e /workspace/image-bin/{tool} ]; then \\\n"
                        f"        {command}; \\\n"
                        "    fi \\\n",
                    )
                    self.assertNotEqual(text, mutated)
                    dockerfile.write_text(mutated, encoding="utf-8")

                    failures = POLICY.check_repository(root)

                    self.assertTrue(
                        any(
                            str(relative) in failure
                            and "must be required by every release image build"
                            in failure
                            for failure in failures
                        ),
                        failures,
                    )

    def test_operator_tool_never_becomes_the_image_entrypoint(self) -> None:
        for relative, contract in POLICY.HTTP_PROBE_DOCKERFILES.items():
            if "tool" not in contract:
                continue
            tool = contract["tool"]
            for replacement in (
                f'ENTRYPOINT ["/usr/local/bin/{tool}"]',
                contract["entrypoint"] + f'\nENTRYPOINT ["/usr/local/bin/{tool}"]',
            ):
                with self.subTest(relative=relative, replacement=replacement):
                    with tempfile.TemporaryDirectory() as temporary:
                        root = Path(temporary)
                        self.repository_copy(root)
                        dockerfile = root / relative
                        dockerfile.write_text(
                            dockerfile.read_text(encoding="utf-8").replace(
                                contract["entrypoint"], replacement
                            ),
                            encoding="utf-8",
                        )
                        failures = POLICY.check_repository(root)
                        self.assertTrue(
                            any(
                                str(relative) in failure
                                and "ENTRYPOINT" in failure
                                or f"fixed {contract['binary']} entrypoint" in failure
                                for failure in failures
                            ),
                            failures,
                        )

    def test_image_without_an_environment_contract_declares_no_environment(
        self,
    ) -> None:
        # An unbound ENV would be a second configuration source the contract
        # does not describe, so declaring no environment must mean carrying none.
        for relative, contract in POLICY.HTTP_PROBE_DOCKERFILES.items():
            if "environment" in contract:
                continue
            with self.subTest(relative=relative):
                with tempfile.TemporaryDirectory() as temporary:
                    root = Path(temporary)
                    self.repository_copy(root)
                    dockerfile = root / relative
                    dockerfile.write_text(
                        dockerfile.read_text(encoding="utf-8").replace(
                            contract["entrypoint"],
                            "ENV SMUGGLED_CONFIG=/tmp/config.yaml\n"
                            + contract["entrypoint"],
                        ),
                        encoding="utf-8",
                    )
                    failures = POLICY.check_repository(root)
                    self.assertTrue(
                        any(
                            str(relative) in failure
                            and "must declare no runtime environment" in failure
                            for failure in failures
                        ),
                        failures,
                    )






    def test_adopter_image_is_a_required_maintained_surface(self) -> None:
        self.assertEqual(
            (Path("docker/Dockerfile"),),
            POLICY.ADOPTER_DOCKERFILES,
        )
        self.assertIn(Path("docker/Dockerfile"), POLICY.MAINTAINED_TEXT_PATHS)

    def test_adopter_image_requires_pinned_upstream_bases(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self.repository_copy(root)
            dockerfile = root / "docker/Dockerfile"
            dockerfile.write_text(
                dockerfile.read_text(encoding="utf-8").replace(
                    f"FROM {POLICY.RUST_BUILDER} AS chef",
                    "FROM rust:1.95-trixie AS chef",
                ),
                encoding="utf-8",
            )

            failures = POLICY.check_repository(root)

            self.assertTrue(
                any(
                    "docker/Dockerfile" in failure
                    and "upstream base is not pinned" in failure
                    for failure in failures
                ),
                failures,
            )

    def test_adopter_distroless_stages_forbid_shell_tooling(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self.repository_copy(root)
            dockerfile = root / "docker/Dockerfile"
            dockerfile.write_text(
                dockerfile.read_text(encoding="utf-8").replace(
                    "COPY --from=evidence-builder /workspace/runtime-root/ /\n",
                    "COPY --from=evidence-builder /workspace/runtime-root/ /\n"
                    "RUN /bin/sh -c true\n",
                    1,
                ),
                encoding="utf-8",
            )

            failures = POLICY.check_repository(root)

            self.assertTrue(
                any(
                    "docker/Dockerfile" in failure
                    and "Distroless runtime contains" in failure
                    for failure in failures
                ),
                failures,
            )


if __name__ == "__main__":
    unittest.main()
