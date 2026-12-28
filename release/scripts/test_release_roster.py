#!/usr/bin/env python3
from __future__ import annotations

import io
import re
import sys
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import TestCase, main, mock

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import release_roster  # noqa: E402


class ReleaseRosterTest(TestCase):
    def test_new_release_surfaces_begin_at_v0_38(self) -> None:
        for constant, helper in (
            ("BREG_SERVICES_FIRST_RELEASE", release_roster.breg_services_in_release),
            ("MESSAGING_FIRST_RELEASE", release_roster.messaging_in_release),
            ("DISCOVERYCTL_FIRST_RELEASE", release_roster.discoveryctl_in_release),
            ("SCHEDULING_BINARY_FIRST_RELEASE", release_roster.scheduling_binary_in_release),
            ("RENDER_FIRST_RELEASE", release_roster.render_in_release),
            (
                "EVIDENCE_OID4VCI_IMAGE_FIRST_RELEASE",
                release_roster.evidence_oid4vci_image_in_release,
            ),
        ):
            with self.subTest(constant=constant):
                self.assertEqual((0, 38, 0), getattr(release_roster, constant))
                self.assertFalse(helper((0, 37, 0)))
                self.assertFalse(helper((0, 37, 99)))
                self.assertTrue(helper((0, 38, 0)))
                self.assertTrue(helper((1, 0, 0)))

    def test_first_release_constants_are_read_at_call_time(self) -> None:
        for constant, helper in (
            ("BREG_SERVICES_FIRST_RELEASE", release_roster.breg_services_in_release),
            ("MESSAGING_FIRST_RELEASE", release_roster.messaging_in_release),
            ("DISCOVERYCTL_FIRST_RELEASE", release_roster.discoveryctl_in_release),
            ("SCHEDULING_BINARY_FIRST_RELEASE", release_roster.scheduling_binary_in_release),
            ("RENDER_FIRST_RELEASE", release_roster.render_in_release),
            (
                "EVIDENCE_OID4VCI_IMAGE_FIRST_RELEASE",
                release_roster.evidence_oid4vci_image_in_release,
            ),
        ):
            with self.subTest(constant=constant), mock.patch.object(
                release_roster, constant, None
            ):
                self.assertFalse(helper((1, 0, 0)))

    def test_unified_clients_carry_scheduling_from_v0_40(self) -> None:
        self.assertEqual((0, 40, 0), release_roster.SCHEDULING_CLIENT_FIRST_RELEASE)
        self.assertFalse(release_roster.scheduling_client_in_release((0, 39, 0)))
        self.assertFalse(release_roster.scheduling_client_in_release((0, 39, 99)))
        self.assertTrue(release_roster.scheduling_client_in_release((0, 40, 0)))
        self.assertTrue(release_roster.scheduling_client_in_release((1, 0, 0)))
        with mock.patch.object(release_roster, "SCHEDULING_CLIENT_FIRST_RELEASE", None):
            self.assertFalse(release_roster.scheduling_client_in_release((1, 0, 0)))

    def test_scheduling_installer_is_published_from_v0_42(self) -> None:
        self.assertEqual((0, 42, 0), release_roster.SCHEDULING_INSTALLER_FIRST_RELEASE)
        self.assertFalse(release_roster.scheduling_installer_in_release((0, 41, 0)))
        self.assertFalse(release_roster.scheduling_installer_in_release((0, 41, 99)))
        self.assertTrue(release_roster.scheduling_installer_in_release((0, 42, 0)))
        self.assertTrue(release_roster.scheduling_installer_in_release((1, 0, 0)))
        with mock.patch.object(release_roster, "SCHEDULING_INSTALLER_FIRST_RELEASE", None):
            self.assertFalse(release_roster.scheduling_installer_in_release((1, 0, 0)))
        for version, expected in (("0.41.9", "false\n"), ("v0.42.0", "true\n")):
            with self.subTest(command="scheduling-installer-in-release", version=version):
                stdout = io.StringIO()
                with redirect_stdout(stdout), redirect_stderr(io.StringIO()):
                    result = release_roster.main(["scheduling-installer-in-release", version])
                self.assertEqual(0, result)
                self.assertEqual(expected, stdout.getvalue())

    def test_rstack_component_manager_joins_v0_44(self) -> None:
        self.assertEqual((0, 44, 0), release_roster.RSTACK_FIRST_RELEASE)
        self.assertFalse(release_roster.rstack_in_release((0, 43, 0)))
        self.assertTrue(release_roster.rstack_in_release((0, 44, 0)))
        with mock.patch.object(release_roster, "RSTACK_FIRST_RELEASE", None):
            self.assertFalse(release_roster.rstack_in_release((1, 0, 0)))
        output = io.StringIO()
        with redirect_stdout(output):
            self.assertEqual(
                release_roster.main(["rstack-in-release", "0.44.0"]), 0
            )
        self.assertEqual(output.getvalue(), "true\n")

    def test_unified_clients_include_coordinator_from_its_first_client_release(self) -> None:
        self.assertEqual(release_roster.COORDINATOR_CLIENT_FIRST_RELEASE, (0, 44, 0))
        for version in ((0, 41, 0), (0, 42, 0), (0, 43, 99)):
            self.assertFalse(release_roster.coordinator_client_in_release(version))
        for version in ((0, 44, 0), (0, 44, 1), (0, 62, 0)):
            self.assertTrue(release_roster.coordinator_client_in_release(version))
        with mock.patch.object(release_roster, "COORDINATOR_CLIENT_FIRST_RELEASE", (0, 42, 0)):
            self.assertFalse(release_roster.coordinator_client_in_release((0, 41, 99)))
            self.assertTrue(release_roster.coordinator_client_in_release((0, 42, 0)))

    def test_host_images_join_the_numbered_roster_from_v0_52(self) -> None:
        for version in ((0, 50, 0), (0, 51, 0), (0, 51, 99)):
            self.assertFalse(release_roster.coordinator_in_release(version))
            self.assertFalse(release_roster.session_image_in_release(version))
        for version in ((0, 52, 0), (0, 52, 1), (1, 0, 0)):
            self.assertEqual(release_roster.coordinator_in_release(version), version < (0, 63, 0))
            self.assertTrue(release_roster.session_image_in_release(version))

    def test_coordinator_image_is_held_out_of_nightlies_until_its_baseline_is_reviewed(
        self,
    ) -> None:
        self.assertIsNone(release_roster.COORDINATOR_NIGHTLY_IMAGE_FIRST_RELEASE)
        for version in ((0, 51, 0), (0, 52, 0), (1, 0, 0)):
            self.assertFalse(release_roster.coordinator_nightly_image_in_release(version))
        with mock.patch.object(
            release_roster, "COORDINATOR_NIGHTLY_IMAGE_FIRST_RELEASE", (0, 52, 1)
        ):
            self.assertFalse(release_roster.coordinator_nightly_image_in_release((0, 52, 0)))
            self.assertTrue(release_roster.coordinator_nightly_image_in_release((0, 52, 1)))
            # A nightly never carries the image ahead of the numbered release.
            with mock.patch.object(release_roster, "COORDINATOR_FIRST_RELEASE", None):
                self.assertFalse(
                    release_roster.coordinator_nightly_image_in_release((0, 52, 1))
                )

    def test_document_store_joins_the_stack_train_from_v0_57_0(self) -> None:
        self.assertEqual((0, 57, 0), release_roster.DOCUMENTS_FIRST_RELEASE)
        for version in ((0, 44, 0), (0, 56, 0), (0, 56, 99)):
            self.assertFalse(release_roster.documents_in_release(version))
        for version in ((0, 57, 0), (1, 0, 0)):
            self.assertTrue(release_roster.documents_in_release(version))
        with mock.patch.object(release_roster, "DOCUMENTS_FIRST_RELEASE", (0, 44, 0)):
            self.assertFalse(release_roster.documents_in_release((0, 43, 99)))
            self.assertTrue(release_roster.documents_in_release((0, 44, 0)))

    def test_document_store_binaries_and_installer_join_from_its_first_release(
        self,
    ) -> None:
        builds = (
            ("registry-documents", "documents"),
            ("registry-documentsctl", "documentsctl"),
        )
        before, first = (0, 56, 0), (0, 57, 0)

        def surface(version: tuple[int, int, int]) -> tuple:
            return (
                release_roster.additional_platform_builds(version),
                release_roster.additional_platform_builds(version, nightly=True),
                release_roster.additional_installers(version),
            )

        with mock.patch.object(release_roster, "DOCUMENTS_FIRST_RELEASE", None):
            held = {version: surface(version) for version in (before, first)}
            for build in builds:
                self.assertNotIn(build, held[first][0])
            self.assertNotIn("documents", held[first][2])
        with mock.patch.object(release_roster, "DOCUMENTS_FIRST_RELEASE", first):
            # An earlier release keeps its roster unchanged.
            self.assertEqual(held[before], surface(before))
            self.assertFalse(release_roster.documents_in_release((0, 56, 99)))
            self.assertTrue(release_roster.documents_in_release(first))
            builds_at_first, nightly_builds, installers = surface(first)
            self.assertEqual(builds, builds_at_first[-2:])
            self.assertEqual(held[first][0], builds_at_first[:-2])
            # Nightlies from the same base version carry the binaries.
            self.assertEqual(builds, nightly_builds[-2:])
            self.assertEqual(
                ("registry-documents", "DOCUMENTS", ("documents", "documentsctl")),
                installers["documents"],
            )
            self.assertEqual(
                set(held[first][2]) | {"documents"}, set(installers)
            )

    def test_document_store_image_joins_at_v0_57_0_and_never_ahead_of_its_binaries(
        self,
    ) -> None:
        self.assertEqual((0, 57, 0), release_roster.DOCUMENTS_IMAGE_FIRST_RELEASE)
        for version in ((0, 44, 0), (0, 56, 0), (0, 56, 99)):
            self.assertFalse(release_roster.documents_image_in_release(version))
        for version in ((0, 57, 0), (1, 0, 0)):
            self.assertTrue(release_roster.documents_image_in_release(version))
        with mock.patch.object(release_roster, "DOCUMENTS_FIRST_RELEASE", (0, 57, 0)):
            with mock.patch.object(release_roster, "DOCUMENTS_IMAGE_FIRST_RELEASE", None):
                for version in ((0, 57, 0), (1, 0, 0)):
                    self.assertFalse(release_roster.documents_image_in_release(version))
            with mock.patch.object(
                release_roster, "DOCUMENTS_IMAGE_FIRST_RELEASE", (0, 58, 0)
            ):
                self.assertTrue(release_roster.documents_in_release((0, 57, 0)))
                self.assertFalse(release_roster.documents_image_in_release((0, 57, 0)))
                self.assertTrue(release_roster.documents_image_in_release((0, 58, 0)))
        with (
            mock.patch.object(release_roster, "DOCUMENTS_FIRST_RELEASE", None),
            mock.patch.object(release_roster, "DOCUMENTS_IMAGE_FIRST_RELEASE", (0, 57, 0)),
        ):
            self.assertFalse(release_roster.documents_image_in_release((0, 57, 0)))

    def test_document_store_commands_print_the_roster_answer(self) -> None:
        def answer(arguments: list[str]) -> str:
            stdout = io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(io.StringIO()):
                self.assertEqual(0, release_roster.main(arguments))
            return stdout.getvalue()

        with (
            mock.patch.object(release_roster, "DOCUMENTS_FIRST_RELEASE", (0, 57, 0)),
            mock.patch.object(release_roster, "DOCUMENTS_IMAGE_FIRST_RELEASE", None),
        ):
            self.assertEqual("false\n", answer(["documents-in-release", "0.56.0"]))
            self.assertEqual("true\n", answer(["documents-in-release", "v0.57.0"]))
            self.assertEqual("false\n", answer(["documents-image-in-release", "0.57.0"]))
            lines = answer(["additional-platform-builds", "0.57.0", "--nightly"]).splitlines()
            self.assertIn("registry-documents documents", lines)
            self.assertIn("registry-documentsctl documentsctl", lines)
            self.assertNotIn(
                "registry-documents documents",
                answer(["additional-platform-builds", "0.56.0"]).splitlines(),
            )
            with mock.patch.object(
                release_roster, "DOCUMENTS_IMAGE_FIRST_RELEASE", (0, 57, 0)
            ):
                self.assertEqual("true\n", answer(["documents-image-in-release", "0.57.0"]))

    def test_session_service_joins_the_numbered_v0_51_0_release(self) -> None:
        binary = ("registry-session", "registry-session")
        self.assertEqual((0, 51, 0), release_roster.SESSION_FIRST_RELEASE)
        for version in ((0, 48, 0), (0, 49, 0), (0, 50, 0)):
            self.assertFalse(release_roster.session_in_release(version))
            self.assertNotIn(binary, release_roster.additional_platform_builds(version))
        for version in ((0, 51, 0), (1, 0, 0)):
            self.assertTrue(release_roster.session_in_release(version))
            self.assertIn(binary, release_roster.additional_platform_builds(version))
            self.assertNotIn(binary, release_roster.additional_platform_builds(version, nightly=True))

    def test_session_first_release_adds_its_native_binary_to_the_roster(self) -> None:
        binary = ("registry-session", "registry-session")
        with mock.patch.object(release_roster, "SESSION_FIRST_RELEASE", (0, 51, 0)):
            self.assertFalse(release_roster.session_in_release((0, 50, 0)))
            self.assertNotIn(binary, release_roster.additional_platform_builds((0, 50, 0)))
            self.assertTrue(release_roster.session_in_release((0, 51, 0)))
            self.assertIn(binary, release_roster.additional_platform_builds((0, 51, 0)))
            self.assertNotIn(binary, release_roster.additional_platform_builds((0, 51, 0), nightly=True))
            for arguments, expected in (
                (["session-in-release", "0.50.0"], "false\n"),
                (["session-in-release", "0.51.0"], "true\n"),
            ):
                stdout = io.StringIO()
                with redirect_stdout(stdout):
                    self.assertEqual(0, release_roster.main(arguments))
                self.assertEqual(expected, stdout.getvalue())

    def test_service_runtime_image_selector_is_numbered_and_can_be_held(self) -> None:
        self.assertEqual((0, 61, 0), release_roster.SERVICE_RUNTIME_IMAGE_FIRST_RELEASE)
        for version, expected in (("0.60.99", False), ("v0.61.0", True), ("1.0.0", True)):
            with self.subTest(version=version):
                parsed = release_roster.parse_version(version)
                self.assertEqual(expected, release_roster.service_runtime_image_in_release(parsed))
                stdout = io.StringIO()
                with redirect_stdout(stdout):
                    result = release_roster.main(["service-runtime-image-in-release", version])
                self.assertEqual(0, result)
                self.assertEqual(f"{str(expected).lower()}\n", stdout.getvalue())
        with mock.patch.object(release_roster, "SERVICE_RUNTIME_IMAGE_FIRST_RELEASE", None):
            self.assertFalse(release_roster.service_runtime_image_in_release((1, 0, 0)))

    def test_compact_binary_and_image_have_separate_numbered_selectors(self) -> None:
        self.assertEqual((0, 61, 0), release_roster.COMPACT_FIRST_RELEASE)
        self.assertEqual((0, 61, 0), release_roster.COMPACT_IMAGE_FIRST_RELEASE)
        for version, expected in (("0.60.99", False), ("v0.61.0", True), ("1.0.0", True)):
            parsed = release_roster.parse_version(version)
            for command, selector in (
                ("compact-in-release", release_roster.compact_in_release),
                ("compact-image-in-release", release_roster.compact_image_in_release),
            ):
                with self.subTest(version=version, command=command):
                    self.assertEqual(expected, selector(parsed))
                    stdout = io.StringIO()
                    with redirect_stdout(stdout):
                        self.assertEqual(0, release_roster.main([command, version]))
                    self.assertEqual(f"{str(expected).lower()}\n", stdout.getvalue())
        with mock.patch.object(release_roster, "COMPACT_IMAGE_FIRST_RELEASE", None):
            self.assertTrue(release_roster.compact_in_release((0, 61, 0)))
            self.assertFalse(release_roster.compact_image_in_release((0, 61, 0)))
        # The image never ships ahead of the binary it packages.
        with mock.patch.object(release_roster, "COMPACT_FIRST_RELEASE", None):
            self.assertFalse(release_roster.compact_in_release((1, 0, 0)))
            self.assertFalse(release_roster.compact_image_in_release((1, 0, 0)))

    def test_compact_is_not_built_for_platforms_without_proof(self) -> None:
        for nightly in (False, True):
            self.assertNotIn(
                "registry-compact",
                {crate for crate, _ in release_roster.additional_platform_builds((0, 61, 0), nightly=nightly)},
            )
        self.assertNotIn("registry-compact", release_roster.additional_installers((0, 61, 0)))

    def test_coordinator_binary_release_does_not_release_its_image(self):
        self.assertFalse(release_roster.coordinator_binaries_in_release((0, 43, 99)))
        self.assertTrue(release_roster.coordinator_binaries_in_release((0, 44, 0)))
        self.assertFalse(release_roster.coordinator_in_release((0, 44, 0)))

    def test_adapter_image_is_held_until_its_release_prerequisites_are_ready(self) -> None:
        self.assertIsNone(release_roster.ADAPTER_IMAGE_FIRST_RELEASE)
        for version in ((0, 46, 0), (0, 48, 0), (1, 0, 0)):
            self.assertFalse(release_roster.adapter_image_in_release(version))
        with mock.patch.object(release_roster, "ADAPTER_IMAGE_FIRST_RELEASE", (0, 49, 0)):
            self.assertFalse(release_roster.adapter_image_in_release((0, 48, 99)))
            self.assertTrue(release_roster.adapter_image_in_release((0, 49, 0)))
        # The image gate is independent of the binary gate.
        with mock.patch.object(release_roster, "ADAPTER_FIRST_RELEASE", (0, 50, 0)):
            self.assertTrue(release_roster.adapter_in_release((0, 50, 0)))
            self.assertFalse(release_roster.adapter_image_in_release((0, 50, 0)))

    def test_verify_guide_names_the_held_adapter_image_gate(self) -> None:
        verify = (SCRIPT_DIR.parent / "VERIFY.md").read_text(encoding="utf-8")
        self.assertIn("`ADAPTER_IMAGE_FIRST_RELEASE`", verify)
        self.assertIn("Its image is authored and remains held", verify)

    def test_adapter_image_command_prints_the_held_answer(self) -> None:
        for version, expected in (("0.48.0", "false\n"), ("v1.0.0", "false\n")):
            with self.subTest(version=version):
                stdout = io.StringIO()
                with redirect_stdout(stdout), redirect_stderr(io.StringIO()):
                    result = release_roster.main(["adapter-image-in-release", version])
                self.assertEqual(0, result)
                self.assertEqual(expected, stdout.getvalue())
        with mock.patch.object(release_roster, "ADAPTER_IMAGE_FIRST_RELEASE", (0, 49, 0)):
            stdout = io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(io.StringIO()):
                result = release_roster.main(["adapter-image-in-release", "0.49.0"])
            self.assertEqual(0, result)
            self.assertEqual("true\n", stdout.getvalue())

    def test_adapter_binaries_join_the_stack_train_from_v0_46_0(self) -> None:
        self.assertEqual((0, 46, 0), release_roster.ADAPTER_FIRST_RELEASE)
        self.assertFalse(release_roster.adapter_in_release((0, 45, 0)))
        self.assertTrue(release_roster.adapter_in_release((0, 46, 0)))
        adapter_builds = (
            ("registry-adapter", "adapter"),
            ("registry-adapterctl", "adapterctl"),
        )
        for build in adapter_builds:
            with self.subTest(build=build):
                self.assertNotIn(build, release_roster.additional_platform_builds((0, 45, 0)))
                self.assertIn(build, release_roster.additional_platform_builds((0, 46, 0)))
        # adapter-job stays source-build only until a release build enables a destination.
        self.assertNotIn(
            ("registry-adapter-job", "adapter-job"),
            release_roster.additional_platform_builds((0, 46, 0)),
        )
        self.assertNotIn("adapter", release_roster.additional_installers((0, 45, 0)))
        self.assertEqual(
            ("registry-adapter", "ADAPTER", ("adapter", "adapterctl")),
            release_roster.additional_installers((0, 46, 0))["adapter"],
        )

    def test_language_server_joins_the_stack_train_from_v0_46_1(self) -> None:
        self.assertEqual(
            (0, 46, 1), release_roster.LANGUAGE_SERVER_FIRST_RELEASE
        )
        self.assertFalse(
            release_roster.language_server_in_release((0, 46, 0))
        )
        self.assertTrue(
            release_roster.language_server_in_release((0, 46, 1))
        )
        with mock.patch.object(
            release_roster, "LANGUAGE_SERVER_FIRST_RELEASE", None
        ):
            self.assertFalse(
                release_roster.language_server_in_release((1, 0, 0))
            )
        self.assertNotIn(
            ("registry-language-server", "registry-language-server"),
            release_roster.additional_platform_builds((0, 46, 1)),
        )

    def test_evidence_oid4vp_joins_from_v0_56_1(self) -> None:
        self.assertEqual((0, 56, 1), release_roster.EVIDENCE_OID4VP_FIRST_RELEASE)
        self.assertFalse(release_roster.evidence_oid4vp_in_release((0, 56, 0)))
        self.assertTrue(release_roster.evidence_oid4vp_in_release((0, 56, 1)))
        self.assertTrue(release_roster.evidence_oid4vp_in_release((1, 0, 0)))
        self.assertNotIn(
            ("registry-evidence-oid4vp", "evidence-oid4vp"),
            release_roster.additional_platform_builds((0, 56, 0)),
        )
        self.assertIn(
            ("registry-evidence-oid4vp", "evidence-oid4vp"),
            release_roster.additional_platform_builds((0, 56, 1)),
        )
        self.assertNotIn(
            ("registry-evidence-oid4vp", "evidence-oid4vp"),
            release_roster.additional_platform_builds((0, 56, 1), nightly=True),
        )
        with mock.patch.object(
            release_roster, "EVIDENCE_OID4VP_FIRST_RELEASE", None
        ):
            self.assertFalse(release_roster.evidence_oid4vp_in_release((1, 0, 0)))
        for version, expected in (("0.56.0", "false\n"), ("v0.56.1", "true\n")):
            with self.subTest(version=version):
                stdout = io.StringIO()
                with redirect_stdout(stdout), redirect_stderr(io.StringIO()):
                    result = release_roster.main(
                        ["evidence-oid4vp-in-release", version]
                    )
                self.assertEqual(0, result)
                self.assertEqual(expected, stdout.getvalue())

    def test_coordinator_retirement_keeps_the_numbered_release_history(self) -> None:
        for version, shipped in (
            ((0, 62, 0), True),
            ((0, 62, 99), True),
            ((0, 63, 0), False),
            ((1, 0, 0), False),
        ):
            with self.subTest(version=version):
                for gate in (
                    release_roster.coordinator_client_in_release,
                    release_roster.coordinator_in_release,
                    release_roster.coordinator_binaries_in_release,
                ):
                    self.assertEqual(gate(version), shipped, gate.__name__)
                self.assertEqual("coordinator" in release_roster.additional_installers(version), shipped)
                for nightly in (True, False):
                    builds = release_roster.additional_platform_builds(version, nightly=nightly)
                    for name in ("coordinator", "coordinatorctl"):
                        self.assertEqual(("registry-coordinator", name) in builds, shipped)

    def test_relay_is_retired_from_v0_39(self) -> None:
        self.assertEqual((0, 39, 0), release_roster.RELAY_RETIREMENT_RELEASE)
        self.assertTrue(release_roster.relay_in_release((0, 38, 0)))
        self.assertTrue(release_roster.relay_in_release((0, 38, 99)))
        self.assertFalse(release_roster.relay_in_release((0, 39, 0)))
        self.assertFalse(release_roster.relay_in_release((1, 0, 0)))

    def test_python_wheels_use_the_311_stable_abi_from_v0_41(self) -> None:
        self.assertEqual((0, 41, 0), release_roster.PYTHON_311_ABI_FIRST_RELEASE)
        self.assertEqual("cp310-abi3", release_roster.python_wheel_abi_tag((0, 40, 0)))
        self.assertEqual("cp310-abi3", release_roster.python_wheel_abi_tag((0, 40, 99)))
        self.assertEqual("cp311-abi3", release_roster.python_wheel_abi_tag((0, 41, 0)))
        self.assertEqual("cp311-abi3", release_roster.python_wheel_abi_tag((1, 0, 0)))

    def test_discovery_positional_project_is_introduced_in_v0_60(self) -> None:
        self.assertEqual(
            (0, 60, 0), release_roster.DISCOVERY_POSITIONAL_PROJECT_INTRODUCED
        )

    def test_cli_reports_the_version_selected_roster(self) -> None:
        for command in (
            "breg-services-in-release",
            "messaging-in-release",
            "discoveryctl-in-release",
            "scheduling-binary-in-release",
            "render-in-release",
            "evidence-oid4vci-image-in-release",
        ):
            for version, expected in (("0.37.9", "false\n"), ("v0.38.0", "true\n")):
                with self.subTest(command=command, version=version):
                    stdout = io.StringIO()
                    with redirect_stdout(stdout), redirect_stderr(io.StringIO()):
                        result = release_roster.main([command, version])
                    self.assertEqual(0, result)
                    self.assertEqual(expected, stdout.getvalue())

        for version, expected in (("0.39.9", "false\n"), ("v0.40.0", "true\n")):
            with self.subTest(command="scheduling-client-in-release", version=version):
                stdout = io.StringIO()
                with redirect_stdout(stdout), redirect_stderr(io.StringIO()):
                    result = release_roster.main(["scheduling-client-in-release", version])
                self.assertEqual(0, result)
                self.assertEqual(expected, stdout.getvalue())

        for command in (
            "coordinator-client-in-release",
            "coordinator-in-release",
            "documents-in-release",
        ):
            for version, expected in (("0.41.9", "false\n"), ("v0.42.0", "false\n")):
                with self.subTest(command=command, version=version):
                    stdout = io.StringIO()
                    with redirect_stdout(stdout), redirect_stderr(io.StringIO()):
                        result = release_roster.main([command, version])
                    self.assertEqual(0, result)
                    self.assertEqual(expected, stdout.getvalue())

        with self.subTest(command="additional-platform-builds", version="0.46.0"):
            stdout = io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(io.StringIO()):
                result = release_roster.main(["additional-platform-builds", "0.46.0"])
            self.assertEqual(0, result)
            lines = stdout.getvalue().splitlines()
            self.assertIn("registry-adapter adapter", lines)
            self.assertIn("registry-adapterctl adapterctl", lines)
            self.assertNotIn("registry-adapter-job adapter-job", lines)
            self.assertIn("registry-coordinator coordinator", lines)

        for version, expected in (("0.45.0", "false\n"), ("v0.46.0", "true\n")):
            with self.subTest(command="adapter-in-release", version=version):
                stdout = io.StringIO()
                with redirect_stdout(stdout), redirect_stderr(io.StringIO()):
                    result = release_roster.main(["adapter-in-release", version])
                self.assertEqual(0, result)
                self.assertEqual(expected, stdout.getvalue())

        for version, expected in (("0.38.99", "true\n"), ("v0.39.0", "false\n")):
            with self.subTest(command="relay-in-release", version=version):
                stdout = io.StringIO()
                with redirect_stdout(stdout), redirect_stderr(io.StringIO()):
                    result = release_roster.main(["relay-in-release", version])
                self.assertEqual(0, result)
                self.assertEqual(expected, stdout.getvalue())


    def test_shell_scripts_assign_roster_output_before_comparing(self) -> None:
        # set -e does not abort on a failing command substitution inside a
        # test, so `[[ "$(release_roster.py ...)" == true ]]` reads a roster
        # failure as "not in this release". An assignment fails the script.
        assignment = re.compile(r'^[A-Za-z_][A-Za-z0-9_]*="\$\(python3 [^ ]*release_roster\.py"? ')
        found = 0
        for script in sorted(SCRIPT_DIR.glob("*.sh")):
            logical = re.sub(r"\\\n\s*", " ", script.read_text(encoding="utf-8"))
            for line in logical.splitlines():
                line = line.strip()
                if line.startswith("#") or not re.search(r"\$\(python3 [^ ]*release_roster\.py", line):
                    continue
                found += 1
                with self.subTest(script=script.name, line=line):
                    self.assertRegex(line, assignment)
        self.assertGreater(found, 0)


if __name__ == "__main__":
    main()
