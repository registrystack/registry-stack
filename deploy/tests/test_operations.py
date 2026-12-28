"""State transition checks for the Kubernetes operator workflow."""

import argparse
import copy
import hashlib
import io
import itertools
import json
import re
import subprocess
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from stack_operator import (
    CommandFailed, CommandTimedOut, Installation, OperationError, activation_action,
    command_output, main, operator_reference,
    rendered_operation, require_install_retry, release_values, successor_job_values, verify_active,
    verify_backup_receipt,
)


DIGEST = "sha256:" + "a" * 64
OTHER_DIGEST = "sha256:" + "b" * 64
REPOSITORY = Path(__file__).resolve().parents[2]
PACKAGE_VALUES = {"breg": {"package": {"existingClaim": "package", "expectedDigest": DIGEST}}}
ADOPT_RESTORED = ("adopt-restored", "--confirm-original-fenced")
ADOPT_PHYSICAL = (*ADOPT_RESTORED, "--physical-copy")
MESSAGES_SETTLED = "--confirm-messages-settled"
RESTORED_ACTIVATION = "restored-activation"


def fake_clock():
    """Advance one second per reading so polling loops reach their deadline at once."""
    return SimpleNamespace(monotonic=itertools.count().__next__, sleep=lambda seconds: None)


class CoordinatorActivationTest(unittest.TestCase):
    def setUp(self):
        self.active = {
            "databaseId": "coordinator-db", "packageDigest": DIGEST,
            "activationId": "activation", "roleMode": "split", "posture": "production",
        }
        self.plan = {
            "ok": True, "command": "plan", "databaseId": "coordinator-db",
            "workflowsDigest": DIGEST, "active": None,
            "workflows": [{"workflow": "review", "change": "install",
                           "packageDigest": OTHER_DIGEST, "activePackageDigest": None}],
        }
        self.status = {
            "ok": True, "command": "deployment-status", "databaseId": "coordinator-db",
            "workflowsDigest": DIGEST, "active": self.active,
            "diagnostics": [], "status": "complete", "outcome": "checked",
        }

    def test_only_initial_or_exact_reopen_is_allowed(self):
        from stack_operator import coordinator_needs_activation, verify_coordinator_status

        self.assertTrue(coordinator_needs_activation(self.plan, DIGEST, "coordinator-db"))
        workflow = dict(self.plan["workflows"][0], change="unchanged", activePackageDigest=OTHER_DIGEST)
        plan = dict(self.plan, active=self.active, workflows=[workflow])
        self.assertFalse(coordinator_needs_activation(plan, DIGEST, "coordinator-db"))
        verify_coordinator_status(self.status, DIGEST, "coordinator-db")

    def test_deployment_status_verification_requires_complete_and_outcome_checked(self):
        from stack_operator import verify_coordinator_status

        with self.subTest("complete and checked"):
            verify_coordinator_status(self.status, DIGEST, "coordinator-db")
        missing_outcome = self.status.copy()
        del missing_outcome["outcome"]
        for case, report in (
            ("wrong status", dict(self.status, status="domain-refusal")),
            ("wrong outcome", dict(self.status, outcome="failed")),
            ("missing outcome", missing_outcome),
            ("legacy status", dict(missing_outcome, status="checked")),
        ):
            with self.subTest(case), self.assertRaisesRegex(OperationError, "Coordinator status did not verify"):
                verify_coordinator_status(report, DIGEST, "coordinator-db")

    def test_unexpected_identity_workflow_or_role_fails_closed(self):
        from stack_operator import coordinator_needs_activation, verify_coordinator_status

        for plan in (
            dict(self.plan, databaseId="other"),
            dict(self.plan, workflowsDigest=OTHER_DIGEST),
            dict(self.plan, active=dict(self.active, packageDigest=OTHER_DIGEST)),
            dict(self.plan, workflows=[]),
            dict(self.plan, workflows=[dict(self.plan["workflows"][0], change="replace")]),
        ):
            with self.subTest(plan=plan), self.assertRaises(OperationError):
                coordinator_needs_activation(plan, DIGEST, "coordinator-db")
        for status in (
            dict(self.status, active=None),
            dict(self.status, active=dict(self.active, roleMode="shared")),
            dict(self.status, active=dict(self.active, posture="development")),
            dict(self.status, diagnostics=[{"code": "posture-mismatch"}]),
        ):
            with self.subTest(status=status), self.assertRaises(OperationError):
                verify_coordinator_status(status, DIGEST, "coordinator-db")


class ActivationTest(unittest.TestCase):
    def setUp(self):
        self.plan = {
            "ok": True,
            "command": "plan",
            "pending": True,
            "activation": "initial",
            "packageDigest": DIGEST,
            "activePackageDigest": None,
            "roleMode": "split",
            "resumesActivationId": None,
            "requiredBackups": [],
        }
        self.status = {
            "ok": True,
            "command": "status",
            "databaseId": "registry-test-db",
            "activePackageDigest": DIGEST,
            "activationId": "applied-activation",
            "roleMode": "split",
            "maintenanceStatus": "ready",
            "maintenanceTargetPackageDigest": None,
        }

    def test_install_accepts_only_initial_or_exact_noop(self):
        self.assertEqual(activation_action(self.plan, DIGEST, "install"), "apply-initial")
        self.plan.update(activePackageDigest=OTHER_DIGEST, activation="successor")
        with self.assertRaisesRegex(OperationError, "already has an active package"):
            activation_action(self.plan, DIGEST, "install")
        self.plan.update(activePackageDigest=DIGEST, activation="none", pending=False)
        self.assertIsNone(activation_action(self.plan, DIGEST, "install"))

    def test_upgrade_requires_existing_package(self):
        with self.assertRaisesRegex(OperationError, "has no active package"):
            activation_action(self.plan, DIGEST, "upgrade")
        self.plan.update(activePackageDigest=OTHER_DIGEST, activation="successor")
        self.assertEqual(activation_action(self.plan, DIGEST, "upgrade"), "apply-successor")

    def test_refuses_mismatched_plan_roles_and_required_backups(self):
        for update in ({"packageDigest": OTHER_DIGEST}, {"roleMode": "shared"}):
            with self.subTest(update=update), self.assertRaises(OperationError):
                activation_action(dict(self.plan, **update), DIGEST, "install")
        self.plan.update(activePackageDigest=OTHER_DIGEST, activation="successor", requiredBackups=["reviewed-data"])
        with self.assertRaisesRegex(OperationError, "reviewed backup"):
            activation_action(self.plan, DIGEST, "upgrade")

    def test_interrupted_activation_requires_reconciliation(self):
        self.plan.update(activePackageDigest=OTHER_DIGEST, activation="successor", resumesActivationId="unknown")
        with self.assertRaisesRegex(OperationError, "reconcile"):
            activation_action(self.plan, DIGEST, "upgrade")

    def test_ready_requires_exact_database_package_and_role_mode(self):
        verify_active(self.status, DIGEST, "registry-test-db")
        for key, value in {
            "databaseId": "other",
            "activePackageDigest": OTHER_DIGEST,
            "roleMode": "shared",
            "maintenanceStatus": "active",
            "maintenanceTargetPackageDigest": OTHER_DIGEST,
            "activationId": "",
        }.items():
            with self.subTest(key=key), self.assertRaises(OperationError):
                mutated = copy.copy(self.status)
                mutated[key] = value
                verify_active(mutated, DIGEST, "registry-test-db")

    def test_job_and_policy_may_be_returned_as_separate_objects(self):
        job = {"kind": "Job", "metadata": {"annotations": {"registrystack.org/package-digest": DIGEST}}}
        policy = {"kind": "NetworkPolicy"}
        self.assertEqual(rendered_operation(f"{json.dumps(job)}\n{json.dumps(policy)}"), (job, policy, DIGEST))
        self.assertEqual(rendered_operation(json.dumps({"kind": "List", "items": [job]})), (job, None, DIGEST))
        with self.assertRaisesRegex(OperationError, "one Job"):
            rendered_operation(json.dumps({"kind": "List", "items": [job, {"kind": "Secret"}]}))

    def test_successor_mounts_active_config_and_package_separately_from_candidate(self):
        deployed = {
            "runtimeConfig": {"configMapName": "old-config"},
            "runtimeSecrets": {"secretName": "old-runtime"},
            "migrationSecrets": {"secretName": "old-migration"},
            "package": {"existingClaim": "old-package", "expectedDigest": OTHER_DIGEST},
        }
        target = {"existingClaim": "new-package", "expectedDigest": DIGEST, "subPath": "sealed/next"}
        overrides = successor_job_values(deployed, target)
        self.assertEqual(overrides["breg"]["runtimeConfig"], deployed["runtimeConfig"])
        self.assertEqual(overrides["breg"]["package"], deployed["package"])
        self.assertEqual(overrides["breg"]["operation"]["candidate"], target)
        self.assertNotIn("image", overrides["breg"])

    def test_successor_can_read_the_active_config_as_written_for_the_new_release(self):
        deployed = {
            "runtimeConfig": {"configMapName": "old-config", "key": "runtime.yaml"},
            "package": {"existingClaim": "old-package", "expectedDigest": OTHER_DIGEST},
        }
        target = {"existingClaim": "new-package", "expectedDigest": DIGEST}
        written = {"configMapName": "old-config-for-new-release", "key": "runtime.yaml"}
        overrides = successor_job_values(deployed, target, written)
        self.assertEqual(overrides["breg"]["runtimeConfig"], written)
        self.assertEqual(overrides["breg"]["package"], deployed["package"])
        self.assertEqual(successor_job_values(deployed, target, None), successor_job_values(deployed, target))

    def test_backup_receipt_is_bound_to_the_previous_activation(self):
        receipt = {
            "namespace": "pilot", "release": "directory", "databaseId": "registry-test-db",
            "packageDigest": OTHER_DIGEST, "activationId": "previous-activation", "snapshotId": "c" * 64,
            "manifestSha256": "d" * 64,
            "capturedAt": datetime.now(timezone.utc).isoformat(),
        }
        verify_backup_receipt(receipt, "pilot", "directory", "registry-test-db", OTHER_DIGEST, "previous-activation")
        with self.assertRaisesRegex(OperationError, "current installation and activation"):
            verify_backup_receipt(receipt, "pilot", "directory", "registry-test-db", OTHER_DIGEST, "some-other-activation")
        stale = {**receipt, "capturedAt": (datetime.now(timezone.utc) - timedelta(days=2)).isoformat()}
        with self.assertRaisesRegex(OperationError, "capture.*backup window"):
            verify_backup_receipt(stale, "pilot", "directory", "registry-test-db", OTHER_DIGEST, "previous-activation")

    def test_stale_backup_refusal_names_the_window_option_and_its_reason(self):
        receipt = {
            "namespace": "pilot", "release": "directory", "databaseId": "registry-test-db",
            "packageDigest": OTHER_DIGEST, "activationId": "previous-activation", "snapshotId": "c" * 64,
            "manifestSha256": "d" * 64,
            "capturedAt": (datetime.now(timezone.utc) - timedelta(hours=30)).isoformat(),
        }
        with self.assertRaises(OperationError) as raised:
            verify_backup_receipt(receipt, "pilot", "directory", "registry-test-db", OTHER_DIGEST, "previous-activation")
        message = str(raised.exception)
        self.assertIn("--max-backup-age-hours", message)
        self.assertIn("failed activation can be recovered", message)
        verify_backup_receipt(
            receipt, "pilot", "directory", "registry-test-db", OTHER_DIGEST, "previous-activation", max_age_hours=31,
        )

    def test_operator_reference_matches_the_breg_and_coordinator_grammar(self):
        for valid in ("CHANGE-42", "ops/2026#7:approved.v1_x", "x" * 64):
            self.assertEqual(operator_reference(valid), valid)
        for invalid in (
            "", "x" * 65, "CHANGE-42, approved by the service owner", "é", "-leading", ".leading",
            "CHANGE-42\nforged", "tab\there", "\x7f",
        ):
            with self.subTest(invalid=invalid), self.assertRaises(argparse.ArgumentTypeError):
                operator_reference(invalid)

    def test_install_can_retry_same_inputs_and_resume_a_held_release(self):
        values = {
            "breg": {"enabled": True, "serve": True, "package": {"expectedDigest": DIGEST}},
            "appKit": {"enabled": True, "serve": True, "image": {"digest": OTHER_DIGEST}},
        }
        require_install_retry(values, release_values(values, serve=True))
        require_install_retry(values, release_values(values, serve=False))
        other = copy.deepcopy(values)
        other["appKit"]["image"]["digest"] = DIGEST
        with self.assertRaisesRegex(OperationError, "Use upgrade"):
            require_install_retry(other, release_values(values, serve=True))


class InstallReferenceTest(unittest.TestCase):
    """Install asks for a change reference only when it activates a package."""

    def setUp(self):
        self.target = {"breg": {"enabled": True, "serve": True, "package": {"existingClaim": "package", "expectedDigest": DIGEST}}}
        self.status = {
            "ok": True, "command": "status", "databaseId": "registry-test-db",
            "activePackageDigest": DIGEST, "activationId": "applied-activation",
            "roleMode": "split", "maintenanceStatus": "ready", "maintenanceTargetPackageDigest": None,
        }

    def installation(self, deployed, active_digest, reference=None):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        values = Path(temporary.name) / "values.json"
        values.write_text(json.dumps(self.target))
        chart = Path(temporary.name) / "chart"
        chart.mkdir()
        (chart / "Chart.yaml").write_text("reviewed chart")
        args = SimpleNamespace(
            namespace="pilot", release="directory", database_id="registry-test-db",
            kube_context="test-only", kubectl_bin="kubectl", helm_bin="helm", chart=chart,
            values=values, timeout=5, action="install", operator_reference=reference,
        )
        installation = Installation(args)
        installation.releases = Mock(return_value=[{"revision": "2"}] if deployed is not None else [])
        installation.values = Mock(return_value=deployed)
        installation.require_no_upgrade_record = Mock()
        installation.check_serving_render = Mock()
        installation.stop = Mock()
        installation.apply_release = Mock()
        installation.stage_bundle_configmaps = Mock()
        pending = active_digest != DIGEST

        def job(kind, digest, overrides=None):
            if kind == "plan":
                return {
                    "ok": True, "command": "plan", "packageDigest": DIGEST, "roleMode": "split",
                    "activePackageDigest": active_digest, "pending": pending,
                    "activation": "initial" if pending else "none", "resumesActivationId": None,
                    "requiredBackups": [],
                }, digest
            if kind == "status":
                return copy.deepcopy(self.status), digest
            return {"ok": True}, digest

        installation.job = Mock(side_effect=job)
        return installation

    def test_reopening_a_stopped_release_needs_no_reference(self):
        installation = self.installation(release_values(self.target, serve=False), DIGEST)
        self.assertEqual(installation.apply()["activationId"], "applied-activation")
        installation.stop.assert_not_called()
        installation.apply_release.assert_called_once_with(serve=True)
        self.assertNotIn("apply-initial", [call.args[0] for call in installation.job.call_args_list])

    def test_every_step_uses_the_chart_bytes_read_at_the_start(self):
        installation = self.installation(None, None, reference="CHANGE-42")
        source = installation.args.chart
        installation.verify_ready = Mock(return_value=self.status)
        job = installation.job.side_effect
        used = []

        def edit_source_between_steps(kind, digest, overrides=None):
            used.append((kind, (installation.chart / "Chart.yaml").read_text()))
            (source / "Chart.yaml").write_text(f"edited after {kind}")
            return job(kind, digest, overrides)

        installation.job.side_effect = edit_source_between_steps
        installation.apply_release.side_effect = lambda serve: used.append(
            ("serve" if serve else "stopped", (installation.chart / "Chart.yaml").read_text())
        )
        installation.apply()
        self.assertEqual(used, [
            (step, "reviewed chart") for step in ("plan", "stopped", "apply-initial", "serve")
        ])
        self.assertEqual(installation.chart, source)

    def test_ordinary_install_accepts_enabled_coordinator_held_stopped(self):
        coordinator = {"enabled": True, "serve": False}
        self.target["coordinator"] = coordinator
        installation = self.installation(release_values(self.target, serve=False), DIGEST)
        self.assertEqual(installation.apply()["activationId"], "applied-activation")
        installation.apply_release.assert_called_once_with(serve=True)
        self.assertEqual(installation.target["coordinator"], coordinator)

    def test_initial_activation_without_a_reference_refuses_before_any_change(self):
        installation = self.installation(None, None)
        with self.assertRaisesRegex(OperationError, "--operator-reference"):
            installation.apply()
        installation.stage_bundle_configmaps.assert_not_called()
        installation.apply_release.assert_not_called()
        installation.stop.assert_not_called()
        self.assertEqual([call.args[0] for call in installation.job.call_args_list], ["plan"])

    def test_bundle_plan_must_prove_the_database_before_staging_or_activation(self):
        for observed in (None, "another-database"):
            with self.subTest(observed=observed):
                installation = self.installation(None, None, reference="CHANGE-42")
                installation.args.bundle_review = installation.args.values.parent
                plan, digest = installation.job.side_effect("plan", DIGEST)
                plan["databaseId"] = observed
                installation.job.side_effect = None
                installation.job.return_value = (plan, digest)
                installation.verify_ready = Mock(return_value=self.status)
                with self.assertRaisesRegex(OperationError, "reviewed BReg database ID"):
                    installation.apply()
                installation.stage_bundle_configmaps.assert_not_called()
                installation.apply_release.assert_not_called()
                installation.stop.assert_not_called()
                installation.job.assert_called_once_with("plan", DIGEST)

    def test_bundle_refuses_existing_release_with_same_values_and_a_different_manifest(self):
        serving = release_values(self.target, serve=True)
        for action in ("install", "stop"):
            with self.subTest(action=action):
                installation = self.installation(serving, DIGEST)
                installation.args.bundle_review = installation.args.values.parent
                installation.args.bundle_manifest_sha256 = "7" * 64
                installation.chart = installation.args.bundle_review / "chart"
                (installation.chart / "Chart.yaml").write_text('{"apiVersion": "v2", "name": "example", "version": "1.0.0"}')
                (installation.args.bundle_review / "workloads.yaml").write_text("the reviewed workload\n")
                installation.releases.return_value = [{"revision": "2"}]
                plan, digest = installation.job.side_effect("plan", DIGEST)
                plan["databaseId"] = installation.args.database_id
                installation.job.side_effect = [(plan, digest), (self.status, digest), ({"ok": True}, digest)]
                installation.apply_values = Mock()
                installation.wait_for_pods = Mock()
                if action == "stop":
                    installation.stop = Installation.stop.__get__(installation)

                def helm(command, label, data=None, timeout=60):
                    if command[5] == "status":
                        return json.dumps({
                            "name": "directory", "namespace": "pilot", "version": 2,
                            "config": serving, "manifest": "a different workload",
                        })
                    if command[5:7] == ["get", "metadata"]:
                        return json.dumps({
                            "name": "directory", "namespace": "pilot", "revision": 2,
                            "annotations": {"registrystack.org/reviewed-bundle-sha256": "7" * 64},
                        })
                    self.assertEqual(command[5], "template")
                    return "the reviewed workload\n"

                with patch("stack_operator.command_output", side_effect=helm):
                    with self.assertRaisesRegex(OperationError, "not a reviewed stage of this bundle"):
                        (installation.apply if action == "install" else installation.stop)()
                installation.job.assert_not_called()
                installation.stage_bundle_configmaps.assert_not_called()
                installation.apply_release.assert_not_called()
                installation.apply_values.assert_not_called()

    def test_bundle_helm_apply_only_templates_the_reviewed_workload_file(self):
        installation = self.installation(None, None)
        review = installation.args.values.parent
        installation.args.bundle_review = review
        installation.args.bundle_manifest_sha256 = "7" * 64
        chart = review / "chart"
        installation.chart = chart
        (chart / "Chart.yaml").write_text('{"apiVersion": "v2", "name": "example", "version": "1.0.0"}')
        (chart / "templates").mkdir()
        (chart / "templates" / "renamed.yaml").write_text("an unreviewed resource")
        reviewed = "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: reviewed}\n"
        (review / "workloads.yaml").write_text(reviewed)

        def helm(command, label, data, timeout):
            self.assertEqual(command[5:8], ["upgrade", "--install", "directory"])
            submitted = Path(command[8])
            self.assertEqual((submitted / "reviewed.yaml").read_text(), reviewed)
            annotations = json.loads((submitted / "Chart.yaml").read_text())["annotations"]
            self.assertEqual(annotations, {"registrystack.org/reviewed-bundle-sha256": "7" * 64})
            self.assertEqual(list((submitted / "templates").iterdir()), [submitted / "templates/reviewed.yaml"])
            self.assertEqual((submitted / "templates/reviewed.yaml").read_text(), '{{ .Files.Get "reviewed.yaml" }}\n')
            self.assertEqual(json.loads(data), release_values(self.target, serve=True))
            return ""

        with patch("stack_operator.command_output", side_effect=helm):
            installation.apply_values(release_values(self.target, serve=True), "apply")
        with self.assertRaisesRegex(OperationError, "no reviewed workload manifest"):
            installation.apply_values({"breg": {}}, "apply")

    def test_bundle_refuses_a_serving_render_that_differs_from_review(self):
        installation = self.installation(None, None, reference="CHANGE-42")
        installation.args.bundle_review = installation.args.values.parent
        (installation.args.bundle_review / "workloads.yaml").write_text("reviewed manifest\n")
        installation.check_serving_render = Installation.check_serving_render.__get__(installation)
        with patch("stack_operator.command_output", return_value="different render\n"):
            with self.assertRaisesRegex(OperationError, "differs from the reviewed"):
                installation.apply()
        installation.job.assert_not_called()
        installation.stage_bundle_configmaps.assert_not_called()
        installation.apply_release.assert_not_called()

    def test_initial_activation_with_a_reference_proceeds(self):
        installation = self.installation(None, None, reference="CHANGE-42")
        installation.stage_bundle_configmaps.side_effect = lambda: (
            self.assertEqual([call.args[0] for call in installation.job.call_args_list], ["plan"]),
            installation.apply_release.assert_not_called(),
        )
        installation.apply()
        installation.stage_bundle_configmaps.assert_called_once_with()
        kinds = [call.args[0] for call in installation.job.call_args_list]
        self.assertIn("apply-initial", kinds)
        installation.apply_release.assert_called_with(serve=True)


class CoordinatorLifecycleTest(unittest.TestCase):
    def setUp(self):
        InstallReferenceTest.setUp(self)

    def coordinator_installation(self, *, deployed=None, readiness_failure=False, failed_apply=False):
        self.target.update(
            coordinator={"enabled": True, "serve": True, "package": {"expectedDigest": OTHER_DIGEST}},
            session={"enabled": True, "serve": True}, application={"enabled": True, "serve": True},
        )
        installation = InstallReferenceTest.installation(
            self, deployed, DIGEST if deployed else None, reference="CHANGE-42",
        )
        installation.args.bundle_review = installation.args.values.parent
        installation.args.coordinator_database_id = "workflows-db"
        installation.kubectl = Mock(return_value="")
        installation.coordinator_activation_evidence = Mock(side_effect=lambda digest, active: active["activationId"])
        installation.require_reviewed_revision = Mock(return_value=deployed)
        breg_job = installation.job.side_effect
        active = {"activationId": "initial", "databaseId": "workflows-db",
                  "packageDigest": OTHER_DIGEST, "roleMode": "split", "posture": "production"}

        def job(kind, digest, overrides=None, *, product="breg"):
            if product == "breg":
                report, observed = breg_job(kind, digest, overrides)
                return {**report, "databaseId": "registry-test-db"}, observed
            if kind == "plan":
                return {"ok": True, "command": kind, "databaseId": "workflows-db",
                        "workflowsDigest": OTHER_DIGEST, "active": None,
                        "workflows": [{"change": "install", "packageDigest": DIGEST,
                                       "activePackageDigest": None}]}, digest
            if kind == "apply-initial":
                if failed_apply:
                    raise OperationError("Apply failed")
                return {"workflowsDigest": OTHER_DIGEST, "activation": active}, digest
            return {"ok": True, "command": kind, "status": "complete", "outcome": "checked",
                    "databaseId": "workflows-db", "workflowsDigest": OTHER_DIGEST,
                    "active": active, "diagnostics": []}, digest

        installation.job = Mock(side_effect=job)
        installation.apply_release = Installation.apply_release.__get__(installation)
        attempts = []

        def apply_values(values, label):
            attempts.append(values)
            if readiness_failure and values["coordinator"]["serve"]:
                raise OperationError("Coordinator never became ready")

        installation.apply_values = Mock(side_effect=apply_values)
        return installation, attempts

    def test_reviewed_install_gates_front_on_coordinator_status_and_readiness(self):
        installation, attempts = self.coordinator_installation()
        report = installation.apply()
        self.assertEqual(report["coordinator"]["active"]["activationId"], "initial")
        self.assertEqual(
            [(v["breg"]["serve"], v["coordinator"]["serve"], v["session"]["serve"]) for v in attempts],
            [(False, False, False), (True, False, False), (True, True, False), (True, True, True)],
        )
        self.assertEqual([call.args[0] for call in installation.job.call_args_list],
                         ["plan", "plan", "apply-initial", "status", "doctor", "apply-initial", "deployment-status"])

    def test_apply_and_readiness_failures_keep_the_front_closed(self):
        for failure, message in (("failed_apply", "Apply failed"),
                                 ("readiness_failure", "Coordinator never became ready")):
            with self.subTest(failure=failure):
                installation, attempts = self.coordinator_installation(**{failure: True})
                with self.assertRaisesRegex(OperationError, message):
                    installation.apply()
                self.assertTrue(attempts)
                self.assertTrue(all(not stage["session"]["serve"] for stage in attempts))

    def test_stale_reviewed_release_refuses_before_coordinator_plan(self):
        installation, attempts = self.coordinator_installation(deployed=self.target)
        installation.require_reviewed_revision.side_effect = OperationError("stale reviewed manifest")
        with self.assertRaisesRegex(OperationError, "stale reviewed manifest"):
            installation.apply()
        installation.job.assert_not_called()
        self.assertEqual(attempts, [])

    def ordinary_installation(self, *, deployed=None):
        installation, attempts = self.coordinator_installation(deployed=deployed)
        installation.args.bundle_review = None
        installation.args.coordinator_database_id = None
        return installation, attempts

    def assert_coordinator_target_refused(self, operation, installation, attempts):
        with self.assertRaisesRegex(OperationError, r"(?s)Coordinator.*reviewed bundle.*coordinator\.serve.*false"):
            operation()
        installation.job.assert_not_called()
        self.assertEqual(attempts, [])

    def test_ordinary_install_refuses_coordinator_target_before_staging(self):
        installation, attempts = self.ordinary_installation()
        self.assert_coordinator_target_refused(installation.apply, installation, attempts)
        installation.stage_bundle_configmaps.assert_not_called()

    def test_ordinary_upgrade_refuses_coordinator_added_only_in_target(self):
        installation, attempts = self.ordinary_installation(deployed=copy.deepcopy(self.target))
        installation.chart = installation.args.values
        installation.upgrade_record = Mock(return_value=None)
        installation.verify_backup = Mock(return_value={})
        self.assert_coordinator_target_refused(installation.upgrade, installation, attempts)

    def test_ordinary_adopt_refuses_coordinator_target_before_claiming(self):
        installation, attempts = self.ordinary_installation()
        installation.read_receipt = Mock(return_value={})
        installation.job = Mock(return_value=({"instanceClaim": {"claim": "prior", "matches": False}}, DIGEST))
        installation.verify_ready = Mock(return_value=self.status)
        with patch("stack_operator.verify_restored_database"):
            self.assert_coordinator_target_refused(installation.adopt, installation, attempts)
        installation.read_receipt.assert_not_called()

    def test_ordinary_mutations_refuse_managed_coordinator_before_writes(self):
        for operation in ("stop", "upgrade"):
            with self.subTest(operation=operation):
                installation, attempts = self.coordinator_installation(deployed=self.target)
                installation.args.bundle_review = None
                installation.args.coordinator_database_id = None
                installation.stop = Installation.stop.__get__(installation)
                installation.kubectl = Mock(return_value='{"items": []}')
                installation.chart = installation.args.values
                installation.upgrade_record = Mock(return_value=None)
                installation.verify_backup = Mock(side_effect=OperationError("Unguarded upgrade reached backup verification"))
                with self.assertRaisesRegex(OperationError, "Coordinator.*reviewed bundle"):
                    getattr(installation, operation)()
                installation.job.assert_not_called()
                self.assertEqual(attempts, [])

    def test_coordinator_only_activation_needs_an_operator_reference(self):
        # BReg is already active and reopens. Only Coordinator activates.
        installation, attempts = self.coordinator_installation(deployed=release_values(self.target, serve=False))
        installation.args.operator_reference = None
        with self.assertRaisesRegex(OperationError, r"^Activating Coordinator needs --operator-reference\.$"):
            installation.apply()
        self.assertNotIn(("apply-initial", "coordinator"),
                         [(call.args[0], call.kwargs.get("product", "breg")) for call in installation.job.call_args_list])
        installation.stop.assert_not_called()
        self.assertEqual(attempts, [])

    def test_coordinator_only_activation_with_a_reference_activates_coordinator(self):
        installation, attempts = self.coordinator_installation(deployed=release_values(self.target, serve=False))
        report = installation.apply()
        self.assertEqual(report["coordinator"]["active"]["activationId"], "initial")
        self.assertIn(("apply-initial", "coordinator"),
                      [(call.args[0], call.kwargs.get("product", "breg")) for call in installation.job.call_args_list])
        installation.stop.assert_not_called()
        self.assertTrue(attempts[-1]["session"]["serve"])

    def test_reviewed_breg_activation_still_needs_operator_reference(self):
        installation, attempts = self.coordinator_installation()
        installation.args.operator_reference = None
        with self.assertRaisesRegex(OperationError, "Activating the package needs --operator-reference"):
            installation.apply()
        self.assertEqual([call.args[0] for call in installation.job.call_args_list], ["plan"])
        self.assertEqual(attempts, [])

    def test_reopen_requires_recorded_identity_for_same_digest(self):
        installation, attempts = self.coordinator_installation(deployed=self.target)
        original = installation.job.side_effect
        independent = original("deployment-status", OTHER_DIGEST, product="coordinator")[0]["active"]
        independent["activationId"] = "independent"

        def job(kind, digest, *, product="breg"):
            if product == "coordinator" and kind == "plan":
                plan, _ = original(kind, digest, product=product)
                return dict(plan, active=independent, workflows=[
                    {"change": "unchanged", "packageDigest": DIGEST, "activePackageDigest": DIGEST},
                ]), digest
            if product == "coordinator" and kind == "deployment-status":
                status, _ = original(kind, digest, product=product)
                return dict(status, active=independent), digest
            return original(kind, digest, product=product)

        installation.job.side_effect = job
        installation.coordinator_activation_evidence = Mock(
            side_effect=OperationError("The live activation differs from the recorded Coordinator activation.")
        )
        with self.assertRaisesRegex(OperationError, "recorded Coordinator activation"):
            installation.apply()
        self.assertEqual(attempts, [])

    def test_reopen_refuses_settings_that_were_not_applied_before_it_stops_the_service(self):
        # The BReg package needs an activation, so this install stops the service.
        for changed in (False, True):
            with self.subTest(changed=changed):
                installation, attempts = self.coordinator_installation(deployed=self.target)
                original = installation.job.side_effect
                active = original("deployment-status", OTHER_DIGEST, product="coordinator")[0]["active"]

                def job(kind, digest, overrides=None, *, product="breg"):
                    report, observed = original(kind, digest, overrides, product=product)
                    if kind == "plan" and product == "breg":
                        report = dict(report, pending=True, activation="initial", activePackageDigest=None)
                    elif kind == "plan":
                        report = dict(report, active=active, settingsChanged=changed, workflows=[
                            {"change": "unchanged", "packageDigest": DIGEST, "activePackageDigest": DIGEST},
                        ])
                    return report, observed

                installation.job.side_effect = job
                if changed:
                    with self.assertRaisesRegex(OperationError, "connections.*not the ones that were last applied"):
                        installation.apply()
                    installation.stop.assert_not_called()
                    self.assertEqual(attempts, [])
                else:
                    installation.apply()
                    installation.stop.assert_called_once()

    def test_lost_apply_receipt_recovers_only_from_completed_exact_job(self):
        installation, _ = self.coordinator_installation()
        installation.args.bundle_manifest_sha256 = "d" * 64
        metadata = {
            "name": "directory-initial-dddddddddddddddd", "namespace": "pilot", "uid": "job-uid",
            "annotations": {"registrystack.org/reviewed-bundle-sha256": "d" * 64},
        }
        job = {"metadata": metadata, "status": {"conditions": [{"type": "Complete", "status": "True"}]}}
        installation.render_job = Mock(return_value=(job, None, OTHER_DIGEST))
        active = {"activationId": "committed", "databaseId": "workflows-db", "packageDigest": OTHER_DIGEST,
                  "roleMode": "split", "posture": "production"}
        report = {"ok": True, "command": "apply", "workflowsDigest": OTHER_DIGEST, "activation": active}
        record = None

        def kubectl(command, *args, data=None):
            nonlocal record
            if (command, args[0]) == ("get", "configmap"):
                return json.dumps(record) if record is not None else ""
            if (command, args[0]) == ("get", "job"):
                return json.dumps(job)
            if command == "logs":
                return json.dumps(report)
            if command == "create":
                record = json.loads(data)
                record["metadata"]["uid"] = "receipt-uid"
                raise OperationError("Lost create response")
            raise AssertionError(f"Unexpected kubectl call: {command} {args}")

        installation.kubectl = Mock(side_effect=kubectl)
        evidence = Installation.coordinator_activation_evidence.__get__(installation)
        with self.assertRaisesRegex(OperationError, "recorded Coordinator activation"):
            evidence(OTHER_DIGEST, dict(active, activationId="independent"))
        self.assertIsNone(record)
        self.assertEqual(evidence(OTHER_DIGEST, active), "committed")
        self.assertEqual(record["data"]["activationId"], "committed")
        installation.render_job.reset_mock()
        self.assertEqual(evidence(OTHER_DIGEST, active), "committed")
        installation.render_job.assert_not_called()
        with self.assertRaisesRegex(OperationError, "recorded Coordinator activation"):
            evidence(OTHER_DIGEST, dict(active, activationId="independent"))

    def test_existing_initial_job_preserves_recovery_evidence_without_creating_resources(self):
        installation, _ = self.coordinator_installation()
        installation.render_job = Mock(return_value=({"metadata": {"name": "initial"}}, {}, OTHER_DIGEST))
        installation.kubectl = Mock(return_value="job.batch/initial")
        with self.assertRaisesRegex(
            OperationError,
            r"(?s)Job initial already exists.*deployment-status.*no activation.*`kubectl delete job initial`",
        ):
            Installation.job(installation, "apply-initial", OTHER_DIGEST, product="coordinator")
        installation.kubectl.assert_called_once_with("get", "job", "initial", "--ignore-not-found", "-o", "name")
        self.assertIsNone(installation.active_job)

    def test_partial_stop_retains_dependencies_until_coordinator_terminates(self):
        installation, attempts = self.coordinator_installation(deployed=self.target)
        installation.releases.return_value = [{"revision": "2"}]
        installation.require_reviewed_revision.return_value = release_values(installation.target, serve=True)
        installation.stop = Installation.stop.__get__(installation)
        installation.refuse_surviving_front = Mock()
        installation.wait_for_pods = Mock(side_effect=[None, OperationError("Coordinator did not terminate")])
        with self.assertRaisesRegex(OperationError, "Coordinator did not terminate"):
            installation.stop()
        self.assertEqual(
            [(v["breg"]["serve"], v["coordinator"]["serve"], v["session"]["serve"]) for v in attempts],
            [(True, True, False), (True, False, False)],
        )
        installation.require_reviewed_revision.return_value = attempts[-1]
        installation.wait_for_pods.side_effect = None
        installation.stop()
        self.assertFalse(attempts[-1]["breg"]["serve"])
        self.assertIn("app.kubernetes.io/component=coordinator",
                      installation.wait_for_pods.call_args_list[-2].args[0])


POLICY_PATH = "/apis/networking.k8s.io/v1/namespaces/pilot/networkpolicies/"


class FencingStructureTest(unittest.TestCase):
    """No handler can swallow a fencing refusal on its way to the command's error."""

    SWALLOWING = {"OperationError", "CommandFailed", "CommandTimedOut", "Exception", "BaseException"}

    def test_every_handler_around_a_fenced_path_raises_again(self):
        import ast

        source = Path(__file__).resolve().parents[1] / "stack_operator.py"
        tree = ast.parse(source.read_text(encoding="utf-8"))
        functions = {node.name: node for node in ast.walk(tree) if isinstance(node, ast.FunctionDef)}

        def called(node):
            for sub in ast.walk(node):
                if isinstance(sub, ast.Call):
                    function = sub.func
                    yield function.attr if isinstance(function, ast.Attribute) else getattr(function, "id", None)

        fencing, grew = {"fence"}, True
        while grew:
            grew = False
            for name, node in functions.items():
                if name not in fencing and fencing & set(called(node)):
                    fencing.add(name)
                    grew = True
        self.assertIn("job", fencing)
        self.assertIn("stage_bundle_configmaps", fencing)

        def caught(handler):
            if handler.type is None:
                return {"BaseException"}
            types = handler.type.elts if isinstance(handler.type, ast.Tuple) else [handler.type]
            return {ast.unparse(item) for item in types}

        swallowing = []
        for name, function in functions.items():
            if name == "main":
                continue  # The command's own error report.
            for node in ast.walk(function):
                if not isinstance(node, ast.Try):
                    continue
                if not fencing & {call for stmt in node.body for call in called(stmt)}:
                    continue
                for handler in node.handlers:
                    if caught(handler) & self.SWALLOWING and not (
                        handler.body and isinstance(handler.body[-1], ast.Raise) and handler.body[-1].exc is None
                    ):
                        swallowing.append(f"{name} line {handler.lineno}")
        self.assertEqual(swallowing, [])


def deleted_policy(command, args, data):
    """The (name, precondition uid) of a NetworkPolicy deletion, by name or by raw path with preconditions."""
    if command != "delete":
        return None
    if args and args[0] == "networkpolicy":
        return args[1], None
    raw = re.fullmatch(r"/apis/networking\.k8s\.io/v1/namespaces/[a-z0-9-]+/networkpolicies/([a-z0-9-]+)",
                       args[1]) if len(args) > 1 and args[0] == "--raw" else None
    if raw:
        return raw.group(1), json.loads(data)["preconditions"]["uid"]
    return None


class BundleConfigMapTest(unittest.TestCase):
    """Reviewed ConfigMaps are create-only inputs staged after operation preflights."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        values = root / "values.json"
        values.write_text(json.dumps(PACKAGE_VALUES))
        self.maps = [
            {
                "apiVersion": "v1", "kind": "ConfigMap", "immutable": True,
                "metadata": {"name": "front", "namespace": "pilot"},
                "data": {"session.yaml": "reviewed-session-value"},
            },
            {
                "apiVersion": "v1", "kind": "ConfigMap", "immutable": True,
                "metadata": {"name": "functions", "namespace": "pilot"},
                "data": {"manifest.json": "reviewed-function-value"},
            },
        ]
        bundle_configmaps = root / "configmaps.json"
        bundle_configmaps.write_text(json.dumps({"apiVersion": "v1", "kind": "List", "items": self.maps}))
        args = SimpleNamespace(
            namespace="pilot", release="directory", kube_context="test-only", database_id="registry-test-db",
            kubectl_bin="kubectl", helm_bin="helm", chart=root / "chart", values=values, timeout=5,
            bundle_configmaps=bundle_configmaps,
        )
        self.installation = Installation(args)

    def live(self, index, *, data=None):
        item = copy.deepcopy(self.maps[index])
        item["metadata"].update(uid=f"map-{index}-uid", resourceVersion="12")
        if data is not None:
            item["data"] = data
        return item

    def test_reuses_matching_immutable_maps_without_writing_them(self):
        self.installation.kubectl = Mock(side_effect=[json.dumps(self.live(0)), json.dumps(self.live(1))])

        self.installation.stage_bundle_configmaps()

        self.assertEqual([call.args[:2] for call in self.installation.kubectl.call_args_list], [
            ("get", "configmap"), ("get", "configmap"),
        ])

    def test_refuses_any_mismatch_before_creating_a_missing_map_without_leaking_values(self):
        self.installation.kubectl = Mock(side_effect=[
            "", json.dumps(self.live(1, data={"manifest.json": "private-live-value"})),
        ])

        with self.assertRaisesRegex(OperationError, "functions") as raised:
            self.installation.stage_bundle_configmaps()

        message = str(raised.exception)
        self.assertNotIn("private-live-value", message)
        self.assertNotIn("reviewed-function-value", message)
        self.assertFalse(any(call.args[0] == "create" for call in self.installation.kubectl.call_args_list))

    def test_lease_loss_before_a_create_stops_even_when_another_run_created_the_map(self):
        lost = "Lease directory-operator-lock was lost: another operation holds it."
        for later in ("created by the other run", "absent"):
            with self.subTest(map=later):
                existing = [json.dumps(self.live(0)), json.dumps(self.live(1))] if later != "absent" else ["", ""]
                self.installation.fence = Mock(side_effect=OperationError(lost))
                self.installation.kubectl = Mock(side_effect=["", "", *existing])

                with self.assertRaisesRegex(OperationError, f"^{re.escape(lost)}$"):
                    self.installation.stage_bundle_configmaps()

                self.assertEqual([call.args[:2] for call in self.installation.kubectl.call_args_list], [
                    ("get", "configmap"), ("get", "configmap"),
                ])

    def test_creates_only_missing_maps_after_reading_all_targets_and_verifies_each_response(self):
        self.installation.kubectl = Mock(side_effect=[
            "", "", json.dumps(self.live(0)), json.dumps(self.live(1)),
        ])

        self.installation.stage_bundle_configmaps()

        commands = [call.args[0] for call in self.installation.kubectl.call_args_list]
        self.assertEqual(commands, ["get", "get", "create", "create"])
        created = [json.loads(call.kwargs["data"]) for call in self.installation.kubectl.call_args_list[2:]]
        self.assertEqual(created, self.maps)

    def test_ambiguous_create_reuses_the_matching_map_found_on_reconciliation(self):
        self.installation.kubectl = Mock(side_effect=[
            "", json.dumps(self.live(1)), OperationError("Kubernetes response was lost"), json.dumps(self.live(0)),
        ])

        self.installation.stage_bundle_configmaps()

        self.assertEqual([call.args[0] for call in self.installation.kubectl.call_args_list], [
            "get", "get", "create", "get",
        ])

    def test_refuses_a_deleting_or_unusable_existing_map(self):
        deleting = self.live(0)
        deleting["metadata"]["deletionTimestamp"] = "2026-12-06T00:00:00Z"
        for description, existing in (("deleting", deleting), ("non-object", [])):
            with self.subTest(description=description):
                self.installation.kubectl = Mock(side_effect=[json.dumps(existing)])
                with self.assertRaisesRegex(OperationError, "Existing ConfigMap front"):
                    self.installation.stage_bundle_configmaps()


class JobReportTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        values = root / "values.json"
        values.write_text(json.dumps(PACKAGE_VALUES))
        self.args = SimpleNamespace(
            namespace="pilot", release="directory", kube_context="test-only",
            kubectl_bin="kubectl", helm_bin="helm", chart=root / "chart", values=values, timeout=2,
        )
        self.report = {
            "apiVersion": "id.registrystack.org/formats/breg/ctl-report/v1alpha1",
            "kind": "BRegCtlReport", "ok": True, "command": "apply",
            "packageDigest": DIGEST, "activation": "successor", "activationId": "synthetic-activation",
            "diagnostics": [],
        }
        self.stdout = json.dumps(self.report, indent=2)

    def job_runner(self, output, terminal):
        installation = Installation(self.args)
        installation.render_job = Mock(return_value=({"metadata": {"name": "breg-test-job"}}, None, DIGEST))
        installation.kubectl = Mock(side_effect=[
            json.dumps({"metadata": {"uid": "test-job-uid"}}),
            json.dumps({"status": {"conditions": [{"type": terminal, "status": "True"}]}}),
            output,
        ])
        return installation

    def run_job(self, output, terminal="Complete", kind="apply-successor"):
        self.stderr = io.StringIO()
        with redirect_stderr(self.stderr):
            return self.job_runner(output, terminal).job(kind, DIGEST)

    def test_plain_structured_report_remains_supported(self):
        self.assertEqual(self.run_job(self.stdout), (self.report, DIGEST))
        self.assertEqual(self.stderr.getvalue(), "")

    def test_rejects_malformed_or_ambiguous_job_logs(self):
        warning = "warning: unknown text"
        cases = {
            "preamble": f"{warning}\n{self.stdout}",
            "trailing junk": f"{self.stdout}\nother output",
            "two reports": f"{self.stdout}\n{self.stdout}",
            "no report": f"{warning}\n",
            "array": f"[{self.stdout}]",
            "duplicate outcome": self.stdout.replace('"ok": true', '"ok": false, "ok": true'),
            "invalid numeric token": self.stdout.replace('"diagnostics": []', '"diagnostics": NaN'),
        }
        for description, output in cases.items():
            with self.subTest(description=description), self.assertRaises(OperationError):
                self.run_job(output)

    def test_success_report_cannot_override_a_failed_job(self):
        with self.assertRaisesRegex(OperationError, "BReg apply-successor failed"):
            self.run_job(self.stdout, terminal="Failed")

    def test_completed_job_still_refuses_a_reported_failure(self):
        failure = {**self.report, "ok": False, "diagnostics": [{"code": "apply.synthetic-refusal"}]}
        with self.assertRaisesRegex(OperationError, r"failed .*\(apply\.synthetic-refusal\)"):
            self.run_job(json.dumps(failure))
        self.assertEqual(self.stderr.getvalue(), "")

    def test_wrong_package_is_refused_before_creating_a_job(self):
        installation = self.job_runner(self.stdout, "Complete")
        with self.assertRaisesRegex(OperationError, "configured package changed"):
            installation.job("apply-successor", OTHER_DIGEST)
        installation.kubectl.assert_not_called()

    def test_bregctl_apply_prints_no_warning_beside_its_report(self):
        source = (REPOSITORY / "crates/registry-bregctl/src/apply_lifecycle.rs").read_text()
        self.assertEqual(re.findall(r'eprintln!\(\s*"(warning: [^"\\]*)"', source), [])


class JobLifecycleTest(unittest.TestCase):
    """The operation NetworkPolicy and Lease follow the Job's known or uncertain outcome."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        values = root / "values.json"
        values.write_text(json.dumps(PACKAGE_VALUES))
        self.args = SimpleNamespace(
            namespace="pilot", release="directory", kube_context="test-only",
            kubectl_bin="kubectl", helm_bin="helm", chart=root / "chart", values=values, timeout=2,
        )
        self.report = {"ok": True, "command": "status"}
        self.conditions = [{"type": "Complete", "status": "True"}]
        self.delete_error = None
        self.job_failure = None
        self.existing_job = ""
        self.lookup_error = None
        self.calls = []
        self.store = FakeLease()
        self.created_kinds = []
        self.policy_uid = "policy-uid"  # The uid of the live policy named status-test.
        self.deleted_policies = []
        self.on_policy_create = None
        self.on_job_create = None

    def kubectl(self, command, *args, data=None, **kwargs):
        self.calls.append((command, *args))
        body = json.loads(data) if data else {}
        policy = deleted_policy(command, args, data)
        target = "networkpolicy" if policy else (args[0] if args else None)
        if command == "delete" and self.delete_error and target == self.delete_error[0]:
            raise OperationError(self.delete_error[1])
        if policy:
            name, uid = policy
            if uid is not None and uid != self.policy_uid:
                raise CommandFailed("kubectl delete failed", "Error from server (Conflict): Precondition failed: UID in precondition")
            self.deleted_policies.append(policy)
            return ""
        result = self.store(command, *args, data=data)
        if result is not FakeLease.NOT_MINE:
            return result
        if command == "create":
            self.created_kinds.append(body.get("kind"))
        if command == "get" and args[0] in ("jobs", "networkpolicies"):
            return json.dumps({"items": []})
        if command == "create" and body.get("kind") == "NetworkPolicy":
            if self.on_policy_create:
                self.on_policy_create()
            if "-o" in args and args[args.index("-o") + 1] == "json":
                return json.dumps({**body, "metadata": {**body["metadata"], "uid": self.policy_uid}})
            return "networkpolicy.networking.k8s.io/status-test"
        if command == "create" and body.get("kind") == "Job":
            if self.on_job_create:
                self.on_job_create()
            if self.job_failure:
                # Raise the error command_output gives for this kubectl outcome.
                outcome = {"side_effect": self.job_failure} if isinstance(self.job_failure, Exception) else {"return_value": self.job_failure}
                with patch("stack_operator.subprocess.run", **outcome):
                    command_output(["kubectl", "create"], "kubectl create")
            return json.dumps({"metadata": {"uid": "job-uid"}})
        if command == "patch":
            return ""
        if command == "get" and "--ignore-not-found" in args:
            if self.lookup_error:
                raise OperationError(self.lookup_error)
            return self.existing_job
        if command == "get":
            return json.dumps({"status": {"conditions": self.conditions}})
        if command == "logs":
            return json.dumps(self.report)
        if command == "delete":
            return ""
        raise self.failureException(f"Unexpected Kubernetes command {command}")

    def installation(self):
        self.store = FakeLease()
        installation = Installation(self.args)
        job = {"kind": "Job", "metadata": {"name": "status-test"}}
        policy = {"kind": "NetworkPolicy", "metadata": {"name": "status-test"}}
        installation.render_job = Mock(return_value=(job, policy, DIGEST))
        installation.kubectl = Mock(side_effect=self.kubectl)
        return installation

    def test_known_outcome_removes_the_operation_network_policy(self):
        for terminal in ("Complete", "Failed"):
            with self.subTest(terminal=terminal):
                self.calls.clear()
                self.deleted_policies.clear()
                self.conditions = [{"type": terminal, "status": "True"}]
                installation = self.installation()
                if terminal == "Complete":
                    self.assertEqual(installation.job("status", DIGEST), (self.report, DIGEST))
                else:
                    with self.assertRaisesRegex(OperationError, "BReg status failed"):
                        installation.job("status", DIGEST)
                removal = ("delete", "--raw", POLICY_PATH + "status-test", "-f", "-")
                self.assertIn(removal, self.calls)
                self.assertEqual(self.deleted_policies, [("status-test", "policy-uid")])
                self.assertLess(self.calls.index(("get", "job", "status-test", "-o", "json")), self.calls.index(removal))

    def test_policy_removal_failure_is_reported_without_hiding_the_outcome(self):
        self.delete_error = ("networkpolicy", "synthetic removal failure")
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            self.assertEqual(self.installation().job("status", DIGEST), (self.report, DIGEST))
        self.assertIn("NetworkPolicy status-test was not removed. Kubernetes removes it with Job status-test",
                      stderr.getvalue())
        self.assertIn("synthetic removal failure", stderr.getvalue())

    def test_the_owner_reference_patch_is_bound_to_the_policy_uid(self):
        installation = self.installation()
        installation.job("status", DIGEST)
        patched = [call.args for call in installation.kubectl.call_args_list if call.args[0] == "patch"]
        self.assertEqual(len(patched), 1)
        self.assertEqual(patched[0][:3], ("patch", "networkpolicy", "status-test"))
        body = json.loads(patched[0][-1])
        self.assertEqual(body, {"metadata": {
            "uid": "policy-uid",
            "ownerReferences": [{"apiVersion": "batch/v1", "kind": "Job", "name": "status-test", "uid": "job-uid"}],
        }})

    def test_a_job_without_a_network_policy_checks_the_lease_before_it_is_created(self):
        installation = self.installation()
        installation.render_job.return_value = ({"kind": "Job", "metadata": {"name": "status-test"}}, None, DIGEST)
        with (
            redirect_stderr(io.StringIO()),
            self.assertRaisesRegex(OperationError, "Lease directory-operator-lock .*another operation"),
        ):
            with installation.lock():
                lease = copy.deepcopy(self.store.lease)
                lease["spec"]["holderIdentity"] = "later-run"
                self.store.store(lease)
                installation.job("status", DIGEST)
        self.assertNotIn("Job", self.created_kinds)

    def test_an_unowned_policy_that_was_not_removed_is_not_said_to_go_with_its_job(self):
        def taken_over():
            lease = copy.deepcopy(self.store.lease)
            lease["spec"]["holderIdentity"] = "later-run"
            self.store.store(lease)

        self.on_policy_create = taken_over
        self.delete_error = ("networkpolicy", "synthetic removal failure")
        installation = self.installation()
        stderr = io.StringIO()
        with redirect_stderr(stderr), self.assertRaises(OperationError):
            with installation.lock():
                installation.job("status", DIGEST)
        self.assertIn("NetworkPolicy status-test was not removed. No Job owns it", stderr.getvalue())
        self.assertNotIn("Kubernetes removes it", stderr.getvalue())
        self.assertIn("synthetic removal failure", stderr.getvalue())

    def test_job_timeout_keeps_the_lease_and_network_policy(self):
        self.conditions = []
        installation = self.installation()
        stderr = io.StringIO()
        with (
            patch("stack_operator.time", fake_clock()), redirect_stderr(stderr),
            self.assertRaisesRegex(OperationError, "Job status-test timed out"),
        ):
            with installation.lock():
                installation.job("status", DIGEST)
        self.assertIn("Lease directory-operator-lock retained while Job status-test", stderr.getvalue())
        self.assertFalse([entry for entry in self.calls if entry[0] == "delete"])

    def test_refused_job_creation_removes_its_network_policy_and_releases_the_lease(self):
        # kubectl's own wording for each refusal. It prints a 422 without the
        # "Error from server" prefix.
        refusals = {
            "forbidden": 'Error from server (Forbidden): error when creating "STDIN": jobs.batch "status-test" is '
            "forbidden: exceeded quota: registry, requested: limits.memory=2Gi, used: limits.memory=7Gi, "
            "limited: limits.memory=8Gi",
            "bad request": 'Error from server (BadRequest): error when creating "STDIN": Job in version "v1" cannot be '
            'handled as a Job: strict decoding error: unknown field "spec.template.spec.affinityy"',
            "invalid": 'The Job "status-test" is invalid: spec.template.spec.containers[0].resources.requests: '
            'Invalid value: "2": must be less than or equal to cpu limit of 1',
            "invalid with several causes": 'The Job "status-test" is invalid: \n* spec.template.spec.tolerations[0].'
            'operator: Invalid value: "Equals": a valid toleration operator is required\n'
            '* spec.template.spec.tolerations[0].effect: Unsupported value: "NoRun"',
            "invalid without details": "The request is invalid: the server rejected our request due to an error in our request",
            "after a warning": "Warning: spec.template.spec.nodeSelector: deprecated label\n"
            'The Job "status-test" is invalid: spec.template.spec.affinity: Required value',
        }
        for description, message in refusals.items():
            with self.subTest(description=description):
                self.calls.clear()
                self.job_failure = subprocess.CompletedProcess(["kubectl"], 1, "", message)
                installation = self.installation()
                stderr = io.StringIO()
                with (
                    redirect_stderr(stderr),
                    self.assertRaisesRegex(OperationError, f"(?s)^kubectl create failed with exit 1.*{re.escape(message[-20:])}$"),
                ):
                    with installation.lock():
                        installation.job("status", DIGEST)
                self.assertEqual(stderr.getvalue(), "")
                removal = ("delete", "--raw", POLICY_PATH + "status-test", "-f", "-")
                lookup = ("get", "job", "status-test", "--ignore-not-found", "-o", "name")
                self.assertLess(self.calls.index(lookup), self.calls.index(removal))
                self.assertEqual(self.deleted_policies[-1], ("status-test", "policy-uid"))
                self.assertEqual(self.calls[-1][:2], ("delete", "--raw"))
                self.assertFalse([entry for entry in self.calls if entry[0] == "patch"])

    def test_a_lease_lost_while_its_policy_was_created_stops_before_the_job(self):
        def taken_over():
            lease = copy.deepcopy(self.store.lease)
            lease["spec"]["holderIdentity"] = "later-run"
            self.store.store(lease)

        self.on_policy_create = taken_over
        installation = self.installation()
        with (
            redirect_stderr(io.StringIO()),
            self.assertRaisesRegex(OperationError, "Lease directory-operator-lock .*another operation"),
        ):
            with installation.lock():
                installation.job("status", DIGEST)
        self.assertNotIn("Job", self.created_kinds)
        self.assertIsNone(installation.active_job)
        # Its own policy is removed by uid, which needs no Lease.
        self.assertEqual(self.deleted_policies, [("status-test", "policy-uid")])
        self.assertEqual(self.store.holder(), "later-run")

    def test_a_refused_job_leaves_a_same_named_policy_another_run_created(self):
        # Between this run's policy create and its refused Job, another run
        # replaced the policy with its own of the same name.
        def replaced():
            self.policy_uid = "later-run-policy-uid"

        self.on_job_create = replaced
        self.job_failure = subprocess.CompletedProcess(
            ["kubectl"], 1, "", 'Error from server (Forbidden): error when creating "STDIN": exceeded quota',
        )
        installation = self.installation()
        stderr = io.StringIO()
        with redirect_stderr(stderr), self.assertRaisesRegex(OperationError, "kubectl create failed"):
            with installation.lock():
                installation.job("status", DIGEST)
        self.assertEqual(self.deleted_policies, [])
        self.assertIn("NetworkPolicy status-test", stderr.getvalue())

    def test_uncertain_job_creation_keeps_its_network_policy_and_lease(self):
        lost = subprocess.CompletedProcess(["kubectl"], 1, "", "unexpected EOF")
        server_timeout = subprocess.CompletedProcess(
            ["kubectl"], 1, "",
            "Error from server (Timeout): the server was unable to return a response in the time allotted, "
            "but may still be processing the request",
        )
        refused = subprocess.CompletedProcess(["kubectl"], 1, "", "Error from server (Forbidden): exceeded quota")
        # The Job can appear after the lookup, so an absent Job proves nothing
        # unless the API server refused the request.
        cases = {
            "timed out": (subprocess.TimeoutExpired(["kubectl"], 60), "", None),
            "connection lost": (lost, "", None),
            "server timed out": (server_timeout, "", None),
            "created without a response": (lost, "job.batch/status-test", None),
            "refused but present": (refused, "job.batch/status-test", None),
            "existence unknown": (refused, "", "synthetic lookup failure"),
        }
        for description, case in cases.items():
            with self.subTest(description=description):
                self.calls.clear()
                self.job_failure, self.existing_job, self.lookup_error = case
                installation = self.installation()
                stderr = io.StringIO()
                with redirect_stderr(stderr), self.assertRaisesRegex(OperationError, "^kubectl create (failed|timed out)"):
                    with installation.lock():
                        installation.job("status", DIGEST)
                self.assertFalse([entry for entry in self.calls if entry[0] == "delete"])
                self.assertIn("Lease directory-operator-lock retained while Job status-test", stderr.getvalue())
                if self.lookup_error:
                    self.assertIn("Check it before deleting NetworkPolicy status-test", stderr.getvalue())
                    self.assertIn("synthetic lookup failure", stderr.getvalue())

    def test_lease_release_failure_keeps_the_original_error(self):
        self.delete_error = ("--raw", "synthetic Lease failure")
        installation = self.installation()
        stderr = io.StringIO()

        def fail_while_locked():
            with installation.lock():
                raise OperationError("Original failure")

        with redirect_stderr(stderr):
            self.assertRaisesRegex(OperationError, "^Original failure$", fail_while_locked)
        self.assertIn("Lease directory-operator-lock was not released", stderr.getvalue())
        self.assertIn("synthetic Lease failure", stderr.getvalue())

    def test_lease_release_failure_after_success_is_raised(self):
        self.delete_error = ("--raw", "synthetic Lease failure")
        installation = self.installation()
        with self.assertRaisesRegex(OperationError, "Lease directory-operator-lock was not released.*synthetic Lease failure"):
            with installation.lock():
                pass

    def test_released_lease_names_its_uid_precondition(self):
        installation = self.installation()
        with installation.lock():
            pass
        deletes = [entry for entry in installation.kubectl.call_args_list if entry.args[0] == "delete"]
        self.assertEqual(len(deletes), 1)
        # Version 2 is the Lease as the renewal at acquisition stored it.
        self.assertEqual(json.loads(deletes[0].kwargs["data"])["preconditions"], {"uid": "lease-uid-1", "resourceVersion": "2"})

    def test_failed_job_whose_logs_cannot_be_read_holds_the_lease(self):
        self.args.operator_reference = "CHANGE-1"
        self.conditions = [{"type": "Failed", "status": "True"}]
        installation = self.installation()
        original = installation.kubectl.side_effect

        def unreadable_logs(command, *args, **kwargs):
            if command == "logs":
                raise OperationError("kubectl logs failed: container not found")
            return original(command, *args, **kwargs)

        installation.kubectl.side_effect = unreadable_logs
        stderr = io.StringIO()
        with redirect_stderr(stderr), self.assertRaisesRegex(OperationError, "kubectl logs failed"):
            with installation.lock():
                installation.job("apply-successor", DIGEST)
        lease = self.store.lease
        self.assertIsNotNone(lease)
        self.assertNotIn("leaseDurationSeconds", lease["spec"])
        self.assertEqual(lease["metadata"]["annotations"]["registrystack.org/held-for-job"], "status-test")
        self.assertIn("Lease directory-operator-lock retained while Job status-test", stderr.getvalue())

    def test_unreadable_report_of_a_complete_job_also_holds_the_lease(self):
        installation = self.installation()
        original = installation.kubectl.side_effect
        installation.kubectl.side_effect = (
            lambda command, *args, **kwargs: "not a report" if command == "logs" else original(command, *args, **kwargs)
        )
        with redirect_stderr(io.StringIO()), self.assertRaises(OperationError):
            with installation.lock():
                installation.job("apply-successor", DIGEST)
        self.assertEqual(self.store.lease["metadata"]["annotations"]["registrystack.org/held-for-job"], "status-test")

    def test_read_only_job_whose_logs_cannot_be_read_releases_the_lease(self):
        for kind in ("status", "plan", "doctor", "claim-status"):
            with self.subTest(kind=kind):
                self.conditions = [{"type": "Failed", "status": "True"}]
                installation = self.installation()
                original = installation.kubectl.side_effect

                def unreadable_logs(command, *args, original=original, **kwargs):
                    if command == "logs":
                        raise OperationError("kubectl logs failed: container not found")
                    return original(command, *args, **kwargs)

                installation.kubectl.side_effect = unreadable_logs
                with redirect_stderr(io.StringIO()), self.assertRaisesRegex(OperationError, "kubectl logs failed"):
                    with installation.lock():
                        installation.job(kind, DIGEST)
                self.assertIsNone(self.store.lease)

    def test_job_with_a_terminating_pod_is_not_finished(self):
        self.conditions = [{"type": "Failed", "status": "True"}]
        installation = self.installation()
        polls = iter([
            {"status": {"conditions": self.conditions, "terminating": 1}},
            {"status": {"conditions": self.conditions, "active": 1}},
            {"status": {"conditions": [{"type": "Complete", "status": "True"}]}},
        ])
        original = installation.kubectl.side_effect

        def polled(command, *args, **kwargs):
            if command == "get" and args[:3] == ("job", "status-test", "-o"):
                return json.dumps(next(polls))
            return original(command, *args, **kwargs)

        installation.kubectl.side_effect = polled
        with patch("stack_operator.time", SimpleNamespace(monotonic=lambda: 0.0, sleep=lambda seconds: None)):
            self.assertEqual(installation.job("status", DIGEST), (self.report, DIGEST))

    def test_a_held_lease_that_cannot_be_written_warns_that_it_will_expire(self):
        self.conditions = []
        installation = self.installation()
        stderr = io.StringIO()
        with patch("stack_operator.time", fake_clock()), redirect_stderr(stderr), self.assertRaises(OperationError):
            with installation.lock():
                # The fences before the Job renew the Lease. The write that
                # fails is the one that holds the Lease for the Job.
                self.on_job_create = lambda: self.store.fail(
                    "replace", CommandFailed("kubectl replace failed", "Error from server (Forbidden): no"))
                installation.job("status", DIGEST)
        self.assertIn("leaseDurationSeconds", self.store.lease["spec"])
        self.assertIn("expires", stderr.getvalue())
        self.assertIn("waits for Job status-test", stderr.getvalue())


class RenderJobTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        self.target = {
            "breg": {
                "enabled": True, "serve": True,
                "package": {"existingClaim": "successor", "expectedDigest": DIGEST},
                "operation": {"activeDeadlineSeconds": 900},
            },
            "appKit": {"enabled": True, "serve": True},
        }
        values = root / "values.json"
        values.write_text(json.dumps(self.target))
        self.args = SimpleNamespace(
            namespace="pilot", release="directory", kube_context="test-only", kubectl_bin="kubectl",
            helm_bin="helm", chart=root / "chart", values=values, timeout=2,
            operator_reference="CHANGE-42, approved=service owner",
        )
        self.job = {"kind": "Job", "metadata": {"annotations": {"registrystack.org/package-digest": DIGEST}}}

    def render(self, kind, overrides=None):
        installation = Installation(self.args)
        installation.kubectl = Mock(return_value=json.dumps(self.job))
        with patch("stack_operator.command_output", return_value="rendered") as helm:
            installation.render_job(kind, overrides)
        command = helm.call_args.args[0]
        return command, json.loads(helm.call_args.kwargs["data"])

    def test_bundle_submits_reviewed_jobs_with_only_the_name_and_reference_filled(self):
        self.args.bundle_review = self.args.values.parent
        operations = self.args.bundle_review / "operations"
        operations.mkdir()
        original_name = "directory-breg-review-apply-initial"
        labels = {"registry.stack/operation": "apply-initial", "registrystack.org/operation-id": "review-apply-initial"}
        job = {
            "kind": "Job",
            "metadata": {**self.job["metadata"], "name": original_name, "labels": labels},
            "spec": {"template": {
                "metadata": {"labels": labels},
                "spec": {"containers": [{
                    "name": "bregctl", "image": "pinned-image",
                    "args": ["apply", "--initial", "--expected-database-id", "reviewed-database",
                             "--operator-reference", "reviewed-change-reference"],
                }]},
            }},
        }
        policy = {
            "kind": "NetworkPolicy", "metadata": {"name": original_name, "labels": labels},
            "spec": {"podSelector": {"matchLabels": labels}, "ingress": []},
        }
        documents = json.dumps({"kind": "List", "items": [job, policy]})
        (operations / "breg-apply-initial.yaml").write_text(documents)
        installation = Installation(self.args)
        installation.kubectl = Mock(return_value=documents)
        with patch("stack_operator.command_output") as helm:
            actual_job, actual_policy, digest = installation.render_job("apply-initial")
            with self.assertRaisesRegex(OperationError, "use the ordinary operator path"):
                installation.render_job("apply-successor")
        helm.assert_not_called()
        installation.kubectl.assert_called_once_with("create", "--dry-run=client", "-f", "-", "-o", "json", data=documents)
        operation_id = actual_job["metadata"]["labels"]["registrystack.org/operation-id"]
        self.assertRegex(operation_id, r"^apply-initia-[0-9a-f]{8}$")
        new_name = f"directory-breg-{operation_id}"
        for resource in (job, policy):
            resource["metadata"]["name"] = new_name
        labels["registrystack.org/operation-id"] = operation_id
        job["spec"]["template"]["spec"]["containers"][0]["args"][-1] = self.args.operator_reference
        self.assertEqual((actual_job, actual_policy, digest), (job, policy, DIGEST))

    def test_reviewed_coordinator_activation_carries_only_the_command_line_reference(self):
        self.args.bundle_review = self.args.values.parent
        self.args.bundle_manifest_sha256 = "d" * 64
        operations = self.args.bundle_review / "operations"
        operations.mkdir()
        labels = {"registry.stack/operation": "apply-initial", "registrystack.org/operation-id": "review-apply-initial"}
        args = ["--format", "json", "--runtime-config", "/etc/registry-coordinator/runtime.yaml",
                "apply", "--initial-only", "--operator-reference", "reviewed-change-reference"]
        job = {
            "kind": "Job",
            "metadata": {**self.job["metadata"], "name": "directory-coordinator-review-apply-initial",
                         "namespace": "pilot", "labels": labels},
            "spec": {"template": {
                "metadata": {"labels": labels},
                "spec": {"containers": [{"name": "coordinatorctl", "image": "pinned-image", "args": args}]},
            }},
        }
        documents = json.dumps(job)
        (operations / "coordinator-apply-initial.yaml").write_text(documents)

        def render():
            installation = Installation(self.args)
            installation.kubectl = Mock(return_value=documents)
            with patch("stack_operator.command_output") as helm:
                rendered, _, _ = installation.render_job("apply-initial", product="coordinator")
            helm.assert_not_called()
            return rendered["spec"]["template"]["spec"]["containers"][0]["args"]

        self.assertEqual(render(), [*args[:-1], self.args.operator_reference])
        # Reopen reads the reviewed Job only to compare it with the retained
        # one, so it needs no reference and submits nothing.
        del self.args.operator_reference
        self.assertEqual(render(), args)
        for broken in ([*args[:-2]], [*args[:-1], "another-reference"]):
            with self.subTest(args=broken):
                job["spec"]["template"]["spec"]["containers"][0]["args"] = broken
                documents = json.dumps(job)
                (operations / "coordinator-apply-initial.yaml").write_text(documents)
                with self.assertRaisesRegex(OperationError, "reviewed initial activation must contain"):
                    render()

    def test_operation_jobs_render_with_breg_serving_disabled(self):
        for kind in ("status", "doctor", "plan", "claim-status", "claim-adopt", "apply-initial"):
            with self.subTest(kind=kind):
                command, values = self.render(kind)
                self.assertIs(values["breg"]["serve"], False)
                operation = values["breg"]["operation"]
                self.assertEqual((operation["enabled"], operation["kind"]), (True, kind))
                self.assertRegex(operation["name"], r"^[a-z0-9-]{1,21}$")
                self.assertEqual(operation["activeDeadlineSeconds"], 900)
                self.assertTrue(values["appKit"]["serve"])
                self.assertNotIn("--set", command)
                self.assertNotIn("--set-string", command)

    def test_operation_jobs_render_with_the_other_product_jobs_off(self):
        # A values file may leave another product's operation on; the chart
        # validates the whole values document, even for one template.
        for module in ("coordinator", "messaging", "documents", "casework", "evidence"):
            self.target[module] = {"enabled": True, "serve": True, "operation": {"enabled": True, "kind": "apply"}}
        self.args.values.write_text(json.dumps(self.target))
        _, values = self.render("status")
        for module in ("coordinator", "messaging", "documents", "casework", "evidence"):
            with self.subTest(module=module):
                self.assertIs(values[module]["operation"]["enabled"], False)
                self.assertEqual(values[module]["operation"]["kind"], "apply")
        self.assertEqual((values["breg"]["operation"]["enabled"], values["breg"]["operation"]["kind"]), (True, "status"))
        self.assertIs(values["breg"]["serve"], False)

    def test_operation_jobs_render_with_the_front_not_serving(self):
        # Session routes to BReg, and the chart refuses a serving front whose
        # upstream BReg does not serve, as it never does for a Job render.
        self.target["session"] = {"enabled": True, "serve": True}
        self.target["application"] = {"enabled": True, "serve": True}
        self.args.values.write_text(json.dumps(self.target))
        _, values = self.render("plan")
        self.assertIs(values["session"]["serve"], False)
        self.assertIs(values["application"]["serve"], False)
        self.assertTrue(values["appKit"]["serve"])

    def test_only_package_activations_carry_the_operator_reference(self):
        candidate = {"existingClaim": "candidate", "expectedDigest": OTHER_DIGEST}
        overrides = {"breg": {"package": {"existingClaim": "previous", "expectedDigest": DIGEST}, "operation": {"candidate": candidate}}}
        for kind, kind_overrides in (("apply-initial", None), ("apply-successor", overrides)):
            with self.subTest(kind=kind):
                command, values = self.render(kind, kind_overrides)
                self.assertEqual(values["breg"]["operation"]["operatorReference"], self.args.operator_reference)
                self.assertNotIn(self.args.operator_reference, " ".join(command))
        _, values = self.render("apply-successor", overrides)
        self.assertEqual(values["breg"]["operation"]["candidate"], candidate)
        self.assertEqual(values["breg"]["operation"]["activeDeadlineSeconds"], 900)
        self.assertEqual(values["breg"]["package"]["existingClaim"], "previous")
        for kind in ("status", "doctor", "plan", "claim-status", "claim-adopt"):
            with self.subTest(kind=kind):
                self.assertNotIn("operatorReference", self.render(kind)[1]["breg"]["operation"])

    def test_package_activation_without_a_reference_is_refused(self):
        del self.args.operator_reference
        with self.assertRaisesRegex(OperationError, "--operator-reference"):
            self.render("apply-initial")

    def test_only_the_command_line_supplies_the_operator_reference(self):
        self.target["breg"]["operation"]["operatorReference"] = "VALUES-FILE-REFERENCE"
        self.args.values.write_text(json.dumps(self.target))
        self.assertNotIn("operatorReference", self.render("plan")[1]["breg"]["operation"])
        operation = self.render("apply-initial")[1]["breg"]["operation"]
        self.assertEqual(operation["operatorReference"], self.args.operator_reference)
        del self.args.operator_reference
        with self.assertRaisesRegex(OperationError, "--operator-reference"):
            self.render("apply-initial")


class StopTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        self.target = {
            "breg": {"enabled": True, "serve": True, "package": {"existingClaim": "previous", "expectedDigest": OTHER_DIGEST}},
            "appKit": {"enabled": True, "serve": True},
        }
        values = root / "values.json"
        values.write_text(json.dumps(self.target))
        self.args = SimpleNamespace(
            namespace="pilot", release="directory", kube_context="test-only", kubectl_bin="kubectl",
            helm_bin="helm", chart=root / "chart", values=values, timeout=2,
        )
        self.recorded = release_values(self.target, serve=True)
        self.helm_calls = []
        self.pods = [{"status": {"phase": "Succeeded"}}]
        helm = patch("stack_operator.command_output", side_effect=self.helm)
        helm.start()
        self.addCleanup(helm.stop)

    def helm(self, args, label, data=None, timeout=60):
        self.helm_calls.append((args, label))
        self.recorded = json.loads(data)
        return ""

    def kubectl(self, command, *args, **kwargs):
        self.assertEqual((command, *args[:4]), ("get", "pods", "-l", "app.kubernetes.io/instance=directory", "-o"))
        self.assertEqual(args[4], "json")
        self.assertRegex(args[5], r"^--request-timeout=[1-9][0-9]*s$")
        return json.dumps({"items": self.pods})

    def installation(self, releases=({"name": "directory"},)):
        installation = Installation(self.args)
        installation.releases = Mock(return_value=list(releases))
        installation.values = Mock(side_effect=self.recorded_values)
        installation.kubectl = Mock(side_effect=self.kubectl)
        return installation

    def recorded_values(self, *, all_values=True):
        self.assertFalse(all_values)
        return copy.deepcopy(self.recorded)

    def test_stop_records_the_stopped_state_in_the_helm_release(self):
        self.installation().stop()
        self.assertEqual(len(self.helm_calls), 1)
        args, _ = self.helm_calls[0]
        self.assertEqual(args[:4], ["helm", "--kube-context", "test-only", "--namespace"])
        self.assertIn("upgrade", args)
        self.assertIn("--install", args)
        self.assertIn("--wait", args)
        self.assertNotIn("--force-conflicts", args)
        self.assertEqual(self.recorded, release_values(self.target, serve=False))
        # An interrupted install or reopen can resume from the stopped release.
        require_install_retry(self.target, self.recorded)

    def test_ordinary_stop_accepts_enabled_coordinator_held_stopped(self):
        self.target["coordinator"] = {"enabled": True, "serve": False}
        self.recorded = release_values(self.target, serve=True)
        self.installation().stop()
        self.assertEqual(self.recorded, release_values(self.target, serve=False))
        self.assertTrue(self.helm_calls)

    def test_stop_keeps_the_recorded_inputs_of_the_active_package(self):
        self.recorded = release_values({**self.target, "breg": {**self.target["breg"], "runtimeConfig": {"configMapName": "active"}}}, serve=True)
        self.installation().stop()
        self.assertEqual(self.recorded["breg"]["package"]["expectedDigest"], OTHER_DIGEST)
        self.assertEqual(self.recorded["breg"]["runtimeConfig"], {"configMapName": "active"})
        self.assertFalse(self.recorded["breg"]["serve"])

    def test_stopped_release_is_not_reapplied(self):
        self.recorded = release_values(self.target, serve=False)
        installation = self.installation()
        installation.stop()
        self.assertFalse(self.helm_calls)
        installation.kubectl.assert_called_once()

    def test_stop_timeout_holds_the_release_in_maintenance(self):
        self.pods = [{"status": {"phase": "Running"}}]
        with (
            patch("stack_operator.time", fake_clock()),
            self.assertRaisesRegex(OperationError, "Serving Pods did not terminate"),
        ):
            self.installation().stop()
        self.assertEqual(self.recorded, release_values(self.target, serve=False))

    def test_a_pod_poll_keeps_within_the_stop_budget(self):
        # A slow API answers an empty list only after the budget has run out.
        self.args.timeout = 5
        self.recorded = release_values(self.target, serve=False)
        now = [0.0]

        def sleep(seconds):
            now[0] += seconds

        polls = []

        def slow(command, *args, **kwargs):
            polls.append((5 - now[0], args[5], kwargs.get("timeout")))
            now[0] += 1.25 if len(polls) == 1 else 40
            return json.dumps({"items": [{"status": {"phase": "Running"}}] if len(polls) == 1 else []})

        installation = self.installation()
        installation.kubectl = Mock(side_effect=slow)
        with (
            patch("stack_operator.time", SimpleNamespace(monotonic=lambda: now[0], sleep=sleep)),
            self.assertRaisesRegex(OperationError, "Serving Pods did not terminate"),
        ):
            installation.stop()
        # Each poll's kubectl process gets no more than the budget left.
        self.assertEqual(polls, [(5, "--request-timeout=5s", 5), (1.75, "--request-timeout=2s", 1.75)])

    def test_a_poll_that_fails_after_the_deadline_reports_the_wait_state(self):
        # kubectl outlives the budget, so the stop names the state it left.
        self.args.timeout = 5
        self.recorded = release_values(self.target, serve=False)
        now = [0.0]

        def stalled(command, *args, **kwargs):
            now[0] += kwargs["timeout"]
            raise OperationError("kubectl get timed out. Inspect its state before retrying.")

        installation = self.installation()
        installation.kubectl = Mock(side_effect=stalled)
        with (
            patch("stack_operator.time", SimpleNamespace(monotonic=lambda: now[0], sleep=lambda seconds: None)),
            self.assertRaisesRegex(
                OperationError,
                r"^Serving Pods did not terminate\. The release is held in maintenance\. kubectl get timed out",
            ),
        ):
            installation.stop()

    def test_a_poll_answer_that_is_not_a_list_reports_the_wait_state(self):
        # A kubectl wrapper can succeed after printing something else first.
        self.recorded = release_values(self.target, serve=False)
        for answer in ("banner\n{\"items\": []}", "{}", "{\"items\": {}}", "{\"items\": [{\"status\": null}]}",
                       "{\"items\": [{\"status\": {\"phase\": []}}]}"):
            with self.subTest(answer=answer):
                installation = self.installation()
                installation.kubectl = Mock(return_value=answer)
                with (
                    patch("stack_operator.time", SimpleNamespace(monotonic=lambda: 0.0, sleep=lambda seconds: None)),
                    self.assertRaisesRegex(
                        OperationError,
                        r"^Serving Pods did not terminate\. The release is held in maintenance\. pods did not ",
                    ),
                ):
                    installation.stop()

    def test_a_poll_that_fails_within_the_budget_reports_the_wait_state(self):
        self.recorded = release_values(self.target, serve=False)
        installation = self.installation()
        installation.kubectl = Mock(side_effect=OperationError("kubectl get failed with exit 1."))
        with (
            patch("stack_operator.time", SimpleNamespace(monotonic=lambda: 0.0, sleep=lambda seconds: None)),
            self.assertRaisesRegex(
                OperationError,
                r"^Serving Pods did not terminate\. The release is held in maintenance\. kubectl get failed with exit 1\.$",
            ),
        ):
            installation.stop()

    def test_a_poll_that_cannot_start_or_decode_reports_the_wait_state(self):
        self.recorded = release_values(self.target, serve=False)
        for failure in (PermissionError(13, "Permission denied"),
                        UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte")):
            with self.subTest(failure=type(failure).__name__):
                installation = self.installation()
                installation.kubectl = Mock(side_effect=failure)
                with (
                    patch("stack_operator.time", SimpleNamespace(monotonic=lambda: 0.0, sleep=lambda seconds: None)),
                    self.assertRaisesRegex(
                        OperationError,
                        r"^Serving Pods did not terminate\. The release is held in maintenance\. pods could not be read: ",
                    ),
                ):
                    installation.stop()

    def test_a_pod_poll_sleeps_no_longer_than_the_budget_left(self):
        self.args.timeout = 3
        self.recorded = release_values(self.target, serve=False)
        self.pods = [{"status": {"phase": "Running"}}]
        now = [0.0]
        sleeps = []

        def sleep(seconds):
            sleeps.append(seconds)
            now[0] += seconds

        def answer(command, *args, **kwargs):
            now[0] += 2
            return self.kubectl(command, *args, **kwargs)

        installation = self.installation()
        installation.kubectl = Mock(side_effect=answer)
        with (
            patch("stack_operator.time", SimpleNamespace(monotonic=lambda: now[0], sleep=sleep)),
            self.assertRaisesRegex(OperationError, "Serving Pods did not terminate"),
        ):
            installation.stop()
        self.assertEqual(sleeps, [1])

    def test_stop_requires_a_helm_release(self):
        installation = self.installation(releases=())
        with self.assertRaisesRegex(OperationError, "no release to stop"):
            installation.stop()
        self.assertFalse(self.helm_calls)
        installation.kubectl.assert_not_called()


class FrontStopStartTest(StopTest):
    """Session and the application host stop first and start last."""

    def setUp(self):
        super().setUp()
        self.target["session"] = {"enabled": True, "serve": True}
        self.target["application"] = {"enabled": True, "serve": True}
        self.args.values.write_text(json.dumps(self.target))
        self.recorded = release_values(self.target, serve=True)
        self.applied = []
        # fake_clock advances on every reading, and each poll reads it three times.
        self.args.timeout = 30

    def helm(self, args, label, data=None, timeout=60):
        values = json.loads(data)
        self.applied.append({name: values[name]["serve"] for name in ("breg", "appKit", "session", "application")})
        return super().helm(args, label, data, timeout)

    def test_stop_records_the_stopped_state_in_the_helm_release(self):
        # The inherited checks hold with one Helm apply for the front and one for the products.
        self.installation().stop()
        self.assertEqual(len(self.helm_calls), 2)
        for args, _ in self.helm_calls:
            self.assertIn("--wait", args)
        self.assertEqual(self.recorded, release_values(self.target, serve=False))

    def test_stop_takes_the_front_down_before_the_products(self):
        self.installation().stop()
        self.assertEqual(self.applied, [
            {"breg": True, "appKit": True, "session": False, "application": False},
            {"breg": False, "appKit": False, "session": False, "application": False},
        ])
        self.assertEqual(self.recorded, release_values(self.target, serve=False))
        require_install_retry(self.target, self.recorded)

    def test_a_stop_interrupted_after_the_front_can_be_retried(self):
        self.recorded = release_values(self.target, serve=True)
        self.recorded["session"]["serve"] = self.recorded["application"]["serve"] = False
        require_install_retry(self.target, self.recorded)
        self.installation().stop()
        self.assertEqual(self.applied, [{"breg": False, "appKit": False, "session": False, "application": False}])

    def test_start_brings_the_front_up_after_the_products(self):
        self.recorded = release_values(self.target, serve=False)
        self.installation().apply_release(serve=True)
        self.assertEqual(self.applied, [
            {"breg": True, "appKit": True, "session": False, "application": False},
            {"breg": True, "appKit": True, "session": True, "application": True},
        ])

    FRONT_SELECTOR = "app.kubernetes.io/instance=directory,app.kubernetes.io/component in (session,application)"
    OWNED = {"meta.helm.sh/release-name": "directory", "meta.helm.sh/release-namespace": "pilot"}
    FOREIGN = {"meta.helm.sh/release-name": "other", "meta.helm.sh/release-namespace": "pilot"}

    # Front Deployments as (name, annotations) and ReplicaSet names that
    # Kubernetes still has.
    front_deployments = ()
    front_replicasets = ()
    # Names of front Deployments Kubernetes is already deleting.
    deleting = ()
    # Replaces the Deployment list answer when set.
    deployments_answer = None

    def kubectl(self, command, *args, **kwargs):
        self.assertNotEqual(command, "delete", "The operator deletes no front workload.")
        if args[2] != self.FRONT_SELECTOR:
            return super().kubectl(command, *args, **kwargs)
        if args[0] == "deployments":
            self.assertEqual((command, *args[:5]), ("get", "deployments", "-l", self.FRONT_SELECTOR, "-o", "json"))
            self.assertRegex(args[5], r"^--request-timeout=[1-9][0-9]*s$")
            self.assertLessEqual(kwargs["timeout"], self.args.timeout)
            if self.deployments_answer is not None:
                return self.deployments_answer()
            items = [{"metadata": {"name": name, "annotations": annotations}} for name, annotations in self.front_deployments]
            for item in items:
                if item["metadata"]["name"] in self.deleting:
                    item["metadata"]["deletionTimestamp"] = "2026-12-05T00:00:00Z"
            return json.dumps({"items": items})
        self.assertEqual((command, args[1], *args[3:5]), ("get", "-l", "-o", "json"))
        self.assertRegex(args[5], r"^--request-timeout=[1-9][0-9]*s$")
        if args[0] == "replicasets":
            return json.dumps({"items": [{"metadata": {"name": name}} for name in self.replicasets()]})
        self.assertEqual(args[0], "pods")
        return json.dumps({"items": self.front_pods()})

    def replicasets(self):
        return self.front_replicasets

    def front_pods(self):
        return []

    def hold_front_pod(self, polls):
        """Keep one front Pod Running, as during its termination, for the first polls."""
        self.front_polls = []

        def front_pods():
            self.front_polls.append(copy.deepcopy(self.applied))
            running = len(self.front_polls) <= polls
            return [{"status": {"phase": "Running"}}] if running else []

        self.front_pods = front_pods

    def front_off_recorded(self):
        # The first stop recorded front-off values before it was interrupted.
        self.recorded["session"]["serve"] = self.recorded["application"]["serve"] = False

    def test_a_retried_stop_refuses_an_owned_front_deployment_that_survived(self):
        # An API error during the first apply left the Session Deployment,
        # which the front-off values no longer render.
        self.front_off_recorded()
        self.front_deployments = (("directory-registry-stack-session", self.OWNED),)
        with (
            patch("stack_operator.time", fake_clock()),
            self.assertRaisesRegex(
                OperationError,
                r"Deployment directory-registry-stack-session .*The products still serve\..*"
                r"`kubectl --context test-only --namespace pilot delete deployment "
                r"directory-registry-stack-session`",
            ),
        ):
            self.installation().stop()
        self.assertEqual(self.applied, [])

    def test_the_surviving_front_command_quotes_the_operator_context(self):
        self.front_off_recorded()
        self.front_deployments = (("directory-registry-stack-session", self.OWNED),)
        self.args.kube_context = "staging east"
        with (
            patch("stack_operator.time", fake_clock()),
            self.assertRaisesRegex(OperationError, r"`kubectl --context 'staging east' --namespace pilot delete"),
        ):
            self.installation().stop()

    def test_a_failed_front_deployment_list_says_the_products_still_serve(self):
        self.front_off_recorded()

        def failed():
            raise OperationError("kubectl get failed with exit 1.")

        for answer, cause in (
            (failed, "kubectl get failed"), (lambda: "banner", "deployments did not produce JSON"),
            (lambda: '{"items": [{}]}', "deployments did not produce usable items"),
            (lambda: '{"items": [{"metadata": {"name": "x", "annotations": []}}]}',
             "deployments did not produce usable items"),
            (lambda: '{"items": [{"metadata": {"name": ""}}]}', "deployments did not produce usable items"),
            (lambda: '{"items": [{"metadata": {"name": "x", "deletionTimestamp": {}}}]}',
             "deployments did not produce usable items"),
        ):
            with self.subTest(cause=cause):
                self.deployments_answer = answer
                with (
                    patch("stack_operator.time", fake_clock()),
                    self.assertRaisesRegex(
                        OperationError, rf"^Could not check the front Deployments\. The products still serve\. {cause}",
                    ),
                ):
                    self.installation().stop()
                self.assertEqual(self.applied, [])

    def test_an_owned_front_deployment_being_deleted_is_waited_on(self):
        # Helm's deletion is under way, so its Pod's exit is what the stop waits for.
        self.front_off_recorded()
        self.front_deployments = (("directory-registry-stack-session", self.OWNED),)
        self.deleting = ("directory-registry-stack-session",)
        self.hold_front_pod(2)
        with patch("stack_operator.time", fake_clock()):
            self.installation().stop()
        self.assertEqual(len(self.front_polls), 3)
        self.assertEqual(self.applied, [{"breg": False, "appKit": False, "session": False, "application": False}])

    def test_a_front_deployment_of_another_owner_is_left_alone(self):
        # The same grouping labels on running workloads this release does not
        # own. The stop neither deletes nor names them, and their Pods hold the
        # front wait, so the products keep serving until an operator acts.
        self.front_off_recorded()
        self.front_deployments = (("other-app", self.FOREIGN), ("hand-made", {}))
        self.front_replicasets = ("other-app-5d9", "hand-made-7c4")
        self.front_pods = lambda: [{"status": {"phase": "Running"}}, {"status": {"phase": "Running"}}]
        with (
            patch("stack_operator.time", fake_clock()),
            self.assertRaisesRegex(
                OperationError, r"^Session and application host Pods did not terminate\. The products still serve\.$",
            ),
        ):
            self.installation().stop()
        self.assertEqual(self.applied, [])

    def test_the_front_wait_holds_while_a_replicaset_remains(self):
        # Helm's background deletion removed the Deployment, but its
        # ReplicaSet can still start a Pod while the Pod list is empty.
        self.front_off_recorded()
        polls = []

        def replicasets():
            polls.append(copy.deepcopy(self.applied))
            return () if len(polls) > 2 else ("directory-registry-stack-session-7c4",)

        self.replicasets = replicasets
        with patch("stack_operator.time", fake_clock()):
            self.installation().stop()
        self.assertEqual(polls, [[], [], []])
        self.assertEqual(self.applied, [{"breg": False, "appKit": False, "session": False, "application": False}])

    def test_a_replicaset_that_stays_holds_the_products_serving(self):
        self.front_off_recorded()
        self.front_replicasets = ("directory-registry-stack-session-7c4",)
        with (
            patch("stack_operator.time", fake_clock()),
            self.assertRaisesRegex(OperationError, "Session and application host Pods did not terminate"),
        ):
            self.installation().stop()
        self.assertEqual(self.applied, [])

    def test_stop_waits_for_the_front_pods_before_stopping_the_products(self):
        self.args.timeout = 30
        self.hold_front_pod(polls=2)
        with patch("stack_operator.time", fake_clock()):
            self.installation().stop()
        front_off = {"breg": True, "appKit": True, "session": False, "application": False}
        # While the front Pod still runs, BReg and the other products keep serving.
        self.assertEqual(self.front_polls, [[front_off]] * 3)
        self.assertEqual(self.applied[1], {"breg": False, "appKit": False, "session": False, "application": False})

    def test_a_retried_stop_waits_for_the_front_pods_too(self):
        self.args.timeout = 30
        self.recorded["session"]["serve"] = self.recorded["application"]["serve"] = False
        self.hold_front_pod(polls=1)
        with patch("stack_operator.time", fake_clock()):
            self.installation().stop()
        self.assertEqual(self.front_polls, [[], []])
        self.assertEqual(self.applied, [{"breg": False, "appKit": False, "session": False, "application": False}])

    def test_a_failed_front_poll_says_the_products_still_serve(self):
        self.front_pods = Mock(side_effect=OperationError("kubectl get timed out."))
        with (
            patch("stack_operator.time", fake_clock()),
            self.assertRaisesRegex(
                OperationError, r"^Session and application host Pods did not terminate\. The products still serve\. kubectl get timed out\.$",
            ),
        ):
            self.installation().stop()
        self.assertEqual(self.applied, [{"breg": True, "appKit": True, "session": False, "application": False}])

    def test_a_front_poll_that_cannot_start_or_decode_says_the_products_still_serve(self):
        for failure in (PermissionError(13, "Permission denied"),
                        UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte")):
            with self.subTest(failure=type(failure).__name__):
                self.recorded = release_values(self.target, serve=True)
                self.applied = []
                self.front_pods = Mock(side_effect=failure)
                with (
                    patch("stack_operator.time", fake_clock()),
                    self.assertRaisesRegex(
                        OperationError, r"^Session and application host Pods did not terminate\. The products still serve\. "
                        r"pods could not be read: ",
                    ),
                ):
                    self.installation().stop()
                self.assertEqual(self.applied, [{"breg": True, "appKit": True, "session": False, "application": False}])

    def test_a_front_pod_with_an_unusable_phase_says_the_products_still_serve(self):
        self.front_pods = lambda: [{"status": {"phase": []}}]
        with (
            patch("stack_operator.time", fake_clock()),
            self.assertRaisesRegex(
                OperationError, r"^Session and application host Pods did not terminate\. The products still serve\. "
                r"pods did not produce usable items\.$",
            ),
        ):
            self.installation().stop()
        self.assertEqual(self.applied, [{"breg": True, "appKit": True, "session": False, "application": False}])

    def test_front_pods_that_do_not_exit_hold_the_products_serving(self):
        self.hold_front_pod(polls=10**6)
        with (
            patch("stack_operator.time", fake_clock()),
            self.assertRaisesRegex(OperationError, "Session and application host Pods did not terminate"),
        ):
            self.installation().stop()
        self.assertEqual(self.applied, [{"breg": True, "appKit": True, "session": False, "application": False}])

    def test_reapplying_a_serving_release_keeps_the_front_up(self):
        # An exact re-apply, such as an upgrade retry after the final Helm apply
        # succeeded, must not recreate Session and sign everyone out.
        self.installation().apply_release(serve=True)
        self.assertEqual(self.applied, [{"breg": True, "appKit": True, "session": True, "application": True}])

    def test_a_held_install_keeps_the_front_down(self):
        self.installation().apply_release(serve=False)
        self.assertEqual(self.applied, [{"breg": False, "appKit": False, "session": False, "application": False}])

    def test_release_values_keep_coordinator_messaging_and_documents_jobs_off(self):
        # Their Jobs render whenever operation.enabled is set, serving or not.
        target = {
            "breg": {"enabled": True, "serve": True},
            "coordinator": {"enabled": True, "serve": True, "operation": {"enabled": True, "kind": "apply"}},
            "messaging": {"enabled": True, "serve": True, "operation": {"enabled": True, "kind": "apply"}},
            "documents": {"enabled": True, "serve": True, "operation": {"enabled": True, "kind": "apply"}},
        }
        for serve in (True, False):
            values = release_values(target, serve=serve)
            self.assertIs(values["coordinator"]["operation"]["enabled"], False)
            self.assertIs(values["messaging"]["operation"]["enabled"], False)
            self.assertIs(values["documents"]["operation"]["enabled"], False)
            self.assertEqual(values["documents"]["operation"]["kind"], "apply")
            self.assertEqual(values["coordinator"]["operation"]["kind"], "apply")
        # Values without them, such as a recorded release, gain no keys.
        values = release_values({"breg": {"enabled": True, "serve": True}}, serve=True)
        self.assertNotIn("coordinator", values)
        self.assertNotIn("messaging", values)
        self.assertNotIn("documents", values)

    def test_a_release_without_the_front_is_unchanged(self):
        target = {"breg": {"enabled": True, "serve": True}, "session": {"enabled": False, "serve": True}}
        self.assertEqual(release_values(target, serve=False)["session"], {"enabled": False, "serve": True})
        self.assertNotIn("session", release_values({"breg": {"enabled": True, "serve": True}}, serve=False))


class CommandOutputTest(unittest.TestCase):
    def failure(self, script, data=None):
        with self.assertRaises(OperationError) as raised:
            command_output([sys.executable, "-I", "-c", script], "Synthetic step", data=data)
        return str(raised.exception)

    def test_failure_reports_the_last_error_lines_without_stdin(self):
        message = self.failure(
            "import sys\nsys.stdin.read()\nfor number in range(30):\n    print(f'diagnostic {number}', file=sys.stderr)\nsys.exit(3)",
            data="stdin-only-credential",
        )
        self.assertIn("Synthetic step failed with exit 3", message)
        lines = message.splitlines()
        self.assertIn("diagnostic 29", lines)
        self.assertIn("diagnostic 10", lines)
        self.assertNotIn("diagnostic 9", lines)
        self.assertNotIn("stdin-only-credential", message)

    def test_error_output_is_bounded_and_printable(self):
        message = self.failure("import sys\nprint('\\x1b[2J' + 'x' * 20000, file=sys.stderr)\nsys.exit(1)")
        self.assertLess(len(message), 2500)
        self.assertNotIn("\x1b", message)
        self.assertTrue(message.endswith("x"))

    def test_quiet_failure_keeps_the_short_message(self):
        self.assertEqual(
            self.failure("import sys\nsys.exit(4)"),
            "Synthetic step failed with exit 4. Inspect the selected resource.",
        )

    def test_timeout_reports_the_error_output_so_far(self):
        script = "import sys, time\nprint('waiting for the API server', file=sys.stderr, flush=True)\ntime.sleep(30)"
        with self.assertRaises(OperationError) as raised:
            command_output([sys.executable, "-I", "-c", script], "Synthetic step", timeout=1)
        message = str(raised.exception)
        self.assertIn("Synthetic step timed out", message)
        self.assertIn("waiting for the API server", message.splitlines())


class UpgradeRetryTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        self.chart = root / "chart.tgz"
        self.chart.write_bytes(b"reviewed chart")
        self.args = SimpleNamespace(
            namespace="pilot", release="directory", database_id="registry-test-db",
            kube_context="test-only", kubectl_bin="kubectl", helm_bin="helm",
            chart=self.chart, values=root / "values.json", backup_receipt=root / "backup.json",
            timeout=5, max_backup_age_hours=26, action="upgrade", operator_reference="CHANGE-1",
        )
        self.target = {
            "breg": {"package": {"existingClaim": "successor", "expectedDigest": DIGEST}},
            "appKit": {"enabled": True, "image": {"digest": OTHER_DIGEST}},
        }
        self.deployed = {"breg": {"package": {"existingClaim": "previous", "expectedDigest": OTHER_DIGEST}}}
        self.status = {
            "ok": True, "command": "status", "databaseId": self.args.database_id,
            "activePackageDigest": OTHER_DIGEST, "activationId": "previous-activation",
            "roleMode": "split", "maintenanceStatus": "ready", "maintenanceTargetPackageDigest": None,
            "ledger": [{
                "activationId": "previous-activation", "packageDigest": OTHER_DIGEST,
                "predecessorPackageDigest": None, "applyOrder": 1, "outcome": "applied",
            }],
        }
        self.backup_receipt(OTHER_DIGEST, "previous-activation")
        self.record = None
        self.helm_inputs = []
        self.fail_helm = True
        self.record_helm_before_failure = False
        self.helm_labels = ("Apply Helm release",)
        self.serving_renders = []
        self.release_status = "deployed"
        self.manifest = None
        helm = patch("stack_operator.command_output", side_effect=self.helm)
        helm.start()
        self.addCleanup(helm.stop)

    def backup_receipt(self, digest, activation_id, namespace="pilot", captured_at=None):
        self.args.backup_receipt.write_text(json.dumps({
            "namespace": namespace, "release": self.args.release, "databaseId": self.args.database_id,
            "packageDigest": digest, "activationId": activation_id, "snapshotId": "c" * 64,
            "manifestSha256": "d" * 64, "capturedAt": (captured_at or datetime.now(timezone.utc)).isoformat(),
        }))

    def installation(self, values=None, action="upgrade"):
        self.args.values.write_text(json.dumps(self.target if values is None else values))
        installation = Installation(SimpleNamespace(**{**vars(self.args), "action": action}))
        installation.releases = Mock(side_effect=lambda: [{"revision": "1", "status": self.release_status}])
        installation.values = Mock(side_effect=lambda **kwargs: self.deployed)
        installation.stop = Mock()
        installation.job = Mock(side_effect=self.job)
        installation.kubectl = Mock(side_effect=self.kubectl)
        installation.stage_bundle_configmaps = Mock()
        return installation

    def kubectl(self, command, *args, data=None, **kwargs):
        if command == "get" and args[0] == "configmap":
            return "" if self.record is None else json.dumps(self.record)
        if command == "create":
            self.assertIsNone(self.record)
            self.record = json.loads(data)
            self.assertEqual(self.record["kind"], "ConfigMap")
            self.record["metadata"]["uid"] = "checkpoint-uid"
            return json.dumps(self.record)
        if command == "delete":
            self.assertEqual(json.loads(data)["preconditions"], {"uid": "checkpoint-uid"})
            self.record = None
            return ""
        raise self.failureException(f"Unexpected Kubernetes command {command}")

    def job(self, kind, digest, overrides=None):
        if kind == "status":
            return copy.deepcopy(self.status), digest
        if kind == "plan":
            pending = digest != self.status["activePackageDigest"]
            return {
                "ok": True, "command": "plan", "packageDigest": digest, "roleMode": "split",
                "activePackageDigest": self.status["activePackageDigest"], "pending": pending,
                "activation": "successor" if pending else "none",
            }, digest
        if kind == "apply-successor":
            self.assertEqual(len(self.status["ledger"]), 1)
            self.status.update(activePackageDigest=digest, activationId="successor-activation")
            self.status["ledger"].append({
                "activationId": "successor-activation", "packageDigest": digest,
                "predecessorPackageDigest": OTHER_DIGEST, "applyOrder": 2, "outcome": "applied",
            })
        else:
            self.assertEqual(kind, "doctor")
        return {"ok": True}, digest

    @staticmethod
    def rendered(chart, values):
        """What Helm renders: a function of the chart bytes and the values."""
        chart_file = chart / "Chart.yaml" if chart.is_dir() else chart
        return f"# {hashlib.sha256(chart_file.read_bytes()).hexdigest()}\n{json.dumps(values, sort_keys=True)}\n"

    def helm(self, args, label, data=None, timeout=60):
        if label == "Render the serving release":
            self.assertEqual(args[5], "template")
            # Serving release values: no operation Job and nothing held.
            values = json.loads(data)
            self.assertEqual(values, release_values(values, serve=True))
            self.serving_renders.append(Path(args[7]))
            return self.rendered(Path(args[7]), values)
        if label == "Read the deployed Helm manifest":
            self.assertEqual(args[5:7], ["get", "manifest"])
            return self.manifest or ""
        self.assertIn(label, self.helm_labels)
        values = json.loads(data)
        chart = Path(args[args.index("--install") + 2])
        chart_file = chart / "Chart.yaml" if chart.is_dir() else chart
        self.helm_inputs.append((chart_file.read_bytes(), values))
        if self.fail_helm:
            self.fail_helm = False
            if self.record_helm_before_failure:
                self.deployed = values
            raise OperationError("Interrupted before Helm completed")
        self.deployed = values
        self.manifest = self.rendered(chart, values)
        return ""

    def interrupt(self):
        with self.assertRaisesRegex(OperationError, "Interrupted before Helm completed"):
            self.installation().apply()
        self.assertEqual(len(self.status["ledger"]), 2)

    def assert_changed_retry_refused(self, values=None):
        retry = self.installation(values)
        with self.assertRaisesRegex(OperationError, "original chart and values"):
            retry.apply()
        retry.job.assert_not_called()
        retry.stop.assert_not_called()
        self.assertEqual(len(self.helm_inputs), 1)

    def test_successor_activation_without_a_reference_refuses_before_any_change(self):
        self.args.operator_reference = None
        installation = self.installation()
        with self.assertRaisesRegex(OperationError, "--operator-reference"):
            installation.apply()
        installation.stage_bundle_configmaps.assert_not_called()
        installation.stop.assert_not_called()
        self.assertIsNone(self.record)
        self.assertEqual(self.helm_inputs, [])
        self.assertEqual(len(self.status["ledger"]), 1)

    def test_upgrade_that_keeps_the_package_needs_no_reference(self):
        self.args.operator_reference = None
        self.fail_helm = False
        self.target["breg"]["package"] = copy.deepcopy(self.deployed["breg"]["package"])
        status = self.installation().apply()
        self.assertEqual(status["activePackageDigest"], OTHER_DIGEST)
        self.assertEqual(len(self.status["ledger"]), 1)
        self.assertIsNone(self.record)

    def test_the_successor_jobs_alone_read_the_active_runtime_written_for_the_new_release(self):
        self.fail_helm = False
        self.deployed["breg"]["runtimeConfig"] = {"configMapName": "active"}
        self.target["breg"]["runtimeConfig"] = {"configMapName": "successor"}
        written = {"configMapName": "active-for-new-release"}
        self.target["breg"]["operation"] = {"activeRuntimeConfig": written}
        installation = self.installation()
        installation.apply()
        overrides = {call.args[0]: call.args[2] for call in installation.job.call_args_list if len(call.args) > 2 and call.args[2]}
        self.assertEqual(set(overrides), {"plan", "apply-successor"})
        for kind, override in overrides.items():
            self.assertEqual(override["breg"]["runtimeConfig"], written, kind)
            self.assertEqual(override["breg"]["package"], {"existingClaim": "previous", "expectedDigest": OTHER_DIGEST}, kind)
        self.assertEqual(self.deployed["breg"]["runtimeConfig"], {"configMapName": "successor"})

    def test_ordinary_upgrade_accepts_enabled_coordinator_held_stopped(self):
        coordinator = {"enabled": True, "serve": False}
        self.target["coordinator"] = coordinator.copy()
        self.deployed["coordinator"] = coordinator.copy()
        self.args.operator_reference = None
        self.fail_helm = False
        self.target["breg"]["package"] = copy.deepcopy(self.deployed["breg"]["package"])
        status = self.installation().apply()
        self.assertEqual(status["activePackageDigest"], OTHER_DIGEST)
        self.assertEqual(self.deployed, release_values(self.target, serve=True))

    def test_finished_upgrade_says_so_before_the_receipt_check(self):
        self.fail_helm = False
        self.installation().apply()
        applied = len(self.helm_inputs)
        # A Lease left behind made the operator run the same upgrade again.
        retry = self.installation()
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            self.assertIsNone(retry.apply())
        self.assertEqual(stdout.getvalue(), f"BReg already serves {DIGEST}. Nothing to do.\n")
        retry.stop.assert_not_called()
        self.assertEqual([call.args[0] for call in retry.job.call_args_list], ["status", "doctor"])
        self.assertEqual(len(self.helm_inputs), applied)
        self.assertIsNone(self.record)

    def test_failed_final_helm_apply_is_not_reported_as_finished(self):
        self.fail_helm = False
        self.installation().apply()
        # The last Helm apply stored the target values but timed out.
        self.release_status = "failed"
        with self.assertRaisesRegex(OperationError, "current installation and activation"):
            self.installation().apply()

    def test_changed_chart_with_the_same_values_is_not_reported_as_finished(self):
        self.fail_helm = False
        self.installation().apply()
        self.chart.write_bytes(b"reviewed chart with a template fix")
        with self.assertRaisesRegex(OperationError, "current installation and activation"):
            self.installation().apply()

    def test_ledger_target_without_helm_serving_it_keeps_the_receipt_check(self):
        self.fail_helm = False
        self.installation().apply()
        self.deployed = release_values(self.target, serve=False)
        with self.assertRaisesRegex(OperationError, "current installation and activation"):
            self.installation().apply()

    def test_retry_after_the_backup_window_resumes_with_the_original_receipt(self):
        self.backup_receipt(OTHER_DIGEST, "previous-activation", captured_at=datetime.now(timezone.utc) - timedelta(hours=2))
        self.interrupt()
        self.args.max_backup_age_hours = 1
        self.installation().apply()
        self.assertEqual(len(self.status["ledger"]), 2)
        self.assertIsNone(self.record)
        self.assertEqual(self.deployed, release_values(self.target, serve=True))

    def test_retry_after_the_backup_window_refuses_a_new_receipt(self):
        self.interrupt()
        self.backup_receipt(OTHER_DIGEST, "previous-activation")
        retry = self.installation()
        with self.assertRaisesRegex(OperationError, "original backup receipt"):
            retry.apply()
        retry.stop.assert_not_called()

    def test_post_commit_retry_refuses_changed_image(self):
        self.interrupt()
        changed = copy.deepcopy(self.target)
        changed["appKit"]["image"]["digest"] = DIGEST
        self.assert_changed_retry_refused(changed)

    def test_post_commit_retry_refuses_changed_chart(self):
        self.interrupt()
        self.chart.write_bytes(b"different chart")
        self.assert_changed_retry_refused()

    def test_exact_retry_preserves_backup_checks_and_allows_a_later_application_upgrade(self):
        self.interrupt()
        receipt = self.args.backup_receipt.read_bytes()
        self.backup_receipt(OTHER_DIGEST, "previous-activation", namespace="wrong-target")
        with self.assertRaisesRegex(OperationError, "current installation and activation"):
            self.installation().apply()
        self.assertEqual(len(self.helm_inputs), 1)
        self.args.backup_receipt.write_bytes(receipt)
        reordered = dict(reversed(tuple(self.target.items())))
        self.assertEqual(self.installation(reordered).apply()["activationId"], "successor-activation")
        self.assertEqual(self.helm_inputs[0], self.helm_inputs[1])
        self.assertIsNone(self.record)

        changed = copy.deepcopy(self.target)
        changed["appKit"]["image"]["digest"] = DIGEST
        self.backup_receipt(DIGEST, "successor-activation")
        self.assertEqual(self.installation(changed).apply()["activationId"], "successor-activation")
        self.assertEqual(self.helm_inputs[-1][1]["appKit"]["image"]["digest"], DIGEST)
        self.assertEqual(len(self.status["ledger"]), 2)

    def test_retry_refuses_a_different_valid_predecessor_backup(self):
        self.interrupt()
        receipt = json.loads(self.args.backup_receipt.read_bytes())
        receipt["snapshotId"] = "e" * 64
        self.args.backup_receipt.write_text(json.dumps(receipt))
        retry = self.installation()
        with self.assertRaisesRegex(OperationError, "original backup receipt"):
            retry.apply()
        retry.stop.assert_not_called()
        self.assertEqual(len(self.helm_inputs), 1)

    def test_confirmed_checkpoint_removal_recovers_a_lost_delete_response(self):
        self.fail_helm = False
        upgrade = self.installation()

        def lost_response(command, *args, **kwargs):
            result = self.kubectl(command, *args, **kwargs)
            if command == "delete":
                raise OperationError("Kubernetes did not return the delete response")
            return result

        upgrade.kubectl.side_effect = lost_response
        self.assertEqual(upgrade.apply()["activationId"], "successor-activation")
        self.assertIsNone(self.record)
        self.assertEqual(len(self.helm_inputs), 1)

    def test_retry_after_helm_saved_successor_uses_original_predecessor(self):
        self.record_helm_before_failure = True
        self.interrupt()
        with self.assertRaisesRegex(OperationError, "Use upgrade"):
            self.installation(action="install").apply()
        self.assertEqual(self.installation().apply()["activationId"], "successor-activation")
        self.assertEqual(len(self.status["ledger"]), 2)
        self.assertEqual(self.helm_inputs[0], self.helm_inputs[1])

    def test_resume_skips_the_stop_when_helm_already_serves_the_committed_target(self):
        self.record_helm_before_failure = True
        self.interrupt()
        retry = self.installation()
        self.assertEqual(retry.apply()["activationId"], "successor-activation")
        retry.stop.assert_not_called()
        self.assertEqual(self.helm_inputs[0], self.helm_inputs[1])

    def test_retry_after_the_final_apply_keeps_a_serving_front_up(self):
        # Re-creating Session would sign everyone out, so an exact serving
        # release is applied as it is.
        self.target["session"] = {"enabled": True, "serve": True}
        self.target["application"] = {"enabled": True, "serve": True}
        self.helm_labels = ("Apply Helm release", "Apply Helm release before Session and the application host")
        self.fail_helm = False
        first = self.installation()
        first.remove_upgrade_record = Mock(side_effect=OperationError("Lost the delete response"))
        with self.assertRaisesRegex(OperationError, "Lost the delete response"):
            first.apply()
        self.assertEqual(self.deployed, release_values(self.target, serve=True))
        applied = len(self.helm_inputs)
        retry = self.installation()
        self.assertEqual(retry.apply()["activationId"], "successor-activation")
        retry.stop.assert_not_called()
        self.assertEqual([values for _, values in self.helm_inputs[applied:]], [release_values(self.target, serve=True)])
        self.assertIsNone(self.record)

    def test_resume_stops_while_helm_records_the_predecessor(self):
        self.interrupt()
        retry = self.installation()
        self.assertEqual(retry.apply()["activationId"], "successor-activation")
        retry.stop.assert_called_once_with()
        self.assertEqual(len(self.status["ledger"]), 2)

    def test_failed_checkpoint_creation_leaves_the_predecessor_intact(self):
        upgrade = self.installation()

        def unavailable(command, *args, **kwargs):
            if command == "create":
                raise OperationError("Upgrade checkpoint unavailable")
            return self.kubectl(command, *args, **kwargs)

        upgrade.kubectl.side_effect = unavailable
        with self.assertRaisesRegex(OperationError, "Upgrade checkpoint unavailable"):
            upgrade.apply()
        upgrade.stop.assert_not_called()
        self.assertEqual(len(self.status["ledger"]), 1)
        self.assertFalse(self.helm_inputs)

    def test_post_commit_retry_requires_a_recorded_target(self):
        self.interrupt()
        self.record = None
        retry = self.installation()
        with self.assertRaisesRegex(OperationError, "no recorded upgrade"):
            retry.apply()
        retry.stop.assert_not_called()
        self.assertEqual(len(self.helm_inputs), 1)

    def test_chart_directory_is_staged_before_the_migration(self):
        directory = self.chart.parent / "chart"
        directory.mkdir()
        chart_file = directory / "Chart.yaml"
        chart_file.write_bytes(b"reviewed chart")
        self.args.chart = directory
        upgrade = self.installation()

        def edit_source_after_commit(kind, digest, overrides=None):
            if kind == "apply-successor":
                self.assertTrue(self.record["immutable"])
                self.assertNotIn("appKit", self.record["data"])
                result = self.job(kind, digest, overrides)
                chart_file.write_bytes(b"edited after commit")
                return result
            return self.job(kind, digest, overrides)

        upgrade.job.side_effect = edit_source_after_commit
        with self.assertRaisesRegex(OperationError, "Interrupted before Helm completed"):
            upgrade.apply()
        self.assertEqual(self.helm_inputs[0][0], b"reviewed chart")
        # The serving render checked the staged copy, not the source directory.
        self.assertEqual(len(self.serving_renders), 1)
        self.assertNotEqual(self.serving_renders[0], directory)
        self.assert_changed_retry_refused()


class CommandLineTest(unittest.TestCase):
    """Run the operator command line against kubectl and Helm doubles of a restore target."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        (self.root / "chart").mkdir()
        self.target = {
            "breg": {"enabled": True, "serve": True, "package": {"existingClaim": "restored-package", "expectedDigest": DIGEST}},
            "appKit": {"enabled": True, "serve": True},
        }
        self.restore_target()
        commands = patch("stack_operator.command_output", side_effect=self.command)
        commands.start()
        self.addCleanup(commands.stop)

    def restore_target(self):
        """A logical restore whose instance claim still names the source database."""
        self.releases = []
        self.deployed = None
        self.upgrade_record = None
        self.claim = {
            "live": {"systemIdentifier": "7300000000000000001", "databaseOid": 16401},
            "claim": {"systemIdentifier": "7300000000000000000", "databaseOid": 16400, "epoch": 7, "claimedAt": "2026-11-20T10:00:00Z"},
            "matches": False,
        }
        self.reported_database_id = "registry-test-db"
        self.maintenance = "ready"
        self.failing_claims = 0
        self.failing_doctors = 0
        self.failing_applies = 0
        self.pods = []
        self.events = []
        self.operations = {}
        self.policies = {}
        self.store = FakeLease()
        self.history = []
        self.write_receipt()

    def physical_copy(self):
        """A physical restore, which keeps the identity its instance claim names."""
        self.restore_target()
        self.claim["claim"].update(self.claim["live"])
        self.claim["matches"] = True

    def adoptions(self):
        """Each kind of copy with the command that adopts it."""
        return (
            (self.restore_target, (*ADOPT_RESTORED, "--backup-receipt", str(self.receipt))),
            (self.physical_copy, ADOPT_PHYSICAL),
        )

    def release(self, *, serve):
        """An existing Helm release of the staged package."""
        self.releases = [{"name": "directory"}]
        self.deployed = release_values(self.target, serve=serve)

    def write_receipt(self, **overrides):
        """The receipt of the bundle the restored database came from."""
        self.receipt = self.root / "backup-receipt.json"
        self.receipt.write_text(json.dumps({
            "namespace": "source-namespace", "release": "source-release", "databaseId": "registry-test-db",
            "packageDigest": DIGEST, "activationId": RESTORED_ACTIVATION,
            "capturedAt": "2026-11-20T12:00:00+00:00", **overrides,
        }))

    def adopt_restored(self):
        return self.run_operator(*ADOPT_RESTORED, "--backup-receipt", str(self.receipt))

    def run_operator(self, *action, values=None):
        path = self.root / "values.json"
        path.write_text(json.dumps(self.target if values is None else values))
        argv = [
            "stack_operator.py", "--kube-context", "restore-target", "--namespace", "directory",
            "--release", "directory", "--database-id", "registry-test-db", "--values", str(path),
            "--chart", str(self.root / "chart"), "--helm-bin", "helm", "--kubectl-bin", "kubectl", "--timeout", "5",
            *action,
        ]
        stdout, stderr, code = io.StringIO(), io.StringIO(), 0
        with patch.object(sys, "argv", argv), redirect_stdout(stdout), redirect_stderr(stderr):
            try:
                main()
            except SystemExit as error:
                code = error.code
        return code, stdout.getvalue(), stderr.getvalue()

    def command(self, args, label, data=None, timeout=60):
        tool, (verb, *rest) = args[0], args[5:]
        context = {"helm": "--kube-context", "kubectl": "--context"}[tool]
        self.assertEqual(args[1:5], [context, "restore-target", "--namespace", "directory"])
        return (self.helm if tool == "helm" else self.kubectl)(verb, rest, data)

    def adopted_copy(self):
        """A restored copy that was already adopted and serves, with Helm history to roll back to."""
        self.claim["matches"] = True
        self.deployed = release_values(self.target, serve=True)
        self.history = [
            {"revision": 4, "status": "superseded"}, {"revision": 5, "status": "deployed"},
            {"revision": 6, "status": "pending-upgrade"},
        ]

    def helm(self, verb, args, data):
        if verb == "list" and "--all" in args:
            # Helm 4 lists every status by default and has no --all flag.
            raise CommandFailed("Read the Helm release state failed with exit 1.", "Error: unknown flag: --all")
        if verb == "list" and "--pending" in args:
            self.events.append("helm release state")
            return json.dumps([item for item in self.releases if str(item.get("status", "")).startswith("pending-")])
        if verb == "list":
            self.events.append("helm list")
            return json.dumps(self.releases)
        if verb == "history":
            self.events.append("helm history")
            return json.dumps(self.history)
        if verb == "get":
            self.events.append("helm get values")
            return json.dumps(self.deployed)
        if verb == "template" and "--show-only" not in args:
            self.assertIs(json.loads(data)["breg"]["serve"], True)
            self.events.append("helm template serving")
            return ""
        if verb == "template":
            values = json.loads(data)
            operation = values["breg"]["operation"]
            self.assertIs(values["breg"]["serve"], False)
            self.assertNotIn("operatorReference", operation)
            self.operations[operation["name"]] = operation["kind"]
            metadata = {"name": operation["name"]}
            annotations = {"registrystack.org/package-digest": values["breg"]["package"]["expectedDigest"]}
            job = {"apiVersion": "batch/v1", "kind": "Job", "metadata": {**metadata, "annotations": annotations}}
            policy = {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": metadata}
            return f"{json.dumps(job)}\n{json.dumps(policy)}"
        self.assertEqual((verb, args[0]), ("upgrade", "--install"))
        self.events.append("helm upgrade")
        self.deployed = json.loads(data)
        self.releases = [{"name": "directory"}]
        if self.failing_applies:
            self.failing_applies -= 1
            raise CommandFailed("Apply Helm release failed with exit 1.", "Error: context deadline exceeded")
        return ""

    def kubectl(self, verb, args, data):
        if verb == "create" and args[0] == "--dry-run=client":
            return data
        body = json.loads(data) if data else {}
        result = self.store(verb, *args, data=data)
        if result is not FakeLease.NOT_MINE:
            event = {"create": "lease acquire", "delete": "lease release"}.get(self.store.calls[-1][0])
            if event:
                self.events.append(event)
            return result
        if verb == "get" and args[0] in ("jobs", "networkpolicies", "pods"):
            return json.dumps({"items": self.pods if args[0] == "pods" else []})
        if verb == "create" and body["kind"] == "NetworkPolicy":
            name = body["metadata"]["name"]
            self.policies[name] = None
            if "-o" in args and args[args.index("-o") + 1] == "json":
                return json.dumps({**body, "metadata": {**body["metadata"], "uid": f"{name}-policy-uid"}})
            return f"networkpolicy.networking.k8s.io/{name}"
        if verb == "create":
            name = body["metadata"]["name"]
            self.assertIn(name, self.policies)
            self.events.append(f"job {self.operations[name]}")
            if self.operations[name] == "claim-adopt" and not self.failing_claims:
                epoch = self.claim["claim"]["epoch"] + 1
                self.claim.update(claim={**self.claim["live"], "epoch": epoch, "claimedAt": "2026-11-21T10:00:00Z"}, matches=True)
            return json.dumps({"metadata": {"uid": f"{name}-uid"}})
        if verb == "patch":
            self.policies[args[1]] = json.loads(args[-1])["metadata"]["ownerReferences"][0]["uid"]
            return ""
        if verb == "get" and args[0] == "configmap":
            return json.dumps(self.upgrade_record) if self.upgrade_record else ""
        if verb == "get":
            return json.dumps({"status": {"conditions": [{"type": "Complete", "status": "True"}]}})
        if verb == "logs":
            return json.dumps(self.report(self.operations[args[0].removeprefix("job/")]))
        policy = deleted_policy(verb, args, data)
        self.assertIsNotNone(policy, f"Unexpected Kubernetes command {verb} {args}")
        name, uid = policy
        self.assertIn(uid, (None, f"{name}-policy-uid"))
        self.assertEqual(self.policies.pop(name), f"{name}-uid")
        return ""

    def report(self, kind):
        envelope = {"ok": True, "status": "complete", "diagnostics": []}
        if kind == "claim-status":
            claim = {} if self.claim is None else {"instanceClaim": copy.deepcopy(self.claim)}
            return {**envelope, "command": "instance-claim status", **claim}
        if kind == "claim-adopt" and self.failing_claims:
            self.failing_claims -= 1
            return {**envelope, "ok": False, "command": "instance-claim adopt", "diagnostics": [{"code": "instance-claim.unavailable"}]}
        if kind == "claim-adopt":
            return {**envelope, "command": "instance-claim adopt"}
        if kind == "status":
            return {
                **envelope, "command": "status", "databaseId": self.reported_database_id,
                "activePackageDigest": DIGEST, "activationId": RESTORED_ACTIVATION, "roleMode": "split",
                "maintenanceStatus": self.maintenance, "maintenanceTargetPackageDigest": None,
                "instanceClaim": {"matches": self.claim["matches"]},
            }
        if kind == "plan":
            return {
                **envelope, "command": "plan", "packageDigest": DIGEST, "activePackageDigest": DIGEST,
                "roleMode": "split", "pending": False, "activation": "none",
            }
        self.assertEqual(kind, "doctor")
        if self.failing_doctors:
            self.failing_doctors -= 1
            return {**envelope, "ok": False, "command": "doctor", "diagnostics": [{"code": "startup.oidc.refused"}]}
        # BReg does not start a copy whose instance claim names another database.
        matches = self.claim["matches"]
        return {**envelope, "ok": matches, "command": "doctor", "diagnostics": [] if matches else [{"code": "startup.instance-claim"}]}

    def test_adopt_restored_claims_verifies_and_serves_the_restored_copy(self):
        code, stdout, stderr = self.adopt_restored()
        self.assertEqual((code, stderr), (0, ""))
        self.assertEqual(self.events, [
            "lease acquire", "helm release state", "helm template serving", "helm list", "job claim-status", "job status",
            "job claim-adopt", "job status", "job doctor",
            "helm upgrade", "lease release",
        ])
        self.assertEqual(json.loads(stdout), self.report("status"))
        self.assertEqual(self.deployed, release_values(self.target, serve=True))
        self.assertEqual(self.policies, {})

    def test_ordinary_adopt_accepts_enabled_coordinator_held_stopped(self):
        self.target["coordinator"] = {"enabled": True, "serve": False}
        code, stdout, stderr = self.adopt_restored()
        self.assertEqual((code, stderr), (0, ""))
        self.assertIn("job claim-adopt", self.events)
        self.assertEqual(json.loads(stdout), self.report("status"))
        self.assertEqual(self.deployed, release_values(self.target, serve=True))

    def test_adoption_refuses_a_serving_release_and_claims_the_copy_after_stop(self):
        for prepare, action in self.adoptions():
            with self.subTest(action=action[2]):
                prepare()
                self.failing_applies = 1
                code, _, stderr = self.run_operator(*action)
                self.assertEqual(code, 1)
                self.assertIn("Apply Helm release failed", stderr)
                self.events.clear()
                self.assert_adoption_refused(
                    self.run_operator(*action), "already serves BReg", "nothing is left to do", "run `stop`",
                    "If you restored a dump under this release, use a clean target Helm release instead",
                )
                self.assertFalse([event for event in self.events if event.startswith("job ")])
                code, _, _ = self.run_operator("stop")
                self.assertEqual(code, 0)
                self.events.clear()
                code, _, _ = self.run_operator(*action)
                self.assertEqual(code, 0)
                self.assertLess(self.events.index("job claim-adopt"), self.events.index("helm upgrade"))
                self.assertEqual(self.claim["claim"]["epoch"], 9)
                self.assertEqual(self.deployed, release_values(self.target, serve=True))

    def test_a_database_replaced_under_a_serving_release_is_refused_with_either_option(self):
        for _, action in self.adoptions():
            with self.subTest(action=action[2]):
                self.physical_copy()
                self.release(serve=True)
                self.assert_adoption_refused(self.run_operator(*action), "already serves BReg", "run `stop`")

    def test_adoption_waits_until_no_pod_of_the_release_runs(self):
        for prepare, action in self.adoptions():
            for stopped in (True, False):
                with self.subTest(action=action[2], stopped=stopped):
                    prepare()
                    if stopped:
                        self.release(serve=False)
                        # The claim of an earlier adoption that stopped.
                        self.claim["claim"].update(self.claim["live"], claimedAt="2026-11-21T10:00:00Z")
                        self.claim["matches"] = True
                    self.pods = [{"status": {"phase": "Succeeded"}}, {"status": {"phase": "Running"}}]
                    waiting = "registry-stack: Waiting up to 5 seconds for the Pods of this release to end.\n"
                    clock, slept = clock_with()
                    with patch("stack_operator.time", clock):
                        refused = self.run_operator(*action)
                    self.assert_adoption_refused(
                        refused, "Could not confirm that every Pod of this release has ended", "Nothing was changed",
                        "a lost server", "`stop` does not stop Coordinator, Messaging", "keep breg.serve false",
                    )
                    self.assertEqual(refused[2].count(waiting), 1)
                    self.assertEqual(sum(slept), 5)
                    self.pods.pop()
                    self.events.clear()
                    code, _, stderr = self.run_operator(*action)
                    self.assertEqual(code, 0)
                    self.assertNotIn(waiting, stderr)
                    self.assertLess(self.events.index("job claim-adopt"), self.events.index("helm upgrade"))

    def test_adopt_restored_refuses_a_target_that_is_not_a_clean_restore(self):
        other_package = copy.deepcopy(self.target)
        other_package["breg"]["package"]["expectedDigest"] = OTHER_DIGEST
        existing = {"releases": [{"name": "directory"}], "deployed": release_values(self.target, serve=False)}
        cases = (
            (
                "upgrade record", {"upgrade_record": {"data": {}}},
                "An upgrade record from before the restore exists.*Do not run upgrade.*step 3 of \"Restore a physical copy\"",
            ),
            ("fresh database", {"claim": {**self.claim, "claim": None}}, "The target did not show a restored logical copy"),
            ("report without an instance claim", {"claim": None}, "The target did not show a restored logical copy"),
            ("existing release", existing, "Use a clean target Helm release"),
            (
                "release of another package",
                {**existing, "claim": {**self.claim, "matches": True}, "deployed": release_values(other_package, serve=False)},
                "Use a clean target Helm release",
            ),
        )
        for description, state, message in cases:
            with self.subTest(description=description):
                self.restore_target()
                vars(self).update(copy.deepcopy(state))
                code, stdout, stderr = self.adopt_restored()
                self.assertEqual((code, stdout), (1, ""))
                self.assertRegex(stderr, f"^registry-stack: {message}")
                self.assertNotIn("job claim-adopt", self.events)
                self.assertNotIn("helm upgrade", self.events)
                self.assertEqual(self.events[-1], "lease release")

    def test_adopt_restored_refuses_a_database_that_differs_from_the_receipt(self):
        cases = (
            ("restored database ID", {"reported_database_id": "other-registry-db"}, {}, "The restored database has another database ID than --database-id"),
            ("receipt database ID", {}, {"databaseId": "other-registry-db"}, "The backup receipt names another database than --database-id"),
            ("--database-id", {"reported_database_id": "other-registry-db"}, {"databaseId": "other-registry-db"}, "The restored database has another database ID than --database-id"),
            ("package digest", {}, {"packageDigest": OTHER_DIGEST}, "The restored database does not match the backup receipt"),
            ("activation", {}, {"activationId": "other-activation"}, "The restored database does not match the backup receipt"),
            ("receipt without an activation", {}, {"activationId": None}, "The restored database does not match the backup receipt"),
        )
        for description, state, receipt, message in cases:
            with self.subTest(description=description):
                self.restore_target()
                vars(self).update(state)
                self.write_receipt(**receipt)
                code, stdout, stderr = self.adopt_restored()
                self.assertEqual((code, stdout), (1, ""))
                self.assertRegex(stderr, f"^registry-stack: {message}")
                self.assertNotIn("job claim-adopt", self.events)
                self.assertNotIn("helm upgrade", self.events)
                self.assertEqual(self.events[-1], "lease release")

    def test_adopt_restored_refuses_a_staged_package_other_than_the_restored_one(self):
        self.target["breg"]["package"]["expectedDigest"] = OTHER_DIGEST
        code, stdout, stderr = self.adopt_restored()
        self.assertEqual((code, stdout), (1, ""))
        self.assertRegex(stderr, "^registry-stack: The restored database runs another package than the values file stages")
        self.assertNotIn("job claim-adopt", self.events)
        self.assertNotIn("helm upgrade", self.events)
        self.assertEqual(self.events[-1], "lease release")

    def test_stop_needs_no_staged_package(self):
        # stop reads the release's recorded values, so a release without BReg
        # can stop with a values file that stages no package.
        code, stdout, stderr = self.run_operator("stop", values={"casework": {"enabled": True, "serve": True}})
        self.assertEqual((code, stdout, stderr), (1, "", "registry-stack: Helm has no release to stop.\n"))
        self.assertEqual(self.events, ["lease acquire", "helm release state", "helm list", "lease release"])

    def test_adopt_restored_refuses_a_missing_or_unreadable_receipt(self):
        cases = (
            ("missing", None, "Cannot read the required backup receipt"),
            ("not UTF-8", b"\x1f\x8b\x08\x00\xff", "Cannot read the required backup receipt"),
            ("not JSON", b"{", "Backup receipt "),
            ("not an object", b"[]", "Backup receipt "),
        )
        for description, content, message in cases:
            with self.subTest(description=description):
                self.restore_target()
                if content is None:
                    self.receipt = self.root / "missing.json"
                else:
                    self.receipt.write_bytes(content)
                code, stdout, stderr = self.adopt_restored()
                self.assertEqual((code, stdout), (1, ""))
                self.assertRegex(stderr, f"^registry-stack: {message}")
                self.assertEqual(self.events, ["lease acquire", "helm release state", "lease release"])

    def test_adopt_restored_resume_refuses_a_receipt_of_another_activation(self):
        self.claim["matches"] = True
        self.release(serve=False)
        self.write_receipt(activationId="other-activation")
        code, stdout, stderr = self.adopt_restored()
        self.assertEqual((code, stdout), (1, ""))
        self.assertRegex(stderr, "^registry-stack: The restored database does not match the backup receipt")
        self.assertNotIn("job claim-adopt", self.events)
        self.assertNotIn("helm upgrade", self.events)
        self.assertEqual(self.events[-1], "lease release")

    def test_adopt_restored_requires_a_backup_receipt_argument(self):
        code, stdout, stderr = self.run_operator(*ADOPT_RESTORED)
        self.assertEqual((code, stdout), (2, ""))
        self.assertIn("--backup-receipt", stderr)
        self.assertEqual(self.events, [])

    def test_adopt_restored_takes_a_receipt_or_a_physical_copy_and_always_the_fencing_statement(self):
        cases = (
            ((*ADOPT_PHYSICAL, "--backup-receipt", str(self.receipt)), "not allowed with argument"),
            (("adopt-restored", "--physical-copy"), "--confirm-original-fenced"),
        )
        for action, message in cases:
            with self.subTest(action=action):
                code, stdout, stderr = self.run_operator(*action)
                self.assertEqual((code, stdout), (2, ""))
                self.assertIn(message, stderr)
                self.assertEqual(self.events, [])

    def assert_adoption_refused(self, result, *messages):
        code, stdout, stderr = result
        self.assertEqual((code, stdout), (1, ""))
        for message in messages:
            self.assertIn(message, stderr)
        self.assertNotIn("job claim-adopt", self.events)
        self.assertNotIn("helm upgrade", self.events)
        self.assertEqual(self.events[-1], "lease release")

    def test_adopt_restored_refuses_to_guess_why_the_claim_already_names_the_database(self):
        self.physical_copy()
        self.assert_adoption_refused(
            self.adopt_restored(),
            "registry-stack: The instance claim already names this database",
            "physical copy", "--physical-copy instead of --backup-receipt",
            "If you restored the bundle", "the database URLs still name the original",
            "the clock of the database server is behind the backup host",
        )

    def test_adopt_restored_needs_a_claim_that_is_newer_than_the_backup(self):
        for claimed, accepted in (("2026-11-20T12:00:00Z", False), ("2026-11-20T12:00:01Z", True)):
            with self.subTest(claimed=claimed):
                self.physical_copy()
                self.claim["claim"]["claimedAt"] = claimed
                result = self.adopt_restored()
                if accepted:
                    self.assertEqual(result[0], 0)
                    self.assertIn("job claim-adopt", self.events)
                else:
                    self.assert_adoption_refused(result, "is not newer than the backup")

    def test_adopt_restored_checks_a_matching_claim_under_a_stopped_release(self):
        self.physical_copy()
        self.release(serve=False)
        self.assert_adoption_refused(
            self.adopt_restored(),
            "registry-stack: The instance claim already names this database",
            "--physical-copy instead of --backup-receipt", "If you restored the bundle",
        )
        # A claim newer than the backup belongs to an adoption that stopped. Nothing serves, so it is claimed again.
        self.claim["claim"]["claimedAt"] = "2026-11-21T10:00:00Z"
        self.events.clear()
        code, _, stderr = self.adopt_restored()
        self.assertEqual((code, stderr), (0, ""))
        self.assertLess(self.events.index("job claim-adopt"), self.events.index("helm upgrade"))
        self.assertEqual(self.deployed, release_values(self.target, serve=True))

    def test_adoption_starts_messaging_only_with_the_statement_that_the_messages_are_settled(self):
        serving = {**self.target, "messaging": {"enabled": True, "serve": True}}
        for prepare, action in self.adoptions():
            with self.subTest(action=action[2]):
                prepare()
                self.assert_adoption_refused(
                    self.run_operator(*action, values=serving), "messages that waited in the backup", "Nothing was changed",
                    "messaging.serve to false", "`messagingctl messages park-restored`", MESSAGES_SETTLED,
                )
                self.assertFalse([event for event in self.events if event.startswith("job ")])
                code, _, _ = self.run_operator(*action, MESSAGES_SETTLED, values=serving)
                self.assertEqual(code, 0)
                self.assertEqual(self.deployed, release_values(serving, serve=True))

    def test_adoption_needs_no_statement_about_messages_while_messaging_stays_off(self):
        for prepare, action in self.adoptions():
            for messaging in ({"enabled": True, "serve": False}, {"enabled": False, "serve": True}):
                with self.subTest(action=action[2], messaging=messaging):
                    prepare()
                    code, _, stderr = self.run_operator(*action, values={**self.target, "messaging": messaging})
                    self.assertEqual(code, 0)
                    self.assertNotIn(MESSAGES_SETTLED, stderr)

    def test_the_statement_about_messages_belongs_to_adopt_restored(self):
        code, _, stderr = self.run_operator("install", MESSAGES_SETTLED)
        self.assertEqual(code, 2)
        self.assertIn(MESSAGES_SETTLED, stderr)
        self.assertEqual(self.events, [])

    def test_a_new_backup_and_upgrade_turn_messaging_on_after_an_adoption(self):
        held = {**self.target, "messaging": {"enabled": True, "serve": False}}
        code, _, _ = self.run_operator(*ADOPT_RESTORED, "--backup-receipt", str(self.receipt), values=held)
        self.assertEqual(code, 0)
        code, _, _ = self.run_operator("stop", values=held)
        self.assertEqual(code, 0)
        self.write_receipt(
            namespace="directory", release="directory", snapshotId="a" * 64, manifestSha256="b" * 64,
            capturedAt=datetime.now(timezone.utc).isoformat(),
        )
        self.events.clear()
        serving = {**self.target, "messaging": {"enabled": True, "serve": True}}
        code, _, stderr = self.run_operator("upgrade", "--backup-receipt", str(self.receipt), values=serving)
        self.assertEqual((code, stderr), (0, ""))
        self.assertEqual([event for event in self.events if event.startswith(("job ", "helm upgrade"))],
                         ["job status", "job plan", "job status", "job doctor", "helm upgrade"])
        self.assertEqual(self.deployed, release_values(serving, serve=True))
        self.assertIs(self.deployed["messaging"]["serve"], True)

    def test_stop_and_another_adoption_turn_messaging_on_for_a_physical_copy(self):
        self.physical_copy()
        held = {**self.target, "messaging": {"enabled": True, "serve": False}}
        for action in (ADOPT_PHYSICAL, ("stop",)):
            code, _, _ = self.run_operator(*action, values=held)
            self.assertEqual(code, 0)
        self.events.clear()
        serving = {**self.target, "messaging": {"enabled": True, "serve": True}}
        code, _, _ = self.run_operator(*ADOPT_PHYSICAL, MESSAGES_SETTLED, values=serving)
        self.assertEqual(code, 0)
        self.assertEqual([event for event in self.events if event.startswith(("job ", "helm upgrade"))],
                         ["job status", "job claim-adopt", "job status", "job doctor", "helm upgrade"])
        self.assertEqual(self.claim["claim"]["epoch"], 9)
        self.assertEqual(self.deployed, release_values(serving, serve=True))

    def test_install_beside_an_upgrade_record_names_the_command_for_a_restored_database(self):
        self.upgrade_record = {"data": {}}
        code, _, stderr = self.run_operator("install")
        self.assertEqual(code, 1)
        self.assertIn("An upgrade is pending. Use upgrade with the original chart, values and backup receipt.", stderr)
        self.assertIn("If you restored the database, use adopt-restored instead.", stderr)
        self.assertFalse([event for event in self.events if event.startswith(("job ", "helm upgrade"))])

    def test_stop_names_the_command_for_a_restored_database(self):
        self.release(serve=True)
        code, stdout, stderr = self.run_operator("stop")
        self.assertEqual((code, stderr), (0, ""))
        self.assertIn("If you restore the database, use adopt-restored instead.", stdout)

    def test_adopt_restored_refuses_a_matching_claim_with_a_receipt_without_a_capture_time(self):
        self.physical_copy()
        for captured in (None, "yesterday", "2026-11-20T12:00:00"):
            with self.subTest(captured=captured):
                self.write_receipt(capturedAt=captured)
                self.assert_adoption_refused(self.adopt_restored(), "Use the receipt that snapshot wrote")

    def test_adopt_restored_retry_claims_the_logical_copy_again_before_it_first_serves(self):
        self.failing_doctors = 1
        code, stdout, stderr = self.adopt_restored()
        self.assertEqual((code, stdout), (1, ""))
        self.assertIn("startup.oidc.refused", stderr)
        self.assertEqual(self.releases, [])
        self.assertTrue(self.claim["matches"])
        self.events.clear()
        code, stdout, stderr = self.adopt_restored()
        self.assertEqual((code, stderr), (0, ""))
        self.assertEqual(self.events, [
            "lease acquire", "helm release state", "helm template serving", "helm list", "job claim-status", "job status",
            "job claim-adopt", "job status", "job doctor",
            "helm upgrade", "lease release",
        ])
        self.assertEqual(self.deployed, release_values(self.target, serve=True))

    def test_physical_copy_is_claimed_again_before_it_serves_and_names_what_was_not_checked(self):
        self.physical_copy()
        self.receipt.unlink()
        code, stdout, stderr = self.run_operator(*ADOPT_PHYSICAL)
        self.assertEqual(code, 0)
        self.assertEqual(self.events, [
            "lease acquire", "helm release state", "helm template serving", "helm list", "job status",
            "job claim-adopt", "job status", "job doctor",
            "helm upgrade", "lease release",
        ])
        self.assertEqual(self.claim["claim"]["epoch"], 8)
        self.assertEqual(json.loads(stdout), self.report("status"))
        self.assertEqual(self.deployed, release_values(self.target, serve=True))
        self.assertRegex(stderr, "^registry-stack: A physical copy has no backup receipt")
        for text in ("Not checked:", "the copy and not the original", "recovery point", DIGEST, RESTORED_ACTIVATION,
                     "has not been run on a Kubernetes cluster"):
            self.assertIn(text, stderr)

    def test_physical_copy_names_what_was_not_checked_before_it_changes_anything(self):
        self.physical_copy()
        self.failing_claims = 1
        code, _, stderr = self.run_operator(*ADOPT_PHYSICAL)
        self.assertEqual(code, 1)
        self.assertRegex(stderr, r"Not checked: [^\n]*\nregistry-stack: BReg claim-adopt failed")

    def test_physical_copy_retry_claims_again_before_it_first_serves(self):
        self.physical_copy()
        self.failing_doctors = 1
        code, _, stderr = self.run_operator(*ADOPT_PHYSICAL)
        self.assertEqual(code, 1)
        self.assertIn("startup.oidc.refused", stderr)
        self.assertNotIn("helm upgrade", self.events)
        self.events.clear()
        code, _, _ = self.run_operator(*ADOPT_PHYSICAL)
        self.assertEqual(code, 0)
        self.assertLess(self.events.index("job claim-adopt"), self.events.index("helm upgrade"))
        self.assertEqual(self.claim["claim"]["epoch"], 9)

    def test_physical_copy_replaces_a_stopped_release_of_a_later_package(self):
        # A recovery point before an upgrade leaves the later package in Helm.
        self.physical_copy()
        later = copy.deepcopy(self.target)
        later["breg"]["package"]["expectedDigest"] = OTHER_DIGEST
        self.releases = [{"name": "directory"}]
        self.deployed = release_values(later, serve=False)
        code, _, _ = self.run_operator(*ADOPT_PHYSICAL)
        self.assertEqual(code, 0)
        self.assertLess(self.events.index("job claim-adopt"), self.events.index("helm upgrade"))
        self.assertEqual(self.deployed, release_values(self.target, serve=True))

    def test_physical_copy_refuses_a_database_that_differs_from_the_command_and_the_staged_package(self):
        other_package = copy.deepcopy(self.target)
        other_package["breg"]["package"]["expectedDigest"] = OTHER_DIGEST
        logical = {"systemIdentifier": "7300000000000000000", "databaseOid": 16400, "epoch": 7, "claimedAt": "2026-11-20T10:00:00Z"}
        cases = (
            ("database ID", {"reported_database_id": "other-registry-db"}, None,
             ("The restored database has another database ID than --database-id", "correct --database-id")),
            ("package", {}, other_package,
             ("The restored database runs another package than the values file stages", "Stage the package")),
            ("interrupted activation", {"maintenance": "applying"}, None,
             ("did not verify the expected ready database", "Resolve an interrupted upgrade",
              "Then run adopt-restored again, not upgrade", "another recovery point")),
            ("logical copy", {"claim": {"live": {}, "claim": logical, "matches": False}}, None,
             ("The instance claim names another database", "--backup-receipt instead of --physical-copy")),
            ("upgrade record", {"upgrade_record": {"data": {}}}, None,
             ("An upgrade record from before the restore exists", "Do not run upgrade", "step 3 of \"Restore a physical copy\"")),
        )
        for description, state, values, messages in cases:
            with self.subTest(description=description):
                self.physical_copy()
                vars(self).update(copy.deepcopy(state))
                self.assert_adoption_refused(self.run_operator(*ADOPT_PHYSICAL, values=values), *messages)

    def test_values_file_without_the_package_is_refused_before_any_command(self):
        for values, path in (
            ({}, "breg.package.expectedDigest"),
            ([], "breg.package.expectedDigest"),
            ({"breg": {"package": "restored-package"}}, "breg.package.expectedDigest"),
            ({"breg": {"package": {"expectedDigest": DIGEST}}}, "breg.package.existingClaim"),
        ):
            with self.subTest(values=values):
                code, _, stderr = self.run_operator("status", values=values)
                self.assertEqual(code, 1)
                self.assertEqual(stderr, f"registry-stack: The values file has no {path}. Add it for the staged BReg package.\n")
        self.assertEqual(self.events, [])

    def test_missing_release_or_report_key_is_named(self):
        self.claim["matches"] = True
        self.releases = [{"name": "directory"}]
        self.deployed = {"appKit": {"enabled": True}}
        code, _, stderr = self.adopt_restored()
        self.assertEqual(code, 1)
        self.assertEqual(
            stderr, "registry-stack: Missing key 'breg' in the Helm release values, a Kubernetes object, the upgrade record "
            "or a BReg report. Inspect them before retrying.\n"
        )

    def test_every_operation_refuses_a_pending_release_and_names_the_repair(self):
        self.adopted_copy()
        self.releases = [{"name": "directory", "revision": "6", "status": "pending-upgrade"}]
        receipt = str(self.receipt)
        for action in (("status",), ("stop",), ("install",), ("upgrade", "--backup-receipt", receipt),
                       (*ADOPT_RESTORED, "--backup-receipt", receipt)):
            with self.subTest(action=action[0]):
                self.events.clear()
                code, stdout, stderr = self.run_operator(*action)
                self.assertEqual((code, stdout), (1, ""))
                self.assertIn("Helm release directory is in pending-upgrade at revision 6", stderr)
                self.assertIn("helm --kube-context restore-target --namespace directory rollback directory 5", stderr)
                self.assertIn("run the same command again", stderr)
                # The revision Helm returns to can serve BReg.
                self.assertEqual("Keep the restored database offline" in stderr, action[0] == "adopt-restored")
                self.assertEqual("Run `stop` if a release still exists" in stderr, action[0] == "adopt-restored")
                self.assertFalse([event for event in self.events if event.startswith(("job ", "helm upgrade"))])
                self.assertEqual(self.events[-1], "lease release")

    def test_pending_install_has_no_revision_to_roll_back_to(self):
        self.adopted_copy()
        self.releases = [{"name": "directory", "revision": "1", "status": "pending-install"}]
        self.history = [{"revision": 1, "status": "pending-install"}]
        code, _, stderr = self.run_operator("status")
        self.assertEqual(code, 1)
        self.assertIn("pending-install at revision 1", stderr)
        self.assertIn("no deployed revision", stderr)

    def test_settled_release_runs_as_before(self):
        self.adopted_copy()
        self.releases = [{"name": "directory", "revision": "5", "status": "deployed"}]
        code, stdout, stderr = self.run_operator("status")
        self.assertEqual((code, stderr), (0, ""))
        self.assertEqual(json.loads(stdout)["database"]["activationId"], RESTORED_ACTIVATION)
        self.assertNotIn("helm history", self.events)


class FakeLease:
    """One Lease as the API server keeps it: create, get, replace and delete with their preconditions."""

    NOT_MINE = object()

    def __init__(self):
        self.lease = None
        self.version = 0
        self.failures = {}
        self.calls = []

    def fail(self, verb, error, times=1):
        self.failures[verb] = [error] * times

    def store(self, body):
        self.version += 1
        body = copy.deepcopy(body)
        body["metadata"]["resourceVersion"] = str(self.version)
        self.lease = body
        return json.dumps(body)

    def __call__(self, command, *args, data=None, **kwargs):
        body = json.loads(data) if data else {}
        if command == "create" and body.get("kind") == "Lease":
            verb = "create"
        elif command == "get" and args and args[0] == "lease":
            verb = "get"
        elif command == "replace" and body.get("kind") == "Lease":
            verb = "replace"
        elif command == "delete" and args and args[0] == "--raw" and "/leases/" in args[1]:
            verb = "delete"
        else:
            return self.NOT_MINE
        self.calls.append((verb, body))
        if self.failures.get(verb):
            error = self.failures[verb].pop(0)
            if callable(error):
                error = error(body)
            if error is not None:
                raise error
        if verb == "create":
            if self.lease is not None:
                raise CommandFailed("kubectl create failed", 'Error from server (AlreadyExists): leases "x" already exists')
            body["metadata"]["uid"] = f"lease-uid-{self.version + 1}"
            return self.store(body)
        if verb == "get":
            return "" if self.lease is None else json.dumps(self.lease)
        if verb == "replace":
            if self.lease is None:
                raise CommandFailed("kubectl replace failed", "Error from server (NotFound): not found")
            if body["metadata"].get("resourceVersion") != self.lease["metadata"]["resourceVersion"]:
                raise CommandFailed("kubectl replace failed", "Error from server (Conflict): the object has been modified")
            body["metadata"]["uid"] = self.lease["metadata"]["uid"]
            return self.store(body)
        preconditions = body["preconditions"]
        if self.lease is None:
            raise CommandFailed("kubectl delete failed", "Error from server (NotFound): not found")
        if (preconditions.get("uid") != self.lease["metadata"]["uid"]
                or preconditions.get("resourceVersion", self.lease["metadata"]["resourceVersion"])
                != self.lease["metadata"]["resourceVersion"]):
            raise CommandFailed("kubectl delete failed", "Error from server (Conflict): Precondition failed")
        self.lease = None
        return ""

    def holder(self):
        return None if self.lease is None else self.lease["spec"].get("holderIdentity")


def clock_with(on_sleep=None):
    """A monotonic clock that moves only when the operator sleeps, with a hook for what happens meanwhile."""
    now = [0.0]
    slept = []

    def sleep(seconds):
        slept.append(seconds)
        if on_sleep:
            on_sleep(seconds)
        now[0] += seconds

    return SimpleNamespace(monotonic=lambda: now[0], sleep=sleep), slept


TRANSIENT = "Unable to connect to the server: dial tcp 10.0.0.1:6443: connect: connection refused"


class LeaseTest(unittest.TestCase):
    """The operator Lease expires when its holder stops, and only a dead holder is taken over."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        values = Path(temporary.name) / "values.json"
        values.write_text(json.dumps(PACKAGE_VALUES))
        self.args = SimpleNamespace(
            namespace="pilot", release="directory", kube_context="test-only",
            kubectl_bin="kubectl", helm_bin="helm", chart=Path(temporary.name) / "chart", values=values, timeout=30,
        )
        self.store = FakeLease()
        self.jobs = []
        self.job_states = {}
        self.policies = []
        self.deleted = []
        self.created = []

    def kubectl(self, command, *args, data=None, **kwargs):
        result = self.store(command, *args, data=data)
        if result is not FakeLease.NOT_MINE:
            return result
        if command == "get" and args[0] == "jobs":
            items = []
            for name in self.jobs:
                states = self.job_states.get(name, ["Complete"])
                state = states.pop(0) if len(states) > 1 else states[0]
                if state == "Terminating":
                    status = {"conditions": [{"type": "Failed", "status": "True"}], "terminating": 1}
                else:
                    status = {"conditions": [] if state == "Active" else [{"type": state, "status": "True"}]}
                items.append({"metadata": {"name": name}, "status": status})
            return json.dumps({"items": items})
        if command == "get" and args[0] == "networkpolicies":
            return json.dumps({"items": [{"metadata": {"name": name, "uid": f"{name}-uid"}} for name in self.policies]})
        if policy := deleted_policy(command, args, data):
            name, uid = policy
            self.assertIn(uid, (None, f"{name}-uid"))
            self.deleted.append(name)
            self.policies.remove(name)
            return ""
        if command == "create":
            self.created.append(json.loads(data)["kind"])
            return json.dumps({"metadata": {"uid": "created-uid"}})
        raise self.failureException(f"Unexpected Kubernetes command {command} {args}")

    def installation(self):
        installation = Installation(self.args)
        installation.kubectl = Mock(side_effect=self.kubectl)
        return installation

    def stale_lease(self, **spec):
        """A Lease whose holder stopped renewing it."""
        self.store.store({
            "apiVersion": "coordination.k8s.io/v1", "kind": "Lease",
            "metadata": {"name": "directory-operator-lock", "namespace": "pilot", "uid": "old-uid"},
            "spec": {"holderIdentity": "crashed-run", "leaseDurationSeconds": 60, "acquireTime": "2026-12-10T01:00:00.000000Z",
                     "renewTime": "2026-12-10T01:00:20.000000Z", "leaseTransitions": 0, **spec},
        })

    def test_new_lease_expires_and_is_released_by_uid_and_version(self):
        installation = self.installation()
        with installation.lock():
            spec = self.store.lease["spec"]
            self.assertEqual(spec["leaseDurationSeconds"], 60)
            self.assertEqual(spec["holderIdentity"], installation.holder)
            for field in ("acquireTime", "renewTime"):
                self.assertRegex(spec[field], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z$")
            version = self.store.lease["metadata"]["resourceVersion"]
        self.assertIsNone(self.store.lease)
        delete = self.store.calls[-1]
        self.assertEqual(delete[0], "delete")
        self.assertEqual(delete[1]["preconditions"], {"uid": "lease-uid-1", "resourceVersion": version})

    def test_renewal_replaces_the_renew_time_with_the_last_seen_version(self):
        installation = self.installation()
        with installation.lock():
            before = copy.deepcopy(self.store.lease)
            self.assertTrue(installation.renew_lease())
            after = self.store.lease
            self.assertEqual(after["spec"]["holderIdentity"], installation.holder)
            self.assertEqual(after["spec"]["acquireTime"], before["spec"]["acquireTime"])
            self.assertNotEqual(after["metadata"]["resourceVersion"], before["metadata"]["resourceVersion"])
            replace = [body for verb, body in self.store.calls if verb == "replace"][-1]
            self.assertEqual(replace["metadata"]["resourceVersion"], before["metadata"]["resourceVersion"])
        self.assertIsNone(self.store.lease)

    def test_background_renewal_keeps_the_lease_fresh(self):
        installation = self.installation()
        installation.lease_seconds = 0.3
        with installation.lock():
            import time as real_time
            # The first replace is the renewal that confirms the Lease at acquisition.
            deadline = real_time.monotonic() + 10
            while [verb for verb, _ in self.store.calls].count("replace") < 3 and real_time.monotonic() < deadline:
                real_time.sleep(0.05)
            renewals = [verb for verb, _ in self.store.calls].count("replace") - 1
        self.assertGreaterEqual(renewals, 2)
        self.assertIsNone(self.store.lease)

    def test_takeover_attempt_while_the_holder_still_renews_is_refused(self):
        holder = self.installation()
        with holder.lock():
            contender = self.installation()
            clock, slept = clock_with(lambda seconds: holder.renew_lease())
            with patch("stack_operator.time", clock), redirect_stderr(io.StringIO()):
                with self.assertRaisesRegex(OperationError, "^Cannot acquire Lease directory-operator-lock"):
                    with contender.lock():
                        self.fail("The contender ran while the holder still renewed the Lease.")
            self.assertEqual(slept[0], 60)
            self.assertEqual(self.store.holder(), holder.holder)
        self.assertIsNone(self.store.lease)

    def test_two_contenders_for_a_dead_holder_one_wins(self):
        self.stale_lease()
        second = self.installation()

        def first_takes_over_meanwhile(seconds):
            # The first contender finished its own wait and replaced the Lease.
            lease = copy.deepcopy(self.store.lease)
            lease["spec"].update(holderIdentity="first-contender", leaseTransitions=1)
            self.store.store(lease)

        clock, _ = clock_with(first_takes_over_meanwhile)
        with patch("stack_operator.time", clock), redirect_stderr(io.StringIO()):
            with self.assertRaisesRegex(OperationError, "^Cannot acquire Lease"):
                with second.lock():
                    self.fail("Both contenders took the Lease.")
        self.assertEqual(self.store.holder(), "first-contender")

    def test_contender_that_loses_the_replace_refuses(self):
        self.stale_lease()
        second = self.installation()

        def winner_replaces_first(command, *args, data=None, **kwargs):
            if command == "replace" and json.loads(data)["spec"]["holderIdentity"] == second.holder:
                # Another contender observed the same version and replaced it first.
                lease = copy.deepcopy(self.store.lease)
                lease["spec"].update(holderIdentity="first-contender", leaseTransitions=1)
                self.store.store(lease)
            return self.kubectl(command, *args, data=data, **kwargs)

        second.kubectl.side_effect = winner_replaces_first
        clock, _ = clock_with()
        with patch("stack_operator.time", clock), redirect_stderr(io.StringIO()):
            with self.assertRaisesRegex(OperationError, "^Cannot acquire Lease"):
                with second.lock():
                    self.fail("Both contenders took the Lease.")
        self.assertEqual(self.store.holder(), "first-contender")
        self.assertIn("replace", [verb for verb, _ in self.store.calls])

    def test_fence_reads_once_without_waiting_out_an_outage(self):
        installation = self.installation()
        clock, slept = clock_with()
        with patch("stack_operator.time", clock), redirect_stderr(io.StringIO()):
            with self.assertRaises(OperationError):
                with installation.lock():
                    self.store.fail("get", CommandFailed("kubectl get failed", TRANSIENT))
                    installation.fence()
        self.assertEqual(slept, [])

    def test_fence_refuses_after_a_failed_acquisition(self):
        # A caller that catches the acquisition error must not write unfenced.
        self.store.fail("create", CommandFailed(f"kubectl create failed with exit 1.\nLast error output:\n{TRANSIENT}", TRANSIENT))
        self.store.fail("get", CommandFailed("kubectl get failed", TRANSIENT))
        installation = self.installation()
        clock, _ = clock_with()
        with patch("stack_operator.time", clock), redirect_stderr(io.StringIO()):
            with self.assertRaises(OperationError):
                with installation.lock():
                    self.fail("The run entered without the Lease.")
            with self.assertRaisesRegex(OperationError, "was not acquired"):
                installation.fence()

    def test_fence_names_the_last_renewal_error(self):
        installation = self.installation()
        clock, _ = clock_with()
        forbidden = "Error from server (Forbidden): leases.coordination.k8s.io is forbidden"
        with patch("stack_operator.time", clock), redirect_stderr(io.StringIO()):
            with self.assertRaisesRegex(
                OperationError, "could not be renewed and was last renewed 50 seconds ago.*leases.coordination.k8s.io is forbidden",
            ):
                with installation.lock():
                    self.store.fail("replace", CommandFailed(f"kubectl replace failed. {forbidden}", forbidden), times=2)
                    with self.assertRaises(OperationError):
                        installation.renew_lease(once=True)
                    self.assertIn("is forbidden", installation.renewal_error)
                    clock.sleep(50)
                    installation.fence()

    def test_fence_whose_renewal_write_fails_refuses_before_the_change(self):
        installation = self.installation()
        clock, slept = clock_with()
        with patch("stack_operator.time", clock), redirect_stderr(io.StringIO()):
            with self.assertRaisesRegex(
                OperationError, "^Lease directory-operator-lock could not be renewed.*Stopping before the next change.*"
                                "Last renewal error: CommandFailed: kubectl replace failed",
            ):
                with installation.lock():
                    self.store.fail("replace", CommandFailed("kubectl replace failed", TRANSIENT))
                    installation.create_upgrade_record({"version": "1"})
        self.assertEqual(self.created, [])
        self.assertEqual(slept, [])
        # A failed renewal leaves the Lease in place for its own expiry, not lost.
        self.assertIsNone(installation.lease_lost)

    def test_a_role_without_lease_update_is_refused_before_the_first_change(self):
        forbidden = ('Error from server (Forbidden): leases.coordination.k8s.io "directory-operator-lock" is forbidden: '
                     'User "operator" cannot update resource "leases"')
        self.store.fail("replace", CommandFailed(f"kubectl replace failed with exit 1.\nLast error output:\n{forbidden}",
                                                 forbidden), times=10)
        installation = self.installation()
        clock, slept = clock_with()
        with patch("stack_operator.time", clock), redirect_stderr(io.StringIO()):
            with self.assertRaisesRegex(OperationError, '(?s)could not be renewed.*cannot update resource "leases"'):
                with installation.lock():
                    installation.create_upgrade_record({"version": "1"})
        self.assertEqual(self.created, [])
        # Refused at once, not after the Lease has aged for most of its duration.
        self.assertEqual(slept, [])
        self.assertEqual(clock.monotonic(), 0)

    def test_a_takeover_cannot_overlap_a_step_admitted_while_renewals_fail(self):
        # The holder's renewal writes start to fail once it holds the Lease,
        # while its reads still succeed. A long step admitted now would still
        # run when another operation takes the Lease over after its full
        # duration, so the fence refuses it.
        self.args.timeout = 300
        holder, contender = self.installation(), self.installation()

        def holder_writes_fail(command, *args, data=None, **kwargs):
            if command == "replace" and json.loads(data)["spec"].get("holderIdentity") == holder.holder:
                raise CommandFailed("kubectl replace failed", TRANSIENT)
            return self.kubectl(command, *args, data=data, **kwargs)

        def renewals_fail(seconds):
            # The holder's renewal thread keeps trying while time passes.
            if holder.holder is not None:
                with self.assertRaises(OperationError):
                    holder.renew_lease(once=True)

        clock, _ = clock_with(renewals_fail)
        steps = []

        def long_step(args, label, data=None, timeout=60):
            steps.append(("step started", clock.monotonic()))
            try:
                contender.acquire_lease()
                steps.append(("taken over", clock.monotonic()))
            except OperationError:
                steps.append(("takeover refused", clock.monotonic()))
            clock.sleep(timeout)
            return ""

        with patch("stack_operator.time", clock), patch("stack_operator.command_output", long_step), \
                redirect_stderr(io.StringIO()):
            with self.assertRaisesRegex(OperationError, "could not be renewed.*Stopping before the next change"):
                with holder.lock():
                    # Acquisition renews the Lease once, so the writes fail
                    # only from here on.
                    holder.kubectl.side_effect = holder_writes_fail
                    # Younger than the three quarters of the duration that
                    # the age check alone admits.
                    clock.sleep(30)
                    holder.helm_apply(Path("chart"), {}, "Apply Helm release")
        self.assertEqual(steps, [])
        self.assertIn("CommandFailed: kubectl replace failed", holder.renewal_error)

    def test_a_renewal_that_answers_too_late_still_refuses(self):
        installation = self.installation()
        clock, _ = clock_with()

        def slow(body):
            clock.sleep(50)
            return None

        with patch("stack_operator.time", clock), redirect_stderr(io.StringIO()):
            with self.assertRaisesRegex(OperationError, "was not renewed for 50 seconds.*Stopping before the next change"):
                with installation.lock():
                    self.store.fail("replace", slow)
                    installation.fence()

    def test_renewal_survives_an_unexpected_error(self):
        installation = self.installation()
        installation.lease_seconds = 0.3
        calls = []

        def broken_once(once=False):
            calls.append(once)
            # The first call is the renewal at acquisition. The thread's first fails.
            if len(calls) == 2:
                raise KeyError("spec")
            return True

        installation.renew_lease = broken_once
        stderr = io.StringIO()
        with redirect_stderr(stderr), installation.lock():
            import time as real_time
            deadline = real_time.monotonic() + 10
            while len(calls) < 3 and real_time.monotonic() < deadline:
                real_time.sleep(0.05)
        self.assertGreaterEqual(len(calls), 3)
        self.assertIn("was not renewed", stderr.getvalue())

    def test_held_lease_taken_by_another_run_is_reported_as_such(self):
        installation = self.installation()
        stderr = io.StringIO()
        with redirect_stderr(stderr), self.assertRaises(OperationError):
            with installation.lock():
                installation.active_job = "directory-breg-apply-succ-1"

                def taken_first(body):
                    lease = copy.deepcopy(self.store.lease)
                    lease["spec"]["holderIdentity"] = "later-run"
                    self.store.store(lease)
                    return CommandFailed("kubectl replace failed", "Error from server (Conflict): modified")

                self.store.fail("replace", taken_first)
                raise OperationError("Job outcome unknown")
        self.assertIn("no longer held by this operation", stderr.getvalue())
        self.assertNotIn("expires", stderr.getvalue())

    def test_refused_acquisition_names_the_connection_error_without_waiting(self):
        # command_output puts kubectl's last error lines in the message.
        self.store.fail("create", CommandFailed(f"kubectl create failed with exit 1.\nLast error output:\n{TRANSIENT}", TRANSIENT))
        self.store.fail("get", CommandFailed("kubectl get failed", TRANSIENT))
        installation = self.installation()
        clock, slept = clock_with()
        with patch("stack_operator.time", clock), self.assertRaisesRegex(OperationError, "connection refused"):
            with installation.lock():
                self.fail("Acquired without an answer from the API server.")
        self.assertEqual(slept, [])

    def test_stop_listings_keep_their_own_deadline(self):
        installation = Installation(self.args)
        runner = Mock(side_effect=CommandFailed("kubectl get failed", TRANSIENT))
        clock, slept = clock_with()
        with patch("stack_operator.time", clock), patch("stack_operator.command_output", runner):
            with self.assertRaises(OperationError):
                installation.list_within("pods", "app=x", 5, "Pods did not terminate.")
        self.assertEqual(runner.call_count, 1)
        self.assertEqual(slept, [])

    def test_takeover_waits_for_a_job_whose_pod_still_terminates(self):
        self.stale_lease()
        self.jobs = ["directory-breg-apply-succ-1"]
        self.job_states = {"directory-breg-apply-succ-1": ["Terminating", "Complete"]}
        installation = self.installation()
        clock, slept = clock_with()
        stderr = io.StringIO()
        with patch("stack_operator.time", clock), redirect_stderr(stderr):
            with installation.lock():
                pass
        self.assertIn("Waiting for operation Job directory-breg-apply-succ-1", stderr.getvalue())

    def test_takeover_of_a_dead_holder_waits_for_its_job_and_removes_finished_policies(self):
        self.stale_lease(leaseTransitions=2)
        self.jobs = ["directory-breg-apply-succ-1", "directory-breg-status-2"]
        self.job_states = {"directory-breg-apply-succ-1": ["Active", "Active", "Complete"]}
        self.policies = ["directory-breg-apply-succ-1", "directory-breg-orphan-3"]
        installation = self.installation()
        clock, slept = clock_with()
        stderr = io.StringIO()
        with patch("stack_operator.time", clock), redirect_stderr(stderr):
            with installation.lock():
                spec = self.store.lease["spec"]
                self.assertEqual(spec["holderIdentity"], installation.holder)
                self.assertEqual(spec["leaseTransitions"], 3)
                self.assertEqual(spec["leaseDurationSeconds"], 60)
                self.assertEqual(self.policies, [])
                self.assertEqual(sorted(self.deleted), ["directory-breg-apply-succ-1", "directory-breg-orphan-3"])
        self.assertEqual(slept[0], 60)
        self.assertGreaterEqual(len(slept), 3)
        self.assertIn("taken over from a holder that stopped renewing it", stderr.getvalue())
        self.assertIn("directory-breg-apply-succ-1", stderr.getvalue())
        self.assertIsNone(self.store.lease)

    def test_a_run_that_lost_the_lease_while_waiting_removes_no_policy(self):
        # While this run waits for an earlier Job, another run takes the Lease
        # over and creates the NetworkPolicy for its own Job.
        self.jobs = ["directory-breg-apply-succ-1"]
        self.job_states = {"directory-breg-apply-succ-1": ["Active", "Complete"]}
        self.policies = ["directory-breg-apply-succ-1"]

        def taken_over(seconds):
            if self.store.holder() != "later-run":
                lease = copy.deepcopy(self.store.lease)
                lease["spec"]["holderIdentity"] = "later-run"
                self.store.store(lease)
                self.policies.append("directory-breg-apply-succ-9")

        installation = self.installation()
        clock, _ = clock_with(taken_over)
        with patch("stack_operator.time", clock), redirect_stderr(io.StringIO()):
            with self.assertRaisesRegex(OperationError, "Lease directory-operator-lock .*another operation"):
                with installation.lock():
                    pass
        self.assertEqual(self.deleted, [])
        self.assertEqual(self.store.holder(), "later-run")

    def test_takeover_keeps_the_lease_when_the_earlier_job_does_not_finish(self):
        self.stale_lease()
        self.jobs = ["directory-breg-apply-succ-1"]
        self.job_states = {"directory-breg-apply-succ-1": ["Active"]}
        self.policies = ["directory-breg-apply-succ-1"]
        installation = self.installation()
        clock, _ = clock_with()
        with patch("stack_operator.time", clock), redirect_stderr(io.StringIO()):
            with self.assertRaisesRegex(OperationError, "directory-breg-apply-succ-1 is still running"):
                with installation.lock():
                    self.fail("The operation ran beside an active Job.")
        lease = self.store.lease
        self.assertNotIn("leaseDurationSeconds", lease["spec"])
        self.assertEqual(lease["metadata"]["annotations"]["registrystack.org/held-for-job"], "directory-breg-apply-succ-1")
        self.assertEqual(self.policies, ["directory-breg-apply-succ-1"])

    def test_old_lease_without_a_duration_is_refused_at_once(self):
        self.stale_lease()
        del self.store.lease["spec"]["leaseDurationSeconds"]
        installation = self.installation()
        clock, slept = clock_with()
        with patch("stack_operator.time", clock), self.assertRaisesRegex(OperationError, "^Cannot acquire Lease"):
            with installation.lock():
                self.fail("An old Lease was taken over.")
        self.assertEqual(slept, [])
        self.assertEqual(self.store.holder(), "crashed-run")

    def test_held_lease_is_refused_and_names_its_job(self):
        self.stale_lease()
        del self.store.lease["spec"]["leaseDurationSeconds"]
        self.store.lease["metadata"]["annotations"] = {"registrystack.org/held-for-job": "directory-breg-apply-succ-1"}
        installation = self.installation()
        clock, slept = clock_with()
        with patch("stack_operator.time", clock), self.assertRaisesRegex(
            OperationError, "held for Job directory-breg-apply-succ-1, whose outcome is uncertain",
        ):
            with installation.lock():
                self.fail("A held Lease was taken over.")
        self.assertEqual(slept, [])

    def test_lease_released_while_waiting_is_created_again(self):
        self.stale_lease()

        def released(seconds):
            self.store.lease = None

        installation = self.installation()
        clock, _ = clock_with(released)
        with patch("stack_operator.time", clock), redirect_stderr(io.StringIO()):
            with installation.lock():
                self.assertEqual(self.store.holder(), installation.holder)
        self.assertIsNone(self.store.lease)

    def test_create_whose_response_was_lost_keeps_the_lease_without_creating_again(self):
        def stored_then_lost(body):
            # The API server stored the Lease, then the connection dropped.
            body = copy.deepcopy(body)
            body["metadata"]["uid"] = "lease-uid-1"
            self.store.store(body)
            return CommandTimedOut("kubectl create timed out")

        self.store.fail("create", stored_then_lost)
        installation = self.installation()
        with installation.lock():
            self.assertEqual(self.store.holder(), installation.holder)
        self.assertEqual([verb for verb, _ in self.store.calls].count("create"), 1)
        self.assertIsNone(self.store.lease)

    def test_a_create_that_timed_out_still_leaves_a_fresh_lease(self):
        clock, _ = clock_with()

        def stored_then_timed_out(body):
            # The API server stored the Lease, then kubectl gave up after its timeout.
            body = copy.deepcopy(body)
            body["metadata"]["uid"] = "lease-uid-1"
            self.store.store(body)
            clock.sleep(60)
            return CommandTimedOut("kubectl create timed out")

        self.store.fail("create", stored_then_timed_out)
        installation = self.installation()
        with patch("stack_operator.time", clock), redirect_stderr(io.StringIO()):
            with installation.lock():
                installation.fence()
                self.assertEqual(self.store.holder(), installation.holder)
        self.assertEqual([verb for verb, _ in self.store.calls].count("create"), 1)
        self.assertIsNone(self.store.lease)

    def test_a_slow_acquisition_whose_renewal_fails_refuses_before_any_change(self):
        clock, _ = clock_with()

        def stored_then_timed_out(body):
            body = copy.deepcopy(body)
            body["metadata"]["uid"] = "lease-uid-1"
            self.store.store(body)
            clock.sleep(60)
            return CommandTimedOut("kubectl create timed out")

        self.store.fail("create", stored_then_timed_out)
        self.store.fail("replace", CommandFailed("kubectl replace failed", TRANSIENT))
        installation = self.installation()
        with patch("stack_operator.time", clock), redirect_stderr(io.StringIO()):
            with self.assertRaisesRegex(OperationError, "Cannot acquire Lease directory-operator-lock"):
                with installation.lock():
                    self.fail("the command ran without a confirmed Lease")
        self.assertEqual(self.deleted, [])

    def test_a_takeover_that_timed_out_still_leaves_a_fresh_lease(self):
        self.stale_lease()
        clock, _ = clock_with()

        def stored_then_timed_out(body):
            self.store.store(body)
            clock.sleep(60)
            return CommandTimedOut("kubectl replace timed out")

        self.store.fail("replace", stored_then_timed_out)
        installation = self.installation()
        with patch("stack_operator.time", clock), redirect_stderr(io.StringIO()):
            with installation.lock():
                installation.fence()
                self.assertEqual(self.store.holder(), installation.holder)
        self.assertIsNone(self.store.lease)

    def test_fencing_stops_before_a_change_once_the_lease_names_another_holder(self):
        installation = self.installation()
        with redirect_stderr(io.StringIO()):
            with self.assertRaisesRegex(OperationError, "Lease directory-operator-lock .*another operation"):
                with installation.lock():
                    lease = copy.deepcopy(self.store.lease)
                    lease["spec"]["holderIdentity"] = "later-run"
                    self.store.store(lease)
                    installation.create_upgrade_record({"version": "1"})
        self.assertEqual(self.created, [])
        # The other run's Lease is left in place.
        self.assertEqual(self.store.holder(), "later-run")

    def test_fencing_stops_after_a_renewal_found_the_lease_gone(self):
        installation = self.installation()
        with redirect_stderr(io.StringIO()):
            with self.assertRaisesRegex(OperationError, "Lease directory-operator-lock .*was lost"):
                with installation.lock():
                    self.store.lease = None
                    self.assertFalse(installation.renew_lease())
                    installation.helm_apply(Path("chart"), {}, "Apply Helm release")
        self.assertEqual(self.created, [])

    def test_fencing_stops_when_renewal_has_failed_for_most_of_the_duration(self):
        installation = self.installation()
        clock, _ = clock_with()
        with patch("stack_operator.time", clock), redirect_stderr(io.StringIO()):
            with self.assertRaisesRegex(OperationError, "could not be renewed and was last renewed 50 seconds ago"):
                with installation.lock():
                    self.store.fail("replace", CommandFailed("kubectl replace failed", TRANSIENT), times=10)
                    clock.sleep(50)
                    installation.fence()

    def test_fence_renews_the_lease_without_counting_a_transition(self):
        installation = self.installation()
        clock, _ = clock_with()
        with patch("stack_operator.time", clock), redirect_stderr(io.StringIO()):
            with installation.lock():
                before = copy.deepcopy(self.store.lease)
                clock.sleep(50)
                installation.fence()
                after = self.store.lease
                self.assertNotEqual(after["metadata"]["resourceVersion"], before["metadata"]["resourceVersion"])
                self.assertEqual(after["spec"]["leaseTransitions"], before["spec"]["leaseTransitions"])
                self.assertEqual(after["spec"]["acquireTime"], before["spec"]["acquireTime"])
                self.assertEqual(installation.renewed_at, 50)
        self.assertIsNone(self.store.lease)

    def test_fence_waits_for_a_renewal_in_progress_instead_of_conflicting_with_it(self):
        installation = self.installation()
        entered, release = threading.Event(), threading.Event()

        def held(body):
            # The background renewal's write is in flight.
            entered.set()
            release.wait(10)
            return None

        with redirect_stderr(io.StringIO()):
            with installation.lock():
                self.store.fail("replace", held)
                background = threading.Thread(target=installation.renew_lease, kwargs={"once": True})
                background.start()
                self.assertTrue(entered.wait(10))
                refusals = []

                def fence():
                    try:
                        installation.fence()
                    except OperationError as error:
                        refusals.append(error)

                fencing = threading.Thread(target=fence)
                fencing.start()
                fencing.join(0.2)
                # The fence does not read or write the Lease mid-renewal.
                self.assertTrue(fencing.is_alive())
                release.set()
                background.join(10)
                fencing.join(10)
                self.assertFalse(fencing.is_alive())
                self.assertEqual(refusals, [])
        replaces = [body for verb, body in self.store.calls if verb == "replace"]
        # The renewal at acquisition, the background renewal and the fence's own.
        self.assertEqual(len(replaces), 3)
        self.assertNotEqual(replaces[1]["metadata"]["resourceVersion"], replaces[2]["metadata"]["resourceVersion"])
        self.assertIsNone(self.store.lease)

    def test_lease_taken_over_meanwhile_is_not_released_by_the_old_holder(self):
        installation = self.installation()
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            with installation.lock():
                lease = copy.deepcopy(self.store.lease)
                lease["spec"]["holderIdentity"] = "later-run"
                self.store.store(lease)
        self.assertEqual(self.store.holder(), "later-run")
        self.assertIn("another operation", stderr.getvalue())

    def test_reads_retry_while_the_api_server_is_unreachable(self):
        installation = Installation(self.args)
        outcomes = [CommandFailed("kubectl get failed", TRANSIENT), CommandTimedOut("kubectl get timed out"), "{}"]

        def flaky(args, label, data=None, timeout=60):
            outcome = outcomes.pop(0)
            if isinstance(outcome, Exception):
                raise outcome
            return outcome

        clock, slept = clock_with()
        with patch("stack_operator.time", clock), patch("stack_operator.command_output", side_effect=flaky):
            self.assertEqual(installation.kubectl("get", "lease", "x", "-o", "json"), "{}")
        self.assertEqual(len(slept), 2)

    def test_reads_do_not_retry_a_refusal_and_creates_never_retry(self):
        installation = Installation(self.args)
        clock, slept = clock_with()
        for verb, error in (
            ("get", CommandFailed("kubectl get failed", "Error from server (Forbidden): jobs is forbidden")),
            ("create", CommandFailed("kubectl create failed", TRANSIENT)),
            ("create", CommandTimedOut("kubectl create timed out")),
        ):
            with self.subTest(verb=verb, error=error):
                runner = Mock(side_effect=error)
                with patch("stack_operator.time", clock), patch("stack_operator.command_output", runner):
                    with self.assertRaises(OperationError):
                        installation.kubectl(verb, "-f", "-")
                self.assertEqual(runner.call_count, 1)
        self.assertEqual(slept, [])

    def test_reads_stop_retrying_after_a_few_minutes(self):
        installation = Installation(self.args)
        runner = Mock(side_effect=CommandFailed("kubectl get failed", TRANSIENT))
        clock, slept = clock_with()
        with patch("stack_operator.time", clock), patch("stack_operator.command_output", runner):
            with self.assertRaises(CommandFailed):
                installation.kubectl("get", "jobs")
        self.assertGreater(sum(slept), 60)
        self.assertLessEqual(sum(slept), 300)

    def take_lease_away(self, **metadata):
        """Another operation took the Lease over, or a copy of it replaced the original."""
        lease = copy.deepcopy(self.store.lease)
        lease["metadata"].update(metadata)
        if not metadata:
            lease["spec"]["holderIdentity"] = "later-run"
        self.store.store(lease)

    def test_a_role_without_lease_update_is_refused_before_any_change(self):
        forbidden = (
            'Error from server (Forbidden): leases.coordination.k8s.io "directory-operator-lock" is forbidden: '
            'User "system:serviceaccount:pilot:operator" cannot update resource "leases" in API group '
            '"coordination.k8s.io" in the namespace "pilot"'
        )
        self.store.fail("replace", CommandFailed(f"kubectl replace failed with exit 1.\nLast error output:\n{forbidden}", forbidden))
        installation = self.installation()
        installation.releases = Mock(return_value=[])
        with redirect_stderr(io.StringIO()), self.assertRaisesRegex(
            OperationError,
            r"(?s)^Cannot acquire Lease directory-operator-lock\..*Role needs get, update and delete on Leases.*"
            r'cannot update resource "leases"',
        ):
            with installation.lock():
                installation.stop()
        installation.releases.assert_not_called()
        self.assertEqual(self.created, [])
        self.assertEqual([verb for verb, _ in self.store.calls], ["create", "get", "replace", "delete"])
        # The Lease this run created is removed, so the next run need not wait for it to expire.
        self.assertIsNone(self.store.lease)

    def test_stop_checks_the_lease_before_it_reads_the_release(self):
        installation = self.installation()
        installation.releases = Mock(return_value=[])
        with redirect_stderr(io.StringIO()):
            with self.assertRaisesRegex(OperationError, "Lease directory-operator-lock .*another operation"):
                with installation.lock():
                    self.take_lease_away()
                    installation.stop()
        installation.releases.assert_not_called()

    def test_removing_the_upgrade_record_checks_the_lease_first(self):
        installation = self.installation()
        removed = []

        def kubectl(command, *args, data=None, **kwargs):
            if command == "delete" and "/configmaps/" in args[1]:
                removed.append(args[1])
                return ""
            return self.kubectl(command, *args, data=data, **kwargs)

        installation.kubectl.side_effect = kubectl
        with redirect_stderr(io.StringIO()):
            with self.assertRaisesRegex(OperationError, "Lease directory-operator-lock .*another operation"):
                with installation.lock():
                    self.take_lease_away()
                    installation.remove_upgrade_record({"metadata": {"uid": "record-uid"}})
        self.assertEqual(removed, [])

    def test_the_coordinator_activation_receipt_checks_the_lease_first(self):
        self.args.bundle_manifest_sha256 = "c" * 64
        self.args.coordinator_database_id = "workflows-db"
        installation = self.installation()
        active = {"activationId": "initial", "databaseId": "workflows-db", "packageDigest": DIGEST,
                  "roleMode": "split", "posture": "production"}
        job = {"kind": "Job", "metadata": {"name": "directory-coordinator-apply",
                                           "annotations": {"registrystack.org/review": "reviewed"}}}
        retained = {"metadata": {**job["metadata"], "namespace": "pilot", "uid": "job-uid"},
                    "status": {"conditions": [{"type": "Complete", "status": "True"}]}}
        report = {"ok": True, "command": "apply", "workflowsDigest": DIGEST, "activation": active}
        installation.render_job = Mock(return_value=(job, None, DIGEST))
        installation.bundle_configmap = Mock(return_value=None)

        def kubectl(command, *args, data=None, **kwargs):
            if command == "get" and args[0] == "job":
                return json.dumps(retained)
            if command == "logs":
                return json.dumps(report)
            return self.kubectl(command, *args, data=data, **kwargs)

        installation.kubectl.side_effect = kubectl
        with redirect_stderr(io.StringIO()):
            with self.assertRaisesRegex(OperationError, "Lease directory-operator-lock .*another operation"):
                with installation.lock():
                    self.take_lease_away()
                    installation.coordinator_activation_evidence(DIGEST, active)
        self.assertEqual(self.created, [])

    def test_fencing_refuses_a_lease_recreated_under_the_same_holder(self):
        installation = self.installation()
        with redirect_stderr(io.StringIO()):
            with self.assertRaisesRegex(OperationError, "Lease directory-operator-lock .*was lost"):
                with installation.lock():
                    # A person deleted the Lease and restored a copy, which the
                    # API server stored as a new object with a new uid.
                    self.take_lease_away(uid="restored-uid")
                    installation.create_upgrade_record({"version": "1"})
        self.assertEqual(self.created, [])

    def test_renewal_never_writes_a_lease_another_operation_holds(self):
        installation = self.installation()
        with redirect_stderr(io.StringIO()):
            with installation.lock():
                self.take_lease_away()
                replaces = [verb for verb, _ in self.store.calls].count("replace")
                self.assertFalse(installation.renew_lease(once=True))
                self.assertEqual([verb for verb, _ in self.store.calls].count("replace"), replaces)
                self.assertEqual(installation.lease_lost, "was lost: another operation holds it")
        self.assertEqual(self.store.holder(), "later-run")

    def test_a_takeover_that_cannot_read_the_lease_names_the_read_error(self):
        forbidden = "Error from server (Forbidden): synthetic read refusal"
        refused = CommandFailed(f"kubectl get failed with exit 1.\nLast error output:\n{forbidden}", forbidden)
        conflict = CommandFailed("kubectl replace failed", "Error from server (Conflict): the object has been modified")

        def refuse_reads(_body=None):
            self.store.fail("get", refused)
            return conflict

        for description, setup in (
            ("after the wait", lambda: clock_with(lambda seconds: refuse_reads())),
            ("after a refused replace", lambda: (self.store.fail("replace", refuse_reads), clock_with())[1]),
        ):
            with self.subTest(description=description):
                self.store = FakeLease()
                self.stale_lease()
                clock, _ = setup()
                installation = self.installation()
                with patch("stack_operator.time", clock), redirect_stderr(io.StringIO()):
                    with self.assertRaisesRegex(OperationError, r"(?s)^Cannot acquire Lease .*synthetic read refusal") as raised:
                        with installation.lock():
                            self.fail("The Lease was taken without reading it.")
                # A refused read names the verbs the Role lacks.
                self.assertIn("The operator's Role needs get, update and delete on Leases.", str(raised.exception))

    def test_a_takeover_refused_for_a_missing_permission_names_the_refusal(self):
        forbidden = ('Error from server (Forbidden): leases.coordination.k8s.io "directory-operator-lock" is forbidden: '
                     'User "system:serviceaccount:pilot:operator" cannot update resource "leases"')
        refused = CommandFailed(f"kubectl replace failed with exit 1.\nLast error output:\n{forbidden}", forbidden)
        created = CommandFailed(f"kubectl create failed with exit 1.\nLast error output:\n{forbidden}", forbidden)

        def released_while_waiting(seconds):
            self.store.lease = None
            self.store.fail("create", lambda body: (self.store.fail("create", created), created)[1])

        for description, setup in (
            ("replace", lambda: (self.store.fail("replace", refused), clock_with())[1]),
            ("create after the Lease was released", lambda: clock_with(released_while_waiting)),
        ):
            with self.subTest(description=description):
                self.store = FakeLease()
                self.stale_lease()
                clock, _ = setup()
                installation = self.installation()
                with patch("stack_operator.time", clock), redirect_stderr(io.StringIO()):
                    with self.assertRaisesRegex(
                        OperationError, r"(?s)^Cannot acquire Lease .*Role needs .*on Leases.*cannot update resource",
                    ):
                        with installation.lock():
                            self.fail("The Lease was taken without permission.")
                # The refusal names the verb and leaves the crashed holder's Lease in place.
                self.assertIn(self.store.holder(), ("crashed-run", None))

    def test_a_takeover_lost_to_another_operation_does_not_blame_the_role(self):
        conflict = CommandFailed("kubectl replace failed", "Error from server (Conflict): the object has been modified")

        def taken_first(body):
            lease = copy.deepcopy(self.store.lease)
            lease["spec"]["holderIdentity"] = "later-run"
            self.store.store(lease)
            return conflict

        self.stale_lease()
        self.store.fail("replace", taken_first)
        clock, _ = clock_with()
        installation = self.installation()
        with patch("stack_operator.time", clock), redirect_stderr(io.StringIO()):
            with self.assertRaises(OperationError) as raised:
                with installation.lock():
                    self.fail("The Lease was taken from another operation.")
        message = str(raised.exception)
        self.assertRegex(message, r"^Cannot acquire Lease directory-operator-lock\. Check for another operation")
        self.assertIn("kubectl replace failed", message)
        self.assertNotIn("Role needs", message)
        self.assertEqual(self.store.holder(), "later-run")

    def test_a_create_refused_for_a_missing_permission_names_the_role(self):
        forbidden = ('Error from server (Forbidden): leases.coordination.k8s.io is forbidden: '
                     'User "system:serviceaccount:pilot:operator" cannot create resource "leases"')
        self.store.fail("create", CommandFailed(f"kubectl create failed with exit 1.\nLast error output:\n{forbidden}",
                                                forbidden))
        installation = self.installation()
        with redirect_stderr(io.StringIO()):
            with self.assertRaisesRegex(
                OperationError,
                r'(?s)^Cannot acquire Lease .*Role needs create, get, update and delete on Leases.*cannot create resource',
            ):
                with installation.lock():
                    self.fail("The command ran without a Lease.")
        self.assertIsNone(self.store.lease)

    def test_an_acquisition_that_cannot_read_the_existing_lease_names_the_read_error(self):
        forbidden = ('Error from server (Forbidden): leases.coordination.k8s.io "directory-operator-lock" is forbidden: '
                     'User "system:serviceaccount:pilot:operator" cannot get resource "leases"')
        self.stale_lease()
        self.store.fail("get", CommandFailed(f"kubectl get failed with exit 1.\nLast error output:\n{forbidden}", forbidden))
        installation = self.installation()
        with redirect_stderr(io.StringIO()):
            with self.assertRaises(OperationError) as raised:
                with installation.lock():
                    self.fail("The command ran without reading the Lease.")
        message = str(raised.exception)
        self.assertRegex(message, r"^Cannot acquire Lease directory-operator-lock\.")
        self.assertIn("kubectl create failed", message)
        self.assertIn('cannot get resource "leases"', message)
        self.assertIn("Role needs", message)
        self.assertEqual(self.store.holder(), "crashed-run")

    def test_a_failed_acquisition_leaves_no_holder_for_fencing(self):
        self.stale_lease()
        self.store.fail("get", CommandFailed("kubectl get failed", "Error from server (Forbidden): read"))
        installation = self.installation()
        with redirect_stderr(io.StringIO()), self.assertRaises(OperationError):
            with installation.lock():
                self.fail("The command ran without reading the Lease.")
        self.assertIsNone(installation.holder)

    def test_a_lease_without_a_uid_is_never_mine(self):
        installation = self.installation()
        installation.holder = "this-run"
        for uid in (None, ""):
            with self.subTest(uid=uid):
                installation.lease = {"metadata": {"uid": uid} if uid is not None else {}}
                lease = {"metadata": copy.deepcopy(installation.lease["metadata"]),
                         "spec": {"holderIdentity": "this-run"}}
                self.assertFalse(installation.lease_is_mine(lease))
        installation.lease = {"metadata": {"uid": "lease-uid"}}
        self.assertTrue(installation.lease_is_mine({"metadata": {"uid": "lease-uid"},
                                                    "spec": {"holderIdentity": "this-run"}}))

    def test_only_a_forbidden_renewal_at_acquisition_blames_the_role(self):
        for description, error, blamed in (
            ("forbidden", CommandFailed("kubectl replace failed: forbidden",
                                        "Error from server (Forbidden): cannot update resource \"leases\""), True),
            ("unreachable", CommandFailed("kubectl replace failed: connection refused", TRANSIENT), False),
            ("timed out", CommandTimedOut("kubectl replace timed out"), False),
        ):
            with self.subTest(description=description):
                self.store = FakeLease()
                self.store.fail("replace", error)
                installation = self.installation()
                clock, _ = clock_with()
                with patch("stack_operator.time", clock), redirect_stderr(io.StringIO()):
                    with self.assertRaises(OperationError) as raised:
                        with installation.lock():
                            self.fail("The command ran without a confirmed Lease.")
                message = str(raised.exception)
                self.assertIn(str(error), message)
                self.assertEqual("Role needs get, update and delete on Leases" in message, blamed, message)

    def test_a_lease_lost_at_the_acquisition_renewal_refuses(self):
        def taken_over(body):
            lease = copy.deepcopy(self.store.lease)
            lease["spec"]["holderIdentity"] = "later-run"
            self.store.store(lease)
            return None

        installation = self.installation()
        # The renewal's read finds another holder: renew_lease returns False without raising.
        self.store.fail("get", taken_over)
        with redirect_stderr(io.StringIO()):
            with self.assertRaisesRegex(OperationError, "^Cannot acquire Lease .*another operation holds it"):
                with installation.lock():
                    self.fail("The command ran after the Lease was lost.")
        self.assertEqual(self.store.holder(), "later-run")

    def test_a_lease_lost_at_the_acquisition_renewal_names_how_it_was_lost(self):
        def deleted(body):
            self.store.lease = None
            return None

        def taken_over(body):
            lease = copy.deepcopy(self.store.lease)
            lease["spec"]["holderIdentity"] = "later-run"
            self.store.store(lease)
            return None

        for loss, how in ((deleted, "was lost: it no longer exists"),
                          (taken_over, "was lost: another operation holds it")):
            with self.subTest(how=how):
                installation = self.installation()
                self.store.fail("get", loss)
                with redirect_stderr(io.StringIO()):
                    with self.assertRaises(OperationError) as raised:
                        with installation.lock():
                            self.fail("The command ran after the Lease was lost.")
                self.assertIn(f"Lease directory-operator-lock {how}.", str(raised.exception))
                self.assertNotIn("was not acquired", str(raised.exception))

    def test_a_create_refused_beside_a_live_holder_names_the_role(self):
        forbidden = ('Error from server (Forbidden): leases.coordination.k8s.io is forbidden: '
                     'User "system:serviceaccount:pilot:operator" cannot create resource "leases"')
        self.stale_lease()
        self.store.fail("create", CommandFailed(f"kubectl create failed with exit 1.\nLast error output:\n{forbidden}",
                                                forbidden))

        def renewed_while_waiting(seconds):
            lease = copy.deepcopy(self.store.lease)
            lease["spec"]["renewTime"] = "2026-12-10T01:01:00.000000Z"
            self.store.store(lease)

        clock, _ = clock_with(renewed_while_waiting)
        installation = self.installation()
        with patch("stack_operator.time", clock), redirect_stderr(io.StringIO()):
            with self.assertRaisesRegex(
                OperationError,
                r'(?s)^Cannot acquire Lease .*Role needs create, get, update and delete on Leases.*cannot create resource',
            ):
                with installation.lock():
                    self.fail("The command ran without a Lease.")
        self.assertEqual(self.store.holder(), "crashed-run")

    def test_a_takeover_whose_create_and_reread_fail_names_both_errors(self):
        create_error = CommandFailed("kubectl create failed: synthetic create refusal", "synthetic create refusal")
        read_error = CommandFailed("kubectl get failed: synthetic read refusal", "Error from server (Forbidden): read")

        def released_while_waiting(seconds):
            self.store.lease = None
            # The first create (acquisition) already failed with AlreadyExists.
            self.store.fail("create", lambda body: (self.store.fail("get", read_error), create_error)[1])

        self.stale_lease()
        clock, _ = clock_with(released_while_waiting)
        installation = self.installation()
        with patch("stack_operator.time", clock), redirect_stderr(io.StringIO()):
            with self.assertRaisesRegex(OperationError, r"(?s)^Cannot acquire Lease .*synthetic create refusal.*synthetic read refusal"):
                with installation.lock():
                    self.fail("The Lease was taken without reading it.")

    def test_settling_reports_an_unowned_policy_it_could_not_remove_as_unowned(self):
        self.policies = ["directory-breg-orphan-3", "directory-breg-apply-succ-1"]
        owned = {"directory-breg-apply-succ-1"}
        installation = self.installation()

        def kubectl(command, *args, data=None, **kwargs):
            if command == "get" and args[0] == "networkpolicies":
                return json.dumps({"items": [
                    {"metadata": {"name": name, "uid": f"{name}-uid",
                                  **({"ownerReferences": [{"kind": "Job", "name": name}]} if name in owned else {})}}
                    for name in self.policies
                ]})
            if deleted_policy(command, args, data):
                raise CommandFailed("kubectl delete failed", "synthetic removal failure")
            return self.kubectl(command, *args, data=data, **kwargs)

        installation.kubectl.side_effect = kubectl
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            with installation.lock():
                pass
        output = stderr.getvalue()
        self.assertIn("NetworkPolicy directory-breg-orphan-3 was not removed. No Job owns it", output)
        self.assertIn("NetworkPolicy directory-breg-apply-succ-1 was not removed. Kubernetes removes it with Job", output)

    def test_release_retries_a_lost_connection(self):
        installation = self.installation()
        clock, slept = clock_with()
        with patch("stack_operator.time", clock):
            with installation.lock():
                self.store.fail("delete", CommandFailed("kubectl delete failed", TRANSIENT))
        self.assertIsNone(self.store.lease)
        self.assertEqual(len(slept), 1)

if __name__ == "__main__":
    unittest.main()
