# SPDX-License-Identifier: Apache-2.0
"""Exercise all supported delivery authoring combinations and guards offline."""
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import Mock, patch
from xml.etree import ElementTree

from delivery_runs import (CASES, EMAIL, PHONE, build_project, configuration, read, DELIVERY_STATUSES,
                           AGENT, ACCESS, LETTER, SUMMARY)
from notification_recovery import LostReplies, occurrence_sms, restart_after_loss
from projects import write


class DeliveryProjects(unittest.TestCase):
    def generate(self, case):
        private = tempfile.TemporaryDirectory()
        self.addCleanup(private.cleanup)
        root = Path(private.name)
        return root, build_project(root, case)

    def test_isolated_projects_select_only_necessary_operations(self):
        for case, products in dict(letter=["press"], grant=["custody"], sms=["outbox"],
                                   mail=["outbox"], archive=["press", "custody"],
                                   combined=["press", "custody", "outbox"]).items():
            with self.subTest(case=case):
                root, journey = self.generate(case)
                project = read(root / "flow.yaml")
                definition = project["processes"][journey.process]
                self.assertEqual(definition["asService"]["products"], products)
                self.assertEqual(set(project["connections"]), set(products) | {"intake"})
                for p in (root / "contracts/providers").glob("*.json"):
                    provider = read(p)
                    self.assertEqual(provider["capabilityVersion"], 2)
                    self.assertEqual(p.stem, provider["provider"])
                    self.assertNotIn(PHONE, p.read_text())
                    self.assertNotIn(EMAIL, p.read_text())

    def test_installation_keeps_envelope_kind_and_selects_each_delivery_type(self):
        root, journey = self.generate("combined")
        origins = {name: f"https://{name}.example.test" for name in ("render", "documents", "messaging")}
        service = Mock(source=root, origins=origins)
        service.token.return_value = {"Authorization": "Bearer example"}
        service.request.return_value = (200, {"bundleHash": "1" * 64})
        write(root / "dev.yaml", dict(audiences=origins))
        write(root / "documents/documents.yaml", dict(documentPolicies=dict(membership_letters=dict(version="1"))))
        config, _ = configuration(service, root, {}, journey, None)
        self.assertEqual(config["kind"], "FlowInstallation")
        for alias, op, expected in (("press", "compose", "render"), ("custody", "archive", "store"),
                                    ("custody", "release", "grant"), ("outbox", "deliver", "message")):
            variants = config["providers"][alias]["operations"][op]["variants"]
            self.assertTrue(variants)
            for variant in variants:
                self.assertEqual(variant["delivery"]["type"], expected)
                self.assertNotIn("kind", variant["delivery"])

    def test_sms_recovery_uses_the_occurrence_worker_and_the_same_report_transport(self):
        with tempfile.TemporaryDirectory() as private:
            root = Path(private)
            journey = occurrence_sms(root)
            origins = dict(messaging="https://messaging.example.test")
            service = Mock(source=root, origins=origins)
            service.token.return_value = {"Authorization": "Bearer example"}
            write(root / "dev.yaml", dict(audiences=origins))
            installation, _ = configuration(service, root, {}, journey, None)
            self.assertTrue(installation["apiVersion"].endswith("/installation/v1alpha2"))
            [notice] = journey.providers["outbox"]["deliver"]
            self.assertEqual(notice["recovery"]["settlement"], "by-key")
            op = installation["providers"]["outbox"]["operations"]["deliver"]
            [variant] = op["variants"]
            self.assertEqual(variant["delivery"]["transport"], "sms-reports")
            self.assertEqual(variant["settings"]["evidence"], "delivered")

    def test_sms_expiry_wait_does_not_suspend_the_worker(self):
        worker, next_worker, service = Mock(), Mock(), Mock()
        gateway = Mock(requests=[("message", "Reminder Atlas 2")])
        evidence = LostReplies()
        evidence.events.append(("report-read",))
        evidence.hold_reports = True
        deadline = datetime(2030, 1, 1, tzinfo=timezone.utc)
        moments = iter([deadline - timedelta(seconds=1), deadline])

        def now(zone):
            self.assertEqual(zone, timezone.utc)
            worker.close.assert_not_called()
            self.assertTrue(evidence.hold_reports)
            evidence.events.append(("report-read",))
            return next(moments)

        with patch("notification_recovery.datetime", wraps=datetime) as clock, \
                patch("notification_recovery.delivery.message", return_value={"expiresAt": deadline.isoformat()}):
            clock.now.side_effect = now
            before = restart_after_loss(worker, next_worker, evidence, gateway, service)
        self.assertEqual(before, 3)
        self.assertFalse(evidence.hold_reports)
        worker.close.assert_called_once_with()
        worker.enter_context.assert_called_once_with(next_worker)

    def test_two_rendered_versions_and_grants_select_named_steps(self):
        root, j = self.generate("combined")
        self.assertEqual([v["settings"] for v in j.providers["press"]["compose"]], [LETTER, SUMMARY])
        self.assertEqual([v["settings"] for v in j.providers["custody"]["release"]], [ACCESS, AGENT])
        self.assertEqual(len(j.providers["custody"]["archive"]), 1)
        data = (root / "processes/membership_combined.bpmn").read_text()
        self.assertIn('role="permission" step="allow"', data)
        self.assertIn('name="content" from="compose.content"', data)
        self.assertIn('name="content" from="summarize.content"', data)
        self.assertIn('name="document" from="keep.document"', data)
        self.assertIn('name="document" from="preserve.document"', data)
        for status in DELIVERY_STATUSES:
            self.assertIn(f'notify.status = "{status}"', data)

    def test_all_projects_are_reproducible_without_secrets_or_generated_ids(self):
        for case in CASES:
            first, j = self.generate(case)
            second, _ = self.generate(case)
            ElementTree.parse(first / f"processes/{j.process}.bpmn")
            for path in first.rglob("*"):
                if path.is_file():
                    self.assertEqual(path.read_bytes(), (second / path.relative_to(first)).read_bytes())
