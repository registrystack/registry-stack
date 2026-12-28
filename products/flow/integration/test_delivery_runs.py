# SPDX-License-Identifier: Apache-2.0
"""Exercise all supported delivery authoring combinations and guards offline."""
import tempfile
import unittest
from pathlib import Path
from xml.etree import ElementTree

from delivery_runs import (CASES, EMAIL, PHONE, build_project, read, DELIVERY_STATUSES,
                           AGENT, ACCESS, LETTER, SUMMARY)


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
