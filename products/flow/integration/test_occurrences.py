# SPDX-License-Identifier: Apache-2.0
"""Verify the hosted occurrence driver narrows its native licensing configuration."""

import tempfile
import unittest
from pathlib import Path
from xml.dom.minidom import parse

from occurrences import FLOW, sources
from projects import read


class OccurrenceTests(unittest.TestCase):
    def test_only_the_filing_read_and_decision_are_selected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            project = sources(root)
            manifest = read(project / "flow.yaml")
            self.assertTrue(manifest["apiVersion"].endswith("project/v1alpha2"))
            self.assertNotIn("capabilityVersion", manifest)
            self.assertFalse((project / "contracts/providers").exists())
            graph = parse(str(project / "processes/service.bpmn"))
            calls = graph.getElementsByTagNameNS("urn:registry:flow:1", "call")
            self.assertEqual([c.getAttribute("ref") for c in calls], ["register.read", "offices.review"])
            for owner, operation in [("breg", "read"), ("casework", "review")]:
                path = Path("mappings/renewal", owner + ".json")
                original = read(FLOW / path)
                mapping = read(root / path)
                self.assertTrue(mapping["apiVersion"].endswith("mapping/v1alpha2"))
                self.assertNotIn("capabilityVersion", mapping)
                self.assertEqual(list(mapping["operations"]), [operation])
                [variant] = mapping["operations"][operation]
                if operation == "review":
                    recovery = variant["contract"]["recovery"]
                    self.assertEqual(recovery.pop("settlement"), "by-key")
                    self.assertGreater(recovery.pop("reconciliationIntervalSeconds"), 0)
                self.assertEqual([variant], original["operations"][operation])
                self.assertEqual(mapping.get("events"), original.get("events"))


if __name__ == "__main__":
    unittest.main()
