"""Fixture invariants for the hosted mixed-interpreter handover."""

import tempfile
import unittest
from pathlib import Path
from xml.dom.minidom import parse

import mixed_upgrade
from projects import read


class MixedUpgrade(unittest.TestCase):
    def test_the_same_service_requires_two_distinguishable_successes(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            new = mixed_upgrade.replacement(root)
            for source, version, end in ((mixed_upgrade.ORIGINAL, "1", "done"),
                                          (new, "2", "renewed")):
                manifest = read(source / "flow.yaml")
                self.assertEqual(manifest["project"], {"id": "renewal", "version": version})
                self.assertTrue(manifest["apiVersion"].endswith("/v1alpha" + version))
                graph = parse(str(source / manifest["processes"]["renewal"]["file"]))
                [success] = [e for e in graph.getElementsByTagNameNS("*", "sequenceFlow")
                             if e.getAttribute("sourceRef") == "renew"]
                self.assertEqual(success.getAttribute("targetRef"), end)
                self.assertEqual(read(source / "examples/success.json")["expect"]["end"], end)
            for name, kind in (("breg", "action"), ("casework", "review")):
                mapping = read(root / "mappings/renewal" / (name + ".json"))
                [operation] = mapping["operations"][kind]
                self.assertEqual(operation["contract"]["recovery"]["settlement"], "by-key")
