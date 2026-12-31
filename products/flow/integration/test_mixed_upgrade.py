# SPDX-License-Identifier: Apache-2.0
"""Run with FLOW_BIN_DIR and FLOW_PG_BIN set for the hosted two-package handover."""

import os
import tempfile
import unittest
from argparse import Namespace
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
                self.assertTrue(manifest["apiVersion"].endswith("/v1alpha2"))
                graph = parse(str(source / manifest["processes"]["renewal"]["file"]))
                [success] = [e for e in graph.getElementsByTagNameNS("*", "sequenceFlow")
                             if e.getAttribute("sourceRef") == "renew"]
                self.assertEqual(success.getAttribute("targetRef"), end)
                self.assertEqual(read(source / "examples/success.json")["expect"]["end"], end)
            for name, kind in (("breg", "action"), ("casework", "review")):
                mapping = read(root / "mappings/renewal" / (name + ".json"))
                self.assertEqual(mapping["version"], "2")
                [operation] = mapping["operations"][kind]
                self.assertEqual(operation["contract"]["recovery"]["settlement"], "by-key")


class Hosted(unittest.TestCase):
    def test_both_packages_retain_open_reviews_and_resume_once(self):
        binaries = Path(os.environ["FLOW_BIN_DIR"]).resolve()
        mixed_upgrade.main(Namespace(bin_dir=binaries, flow_bin_dir=binaries,
                                     postgres_bin_dir=Path(os.environ["FLOW_PG_BIN"])))
