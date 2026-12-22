# SPDX-License-Identifier: Apache-2.0
"""The authoring command checks the starter's three related documents together."""

from pathlib import Path
import unittest

import yaml


ROOT = Path(__file__).resolve().parents[3]


class AuthoringFormats(unittest.TestCase):
    def test_shared_activity_members_use_their_own_registered_formats(self):
        registry = yaml.safe_load((ROOT / "products/platform/config-formats.yaml").read_text())
        formats = {entry["id"]: entry for entry in registry["formats"]}
        starter = "products/coordinator/starters/shared-journey"
        for name, path in (("draft", "workflow.yaml"), ("activity-reads", "examples.yaml")):
            with self.subTest(name=name):
                entry = formats[f"coordinator/{name}"]
                self.assertEqual(entry["example"], f"{starter}/packs/pair/{path}")
                document = yaml.safe_load((ROOT / entry["example"]).read_text())
                for key in ("kind", "apiVersion"):
                    self.assertEqual(document[key], entry["target"][key])
                self.assertEqual(entry["audience"], "generated")
                self.assertEqual(entry["check"], "coordinatorctl author {project}")
                self.assertEqual(entry["reader"]["crate"], "registry-coordinator")

    def test_offline_checks_select_the_same_installed_release(self):
        registry = yaml.safe_load((ROOT / "products/platform/config-formats.yaml").read_text())
        formats = {entry["id"]: entry for entry in registry["formats"]}
        starter = "products/coordinator/starters/journey-office"
        for name, path in (
            ("dependencies", "dependencies.yaml"),
            ("pack", "packs/district/pack.yaml"),
            ("service", "packs/district/service.yaml"),
        ):
            with self.subTest(name=name):
                key = f"coordinator/{name}"
                self.assertTrue(key in formats, key)
                entry = formats[key]
                document = yaml.safe_load((ROOT / entry["example"]).read_text())
                self.assertEqual(entry["target"]["kind"], document["kind"])
                self.assertEqual(entry["target"]["apiVersion"], document["apiVersion"])
                self.assertEqual(entry["check"], "coordinatorctl author {project}")
                self.assertEqual(entry["example"], f"{starter}/{path}")
                self.assertEqual(
                    entry["schema"]["path"],
                    f"products/coordinator/generated/authoring/{name}.schema.json",
                )
                self.assertEqual(entry["reader"]["crate"], "registry-coordinator")
