# SPDX-License-Identifier: Apache-2.0
"""Offline driver checks. Set FLOW_BIN_DIR to include the installed CLI test."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


DRIVER = Path(__file__).with_name("authoring.py").resolve()
FLOW_DIR = os.environ.get("FLOW_BIN_DIR")


class InstalledAuthoring(unittest.TestCase):
    def invoke(self, binary, *options):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            script = root / DRIVER.name
            shutil.copyfile(DRIVER, script)
            outer = root / "outside"
            outer.mkdir()
            result = subprocess.run(
                [sys.executable, "-IB", script, binary, *options],
                cwd=root,
                env={"HOME": str(outer), "FLOW_PRIVATE_TEST": "private-canary"},
                capture_output=True,
                check=False,
            )
            self.assertEqual(list(outer.iterdir()), [])
            self.assertEqual(result.stderr, b"")
            self.assertNotIn(b"private-canary", result.stdout)
            self.assertNotIn(os.fsencode(directory), result.stdout)
            return result.returncode, json.loads(result.stdout)

    def test_unavailable_binary_is_a_redacted_setup_failure(self):
        code, report = self.invoke("private-canary/absent")
        self.assertEqual(code, 3)
        self.assertFalse(report["ok"])

    @unittest.skipUnless(FLOW_DIR, "Set FLOW_BIN_DIR to run the installed CLI")
    def test_installed_walkthrough(self):
        code, report = self.invoke((Path(FLOW_DIR) / "flow").resolve())
        self.assertEqual(code, 0, report["failures"])
        self.assertTrue(report["ok"])
        self.assertEqual({run["exit"] for run in report["runs"]}, {0, 1, 2, 3})
        self.assertIn("flow.test.empty", {c for r in report["runs"] for c in r["codes"]})
        self.assertIn("flow inspect permits --at permit_issue review --scaffold offices.review",
                      {r["command"] for r in report["runs"]})
        self.assertEqual(report["optional"], {"export": "omitted", "target": "omitted"})

    @unittest.skipUnless(FLOW_DIR, "Set FLOW_BIN_DIR to run the installed CLI")
    def test_discovery_uses_the_contract_version_of_each_export(self):
        for project, provider in (("permit", "breg.events"), ("renewal", "breg.licensing"), ("starts", "breg.items")):
            with self.subTest(project=project):
                source = DRIVER.parents[1] / "examples" / project / "contracts/providers" / f"{provider}.json"
                code, report = self.invoke((Path(FLOW_DIR) / "flow").resolve(), "--export", source)
                self.assertEqual(code, 0, report["failures"])
                self.assertTrue(report["ok"])
                self.assertIn("flow inspect offered", {r["command"] for r in report["runs"]})


class EvidenceTests(unittest.TestCase):
    def test_one_strict_document(self):
        from authoring import document

        for raw in (b"", b"[]", b"{}{}", b'{"ok":true,"ok":false}', b'{"n":NaN}', b"{}\nlog"):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                document(raw)

    def test_detects_added_removed_and_modified_sources(self):
        from authoring import inventory

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "private-canary"
            source.write_bytes(b"private-canary")
            original = inventory(root)
            self.assertRegex(original, r"^sha256:[0-9a-f]{64}$")
            source.write_bytes(b"different")
            self.assertNotEqual(inventory(root), original)
            source.write_bytes(b"private-canary")
            self.assertEqual(inventory(root), original)
            source.rename(root / "renamed")
            self.assertNotEqual(inventory(root), original)
            renamed = inventory(root)
            (root / "new").mkdir()
            self.assertNotEqual(inventory(root), renamed)
            (root / "new").rmdir()
            self.assertEqual(inventory(root), renamed)
            (root / "renamed").unlink()
            self.assertNotEqual(inventory(root), renamed)

    def test_extracts_only_structured_codes_from_text(self):
        from authoring import text_codes

        text = "error[flow.test.empty] examples\nwarning[flow.mapping.invalid] step\n"
        self.assertEqual(text_codes(text), ["flow.mapping.invalid", "flow.test.empty"])
        self.assertEqual(text_codes("private-canary and flow.test.empty"), [])

    def test_public_export_must_not_supply_a_path(self):
        from authoring import Walkthrough

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            driver = Walkthrough(root, {})
            for name in ("../elsewhere", "/elsewhere", "a/b", "."):
                provider = {"kind": "FlowProvider", "provider": name,
                            "apiVersion": "id.registrystack.org/formats/flow/provider/v1alpha1"}
                with self.subTest(name=name), self.assertRaises(ValueError):
                    driver.export(json.dumps(provider).encode())
            self.assertEqual(list(driver.work.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
