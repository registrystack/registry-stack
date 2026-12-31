# SPDX-License-Identifier: Apache-2.0
"""The editor receives only the grants and reviewed pins from the host."""

import json
import os
import unittest
from copy import deepcopy
from pathlib import Path

from catalogue import catalogue, check_catalogue, STACK


class CatalogueTests(unittest.TestCase):
    def test_closed_operator_report(self):
        binaries = Path(os.getenv("FLOW_BIN_DIR", STACK / "target/debug"))
        report = json.loads(catalogue(binaries / "flow-host"))
        self.assertEqual(len(report["providers"]), 5)
        self.assertEqual(sum(len(p["operations"]) for p in report["providers"].values()), 8)
        self.assertEqual(set(report["hooks"]), {"request"})
        for provider in report["providers"].values():
            for operation in provider["operations"].values():
                self.assertTrue(operation["variants"])
        check_catalogue(report)
        for target, key, value in (("register", "endpoint", "hidden"), ("renderer", "tokenRef", "hidden"),
                                   ("offices", "expectedDigest", "unknown"), ("store", "operations", {})):
            changed = deepcopy(report)
            changed["providers"][target][key] = value
            with self.assertRaises(ValueError):
                check_catalogue(changed)
        report["providers"]["notices"]["operations"]["deliver"]["role"] = "counter"
        with self.assertRaises(ValueError):
            check_catalogue(report)
