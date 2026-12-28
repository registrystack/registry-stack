# SPDX-License-Identifier: Apache-2.0
"""The editor receives only the grants and reviewed pins from the host."""

import unittest

from catalogue import check_catalogue, expected


class CatalogueTests(unittest.TestCase):
    def test_closed_operator_report(self):
        report = expected()
        self.assertEqual(len(report["providers"]), 5)
        self.assertEqual(sum(len(p["operations"]) for p in report["providers"].values()), 8)
        self.assertEqual(set(report["hooks"]), {"request"})
        check_catalogue(report)
        for target, key, value in (("register", "endpoint", "hidden"), ("renderer", "tokenRef", "hidden"),
                                   ("offices", "expectedDigest", "unknown"), ("store", "operations", {})):
            changed = expected()
            changed["providers"][target][key] = value
            with self.assertRaises(ValueError):
                check_catalogue(changed)
        report["providers"]["notices"]["operations"]["send"]["role"] = "counter"
        with self.assertRaises(ValueError):
            check_catalogue(report)
