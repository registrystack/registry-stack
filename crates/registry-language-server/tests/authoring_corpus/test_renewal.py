# SPDX-License-Identifier: Apache-2.0
"""Check the host's handoff before exercising it against both real tools."""

import unittest

from consumer import Refused
from renewal import definition


class RenewalTest(unittest.TestCase):
    def test_bind_the_provider_target_to_the_original_saved_inputs(self):
        files = {"functions/renew/helper.js": b"saved"}
        target = {"service": "service.yaml", "project": "project/registry.yaml", "product": "breg",
                  "instance": "licences", "module": None, "container": None, "kind": "action", "key": "renew"}
        result = {"coverage": "complete", "target": target}
        revision = "a" * 64
        self.assertEqual(definition(result, files, files, revision), {
            "protocol": "registry-authoring/v1", "scope": "local", "operation": "definition",
            "target": target, "expectedRevision": revision,
        })
        for coverage in ("unavailable", "partial", "stale"):
            with self.assertRaises(Refused):
                definition(result | {"coverage": coverage}, files, files, revision)
        with self.assertRaises(Refused):
            definition(result, files, {"functions/renew/helper.js": b"changed"}, revision)
        with self.assertRaises(Refused):
            definition(result | {"target": None}, files, files, revision)
