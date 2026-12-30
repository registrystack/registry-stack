# SPDX-License-Identifier: Apache-2.0
"""An owner that keeps the request key gets several attempts, any other owner one."""
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
OFFICE = {"ask-an-office", "request-decision"}
KEEP_THE_KEY = OFFICE | {"run-registry-action", "request-presentation", "offer-credential"}
# The contract of a proposal command allows one attempt only.
ONE_ATTEMPT = {"proposal-operation"}


def contracts():
    """Yield each operation of the provider files and of the mappings they come from."""
    files = [*ROOT.glob("products/flow/**/contracts/providers/*.json"), *ROOT.glob("products/flow/mappings/*/*.json"),
             *ROOT.glob("crates/registry-flow*/tests/fixtures/**/contracts/providers/*.json")]
    for path in sorted(files):
        document = json.loads(path.read_text())
        # The first format has its own office adapter, which sends once.
        first = document["apiVersion"].endswith("/v1alpha1") and "capabilityVersion" not in document
        for name, variants in document.get("operations", {}).items():
            for variant in variants:
                yield f"{path.relative_to(ROOT)} {name}", first, variant.get("contract", variant)


class RetryContracts(unittest.TestCase):
    def test_the_key_of_the_owner_decides_how_often_a_request_may_leave(self):
        seen = set()
        for place, first, operation in contracts():
            activity, recovery = operation["activity"], operation["recovery"]
            with self.subTest(place=place):
                keyed = recovery["protection"] == "business-key"
                if recovery["method"] == "read":
                    self.assertFalse(keyed)
                    continue
                self.assertEqual(recovery["maximumAttempts"] > 1, keyed)
                if activity in KEEP_THE_KEY and not (first and activity in OFFICE):
                    self.assertTrue(keyed)
                    seen.add(activity)
                if recovery.get("settlement") == "by-key" and activity not in ONE_ATTEMPT:
                    self.assertTrue(keyed, "closing by key needs an owner that keeps the key")
        self.assertEqual(seen, KEEP_THE_KEY)


if __name__ == "__main__":
    unittest.main()
