# SPDX-License-Identifier: Apache-2.0
"""An owner that keeps the request key gets several attempts, any other owner one."""
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
OFFICE = {"ask-an-office", "request-decision"}
DELIVERY = {"render-document", "store-document", "grant-document-access", "send-message"}
DEFAULT_RECOVERY = OFFICE | DELIVERY | {"run-registry-action"}
KEEP_THE_KEY = OFFICE | {"run-registry-action", "request-presentation", "offer-credential"}
# The contract of a proposal command allows one attempt only.
ONE_ATTEMPT = {"proposal-operation"}


def contracts():
    """Yield each operation of the provider files and of the mappings they come from."""
    files = [*ROOT.glob("products/flow/**/contracts/providers/*.json"), *ROOT.glob("products/flow/mappings/*/*.json"),
             *ROOT.glob("crates/registry-flow*/tests/fixtures/**/contracts/providers/*.json")]
    for path in sorted(files):
        document = json.loads(path.read_text())
        for name, variants in document.get("operations", {}).items():
            for variant in variants:
                yield f"{path.relative_to(ROOT)} {name}", document["apiVersion"], variant.get("contract", variant)


class RetryContracts(unittest.TestCase):
    def test_the_key_of_the_owner_decides_how_often_a_request_may_leave(self):
        seen = set()
        for place, version, operation in contracts():
            with self.subTest(place=place):
                activity = operation["activity"]
                if "recovery" not in operation:
                    self.assertEqual(version, "id.registrystack.org/formats/flow/provider/v1alpha2")
                    self.assertIn(activity, DEFAULT_RECOVERY)
                    continue
                recovery = operation["recovery"]
                keyed = recovery["protection"] == "business-key"
                if recovery["method"] == "read":
                    self.assertFalse(keyed)
                    continue
                self.assertEqual(recovery["maximumAttempts"] > 1, keyed)
                if activity in OFFICE:
                    # Only by-key settlement gives the request a work ID, and
                    # Casework keeps no other key for good.
                    self.assertEqual(keyed, recovery.get("settlement") == "by-key")
                elif activity in KEEP_THE_KEY:
                    self.assertTrue(keyed)
                if activity in KEEP_THE_KEY and keyed:
                    seen.add(activity)
                if recovery.get("settlement") == "by-key" and activity not in ONE_ATTEMPT:
                    self.assertTrue(keyed, "closing by key needs an owner that keeps the key")
        self.assertEqual(seen, KEEP_THE_KEY)


if __name__ == "__main__":
    unittest.main()
