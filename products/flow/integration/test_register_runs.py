# SPDX-License-Identifier: Apache-2.0
"""Portable register examples retain approval over the exact issued fields."""

from pathlib import Path
import tempfile
import unittest

import register_runs as register
from projects import read


class LicensingTests(unittest.TestCase):
    def test_approval_shape_tracks_nonconstant_filed_data(self):
        for classified in (False, True):
            with self.subTest(classified=classified), tempfile.TemporaryDirectory() as path:
                root = Path(path)
                service = dict(products={}, roles={})
                dev = dict(audiences={}, people={})
                digest = "sha256:" + "d" * 64
                register.licensing(root, "http://127.0.0.1:4321", service, dev, digest,
                                   with_class=classified)
                project = read(root / "breg/registry.yaml")
                approved = project["actions"]["renew_licence"]
                guard = approved["commitGuards"]["approval"]
                self.assertEqual(guard["policy"]["digest"], digest)
                self.assertIn("new-expiry", guard["contextInputs"])
                self.assertEqual("class" in guard["contextInputs"], classified)
                self.assertEqual(approved["plan"]["effects"][0]["set"]["current-expiry"],
                                 {"fromInput": "new-expiry"})
                self.assertNotIn("actions", project["accessProfiles"]["licensing_read"]["permissions"])
                self.assertNotIn("records", project["accessProfiles"]["licensing_write"]["permissions"])
                self.assertEqual(len({case[2] for case in register.CASES}), 2)
                meta = dict(id="licensing", revision=digest, actions=[dict(id="renew_licence", revision=digest)])
                source, command = register.variants(meta, "https://issuer.example.test", digest,
                                                    with_class=classified)
                self.assertEqual(source["register"]["read"]["filing"]["subject"],
                                 command["register"]["action"]["approval"]["subject"])
                with self.assertRaises((KeyError, ValueError)):
                    register.variants(dict(actions=[]), "https://issuer.example.test", digest)

    def test_inventory_transfer_is_one_conditional_write_to_both_slots(self):
        with tempfile.TemporaryDirectory() as path:
            root = Path(path)
            service, dev, _ = register.inventory(root)
            project = read(root / "breg/registry.yaml")
            transfer = project["actions"]["move_unit"]
            effects = transfer["plan"]["effects"]
            self.assertEqual(["debit", "credit"], [effect["id"] for effect in effects])
            self.assertEqual([0, 1], [effect["set"]["quantity"]["value"] for effect in effects])
            self.assertEqual([1, 0], [item["when"]["equals"] for item in transfer["commitGuards"]["targets"]])
            self.assertNotIn("casework", service["products"])
            self.assertNotIn("bindings", dev)
            self.assertNotIn("records", project["accessProfiles"]["inventory_write"]["permissions"])
            self.assertNotIn("actions", project["accessProfiles"]["inventory_read"]["permissions"])
            digest = "sha256:" + "f" * 64
            meta = dict(id="inventory", revision=digest,
                        actions=[dict(id=name, revision=digest) for name in project["actions"]])
            variants = register.inventory_variants(meta)
            change = variants["move_unit"]["register"]["action"]
            self.assertEqual({"fromId", "intoId"}, set(change["targets"]))
            self.assertEqual("fromId", change["effects"]["debit"]["target"])
            self.assertEqual("intoId", change["effects"]["credit"]["target"])
            self.assertNotIn("approval", change)


class RecoveryTests(unittest.TestCase):
    def test_loss_needs_absence_before_retry_and_the_same_confirmed_receipt(self):
        from register_loss import check_recovery

        rows = [("origin", "a", "missing", "x", None),
                ("origin", "a", "absent", "x", None),
                ("origin", "a", "committed", "x", "1"),
                ("destination", "b", "committed", "y", "2"),
                ("destination", "b", "observed", "y", "2"),
                ("relabel", "c", "committed", "z", "3"),
                ("move_unit", "d", "committed", "w", "4"),
                ("move_unit", "d", "observed", "w", "4")]
        check_recovery(rows)
        for index, field, wrong in [(1, 2, "missing"), (2, 3, "changed"), (4, 4, "other"),
                                    (4, 2, "committed"), (3, 1, "a"), (7, 1, "other")]:
            with self.subTest(index=index, field=field):
                altered = [list(row) for row in rows]
                altered[index][field] = wrong
                with self.assertRaises(AssertionError):
                    check_recovery(altered)


class StocktakingTests(unittest.TestCase):
    def test_scoped_proposal_and_link_authority(self):
        with tempfile.TemporaryDirectory() as working:
            root = Path(working)
            service, _, _ = register.stocktaking(root)
            self.assertEqual({"breg"}, set(service["products"]))
            model = read(root / "breg/registry.yaml")
            grants = model["accessProfiles"]
            current, = grants["inventory_case"]["permissions"]["proposals"]
            search, = grants["inventory_search"]["permissions"]["proposals"]
            self.assertEqual(["get"], current["operations"])
            self.assertEqual(["slot", "label"], current["readableInputs"])
            self.assertEqual(["slot"], search["readableInputs"])
            for name in ("inventory_search", "inventory_read", "inventory_case"):
                self.assertNotIn("actions", grants[name]["permissions"])
            [path] = model["recordTypes"]["aisle"]["readPaths"]
            self.assertEqual("assignment", path["through"])
            self.assertEqual("slot", path["to"])
            variants = register.stocktaking_variants(dict(
                id="inventory", revision="sha256:" + "0" * 64, actions=[
                    dict(id="suggest", revision="sha256:" + "1" * 64)]))
            self.assertEqual("historical", variants["historic"]["register"]["read"]["status"])
            for group, selections in (
                ("collection", dict(pair="batch", linked="relationship", search="query", snapshot="query")),
                ("proposal", dict(proposal="current", retained="retained", related="for-target")),
            ):
                for name, expected in selections.items():
                    request = variants[name]["register"][group]["request"]
                    self.assertEqual(request["type"], expected)
                    self.assertNotIn("kind", request)
            self.assertEqual(1, variants["linked"]["register"]["collection"]["pageSize"])

    def test_collection_witness_rejects_mixed_snapshots_and_unknown_proposal_fields(self):
        from register_loss import check_reads

        facts = dict(first="first", other="other", aisle="aisle", proposal="draft")
        rows = [("current", ["first"], None), ("historic", ["first"], None),
                ("pair", ["first", "other"], None), ("linked", ["first"], None),
                ("linked", ["other"], None), ("snapshot", ["first"], "original"),
                ("snapshot", ["other"], "original"), ("search", ["other"], None),
                ("proposal", ["draft"], None), ("retained", ["draft"], None),
                ("related", ["draft"], None), ("related", ["another"], None)]
        check_reads(rows, facts)
        for index, wrong in [(6, ("snapshot", ["other"], "different")),
                             (4, ("linked", ["first"], None)),
                             (11, ("related", ["draft"], None)),
                             (10, ("related", ["unrelated"], None))]:
            changed = list(rows)
            changed[index] = wrong
            with self.assertRaises(AssertionError):
                check_reads(changed, facts)
