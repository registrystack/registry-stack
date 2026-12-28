# SPDX-License-Identifier: Apache-2.0
"""An office sees the permitted rows, never their register keys or pinned evidence."""
import copy
import tempfile
import unittest
from pathlib import Path

import nested_runs as nested
from group_runs import digest_of
from projects import read


class Nested(unittest.TestCase):
    def test_siblings_are_local_and_only_named_values_leave_the_register(self):
        source = nested.rows()
        self.assertEqual([[e["exit"] for e in b["exits"]] for b in source],
                         [["1", "2"], ["1"], []])
        self.assertEqual(nested.display(source), [
            {"name": "A", "exits": [{"label": "North"}, {"label": "South"}]},
            {"name": "B", "exits": [{"label": "East"}]},
            {"name": "C", "exits": []},
        ])
        for change in ("duplicate", "moved", "unknown", "partial", "wrong key"):
            altered = copy.deepcopy(source)
            if change == "duplicate":
                altered[0]["exits"][1]["exit"] = "1"
            elif change == "moved":
                altered[1]["exits"][0], altered[0]["exits"][0] = (
                    altered[0]["exits"][0], altered[1]["exits"][0])
            elif change == "unknown":
                altered[0]["exits"][0]["hidden"] = "secret"
            elif change == "partial":
                altered.pop()
            else:
                altered[2]["building"] = altered[1]["building"]
            with self.subTest(change=change), self.assertRaises(AssertionError):
                nested.assert_frozen(source, altered)

    def test_native_mappings_bind_just_one_complete_read_and_one_form(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            project = nested.sources(root)
            breg = read(root / "mappings/renewal/breg.json")
            office = read(root / "mappings/renewal/casework.json")
            self.assertEqual(list(breg["operations"]), ["read"])
            _, snapshot = breg["operations"]["read"]
            batch = snapshot["contract"]["outputs"]["buildings"]
            self.assertEqual(batch["identity"], "building")
            self.assertEqual(batch["items"]["exits"]["identity"], "exit")
            [review] = office["operations"]["review"]
            self.assertEqual(review["inputs"]["buildings"], "buildings")
            self.assertEqual(review["contract"]["origins"]["buildings"]["settings"],
                             {"projection": "buildings"})
            for path in (project / "examples").glob("*.json"):
                calls = read(path)["expect"]["calls"]
                self.assertEqual([x["operation"] for x in calls],
                                 ["register.read", "register.read", "offices.review"])
                self.assertEqual(calls[-1]["values"]["buildings"], nested.display(nested.rows()))

    def test_snapshot_is_complete_and_filtered_by_the_filing(self):
        query = nested.collection()
        self.assertEqual(query["request"], dict(kind="query", snapshot=True, equals={"licenceId": "licence"}))
        self.assertEqual(query["fields"], dict(name="name", exits="exits"))
        self.assertEqual((query["pageSize"], query["maximumPages"], query["maximumItems"]), (1, 3, 3))

    def test_check_persisted_slot_requires_the_same_complete_snapshot(self):
        source = nested.rows()
        evidence = dict(source="licensing", recordType="building", snapshot="first", pages=3,
                        bytes=1024, projectionDigest=digest_of(source),
                        members=[dict(recordId=b["building"], revision=1) for b in source])
        output = dict(status="current", buildings=source)
        nested.check_snapshot(source, output, evidence)
        for change in (dict(snapshot=""), dict(pages=2), dict(bytes=32769),
                       dict(projectionDigest="wrong"), dict(members=evidence["members"][1:])):
            with self.subTest(change=change), self.assertRaises(AssertionError):
                nested.check_snapshot(source, output, dict(evidence, **change))
        reordered = copy.deepcopy(source)
        reordered[0]["exits"].reverse()
        with self.assertRaises(AssertionError):
            nested.check_snapshot(source, dict(output, buildings=reordered),
                                  dict(evidence, projectionDigest=digest_of(reordered)))


if __name__ == "__main__":
    unittest.main()
