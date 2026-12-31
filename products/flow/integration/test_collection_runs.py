# SPDX-License-Identifier: Apache-2.0
"""Keep incomplete reads, reordered output and changed snapshots out of the acceptance proof."""

import copy
import json
from pathlib import Path
import tempfile
import unittest
from urllib.parse import urlsplit
from xml.etree import ElementTree

import collection_runs as suite


class CollectionBoundaries(unittest.TestCase):
    def test_stocktaking_keeps_every_collection_protected_and_checks_unfiltered_snapshot_last(self):
        original = suite.STOCK / "contracts/providers/breg.inventory.json"
        initial = original.read_bytes()
        with tempfile.TemporaryDirectory() as root:
            project = suite.project(Path(root))
            provider = json.loads((project / "contracts/providers/breg.inventory.json").read_bytes())
            tree = ElementTree.parse(project / "processes/count.bpmn")
            outputs = {item.get("name"): item.get("from") for item in tree.findall(".//{*}output")}
            projections = {op["settings"]["projection"]: op for ops in provider["operations"].values()
                           for op in ops}
            for field, step, items in [("pair", "batch", "slots"), ("linked", "path", "slots"),
                                       ("search", "search", "slots"), ("snapshot", "checkpoint", "slots"),
                                       ("related", "changes", "proposals")]:
                self.assertNotIn(step + "." + items, outputs.values())
                published = projections[field]["outputs"][items]
                self.assertFalse(published.get("publish", False))
                self.assertEqual(published["maximumItems"], 4)
            self.assertEqual(set(outputs), {"current", "former", "latest"})
            example = json.loads((project / "examples/count.json").read_bytes())
            self.assertEqual(set(example["expect"]["output"]), set(outputs))
            self.assertEqual(example["expect"]["calls"][-1]["step"], "checkpoint")
            self.assertEqual([event["step"] for event in example["events"]],
                             [call["step"] for call in example["expect"]["calls"]])
        self.assertEqual(original.read_bytes(), initial)

    def test_each_page_requires_the_previous_cursor_and_the_same_snapshot(self):
        pages = [suite.Page("snapshot", (str(n),), str(n) if n else None, str(n+1) if n < 3 else None,
                            "fixed" if n else None, "fixed") for n in range(4)]
        suite.check_pages(pages, ["3", "2", "1", "0"])
        for change in [dict(cursor="other"), dict(following="1"), dict(pin="other"),
                       dict(snapshot="other"), dict(ids=("1",)), dict(ids=()), dict(ids=("1", "2"))]:
            with self.subTest(change=change), self.assertRaises(AssertionError):
                broken = list(pages)
                broken[2] = suite.Page(**dict(vars(pages[2]), **change))
                suite.check_pages(broken, ["0", "1", "2", "3"])

    def test_snapshot_protocol_rejects_wrong_pin_and_repeated_cursor(self):
        route = "/v1/records/slots:snapshot"

        def decoded(identifier, incoming, outgoing, snapshot):
            query = dict(cursor=incoming) if incoming else {}
            response = dict(items=[dict(recordId=identifier)], snapshot=snapshot,
                            pageInfo=dict(nextCursor=outgoing))
            return suite.page_from(route, query, response)

        first = decoded("a", None, "next", "original")
        second = decoded("b", "next", "last", "original")
        third = decoded("c", "last", None, "original")
        suite.check_pages([first, second, third], ["c", "a", "b"])
        for altered in (decoded("b", "next", "last", "replacement"),
                        decoded("b", "next", "next", "original")):
            with self.subTest(altered=altered), self.assertRaises(AssertionError):
                suite.check_pages([first, altered, third], ["a", "b", "c"])

    def test_loopback_fault_changes_only_the_first_continuation_received_by_flow(self):
        source = "/v1/records/slots:snapshot?accessProfile=inventory_read"
        start = urlsplit(source + "&limit=1")
        resume = urlsplit(source + "&cursor=first")
        first = dict(snapshot="current", pageInfo=dict(nextCursor="first"), items=[dict(recordId="a")])
        second = dict(snapshot="current", pageInfo=dict(nextCursor="second"), items=[dict(recordId="b")])
        original = json.dumps(second).encode()
        for fault, change in [("repeat-cursor", dict(pageInfo=dict(nextCursor="first"))),
                              ("changed-snapshot", dict(snapshot="previous"))]:
            with self.subTest(fault=fault):
                trace = suite.Trace()
                trace.reset(fault, previous="previous")
                search = urlsplit("/v1/records/slots?accessProfile=inventory_read&cursor=first")
                other = json.dumps(dict(items=second["items"], pageInfo=second["pageInfo"])).encode()
                self.assertEqual(trace.read(search, b"", other), other)
                raw = json.dumps(first).encode()
                self.assertEqual(trace.read(start, b"", raw), raw)
                self.assertFalse(trace.altered)
                sent = trace.read(resume, b"", original)
                self.assertEqual(json.loads(sent), dict(second, **change))
                self.assertEqual(trace.altered, [suite.page_from(start.path, dict(cursor="first"), json.loads(sent))])
                self.assertEqual(trace.select("snapshot")[-1], suite.Page(
                    "snapshot", ("b",), "first", "second", None, "current"))
                self.assertEqual(trace.read(resume, b"", original), original)
                trace.reset()
                self.assertFalse(trace.altered)
                self.assertEqual(trace.read(resume, b"", original), original)

    def test_persistent_mismatch_requires_a_fresh_first_page_on_every_attempt(self):
        source = "/v1/records/slots:snapshot?accessProfile=inventory_read"
        start = urlsplit(source + "&limit=1")
        resume = urlsplit(source + "&cursor=first")
        first = dict(snapshot="current", pageInfo=dict(nextCursor="first"), items=[dict(recordId="a")])
        second = dict(snapshot="current", pageInfo=dict(nextCursor="second"), items=[dict(recordId="b")])
        trace = suite.Trace()
        trace.reset("changed-snapshot", previous="previous", attempts=3)
        for attempt in range(3):
            self.assertEqual(json.loads(trace.read(start, b"", json.dumps(first).encode())), first)
            sent = json.loads(trace.read(resume, b"", json.dumps(second).encode()))
            self.assertEqual(sent, dict(second, snapshot="previous"))
            self.assertEqual(len(trace.altered), attempt + 1)
        self.assertTrue(all(page.snapshot == "current" for page in trace.select("snapshot")))
        trace.reset("changed-snapshot", previous="previous", attempts=3)
        trace.read(start, b"", json.dumps(first).encode())
        trace.read(resume, b"", json.dumps(second).encode())
        with self.assertRaises(AssertionError):
            trace.read(resume, b"", json.dumps(second).encode())

    def test_refused_page_must_not_leave_an_absence_or_partial_observation(self):
        suite.check_unconfirmed(("reserved", None, None))
        for phase, output, evidence in [
                ("confirmed", None, None),
                ("reserved", dict(status="absent"), None),
                ("reserved", dict(status="loaded", slots=[]), None),
                ("reserved", None, dict(pages=1, members=[]))]:
            with self.subTest(phase=phase, output=output, evidence=evidence), self.assertRaises(AssertionError):
                suite.check_unconfirmed((phase, output, evidence))

    def test_empty_single_and_over_limit_pages_are_not_interchangeable(self):
        zero = [suite.Page("linked", ())]
        one = [suite.Page("linked", ("x",))]
        suite.check_pages(zero, [])
        suite.check_pages(one, ["x"])
        pages = [suite.Page("linked", (str(n),), str(n) if n else None, str(n+1)) for n in range(4)]
        suite.check_pages(pages, list("01234"), overflow=True)
        for wrong, expected in [(zero, ["x"]), (one, []), (pages, list("0123")),
                                (pages, list("01234")), ([], [])]:
            with self.subTest(expected=expected), self.assertRaises(AssertionError):
                suite.check_pages(wrong, expected)

    def test_incomplete_or_duplicate_pairs_fail_closed(self):
        pair = {"items": [{"id": "a", "record": {"data": {"recordId": "a"}}},
                          {"id": "b", "record": {"data": {"recordId": "b"}}}]}
        page = suite.batch(pair, ["a", "b"])
        self.assertEqual(page.ids, ("a", "b"))
        for case in (["a", "a"], ["b", "a"], ["a"]):
            with self.subTest(case=case), self.assertRaises(AssertionError):
                suite.batch(pair, case)
        hidden = copy.deepcopy(pair)
        hidden["items"][1] = {"id": "b", "problem": {"code": "resource.not-found"}}
        self.assertEqual(suite.batch(hidden, ["a", "b"]).kind, "missing")
        hidden["items"][1]["problem"]["recordId"] = "hidden"
        with self.assertRaises(AssertionError):
            suite.batch(hidden, ["a", "b"])

    def test_protected_page_members_must_match_both_ids_and_versions(self):
        items = [{"slot": "a", "version": 4}, {"slot": "b", "version": 3}]
        output = dict(slots=items, status="loaded")
        evidence = dict(pages=2, snapshot="retained", members=[dict(recordId="a", revision=4),
                                                             dict(recordId="b", revision=3)])
        suite.check_binding("snapshot", output, evidence, items, "retained")
        for change in (dict(snapshot="changed"), dict(pages=1), dict(members=[]),
                       dict(members=list(reversed(evidence["members"])))):
            with self.subTest(change=change), self.assertRaises(AssertionError):
                suite.check_binding("snapshot", output, dict(evidence, **change), items, "retained")
        proposals = [dict(proposal="draft", version=3, submission=2, state="submitted")]
        receipt = dict(proposals=proposals, status="loaded")
        evidence = dict(pages=1, members=[dict(proposalId="draft", revision=3, submissionVersion=2)])
        suite.check_binding("related", receipt, evidence, proposals)
        evidence["members"][0]["submissionVersion"] = 1
        with self.assertRaises(AssertionError):
            suite.check_binding("related", receipt, evidence, proposals)

    def test_order_version_shape_and_type_all_matter(self):
        rows = [{"slot": "b", "version": 2, "quantity": 0}, {"slot": "a", "version": 1, "quantity": 1}]
        expected = {"pair": suite.ordered(rows, "slot")}
        self.assertEqual([row["slot"] for row in expected["pair"]], ["a", "b"])
        suite.check_output(copy.deepcopy(expected), expected)
        for value in [rows, rows[:1], rows * 2, [rows[1], rows[1]], [dict(rows[1], version=2), rows[0]],
                      [dict(rows[1], quantity=True), rows[0]], [dict(rows[1], extra=True), rows[0]]]:
            with self.subTest(value=value), self.assertRaises(AssertionError):
                suite.check_output({"pair": value}, expected)


if __name__ == "__main__":
    unittest.main()
