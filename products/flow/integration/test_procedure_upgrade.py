# SPDX-License-Identifier: Apache-2.0
"""Run with FLOW_BIN_DIR and FLOW_PG_BIN set, using python3 -m unittest -v test_procedure_upgrade."""

import os
import tempfile
import unittest
from argparse import Namespace
from pathlib import Path
from xml.dom.minidom import parse

import procedure_upgrade as journey
from projects import read
from services import STACK


def edges(path):
    return {node.getAttribute("id"): (node.getAttribute("sourceRef"), node.getAttribute("targetRef"))
            for node in parse(str(path)).getElementsByTagName("sequenceFlow")}


class Sources(unittest.TestCase):
    def test_an_in_flight_recheck_is_not_a_parked_wait(self):
        status = dict(state="waiting", waitingFor="office", dueAt="2026-01-02T09:00:00Z",
                      checkExpectedAt=None, occurrences={"byState": {"confirmed": 1, "accepted": 1}},
                      receipt=None)
        host = Namespace(status=lambda _: status)
        self.assertIsNone(journey.waiting(host, {}))
        status["checkExpectedAt"] = status["dueAt"]
        self.assertEqual(journey.waiting(host, {}), status)

    def test_only_the_child_can_request_the_timed_decision(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            project = journey.sources(root)
            manifest = read(project / "flow.yaml")
            self.assertTrue(manifest["apiVersion"].endswith("/v1alpha2"))
            self.assertFalse((project / "contracts").exists())
            self.assertEqual(set(manifest["processes"]["assessment"]), {"file", "callable"})
            mappings = root / "mappings/renewal"
            self.assertEqual(list(read(mappings / "breg.json")["operations"]), ["read"])
            operations = read(mappings / "casework.json")["operations"]
            self.assertEqual(list(operations), ["review"])
            [review] = operations["review"]
            contract = review["contract"]
            self.assertEqual(contract["recovery"]["settlement"], "by-key")
            self.assertEqual(contract["permittedDeadlineSeconds"], [journey.DEADLINE])
            self.assertTrue(contract["enforcesExpiry"] and contract["deadlineRequired"])
            parent = parse(str(project / "processes/service.bpmn"))
            self.assertFalse(parent.getElementsByTagNameNS("urn:registry:flow:1", "call"))
            graph = parse(str(project / "processes/assessment.bpmn"))
            calls = graph.getElementsByTagNameNS("urn:registry:flow:1", "call")
            self.assertEqual([c.getAttribute("ref") for c in calls], ["register.read", "offices.review"])
            [boundary] = graph.getElementsByTagName("boundaryEvent")
            self.assertEqual(boundary.getAttribute("attachedToRef"), "review")
            [duration] = boundary.getElementsByTagName("timeDuration")
            self.assertEqual(duration.firstChild.data, f"PT{journey.DEADLINE}S")

    def test_replacement_changes_the_child_return_for_identical_approval(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            old, new = journey.sources(root), root / "new"
            journey.revised(old, new)
            parent, child = "processes/service.bpmn", "processes/assessment.bpmn"
            self.assertEqual((old / parent).read_bytes(), (new / parent).read_bytes())
            before = edges(old / child)
            self.assertEqual(before["shop"], ("routing", "routine"))
            self.assertEqual(before["practice"], ("routing", "follow_up"))
            self.assertEqual(edges(new / child), dict(before, shop=before["practice"], practice=before["shop"]))
            original = read(old / "examples/success.json")
            replacement = read(new / "examples/success.json")
            self.assertEqual(original["expect"]["end"], "recorded")
            self.assertEqual(replacement["expect"]["end"], "referred")
            self.assertEqual(original["events"], replacement["events"])
            self.assertEqual(original["events"][1]["step"], "assess/review")
            self.assertEqual(original["events"][1]["response"]["status"], "approved")


class Hosted(unittest.TestCase):
    def run_case(self, scenario):
        binaries = Path(os.environ.get("FLOW_BIN_DIR", STACK / "target/debug")).resolve()
        pg = Path(os.environ["FLOW_PG_BIN"]) if scenario != "controls" else None
        args = Namespace(bin_dir=binaries, flow_bin_dir=binaries, postgres_bin_dir=pg)
        journey.exercise(args, scenario)

    def test_digest_and_grant_controls(self):
        self.run_case("controls")

    def test_cancel_during_call_and_restart(self):
        self.run_case("cancel")

    def test_replacement_with_live_owner_wait_and_independent_service(self):
        self.run_case("upgrade")


if __name__ == "__main__":
    unittest.main()
