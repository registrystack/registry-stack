# SPDX-License-Identifier: Apache-2.0
"""Check letter evidence against its distinct owner sources."""

from copy import deepcopy
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock

import letter_record as suite


class LetterRecord(unittest.TestCase):
    def test_owner_acknowledgement_and_receipt_replay_have_distinct_routes(self):
        for capture, endpoint in ((False, "hooks"), (True, "events")):
            with self.subTest(capture=capture), tempfile.TemporaryDirectory() as work:
                _, dev = suite.register_project(Path(work), "http://127.0.0.1:8800", capture=capture)
                self.assertEqual(dev["externalBreg"]["hooks"]["submissions"]["path"],
                                 "/v1/triggers/letter/" + endpoint)

    def test_intake_time_is_stamped_by_owner_and_in_signed_projection(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            suite.register_project(root, "http://127.0.0.1:8800")
            model = suite.read(root / "breg/registry.yaml")
            submit = model["actions"]["file_renewal"]
            self.assertNotIn("first-submitted-at", [item["id"] for item in submit["inputs"]])
            self.assertEqual(submit["plan"]["effects"][0]["set"]["first-submitted-at"],
                             {"fromSystem": "request-time"})
            self.assertEqual(model["recordTypes"]["licence"]["hooks"][0]["projection"],
                             ["first-submitted-at"])
            self.assertNotIn("licensing_write", model["accessProfiles"])

    def test_licence_id_and_revision_are_bound_to_the_same_filing_event(self):
        spec = suite.mapping(historical=False)
        read, address = spec["operations"]["read"]
        self.assertEqual(spec["events"]["renewal_filed"]["fields"]["issuedAt"],
                         {"type": "instant", "basis": "confirmed"})
        self.assertEqual(suite.FILING_TIME, "data.values.first-submitted-at")
        origins = read["contract"]["origins"]
        self.assertEqual(origins["recordId"]["group"], origins["revision"]["group"])
        for name in ("recordId", "revision"):
            self.assertTrue(origins[name]["start"])
            self.assertEqual(origins[name]["trigger"]["event"], "renewal_filed")
        self.assertIn("issuedAt", read["requiredOutputs"])
        self.assertEqual(read["outputs"]["issuedAt"], "firstSubmittedAt")
        self.assertEqual(address["contract"]["origins"]["address"]["field"], "residence")

    def test_inspection_order_and_rendered_digest_must_match_owner_results(self):
        stamp = "2026-03-08T15:04:07.352590+00:00"
        rows = [dict(inspection=str(i), version=1, finding=str(i)) for i in [3, 5]]
        expected = dict(name="Carl", address="East Road", inspections=rows)
        output = dict(status="loaded", inspections=rows)
        members = [dict(recordId=str(i), revision=1) for i in [3, 5]]
        effects = dict(intake=("confirmed", dict(name="Carl", residence="home", agent="else",
                                                issuedAt=stamp, status="filed"),
                                dict(recordId="source", historical=True, revision=2)),
                       address=("confirmed", dict(address="East Road", status="current"),
                                dict(recordId="home", revision=1)),
                       visits=("confirmed", output, dict(members=members, pages=2)),
                       print_letter=("confirmed", dict(digest="first"), {}))

        def check(actual):
            suite.check_effects(actual, "source", "home", "else", stamp, expected, "first")

        check(effects)
        canonical = deepcopy(effects)
        canonical["intake"][1]["issuedAt"] = "2026-03-08T15:04:07.352590Z"
        check(canonical)
        for step, index, change in (
                ("intake", 2, {"revision": 3}), ("intake", 2, {"historical": False}),
                ("intake", 1, {"issuedAt": "2026-03-08T15:04:07Z"}),
                ("address", 2, {"recordId": "else"}), ("address", 1, {"address": "Other Road"}),
                ("visits", 1, {"inspections": []}), ("visits", 1, {"inspections": rows[::-1]}),
                ("visits", 2, {"members": members[:1]}), ("visits", 2, {"pages": 1}),
                ("print_letter", 1, {"digest": "second"})):
            with self.subTest(step=step, index=index, change=change), self.assertRaises(AssertionError):
                altered = deepcopy(effects)
                altered[step][index].update(change)
                check(altered)

    def test_signed_text_and_historical_clock_are_separately_declared(self):
        spec = suite.mapping()
        fields = spec["events"]["renewal_filed"]["fields"]
        self.assertNotIn("issuedAt", fields)
        self.assertEqual(fields["filedAt"], dict(type="string", maximumLength=40, basis="confirmed"))
        self.assertEqual(spec["operations"]["read"][0]["outputs"]["issuedAt"], "firstSubmittedAt")

    def test_excess_is_not_an_empty_render_or_a_successful_partial_read(self):
        pending = ("blocked", None, None)
        effects = dict(intake=("confirmed", {}, {}), address=("confirmed", {}, {}), visits=pending)
        suite.check_excess(effects)
        for bad in (dict(print_letter=pending), dict(visits=("confirmed", {"inspections": []}, {})),
                    dict(visits=("unknown", None, dict(pages=2)))):
            with self.subTest(bad=bad), self.assertRaises(AssertionError):
                suite.check_excess(dict(effects, **bad))

    def test_only_the_native_inspection_bound_counts_as_render_refusal(self):
        response = dict(code="document-generation.data-invalid", pointers=["/data/inspections"])
        owner = Mock()
        owner.request.return_value = (400, response, {})
        data = dict(inspections=[{}, {}, {}])
        suite.reference(owner, "2026-03-08T15:04:07Z", data, "Other Road")
        for change in (dict(code="document-generation.unknown-document"), dict(code="render.data-invalid"),
                       dict(pointers=["/data/address"])):
            with self.subTest(change=change), self.assertRaises(AssertionError):
                owner.request.return_value = (400, dict(response, **change), {})
                suite.reference(owner, "2026-03-08T15:04:07Z", data, "Other Road")


if __name__ == "__main__":
    unittest.main()
