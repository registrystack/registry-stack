# SPDX-License-Identifier: Apache-2.0
"""Disclosure assertions for the installed public-reason journey."""

import tempfile
import unittest
from pathlib import Path

import reason_runs as reasons
from projects import read, response


class PublicReasons(unittest.TestCase):
    def test_every_public_rule_is_exercised_including_omission_and_invalid_attempts(self):
        self.assertEqual(reasons.CASES, {
            "none": [(True, False)],
            "optional": [(None, True), (None, False)],
            "required": [(False, True)],
        })
        for mode in reasons.CASES:
            for status, private in [("approved", False), ("rejected", True)]:
                self.assertEqual([(bad, give) for value, bad, give in reasons.journeys(mode)
                                  if value == status], reasons.CASES[mode])
                outcome = dict(reasonRequired=private, publicReason="none")
                if private:
                    outcome.update(publicReason="required", maximumPublicReasonLength=128)
                reasons.configure_rule(outcome, mode)
                self.assertEqual(outcome["reasonRequired"], private)
                self.assertEqual(outcome["publicReason"], mode)
                self.assertEqual(outcome.get("maximumPublicReasonLength"), None if mode == "none" else 128)
        with self.assertRaises(ValueError):
            reasons.configure_rule({}, "unrestricted")

    def test_no_private_output_and_only_an_explicit_public_release(self):
        for mode in reasons.CASES:
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as root:
                p = reasons.sources(Path(root), mode)
                rules = read(p.parents[1] / "mappings/decision/casework.json")
                [review] = rules["operations"]["review"]
                outputs = review["contract"]["outputs"]
                self.assertNotIn("reason", outputs)
                self.assertTrue(all(not v.get("publish") for k, v in outputs.items() if k != "publicReason"))
                self.assertEqual("publicReason" in outputs, mode != "none")
                if mode != "none":
                    field = outputs["publicReason"]
                    self.assertEqual(field["on"], ["approved", "rejected"])
                    self.assertEqual(field["maximumLength"], 128)
                    self.assertEqual(field["type"], "string")
                    self.assertEqual(field.get("optional", False), mode == "optional")
                    self.assertEqual(field.get("publish", False), mode != "none")
                self.assertFalse((p / "contracts/providers").exists())
                graph = (p / "processes/service.bpmn").read_text()
                self.assertEqual(graph.count('from="review.publicReason"'), len(reasons.PUBLISHED[mode]))
                self.assertEqual(reasons.PUBLISHED[mode], dict(
                    none=(), optional=("rejected",), required=("approved", "rejected"))[mode])
                self.assertNotIn('from="review.reason"', graph)
                examples = [read(path) for path in (p / "examples").glob("*.json")]
                self.assertCountEqual(
                    [(response(ex, "review")["status"], "publicReason" in response(ex, "review"))
                     for ex in examples],
                    [(status, supplied) for status, _, supplied in reasons.journeys(mode)])
                for example in examples:
                    result = response(example, "review")
                    released = "publicReason" in result and result["status"] in reasons.PUBLISHED[mode]
                    self.assertEqual(example["expect"]["output"],
                                     {"reason": result["publicReason"]} if released else {})

    def test_approval_receipt_only_reaches_the_protected_projection(self):
        private, public = "private-marker", "offered"
        result = dict(status="approved", outcome="renew", completedAt="2027-01-01T00:00:00Z",
                      publicReason=public, resultId="approval-id")
        projection = dict(status="approved", outcome="renew", completedAt=result["completedAt"],
                          publicReason=public, receipt="approval-id")
        reasons.check_projection(result, projection, private)
        reasons.check_release(result, {"reason": public}, public, private, status="approved")
        reasons.check_release(result, {}, public, private, status="approved", publish=False)
        for bad in (dict(projection, receipt="other"), dict(projection, note=private)):
            with self.assertRaises(AssertionError):
                reasons.check_projection(result, bad, private)
        with self.assertRaises(AssertionError):
            reasons.check_release(result, projection, public, private, status="approved")

    def test_whole_recipient_response_and_headers_exclude_unmapped_data(self):
        status = dict(run="run", receipt="receipt")
        private, public = "private-marker", "public-marker"
        view = dict(status, output={"reason": public})
        self.assertEqual(reasons.check_recipient(status, view, {}, private, public), view["output"])
        for bad, headers in [(dict(view, other=public), {}), (dict(view, note=private), {}),
                             (dict(view, receipt="other"), {}), (view, {"X-Reason": public}),
                             (view, {"X-Note": private}), (dict(view, output={"reason": private}), {})]:
            with self.assertRaises(AssertionError):
                reasons.check_recipient(status, bad, headers, private, public)

    def test_owner_releases_only_the_agreed_result_and_public_field(self):
        private, public = "private-marker", "public-marker"
        result = dict(status="approved", outcome="renew", completedAt="completed", resultId="approval",
                      availableUntil="expiry", requestId="request", subject={}, policy={}, submissionDigest="digest")
        reasons.check_producer(result, {}, private, public)
        reasons.check_producer(dict(result, publicReason=public), {}, private, public)
        for bad, headers in [(dict(result, publicReason=private), {}), (dict(result, note=public), {}),
                             (dict(result, result={}), {}), (dict(result, subject={"note": public}), {}),
                             (result, {"X-Reason": public}), (result, {"X-Note": private})]:
            with self.assertRaises(AssertionError):
                reasons.check_producer(bad, headers, private, public)

    def test_private_reason_cannot_reach_any_release_channel_or_test_failure(self):
        note = "private-marker"
        for value in [dict(x=[dict(message=note)]), note.encode(), f"invalid {note}"]:
            with self.assertRaises(AssertionError) as failure:
                reasons.excludes(value, note)
            self.assertNotIn(note, str(failure.exception))

    def test_omitted_is_not_blank_null_or_a_substituted_public_reason(self):
        result = dict(status="rejected", outcome="decline")
        note = "private-marker"
        reasons.check_release(result, {}, None, note)
        given = dict(result, publicReason="Declined")
        reasons.check_release(given, dict(reason="Declined"), "Declined", note)
        for reason in (None, "", "Incorrect", note):
            with self.assertRaises(AssertionError):
                reasons.check_release(dict(result, publicReason=reason), {}, None, note)
            with self.assertRaises(AssertionError):
                reasons.check_release(given, dict(reason=reason), "Declined", note)
        for bad in (dict(result, reason=note), dict(result, private=note), dict(result, status="approved")):
            with self.assertRaises(AssertionError):
                reasons.check_release(bad, {}, None, note)
        with self.assertRaises(AssertionError):
            reasons.check_release(given, dict(reason="Declined", extra=True), "Declined", note)

    def test_optional_projection_is_checked_before_any_terminal_release(self):
        result = dict(status="rejected", outcome="decline", completedAt="2027-01-01T00:00:00Z")
        reasons.check_projection(result, result, "private-marker")
        actual = dict(result, publicReason="Offered")
        reasons.check_projection(actual, actual, "private-marker")
        reasons.check_release(actual, {}, "Offered", "private-marker", publish=False)
        with self.assertRaises(AssertionError):
            reasons.check_release(actual, dict(reason="Offered"), "Offered", "private-marker", publish=False)
        for producer, projected in [(actual, result), (result, actual),
                                    (actual, dict(actual, publicReason="wrong")),
                                    (actual, dict(actual, reason="private-marker"))]:
            with self.assertRaises(AssertionError):
                reasons.check_projection(producer, projected, "private-marker")

    def test_diagnostics_must_identify_the_public_field_without_echoing_the_note(self):
        for mode, reason in [("none", "public-reason-not-declared"), ("required", "public-reason-required")]:
            headers = {"registry-casework-validation-path": "$.publicReason",
                       "registry-casework-validation-reason": reason}
            problem = dict(code="request.invalid")
            reasons.check_refusal(mode, problem, headers, "private-marker")
            with self.assertRaises(AssertionError):
                reasons.check_refusal(mode, dict(problem, detail="wrong-public"), headers,
                                      "private-marker", "wrong-public")
            for wrong, changed in [(dict(problem, detail="private-marker"), headers),
                                   (problem, {"registry-casework-validation-reason": reason}),
                                   (problem, dict(headers, detail="private-marker")),
                                   (dict(code="review.blocked"), headers)]:
                with self.assertRaises(AssertionError):
                    reasons.check_refusal(mode, wrong, changed, "private-marker")

    def test_audit_must_contain_exactly_the_expected_presence_flags(self):
        def event(flag, key="a"):
            return dict(record=dict(event="casework.review-decided", publicReasonGiven=flag,
                                    accountabilityEventId="id-" + key, reviewRequestPseudonym="request-" + key))

        expected = [True, False]
        replay = dict(record=dict(event="casework.review-decided", outcome="replayed"))
        reasons.check_audit([event(True), replay, event(False, "b")], expected)
        disclosed = event(False, "b")
        disclosed["record"]["publicReason"] = "offered"
        for wrong in ([], [event(True)], [event(True), event(False)], [event(True), disclosed],
                      [event(True)] * 2, [event(False), event(True, "b")], [event(1), event(0, "b")],
                      [event(True), event(False), event(True)]):
            with self.assertRaises(AssertionError):
                reasons.check_audit(wrong, expected)
