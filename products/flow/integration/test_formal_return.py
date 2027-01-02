# SPDX-License-Identifier: Apache-2.0
"""Check the real return journey's contracts before starting any owner process."""

import copy
import tempfile
import unittest
from pathlib import Path

import formal_return as journey
import register_runs as register
from group_runs import digest_of
from projects import read


class FormalReturn(unittest.TestCase):
    def test_only_the_record_owner_sets_the_reference_to_the_previous_filing(self):
        model = journey.registry("sha256:" + "0" * 64)
        licence = model["recordTypes"]["licence"]
        self.assertEqual(licence["hooks"][0]["projection"], ["replaces-revision"])
        actions = model["actions"]
        amend = actions["amend_renewal"]
        self.assertEqual({f["id"] for f in amend["inputs"]}, {"licence", "category", "proposed-expiry"})
        writes = amend["plan"]["effects"][0]["set"]
        self.assertEqual(writes["replaces-revision"], {"fromSystem": "previous-revision"})
        self.assertNotIn("first-submitted-at", writes)
        self.assertNotIn("replaces-revision", actions["file_renewal"]["plan"]["effects"][0]["set"])
        for field in ("issuer", "claim", "subject"):
            key = "submitter-" + field
            self.assertEqual(writes[key], actions["file_renewal"]["plan"]["effects"][0]["set"][key])
        profiles = model["accessProfiles"]
        for role in ("licensing_membership", "licensing_read"):
            [grant] = profiles[role]["permissions"]["records"]
            self.assertEqual(grant["operations"], ["get"])
            self.assertIn("replaces-revision", grant["readableFields"])
        self.assertEqual([p["action"] for p in profiles["licensing_write"]["permissions"]["actions"]],
                         ["renew_licence"])

    def test_notice_is_exactly_the_approved_list_for_one_initiator(self):
        with tempfile.TemporaryDirectory() as tmp:
            rules = journey.office_policy(Path(tmp))["displaySchema"]["x-registry-office"]["formalReturn"]
        self.assertEqual(rules["recipient"], "initiator")
        self.assertEqual(rules["replacementField"], "replacesRevision")
        self.assertEqual(rules["limit"], {"maximumReturns": 2, "escalationQueue": "escalation"})
        self.assertEqual({item["input"] for item in rules["codes"].values()}, {"proposedExpiry", "category"})
        selected = journey.changes(rules, ("expiry", "category"))
        self.assertEqual(journey.notice(selected),
                         "Please correct your filing. Correct the expiry date. 2029-01-31 Confirm the category.")
        self.assertNotIn(selected["reason"], journey.notice(selected))
        released = {k: selected[k] for k in ("outcome", "publicReason", "result")}
        released["status"] = selected["type"]
        journey.check_release(selected, released)
        for change in ("instruction", "example", "code", "private"):
            altered = copy.deepcopy(released)
            altered["result"]["corrections"][0][change] = "unapproved"
            with self.subTest(change=change), self.assertRaises(AssertionError):
                journey.check_release(selected, altered)
        with self.assertRaises(AssertionError):
            journey.check_release(selected, dict(released, result=None))

    def test_the_checked_return_ends_without_an_action_and_never_publishes_corrections(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            project = journey.sources(root)
            casework = read(root / "mappings/renewal/casework.json")
            [review] = casework["operations"]["review"]
            outputs = review["contract"]["outputs"]
            self.assertIn("changes-requested", outputs["status"]["codes"])
            self.assertEqual(outputs["receipt"]["on"], ["approved"])
            self.assertNotIn("corrections", outputs)
            self.assertNotIn("result", outputs)
            self.assertEqual(review["inputs"]["newExpiry"], "proposedExpiry")
            [notice] = read(project / "contracts/providers/messaging.licensing.json")["operations"]["deliver"]
            self.assertEqual((notice["decision"], notice["notShown"]), ("required", ["application"]))
            cases = {p.stem: read(p) for p in (project / "examples").glob("*.json")}
            returned = cases["returned"]
            self.assertEqual(returned["expect"]["end"], "changes-requested")
            self.assertEqual(returned["expect"]["output"], {})
            self.assertEqual([c["operation"] for c in returned["expect"]["calls"]],
                             ["register.read", "offices.review", "outbox.deliver"])
            self.assertEqual([c["operation"] for c in cases["success"]["expect"]["calls"]],
                             ["register.read", "offices.review", "register.action"])
            self.assertEqual([c["operation"] for c in cases["declined"]["expect"]["calls"]],
                             ["register.read", "offices.review"])
            self.assertNotIn("corrections", returned["events"][1]["response"])
            self.assertNotIn("receipt", returned["events"][1]["response"])
            [send] = read(project / "contracts/providers/messaging.licensing.json")["operations"]["deliver"]
            self.assertEqual(send["settings"]["selector"], "initiator")
            self.assertEqual(send["origins"]["reason"]["group"], "returned")
            self.assertEqual(send["origins"]["reason"]["field"], "publicReason")
            self.assertEqual(send["origins"]["application"]["field"], "licence")
            self.assertEqual(send["settings"]["evidence"], "delivered")
            self.assertEqual(send["recovery"]["settlement"], "by-key")

    def test_return_and_escalation_have_independent_rosters_and_minimal_notifications_grants(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            journey.office_policy(root)
            office = read(root / "casework/casework.yaml")
            self.assertEqual(office["teams"]["licensing-office"]["serves"], ["licensing"])
            self.assertEqual(office["teams"]["escalation-office"]["serves"], ["escalation"])
            self.assertTrue(office["reviewPolicies"][journey.POLICY]["stages"][0]["excludeInitiator"])
            base = journey.notifications(root, None, None)
            model = read(base / "notifications.yaml")
            self.assertEqual(model["accessProfiles"]["case-notices"]["templates"], ["corrections"])
            self.assertEqual(model["accessProfiles"]["case-notices"]["senderProfiles"], ["counter"])
            template = base / "templates/corrections/1"
            self.assertEqual((template / "en/text.j2").read_text(), "{{ instructions }}")
            self.assertEqual(read(template / "schema.json")["required"], ["instructions"])
            self.assertFalse(read(template / "schema.json")["additionalProperties"])

    def test_a_replacement_cannot_change_the_retained_request_result_subject_or_digest(self):
        previous = dict(requestId="request", resultId="result", subject={"version": "2"},
                        submissionDigest="sha256:" + "1" * 64, status=journey.RETURN,
                        result={"private": "never include me"})
        expected = {k: previous[k] for k in ("requestId", "resultId", "subject", "submissionDigest")}
        self.assertEqual(journey.marker(None), {"version": 1})
        self.assertEqual(journey.marker(previous), {"version": 1, "previous": expected})
        for settlement in ("rejected", "answered", "approved", "superseded"):
            with self.subTest(settlement=settlement), self.assertRaises(AssertionError):
                journey.marker(dict(previous, status=settlement))

    def test_replacement_and_identity_require_exact_owner_evidence(self):
        data = dict(registrationNumber=register.CASES[0][0], currentExpiry=register.CURRENT,
                    category="retail", proposedExpiry="2028-01-31", replacesRevision=None,
                    submitterSubject="licensing-clerk", submitterClaim="sub",
                    firstSubmittedAt="2026-01-01T10:00:00Z", submitterIssuer=journey.signed_runs.ISSUER)
        def row(revision, fields):
            return dict(recordId="licence", revisionId=str(revision), domainData=fields)

        first = journey.identity(row(2, data), 2)
        newer = dict(data, proposedExpiry="2029-01-31", replacesRevision=2)
        identity = journey.identity(row(3, newer), 3, first)
        facts = {k: newer[k] for k in register.FILED}
        self.assertEqual(identity["subject"]["digest"], digest_of(dict(facts, recordId="licence", revision=3)))
        for delta in [dict(submitterSubject="another"), dict(replacesRevision=None), dict(replacesRevision=1),
                      dict(firstSubmittedAt="2026-01-01T10:00:01Z")]:
            with self.subTest(delta=delta), self.assertRaises(AssertionError):
                journey.identity(row(3, dict(newer, **delta)), 3, first)
        del data["replacesRevision"]
        with self.assertRaises(AssertionError):
            journey.identity(row(2, data), 2)

    def test_the_selected_get_must_vouch_for_the_actual_predecessor_pointer(self):
        names = ["submitterIssuer", "submitterClaim", "submitterSubject", "firstSubmittedAt"]
        grant = dict(version=1, fields=names)
        operation = dict(operation="get", accessProfile="licensing_membership", sourceRecordType="licence",
                         trustedFilingDigests=[digest_of(grant), digest_of(dict(grant, previousRevision="replacesRevision"))])
        journey.check_marker([operation], "licensing_membership")
        for field in ("other", "previousRevision"):
            altered = dict(operation, trustedFilingDigests=[digest_of(grant), digest_of(dict(grant, previousRevision=field))])
            with self.assertRaises(AssertionError):
                journey.check_marker([altered, dict(operation, accessProfile="another")], "licensing_membership")

    def test_a_fresh_receipt_cannot_make_a_different_case_or_skip_a_round(self):
        work = "24330939-f98a-4177-ae52-3d5eb0e006de"
        previous = dict(requestId="request", resultId="result", subject={"version": "2"},
                        submissionDigest="sha256:" + "1" * 64, status=journey.RETURN)
        filed = dict(subject={"version": "3"}, initiator={"subject":"licensing-clerk"},
                     firstSubmittedAt="2026-01-01T10:00:00Z")
        proof = dict(workId=work, requesterReference="original", round=2, returnReview=journey.marker(previous))
        display = dict(proposedExpiry="2029-01-31")
        snapshot = dict(display=display, returnReview=proof["returnReview"])
        request = dict(**filed, requesterReference="original", work=dict(procedure="renewal", step="decide", round=2),
                       context=dict(mode="submitted", snapshot=snapshot))

        def verify(body, protected):
            result = dict(subject=filed["subject"], submissionDigest=journey.renewal_sites.submission_digest(body))
            journey.check_submission(body, protected, result, filed, display, 2, previous, work, "original")

        body = dict(workId=work, request=request)
        verify(body, proof)
        for field, value in [("round", 3), ("requesterReference", "next"),
                             ("workId", "a075e488-ae82-4ed8-b2c9-34c58ee8cc78"), ("returnReview", {"version":1})]:
            other, altered = copy.deepcopy(body), dict(proof, **{field:value})
            if field == "round":
                other["request"]["work"]["round"] = value
            elif field == "returnReview":
                other["request"]["context"]["snapshot"]["returnReview"] = value
            elif field == "workId":
                other["workId"] = value
            else:
                other["request"][field] = value
            with self.subTest(field=field), self.assertRaises(AssertionError):
                verify(other, altered)

    def test_holder_sees_the_same_reference_and_policy_but_only_the_selected_display(self):
        display = {"category": "professional", "proposedExpiry": "2029-01-31"}
        pin = {"id": journey.POLICY, "version": "1"}
        policy = dict(identity=pin, displaySchema={"x-registry-office": {
            "formalReturn": {"replacementField": "replacesRevision"}}})
        context = dict(policyClosure=policy, requesterReference="original", context=dict(snapshot=display))
        journey.check_holder(context, display, "original", pin)
        for delta in [dict(requesterReference="next"), dict(policyClosure=dict(policy, identity={})),
                      dict(context=dict(snapshot=dict(display, replacesRevision=2))),
                      dict(returnReview={"version": 1}), dict(notes=journey.delivery.PRIVATE)]:
            with self.subTest(field=next(iter(delta))), self.assertRaises(AssertionError):
                journey.check_holder(dict(context, **delta), display, "original", pin)

    def test_return_is_not_an_approval_even_for_the_original_filing(self):
        result = dict(status=journey.RETURN, completedAt="2026-01-01T10:00:00Z", outcome="revise",
                      publicReason=journey.REASON, resultId="result")
        output = {k: result[k] for k in ("status", "completedAt", "outcome", "publicReason")}
        journey.check_projection(output, result)
        for delta in [dict(receipt="result"), dict(publicReason="internal"), dict(result={}), dict(outcome="renew")]:
            with self.subTest(field=next(iter(delta))), self.assertRaises(AssertionError):
                journey.check_projection(dict(output, **delta), result)
        approval = dict(status="approved", completedAt=result["completedAt"], outcome="renew")
        journey.check_projection(dict(approval, receipt="fresh"), dict(approval, resultId="fresh"))
        with self.assertRaises(AssertionError):
            journey.check_projection(dict(approval, receipt="result"), dict(approval, resultId="fresh"))

    def test_public_operator_view_cannot_contain_instructions_or_identity(self):
        rules = {"codes":{"expiry":{"instruction":"Correct the date.","example":"2029-01-31"}}}
        decision = journey.changes(rules, ("expiry",))
        journey.check_private(dict(state="completed", outcome=journey.RETURN), decision)
        for value in (decision["reason"], decision["publicReason"], "Correct the date.", "2029-01-31",
                      journey.delivery.PHONE, "licensing-clerk", dict(returnReview={"version":1})):
            with self.assertRaises(AssertionError):
                journey.check_private(dict(extra=value), decision)


if __name__ == "__main__":
    unittest.main()
