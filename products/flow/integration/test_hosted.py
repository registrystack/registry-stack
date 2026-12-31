# SPDX-License-Identifier: Apache-2.0
"""Guard direct source selection and permit package pins."""

import json
import unittest

from hosted import hook_binding, permit_digest, PERMIT
from office_runs import ANSWERS, check_answers


class HostedTests(unittest.TestCase):
    def test_owner_settlement_is_required_separately_from_admission(self):
        from hosted import delivery_summary
        self.assertEqual(delivery_summary([("delivered", 1, None)]), (1, 1))
        self.assertEqual(delivery_summary([("delivered", 2, None), ("delivered", 1, None)]), (2, 3))
        for rows in ([], [("pending", 1, "handler-source")], [("leased", 1, None)]):
            self.assertIsNone(delivery_summary(rows))
        for rows in ([("dead-lettered", 2, "handler-source")], [("delivered", 0, None)]):
            with self.assertRaises(AssertionError):
                delivery_summary(rows)

    def test_a_refusal_has_its_code_and_a_diagnostic_that_explains_it(self):
        from hosted import check_refusal
        code = "flow.deployment.incompatible"
        why = dict(code="flow.installation.limit-too-low", message="The limit is too low.", path="/providers")
        for said in (dict(code=code), dict(code=code, diagnostic=why), dict(code=code, diagnostic=dict(why, code=code))):
            self.assertEqual(check_refusal(json.dumps(said).encode(), "flow.access.denied", code), code)
        for said in ({}, dict(code="flow.access.denied"), dict(code=code, detail="more"), dict(code=code, diagnostic=None),
                     dict(code=code, diagnostic={}), dict(code=code, diagnostic=dict(why, code="")),
                     dict(code=code, diagnostic=dict(why, message=" ")), dict(code=code, diagnostic=dict(why, code="wrong"))):
            with self.subTest(said=said), self.assertRaises(AssertionError):
                check_refusal(json.dumps(said).encode(), code)

    def test_sources_are_bound_before_receiving_any_bytes(self):
        for variant, project, trigger, kind in (
                ("submission", "conditional-documents", "conditional_submit", "proposal"),
                ("offices", "events", "request", "application"),
                ("permits", "events", "permit_issue", "application")):
            name, hook = hook_binding(variant, "test")
            self.assertEqual(name, trigger)
            self.assertEqual(hook["source"], f"urn:registrystack:registry:{project}:instance:dev-test-breg")
            self.assertEqual(hook["objectType"], kind)
            if kind == "application":
                self.assertEqual(hook["predecessorField"], "replaces-revision")
            self.assertNotIn("street", hook["projection"])
            self.assertNotIn("socialLevel", hook["projection"])
            self.assertNotIn("attachments", hook["projection"])
        with self.assertRaises(KeyError):
            hook_binding("unknown", "test")

    def test_only_the_mapped_answer_receipts_are_accepted(self):
        places = dict(requestId="one", resultId="p", submissionDigest="first")
        fire = dict(requestId="two", resultId="f", submissionDigest="second")
        other = dict(fire, requestId="three", resultId="another")
        expected = dict(public_places=places, fire_safety=fire)
        original = (dict(places, policy=ANSWERS["places"]), dict(fire, policy=ANSWERS["fire"]))
        check_answers(expected, *original)
        for wrong in (dict(public_places=places), dict(expected, fire_safety=other),
                      dict(expected, extra=other), dict(public_places=fire, fire_safety=places)):
            with self.assertRaises(AssertionError):
                check_answers(wrong, *original)

    def test_untimed_package_only(self):
        permit_digest(PERMIT)
        with self.assertRaises(ValueError):
            permit_digest("sha256:" + "b" * 64)

    def test_candidate_terminal_names_follow_the_reviewed_plan(self):
        import licensing
        steps = {"verify": dict(kind="user", settings=dict(policy="premises_inspection")),
                 "passed": dict(kind="end"), "try_later": dict(kind="end")}
        routes = {status: dict(condition=dict(field="verify.status", code=status), target=end)
                  for status, end in (("answered", "passed"), ("unable", "try_later"))}
        plan = dict(processes=dict(enquiry=dict(steps=steps, routes=routes)))
        self.assertEqual(licensing.enquiry_ends(plan), dict(answered="passed", unable="try_later"))
        routes["other"] = routes["unable"]
        with self.assertRaises(ValueError):
            licensing.enquiry_ends(plan)
        del routes["other"], routes["unable"]
        with self.assertRaises(ValueError):
            licensing.enquiry_ends(plan)
