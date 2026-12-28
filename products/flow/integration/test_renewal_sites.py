# SPDX-License-Identifier: Apache-2.0
"""Check the evidence required by the hosted two-site renewal journey."""

import tempfile
import unittest
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import group_office
import licensing
import signed_runs
from projects import read
from test_group_office import pins


class InitialWork(unittest.TestCase):
    def test_questions_disclose_only_the_native_display_and_answer_with_the_office_outcome(self):
        import renewal_sites as journey

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with patch.object(licensing, "policies", side_effect=[pins("3"), pins("4")]):
                group_office.findings_office(root, root, issuer=signed_runs.ISSUER)
            model = read(root / "casework/casework.yaml")["reviewPolicies"]
        for name in ("check_file", "visit"):
            variant = journey.question(model[name], pins("4")[name])
            self.assertEqual(variant["settings"], dict(office="licensing", version="1", policy=name))
            human = variant["human"]
            self.assertEqual(human["policy"], pins("4")[name])
            self.assertEqual(human["initiatorIssuer"], signed_runs.ISSUER)
            self.assertEqual(human["display"], {k: k for k in model[name]["displaySchema"]["properties"]})
            self.assertEqual(human["outcome"], "finding")
            self.assertEqual(human["outcomes"], {key: dict(settlement="answered", code="answered")
                                                 for key in model[name]["outcomes"]})
            self.assertTrue({"results", "receipt", "answers"}.isdisjoint(human))
            model[name]["outcomes"]["clear"]["settlement"] = "approved"
            with self.assertRaises(AssertionError):
                journey.question(model[name], pins("4")[name])

    def test_installed_step_must_match_policy_pin_alias_fields_and_source(self):
        import renewal_sites as journey

        export = read(journey.SOURCE / "contracts/providers/casework.licensing.json")
        _, visit = export["operations"]["ask"]
        pin = dict(id="visit", version="1", digest=visit["native"]["revision"])
        inputs = {k: {"from": "start." + k} for k in visit["inputs"]}
        expected = dict(reference="offices.ask", inputs=inputs, settings=visit["settings"])
        actual = dict(operation="offices.ask", native=visit["native"], provider=export["provider"],
                      providerDigest="pin", serviceRole="licensing-worker", profile="licensing_producer",
                      inputFields=visit["inputs"], outputFields=visit["outputs"], inputBindings=inputs,
                      settings=visit["settings"], recovery=visit["recovery"])
        args = (expected, export, "pin", {"visit": pin})
        journey.check_step(actual, *args)
        for change in (dict(operation="other.ask"), dict(providerDigest="other"),
                       dict(native=dict(visit["native"], revision="other")), dict(profile="licensing_read"),
                       dict(outputFields={}), dict(inputBindings={}), dict(settings={"policy": "check_file"})):
            with self.subTest(change=change), self.assertRaises(AssertionError):
                journey.check_step(dict(actual, **change), *args)
        with self.assertRaises(AssertionError):
            journey.check_step(actual, *args[:-1], {"visit": dict(pin, digest="other")})

    def test_opening_requires_exactly_one_file_and_two_distinct_sites_in_any_order(self):
        import renewal_sites as journey

        def held(name):
            policy = "check_file" if name == "file" else "visit"
            snapshot = dict(registrationNumber="R-104")
            if name != "file":
                snapshot["name"] = name
            return SimpleNamespace(snapshot=snapshot, context={},
                                   accepted=dict(policy=pins("4")[policy], requestId=name, submissionDigest=name))

        file, first, second = [held(n) for n in ("file", "A", "B")]
        checks = [second, file, first]
        self.assertEqual(journey.opening(checks, "R-104", pins("4")), dict(file=file, A=first, B=second))
        for bad in ([first, first, file], [first, file], [first, second, file, held("C")],
                    [file, first, held("C")]):
            with self.assertRaises(AssertionError):
                journey.opening(bad, "R-104", pins("4"))
        for key in ("policy", "requestId", "submissionDigest"):
            altered = deepcopy(checks)
            altered[0].accepted[key] = file.accepted[key]
            with self.subTest(key=key), self.assertRaises(AssertionError):
                journey.opening(altered, "R-104", pins("4"))
        first.snapshot["other"] = "extra"
        with self.assertRaises(AssertionError):
            journey.opening(checks, "R-104", pins("4"))


if __name__ == "__main__":
    unittest.main()
