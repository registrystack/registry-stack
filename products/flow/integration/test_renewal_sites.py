# SPDX-License-Identifier: Apache-2.0
"""Check the evidence required by the hosted two-site renewal journey."""

import json
import tempfile
import unittest
from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import group_office
import group_register
import group_runs
import licensing
import register_runs as register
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


class Settlement(unittest.TestCase):
    def setUp(self):
        self.filing = group_register.Filing("record", (group_register.Site("1", 1, "B"),
                                                      group_register.Site("2", 3, "A")))
        self.proofs = {k: dict(workId=k, requestId=k, resultId=k, round=1, submissionDigest=k)
                       for k in ("file", "A", "B")}
        self.before = dict(recordId="record", revisionId="2", domainData=dict(
            registrationNumber="R-104", category="retail", currentExpiry=register.CURRENT,
            proposedExpiry="2028-01-31", status="filed"))

    def test_owner_receives_the_selected_proof_for_each_revision_in_register_order(self):
        import renewal_sites as journey

        answers = journey.selected(self.filing, self.proofs)
        self.assertEqual(answers["file"], dict(entries=[dict(proof=self.proofs["file"])]))
        self.assertEqual(answers["sites"], dict(relationship="sites", entries=[
            dict(item=dict(key="1", version=1), proof=self.proofs["B"]),
            dict(item=dict(key="2", version=3), proof=self.proofs["A"])]))
        for field in ("workId", "requestId", "resultId", "submissionDigest"):
            bad = deepcopy(self.proofs)
            bad["B"][field] = bad["A"][field]
            with self.subTest(field=field), self.assertRaises(AssertionError):
                journey.selected(self.filing, bad)

    def test_exact_filing_and_members_are_read_once_each(self):
        import renewal_sites as journey

        identity = dict(subject="one", initiator="clerk", firstSubmittedAt="2026-12-27T00:00:00Z")
        sites = [dict(site=s.key, version=s.version, name=s.name) for s in self.filing.sites]
        members = [dict(recordId=s.key, revision=s.version) for s in self.filing.sites]
        read = ("read", 1, dict(recordId="record", revision=2), dict(licence="record"), dict(submission=identity))
        page = ("members", 1, dict(licence="record"), dict(sites=sites), dict(members=members))
        journey.check_reads([page, read], self.filing, identity)
        for bad in ([page, read, page], [read], [("read", 2, *read[2:]), page],
                    [read, (*page[:3], dict(sites=sites[::-1]), page[-1])],
                    [read, (*page[:4], dict(members=members[:1]))],
                    [read, (page[0], 1, dict(licence="other"), *page[3:])]):
            with self.assertRaises(AssertionError):
                journey.check_reads(bad, self.filing, identity)

    def test_guarded_command_requires_the_approved_envelope_not_just_identifiers(self):
        import renewal_sites as journey

        envelope = dict(workId="one", request=dict(context=dict(snapshot={"file": "final"})))
        digest = group_runs.digest_of(dict(producer="flow", sourceNamespace="licensing", request=envelope))
        result = dict(status="approved", requestId="r", resultId="d", submissionDigest=digest)
        inputs = dict(licenceId="record", newExpiry="2028-01-31", approvalRequestId="r", approvalResultId="d",
                      approvalSubmission=json.dumps(envelope))
        journey.check_command(inputs, result, self.before)
        for change in (dict(approvalSubmission=json.dumps(dict(envelope, workId="two"))),
                       dict(approvalResultId="other"), dict(licenceId="other"), dict(newExpiry="2029-01-31")):
            with self.assertRaises(AssertionError):
                journey.check_command(dict(inputs, **change), result, self.before)

    def test_review_context_requires_final_clear_facts_only(self):
        import renewal_sites as journey

        display = dict(registrationNumber="R-104", currentExpiry=register.CURRENT, newExpiry="2028-01-31")
        findings = dict(file=[dict(outcome="clear")], sites=[
            dict(item=group_runs.identity(s), outcome="clear") for s in self.filing.sites])
        held = SimpleNamespace(accepted=dict(policy=pins("4")["licence_renewal"]), snapshot=display,
                               context=dict(findings=findings))
        journey.check_review(held, self.filing, display, pins("4"))
        for change in (dict(file=[]), dict(sites=findings["sites"][:1]),
                       dict(sites=findings["sites"][::-1]), dict(file=[dict(outcome="revisit")])):
            bad = deepcopy(held)
            bad.context["findings"].update(change)
            with self.subTest(change=change), self.assertRaises(AssertionError):
                journey.check_review(bad, self.filing, display, pins("4"))
        held.context["workId"] = "private"
        with self.assertRaises(AssertionError):
            journey.check_review(held, self.filing, display, pins("4"))

    def test_only_the_original_filed_licence_changes_and_only_after_a_decision(self):
        import renewal_sites as journey

        result = dict(status="approved", requestId="r", resultId="d")
        after = dict(self.before, revisionId="3", domainData=dict(self.before["domainData"],
                     status="renewed", currentExpiry="2028-01-31", approvalRequestId="r", approvalResultId="d"))
        journey.check_licence(self.before, after, result)
        journey.check_licence(self.before, self.before, None)
        for change in (dict(recordId="new"), dict(revisionId="4"),
                       dict(domainData=dict(after["domainData"], category="professional")),
                       dict(domainData=dict(after["domainData"], approvalResultId="wrong"))):
            with self.assertRaises(AssertionError):
                journey.check_licence(self.before, dict(after, **change), result)
        with self.assertRaises(AssertionError):
            journey.check_licence(self.before, after, None)
        with self.assertRaises(AssertionError):
            journey.check_licence(self.before, after, dict(result, status="rejected"))

    def test_transport_distinguishes_a_real_precondition_refusal_from_a_lost_receipt(self):
        import renewal_sites as journey

        channel = journey.Renewal()
        command = json.dumps(dict(input=dict(licenceId="record"), preconditions={"licence": "p"})).encode()
        self.assertFalse(channel.before("key", command))
        self.assertFalse(channel.after(command, 412, b'{"code":"precondition.failed"}'))
        self.assertEqual(channel.replies, [(412, dict(code="precondition.failed"))])
        with self.assertRaises(AssertionError):
            channel.before("key", command)


class Revisit(unittest.TestCase):
    def test_only_the_second_visit_loses_its_acceptance_and_requires_one_original_key_lookup(self):
        import renewal_sites as journey

        gate = journey.LostVisit()
        receipt = dict(submissionDigest="sha256:accepted", requestId="A2")
        self.assertFalse(gate.after("file", 201, dict(accepted={})))
        gate.armed = True
        gate.release.set()
        self.assertTrue(gate.after("A2", 201, dict(accepted=receipt)))
        with self.assertRaises(AssertionError):
            gate.verified(receipt, [])
        proof = ("GET", 200, "A2", receipt["submissionDigest"], False, receipt)
        gate.verified(receipt, [proof])
        self.assertFalse(gate.after("renew", 201, dict(accepted={})))
        with self.assertRaises(AssertionError):
            gate.verified(receipt, [proof, proof])
        with self.assertRaises(AssertionError):
            gate.verified(receipt, [("GET", 200, "A1", receipt["submissionDigest"], False, receipt)])

    def test_owner_recovery_and_result_windows_must_cover_the_second_visit(self):
        import renewal_sites as journey

        due = datetime(2026, 12, 27, tzinfo=timezone.utc)
        before = "2026-12-26T23:59:59Z"
        after = "2027-01-03T00:00:00Z"
        held = dict(recoveryDeadline=after)
        result = dict(availableUntil=after)
        journey.check_windows(held, [result], due)
        for key, value in (("recoveryDeadline", before), ("dueAt", before)):
            with self.subTest(key=key), self.assertRaises(AssertionError):
                journey.check_windows(dict(held, **{key: value}), [result], due)
        with self.assertRaises(AssertionError):
            journey.check_windows(held, [result, dict(availableUntil=before)], due)

    def test_wait_requires_exact_original_visit_completion_and_two_elapsed_days(self):
        import renewal_sites as journey

        finished = dict(at=1000, output=dict(finding="revisit"), receipt="seal",
                        occurrence=dict(step="ask", scope=[dict(kind="item", key="A")]))
        waiting = {"pass": {"pass": 2, "due": 172801000, "prior": "visit"}}
        state = dict(completed={"visit": finished}, scopes=[dict(waiting="child"), dict(waiting=waiting)])
        self.assertEqual(journey.revisit_due(state, "A", 2),
                         datetime(1970, 1, 3, 0, 0, 1, tzinfo=timezone.utc))
        for field, value in (("due", 172801001), ("due", 172800999), ("pass", 3)):
            altered = deepcopy(state)
            altered["scopes"][1]["waiting"]["pass"][field] = value
            with self.assertRaises(AssertionError):
                journey.revisit_due(altered, "A", 2)
        with self.assertRaises(AssertionError):
            journey.revisit_due(state, "B", 2)
        finished["output"]["finding"] = "clear"
        with self.assertRaises(AssertionError):
            journey.revisit_due(state, "A", 2)

    def test_once_a_reply_is_lost_only_the_same_key_and_command_may_be_observed(self):
        import renewal_sites as journey

        channel = journey.Renewal(lose=True)
        raw = b'{"input":{"licenceId":"record"},"preconditions":{"licence":"p"}}'
        lookup = b'{"observeReceipt":' + raw + b'}'
        committed = b'{"action":"renew_licence","applicationId":"one"}'
        self.assertFalse(channel.before("key", raw))
        self.assertTrue(channel.after(raw, 200, committed))
        self.assertTrue(channel.lost.is_set())
        for key, command in (("key", raw), ("wrong", lookup), ("key", lookup.replace(b"record", b"other"))):
            with self.subTest(key=key), self.assertRaises(AssertionError):
                channel.before(key, command)
        self.assertFalse(channel.before("key", lookup))
        self.assertFalse(channel.after(lookup, 200, committed))
        self.assertEqual(channel.replies, [(200, json.loads(committed))] * 2)

    def test_duplicate_wake_uses_unchanged_id_and_a_separate_scope(self):
        import renewal_sites as journey

        host = SimpleNamespace(origin="http://127.0.0.1:4122", env={"WAKER": "synthetic"})
        admission = dict(statusLink="/v1/runs/one")
        with patch.object(journey, "exchange") as exchange:
            journey.hint(host, admission, duplicate=True)
        first, second = exchange.call_args_list
        self.assertEqual(first, second)
        self.assertEqual(first.args[1], "/v1/runs/one/wake")
        self.assertEqual(first.args[2], {"Authorization": "Bearer synthetic"})
        self.assertEqual(first.kwargs["method"], "POST")
        self.assertEqual(first.kwargs["expected"], (204,))
        self.assertEqual(set(first.kwargs["body"]), {"eventId"})


if __name__ == "__main__":
    unittest.main()
