from __future__ import annotations

import json
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer

from bootstrap import ensure_built

ensure_built()

from registry_coordinator_client import CoordinatorClient, CoordinatorClientError  # noqa: E402
from scripted import (  # noqa: E402
    INSPECTION,
    KEY,
    OTHER_RUN,
    RETRY_SCHEDULED,
    RUN,
    START_REQUEST,
    STATUS,
    Scripted,
    ok,
    problem,
    problem_document,
)


REASON_LOST = {"reasonCode": "response-lost"}
REASON_WITHDRAWN = {"reasonCode": "request-withdrawn"}
REASON_RECOVERED = {"reasonCode": "receiver-recovered", "operatorReference": "CHG-4821"}


def rendered(error: Exception) -> str:
    return "\n".join((str(error), repr(error), repr(vars(error))))


class NativeRequestTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.service = Scripted()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.service.close()

    def setUp(self) -> None:
        self.client = CoordinatorClient(self.service.base_url)
        self.service.script()

    def observed(self) -> list[dict[str, str]]:
        return self.service.observations()

    def test_start_posts_the_flow_and_input_under_the_key(self) -> None:
        self.service.script(ok(STATUS))

        outcome = self.client.start("one-call-token", KEY, START_REQUEST)

        self.assertEqual(outcome, {"kind": "complete", "value": STATUS})
        (observed,) = self.observed()
        self.assertEqual(observed["method"], "POST")
        self.assertEqual(observed["path"], "/deployment/v1/runs")
        self.assertEqual(observed["authorization"], "Bearer one-call-token")
        self.assertEqual(observed["idempotency_key"], KEY)
        self.assertEqual(observed["content_type"], "application/json")
        self.assertEqual(json.loads(observed["body"]), START_REQUEST)

    def test_workflow_discovers_one_bound_revision_without_starting(self) -> None:
        contract = {"workflow": "nursing-notice", "workflowRevision": START_REQUEST["workflowRevision"], "input": {"type": "object"}, "outcomes": {"sent": {"type": "object"}}}
        self.service.script(ok(contract))
        self.assertEqual(self.client.workflow("contract-token", "nursing-notice"), {"kind": "complete", "value": contract})
        (observed,) = self.observed()
        self.assertEqual(observed["method"], "GET")
        self.assertEqual(observed["path"], "/deployment/v1/workflows/nursing-notice")
        self.assertEqual(observed["idempotency_key"], "")

    def test_workflow_never_surfaces_a_review_policy_member(self) -> None:
        contract = {"workflow": "nursing-notice", "workflowRevision": START_REQUEST["workflowRevision"], "input": {"type": "object"}, "outcomes": {"sent": {"type": "object"}}}
        self.service.script(ok({**contract, "reviewPolicy": None}))
        self.assertEqual(self.client.workflow("contract-token", "nursing-notice"), {"kind": "complete", "value": contract})

    def test_status_ignores_members_the_client_does_not_recognise(self) -> None:
        canary = "unrecognised-canary"
        self.service.script(ok({**STATUS, "addedLater": canary}))
        outcome = self.client.status("status-token", RUN)
        self.assertEqual(outcome, {"kind": "complete", "value": STATUS})
        self.assertNotIn(canary, repr(outcome))

    def test_status_reads_the_run_without_a_key_or_body(self) -> None:
        self.service.script(ok(STATUS))

        outcome = self.client.status("status-token", RUN)

        self.assertEqual(outcome, {"kind": "complete", "value": STATUS})
        (observed,) = self.observed()
        self.assertEqual(observed["method"], "GET")
        self.assertEqual(observed["path"], f"/deployment/v1/runs/{RUN}")
        self.assertEqual(observed["authorization"], "Bearer status-token")
        self.assertEqual(observed["idempotency_key"], "")
        self.assertEqual(observed["body"], "")

    def test_every_run_response_rejects_an_unknown_effective_state_without_disclosing_it(self) -> None:
        run = {**STATUS, "state": "protected-state-canary"}
        calls = (
            (lambda: self.client.start("token", KEY, START_REQUEST), run),
            (lambda: self.client.status("token", RUN), run),
            (lambda: self.client.cancel("token", RUN, REASON_WITHDRAWN), run),
            (lambda: self.client.inspect("token", RUN), {**INSPECTION, "run": run}),
            (lambda: self.client.reconcile("token", RUN, REASON_LOST), {**INSPECTION, "run": run}),
            (lambda: self.client.list("token", 1), {"runs": [run]}),
        )
        for call, document in calls:
            self.service.script(ok(document))
            with self.assertRaises(CoordinatorClientError) as refused:
                call()
            error = refused.exception
            self.assertEqual(error.kind, "protocol")
            self.assertEqual(error.protocol_failure, "body")
            self.assertNotIn("protected-state-canary", rendered(error))
            self.assertEqual(len(self.observed()), 1)

    def test_every_run_response_rejects_a_nil_identity_with_an_unknown_outcome_and_one_send(self) -> None:
        nil = "00000000-0000-0000-0000-000000000000"
        run = {**STATUS, "runId": nil}
        for call, document in (
            (lambda: self.client.start("token-canary", KEY, START_REQUEST), run),
            (lambda: self.client.status("token-canary", nil), run),
            (lambda: self.client.cancel("token-canary", nil, REASON_WITHDRAWN), run),
            (lambda: self.client.inspect("token-canary", nil), {**INSPECTION, "run": run}),
            (lambda: self.client.reconcile("token-canary", nil, REASON_LOST), {**INSPECTION, "run": run}),
            (lambda: self.client.retry_same("token-canary", nil, REASON_LOST), {**RETRY_SCHEDULED, "runId": nil}),
            (lambda: self.client.list("token-canary", 1), {"runs": [run]}),
        ):
            self.service.script(ok(document))
            with self.assertRaises(CoordinatorClientError) as refused:
                call()
            error = refused.exception
            self.assertEqual(error.kind, "protocol")
            self.assertEqual(error.protocol_failure, "body")
            self.assertEqual(error.status, 200)
            self.assertIs(error.outcome_unknown, True)
            self.assertNotIn("token-canary", rendered(error))
            self.assertNotIn(KEY, rendered(error))
            self.assertEqual(len(self.observed()), 1)

    def test_every_run_status_response_requires_a_deadline_after_admission(self) -> None:
        for deadline, valid in (
            (STATUS["admittedAt"], False), ("2000-01-01T00:00:00Z", False), (STATUS["deadlineAt"], True),
        ):
            run = {**STATUS, "deadlineAt": deadline}
            for call, document in (
                (lambda: self.client.start("token-canary", KEY, START_REQUEST), run),
                (lambda: self.client.status("token-canary", RUN), run),
                (lambda: self.client.cancel("token-canary", RUN, REASON_WITHDRAWN), {**run, "cancelRequested": True}),
                (lambda: self.client.inspect("token-canary", RUN), {**INSPECTION, "run": run}),
                (lambda: self.client.reconcile("token-canary", RUN, REASON_LOST), {**INSPECTION, "run": run}),
                (lambda: self.client.list("token-canary", 1), {"runs": [run]}),
            ):
                self.service.script(ok(document))
                if valid:
                    self.assertEqual(call(), {"kind": "complete", "value": document})
                else:
                    with self.assertRaises(CoordinatorClientError) as refused:
                        call()
                    error = refused.exception
                    self.assertEqual(error.kind, "protocol")
                    self.assertEqual(error.protocol_failure, "body")
                    self.assertEqual(error.status, 200)
                    self.assertIs(error.outcome_unknown, True)
                    self.assertNotIn("token-canary", rendered(error))
                    self.assertNotIn(KEY, rendered(error))
                self.assertEqual(len(self.observed()), 1)

    def test_inspect_and_reconcile_preserve_consistent_recovery_decisions_and_reject_contradictions(self) -> None:
        for operation in (None, INSPECTION["recovery"]["operation"]):
            for allowed, reason, valid in (
                (True, None, True), (False, "evaluation-uncertain", True),
                (True, "evaluation-uncertain", False), (False, None, False),
            ):
                recovery = {"retryAllowed": allowed, "reason": reason}
                if operation is not None:
                    recovery["operation"] = operation
                document = {**INSPECTION, "recovery": recovery}
                for call in (
                    lambda: self.client.inspect("token", RUN),
                    lambda: self.client.reconcile("token", RUN, REASON_LOST),
                ):
                    self.service.script(ok(document))
                    if valid:
                        self.assertEqual(call(), {"kind": "complete", "value": document})
                    else:
                        with self.assertRaises(CoordinatorClientError) as refused:
                            call()
                        error = refused.exception
                        self.assertEqual(error.kind, "protocol")
                        self.assertEqual(error.protocol_failure, "body")
                        self.assertEqual(error.status, 200)
                        self.assertIs(error.outcome_unknown, True)
                    self.assertEqual(len(self.observed()), 1)

    def test_reconcile_returns_what_the_receipt_check_found(self) -> None:
        for check in (
            {"result": "confirmed", "lasting": False},
            {"result": "not-confirmed", "lasting": False},
            {"result": "still-unknown", "lasting": False},
            {"result": "unavailable", "lasting": True},
        ):
            document = {**INSPECTION, "receiptCheck": check}
            document["steps"] = [{**INSPECTION["steps"][0], "connection": "notices"}]
            self.service.script(ok(document))
            self.assertEqual(
                self.client.reconcile("token", RUN, REASON_LOST),
                {"kind": "complete", "value": document},
            )
            self.assertEqual(len(self.observed()), 1)

    def test_inspect_preserves_optional_retry_authority_and_refuses_none(self) -> None:
        for present, retry_authorized in ((False, None), (True, False), (True, True)):
            recovery = dict(INSPECTION["recovery"])
            if present:
                recovery["retryAuthorized"] = retry_authorized
            document = {**INSPECTION, "recovery": recovery}
            self.service.script(ok(document))
            self.assertEqual(
                self.client.inspect("token", RUN),
                {"kind": "complete", "value": document},
            )

        document = {
            **INSPECTION,
            "recovery": {**INSPECTION["recovery"], "retryAuthorized": None},
        }
        self.service.script(ok(document))
        with self.assertRaises(CoordinatorClientError) as refused:
            self.client.inspect("token", RUN)
        self.assertEqual(refused.exception.kind, "protocol")
        self.assertEqual(refused.exception.protocol_failure, "body")

    def test_inspect_and_reconcile_validate_wait_budgets_and_preserve_exhausted_waits(self) -> None:
        for interval, observations, limit, valid in (
            (30, 0, 1, True), (86400, 1, 1, True),
            (29, 0, 1, False), (86401, 0, 1, False),
            (30, 0, 0, False), (30, 2, 1, False),
        ):
            observing = {**INSPECTION["steps"][0], "step": "observe", "state": "pending", "uncertain": False, "failureCode": None}
            document = {**INSPECTION, "steps": [*INSPECTION["steps"], observing], "waits": [{
                "step": "observe", "acceptedStep": "submit", "completion": "result",
                "completionRevision": STATUS["workflowRevision"],
                "timeoutAt": STATUS["deadlineAt"], "nextObservationAt": None,
                "notBefore": STATUS["admittedAt"], "minimumIntervalSeconds": interval,
                "observations": observations, "observationLimit": limit,
            }]}
            for call in (
                lambda: self.client.inspect("token-canary", RUN),
                lambda: self.client.reconcile("token-canary", RUN, REASON_LOST),
            ):
                self.service.script(ok(document))
                if valid:
                    self.assertEqual(call(), {"kind": "complete", "value": document})
                else:
                    with self.assertRaises(CoordinatorClientError) as refused:
                        call()
                    error = refused.exception
                    self.assertEqual(error.kind, "protocol")
                    self.assertEqual(error.protocol_failure, "body")
                    self.assertEqual(error.status, 200)
                    self.assertIs(error.outcome_unknown, True)
                    self.assertNotIn("token-canary", rendered(error))
                self.assertEqual(len(self.observed()), 1)

    def test_inspect_returns_what_the_last_proposal_read_showed_and_the_request_link(self) -> None:
        observation = {
            "state": "draft", "turn": "party", "submissionVersion": 1,
            "handoffRefusal": "verification-failed",
            "observedAt": STATUS["admittedAt"], "stateSince": STATUS["admittedAt"],
        }
        observing = {**INSPECTION["steps"][0], "step": "observe", "state": "pending", "uncertain": False, "failureCode": None}
        wait = {
            "step": "observe", "acceptedStep": "submit", "completion": "proposal",
            "completionRevision": STATUS["workflowRevision"],
            "timeoutAt": STATUS["deadlineAt"], "nextObservationAt": None,
            "notBefore": STATUS["admittedAt"], "minimumIntervalSeconds": 30,
            "observations": 1, "observationLimit": 4,
            "lastObservation": observation,
            "requestLink": "https://breg.example.invalid/requests/one",
        }
        document = {**INSPECTION, "steps": [*INSPECTION["steps"], observing], "waits": [wait]}
        self.service.script(ok(document))
        self.assertEqual(self.client.inspect("token-canary", RUN), {"kind": "complete", "value": document})

        unknown = {**wait, "lastObservation": {**observation, "applicant": "protected-canary"}}
        self.service.script(ok({**document, "waits": [unknown]}))
        outcome = self.client.inspect("token-canary", RUN)
        self.assertEqual(outcome, {"kind": "complete", "value": document})
        self.assertNotIn("protected-canary", repr(outcome))

    def test_run_status_requires_coherent_terminal_evidence_and_preserves_restore_review(self) -> None:
        cases = [
            ("finished", "completed", None, False, True),
            ("finished", "completed", {"accepted": True}, False, True),
            ("finished", "completed", False, False, True),
            ("finished", None, None, False, False),
            ("finished", None, {"value": "output-canary"}, False, False),
            ("attention", "completed", {"accepted": True}, True, True),
            ("attention", "completed", None, True, True),
            ("attention", None, None, True, True),
            ("attention", None, {"value": "output-canary"}, True, False),
            ("running", "outcome-canary", None, True, False),
        ]
        for state in ("running", "failed", "cancelled", "cancelled-after-effect", "expired", "attention", "cancel-requested"):
            cases += [(state, None, None, False, True),
                      (state, "outcome-canary", None, False, False),
                      (state, None, {"value": "output-canary"}, False, False)]
        for state, outcome, output, restore, valid in cases:
            run = {**STATUS, "state": state, "outcome": outcome, "output": output, "restoreReviewRequired": restore}
            for call, document in (
                (lambda: self.client.start("token-canary", KEY, START_REQUEST), run),
                (lambda: self.client.status("token-canary", RUN), run),
                (lambda: self.client.cancel("token-canary", RUN, REASON_WITHDRAWN), {**run, "cancelRequested": True}),
                (lambda: self.client.inspect("token-canary", RUN), {**INSPECTION, "run": run}),
                (lambda: self.client.reconcile("token-canary", RUN, REASON_LOST), {**INSPECTION, "run": run}),
                (lambda: self.client.list("token-canary", 1), {"runs": [run]}),
            ):
                self.service.script(ok(document))
                if valid:
                    self.assertEqual(call(), {"kind": "complete", "value": document})
                else:
                    with self.assertRaises(CoordinatorClientError) as refused:
                        call()
                    error = refused.exception
                    self.assertEqual(error.kind, "protocol")
                    self.assertEqual(error.protocol_failure, "body")
                    self.assertEqual(error.status, 200)
                    self.assertIs(error.outcome_unknown, True)
                    for canary in ("token-canary", "outcome-canary", "output-canary"):
                        self.assertNotIn(canary, rendered(error))
                self.assertEqual(len(self.observed()), 1)

    def test_run_and_step_failure_paths_reject_malformed_pointers_without_resending(self) -> None:
        for path in ("protected-field-canary", "#/field", "/~", "/~2", "/x~0~"):
            run = {**STATUS, "failurePath": path}
            inspection = {**INSPECTION, "run": run}
            step_inspection = {**INSPECTION, "steps": [{**INSPECTION["steps"][0], "failurePath": path}]}
            for document, call in (
                (run, lambda: self.client.start("token-canary", "attempt-1", START_REQUEST)),
                (run, lambda: self.client.status("token-canary", RUN)),
                (run, lambda: self.client.cancel("token-canary", RUN, REASON_LOST)),
                (inspection, lambda: self.client.inspect("token-canary", RUN)),
                (inspection, lambda: self.client.reconcile("token-canary", RUN, REASON_LOST)),
                ({"runs": [run]}, lambda: self.client.list("token-canary", 1)),
                (step_inspection, lambda: self.client.inspect("token-canary", RUN)),
                (step_inspection, lambda: self.client.reconcile("token-canary", RUN, REASON_LOST)),
            ):
                self.service.script(ok(document))
                with self.assertRaises(CoordinatorClientError) as refused:
                    call()
                error = refused.exception
                self.assertEqual(error.kind, "protocol")
                self.assertEqual(error.protocol_failure, "body")
                self.assertEqual(error.status, 200)
                self.assertIs(error.outcome_unknown, True)
                self.assertNotIn("protected-field-canary", rendered(error))
                self.assertNotIn("token-canary", rendered(error))
                self.assertEqual(len(self.observed()), 1)

    def test_a_run_and_step_status_carry_the_failure_path_a_refused_call_input_names(self) -> None:
        absent = object()
        for member in ("/recordId", "", "/", "//", "/a~1b/~0c/~01", "/設備/line\nbreak/\u0000", "/" + "x" * 512, None, absent):
            expected = None if member is absent else member
            with self.subTest(member="absent" if member is absent else member):
                run = {name: value for name, value in STATUS.items() if name != "failurePath"}
                step = {
                    name: value for name, value in INSPECTION["steps"][0].items()
                    if name != "failurePath"
                }
                if member is not absent:
                    run["failurePath"] = member
                    step["failurePath"] = member
                self.service.script(ok(run), ok({**INSPECTION, "run": run, "steps": [step]}))

                status = self.client.status("status-token", RUN)
                inspection = self.client.inspect("inspect-token", RUN)

                self.assertEqual(status["kind"], "complete")
                self.assertEqual(inspection["kind"], "complete")
                self.assertEqual(status["value"]["failurePath"], expected)
                self.assertEqual(inspection["value"]["run"]["failurePath"], expected)
                self.assertEqual(inspection["value"]["steps"][0]["failurePath"], expected)

    def test_inspect_carries_the_records_and_date_behind_a_held_step(self) -> None:
        held = {
            **INSPECTION["steps"][0],
            "failureCode": "in-force-ambiguous",
            "holdDetail": {"date": "2026-06-05", "recordIds": ["licence-a1", "licence-a2"]},
        }
        document = {**INSPECTION, "steps": [held]}
        unknown = {
            **INSPECTION,
            "steps": [{**held, "holdDetail": {**held["holdDetail"], "value": "protected-detail-canary"}}],
        }
        self.service.script(ok(document), ok(unknown))

        self.assertEqual(self.client.inspect("inspect-token", RUN), {"kind": "complete", "value": document})
        outcome = self.client.inspect("inspect-token", RUN)
        self.assertEqual(outcome, {"kind": "complete", "value": document})
        self.assertNotIn("protected-detail-canary", repr(outcome))

    def test_inspect_and_reconcile_keep_handover_and_reminder_status_only(self) -> None:
        handover = {
            "office": "permits", "work": "Check the review", "resolution": "source-confirmation-required",
            "recordedAt": STATUS["deadlineAt"], "resolvedAt": None,
            "requestLink": "https://casework.example.invalid/requests/one",
            "continuation": "7b7d2950-da90-493d-80fa-6f6ed2c7fa90", "noticeRequired": True,
            "requestMayBeOpen": True,
        }
        reminder = {"step": "notify", "visit": 1, "state": "unknown", "recordedAt": STATUS["admittedAt"]}
        document = {
            **INSPECTION, "run": {**STATUS, "state": "expired"},
            "followUp": handover, "reminders": [reminder],
        }
        for call in (
            lambda: self.client.inspect("token", RUN),
            lambda: self.client.reconcile("token", RUN, REASON_LOST),
        ):
            self.service.script(ok({
                **document, "followUp": {**handover, "operatorReference": "private-reference"},
                "reminders": [{**reminder, "destination": "private-recipient"}],
            }))
            self.assertEqual(call(), {"kind": "complete", "value": document})
            self.assertEqual(len(self.observed()), 1)

    def test_inspect_preserves_reconcile_for_an_uncertain_linked_write_without_retrying(self) -> None:
        operation = {
            "id": "breg.invoke-action/v1", "version": 1, "product": "breg", "effect": "mutation",
            "keyRequirement": "required", "requiresPreparation": True, "recovery": "same-command", "readReceipt": False,
        }
        step = "approve"
        document = {
            **INSPECTION,
            "run": {**STATUS, "step": step, "stepLabel": "Approve", "state": "attention", "uncertain": True},
            "steps": [{**INSPECTION["steps"][0], "step": step}],
            "effects": [{"step": step, "operation": operation, "operationRevision": "sha256:" + "1" * 64, "state": "unknown"}],
            "recovery": {"retryAllowed": False, "reason": "mutation-uncertain", "nextAction": "reconcile", "operation": operation},
        }
        self.service.script(ok(document))
        self.assertEqual(self.client.inspect("token", RUN), {"kind": "complete", "value": document})
        (request,) = self.observed()
        self.assertEqual((request["method"], request["path"]), ("GET", f"/deployment/v1/runs/{RUN}/inspect"))

    def test_inspect_reads_the_inspection(self) -> None:
        self.service.script(ok(INSPECTION))

        outcome = self.client.inspect("inspect-token", RUN)

        self.assertEqual(outcome, {"kind": "complete", "value": INSPECTION})
        (observed,) = self.observed()
        self.assertEqual(observed["method"], "GET")
        self.assertEqual(observed["path"], f"/deployment/v1/runs/{RUN}/inspect")
        self.assertEqual(observed["authorization"], "Bearer inspect-token")
        self.assertEqual(observed["idempotency_key"], "")

    def test_an_inspection_without_an_operation_completes(self) -> None:
        bare = {**INSPECTION, "recovery": {"retryAllowed": False, "reason": "receipt-expired"}}
        self.service.script(ok(bare))
        outcome = self.client.inspect("token", RUN)
        self.assertEqual(outcome["value"]["recovery"]["reason"], "receipt-expired")
        self.assertNotIn("operation", outcome["value"]["recovery"])

    def test_reconcile_posts_the_reason_only(self) -> None:
        self.service.script(ok(INSPECTION))
        reason = {"reasonCode": "response-lost", "operatorReference": "INC-4821"}

        outcome = self.client.reconcile("reconcile-token", RUN, reason)

        self.assertEqual(outcome, {"kind": "complete", "value": INSPECTION})
        (observed,) = self.observed()
        self.assertEqual(observed["method"], "POST")
        self.assertEqual(observed["path"], f"/deployment/v1/runs/{RUN}/reconcile")
        self.assertEqual(observed["authorization"], "Bearer reconcile-token")
        self.assertEqual(observed["idempotency_key"], "")
        self.assertEqual(json.loads(observed["body"]), reason)

    def test_list_reads_the_latest_runs_under_the_limit(self) -> None:
        self.service.script(ok({"runs": [STATUS]}))

        outcome = self.client.list("list-token", 5)

        self.assertEqual(outcome, {"kind": "complete", "value": {"runs": [STATUS]}})
        (observed,) = self.observed()
        self.assertEqual(observed["method"], "GET")
        self.assertEqual(observed["path"], "/deployment/v1/runs?limit=5")
        self.assertEqual(observed["authorization"], "Bearer list-token")
        self.assertEqual(observed["idempotency_key"], "")
        self.assertEqual(observed["body"], "")

    def test_list_preserves_the_opaque_cursor_and_filters(self) -> None:
        attention_status = {**STATUS, "state": "attention"}
        self.service.script(ok({"runs": [attention_status], "nextCursor": "cursor-next"}))

        outcome = self.client.list("list-token", 1, "cursor-before", "attention", True)

        self.assertEqual(
            outcome,
            {"kind": "complete", "value": {"runs": [attention_status], "nextCursor": "cursor-next"}},
        )
        (observed,) = self.observed()
        self.assertEqual(
            observed["path"],
            "/deployment/v1/runs?limit=1&cursor=cursor-before&state=attention&attention=true",
        )
        for arguments in (
            ("token", 20, None, "waiting", None),
            ("token", 20, "line\nbreak", None, None),
            ("token", 20, None, None, 1),
        ):
            with self.subTest(arguments=arguments):
                with self.assertRaises(CoordinatorClientError) as raised:
                    self.client.list(*arguments)
                self.assertEqual(raised.exception.kind, "invalid-request")
        self.assertEqual(len(self.observed()), 1)


    def test_list_forwards_the_proposal_and_turn_filters(self) -> None:
        self.service.script(ok({"runs": [STATUS]}))

        outcome = self.client.list("list-token", 1, None, None, None, OTHER_RUN, "official")

        self.assertEqual(outcome, {"kind": "complete", "value": {"runs": [STATUS]}})
        (observed,) = self.observed()
        self.assertEqual(
            observed["path"],
            f"/deployment/v1/runs?limit=1&proposal={OTHER_RUN}&turn=official",
        )
        for proposal, turn in (("not-a-proposal", None), (None, "someone"), (None, "Official")):
            with self.subTest(proposal=proposal, turn=turn):
                with self.assertRaises(CoordinatorClientError) as raised:
                    self.client.list("token", 20, proposal=proposal, turn=turn)
                self.assertEqual(raised.exception.kind, "invalid-request")
        self.assertEqual(len(self.observed()), 1)

    def test_list_forwards_the_outcome_filter_and_refuses_a_name_no_workflow_could_declare(self) -> None:
        finished = {**STATUS, "state": "finished", "outcome": "needs_review-2"}
        self.service.script(ok({"runs": [finished]}))

        outcome = self.client.list("list-token", 1, state="finished", outcome="needs_review-2")

        self.assertEqual(outcome, {"kind": "complete", "value": {"runs": [finished]}})
        (observed,) = self.observed()
        self.assertEqual(
            observed["path"],
            "/deployment/v1/runs?limit=1&state=finished&outcome=needs_review-2",
        )
        for name in ("", "a.b", "needs review", "\u00e9", "o" * 65):
            with self.subTest(outcome=name):
                with self.assertRaises(CoordinatorClientError) as raised:
                    self.client.list("token", 20, outcome=name)
                self.assertEqual(raised.exception.kind, "invalid-request")
        self.assertEqual(len(self.observed()), 1)

    def test_list_filters_open_work_by_office_and_refuses_invalid_names_before_io(self) -> None:
        page = {"runs": [{**STATUS, "state": "expired"}]}
        self.service.script(ok(page))
        result = self.client.list("token", 1, cursor="cursor-before", office="permits")
        self.assertEqual(result, {"kind": "complete", "value": page})
        (observed,) = self.observed()
        self.assertEqual(observed["path"], "/deployment/v1/runs?limit=1&cursor=cursor-before&office=permits")
        for office in ("", "has space", "a/b", "x" * 65):
            with self.subTest(office=office):
                with self.assertRaises(CoordinatorClientError) as raised:
                    self.client.list("token", 1, office=office)
                self.assertEqual(raised.exception.kind, "invalid-request")
        self.assertEqual(len(self.observed()), 1)

    def test_list_searches_one_case_by_a_header_and_refuses_another_form_before_io(self) -> None:
        found = {**STATUS, "caseReference": {"label": "Application number", "value": "AP/2026-17#a"}}
        # Without the header the second list is not filtered. It is never shown as found.
        self.service.script(ok({"runs": [found]}), ok({"runs": [STATUS]}))
        result = self.client.list("token", 1, case_reference="AP/2026-17#a")
        self.assertEqual(result, {"kind": "complete", "value": {"runs": [found]}})
        with self.assertRaises(CoordinatorClientError) as raised:
            self.client.list("token", 1, case_reference="AP/2026-17#a")
        self.assertEqual(raised.exception.kind, "protocol")
        self.assertEqual(raised.exception.protocol_failure, "case-reference-unanswered")
        self.assertIn("does not show the reference", str(raised.exception))
        for observed in self.observed():
            self.assertEqual(observed["path"], "/deployment/v1/runs?limit=1")
            self.assertEqual(observed["case_reference"], "AP/2026-17#a")
        self.service.script()
        for reference in ("", "AP 17", "é", "9" * 65):
            with self.subTest(reference=reference):
                with self.assertRaises(CoordinatorClientError) as raised:
                    self.client.list("token", 1, case_reference=reference)
                self.assertEqual(raised.exception.kind, "invalid-request")
        self.assertEqual(self.observed(), [])

    def test_list_selects_unknown_reminders_and_refuses_a_non_boolean_before_io(self) -> None:
        closed = {**STATUS, "state": "expired"}
        first_page = {"runs": [closed], "nextCursor": "cursor-next"}
        last_page = {"runs": [closed]}
        runs = "/deployment/v1/runs?limit=1"

        self.service.script(ok(last_page))
        alone = self.client.list("token", 1, None, None, None, None, None, None, None, True)
        self.assertEqual(alone, {"kind": "complete", "value": last_page})
        (observed,) = self.observed()
        self.assertEqual(observed["path"], f"{runs}&reminder=unknown")

        self.service.script(ok(first_page), ok(last_page))
        first = self.client.list("token", 1, office="permits", unknown_reminders=True)
        self.assertEqual(first, {"kind": "complete", "value": first_page})
        following = self.client.list(
            "token", 1, first["value"]["nextCursor"], office="permits", unknown_reminders=True
        )
        self.assertEqual(following, {"kind": "complete", "value": last_page})
        self.assertEqual(
            [observed["path"] for observed in self.observed()],
            [f"{runs}&office=permits&reminder=unknown", f"{runs}&cursor=cursor-next&office=permits&reminder=unknown"],
        )

        for omitted in (False, None):
            with self.subTest(unknown_reminders=omitted):
                self.service.script(ok(last_page))
                self.client.list("token", 1, unknown_reminders=omitted)
                (observed,) = self.observed()
                self.assertEqual(observed["path"], runs)

        self.service.script()
        for value in (1, 0, "true", "unknown"):
            with self.subTest(unknown_reminders=value):
                with self.assertRaises(CoordinatorClientError) as raised:
                    self.client.list("token", 1, unknown_reminders=value)
                self.assertEqual(raised.exception.kind, "invalid-request")
        self.assertEqual(self.observed(), [])

    def test_list_selects_messages_that_were_not_sent(self) -> None:
        for name, state in (("rejected_reminders", "rejected"), ("retry_reminders", "retry")):
            self.service.script(ok({"runs": []}))
            self.client.list("token", 1, **{name: True})
            (observed,) = self.observed()
            self.assertEqual(observed["path"], f"/deployment/v1/runs?limit=1&reminder={state}")
        self.service.script()
        for filters in (
            {"rejected_reminders": "true"},
            {"retry_reminders": "true"},
            {"rejected_reminders": True, "unknown_reminders": True},
            {"rejected_reminders": True, "retry_reminders": True},
        ):
            with self.subTest(filters=filters):
                with self.assertRaises(CoordinatorClientError) as raised:
                    self.client.list("token", 1, **filters)
                self.assertEqual(raised.exception.kind, "invalid-request")
        self.assertEqual(self.observed(), [])

    def test_list_forwards_the_place_doubt_and_time_filters_and_the_order(self) -> None:
        revision = "sha256:" + "0a" * 32
        self.service.script(ok({"runs": []}), ok({"runs": []}))
        self.client.list(
            "token", 5, workflow="permit", workflow_revision=revision, step="await-review",
            failure_code="none", uncertain=False, current=True, waiting=True, open_work=True,
            deadline_before="2026-10-10T14:00:00+02:00", wait_ends_before="2026-10-11T12:00:00Z",
            order="deadline", ran_out="wait", ran_out_step="await-payment",
            ran_out_after="2026-10-01T14:00:00+02:00", ran_out_before="2026-10-08T12:00:00Z",
        )
        self.client.list("token", 5, current=False, waiting=None, open_work=False)
        filtered, plain = self.observed()
        self.assertEqual(
            dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(filtered["path"]).query)),
            {
                "limit": "5", "workflow": "permit", "workflowRevision": revision, "step": "await-review",
                "failureCode": "none", "uncertain": "false", "current": "true", "waiting": "true",
                "openWork": "true", "deadlineBefore": "2026-10-10T12:00:00Z",
                "waitEndsBefore": "2026-10-11T12:00:00Z", "order": "deadline",
                "ranOut": "wait", "ranOutStep": "await-payment",
                "ranOutAfter": "2026-10-01T12:00:00Z", "ranOutBefore": "2026-10-08T12:00:00Z",
            },
        )
        self.assertEqual(plain["path"], "/deployment/v1/runs?limit=5")
        self.service.script()
        for filters in (
            {"step": "await-review"}, {"workflow_revision": revision},
            {"workflow": "permit", "workflow_revision": "sha256:00"}, {"failure_code": ""},
            {"deadline_before": "tomorrow"}, {"order": "newest"}, {"uncertain": "false"}, {"current": 1},
            {"ran_out": "wait"},
            {"ran_out": "both", "ran_out_after": "2026-10-01T12:00:00Z", "ran_out_before": "2026-10-08T12:00:00Z"},
            {"ran_out": "case", "ran_out_after": "2026-10-01T12:00:00Z", "ran_out_before": "2026-11-08T12:00:00Z"},
        ):
            with self.subTest(filters=filters):
                with self.assertRaises(CoordinatorClientError) as raised:
                    self.client.list("token", 5, **filters)
                self.assertEqual(raised.exception.kind, "invalid-request")
        self.assertEqual(self.observed(), [])

    def test_counts_reads_one_snapshot_and_forwards_its_query(self) -> None:
        counts = {
            "observedAt": "2026-10-10T12:00:00Z",
            "scope": {"workflows": ["permit"]},
            "truncated": False,
            "deadlineBefore": "2026-10-11T12:00:00Z",
            "waitEndsBefore": "2026-10-12T12:00:00Z",
            "groups": [{
                "workflow": "permit", "workflowLabel": None, "workflowRevision": "sha256:" + "0a" * 32,
                "step": "await-review", "stepLabel": "Wait for the office", "state": "running",
                "failureCode": None, "uncertain": False, "connection": "casework", "count": 3,
                "earliestAdmittedAt": "2026-10-01T12:00:00Z", "latestAdmittedAt": "2026-10-09T12:00:00Z",
                "earliestStoppedAt": None, "latestStoppedAt": None,
                "nearestDeadlineAt": "2026-10-11T09:00:00Z", "deadlineSoon": 1,
                "waiting": {"count": 3, "oldestStartedAt": "2026-10-01T12:01:00Z", "endingSoon": 2},
            }],
            "officeWork": [{
                "workflow": "permit", "office": "permits", "officeLabel": "Permit office", "count": 2,
                "oldestRecordedAt": "2026-10-02T12:00:00Z",
            }],
            "runsWithUnconfirmedReminder": 1,
            "ranOut": {
                "from": "2026-10-03T12:00:00Z", "to": "2026-10-10T12:00:00Z",
                "steps": [{
                    "workflow": "permit", "workflowLabel": "Permit application",
                    "workflowRevision": "sha256:" + "0a" * 32, "step": "await-review", "stepLabel": None,
                    "byCaseLimit": 0, "byWaitLimit": 4,
                }],
            },
        }
        self.service.script(ok(counts), ok(counts))
        self.assertEqual(self.client.counts("token"), {"kind": "complete", "value": counts})
        self.client.counts("token", workflow="permit", deadline_before="2026-10-11T14:00:00+02:00",
                           ran_out_after="2026-10-01T12:00:00Z", ran_out_before="2026-10-08T12:00:00Z")
        plain, filtered = self.observed()
        self.assertEqual(plain["path"], "/deployment/v1/run-counts")
        self.assertEqual(
            dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(filtered["path"]).query)),
            {"workflow": "permit", "deadlineBefore": "2026-10-11T12:00:00Z",
             "ranOutAfter": "2026-10-01T12:00:00Z", "ranOutBefore": "2026-10-08T12:00:00Z"},
        )
        self.service.script()
        for query in (
            {"workflow": "a.b"}, {"deadline_before": "tomorrow"}, {"ran_out_after": "2026-10-01T12:00:00Z"},
        ):
            with self.subTest(query=query):
                with self.assertRaises(CoordinatorClientError) as raised:
                    self.client.counts("token", **query)
                self.assertEqual(raised.exception.kind, "invalid-request")
        self.assertEqual(self.observed(), [])

    def test_history_reads_one_page_of_its_run(self) -> None:
        entry = {
            "recordedAt": "2026-10-10T12:00:00Z", "kind": "a-later-kind", "step": "await-review", "stepLabel": None,
            "visit": 2, "attempts": 3, "result": "correct", "resultLabel": "Correct the application", "cause": None,
            "reasonCode": "dependency-recovered", "operatorReference": "INC-1",
        }
        page = {
            "runId": RUN, "workflow": "permit", "workflowRevision": "sha256:" + "0a" * 32, "complete": True,
            "items": [entry], "nextCursor": "next",
        }
        self.service.script(ok(page), ok({**page, "runId": OTHER_RUN}))
        self.assertEqual(
            self.client.history("token", RUN, 1, cursor="opaque"), {"kind": "complete", "value": page}
        )
        with self.assertRaises(CoordinatorClientError) as raised:
            self.client.history("token", RUN, 1)
        self.assertEqual(raised.exception.kind, "protocol")
        first, second = self.observed()
        self.assertEqual(first["path"], f"/deployment/v1/runs/{RUN}/history?limit=1&cursor=opaque")
        self.assertEqual(second["path"], f"/deployment/v1/runs/{RUN}/history?limit=1")
        self.service.script()
        for limit, cursor in ((0, None), (101, None), (True, None), (1, "")):
            with self.subTest(limit=limit, cursor=cursor):
                with self.assertRaises(CoordinatorClientError) as raised:
                    self.client.history("token", RUN, limit, cursor=cursor)
                self.assertEqual(raised.exception.kind, "invalid-request")
        self.assertEqual(self.observed(), [])

    def test_list_refuses_received_runs_outside_intersected_state_and_attention_filters(self) -> None:
        for state_filter, attention, returned in (
            (None, True, 'attention'), (None, True, 'failed'), (None, False, 'running'),
            ('failed', True, 'failed'), ('attention', True, 'attention'), ('running', False, 'running'),
        ):
            run = {**STATUS, 'state': returned}
            self.service.script(ok({'runs': [run]}))
            self.assertEqual(self.client.list('filter-token-canary', 1, None, state_filter, attention),
                             {'kind': 'complete', 'value': {'runs': [run]}})
        for state_filter, attention, returned in (
            ('failed', None, 'finished'), (None, True, 'running'), (None, False, 'attention'),
            (None, False, 'failed'), ('attention', True, 'failed'), ('attention', False, 'attention'),
        ):
            self.service.script(ok({'runs': [{**STATUS, 'state': returned, 'outcome': 'completed' if returned == 'finished' else None}]}))
            with self.subTest(state_filter=state_filter, attention=attention, returned=returned):
                with self.assertRaises(CoordinatorClientError) as raised:
                    self.client.list('filter-token-canary', 1, None, state_filter, attention)
                self.assertEqual(raised.exception.kind, 'protocol')
                self.assertEqual(raised.exception.protocol_failure, 'body')
                self.assertNotIn('filter-token-canary', rendered(raised.exception))
                self.assertEqual(len(self.observed()), 1)
        self.service.script(ok({'runs': []}))
        self.assertEqual(self.client.list('token', 1, None, 'attention', False), {'kind': 'complete', 'value': {'runs': []}})

    def test_retry_same_posts_the_reason_only_and_no_key(self) -> None:
        self.service.script(ok(RETRY_SCHEDULED))

        outcome = self.client.retry_same("retry-token", RUN, REASON_RECOVERED)

        self.assertEqual(outcome, {"kind": "complete", "value": RETRY_SCHEDULED})
        (observed,) = self.observed()
        self.assertEqual(observed["method"], "POST")
        self.assertEqual(observed["path"], f"/deployment/v1/runs/{RUN}/retry-same")
        self.assertEqual(observed["authorization"], "Bearer retry-token")
        self.assertEqual(observed["idempotency_key"], "")
        self.assertEqual(json.loads(observed["body"]), REASON_RECOVERED)

    def test_retry_same_if_posts_the_expected_step_and_generation_once(self) -> None:
        expected = {"step": "read-record", "generation": 7, "code": "caller-changed"}
        self.service.script(ok(RETRY_SCHEDULED))

        outcome = self.client.retry_same_if(
            "retry-token", RUN, REASON_RECOVERED, expected,
        )

        self.assertEqual(outcome, {"kind": "complete", "value": RETRY_SCHEDULED})
        (observed,) = self.observed()
        self.assertEqual(observed["method"], "POST")
        self.assertEqual(observed["path"], f"/deployment/v1/runs/{RUN}/retry-same")
        self.assertEqual(observed["idempotency_key"], "")
        self.assertEqual(json.loads(observed["body"]), {**REASON_RECOVERED, "expected": expected})

        for invalid in (
            None,
            ["read-record", 7],
            {"step": "read-record"},
            {"generation": 7},
            {"step": "", "generation": 1},
            {"step": "has space", "generation": 1},
            {"step": "s" * 65, "generation": 1},
            {"step": "read-record", "generation": 0},
            {"step": "read-record", "generation": -1},
            {"step": "read-record", "generation": 1.5},
            {"step": "read-record", "generation": True},
            {"step": "read-record", "generation": 1, "code": None},
            {"step": "read-record", "generation": 1, "code": "has space"},
            {"step": "read-record", "generation": 1, "extra": True},
        ):
            with self.subTest(expected=invalid):
                with self.assertRaises(CoordinatorClientError) as refused:
                    self.client.retry_same_if(
                        "retry-token", RUN, REASON_RECOVERED, invalid,
                    )
                self.assertEqual(refused.exception.kind, "invalid-request")
        self.assertEqual(len(self.observed()), 1)

    def test_cancel_posts_the_reason_only_and_no_key(self) -> None:
        cancelled = {**STATUS, "cancelRequested": True}
        self.service.script(ok(cancelled))

        outcome = self.client.cancel("cancel-token", RUN, REASON_WITHDRAWN)

        self.assertEqual(outcome, {"kind": "complete", "value": cancelled})
        (observed,) = self.observed()
        self.assertEqual(observed["method"], "POST")
        self.assertEqual(observed["path"], f"/deployment/v1/runs/{RUN}/cancel")
        self.assertEqual(observed["authorization"], "Bearer cancel-token")
        self.assertEqual(observed["idempotency_key"], "")
        self.assertEqual(json.loads(observed["body"]), REASON_WITHDRAWN)

    def test_cancel_if_posts_the_inspected_state_once(self) -> None:
        expected = {"step": "read-record", "generation": 7, "held": True}
        cancelled = {**STATUS, "cancelRequested": True}
        self.service.script(ok(cancelled))

        outcome = self.client.cancel_if("cancel-token", RUN, REASON_WITHDRAWN, expected)

        self.assertEqual(outcome, {"kind": "complete", "value": cancelled})
        (observed,) = self.observed()
        self.assertEqual(observed["path"], f"/deployment/v1/runs/{RUN}/cancel")
        self.assertEqual(observed["idempotency_key"], "")
        self.assertEqual(json.loads(observed["body"]), {**REASON_WITHDRAWN, "expected": expected})

        for invalid in (
            None,
            ["read-record", 7, False],
            {"step": "read-record", "generation": 7},
            {"step": "has space", "generation": 1, "held": False},
            {"step": "read-record", "generation": 0, "held": False},
            {"step": "read-record", "generation": 1, "held": 1},
            {"step": "read-record", "generation": 1, "held": False, "extra": True},
            {"step": "read-record", "generation": 1, "held": False, "attempt": 1, "checked": "nobody"},
            {"step": "read-record", "generation": 1, "held": False, "attempt": 1, "checked": None},
            {"step": "read-record", "generation": 1, "held": False, "attempt": 1},
        ):
            with self.subTest(expected=invalid):
                with self.assertRaises(CoordinatorClientError) as refused:
                    self.client.cancel_if("cancel-token", RUN, REASON_WITHDRAWN, invalid)
                self.assertEqual(refused.exception.kind, "invalid-request")
        self.assertEqual(len(self.observed()), 1)

    def test_cancel_if_with_checked_needs_an_operator_reference_and_the_attempt(self) -> None:
        looked_at = {"step": "read-record", "generation": 7, "held": False, "checked": "receiver"}
        expected = {**looked_at, "attempt": 2}
        looked = {"reasonCode": "settled-out-of-band"}
        self.service.script(ok({**STATUS, "state": "cancelled-after-effect"}))

        with self.assertRaises(CoordinatorClientError) as refused:
            self.client.cancel_if("cancel-token", RUN, looked, expected)
        self.assertEqual(refused.exception.kind, "invalid-request")
        looked["operatorReference"] = "TKT-1482"
        for half in (looked_at, *({**looked_at, "attempt": wrong} for wrong in (None, -1, 1.5))):
            with self.subTest(expected=half):
                with self.assertRaises(CoordinatorClientError) as refused:
                    self.client.cancel_if("cancel-token", RUN, looked, half)
                self.assertEqual(refused.exception.kind, "invalid-request")
        self.client.cancel_if("cancel-token", RUN, looked, expected)

        (observed,) = self.observed()
        self.assertEqual(json.loads(observed["body"]), {**looked, "expected": expected})

    def test_a_list_limit_outside_one_to_one_hundred_is_refused_before_io(self) -> None:
        for limit in (0, 101, -1, 2**32, True, 1.0, "5", None):
            with self.subTest(limit=limit):
                with self.assertRaises(CoordinatorClientError) as raised:
                    self.client.list("token", limit)
                self.assertEqual(raised.exception.kind, "invalid-request")
                self.assertIs(raised.exception.outcome_unknown, False)
        self.assertEqual(self.observed(), [])
        self.service.script(ok({"runs": []}), ok({"runs": []}))
        self.assertEqual(self.client.list("token", 1), {"kind": "complete", "value": {"runs": []}})
        self.assertEqual(self.client.list("token", 100), {"kind": "complete", "value": {"runs": []}})

    def test_a_list_longer_than_the_limit_is_a_protocol_failure(self) -> None:
        self.service.script(ok({"runs": [STATUS, STATUS]}))
        with self.assertRaises(CoordinatorClientError) as raised:
            self.client.list("token", 1)
        self.assertEqual(raised.exception.kind, "protocol")
        self.assertEqual(raised.exception.protocol_failure, "body")

    def test_a_refused_list_retry_or_cancellation_keeps_the_status_and_code(self) -> None:
        for call, answer in (
            (lambda: self.client.list("answered-token-canary", 20), problem(400, "request.invalid")),
            (lambda: self.client.retry_same("answered-token-canary", RUN, REASON_RECOVERED), problem(409, "retry.refused")),
            (lambda: self.client.cancel("answered-token-canary", RUN, REASON_WITHDRAWN), problem(409, "execution.held")),
        ):
            status, _, document = answer
            self.service.script(answer)
            with self.assertRaises(CoordinatorClientError) as raised:
                call()
            error = raised.exception
            self.assertEqual(error.kind, "problem")
            self.assertEqual(error.status, status)
            self.assertEqual(error.code, document["code"])
            self.assertIs(error.outcome_unknown, False)
            text = rendered(error)
            for canary in ("server-prose-canary", "server-title-canary", "answered-token-canary"):
                self.assertNotIn(canary, text)

    def test_a_retry_answer_outside_the_request_is_a_protocol_failure(self) -> None:
        for answer in (
            {"runId": OTHER_RUN, "status": "retry-scheduled"},
            {"runId": RUN, "status": "scheduled"},
        ):
            with self.subTest(answer=answer):
                self.service.script(ok(answer))
                with self.assertRaises(CoordinatorClientError) as raised:
                    self.client.retry_same("token", RUN, REASON_RECOVERED)
                self.assertEqual(raised.exception.kind, "protocol")
                self.assertEqual(raised.exception.protocol_failure, "body")
                self.assertIs(raised.exception.outcome_unknown, True)

    def test_a_problem_preserves_status_and_code_and_never_the_prose(self) -> None:
        self.service.script(problem(409, "idempotency.key-reused"))

        with self.assertRaises(CoordinatorClientError) as raised:
            self.client.start("answered-token-canary", KEY, START_REQUEST)

        error = raised.exception
        self.assertEqual(error.kind, "problem")
        self.assertEqual(error.status, 409)
        self.assertEqual(error.code, "idempotency.key-reused")
        self.assertIs(error.outcome_unknown, False)
        self.assertIsNone(error.protocol_failure)
        self.assertIsNone(error.transport_kind)
        text = rendered(error)
        for canary in ("server-prose-canary", "server-title-canary", "answered-token-canary", KEY):
            self.assertNotIn(canary, text)
        self.assertFalse(hasattr(error, "trace_id"))

    def test_a_problem_answered_as_plain_json_is_a_protocol_failure(self) -> None:
        self.service.script((404, "application/json", problem_document(404, "run.not-visible")))
        with self.assertRaises(CoordinatorClientError) as raised:
            self.client.status("token", RUN)
        self.assertEqual(raised.exception.kind, "protocol")
        self.assertEqual(raised.exception.protocol_failure, "media-type")
        self.assertIsNone(raised.exception.code)

    def test_a_problem_outside_the_shape_is_a_protocol_failure(self) -> None:
        valid = problem_document(400, "request.invalid")
        without_code = {name: value for name, value in valid.items() if name != "code"}
        for answer in (
            {**valid, "code": "UPPER.invalid"},
            {**valid, "code": ""},
            {**valid, "code": "request-invalid"},
            without_code,
            {"code": "request.invalid", "message": "m", "suggestedAction": None},
            {**valid, "status": 409},
            {**valid, "type": "https://id.registrystack.org/problems/registry-casework/request/invalid"},
            {**valid, "traceId": "0af7651916cd43dd8448eb211c80319c"},
        ):
            with self.subTest(answer=answer):
                self.service.script((400, "application/problem+json", answer))
                with self.assertRaises(CoordinatorClientError) as raised:
                    self.client.status("token", RUN)
                self.assertEqual(raised.exception.kind, "protocol")
                self.assertEqual(raised.exception.protocol_failure, "problem")
                self.assertEqual(raised.exception.status, 400)

    def test_a_wrong_media_type_is_a_protocol_failure(self) -> None:
        self.service.script((200, "text/plain", STATUS))
        with self.assertRaises(CoordinatorClientError) as raised:
            self.client.status("token", RUN)
        error = raised.exception
        self.assertEqual(error.kind, "protocol")
        self.assertEqual(error.protocol_failure, "media-type")
        self.assertEqual(error.status, 200)
        self.assertIs(error.outcome_unknown, True)

    def test_a_duplicate_json_member_is_a_protocol_failure(self) -> None:
        raw = json.dumps(STATUS)[:-1] + ', "step": "other"}'
        self.service.script((200, "application/json", raw))
        with self.assertRaises(CoordinatorClientError) as raised:
            self.client.status("token", RUN)
        self.assertEqual(raised.exception.kind, "protocol")
        self.assertEqual(raised.exception.protocol_failure, "body")

    def test_an_answer_for_another_run_is_a_protocol_failure(self) -> None:
        for call, answer in (
            (lambda: self.client.status("token", OTHER_RUN), ok(STATUS)),
            (lambda: self.client.inspect("token", OTHER_RUN), ok(INSPECTION)),
            (lambda: self.client.reconcile("token", OTHER_RUN, REASON_LOST), ok(INSPECTION)),
            (lambda: self.client.cancel("token", OTHER_RUN, REASON_WITHDRAWN), ok(STATUS)),
        ):
            self.service.script(answer)
            with self.assertRaises(CoordinatorClientError) as raised:
                call()
            self.assertEqual(raised.exception.kind, "protocol")
            self.assertEqual(raised.exception.protocol_failure, "body")

    def test_a_start_answer_for_another_flow_is_a_protocol_failure(self) -> None:
        self.service.script(ok({**STATUS, "workflow": "other-workflow"}))
        with self.assertRaises(CoordinatorClientError) as raised:
            self.client.start("token", KEY, START_REQUEST)
        self.assertEqual(raised.exception.protocol_failure, "body")

    def test_a_redirect_is_not_followed(self) -> None:
        self.service.script((302, "application/json", {}), ok(STATUS))
        with self.assertRaises(CoordinatorClientError) as raised:
            self.client.status("token", RUN)
        self.assertEqual(raised.exception.kind, "protocol")
        self.assertEqual(raised.exception.protocol_failure, "status")
        self.assertEqual(raised.exception.status, 302)
        self.assertEqual(len(self.observed()), 1)

    def test_an_oversized_answer_is_a_transport_failure(self) -> None:
        self.service.script(ok(STATUS))
        with self.assertRaises(CoordinatorClientError) as raised:
            CoordinatorClient(self.service.base_url, maximum_response_bytes=16).status("token", RUN)
        self.assertEqual(raised.exception.kind, "transport")
        self.assertIsInstance(raised.exception.transport_kind, str)

    def test_uuid_spellings_share_the_canonical_run_routes(self) -> None:
        for run in (RUN.upper(), RUN.replace("-", ""), f"{{{RUN}}}", f"urn:uuid:{RUN}"):
            for method, suffix, response in (
                ("status", "", STATUS),
                ("inspect", "/inspect", INSPECTION),
                ("reconcile", "/reconcile", INSPECTION),
                ("retry_same", "/retry-same", RETRY_SCHEDULED),
                ("cancel", "/cancel", {**STATUS, "cancelRequested": True}),
            ):
                with self.subTest(run=run, method=method):
                    self.service.script(ok(response))
                    args = (REASON_LOST,) if method in ("reconcile", "retry_same", "cancel") else ()
                    outcome = getattr(self.client, method)("token", run, *args)
                    self.assertEqual(outcome, {"kind": "complete", "value": response})
                    (observed,) = self.observed()
                    self.assertEqual(observed["path"], f"/deployment/v1/runs/{RUN}{suffix}")

    def test_the_documented_run_id_keyword_reaches_every_run_route(self) -> None:
        for method, suffix, response in (
            ("status", "", STATUS),
            ("inspect", "/inspect", INSPECTION),
            ("reconcile", "/reconcile", INSPECTION),
            ("retry_same", "/retry-same", RETRY_SCHEDULED),
            ("cancel", "/cancel", {**STATUS, "cancelRequested": True}),
        ):
            with self.subTest(method=method):
                self.service.script(ok(response))
                reason = {"reason": REASON_LOST} if method in ("reconcile", "retry_same", "cancel") else {}
                outcome = getattr(self.client, method)(token="token", run_id=RUN, **reason)
                self.assertEqual(outcome, {"kind": "complete", "value": response})
                (observed,) = self.observed()
                self.assertEqual(observed["path"], f"/deployment/v1/runs/{RUN}{suffix}")

    def test_invalid_run_ids_are_refused_before_io(self) -> None:
        for run in ("", "../ready", "not-a-uuid", RUN + "/inspect", f"urn:uuid:{RUN}/inspect"):
            with self.subTest(run=run):
                for call in (
                    lambda: self.client.status("token", run),
                    lambda: self.client.inspect("token", run),
                    lambda: self.client.reconcile("token", run, REASON_LOST),
                    lambda: self.client.retry_same("token", run, REASON_RECOVERED),
                    lambda: self.client.cancel("token", run, REASON_WITHDRAWN),
                ):
                    with self.assertRaises(CoordinatorClientError) as raised:
                        call()
                    self.assertEqual(raised.exception.kind, "invalid-request")
                    self.assertIs(raised.exception.outcome_unknown, False)
        self.assertEqual(self.observed(), [])

    def test_invalid_key_flow_and_reason_are_refused_before_io(self) -> None:
        for key in ("", "café", "line\nbreak", "k" * 257):
            with self.subTest(key=key[:12]):
                with self.assertRaises(CoordinatorClientError) as raised:
                    self.client.start("token", key, START_REQUEST)
                self.assertEqual(raised.exception.kind, "invalid-request")
        for workflow in ("", "has space", "a/b", "f" * 65):
            with self.subTest(workflow=workflow[:12]):
                with self.assertRaises(CoordinatorClientError) as raised:
                    self.client.start("token", KEY, {"workflow": workflow, "input": {}})
                self.assertEqual(raised.exception.kind, "invalid-request")
        for reason in (
            "",
            "response-lost",
            {},
            {"reasonCode": "not-a-code"},
            {"reasonCode": "other"},
            {"reasonCode": "response-lost", "operatorReference": ""},
            {"reasonCode": "response-lost", "operatorReference": "-INC-1"},
            {"reasonCode": "response-lost", "operatorReference": "line\nbreak"},
            {"reasonCode": "response-lost", "operatorReference": "r" * 65},
            {"reasonCode": "response-lost", "extra": "x"},
        ):
            for call in (self.client.reconcile, self.client.retry_same, self.client.cancel):
                with self.subTest(reason=repr(reason)[:40], call=call.__name__):
                    with self.assertRaises(CoordinatorClientError) as raised:
                        call("token", RUN, reason)
                    self.assertEqual(raised.exception.kind, "invalid-request")
        self.assertEqual(self.observed(), [])

    def test_unreachable_service_is_a_transport_failure(self) -> None:
        probe = HTTPServer(("127.0.0.1", 0), BaseHTTPRequestHandler)
        host, port = probe.server_address
        probe.server_close()
        client = CoordinatorClient(f"http://{host}:{port}/", connect_timeout_seconds=1.0)
        with self.assertRaises(CoordinatorClientError) as raised:
            client.status("token", RUN)
        self.assertEqual(raised.exception.kind, "transport")
        self.assertIsInstance(raised.exception.transport_kind, str)
        self.assertIs(raised.exception.outcome_unknown, False)


if __name__ == "__main__":
    unittest.main()
