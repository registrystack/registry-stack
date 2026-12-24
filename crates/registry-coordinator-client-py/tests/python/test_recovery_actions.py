"""The reminder and office recovery actions, against a scripted service."""

from __future__ import annotations

import json
import unittest
from collections.abc import Callable

from bootstrap import ensure_built

ensure_built()

from registry_coordinator_client import CoordinatorClient, CoordinatorClientError  # noqa: E402
from scripted import INSPECTION, RUN, STATUS, Scripted, ok, problem  # noqa: E402

LINKED_RUN = "f176a38a-4aeb-42b5-a014-92c46c23d6e0"
NIL_RUN = "00000000-0000-0000-0000-000000000000"
REASON = {"reasonCode": "response-lost", "operatorReference": "INC-1"}

OPEN_WORK = {
    **INSPECTION,
    "recovery": {
        "retryAllowed": False, "reason": "mutation-uncertain", "nextAction": "reconcile",
        "operation": {
            "id": "breg.invoke-action/v1", "version": 1, "product": "breg", "effect": "mutation",
            "keyRequirement": "required", "requiresPreparation": True, "recovery": "same-command",
            "readReceipt": False,
        },
    },
    "followUp": {
        "office": "permits", "work": "Check the outstanding request",
        "resolution": "source-confirmation-required", "recordedAt": "2026-10-10T12:01:00Z",
        "resolvedAt": None, "requestLink": "https://example.org/requests/1",
        "continuation": LINKED_RUN, "noticeRequired": True,
    },
    "reminders": [
        {"step": "notify", "visit": 1, "state": "unknown", "recordedAt": "2026-10-10T12:00:00Z"},
        {"step": "notify", "visit": 2, "state": "accepted", "recordedAt": "2026-10-10T12:00:30Z"},
    ],
}
# The last visit a wait can have, confirmed by the reminder lookup.
CHECKED = {**OPEN_WORK, "reminders": [OPEN_WORK["reminders"][0], {**OPEN_WORK["reminders"][1], "visit": 256}]}
# The late decision recorded with its notice; the linked run stays named.
RESOLVED = {
    **OPEN_WORK,
    "run": {**STATUS, "state": "finished", "outcome": "expired"},
    "followUp": {**OPEN_WORK["followUp"], "resolvedAt": "2026-10-10T12:03:00Z", "noticeRequired": False},
    "reminders": [{**OPEN_WORK["reminders"][0], "state": "accepted"}, OPEN_WORK["reminders"][1]],
}
# An office handover settled by a recorded reference, with no linked run.
SETTLED = {
    **RESOLVED,
    "followUp": {
        name: value
        for name, value in {**RESOLVED["followUp"], "resolution": "recorded-reference", "resolvedBy": "person"}.items()
        if name != "continuation"
    },
}
# A person closed the message, because Messaging holds no receipt.
CLOSED_MESSAGE = {
    **CHECKED,
    "reminders": [{**entry, "state": "unknown", "resolvedAt": "2026-10-10T12:04:00Z", "resolvedBy": "person"} if entry["visit"] == 256 else entry for entry in CHECKED["reminders"]],
}
LINKED_STATUS = {**STATUS, "runId": LINKED_RUN}

# Each action as (route, call, complete answer, the only body it may send).
ACTIONS = (
    (
        "reconcile-reminder",
        lambda client, token, run: client.reconcile_reminder(token, run, "notify", 256, REASON),
        CHECKED,
        {"step": "notify", "visit": 256, **REASON},
    ),
    (
        "resolve-follow-up",
        lambda client, token, run: client.resolve_follow_up(token, run, "OFFICE-1"),
        SETTLED,
        {"reasonCode": "settled-out-of-band", "operatorReference": "OFFICE-1"},
    ),
    (
        "confirm-follow-up",
        lambda client, token, run: client.confirm_follow_up(token, run, "incident"),
        RESOLVED,
        {"reasonCode": "incident"},
    ),
    (
        "accept-late-decision",
        lambda client, token, run: client.accept_late_decision(token, run, "OFFICE-1"),
        LINKED_STATUS,
        {"reasonCode": "other", "operatorReference": "OFFICE-1"},
    ),
    (
        "resolve-late-decision",
        lambda client, token, run: client.resolve_late_decision(token, run, "OFFICE-1", "NOTICE-2"),
        RESOLVED,
        {"outcomeReference": "OFFICE-1", "noticeReference": "NOTICE-2"},
    ),
    (
        "settle-reminder",
        lambda client, token, run: client.settle_reminder(token, run, "notify", 256, "OFFICE-1"),
        CLOSED_MESSAGE,
        {"step": "notify", "visit": 256, "reasonCode": "settled-out-of-band", "operatorReference": "OFFICE-1"},
    ),
)


def rendered(error: Exception) -> str:
    return "\n".join((str(error), repr(error), repr(vars(error))))


class RecoveryActionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.service = Scripted()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.service.close()

    def setUp(self) -> None:
        self.client = CoordinatorClient(self.service.base_url, maximum_mutation_retries=2)
        self.service.script()

    def observed(self) -> list[dict[str, str]]:
        return self.service.observations()

    def test_each_action_posts_only_its_evidence_once_and_returns_the_typed_answer(self) -> None:
        for route, call, answer, body in ACTIONS:
            with self.subTest(route=route):
                self.service.script(ok(answer))

                outcome = call(self.client, "action-token", RUN)

                self.assertEqual(outcome, {"kind": "complete", "value": answer})
                (observed,) = self.observed()
                self.assertEqual(observed["method"], "POST")
                self.assertEqual(observed["path"], f"/deployment/v1/runs/{RUN}/{route}")
                self.assertEqual(observed["authorization"], "Bearer action-token")
                self.assertEqual(observed["idempotency_key"], "")
                self.assertEqual(observed["content_type"], "application/json")
                self.assertEqual(json.loads(observed["body"]), body)

    def test_each_action_accepts_its_documented_argument_names(self) -> None:
        for call, answer, body in (
            (
                lambda: self.client.reconcile_reminder(
                    token="token", run_id=RUN, step="notify", visit=256, reason=REASON
                ),
                CHECKED,
                ACTIONS[0][3],
            ),
            (
                lambda: self.client.resolve_follow_up(token="token", run_id=RUN, operator_reference="OFFICE-1"),
                SETTLED,
                ACTIONS[1][3],
            ),
            (
                lambda: self.client.confirm_follow_up(token="token", run_id=RUN, reason_code="incident"),
                RESOLVED,
                ACTIONS[2][3],
            ),
            (
                lambda: self.client.accept_late_decision(token="token", run_id=RUN, operator_reference="OFFICE-1"),
                LINKED_STATUS,
                ACTIONS[3][3],
            ),
            (
                lambda: self.client.resolve_late_decision(
                    token="token", run_id=RUN, outcome_reference="OFFICE-1", notice_reference="NOTICE-2"
                ),
                RESOLVED,
                ACTIONS[4][3],
            ),
            (
                lambda: self.client.settle_reminder(
                    token="token", run_id=RUN, step="notify", visit=256, operator_reference="OFFICE-1"
                ),
                CLOSED_MESSAGE,
                ACTIONS[5][3],
            ),
        ):
            with self.subTest(body=body):
                self.service.script(ok(answer))
                self.assertEqual(call(), {"kind": "complete", "value": answer})
                (observed,) = self.observed()
                self.assertEqual(json.loads(observed["body"]), body)

    def test_a_success_without_the_requested_evidence_is_a_protocol_failure(self) -> None:
        other_run = {**STATUS, "runId": LINKED_RUN}
        false_successes = {
            "reconcile-reminder": (INSPECTION, OPEN_WORK, {**CHECKED, "run": other_run}),
            "resolve-follow-up": (INSPECTION, OPEN_WORK, {**SETTLED, "run": {**SETTLED["run"], "runId": LINKED_RUN}}),
            "confirm-follow-up": (INSPECTION, OPEN_WORK, {**RESOLVED, "run": {**RESOLVED["run"], "runId": LINKED_RUN}}),
            "accept-late-decision": (STATUS, INSPECTION),
            "resolve-late-decision": (INSPECTION, OPEN_WORK, {**RESOLVED, "run": {**RESOLVED["run"], "runId": LINKED_RUN}}),
        }
        # An unknown message that nobody closed, and a closed one of another run.
        still_open = [{**entry, "state": "unknown"} for entry in CHECKED["reminders"]]
        false_successes["settle-reminder"] = (
            OPEN_WORK, {**CHECKED, "reminders": still_open}, {**CLOSED_MESSAGE, "run": other_run},
        )
        for route, call, _, _ in ACTIONS:
            for index, answer in enumerate(false_successes[route]):
                with self.subTest(route=route, answer=index):
                    self.service.script(ok(answer), ok(answer))
                    with self.assertRaises(CoordinatorClientError) as refused:
                        call(self.client, "token-canary", RUN)
                    error = refused.exception
                    self.assertEqual(error.kind, "protocol")
                    self.assertEqual(error.protocol_failure, "body")
                    self.assertEqual(error.status, 200)
                    self.assertIs(error.outcome_unknown, True)
                    self.assertNotIn("token-canary", rendered(error))
                    self.assertEqual(len(self.observed()), 1)

    def test_a_refusal_keeps_its_code_and_an_unknown_outcome_is_never_resent(self) -> None:
        for route, call, answer, _ in ACTIONS:
            path = f"/deployment/v1/runs/{RUN}/{route}"
            with self.subTest(route=route, answered=404):
                self.service.script(problem(404, "run.not-visible"), ok(answer))
                with self.assertRaises(CoordinatorClientError) as raised:
                    call(self.client, "answered-token-canary", RUN)
                error = raised.exception
                self.assertEqual((error.kind, error.status, error.code), ("problem", 404, "run.not-visible"))
                self.assertIs(error.outcome_unknown, False)
                text = rendered(error)
                for canary in ("server-prose-canary", "server-title-canary", "answered-token-canary"):
                    self.assertNotIn(canary, text)
                self.assertEqual([seen["path"] for seen in self.observed()], [path])
            with self.subTest(route=route, answered=503):
                self.service.script(problem(503, "service.unavailable"), ok(answer))
                with self.assertRaises(CoordinatorClientError) as raised:
                    call(self.client, "token", RUN)
                self.assertEqual(raised.exception.status, 503)
                self.assertIs(raised.exception.outcome_unknown, True)
                self.assertEqual([seen["path"] for seen in self.observed()], [path])

    def refused_before_io(self, call: Callable[[], object], **case: object) -> None:
        with self.subTest(**case):
            with self.assertRaises(CoordinatorClientError) as raised:
                call()
            self.assertEqual(raised.exception.kind, "invalid-request")
            self.assertIs(raised.exception.outcome_unknown, False)

    def test_invalid_runs_selectors_reasons_and_references_are_refused_before_io(self) -> None:
        client = self.client
        for run in ("", "../ready", "not-a-uuid", RUN + "/inspect", NIL_RUN):
            for route, call, _, _ in ACTIONS:
                self.refused_before_io(lambda: call(client, "token", run), run=run, route=route)
        for step in ("", "not/a/name", "has space", "a" * 65):
            self.refused_before_io(lambda: client.reconcile_reminder("token", RUN, step, 1, REASON), step=step[:12])
            self.refused_before_io(lambda: client.settle_reminder("token", RUN, step, 1, "OFFICE-1"), step=step[:12])
        for visit in (True, False, 0, 257, -1, 65536, 2**64, 1.0, "1", None):
            self.refused_before_io(
                lambda: client.reconcile_reminder("token", RUN, "notify", visit, REASON), visit=repr(visit)
            )
        for reason in (
            "",
            "response-lost",
            {},
            {"reasonCode": "not-a-code"},
            {"reasonCode": "other"},
            {"reasonCode": "response-lost", "operatorReference": ""},
            {"reasonCode": "response-lost", "operatorReference": "-INC-1"},
            {"reasonCode": "response-lost", "extra": "x"},
            {"reasonCode": "response-lost", "step": "notify", "visit": 1},
        ):
            self.refused_before_io(
                lambda: client.reconcile_reminder("token", RUN, "notify", 1, reason), reason=repr(reason)[:40]
            )
        for reason in ("", "other", "not-a-code", "Incident"):
            self.refused_before_io(lambda: client.confirm_follow_up("token", RUN, reason), confirmation=reason)
        for reference in ("", "-INC-1", " OFFICE-1", "line\nbreak", "caf\u00e9", "r" * 65):
            for name, call in (
                ("resolve_follow_up", lambda: client.resolve_follow_up("token", RUN, reference)),
                ("accept_late_decision", lambda: client.accept_late_decision("token", RUN, reference)),
                ("outcome", lambda: client.resolve_late_decision("token", RUN, reference, "NOTICE-2")),
                ("notice", lambda: client.resolve_late_decision("token", RUN, "OFFICE-1", reference)),
            ):
                self.refused_before_io(call, reference=reference[:12], argument=name)
        self.refused_before_io(
            lambda: client.resolve_late_decision("token", RUN, "OFFICE-1", "OFFICE-1"), references="repeated"
        )
        self.assertEqual(self.observed(), [])

    def test_a_selector_or_reference_of_another_type_is_a_type_error_before_io(self) -> None:
        client = self.client
        for value in (None, 1, True, b"OFFICE-1", ["OFFICE-1"], {"operatorReference": "OFFICE-1"}):
            for name, call in (
                ("step", lambda: client.reconcile_reminder("token", RUN, value, 1, REASON)),
                ("resolve_follow_up", lambda: client.resolve_follow_up("token", RUN, value)),
                ("accept_late_decision", lambda: client.accept_late_decision("token", RUN, value)),
                ("outcome", lambda: client.resolve_late_decision("token", RUN, value, "NOTICE-2")),
                ("notice", lambda: client.resolve_late_decision("token", RUN, "OFFICE-1", value)),
            ):
                with self.subTest(value=repr(value), argument=name):
                    with self.assertRaises(TypeError):
                        call()
        for call in (
            lambda: client.resolve_follow_up("token", RUN),
            lambda: client.accept_late_decision("token", RUN),
            lambda: client.resolve_late_decision("token", RUN, "OFFICE-1"),
            lambda: client.reconcile_reminder("token", RUN, "notify", 1),
            lambda: client.resolve_follow_up("token", RUN, "OFFICE-1", "NOTICE-2"),
            lambda: client.accept_late_decision("token", RUN, "OFFICE-1", reason=REASON),
        ):
            with self.assertRaises(TypeError):
                call()
        self.assertEqual(self.observed(), [])


if __name__ == "__main__":
    unittest.main()
