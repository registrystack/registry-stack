# SPDX-License-Identifier: Apache-2.0
"""Keep a duplicate or unrelated run from satisfying the admission assertion."""

import unittest
import uuid
from unittest.mock import Mock, patch

from admission import check_single_run, replay_event


class AdmissionChecks(unittest.TestCase):
    @patch("admission.exchange")
    def test_completed_replay_preserves_both_receipts(self, send):
        run = str(uuid.uuid4())
        original = {"run": run, "version": "one", "receipt": str(uuid.uuid4()), "statusLink": "/v1/runs/" + run}
        terminal = dict(original, state="completed", outcome="received", receipt=str(uuid.uuid4()))
        headers = dict.fromkeys(("Content-Type", "webhook-id", "webhook-timestamp", "webhook-signature"), "x")
        service = Mock(events=[("/events", b"event", headers)])
        host = Mock()
        host.status.return_value = terminal
        host.lookup.return_value = [terminal]
        send.return_value = 202, original
        replay_event(service, host, "/record", original, terminal)
        send.return_value = 202, dict(original, receipt=str(uuid.uuid4()))
        with self.assertRaises(AssertionError):
            replay_event(service, host, "/record", original, terminal)
        send.return_value = 202, original
        changed = dict(terminal, receipt=str(uuid.uuid4()))
        host.status.return_value = changed
        host.lookup.return_value = [changed]
        with self.assertRaises(AssertionError):
            replay_event(service, host, "/record", original, terminal)

    def test_lookup_requires_exactly_the_admitted_run_and_version(self):
        run = str(uuid.uuid4())
        original = dict(run=run, receipt=str(uuid.uuid4()), version="one",
                        statusLink="/v1/runs/" + run)
        status = dict(run=run, version="one", state="waiting")
        check_single_run(original, status, [status])
        for rows in ([], [status, status], [dict(status, run=str(uuid.uuid4()))],
                     [dict(status, version="other")]):
            with self.assertRaises(AssertionError):
                check_single_run(original, status, rows)
        with self.assertRaises(AssertionError):
            check_single_run(dict(original, statusLink="/v1/runs/other"), status, [status])

    def test_admission_and_terminal_receipts_are_distinct(self):
        run = str(uuid.uuid4())
        admission = dict(run=run, version="two", receipt=str(uuid.uuid4()), statusLink="/v1/runs/" + run)
        terminal = dict(admission, state="completed", receipt=str(uuid.uuid4()))
        check_single_run(admission, terminal, [terminal])
        check_single_run(dict(terminal, receipt=None, state="waiting"), terminal, [terminal])
        with self.assertRaises(AssertionError):
            check_single_run(admission, terminal, [dict(terminal, receipt=str(uuid.uuid4()))])
