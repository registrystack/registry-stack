-- SPDX-License-Identifier: Apache-2.0
--
-- Additive indexes covering request-scoped retention and settlement lookups,
-- task-scoped foreign-key deletions and ask lookups, erased-later resubmission
-- checks, active review counts, and completion outbox backlog scrapes.

SET LOCAL lock_timeout = '5s';

CREATE INDEX IF NOT EXISTS casework_review_accountability_request_idx
    ON casework_review_accountability (request_id);

CREATE INDEX IF NOT EXISTS casework_review_submission_reservations_request_idx
    ON casework_review_submission_reservations (request_id)
    WHERE request_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS casework_review_completion_outbox_request_idx
    ON casework_review_completion_outbox (request_id);

CREATE INDEX IF NOT EXISTS casework_review_cursors_last_task_idx
    ON casework_review_cursors (last_task_id)
    WHERE last_task_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS casework_review_clock_occurrences_task_idx
    ON casework_review_clock_occurrences (task_id)
    WHERE task_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS casework_review_requests_erased_later_idx
    ON casework_review_requests (producer_id, policy_id, created_at DESC, request_id DESC)
    WHERE result_erased_at IS NOT NULL;

CREATE INDEX IF NOT EXISTS casework_review_requests_reviewing_idx
    ON casework_review_requests (request_id)
    WHERE lifecycle = 'reviewing';

CREATE INDEX IF NOT EXISTS casework_review_asks_task_idx
    ON casework_review_asks (task_id, asked_at DESC, ask_id DESC);

CREATE INDEX IF NOT EXISTS casework_review_completion_outbox_backlog_idx
    ON casework_review_completion_outbox (state, attempt, next_attempt_at, attempt_started_at, updated_at)
    WHERE state NOT IN ('delivered', 'cancelled');
