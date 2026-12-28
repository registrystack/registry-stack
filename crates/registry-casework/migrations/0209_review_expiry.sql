-- SPDX-License-Identifier: Apache-2.0
-- A producer interval is measured once from this request's own admission.
-- Policy clocks, reassignments and pauses must not change this guard.
ALTER TABLE casework_review_requests
    ADD COLUMN expires_at timestamptz,
    DROP CONSTRAINT casework_review_requests_lifecycle_check,
    ADD CONSTRAINT casework_review_requests_lifecycle_check CHECK (
        lifecycle IN ('reviewing','approved','rejected','changes-requested',
                      'answered','cancelled','superseded','expired')
    ),
    ADD CONSTRAINT casework_review_requests_expiry_check CHECK (
        (expires_at IS NULL AND lifecycle <> 'expired')
        OR (expires_at IS NOT NULL AND expires_at > created_at
            AND extract(epoch FROM expires_at - created_at) BETWEEN 1 AND 4294967295
            AND date_trunc('second', expires_at - created_at) = expires_at - created_at
            AND (terminal_at IS NULL OR (
                terminal_at >= created_at AND
                (lifecycle = 'expired') = (terminal_at >= expires_at)
            )))
    );
CREATE INDEX casework_review_requests_due_idx
    ON casework_review_requests(expires_at, request_id)
    WHERE lifecycle = 'reviewing' AND expires_at IS NOT NULL;

ALTER TABLE casework_review_results
    DROP CONSTRAINT casework_review_results_status_check,
    ADD CONSTRAINT casework_review_results_status_check CHECK (
        status IN ('approved','rejected','changes-requested','answered',
                   'cancelled','superseded','expired')
    ),
    ADD CONSTRAINT casework_review_results_expiry_check CHECK (
        status <> 'expired' OR (outcome IS NULL AND public_reason IS NULL AND result IS NULL)
    );
