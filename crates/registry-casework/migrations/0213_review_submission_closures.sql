-- SPDX-License-Identifier: Apache-2.0
-- A sealed key outlives receipt, result and accountability retention.
-- Keep no raw keys, selectors, subject data or results. Erasure severs
-- the live request reference without turning lost evidence into prevention.
CREATE TABLE casework_review_submission_closures (
    key_digest text PRIMARY KEY CHECK (key_digest ~ '^sha256:[0-9a-f]{64}$'),
    binding_digest text NOT NULL CHECK (binding_digest ~ '^sha256:[0-9a-f]{64}$'),
    disposition text NOT NULL CHECK (disposition IN ('prevented','cancelled','already-terminal')),
    request_id uuid REFERENCES casework_review_requests(request_id) ON DELETE SET NULL,
    event_id uuid NOT NULL UNIQUE,
    CHECK (disposition <> 'prevented' OR request_id IS NULL)
);
CREATE INDEX casework_review_submission_closures_request
    ON casework_review_submission_closures(request_id) WHERE request_id IS NOT NULL;
CREATE INDEX casework_review_create_receipt_key
    ON casework_idempotency(resource,idempotency_key) WHERE operation='review.create';
