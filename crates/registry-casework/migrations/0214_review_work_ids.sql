-- SPDX-License-Identifier: Apache-2.0
-- A nil UUID reserves the existing namespace. Older requests, including
-- unnamed and corrected work, keep their exact previous identity.
ALTER TABLE casework_review_requests
    ADD COLUMN work_id uuid NOT NULL DEFAULT '00000000-0000-0000-0000-000000000000',
    ADD CONSTRAINT casework_review_requests_work_id_check CHECK (
        work_id = '00000000-0000-0000-0000-000000000000' OR
        (work_procedure <> '' AND work_step <> '' AND work_round = 1)
    );
ALTER TABLE casework_review_submission_reservations
    ADD COLUMN work_id uuid NOT NULL DEFAULT '00000000-0000-0000-0000-000000000000',
    ADD CONSTRAINT casework_review_reservations_work_id_check CHECK (
        work_id = '00000000-0000-0000-0000-000000000000' OR
        (work_procedure <> '' AND work_step <> '' AND work_round = 1)
    );

DROP INDEX casework_review_request_subject_idx;
CREATE UNIQUE INDEX casework_review_request_subject_idx
    ON casework_review_requests (
        producer_id, source_namespace, subject_source, subject_type,
        subject_id, subject_version, policy_id,
        work_procedure, work_step, work_round, work_id
    );
ALTER TABLE casework_review_submission_reservations
    DROP CONSTRAINT casework_review_submission_reservations_pkey,
    ADD PRIMARY KEY (
        producer_id, source_namespace, subject_source, subject_type,
        subject_id, subject_version, policy_id,
        work_procedure, work_step, work_round, work_id
    );

-- Erasing a request must not turn its key into an apparent non-admission
-- or allow an opaque work ID to be rebound to a different filing.
CREATE TABLE casework_review_work_keys (
    key_digest text PRIMARY KEY CHECK (key_digest ~ '^sha256:[0-9a-f]{64}$'),
    work_digest text UNIQUE NOT NULL CHECK (work_digest ~ '^sha256:[0-9a-f]{64}$')
);
