-- SPDX-License-Identifier: Apache-2.0
-- Two procedures, or two steps of one, may ask the same office about the same
-- record under one policy. A producer that says which piece of work a request
-- is for keeps them apart: a request repeats, closes and resumes only requests
-- of its own procedure and step. A request that names no work, as every
-- request stored before, has an empty procedure and step and the first round.
-- No request that names its work can have those, so the two never meet.
--
-- The procedure, step and round are the producer's identifiers, not personal
-- data. Erasure keeps them: a later erased request still stops an older round
-- of the same work from being resumed.
ALTER TABLE casework_review_requests
    ADD COLUMN work_procedure text NOT NULL DEFAULT '',
    ADD COLUMN work_step text NOT NULL DEFAULT '',
    ADD COLUMN work_round bigint NOT NULL DEFAULT 1,
    ADD CONSTRAINT casework_review_requests_work_check CHECK (
        (work_procedure = '' AND work_step = '' AND work_round = 1)
        OR (octet_length(work_procedure) BETWEEN 1 AND 128
            AND octet_length(work_step) BETWEEN 1 AND 128
            AND work_round BETWEEN 1 AND 4294967295)
    );
ALTER TABLE casework_review_submission_reservations
    ADD COLUMN work_procedure text NOT NULL DEFAULT '',
    ADD COLUMN work_step text NOT NULL DEFAULT '',
    ADD COLUMN work_round bigint NOT NULL DEFAULT 1,
    ADD CONSTRAINT casework_review_submission_reservations_work_check CHECK (
        (work_procedure = '' AND work_step = '' AND work_round = 1)
        OR (octet_length(work_procedure) BETWEEN 1 AND 128
            AND octet_length(work_step) BETWEEN 1 AND 128
            AND work_round BETWEEN 1 AND 4294967295)
    );

DROP INDEX casework_review_request_subject_idx;
CREATE UNIQUE INDEX casework_review_request_subject_idx
    ON casework_review_requests (
        producer_id,
        source_namespace,
        subject_source,
        subject_type,
        subject_id,
        subject_version,
        policy_id,
        work_procedure,
        work_step,
        work_round
    );
ALTER TABLE casework_review_submission_reservations
    DROP CONSTRAINT casework_review_submission_reservations_pkey,
    ADD PRIMARY KEY (
        producer_id,
        source_namespace,
        subject_source,
        subject_type,
        subject_id,
        subject_version,
        policy_id,
        work_procedure,
        work_step,
        work_round
    );

DROP INDEX casework_review_requests_erased_later_idx;
CREATE INDEX casework_review_requests_erased_later_idx
    ON casework_review_requests (
        producer_id,
        policy_id,
        work_procedure,
        work_step,
        created_at DESC,
        request_id DESC
    )
    WHERE result_erased_at IS NOT NULL;
