-- SPDX-License-Identifier: Apache-2.0
-- A question belongs to an existing task. It creates no assignment and
-- carries no deadline of its own. Task erasure removes all private replies.
CREATE TABLE casework_review_followups (
    followup_id uuid PRIMARY KEY,
    request_id uuid NOT NULL REFERENCES casework_review_requests(request_id) ON DELETE CASCADE,
    task_id uuid NOT NULL,
    stage_index integer NOT NULL CHECK (stage_index >= 0),
    question text NOT NULL CHECK (octet_length(question) BETWEEN 1 AND 64),
    asked_at timestamptz NOT NULL,
    replied_at timestamptz,
    reply jsonb,
    FOREIGN KEY(task_id, request_id, stage_index)
        REFERENCES casework_review_tasks(task_id, request_id, stage_index) ON DELETE CASCADE,
    UNIQUE (request_id,question),
    CHECK ((replied_at IS NULL) = (reply IS NULL)),
    CHECK (replied_at IS NULL OR replied_at >= asked_at),
    CHECK (reply IS NULL OR (jsonb_typeof(reply)='object' AND octet_length(reply::text)<=16384))
);
CREATE INDEX casework_review_followups_task ON casework_review_followups (task_id);
-- Keep exact, non-content evidence on the successor through its retention
-- window even if the earlier content expires first. No surrogate authority
-- to mutate the register, read earlier data or extend its retention.
CREATE TABLE casework_review_successors (
    previous_request_id uuid PRIMARY KEY,
    previous_result_id uuid NOT NULL UNIQUE,
    previous_digest text NOT NULL CHECK (previous_digest ~ '^sha256:[0-9a-f]{64}$'),
    request_id uuid NOT NULL UNIQUE REFERENCES casework_review_requests(request_id) ON DELETE CASCADE,
    CHECK (previous_request_id <> request_id)
);
