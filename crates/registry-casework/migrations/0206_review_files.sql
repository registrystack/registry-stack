-- SPDX-License-Identifier: Apache-2.0
-- The file on a review task: one exact version in the document store, never
-- its bytes. `file_id` is the idempotency key of its reservation there, so an
-- upload whose reply was lost finds the same document again.
CREATE TABLE casework_review_files (
    file_id uuid PRIMARY KEY,
    request_id uuid NOT NULL REFERENCES casework_review_requests(request_id),
    task_id uuid NOT NULL UNIQUE REFERENCES casework_review_tasks(task_id),
    document_id uuid NOT NULL UNIQUE,
    version_id uuid NOT NULL,
    digest text NOT NULL CHECK (digest ~ '^sha256:[0-9a-f]{64}$'),
    media_type text NOT NULL CHECK (octet_length(media_type) BETWEEN 3 AND 127),
    length bigint NOT NULL CHECK (length > 0)
);
CREATE INDEX casework_review_files_request_idx ON casework_review_files(request_id);

-- Documents Casework still has to delete from the document store. A row names
-- no case, person, digest or time of upload, so a deletion that waits brings
-- back nothing that was erased. The foreign keys above carry no cascade: a
-- case cannot be erased before its file is listed here.
CREATE TABLE casework_review_file_erasures (
    document_id uuid PRIMARY KEY,
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    next_attempt_at timestamptz NOT NULL DEFAULT transaction_timestamp()
);
CREATE INDEX casework_review_file_erasures_due_idx
    ON casework_review_file_erasures(next_attempt_at);
