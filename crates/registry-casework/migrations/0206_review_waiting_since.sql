-- SPDX-License-Identifier: Apache-2.0
-- A queue is read in the order its applications were first submitted. A
-- producer may say when that was: a revised application keeps its place, while
-- the review that follows the revision is a new request. Without it a review
-- waits since Casework received it. The times order queues only. No deadline,
-- clock or retention period reads them.
ALTER TABLE casework_review_requests
    ADD COLUMN first_submitted_at timestamptz,
    ADD CONSTRAINT casework_review_requests_first_submitted_check
        CHECK (first_submitted_at <= created_at);

-- The task holds the position, so the queue indexes can serve it.
ALTER TABLE casework_review_tasks ADD COLUMN waiting_since timestamptz;
UPDATE casework_review_tasks task SET waiting_since = request.created_at
  FROM casework_review_requests request WHERE request.request_id = task.request_id;
ALTER TABLE casework_review_tasks ALTER COLUMN waiting_since SET NOT NULL;

DROP INDEX casework_review_task_queue_position_idx;
CREATE INDEX casework_review_task_queue_position_idx
    ON casework_review_tasks (queue_id, waiting_since, task_id);
DROP INDEX casework_review_task_assigned_position_idx;
CREATE INDEX casework_review_task_assigned_position_idx
    ON casework_review_tasks (holder_issuer, holder_subject, waiting_since, task_id)
    WHERE state = 'claimed';
