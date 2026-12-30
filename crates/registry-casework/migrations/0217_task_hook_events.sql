-- SPDX-License-Identifier: Apache-2.0
-- Task hook events, which tell a receiver that an officer has something to do.
-- The shared platform delivery tables hold the event and its delivery state;
-- this version installs them first. This table says what an event claimed about
-- its task, so an event that stopped being true is never sent. It holds no case
-- content, and names no person: the assignment generation changes whenever the
-- task's state, queue or holder does.
--
-- The task is not referenced: review retention can erase a task while its last
-- event still waits, and an event without its task is no longer true.
CREATE TABLE casework_task_hook_events (
    event_id uuid PRIMARY KEY REFERENCES registry_outbox(event_id) ON DELETE CASCADE,
    task_id uuid NOT NULL,
    trigger text NOT NULL CHECK (trigger IN ('task.opened','task.assigned','task.reminder')),
    queue_id text NOT NULL CHECK (octet_length(queue_id) BETWEEN 1 AND 128),
    assignment_generation bigint NOT NULL CHECK (assignment_generation > 0)
);
