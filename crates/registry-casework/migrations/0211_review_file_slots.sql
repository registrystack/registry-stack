-- SPDX-License-Identifier: Apache-2.0
-- A legacy single-file task keeps its existing reservation and uses the
-- unnamed slot. A named field and a zero-based list index identify each
-- additional slot. No file bytes or review facts are rewritten.
ALTER TABLE casework_review_files
    ADD COLUMN field_name text NOT NULL DEFAULT '',
    ADD COLUMN item_index integer NOT NULL DEFAULT 0,
    ADD CONSTRAINT casework_review_file_slot_check CHECK (
        (field_name = '' AND item_index = 0)
        OR (octet_length(field_name) BETWEEN 1 AND 128 AND item_index BETWEEN 0 AND 15)
    ),
    DROP CONSTRAINT casework_review_files_task_id_key,
    ADD CONSTRAINT casework_review_file_slot_key UNIQUE(task_id, field_name, item_index);
