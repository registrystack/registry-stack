-- SPDX-License-Identifier: Apache-2.0
-- A fresh question displaces earlier proof even after its own erasure.
-- Admission order through past erasures is unknown for existing work IDs.
ALTER TABLE casework_review_requests
    ADD COLUMN answer_current boolean NOT NULL DEFAULT false,
    ADD CONSTRAINT casework_review_independent_answer CHECK (
        NOT answer_current OR (
            work_id <> '00000000-0000-0000-0000-000000000000'
            AND group_binding IS NULL AND return_binding IS NULL
        )
    );
