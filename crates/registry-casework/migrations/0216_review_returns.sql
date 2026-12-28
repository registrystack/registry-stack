-- SPDX-License-Identifier: Apache-2.0
-- A formal filing is the only opaque work that may advance. The existing
-- request, receipt, decision, successor and retention records remain owners.
ALTER TABLE casework_review_requests
    ADD COLUMN return_binding text CHECK (return_binding ~ '^sha256:[0-9a-f]{64}$'),
    ADD COLUMN return_inputs text CHECK (return_inputs ~ '^sha256:[0-9a-f]{64}$'),
    ADD COLUMN return_replaces bigint CHECK (return_replaces BETWEEN 1 AND 9007199254740991),
    DROP CONSTRAINT casework_review_requests_work_id_check,
    ADD CONSTRAINT casework_review_requests_work_id_check CHECK (
        (return_binding IS NULL) = (return_inputs IS NULL) AND
        (return_replaces IS NULL OR (return_binding IS NOT NULL AND work_round>1)) AND
        (return_binding IS NULL OR
            (work_id <> '00000000-0000-0000-0000-000000000000' AND group_binding IS NULL
             AND context_strategy='submitted' AND first_submitted_at IS NOT NULL)) AND
        (work_id = '00000000-0000-0000-0000-000000000000' OR
            (work_procedure <> '' AND work_step <> '' AND (work_round=1 OR return_binding IS NOT NULL)))
    );
ALTER TABLE casework_review_submission_reservations
    ADD COLUMN formal_return boolean NOT NULL DEFAULT false,
    DROP CONSTRAINT casework_review_reservations_work_id_check,
    ADD CONSTRAINT casework_review_reservations_work_id_check CHECK (
        (work_id = '00000000-0000-0000-0000-000000000000' AND NOT formal_return) OR
        (work_id <> '00000000-0000-0000-0000-000000000000' AND
         work_procedure <> '' AND work_step <> '' AND (work_round=1 OR formal_return))
    );

-- No raw case IDs, reviewer identities or correction text in permanent
-- reservations. Competing IDs and out-of-order attempts cannot claim a round
-- twice, even if a receipt or the corresponding request has since expired.
ALTER TABLE casework_review_work_keys
    ADD COLUMN return_case text CHECK (return_case ~ '^sha256:[0-9a-f]{64}$'),
    ADD COLUMN return_round bigint CHECK (return_round BETWEEN 1 AND 4294967295),
    ADD CONSTRAINT casework_review_return_pair CHECK ((return_case IS NULL) = (return_round IS NULL));
CREATE UNIQUE INDEX casework_review_return_slot
    ON casework_review_work_keys (return_case, return_round) WHERE return_case IS NOT NULL;
