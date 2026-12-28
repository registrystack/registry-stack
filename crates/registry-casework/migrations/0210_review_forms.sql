-- SPDX-License-Identifier: Apache-2.0
-- A signed approval form belongs to the same decision/result and follows
-- exactly the same retention and erasure rules. The payload-free approval
-- constraints on the legacy result columns remain in force.
ALTER TABLE casework_review_decisions
    ADD COLUMN approval_form jsonb CHECK (
        approval_form IS NULL OR (decision='approve' AND result IS NULL
            AND jsonb_typeof(approval_form)='object'
            AND octet_length(approval_form::text) <= 1048576));
ALTER TABLE casework_review_results
    ADD COLUMN approval_form jsonb CHECK (
        approval_form IS NULL OR (status='approved' AND result IS NULL
            AND jsonb_typeof(approval_form)='object'
            AND octet_length(approval_form::text) <= 1048576));
