-- SPDX-License-Identifier: Apache-2.0
-- A protected lookup of the exact result. Expiry leaves the original
-- one-successor constraint and its opaque digest intact.
ALTER TABLE flow_review_returns
    ADD COLUMN proof jsonb,
    ADD COLUMN available_until timestamptz,
    ADD CONSTRAINT return_availability CHECK (proof IS NULL OR available_until IS NOT NULL);
CREATE INDEX flow_returns_expiry ON flow_review_returns (available_until) WHERE proof IS NOT NULL;
CREATE INDEX flow_runs_reference_order ON flow_runs (reference_key,admitted_at,run_id) WHERE reference_key IS NOT NULL;
CREATE INDEX flow_runs_own_reference_order ON flow_runs (reference_key,source_key,admitted_at,run_id) WHERE reference_key IS NOT NULL;
INSERT INTO flow_migrations VALUES (10);
