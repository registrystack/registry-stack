-- SPDX-License-Identifier: Apache-2.0
-- Apply to the private Flow schema as part of installation. A delivery
-- attempt is a child identity of the worker's existing step reservation.
CREATE TABLE flow_delivery_attempts (
    operation_key TEXT PRIMARY KEY,
    binding TEXT NOT NULL,
    first_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    budget_ms BIGINT NOT NULL CHECK (budget_ms > 0),
    receipt JSONB
);
CREATE TABLE flow_delivery_content (
    operation_key TEXT PRIMARY KEY,
    binding TEXT NOT NULL,
    reference JSONB NOT NULL,
    content BYTEA,
    cleared_at TIMESTAMPTZ,
    CHECK ((content IS NULL) = (cleared_at IS NOT NULL))
);
