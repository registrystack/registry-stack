-- SPDX-License-Identifier: Apache-2.0
-- Every ledger predating this marker came from the development preview.
ALTER TABLE flow_ledger
    ADD COLUMN posture text NOT NULL DEFAULT 'development',
    ADD COLUMN runtime_role text,
    ADD CONSTRAINT deployment CHECK (
        (posture='development' AND runtime_role IS NULL) OR
        (posture='production' AND runtime_role IS NOT NULL)
    );
ALTER TABLE flow_ledger ALTER COLUMN posture DROP DEFAULT;

-- PostgreSQL requires UPDATE on at least one column for SELECT FOR SHARE.
-- Admissions may lock a package without being able to change or retire it.
ALTER TABLE flow_packages ADD COLUMN admission_fence boolean NOT NULL DEFAULT true
    CHECK (admission_fence);
INSERT INTO flow_migrations VALUES (11);
