-- SPDX-License-Identifier: Apache-2.0
--
-- Verification job and custodian quota read paths.
--
-- Each finalized version records the dispatch part of its verification job
-- under its current verifier binding, so a metrics scrape, the operator job
-- pages, and the dead-letter listing match that job by equality instead of
-- hashing every version row. The runtime writes the part in the statement
-- that writes the binding. The backfill derives it exactly as
-- `verification::job_part` does: the SHA-256 of the job domain, then each
-- part prefixed with its length as an eight-byte big-endian integer.

SET LOCAL lock_timeout = '5s';

ALTER TABLE documents_versions ADD COLUMN IF NOT EXISTS current_verification_part text;

UPDATE documents_versions
   SET current_verification_part = 'sha256:' || encode(sha256(
           'documents-content-verification-v1'::bytea
           || int8send(16) || uuid_send(version_id)
           || int8send(octet_length(verification_binding_digest))
           || convert_to(verification_binding_digest, 'UTF8')
       ), 'hex')
 WHERE verification_binding_digest IS NOT NULL;

ALTER TABLE documents_versions
    ADD CONSTRAINT documents_versions_verification_part_shape
    CHECK ((verification_binding_digest IS NULL) = (current_verification_part IS NULL));

-- The operator verification job pages, in version reservation order. Only a
-- finalized version has a verification job, so the index holds only those.
CREATE INDEX IF NOT EXISTS documents_versions_verification_order_idx
    ON documents_versions (reserved_at, version_id)
    WHERE current_verification_part IS NOT NULL;

-- The custodian quota sum at reservation reads each counted version's length
-- and upload state from the index alone. Erased versions never count.
CREATE INDEX IF NOT EXISTS documents_versions_quota_idx
    ON documents_versions (document_id) INCLUDE (length, upload_state, upload_expires_at)
    WHERE erasure_state <> 'erased';
