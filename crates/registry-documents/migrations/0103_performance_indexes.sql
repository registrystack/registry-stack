-- SPDX-License-Identifier: Apache-2.0
--
-- Performance indexes for hot Document Store queries.

SET LOCAL lock_timeout = '5s';

CREATE INDEX IF NOT EXISTS documents_documents_party_list_idx
    ON documents_documents (party_register, party, created_at, document_id)
    WHERE party IS NOT NULL;

CREATE INDEX IF NOT EXISTS documents_verification_jobs_dead_letter_idx
    ON documents_verification_jobs (dead_lettered_at, version_id)
    WHERE state = 'dead-lettered';

CREATE INDEX IF NOT EXISTS documents_erasure_jobs_dead_letter_idx
    ON documents_erasure_jobs (dead_lettered_at, version_id)
    WHERE state = 'dead-lettered';
