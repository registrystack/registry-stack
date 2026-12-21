-- SPDX-License-Identifier: Apache-2.0
-- A request that resumes an earlier round at its returning stage carries the
-- earlier stages' approvals only when every input the producer reports as
-- changed is correctable under the policy. Each carried approval is one row:
-- the stage and person, the request the approval was given on, the subject
-- digest that person approved and the subject digest it was carried to. An
-- approval carried twice keeps the request and digest it was first given on.
-- Decisions keep no digest of their own: each approved its own request's
-- subject digest. The rows hold staff identifiers, stage indices and digests
-- only and are erased with the resumed request's own decisions.
CREATE TABLE casework_review_carried_approvals (
    request_id uuid NOT NULL REFERENCES casework_review_requests(request_id) ON DELETE CASCADE,
    stage_index integer NOT NULL CHECK (stage_index BETWEEN 0 AND 65535),
    actor_issuer text NOT NULL CHECK (octet_length(actor_issuer) BETWEEN 1 AND 2048),
    actor_subject text NOT NULL CHECK (octet_length(actor_subject) BETWEEN 1 AND 2048),
    from_request_id uuid NOT NULL,
    approved_digest text NOT NULL CHECK (approved_digest ~ '^sha256:[0-9a-f]{64}$'),
    carried_digest text NOT NULL CHECK (carried_digest ~ '^sha256:[0-9a-f]{64}$'),
    PRIMARY KEY (request_id, stage_index, actor_issuer, actor_subject),
    CHECK (from_request_id <> request_id)
);
