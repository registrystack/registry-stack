-- Only an owner-verified admission sets this marker. The original protected
-- snapshot is kept in context and erased on its ordinary retention schedule.
ALTER TABLE casework_review_requests
    ADD COLUMN group_binding text CHECK (group_binding ~ '^sha256:[0-9a-f]{64}$');

-- Immutable, non-reusable admissions. No raw subject, work or reviewer
-- identifiers, membership, result values or timestamps survive in this table.
-- The submission digest binds the complete submitted snapshot, including
-- either the exact predecessor proof or every final proof in the decision.
CREATE TABLE casework_review_group_work (
    group_digest text NOT NULL CHECK (group_digest ~ '^sha256:[0-9a-f]{64}$'),
    binding_digest text NOT NULL CHECK (binding_digest ~ '^sha256:[0-9a-f]{64}$'),
    slot_digest text NOT NULL CHECK (slot_digest ~ '^sha256:[0-9a-f]{64}$'),
    pass_number integer NOT NULL CHECK (pass_number BETWEEN 1 AND 64),
    submission_digest text UNIQUE NOT NULL CHECK (submission_digest ~ '^sha256:[0-9a-f]{64}$'),
    predecessor_digest text UNIQUE REFERENCES casework_review_group_work (submission_digest),
    decision boolean NOT NULL,
    PRIMARY KEY (group_digest, slot_digest, pass_number),
    CHECK ((pass_number = 1) = (predecessor_digest IS NULL)),
    CHECK (NOT decision OR pass_number = 1)
);
CREATE UNIQUE INDEX casework_review_group_seal
    ON casework_review_group_work (group_digest) WHERE decision;
