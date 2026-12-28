-- SPDX-License-Identifier: Apache-2.0
-- A verified hook is never the submitting actor's receipt.
CREATE TABLE flow_proposal_submissions (
    correlation text PRIMARY KEY,
    run_id uuid NOT NULL,
    step text NOT NULL,
    proof_digest text NOT NULL,
    committed_digest text,
    event_key text UNIQUE,
    event_digest text,
    UNIQUE (run_id, step),
    FOREIGN KEY (run_id, step) REFERENCES flow_effects,
    CHECK ((event_key IS NULL) = (event_digest IS NULL))
);
INSERT INTO flow_migrations VALUES (9);
