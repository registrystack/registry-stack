-- SPDX-License-Identifier: Apache-2.0
-- A signed settlement and its one successor. Reuse the retained owner
-- evidence in flow_effects, with no second copy of the filing or result.
CREATE TABLE flow_review_returns (
    case_key text NOT NULL,
    revision bigint NOT NULL CHECK (revision > 0),
    run_id uuid NOT NULL,
    step text NOT NULL,
    proof_digest text NOT NULL,
    successor uuid UNIQUE REFERENCES flow_runs,
    successor_step text,
    PRIMARY KEY (case_key, revision),
    UNIQUE (run_id, step),
    FOREIGN KEY (run_id, step) REFERENCES flow_effects,
    CHECK (successor_step IS NULL OR successor IS NOT NULL),
    CHECK (successor IS NULL OR successor <> run_id)
);
INSERT INTO flow_migrations VALUES (8);
