-- SPDX-License-Identifier: Apache-2.0
-- A Flow execution is the protected business projection of one run, not a
-- replay history. All mutations take the parent flow_runs row lock first.
CREATE TABLE flow_execution (
    run_id uuid PRIMARY KEY REFERENCES flow_runs,
    state jsonb NOT NULL,
    state_digest text NOT NULL,
    deadline timestamptz NOT NULL,
    CHECK (state->>'version'='2')
);
-- A v1 operation retains its original step and request. The disjoint prefix
-- makes its (run,step) address unambiguous during rollout and after erasure.
ALTER TABLE flow_effects
    ADD COLUMN occurrence_id text,
    ADD COLUMN lease_epoch bigint NOT NULL DEFAULT 0 CHECK (lease_epoch>=0),
    ADD COLUMN leased_until timestamptz,
    ADD COLUMN next_check timestamptz,
    ADD COLUMN reason text,
    ADD COLUMN disposition text CHECK (disposition IN
        ('suppressed','abandoned','prevented','closed','committed','not-checked','unverified')),
    ADD COLUMN first_handed_at timestamptz;
CREATE UNIQUE INDEX flow_occurrence_effect ON flow_effects
    (run_id, (coalesce(occurrence_id, 'legacy/' || step)));
CREATE TABLE flow_effect_conflicts (
    run_id uuid NOT NULL,
    step text NOT NULL,
    evidence_digest text NOT NULL,
    evidence jsonb,
    observed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (run_id, step, evidence_digest),
    FOREIGN KEY (run_id, step) REFERENCES flow_effects
);
INSERT INTO flow_migrations VALUES (6);
