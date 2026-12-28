-- SPDX-License-Identifier: Apache-2.0
-- A retired schedule keeps its identity and high-water mark. Admission
-- serializes on the current package, then on this one cursor.
CREATE TABLE flow_schedules (
    institution text NOT NULL,
    project text NOT NULL,
    schedule_id text NOT NULL,
    activation_id uuid NOT NULL REFERENCES flow_packages,
    process_id text NOT NULL,
    definition jsonb NOT NULL,
    rules_revision text NOT NULL,
    state text NOT NULL CHECK (state IN ('enabled','paused','retired')),
    cutover timestamptz NOT NULL,
    cursor_date date,
    last_run uuid REFERENCES flow_runs,
    PRIMARY KEY (institution,project,schedule_id),
    CHECK (definition ? 'id' AND definition->>'id'=schedule_id)
);
-- One permanent decision per local date. The admission receipt, if any,
-- belongs to the linked run and stays on its original activation.
CREATE TABLE flow_schedule_slots (
    institution text NOT NULL,
    project text NOT NULL,
    schedule_id text NOT NULL,
    local_date date NOT NULL,
    activation_id uuid NOT NULL REFERENCES flow_packages,
    process_id text NOT NULL,
    scheduled_at timestamptz NOT NULL,
    offset_seconds integer NOT NULL,
    rules_revision text NOT NULL,
    recorded_at timestamptz NOT NULL,
    outcome text NOT NULL CHECK (outcome IN ('admitted','paused','late','overlap','cutover','retired')),
    run_id uuid UNIQUE REFERENCES flow_runs,
    blocking_run uuid REFERENCES flow_runs,
    PRIMARY KEY (institution,project,schedule_id,local_date),
    FOREIGN KEY (institution,project,schedule_id) REFERENCES flow_schedules,
    CHECK ((outcome='admitted')=(run_id IS NOT NULL)),
    CHECK ((outcome='overlap')=(blocking_run IS NOT NULL)),
    CHECK (scheduled_at<=recorded_at)
);

INSERT INTO flow_migrations VALUES (7);
