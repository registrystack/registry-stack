-- SPDX-License-Identifier: Apache-2.0
CREATE TABLE flow_migrations (version bigint PRIMARY KEY);
INSERT INTO flow_migrations VALUES (1);
CREATE TABLE flow_ledger (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    ledger_id uuid NOT NULL DEFAULT gen_random_uuid()
);
INSERT INTO flow_ledger DEFAULT VALUES;
CREATE TABLE flow_activations (
    activation_id uuid PRIMARY KEY,
    apply_order bigint NOT NULL UNIQUE,
    package_digest text NOT NULL,
    predecessor_package_digest text,
    database_id text NOT NULL,
    plan_kind text NOT NULL,
    applied_at timestamptz NOT NULL,
    operator_reference_hash text,
    backup_references text[] NOT NULL,
    role_mode text NOT NULL,
    posture text NOT NULL,
    runtime_role text NOT NULL
);
CREATE TABLE flow_packages (
    activation_id uuid PRIMARY KEY REFERENCES flow_activations,
    institution text NOT NULL,
    project text NOT NULL,
    version text NOT NULL,
    binding_revision text NOT NULL,
    package bytea NOT NULL,
    bindings jsonb NOT NULL,
    closed boolean NOT NULL DEFAULT false
);
-- A run is the lock for all authoritative transitions. The view columns
-- are observations only. No process cursor or timer queue lives here.
CREATE TABLE flow_runs (
    run_id uuid PRIMARY KEY,
    admission_key text NOT NULL UNIQUE,
    request_digest text NOT NULL,
    input_digest text NOT NULL,
    admission_receipt uuid NOT NULL UNIQUE,
    activation_id uuid NOT NULL REFERENCES flow_packages,
    trigger_id text NOT NULL,
    source_key text NOT NULL,
    reference_key text,
    input jsonb NOT NULL,
    engine_version text NOT NULL,
    interpreter_version text NOT NULL,
    generation bigint NOT NULL DEFAULT 1,
    revision bigint NOT NULL DEFAULT 1,
    admitted_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    started_at timestamptz,
    checked_at timestamptz,
    check_expected_at timestamptz,
    due_at timestamptz,
    wait_revision bigint,
    interrupted boolean NOT NULL DEFAULT false,
    stopping text CHECK (stopping IN ('withdraw','cancel')),
    state text NOT NULL DEFAULT 'accepted'
        CHECK (state IN ('accepted','running','waiting','blocked','completed','cancelled')),
    reason text,
    last_step text,
    outcome text,
    output jsonb,
    terminal_receipt uuid UNIQUE,
    ended_at timestamptz,
    CHECK ((terminal_receipt IS NOT NULL) = (state IN ('completed','cancelled'))),
    CHECK ((ended_at IS NOT NULL) = (terminal_receipt IS NOT NULL))
);
CREATE INDEX flow_runs_open ON flow_runs (admitted_at) WHERE ended_at IS NULL;
CREATE INDEX flow_runs_reference ON flow_runs (reference_key) WHERE reference_key IS NOT NULL;
CREATE TABLE flow_commands (
    run_id uuid NOT NULL REFERENCES flow_runs,
    command_key text NOT NULL,
    request_digest text NOT NULL,
    actor_key text NOT NULL,
    command text NOT NULL,
    reason text NOT NULL,
    result jsonb NOT NULL,
    PRIMARY KEY (run_id, command_key)
);
CREATE TABLE flow_effects (
    run_id uuid NOT NULL REFERENCES flow_runs,
    step text NOT NULL,
    operation_key text NOT NULL UNIQUE,
    request_digest text NOT NULL,
    request jsonb NOT NULL,
    kind text NOT NULL,
    phase text NOT NULL CHECK (phase IN ('reserved','accepted','unknown','retryable','unsent','confirmed','closed')),
    attempts smallint NOT NULL DEFAULT 1,
    reserved_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    recovery_until timestamptz NOT NULL,
    acceptance jsonb,
    evidence jsonb,
    output jsonb,
    confirmed_at timestamptz,
    PRIMARY KEY (run_id, step),
    CHECK ((phase IN ('confirmed','closed')) = (evidence IS NOT NULL))
);
CREATE TABLE flow_audit_intents (
    event_id uuid PRIMARY KEY,
    run_id uuid NOT NULL REFERENCES flow_runs,
    action text NOT NULL,
    actor_key text NOT NULL,
    detail jsonb NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    exported_at timestamptz
);
CREATE INDEX flow_audit_pending ON flow_audit_intents (recorded_at) WHERE exported_at IS NULL;
CREATE TABLE flow_notices (
    run_id uuid PRIMARY KEY REFERENCES flow_runs,
    reason text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE flow_signals (
    run_id uuid NOT NULL REFERENCES flow_runs,
    signal_key text NOT NULL,
    PRIMARY KEY (run_id, signal_key)
);
-- Delivery receipts for individual Duroxide activity invocations. These
-- never select work and are not an execution cursor.
CREATE TABLE flow_activity_receipts (
    run_id uuid NOT NULL REFERENCES flow_runs,
    generation bigint NOT NULL,
    invocation bigint NOT NULL,
    receipt jsonb NOT NULL,
    PRIMARY KEY (run_id, generation, invocation)
);
