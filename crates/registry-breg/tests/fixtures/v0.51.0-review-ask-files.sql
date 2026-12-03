-- SPDX-License-Identifier: Apache-2.0
-- The v0.51.0 ask-files table and its transitive CREATE TABLE dependencies.
-- Taken from the Proposal, attachment, and Review stores at the v0.51.0 tag.
-- The current installer supplies the rest of the managed schema.

CREATE TABLE IF NOT EXISTS registry_internal.registry_proposal_state (
    action_id text NOT NULL CHECK (action_id <> ''),
    proposal_id uuid NOT NULL UNIQUE,
    owner_reference text NOT NULL CHECK (owner_reference <> ''),
    state text NOT NULL CHECK (state IN
        ('draft','submitted','cancelled','applied','rejected')),
    submission_version bigint NOT NULL CHECK (submission_version BETWEEN 1 AND 4294967295),
    workflow_revision bigint NOT NULL CHECK (workflow_revision > 0),
    action_revision text NOT NULL DEFAULT '',
    action_title text,
    input jsonb CHECK (input IS NULL OR jsonb_typeof(input) = 'object'),
    input_targets jsonb NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(input_targets) = 'array'),
    blocked_reason text
        CONSTRAINT registry_proposal_state_blocked_reason_values
        CHECK (blocked_reason IS NULL OR blocked_reason IN
            ('package-changed','application-refused','application-rebase')),
    detail_erased_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    PRIMARY KEY (action_id, proposal_id),
    CONSTRAINT registry_proposal_state_detail_erasure_terminal CHECK (
        detail_erased_at IS NULL OR state IN ('cancelled','applied','rejected')
    )
);

CREATE TABLE IF NOT EXISTS registry_internal.registry_proposal_submissions (
    action_id text NOT NULL,
    proposal_id uuid NOT NULL,
    submission_version bigint NOT NULL CHECK (submission_version BETWEEN 1 AND 4294967295),
    input_revision bigint NOT NULL CHECK (input_revision > 0),
    contract_fingerprint text NOT NULL CHECK (contract_fingerprint ~ '^sha256:[0-9a-f]{64}$'),
    effect_digest text NOT NULL CHECK (effect_digest ~ '^sha256:[0-9a-f]{64}$'),
    snapshot jsonb,
    erased_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    PRIMARY KEY (action_id, proposal_id, submission_version),
    FOREIGN KEY (action_id, proposal_id)
        REFERENCES registry_internal.registry_proposal_state,
    CHECK ((snapshot IS NULL) = (erased_at IS NOT NULL)),
    CHECK (snapshot IS NULL OR jsonb_typeof(snapshot) = 'object')
);

CREATE TABLE IF NOT EXISTS registry_internal.registry_proposal_additions (
    action_id text NOT NULL,
    proposal_id uuid NOT NULL,
    submission_version bigint NOT NULL CHECK (submission_version BETWEEN 1 AND 4294967295),
    addition_id uuid NOT NULL,
    slot_id text NOT NULL,
    sha256 text CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    content_type text,
    byte_size bigint CHECK (byte_size BETWEEN 1 AND 16777216),
    added_at timestamptz,
    added_by text,
    erased_at timestamptz,
    PRIMARY KEY (action_id, proposal_id, submission_version, addition_id),
    FOREIGN KEY (action_id,proposal_id) REFERENCES registry_internal.registry_proposal_state,
    CHECK ((erased_at IS NULL AND sha256 IS NOT NULL AND content_type IS NOT NULL
            AND byte_size IS NOT NULL AND added_at IS NOT NULL AND added_by IS NOT NULL)
        OR (erased_at IS NOT NULL AND sha256 IS NULL AND content_type IS NULL
            AND byte_size IS NULL AND added_at IS NULL AND added_by IS NULL))
);

CREATE TABLE IF NOT EXISTS registry_internal.registry_proposal_review_submissions (
    action_id text NOT NULL CHECK (action_id <> ''),
    proposal_id uuid NOT NULL,
    submission_version bigint NOT NULL CHECK (submission_version BETWEEN 1 AND 4294967295),
    proposal_digest text NOT NULL CHECK (proposal_digest ~ '^sha256:[0-9a-f]{64}$'),
    job_id uuid NOT NULL UNIQUE,
    authority text NOT NULL CHECK (authority <> '' AND octet_length(authority) <= 128),
    producer_id text NOT NULL CHECK (producer_id <> '' AND octet_length(producer_id) <= 128),
    policy_id text NOT NULL CHECK (policy_id <> '' AND octet_length(policy_id) <= 128),
    expected_policy jsonb NOT NULL CHECK (jsonb_typeof(expected_policy) = 'object'),
    idempotency_key text NOT NULL UNIQUE CHECK (
        idempotency_key <> '' AND octet_length(idempotency_key) <= 128
    ),
    create_request jsonb NOT NULL CHECK (
        jsonb_typeof(create_request) = 'object'
        AND octet_length(create_request::text) <= 98304
    ),
    expected_submission_digest text NOT NULL
        CHECK (expected_submission_digest ~ '^sha256:[0-9a-f]{64}$'),
    on_approved_mode text NOT NULL CHECK (on_approved_mode IN ('manual','automatic')),
    executor text CHECK (executor IS NULL OR (executor <> '' AND octet_length(executor) <= 128)),
    state text NOT NULL CHECK (state IN
        ('pending','submitting','accepted','uncertain','cancelling','cancelled','failed')),
    accepted_binding jsonb CHECK (
        accepted_binding IS NULL OR (
            jsonb_typeof(accepted_binding) = 'object'
            AND octet_length(accepted_binding::text) <= 8192
        )
    ),
    attempt_count integer NOT NULL DEFAULT 0 CHECK (attempt_count BETWEEN 0 AND 1000),
    withdrawn boolean NOT NULL DEFAULT false,
    recovery_deadline timestamptz NOT NULL
        DEFAULT (transaction_timestamp()+interval '30 days'),
    result_poll_attempts integer NOT NULL DEFAULT 0
        CHECK (result_poll_attempts BETWEEN 0 AND 1000),
    next_result_poll_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    next_attempt_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    lease_until timestamptz,
    last_error_code text CHECK (
        last_error_code IS NULL OR
        (last_error_code <> '' AND octet_length(last_error_code) <= 128)
    ),
    created_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    PRIMARY KEY (action_id, proposal_id, submission_version),
    FOREIGN KEY (action_id, proposal_id, submission_version)
        REFERENCES registry_internal.registry_proposal_submissions,
    CHECK ((on_approved_mode = 'manual' AND executor IS NULL)
        OR (on_approved_mode = 'automatic' AND executor IS NOT NULL)),
    CHECK ((state IN ('accepted','cancelling') AND accepted_binding IS NOT NULL)
        OR state NOT IN ('accepted','cancelling'))
);

CREATE TABLE IF NOT EXISTS registry_internal.registry_proposal_review_asks (
    authority text NOT NULL,
    review_request_id uuid NOT NULL,
    ask_id uuid NOT NULL,
    action_id text NOT NULL,
    proposal_id uuid NOT NULL,
    submission_version bigint NOT NULL,
    text text CHECK (text IS NULL OR octet_length(text) BETWEEN 1 AND 2000),
    wants jsonb NOT NULL CHECK (jsonb_typeof(wants)='array' AND jsonb_array_length(wants)<=8),
    asked_at timestamptz NOT NULL,
    asked_at_wire text NOT NULL CHECK (octet_length(asked_at_wire)<=64),
    due_at timestamptz,
    due_at_wire text CHECK (due_at_wire IS NULL OR octet_length(due_at_wire)<=64),
    state text NOT NULL CHECK (state IN ('open','answered','expired','closed')),
    answered_at timestamptz,
    closed_at timestamptz,
    detail_erased_at timestamptz,
    PRIMARY KEY (authority,review_request_id,ask_id),
    UNIQUE (authority,review_request_id,ask_id,action_id,proposal_id,submission_version),
    FOREIGN KEY (action_id,proposal_id,submission_version)
        REFERENCES registry_internal.registry_proposal_review_submissions
);

CREATE TABLE IF NOT EXISTS registry_internal.registry_proposal_review_ask_answers (
    authority text NOT NULL,
    review_request_id uuid NOT NULL,
    ask_id uuid NOT NULL,
    action_id text NOT NULL,
    proposal_id uuid NOT NULL,
    submission_version bigint NOT NULL,
    text text CHECK (text IS NULL OR octet_length(text)<=2000),
    answered_by text,
    answered_at timestamptz NOT NULL,
    delivery_key text NOT NULL UNIQUE CHECK (octet_length(delivery_key) BETWEEN 1 AND 128),
    delivery_state text NOT NULL CHECK (delivery_state IN ('pending','delivered','refused','superseded')),
    attempt_count integer NOT NULL DEFAULT 0 CHECK (attempt_count BETWEEN 0 AND 1000),
    next_attempt_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
    lease_until timestamptz,
    claim_token uuid,
    delivery_deadline timestamptz NOT NULL CHECK (delivery_deadline>answered_at),
    delivered_at timestamptz,
    last_error_code text CHECK (last_error_code IS NULL OR octet_length(last_error_code) BETWEEN 1 AND 128),
    detail_erased_at timestamptz,
    PRIMARY KEY (authority,review_request_id,ask_id),
    UNIQUE (authority,review_request_id,ask_id,action_id,proposal_id,submission_version),
    FOREIGN KEY (authority,review_request_id,ask_id,action_id,proposal_id,submission_version)
        REFERENCES registry_internal.registry_proposal_review_asks
            (authority,review_request_id,ask_id,action_id,proposal_id,submission_version)
);

CREATE TABLE IF NOT EXISTS registry_internal.registry_proposal_review_ask_files (
    authority text NOT NULL,
    review_request_id uuid NOT NULL,
    ask_id uuid NOT NULL,
    action_id text NOT NULL,
    proposal_id uuid NOT NULL,
    submission_version bigint NOT NULL,
    addition_id uuid NOT NULL,
    PRIMARY KEY (action_id,proposal_id,submission_version,addition_id),
    FOREIGN KEY (authority,review_request_id,ask_id,action_id,proposal_id,submission_version)
        REFERENCES registry_internal.registry_proposal_review_ask_answers
            (authority,review_request_id,ask_id,action_id,proposal_id,submission_version),
    FOREIGN KEY (action_id,proposal_id,submission_version,addition_id)
        REFERENCES registry_internal.registry_proposal_additions
            (action_id,proposal_id,submission_version,addition_id)
);
