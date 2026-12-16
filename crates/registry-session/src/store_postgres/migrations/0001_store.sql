-- Baseline schema for the PostgreSQL session store.
--
-- Every row key and lookup digest is a raw 32-byte digest. Secret session and
-- sign-in payloads are sealed with XChaCha20-Poly1305 under a versioned key
-- whose 24-byte nonce and ciphertext live beside key_version.

CREATE TABLE sessions (
    session_key bytea PRIMARY KEY CHECK (octet_length(session_key) = 32),
    person_digest bytea NOT NULL CHECK (octet_length(person_digest) = 32),
    admitted bigint GENERATED ALWAYS AS IDENTITY,
    deadline timestamptz NOT NULL,
    last_seen timestamptz NOT NULL,
    renew_failures integer NOT NULL DEFAULT 0,
    renew_retry_at timestamptz,
    key_version bigint NOT NULL CHECK (key_version BETWEEN 0 AND 4294967295),
    nonce bytea NOT NULL CHECK (octet_length(nonce) = 24),
    sealed bytea NOT NULL
);

CREATE INDEX sessions_person_digest_idx ON sessions (person_digest);
CREATE INDEX sessions_deadline_idx ON sessions (deadline);

CREATE TABLE review_tokens (
    bearer_digest bytea NOT NULL CHECK (octet_length(bearer_digest) = 32),
    session_key bytea NOT NULL CHECK (octet_length(session_key) = 32)
        REFERENCES sessions (session_key) ON DELETE CASCADE,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (bearer_digest, session_key)
);

CREATE INDEX review_tokens_session_key_idx ON review_tokens (session_key);

CREATE TABLE pending_sign_ins (
    flow_key bytea PRIMARY KEY CHECK (octet_length(flow_key) = 32),
    deadline timestamptz NOT NULL,
    key_version bigint NOT NULL CHECK (key_version BETWEEN 0 AND 4294967295),
    nonce bytea NOT NULL CHECK (octet_length(nonce) = 24),
    sealed bytea NOT NULL
);
