-- The private operation key and complete authorized context are keyed tags.
-- Neither the principal nor the references, selectors, proof or credential
-- are needed for recovery. Only a pending instruction may be opened.
CREATE TABLE operation_namespace (
    singleton boolean PRIMARY KEY CHECK (singleton),
    key_tag text NOT NULL CHECK (length(key_tag) BETWEEN 1 AND 64)
);
CREATE TABLE operations (
    operation_tag text PRIMARY KEY CHECK (length(operation_tag) BETWEEN 1 AND 64),
    scope_tag text NOT NULL CHECK (length(scope_tag) BETWEEN 1 AND 64),
    handle text UNIQUE NOT NULL CHECK (length(handle) = 43),
    kind text NOT NULL CHECK (kind IN ('check','presentation','offer','status')),
    outcome text NOT NULL,
    expires_at bigint NOT NULL,
    verified_at bigint,
    usable_until bigint,
    seal_version bigint CHECK (seal_version BETWEEN 0 AND 4294967295),
    nonce bytea CHECK (octet_length(nonce)=24),
    ciphertext bytea CHECK (octet_length(ciphertext)>16),
    CHECK (
        outcome IN ('failed','prevented','unavailable')
        OR (kind IN ('presentation','offer') AND outcome IN ('declined','expired','abandoned'))
        OR (kind='presentation' AND outcome='pending')
        OR (kind='offer' AND outcome IN ('offered','received','issued'))
        OR (kind IN ('presentation','check') AND outcome IN ('verified-true','verified-false','not-established'))
        OR (kind='status' AND outcome IN ('current','revoked','suspended','not-checked'))
    ),
    CHECK ((outcome IN ('verified-true','verified-false','current','revoked','suspended'))
        = (verified_at IS NOT NULL AND usable_until IS NOT NULL)),
    CHECK ((verified_at IS NULL) = (usable_until IS NULL)),
    CHECK (verified_at < usable_until),
    CHECK ((seal_version IS NULL) = (nonce IS NULL) AND (nonce IS NULL) = (ciphertext IS NULL)),
    CHECK (ciphertext IS NULL OR outcome IN ('pending','offered'))
);
CREATE INDEX operations_pending ON operations (expires_at) WHERE outcome IN ('pending','offered');
