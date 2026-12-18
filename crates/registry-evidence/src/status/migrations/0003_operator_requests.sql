-- One operator route request per idempotency key. The key is stored only as
-- its keyed reference, scoped to the caller's subject and the action; the
-- request is the keyed reference of the action and the body. The answer is
-- the operator report the change returned. The claim, the change and the
-- answer commit in one transaction, so a committed row always holds its
-- answer. No selector value, list identifier, index, case reference or caller
-- subject is stored here.
CREATE TABLE operator_requests (
    key_reference text PRIMARY KEY CHECK (octet_length(key_reference) BETWEEN 1 AND 128),
    request_reference text NOT NULL CHECK (octet_length(request_reference) BETWEEN 1 AND 128),
    answer text CHECK (octet_length(answer) BETWEEN 2 AND 4096),
    created_at timestamptz NOT NULL
);
