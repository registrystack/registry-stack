# Repeated OpenCRVS event search

This **synthetic regression test** checks a nested request body and a
second response with different private facts. There is no operational need
to repeat this search. Use the [single search](../opencrvs-event-search/README.md)
for the ordinary lookup.

Both reads use the same read-only `POST /events/search` on the events
connection, with an exact registered birth search, limit 2 and offset 0.
The first response must echo the requested tracking ID. Only this verified
ID passes into the second request at `/query/clauses/0/trackingId/term`.
The example accepts `TrackingSynthetic` followed by two ASCII digits.

The literal declaration key `mother.personReference` holds
`PersonSyntheticA` on the first read and `PersonSyntheticB` on the second.
Both would give the same Boolean. The fixture requires the second private
parent set exactly, and the synthetic assertion releases only whether a
configured parent reference is present. It establishes no legal relationship.

An empty or ambiguous first result ends the search as unavailable. An
empty or ambiguous second result is a protocol error. Both reads check
counts, event type, status, returned identity and the configured parent
references. Each parent reference must be `PersonSynthetic` followed by one
uppercase ASCII letter and must occur only once. An `error` or `errors`
member on the response envelope stops the route, even alongside results.
No failure produces a signed answer.

Run `bash ../run-fixtures.sh` from this directory with matching Evidence
tools installed. [The offline cases](fixture-validation/fixtures/repeated-registered-parent.yaml)
include a synthetic OAuth exchange and count only data reads. The target
owns the binding and client credentials. The export makes no claim about
a deployment's event fields, access rights or support for these requests.
