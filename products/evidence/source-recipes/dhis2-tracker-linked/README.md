# Linked DHIS2 Tracker status

This synthetic example asks whether a **linked** tracked entity is active.
It uses two fixed collection reads against the same Tracker connection. For
a status on the original entity, use the [single read](../dhis2-tracker/README.md).

1. Look up `TeiSynthetic01` in program `Prg00000001`. A unique record must
   echo the requested identity and carry exactly one `Ref00000001` attribute.
   The example record is active, but that status does not answer the question.
2. Use only the verified link, `TeiSynthetic02`, as `trackedEntities` in
   program `Prg00000002`. The second record must echo the link and carry
   exactly one `Sta00000001` value. The synthetic assertion releases
   `true` for `ACTIVE` and `false` for `INACTIVE`. The identifier and
   raw status stay private.

Both reads use `GET /api/tracker/trackedEntities`, a fixed selected
organisation unit, page 1 and page size 2. Each checks the pager and row
count. No match or ambiguity on the first read stops the route as unavailable.
An invalid link, missing or ambiguous second record, inconsistent count,
wrong identity or unknown status is a protocol error. The route also refuses
an `error` or `errors` member alongside results. None of these cases produces
a signed answer.

The fixture names and identifiers are invented. The input and link each
require `TeiSynthetic` followed by two ASCII digits. Before adapting this
example, review the actual identifier syntax, attribute meanings, program
and organisation boundaries, permission to follow this link and permission
to read the linked record. The target supplies the origin and Basic
authentication. No live provider version has been verified.

Run `bash ../run-fixtures.sh` from this directory with matching Evidence
tools installed. The runner imports the pinned export and adds the synthetic
assertion and grants from `fixture-validation/` in a temporary project.
Inspect [the cases](fixture-validation/fixtures/linked-active-status.yaml)
to compare both requests, private facts, read counts and signed results.
