# Follow a seed certification application

A certification office can use this synthetic project to follow one application revision
through five reports. The policy, deadlines and service contract are invented for this
example. The reports service owns the records and decisions. Coordinator reads them
and reports the outcome. It cannot issue a certificate.

| Who records the report | What Coordinator checks before continuing |
|---|---|
| Field inspector | A recorded visit and a satisfactory finding for this application revision |
| Lot officer | A lot assigned to that same revision |
| Laboratory officer | Cleaning and germination results for the assigned lot, both passing |
| Review officer | A recommendation for that lot with a review reference |
| Decision officer | A formal decision on that review and the source's confirmation that a different officer decided |

An adverse inspection, no assignment, a failed laboratory check or an unsupported
recommendation ends the run as `stopped-before-decision`. Only a decision report
can lead to `certified` or `declined`. A report release refusal leads to
`report-refused`. A refused initial read stops the run with no business outcome.

## Try it offline

From the source checkout, run

```sh
coordinatorctl check products/coordinator/examples/seed-certification --explain
coordinatorctl test products/coordinator/examples/seed-certification
```

Follow the routes in `procedure.bpmn` and the data bindings in `workflow.yaml`.
The fixtures use synthetic responses. They exercise the interpreter without a
network connection, real staff or a running reports service.

## Review the laboratory activity

The project already contains one local [release](packs/example-seed-network/seed-lab/1.0.0/pack.yaml).
Inspect the model and synthetic cases it names. Compare the publisher and
manifest digest with a value obtained from a trusted publisher before using
another release. The digest checks file integrity. It cannot authenticate
who provided the files.

To share it offline, copy the entire `1.0.0` directory into
`packs/example-seed-network/seed-lab/` in the receiving project. Preserve the
original bytes and use regular files. The folder alone activates nothing.
In `workflow.activities.cleaning-check`, the `pack` selection names the exact
publisher, ID, version, activity and SHA-256 digest of `pack.yaml`. The project
supplies the connection, response checks, timer, exits and who follows up.
The manifest's `needs[].report` fixes the requested report type. Coordinator
compares the response with the four selectors in the saved request. Check the
local interpretation of both test results against the release examples for
each provider, including missing results and the provider's failure codes.
The release carries no credentials. The [two-laboratory example](../lab-handover/README.md)
uses different connections and waiting times with the same release.

Install an update beside the old version, change only the intended selection,
and check every route and mapped field before replacing the active package.
A retained version must still have a complete, internally consistent inventory.
It cannot supply a missing file for the selected version. Already admitted
work uses its saved definition and still needs the original service binding.

## What the source must provide

The example assumes one authoritative, immutable report per application revision,
report kind and, once assigned, lot. A correction requires a new application revision.
The lot officer's report supplies separate `assignment` and `visit` references.
The recorded laboratory response must independently identify both. Neither
reference goes in the query. A report for an earlier visit cannot establish a
result even when the assignment and lot are unchanged. Pending and refused
responses may omit these references, but any supplied reference must agree. The decision identifies
the exact review. A protected GET to `seed/reports`
must return the selectors from the request, a state and the permitted findings.
The service authenticates officers, enforces their roles and separation, and records
the visit, tests and decision. The role names in the diagram describe those duties.
The `separateOfficer` assertion comes from that service, never the starter.

The first response to each `external.get/v1` call can settle the report check.
If it is pending, the `report` completion repeats the request at most once an
hour. In `certified`, only the inspection requires a second read.
The pure interpreter checks the returned selectors
against the saved request, including the lot and review where applicable. A mismatch
or an incomplete recorded report cannot advance the procedure. After three days
waiting for one report, the certification office takes over follow-up and the run
ends as `report-outstanding`. Work in the source system may continue.
The overall run deadline is 30 days.

The loopback runtime illustrates the URL, path, allowed query names and response
schema. Before a live integration, bind a protected HTTPS service with authorization
for these reads and keep identifiers out of access logs. The offline fixtures cannot
establish that a service has enforced its human decision policy.
