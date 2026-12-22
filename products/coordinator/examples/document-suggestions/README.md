# Offer suggestions from an attached document

An intake officer wants to copy a value from a file into a draft. The officer
can type it at any time. Use this procedure when the office also needs to track
a slow job. If the application can show suggestions immediately, it can handle
the whole comparison itself.

## Try it locally

From the repository root, run

```sh
coordinatorctl check products/coordinator/examples/document-suggestions --explain
coordinatorctl test products/coordinator/examples/document-suggestions
```

Start with [ready after recovery](fixtures/ready-after-recovery.yaml). The first
reply is lost. An operator retries the same command, the connector confirms
`job-17` and the first read finds it pending. Five minutes later, staff can
compare the suggestions with the draft. No field has changed.

[The diagram](procedure.bpmn) sets the two-hour wait and its exits.
[The bindings](workflow.yaml) set the five-minute interval, the one-day limit
for the run and the Intake office's duties.

| What the connector confirms | What staff can do |
| --- | --- |
| Ready | Open the comparison in the authorised application. |
| Unreadable, withheld or purged | Enter the details manually. |
| File or draft replaced | Discard the old suggestions. Select the current file if needed. |
| Still pending at the final read | Intake follows up on the same job. Manual entry remains available. |

A failed read cannot establish that a job is pending. An acknowledgement for
another job leaves the command uncertain. The one-day deadline gives Intake
responsibility for outstanding work. It never authorises another upload.

## Connect the application

The example defines a small JSON contract with a connector you control. The
loopback [runtime](runtime.yaml) is for tests. For deployment, configure the
approved HTTPS endpoint and service credentials separately. A job reference
alone grants no access.

1. The application checks the person's access and reserves an opaque reference
   for one subject, draft revision, attachment slot, file version, digest and
   extraction profile. The run receives only `{"jobId":"job-17"}`.
2. The connector accepts `POST jobs` with that object and an `Idempotency-Key`.
   It confirms the same object with HTTP 200. Keep a durable record of the
   original request and processor execution. If the reply is lost, reconcile
   that record before answering a retry. If acceptance is unknown and duplicate
   protection may have expired, hold the job for investigation.
3. On `GET jobs/status?id=job-17`, check the current selection and answer with
   HTTP 200 and, for example, `{"jobId":"job-17","state":"ready"}`. Keep file
   bytes, download links, processor identifiers and suggested values outside
   Coordinator.
4. The authorised application retrieves the suggestions separately. Show the
   proposed and current values. Let the person accept, correct or decline them.
   Recheck access and file identity. Save only confirmed changes using the
   original draft's edit validator. If the draft changed, compare again.
   Never attach the old suggestion to a fresh validator. A register can check
   the version, but it cannot tell where a typed value came from.

Submission and eligibility decisions remain separate. The example includes
synthetic replies. It neither installs a processor nor establishes compatibility
with a particular document service.
