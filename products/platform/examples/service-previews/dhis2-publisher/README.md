# Publish birth statistics to DHIS2

A registry owner approves monthly birth figures in BReg. This example delivers
each final release to an existing DHIS2 installation, corrects earlier periods
when BReg publishes a new final version, and removes values it delivered when a
version is withdrawn or a cell becomes withheld. It sends aggregate figures
only, never individual Records. The data is synthetic.

The statistical definition stays in BReg. The destination mapping stays here.
DHIS2 logic lives only in this example.

- [service.yaml](service.yaml) declares one machine function, `publish-dhis2`.
  A host cron calls it as the `dhis2-publisher` service role. The role holds
  one BReg grant: `read-releases` on the `births` dataset. Session keeps the
  registry credentials. The function receives the DHIS2 address and token as
  the secrets `dhis2-base-url` and `dhis2-token`.
- [The BReg project](project/registry.yaml) defines the birth Records and the
  `births` monthly dataset by district and sex, with minimum-count-and-rounding
  disclosure.
- [mapping.json](functions/publish-dhis2/mapping.json) is the one file the
  owner reviews.
- [The page](web/src/page.ts) lists the release headers for the statistics
  officer, and [the startup journey](dev-journeys.yaml) reads them as the
  officer.

## Review the mapping

`mapping.json` names the following:

| Member | What the owner checks |
| --- | --- |
| `revision` | The mapping revision. Receipts are kept per revision. |
| `source` | The dataset and the pinned `definitionDigest`. Copy the digest from a reviewed release header. The committed all-zero digest refuses every release until you do. |
| `recipient` | The DHIS2 origin (https only), the pinned DHIS2 version, the data set, and the attribute option combination. |
| `disclosure` | The disclosure rule that each release must state. |
| `grain` | The dimension that maps to the organisation unit and its level in the hierarchy (root is 1). |
| `orgUnits`, `tables` | District code to organisation unit. Release table and measure to aggregate data element, with each remaining dimension tuple mapped to a category option combination. |
| `removal` | Only the publisher's own values are deleted, and only while they are unchanged in DHIS2. |
| `limits` | The most values one period can deliver in one import, up to 250. |

The function refuses a mapping that maps two keys to one identifier. It also
refuses one that sends both a table and a coarser table (or two different
tables) of the same measure to one data element, such as a total beside the
detail it adds up. Every mapped table must include the organisation-unit
dimension, because DHIS2 adds districts into their parent.

## Run it

Install and start the preview as the [preview instructions](../README.md)
describe. Create `fixture/dhis2-base-url` and `fixture/dhis2-token` beside
`dev.yaml`, owner-only (mode 600), and never commit them. Then call the
function the way a host cron does:

```sh
rstack function call publish-dhis2 --as dhis2-publisher
```

Each call is one bounded run. The run:

1. Holds a lease in the service store, so overlapping runs answer `409`.
2. Checks the DHIS2 version, the account's data read and write access, and
   the level of each mapped organisation unit. It confirms each
   organisation unit and data element belongs to the data set, and that the
   effective category combination holds each mapped combination. Each mapped
   data element must store zero, sum values, and hold integers.
3. Pins the mapped `definitionDigest` on header and version reads, even after a
   definition change. Rechecks each previously delivered version. A
   confirmed withdrawal (`410 statistical-dataset.version-withdrawn`)
   removes the values it owns.
4. Reads up to four pages of release headers, newest period first and
   including withdrawals, and sends to DHIS2 for up to 12 periods. A period
   that only reports, such as one that needs the owner, does not count. It
   saves its position in the store, so the next run resumes there. A full
   pass starts again from the first page, and so does a run whose saved
   position BReg no longer accepts, as once it expires or the package changes.
5. Before sending, it reads the period's newest final version that BReg has
   not withdrawn. A period's versions can span two pages, so a final that a
   newer one supersedes is reported as `superseded` and not sent. The next
   pass delivers the newer one. It then reads the pinned final version and
   verifies its source, definition, period, version, status, package and
   disclosure against the header and the mapping. It confirms the content by
   the SHA-256 of the document's canonical JSON (RFC 8785), which is how the
   header's `contentDigest` names it.
6. Maps the cells. Missing, suppressed and not-applicable cells are never sent
   as zero, and a withheld cell is never rebuilt from totals. Unmapped keys,
   colliding keys, unknowns that hold records, and missing cells refuse the
   period.
7. Dry-runs a synchronous `POST /api/dataValueSets` with
   `importStrategy=CREATE_AND_UPDATE`, then sends it for real. Withheld cells
   it owns are removed with a targeted `importStrategy=DELETE` import of
   exactly those keys. A conflict or an ignored value is a failure, even on
   HTTP 200. An import that fails or whose answer is lost stops the period
   before the next import is sent.
8. Reads the period back from DHIS2, and confirms soft deletion with
   `includeDeleted`, before recording success. After a lost answer, a
   period that DHIS2 does not yet hold as intended reports
   `import-outcome-unknown`, and the next run finishes it.

The answer and the logs name periods, versions and fixed codes, never values.
`200` with `complete` or `more` is a finished run. `422` with `attention`
means a period, or the whole run, needs the owner. The `code` says why, for
example `ownership-uncertain`, `import-refused` (with DHIS2 error codes),
`definition-drift` or `release-state-uncertain`. After processing the pinned
releases, the function reports `definition-drift` if BReg marks the pinned
definition inactive or another one active. BReg lists up to 100 definitions
with stored releases, so a change can go unseen if neither appears.

## Wake the same function on a signed release event

After `npm ci`, run `node configure.mjs signed ../births-signed` to prepare
a separate copy for review. Install the same client archive there. Use this
configuration for the publisher **and** its regular cron. Keep one store,
one identity and one set of receipts. The default preview stays machine-only.

The copy subscribes to publication and withdrawal on `births`. Bind BReg's
[`births-observer` destination](https://docs.registrystack.org/configure/breg-statistics/#notify-a-subscriber-when-a-release-changes)
to the service's HTTPS origin and `/api/webhooks/functions/publish-dhis2`.
Give BReg's signing reference and Session's `webhook-births-notice` file the
same dedicated 32 to 64 raw key bytes. The function never sees that key.
For a preview, Session reads `fixture/births-notice` (mode 600). BReg's
default development receiver only collects events. To test delivery, bind
`externalBreg.hooks.births-observer` in `dev.yaml` to a loopback relay
using `keyRef: secret:file/births-notice`. Forward the signed headers
and unchanged body to the preview's webhook path.

Session verifies Standard Webhooks before calling the function. Every
admitted copy starts a fresh scan. No event field directs a change. The
function answers 204 only for a complete scan. BReg waits at most five
seconds, so only small changes typically finish on the first attempt.
Busy or incomplete runs answer 503. One period needing the owner makes
every scan that encounters it answer 503 until resolved. Keep the scan
within four pages. A retry or the next event can finish the work. Cron
retains its own cursor and catches up even after missed events.

## Send an approved exact batch

Run `node configure.mjs exact ../births-restricted` after installation.
Install the same client archive in the copy. This creates a separate
service and store. Its only machine role, `dhis2-exact`, holds only
`read-exact`. It has no webhook. Keep the release service unchanged.
Review the copy's `project/registry.yaml` with the registry owner. BReg
computes under `statistics-officer`, the publisher's visibility. The
response names the consumer. It cannot prove which visibility profile
the operator activated. Review that binding on every deployment.

In the copy's `functions/publish-dhis2/`, review both files before running:

- `mapping.json` pins the definition and a separate restricted recipient,
  data set and data element. Use a dedicated account. Provide
  `exact-base-url` and `exact-token` as owner-only secrets in `fixture/`.
- `approval.json` requires the data-sharing agreement ID, the approving
  authority's ID and `smallCells: owner-approved`. This authorises counts
  of one. Use one ended month and batch 1. BReg uses the registry's own
  date for `evaluatedAt` (YYYY-MM-DD) here. This example assumes UTC and
  a dataset independent of the evaluation date. It refuses delivery if
  the date differs from today in UTC. Set `retainUntil` to an exclusive
  UTC date within 365 days. Set a reminder. The function gives no warning
  and refuses the last five minutes.

Run `rstack function call publish-dhis2 --as dhis2-exact` in that service.
Retry the same batch only for the same computation. A reread can change.
For a correction, review again and increment the batch by one. Keep the
mapping, agreement, approver, scope and retention deadline fixed. After
a DHIS2 patch upgrade, update only `recipient.version` in the mapping.
To revoke, set `action` to `revoke` on the current batch and call again.
This stops delivery, removes only unchanged owned values and forgets the
counts and digests. A revocation marker blocks replay. Resolve any conflict
before expiry. Store expiry alone cannot remove DHIS2 values. Include
analytics, audit, exports and backups in the owner's retention agreement.

## Recovery rules

- Receipts are keyed by dataset, DHIS2 origin, data set, mapping revision and
  period. They hold each value under its five-part target key: data element,
  period, organisation unit, category option combination and attribute option
  combination. A receipt is written as pending before a send, so a run that
  stopped after DHIS2 accepted values can recognise them as its own. When a
  correction or withdrawal replaces a pending action that was never
  confirmed, the receipt keeps the values that action stored until a DHIS2
  read shows them removed or replaced.
- A value is the publisher's to change only while DHIS2 holds it as the
  token's account stored it and as a receipt records it. A value someone
  entered or changed stops that period. The publisher reads again before
  each write, including between an update and a removal. DHIS2 cannot make
  this check atomic with an aggregate import. Reserve these keys for one
  writer. A simultaneous edit after the last check could be overwritten.
- A corrected final replaces owned values. A version older than the one
  delivered is never sent, so a withdrawal does not restore an earlier final.
- Nothing is deleted because a value is absent, BReg answers 404, the
  definition changed, or BReg could not be read.
- Changing `revision` leaves the earlier receipts behind. Values the old
  revision delivered then stop as `ownership-uncertain` until the owner
  removes or reassigns them in DHIS2.
- DHIS2 keeps soft-deleted values and its audit. Removed values stay in DHIS2
  analytics until the next analytics table update, and in any export or copy
  taken before. Run analytics after a correction or withdrawal, and tell
  holders of retained copies.

The service store is used for durable progress, rather than a declared
PostgreSQL connection, for three reasons. Its conditional writes serialise
runs with a lease that expires after a crash. A period's receipt is one
64 KiB entry. During a correction it holds up to three maps of 250 values,
at most 57,000 bytes, which is why a period delivers at most 250 values. A
receipt that would still outgrow its entry stops that period as
`receipt-too-large`, and the other periods carry on. It needs no migrations
or database driver in the function.

## Deploy

On the reference function host, the egress proxy is the only route out. A
public DHIS2 over HTTPS needs nothing more. For a DHIS2 on a private address,
set `REGISTRY_FUNCTIONS_PRIVATE_DESTINATION` to its name, address and port, as
the [reference host egress rules](../../../../../deploy/examples/business-registration/README.md#http-and-https-egress)
describe. Give the DHIS2 account write access to the data set and nothing
else. `outbound` in `service.yaml` documents the host, but nothing enforces it.

## Tests

After `npm ci`, run `node --test functions/publish-dhis2/*.test.mjs`. The
tests use a DHIS2 double and a BReg double. `publish-host.test.mjs` builds the
function with the client package's preview build and runs it through a call
pass, so it reads releases with `ctx.asService` as `rstack dev` does.
The signed test uses the client verifier to stand in for Session.

With the same installation, Node 24 and Docker, run the real target check
on a trusted workstation or isolated runner:

```sh
node --test live/publish.mjs
```

It starts digest-pinned DHIS2 2.42.7.1 on a random loopback port and a
private PostGIS 18 database. It creates a synthetic hierarchy, two data sets,
separate publishers and a clerk. The built function uses the test call pass,
in-memory store and BReg double. A local observer interrupts an import response and
the following read to test recovery. It also changes access after a dry
run and lets the clerk edit a cell during a correction. The clerk checks
the results independently. The test removes its containers and database
on exit. It needs no deployment secrets.
