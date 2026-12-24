# Find work that can follow a district event

This directory contains a sample service installation. There is no procedure,
diagram or case to copy. Use a build of `coordinatorctl` that includes the
experimental `author` command and install `jq`. Run these commands in a fresh
writable copy of this directory. Use synthetic values throughout.

```sh
coordinatorctl author .
coordinatorctl author . --start district.registered
coordinatorctl author . --start district.submitted
coordinatorctl author . --start district.submitted --after district.selection=selected
coordinatorctl author . --start district.submitted --after district.selection=incomplete
```

A pupil may have several applications. Registering the pupil leaves **Find the
selected journey** waiting for an application reference. Submitting an application
supplies that reference. A selected journey supplies the route, stop and plan
revision needed to **Check whether the stop is served**. An incomplete selection supplies none of
those details.

Use `coordinatorctl --format json author .` for the identifiers, required
roles, missing inputs and possible exits. The service declares which exit
supplies each result. The command inspects one proposed path in memory.
It does not save choices, make a request, run a poll or verify live access.

## Preview a working copy

Run `coordinatorctl --format json author . --draft` to inspect an empty
or previously saved draft. To try a change in a copy of the installation,
write this temporary request to `choices.json` in that copy.

```json
{
  "start": "district.submitted",
  "limitSeconds": 432000,
  "deadlineFollowUp": {"office":"transport","work":"Check the outstanding journey."},
  "placements": [
    {"id":"work-1","offer":"district.selection","from":"start","exit":"next"},
    {"id":"work-2","offer":"district.assessment","from":"work-1","exit":"selected","waitSeconds":86400}
  ],
  "endings": [
    {"id":"end-1","from":"work-1","exit":"incomplete","label":"Incomplete selection","followUp":{"office":"transport","work":"Ask the family to complete their selection."}},
    {"id":"end-2","from":"work-2","exit":"served","label":"Seat review","followUp":{"office":"placements","work":"Review available seats."}},
    {"id":"end-3","from":"work-2","exit":"conditional","label":"Access review","followUp":{"office":"accessibility","work":"Check access before seat review."}},
    {"id":"end-4","from":"work-2","exit":"unserved","label":"Change stop","followUp":{"office":"transport","work":"Arrange a different journey."}},
    {"id":"end-5","from":"work-2","exit":"withheld","label":"Check publication","followUp":{"office":"transport","work":"Check publication with the source."}},
    {"id":"end-6","from":"work-2","exit":"pending-at-limit","label":"Still pending","followUp":{"office":"transport","work":"Check the outstanding report."}}
  ]
}
```

Preview the plan. Inspect `points` for
required information on each branch and `files` for the proposed contents
of `draft/workflow.yaml` and `draft/procedure.bpmn`.

```sh
coordinatorctl --format json author . --plan > plan.json
jq '.points, .suppliers, .files' plan.json
```

Only the diagram records the routes. The bindings identify the
installed choices and which earlier activity supplies each input. Reopening
reads the two saved files without the temporary request.

The five-day procedure deadline is in the workflow. The one-day report wait
is an interrupting boundary timer on a wait subprocess in the diagram. Each
report placement has its own timer. Leave either time unset while drafting, or give
a whole number of seconds up to 365 days. Report waits must allow at least
one provider interval, six hours here. Only a timed report can have work
connected to `pending-at-limit`. A pending observation by itself supplies
no finding. A draft neither runs a clock nor establishes what a live read
would return.

Each ending closes one open result. Leave out an ending to keep that result
open. Leave out its `followUp` for a finish with no office work. The
deadline has a separate assignment. The plan warns when `pending-at-limit`
shares an ending with a given answer, because silence would then look like that
answer. It also warns when `pending-at-limit` leads to an ending without an
office. You can keep either choice. Changing the office on `end-3` to
`regional-access` changes the workflow and the prediction you need below.
The diagram keeps the same routes. Saving a draft creates no task or notice.

Review the required inputs and the request separately. The district read
selects the application reference. On **Selected**, the authority read
takes only the route, stop and plan revision from that particular journey.
A missing prerequisite leaves the call without an input mapping. Inspect
`activities[].request` for each relative path and query, and the generated
`input` fields for the references bound at each use. Neither view verifies
the deployed recipient, access or a real response.

## Check all six endings

Keep the original choices above. Save the two proposed files byte for byte
and reopen them. Creating the directory first protects an existing draft.

```sh
mkdir draft &&
  jq -ej '.files["workflow.yaml"]' plan.json > draft/workflow.yaml &&
  jq -ej '.files["procedure.bpmn"]' plan.json > draft/procedure.bpmn
coordinatorctl --format json author . --draft | jq '.choices, .exampleFields'
```

Predict a conditional report in `example.json` beside `dependencies.yaml`.
Each example needs an `events` map. Under the selected start ID, give the
raw value at each JSON pointer. The draft report’s `exampleFields.event`
maps each predicted input name to its pointer. In `start`, predict what
the procedure will receive after mapping the event.
Use the placement IDs in visit order. Supply `output` only on the exit
shown in `exampleFields`. Predict the next query separately so a wrong
mapping fails the example.
Use nonblank strings of at most 256 UTF-8 bytes without control characters.
Start and output maps allow up to 64 fields each. Query and echo maps allow
up to 16 each, with a maximum of 15 for a direct read in rehearsal.
The installed contract can be stricter, here 64 characters for `application`.

```json
{
  "id":"conditional",
  "events":{"district.submitted":{"/subject/recordReference":"application-21"}},
  "start":{"application":"application-21"},
  "reads":[
    {"id":"work-1","query":{"application":"application-21"},"result":"selected",
     "output":{"route":"R11","stop":"S7","planRevision":"2"}},
    {"id":"work-2","query":{"route":"R11","stop":"S7","planRevision":"2"},
     "result":"conditional","pending":1}
  ],
  "ending":"end-3","office":"accessibility"
}
```

```sh
coordinatorctl author . --example
```

The district must echo `application` in its response body. Every authority
response, including a pending observation, must echo `route`, `stop` and
`planRevision`. The example uses the query as the default `echo`. To test a
mismatch, supply an explicit `echo` object with a different revision on
`work-2`. Restore the original before continuing.

Here `pending: 1` means the first read returns pending and the second
returns the finding six hours later. Omit `pending` for an immediate
finding. For `pending-at-limit`, omit it too. That example checks five
pending responses at hours 0, 6, 12, 18 and 24. A finding on the last
read still counts. For `pending-at-limit`, count whole polling intervals
until the first check at or after the report limit. For example, a 25-hour
wait needs a check at hour 30. Including earlier waits on the route, that
check must fall strictly before the overall procedure deadline.

Each wait allows up to 128 responses in a fixture.
A longer wait can be saved as a draft. Review the service interval and
the required deadline before changing either one.

Reuse the same synthetic journey for the other report results. An incomplete
selection ends before the authority read. Review the predictions in
`examples.json` before asking for a checked project.

```sh
jq '
  def report($result; $ending; $office):
    .id = $result | .reads[1].result = $result | del(.reads[1].pending)
    | .ending = $ending | .office = $office;
  {project:{id:"journey-check",label:"Check the journey"}, examples:[
    {id:"missing",events:.events,start:.start,
     reads:[{id:"work-1",query:{application:"application-21"},result:"incomplete"}],
     ending:"end-1",office:"transport"},
    report("served"; "end-2"; "placements"),
    .,
    report("unserved"; "end-4"; "transport"),
    report("withheld"; "end-5"; "transport"),
    report("pending-at-limit"; "end-6"; "transport")
  ]}' example.json > examples.json
jq . examples.json
```

Use 1 to 64 distinct examples covering every ending. Omit `office` for an
ending without follow-up. To keep predictions while editing, include the
`examples` array in `choices.json` before planning and saving. They live
in `draft/workflow.yaml` even with routes open. A saved prediction records
no pass. Include it unchanged in `examples.json` or review and save its
replacement in the draft first.

```sh
coordinatorctl --format json author . --promote > checked.json
jq '.examples, (.files | keys)' checked.json
```

Expect six passing examples and nine files. The command returns the files
without writing them. Save just these files in a new directory, then use
the ordinary project checks independently of the draft.

```sh
(
  set -eu
  mkdir checked
  mkdir checked/fixtures
  for file in workflow.yaml procedure.bpmn functions.rhai \
    fixtures/missing.yaml fixtures/served.yaml fixtures/conditional.yaml \
    fixtures/unserved.yaml fixtures/withheld.yaml fixtures/pending-at-limit.yaml
  do
    jq -ej --arg file "$file" '.files[$file]' checked.json > "checked/$file"
  done
  coordinatorctl check checked --explain --deny-warnings
  coordinatorctl test checked
)
```

Compare the fixtures under `checked/fixtures/`. The district's direct
read uses `replies.work-1`. For the authority, the first entry under
`waits.wait-work-2.responses` is the first GET. In `served.yaml`, that
one read settles the wait. In `conditional.yaml`, there are two reads.
Omit `replies.work-2` in both. Use it only if the authority read fails
before any observation, in which case omit the wait.

The standalone checks run the generated source and synthetic fixtures.
When you keep the installed services with the checked project, `check`,
`test` and `package` also verify that the pinned services and local
choices reproduce the checked files and cover the findings. An unfinished
draft has its own checks. It cannot replace a checked version.
Review live connections, recipients and permissions separately.

## Revise a checked procedure

Keep the reviewed installation beside a checked procedure to edit it again.
Use the new `checked/` directory you just created. The following commands
copy the local service and ask for a preview without writing a draft.

```sh
cp dependencies.yaml checked/
cp -R packs checked/
coordinatorctl --format json author checked --draft | jq '.checkedBase, .choices'
```

Look for version `1`, its six example identifiers and the original choices.
Coordinator reads the routes and timers from `procedure.bpmn`, the selected
services and assignments from `workflow.yaml`, and the predictions from
the fixtures. With the pinned installation present, the command must
reproduce the workflow, functions and fixtures byte for byte.

You can install a second verified release under a separate alias for
comparison. The checked procedure pins the selected start, the releases
and choices for each use and the work lists it assigns. Installing an
unused release leaves the checked revision alone. A saved draft records
the whole installation. Finish the draft before changing the installation
or keep a copy with its original `dependencies.yaml` and `packs/`.

A modelling tool can change XML formatting, make supported BPMN defaults
explicit or move shapes and connector points. Coordinator checks the
returned diagram and runs the examples against it. Reopening preserves
those drawing changes. Editing a wait or ending name can keep the same
drawing. If an edit replaces the exchanged drawing, the draft report
includes `layoutRedrawn: true`. Keep a copy of the checked diagram and
compare it with the proposed diagram before saving a new checked version.

To try a shorter wait or rename an activity, edit a copy of
`draft/procedure.bpmn`. Change the duration or the service task's name.
Use a distinct name on one line. Keep the task and message IDs, connections
and conditions intact. Save the result as `draft/procedure.bpmn`.

Reopen with `author --draft`. The report shows the new wait and any name
you chose in `choices.placements`. Keep the placement's `label` when
editing `choices.json`. Omit it to use the service's name again.
Saved predictions stay as written. Use `--example` to try them. Correct
each affected prediction before `--promote`. A local caption stays with
its message when you edit the drawing. A new copy gets fresh IDs.

If the checked sources no longer agree or the examples fail, keep both
copies and compare them with the last reviewed project. After saving a
draft, even a formatting change to the checked diagram makes that draft
stale. A diagnostic at `/draft/base` means the checked version and the
draft no longer match. Reopen a copy with the original checked files.
For `/draft/dependencies`, restore the matching installation in the copy.
Compare the two versions before carrying changes across. A checked
project can still run without the authoring tools.

To try a change, save the proposed pair under `checked/draft/`. Run the
planning and example commands from `checked/` using the returned choices
as your starting point. Keep the project identifier and each existing
example identifier. Review the predictions again after changing any route
or assignment. The draft, including all examples, must fit within 1 MiB
per file. The ordinary project checks and package command use version
`1` while you edit. A successful `--promote` preview supplies version
`2`. Save those files together in a fresh directory and check that version
before handing it to an operator.

If a save is interrupted, leave the original directory intact. The checker
refuses an unfinished promotion. A working-copy interruption leaves the
previous checked version available. Use the editor's recovery instructions
to compare the affected files in a separate directory.

## Share the two reads with another office

To try the receiving office's work in Studio, open a writable copy of
[the shared journey installation](../shared-journey/README.md). It includes
the two releases and no procedure. You can place the pair twice, change
the second wait and reopen the saved draft.

Use the command line for this offline exchange. The browser has no export
action. Start in the original starter copy after adding the installation to
`checked/` above. Export requires a checked project with no pending draft.
Select connected steps with one entry from a single installed service.

```sh
printf '%s\n' '{"publisher":"valley","id":"journey","version":"1.0.0","placements":["work-1","work-2"]}' > checked/export.json
coordinatorctl --format json author checked --export-activity > activity.json
jq '.pin, .files' activity.json
```

Review all four files before sharing. In particular, check that every query,
echo and output in `examples.yaml` uses synthetic values. Share only the four
files byte for byte and the activity pin. The receiving office must verify
the publisher independently. No office duties, trust, approvals or grants
transfer with the activity.
Local task names and message captions stay with the sending office.
Each receiving office starts with the service's names and can choose its own.

Simulate the receiving office in a new directory. Install both releases
before creating its draft. Here `pair` names the activity and `north` names
the exact service release listed in `examples.yaml`. Keep the service pin
unchanged when renaming the alias. A different digest will fail.

```sh
(
  set -eu
  mkdir receiver
  mkdir receiver/packs receiver/packs/pair
  cp -R packs/district receiver/packs/north
  sed 's/^  district:$/  north:/' dependencies.yaml > receiver/dependencies.yaml
  jq -er '"  pair: " + (.pin | tojson)' activity.json >> receiver/dependencies.yaml
  for file in pack.yaml workflow.yaml procedure.bpmn examples.yaml
  do
    jq -ej --arg file "$file" '.files[$file]' activity.json > "receiver/packs/pair/$file"
  done
)
```

Save just the start. **Application submitted** supplies the required
application reference at its open `next` result.

```sh
printf '%s\n' '{"start":"north.submitted","placements":[]}' > receiver/choices.json
coordinatorctl --format json author receiver --plan > start.json
mkdir receiver/draft &&
  jq -ej '.files["workflow.yaml"]' start.json > receiver/draft/workflow.yaml &&
  jq -ej '.files["procedure.bpmn"]' start.json > receiver/draft/procedure.bpmn
```

Preview the copy on that result. Check the sources and the one-day wait.

```sh
printf '%s\n' '{"activity":"pair","service":"north","from":"start","exit":"next"}' > receiver/place.json
coordinatorctl --format json author receiver --place-activity > placed.json
jq '.choices, .suppliers, .files' placed.json
```

The preview leaves the saved start unchanged. To keep the copy, save both
files from `placed.json` together under `receiver/draft/` as above. Reopen
with `coordinatorctl --format json author receiver --draft`. Each use has
its own steps, input mappings and editable wait. If you place the pair
again on `work-2`’s `conditional` result, `work-4` reads the journey from
`work-3`. Each step retains its source alias and step in `copiedFrom`.

Choose local endings, follow-up duties and a deadline. The publisher’s
examples are for review only. Write and check your own predictions for
every ending before promotion.

## Change the starting event

In a copy, change the start in `choices.json` to `district.received`.
Preview and save the revised draft. **Application received** supplies
the same application reference as **Application submitted**, but the district
sends it in a different field. Inspect `exampleFields.event` again.

For each example, keep the original sample for comparison and add the new
event under its own ID. For application 21 the `events` map becomes

```json
{
  "district.submitted": {"/subject/recordReference":"application-21"},
  "district.received": {"/data/newApplication":"application-21"}
}
```

Only the sample for the selected start can support the prediction.
Keep `start` and the query unchanged and rerun the examples. To see a
mismatch, change only the received event's value to `application-22`.
Check the district's mapping before revising any prediction.

## Choose between readings

Try the selection twice on the **Selected** branch. Connect the assessment
after the second selection. The `suppliers` rows name both readings and
the assessment has no request mapping until you choose one. For example,
add `"sources":[{"role":"journey-selection","from":"work-1"}]` to that
placement to use the first reading for all three parameters. A second
independent assessment can use the other reading. A fresh lookup invalidates
evidence derived from the previous observation. An incomplete selection
leaves the journey unavailable.

A change of start can make a source unavailable. Reopening keeps your
choice and omits the request until you repair it. No sibling branch
can supply the information.

This experimental profile accepts one start, up to 64 activities and up
to 64 endings in a tree. With a large inventory, `maxPoints` limits the
combined start and activity results the planner can display. A draft
can have open results and missing inputs.
A draft cannot be packaged or activated.
An altered file the planner cannot reproduce blocks replacement. After a
changed `dependencies.yaml`, `--draft` works the draft out again from your
choices and warns until you save it. No case can be tried and no version saved
before that. Review a new installation separately before changing pins.

## Rehearse an event and a direct read

Try this in a separate, empty copy of the installation. Choose **Application
submitted**, then **Find the selected journey**. Set a one-day procedure
limit. On **Selected**, add **Selection recorded** with no follow-up.
On **Incomplete**, add **Check selection** and hand it to **Transport**.
Preview, save and reopen. This order gives the read the ID `work-1` and the
endings `end-1` and `end-2`. Confirm them with `coordinatorctl --format json
author . --draft`.

For the same draft from the command line, use this temporary `choices.json`
in the empty copy.

```json
{
  "start": "district.submitted",
  "limitSeconds": 86400,
  "placements": [
    {"id":"work-1","offer":"district.selection","from":"start","exit":"next"}
  ],
  "endings": [
    {"id":"end-1","from":"work-1","exit":"selected","label":"Selection recorded"},
    {"id":"end-2","from":"work-1","exit":"incomplete","label":"Check selection","followUp":{"office":"transport","work":"Check with the family."}}
  ]
}
```

With `jq` installed, review the plan and save its two files byte for byte.
Creating the directory first protects any existing draft.

```sh
coordinatorctl --format json author . --plan > plan.json
jq '.choices, .suppliers, .files' plan.json
```

```sh
mkdir draft &&
  jq -ej '.files["workflow.yaml"]' plan.json > draft/workflow.yaml &&
  jq -ej '.files["procedure.bpmn"]' plan.json > draft/procedure.bpmn
```

Predict the result before trying it. Save this synthetic `fixture.yaml`
next to `dependencies.yaml`. Keep only the two procedure files in `draft/`.

```yaml
apiVersion: id.registrystack.org/formats/coordinator/fixture/v1
kind: CoordinatorFixture
id: try-selection
admittedAt: "2026-10-14T00:00:00Z"
source:
  trigger: start
  event:
    id: 00000000-0000-4000-8000-000000000027
    type: application-submitted-v1
    source: urn:example:district:test
    time: "2026-10-14T00:00:00Z"
    dataschema: urn:example:district:application-submitted:v1
    subject: {recordReference: application-27, recordRevision: 3}
    data: {}
    causation: {root: 00000000-0000-4000-8000-000000000027, hop: 0}
replies:
  work-1:
    - type: success
      value:
        status: 200
        body: {state: selected, application: application-27, journey: {route: R9, stop: S2, planRevision: "7"}}
expect:
  input: {application: application-27}
  reads:
    - step: work-1
      connection: district
      input: {path: applications/selection, query: {application: application-27}}
  path: [work-1, result-work-1, end-1]
  state: completed
  outcome: {type: named, value: end-1}
  followUpAbsent: true
```

Run `coordinatorctl author . --rehearse`. A pass means the prediction matched.
Change only the reply body to `{state: incomplete, application: application-27}` and run it again. The
old prediction must fail. Now predict `end-2` in both the path and the
outcome and replace `followUpAbsent: true` with `followUp: transport`.
Run again. Add an unexpected field
to the predicted query to check that the entire read is compared.

The rehearsal reads the saved draft and installed contracts. It ignores
`choices.json` and `plan.json`. It runs the ordinary compiler and fixture
interpreter in memory. It checks the event, mapped input, ordered GETs,
route, state and office. Use `followUpAbsent: true` to assert that no office
has a duty. Never combine it with `followUp`. A rehearsal neither authenticates a sender nor contacts a
provider, assigns real work or creates a package.

Each read uses two steps. Each report wait and each ending adds one.
The compiler allows 64 steps and 2 to 32 results per decision excluding
the timer. Check `rehearsalBlocker` during planning. Before you can try a case, bind all inputs,
connect every result and set the procedure and report limits.

For a service that translates provider codes, see the
[water sample exercise](../water-office/README.md). Include every row
at each use of the activity within the 64 examples. One example can
cover a row at each activity it visits.

## How the installation works

[dependencies.yaml](dependencies.yaml) selects a local release by publisher,
identifier, version and the SHA-256 digest of [pack.yaml](packs/district/pack.yaml).
That manifest pins the exact bytes of [service.yaml](packs/district/service.yaml).
After reviewing a change to a file, run `coordinatorctl project lock .`. It
names each changed file and renews both digests. A matching digest alone cannot
authenticate a publisher.

The project lists eligible offices under `workLists`. A listing grants no
authority and assigns no work. The installed service specifies a fixed
relative path per read and maps up to 16 query parameters to required
string fields of the activity's named input slots. Query names may differ
from field names. Optional fields and whole records cannot enter the query.
The response contract must require a successful status with content and
a body containing the decision. For rehearsal, declare each query name
as a required string on that body and return its original value on every
observation. Only a direct read can expose fields as
inputs to another activity. A report may finish on a later observation,
so its first response cannot supply those fields.

The start's `event` describes the incoming record or proposal envelope.
For **Application submitted**, the district supplies the application reference
once, in `/subject/recordReference`. The event must have an empty `data` object.
Even a second copy of the same reference is refused before the district read.
**Application received** uses a different contract. Its only payload field is
`/data/newApplication`. The producer must confirm that this field identifies
the application and explain what the event subject represents. If the two
references can disagree about the same application, use the subject-only
contract or have the producer verify their agreement before delivery.

Both district events here come from the district's own system. An event from a
Base Registry Engine has a fixed shape. The identifier is in `/data/recordId`
for a record and in `/data/proposalId` for a proposal. Its `subject` holds a
keyed hash of the record, or the path of the proposal, so the planner refuses a
mapping from there. The [reviewed copy starter](../reviewed-copy/README.md)
follows such an event and installs its exported contract.

To project a producer field
such as `reference`, require `data` on the envelope and `reference` on that
object, then select `/data/reference`. Declare required fields directly on the
envelope, subject and causation. Leave those objects open when describing only
some fields. The event carries a source URI, even when the start names a local
source such as `district`. A record or proposal has a positive revision. A root
event has hop zero and no parent. Each later event names its parent. A
statistical release cannot start a run. The planner checks the envelope
structure. In a runnable workflow, use an event fixture to check the producer's
values and the mapping together.

Each start and activity needs a nonblank label of up to 512 UTF-8 bytes.
Roles are scoped to the
installed alias. A start produces a closed record with validation on each
field. Additional constraints on the record as a whole are unsupported.
Two fields with identical JSON types can identify different
things. Report checks describe how often the provider permits a read. A runnable
workflow still needs its own checked bindings, interpretation and routes.
See the [school transport example](../../examples/school-transport/README.md)
to try a synthetic event through an existing procedure.
