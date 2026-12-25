# Write your own question for an office

A town gives a free permission for a small event in a public place. This
installation supplies the event that starts a case, one decision for the
permits office, an activity that issues the permit, and two offices that answer
questions. It contains no route, diagram or example. The owner chooses those.
All values are synthetic.

| Office | What it does here | What it may be shown |
| --- | --- | --- |
| Permits office | Decides on the event | The fields that `service.yaml` lists, and the answer of the fire safety office |
| Public places office | Answers questions that the owner writes | Name of the event, place, day |
| Fire safety office | Answers questions that the owner writes | Place, day, and the answer and the public reason of the public places office |

`dependencies.yaml` says which offices take questions and which facts each one
may see. An owner chooses from those facts and cannot add one.

The service that issues the permit is not part of this directory. An operator
has to connect one as `permit-office` before such a procedure can run live. The
[laboratory order starter](../laboratory-order/README.md) says what it must return.

## Look at the offices

Use a writable copy of this directory, `jq` and a build of `coordinatorctl`
with the experimental `author` command. Run the commands in the copy.

```sh
coordinatorctl --format json author . --draft > installed.json
jq '.offices' installed.json
```

## Write a question

The public places office says whether the place is free. If it is, the permits
office decides. Save this as `choices.json`.

```json
{
  "start": "events.submitted",
  "limitSeconds": 2592000,
  "deadlineFollowUp": {"office":"permits","work":"Review the unfinished application."},
  "placements": [
    {"id":"work-1","label":"Check the place","from":"start","exit":"next",
      "ask": {
        "question": "Is the place free on this day?",
        "instructions": "If nobody answers, call the caretaker.",
        "facts": ["event-name","place","day"],
        "answers": [{"id":"free","label":"Yes, it is free"},{"id":"taken","label":"No, it is taken"}]
      },
      "office":"public-places","whenLate":{"type":"keep-waiting"}},
    {"id":"work-2","offer":"events.decision","from":"work-1","exit":"free","office":"permits","waitSeconds":864000}
  ],
  "endings": [
    {"id":"end-1","from":"work-2","exit":"approved","label":"Permitted","meaning":"granted","followUp":{"office":"permits","work":"Tell the applicant."}},
    {"id":"end-2","from":"work-2","exit":"rejected","label":"Not permitted","meaning":"refused","followUp":{"office":"permits","work":"Tell the applicant."}},
    {"id":"end-3","from":"work-1","exit":"taken","label":"Place taken","meaning":"refused","followUp":{"office":"permits","work":"Tell the applicant."}},
    {"id":"end-4","from":"work-1","exit":"could-not-do","label":"Place not checked","meaning":"other","followUp":{"office":"permits","work":"Tell the applicant."}},
    {"id":"end-5","from":"work-1","exit":"closed-without-answer","label":"Question closed","meaning":"closed-without-decision","followUp":{"office":"permits","work":"Tell the applicant."}},
    {"id":"end-7","from":"work-2","exit":"cancelled","label":"Request cancelled","meaning":"closed-without-decision","followUp":{"office":"permits","work":"Tell the applicant."}},
    {"id":"end-8","from":"work-2","exit":"superseded","label":"Newer version","meaning":"closed-without-decision","followUp":{"office":"permits","work":"Tell the applicant."}},
    {"id":"end-9","from":"work-2","exit":"pending-at-limit","label":"No decision in time","meaning":"closed-without-decision","followUp":{"office":"permits","work":"Tell the applicant."}}
  ]
}
```

*Could not do it* is always an answer, and the office must then give a public
reason. It means that nobody checked the place, so it is no refusal.

Do not name a person in the question or the instructions. They are kept with
every version of the procedure.

The question stays open when the public places office is late. A late answer
counts if it arrives before the whole case reaches `limitSeconds`, here 30 days.
The system looks for an answer from time to time. An answer in the last minutes
can be missed. After the limit the case closes, and the permits office gets the
work in `deadlineFollowUp`.

While the question is open, an operator cannot cancel the case. The office can
close its task, and the case then goes on at `closed-without-answer`.

Nobody is told about the delay. To tell an office, first prepare a `reminder`
for that office in `dependencies.yaml`. Then add its ID as `tell` to `whenLate`
and set `reminderAfterSeconds`. The public places office then also reads
"Please answer within 10 days of the date of this request.", with the time that
you set.
To close the case after a time instead, use `"whenLate":{"type":"close-case"}`
with `waitSeconds`, and add an ending and an example for `pending-at-limit`. No
notice is sent then. The office in `followUp` of that ending has the work after
the case closed.

Known limit: `keep-waiting` needs `limitSeconds` for the whole procedure.
`author` refuses it in a procedure with a calendar `limit`. Use `close-case`
there, with its own `limit` or `waitSeconds`.

## Rehearse and save a version

An example says what each office is shown and what it answers.

```sh
jq -n '
  "sha256:0000000000000000000000000000000000000000000000000000000000000001" as $digest
  | {event:"Harbour concert",place:"Harbour square",date:"2027-05-08"} as $data
  | def place($result; $reason):
      {id:"work-1",query:{"event-name":$data.event,place:$data.place,day:$data.date},result:$result}
      + (if $reason then {output:{publicReason:$reason}} else {} end);
    def decision($result): {id:"work-2",query:$data,result:$result};
    def example($id; $reads; $ending):
      {id:$id,start:($data + {application:"application-7",version:"3",contentDigest:$digest}),
       events:{"events.submitted":{"/subject/recordReference":"application-7",
         "/data/version":"3","/data/contentDigest":$digest,"/data/event":$data.event,
         "/data/place":$data.place,"/data/date":$data.date}},
       reads:$reads,ending:$ending,office:"permits"};
  {project:{id:"event-permission",label:"Permission for an event"}, examples:[
    example("permitted"; [place("free"; null), decision("approved")]; "end-1"),
    example("refused"; [place("free"; null), decision("rejected")]; "end-2"),
    example("taken"; [place("taken"; "A market is there.")]; "end-3"),
    example("not-checked"; [place("could-not-do"; "The book is lost.")]; "end-4"),
    example("closed"; [place("closed-without-answer"; null)]; "end-5"),
    example("cancelled"; [place("free"; null), decision("cancelled")]; "end-7"),
    example("replaced"; [place("free"; null), decision("superseded")]; "end-8"),
    example("undecided"; [place("free"; null), decision("pending-at-limit")]; "end-9")]}
' > examples.json
```

The `author` command returns files without writing them. This function saves
them in a new directory and refuses one that exists.

```sh
save() {
  mkdir "$2" && jq -r '.files | keys[]' "$1" | while IFS= read -r file; do
    mkdir -p "$(dirname "$2/$file")" &&
      jq -ej --arg file "$file" '.files[$file]' "$1" > "$2/$file" || return 1
  done
}
coordinatorctl --format json author . --plan > plan.json
save plan.json draft
coordinatorctl --format json author . --promote > checked.json
save checked.json checked
cp -R dependencies.yaml packs checked/
coordinatorctl check checked --deny-warnings
coordinatorctl test checked
```

Expect eight passing examples. The plan and the new version each bring one
warning, `procedure.late.nobody-told`, because no office is told when the public
places office is late.

## Issue the permit after the decision

The activity `events.issue` sends the application to the service that issues
permits. `service.yaml` says that it needs the approval of the permits office:

```yaml
approval: {decision: decision, onDecision: approved}
```

So an owner can place it only where every way has passed `events.decision` with
`approved`. In the procedure above, put it on that exit:

```json
{"id":"work-3","offer":"events.issue","from":"work-2","exit":"approved"}
```

The ending **Permitted** then belongs to the exit `next` of this step, and the
exit `refused` needs an ending too.

An owner can also ask the fire safety office before the decision. The permits
office then reads that question with its answer, for example "Are the exits wide
enough? Yes, they are". It also reads when that office could not do the check.
`resultsOf` in `service.yaml` says so. The answer only informs the office.

## For the person who runs the installation: prepare Casework

The [Casework project](casework/casework.yaml) of this starter has the policies
of the three offices. Replace the queues, teams, issuer and subject with your own.

`event-decision` is the policy of the decision, and `service.yaml` pins its
digest. After a change to this policy, raise its version and read the digest:

```sh
caseworkctl --format json check casework |
  jq '.policyBindings[] | select(.id == "event-decision")'
```

Write the version and the digest in `packs/events/service.yaml`. Then run
`coordinatorctl project lock .`, which renews `pack.yaml` and `dependencies.yaml`.
Do this before an owner starts a draft.

Each of the other two offices has one general policy, whatever its owners ask.
Its display schema knows every fact of the office. After a change to the facts in
`dependencies.yaml`, write the schemas to a new directory:

```sh
coordinatorctl author . --office-policies --output schemas
```

Copy the files to `casework/schemas` and raise the version of the policy that
changed. Then compare the policies with this installation. Each difference names
the policy, the member and what to write:

```sh
coordinatorctl author . --office-policies --casework casework
```

These checks are offline. They do not contact an office or confirm which
policies a running Casework holds.
