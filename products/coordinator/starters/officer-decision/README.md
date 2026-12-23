# An empty installation with a decision for an office

This installation supplies an event, two activities, three offices and two
reviewed policy pins for a permit application. Its three YAML files contain no
route, diagram or example. The owner chooses those. All values are synthetic.

| Installed activity | What it does | Results |
| --- | --- | --- |
| Request a decision on the application | Asks one office to decide on the submitted version | `approved`, `rejected`, `changes-requested`, `cancelled`, `superseded`, `pending-at-limit` |
| Check whether the fee is paid | Reads whether the fee is paid | `paid`, `unpaid` |

Central permits and Coastal permits can decide, each under its own approval
policy. Applications desk only follows up. Coordinator changes no register
and grants no permit. The office named in an ending does that work.

## Read the request before using it

Use a writable copy of this directory, `jq` and a build of `coordinatorctl`
with the experimental `author` command. Run the commands in the copy.

```sh
coordinatorctl --format json author . --draft > installed.json
jq '.activities[] | select(.kind == "ask-for-decision") | .review' installed.json
```

`show` lists the fields displayed with the request. `alsoSent` lists the
reference and the exact version that the office receives as well, with the
source of each value. `offices` lists each office and its policy pin.
`policiesVerified` is `false` because Coordinator has not asked Casework
whether it holds those policies.

A decision differs from a question. A question brings back information. A
decision brings back the status that the approval policy records. A policy can
call its outcomes anything, such as `grant` or `refuse`. The route follows the
recorded status, never that name or the label shown to the owner. A result
that only answers a question stops the run with an error.

## Give each result a destination

Only `approved` leads to more work here. The office has 14 days to decide.
Save this as `choices.json`.

```json
{
  "start": "permits.submitted",
  "limitSeconds": 2592000,
  "deadlineFollowUp": {"office":"intake","work":"Review the unfinished application."},
  "placements": [
    {"id":"work-1","offer":"permits.decision","from":"start","exit":"next","office":"central","waitSeconds":1209600},
    {"id":"work-2","offer":"permits.fee","from":"work-1","exit":"approved"}
  ],
  "endings": [
    {"id":"end-1","from":"work-2","exit":"paid","label":"Ready to issue","followUp":{"office":"central","work":"Issue the permit."}},
    {"id":"end-2","from":"work-2","exit":"unpaid","label":"Fee outstanding","followUp":{"office":"intake","work":"Ask for the fee."}},
    {"id":"end-3","from":"work-1","exit":"rejected","label":"Refused","followUp":{"office":"central","work":"Send the refusal."}},
    {"id":"end-4","from":"work-1","exit":"changes-requested","label":"Corrections requested","followUp":{"office":"intake","work":"Ask for a corrected application."}},
    {"id":"end-5","from":"work-1","exit":"cancelled","label":"Request cancelled","followUp":{"office":"intake","work":"Find out why the request was cancelled."}},
    {"id":"end-6","from":"work-1","exit":"superseded","label":"Newer version submitted","followUp":{"office":"intake","work":"Check the newer version."}},
    {"id":"end-7","from":"work-1","exit":"pending-at-limit","label":"No decision in time","followUp":{"office":"coastal","work":"Follow up the open decision."}}
  ]
}
```

When no decision arrives in time, the office's task stays open. This route can
only end, and the owner names the office that follows it up. A later decision
does not restart the run.

## Rehearse every result

```sh
jq -n '
  "sha256:0000000000000000000000000000000000000000000000000000000000000001" as $digest
  | {activity:"street-market",location:"harbour-square"} as $shown
  | def example($id; $result; $fee; $ending; $office):
      {id:$id,
       start:($shown + {application:"application-21",version:"3",contentDigest:$digest}),
       events:{"permits.submitted":{"/subject/recordReference":"application-21",
         "/data/version":"3","/data/contentDigest":$digest,
         "/data/activity":$shown.activity,"/data/location":$shown.location}},
       reads:([{id:"work-1",query:$shown,result:$result}] + $fee),
       ending:$ending,office:$office};
    def fee($result): [{id:"work-2",query:{application:"application-21"},result:$result}];
  {project:{id:"permit-review",label:"Decide on the application"}, examples:[
    example("approved"; "approved"; fee("paid"); "end-1"; "central"),
    example("unpaid"; "approved"; fee("unpaid"); "end-2"; "intake"),
    example("rejected"; "rejected"; []; "end-3"; "central"),
    example("changes"; "changes-requested"; []; "end-4"; "intake"),
    example("cancelled"; "cancelled"; []; "end-5"; "intake"),
    example("superseded"; "superseded"; []; "end-6"; "intake"),
    example("undecided"; "pending-at-limit"; []; "end-7"; "coastal")]}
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
coordinatorctl package checked --output package
```

Expect seven passing examples and a package. To revise the procedure, run
`author checked --draft`, change its `choices` and `examples`, and promote the
result into another directory.

## Try a procedure that runs out of time

Each wait can fit the overall limit while two waits together do not. This
version asks for a second decision after the first approval. The first office
has 14 days, the second has 20, and the whole procedure has 30.

```sh
mkdir two && cp -R dependencies.yaml packs two/
jq '.placements |= [.[0], (.[0] + {id:"work-3",from:"work-1",exit:"approved",waitSeconds:1728000}), (.[1] + {from:"work-3"})]
  | .joins = ([["rejected","end-3"],["changes-requested","end-4"],["cancelled","end-5"],["superseded","end-6"],["pending-at-limit","end-7"]]
      | map({from:"work-3",exit:.[0],to:.[1]}))' choices.json > two/choices.json
coordinatorctl --format json author two --plan > two/plan.json
save two/plan.json two/draft
jq '.examples[0] | del(.ending)
  | .id = "both-slow" | .office = "intake"
  | .reads = [.reads[0] + {response:{status:"approved",afterSeconds:1036800}},
      .reads[0] + {id:"work-3",result:"procedure-deadline",response:{status:"approved",afterSeconds:1641600}}]' \
  examples.json > two/example.json
coordinatorctl --format json author two --example | jq .case
```

The first office approves after 12 days and the second after 19. Both meet
their own limits, but the procedure ends after 30 days. Applications desk, the
office in `deadlineFollowUp`, takes over.

Give the last decision the result `procedure-deadline`, leave out `ending` and
name the office. Leave out `response` if the office never decides. A decision
recorded exactly at the deadline comes too late. If the times lead elsewhere,
the example fails and names the decision. Such an example does not count as an
example of any decision result or ending.

## Give the office a month instead of a number of days

"One month to decide" is a date, not a number of seconds. The files in
[calendar](calendar) give the office one month and the whole procedure two:
`limit` takes the place of `waitSeconds` and `limitSeconds`. A last day ends at
midnight, so IT first names the time zone of the institution. Drafts keep the
installation they were saved with, so do this before you save one.

```sh
mkdir month && cp -R dependencies.yaml packs calendar/*.json month/
printf 'timezone: Europe/Paris\n' >> month/dependencies.yaml
coordinatorctl --format json author month --plan > month/plan.json
save month/plan.json month/draft
jq '.examples[] | select(.id == "end-of-february")' month/examples.json > month/example.json
coordinatorctl --format json author month --example | jq '.case | .lastDays, .lastDaysNote'
```

This example starts on 31 January 2027, in `startedAt`. February has no 31st,
so the last day to decide is 28 February. The whole procedure ends with
31 March. `lastDays` shows both dates before you save anything. They belong to
this example only: another case starts on another day. Weekends and holidays
count like every other day, and the law can say something else. Do not copy
such a date into a letter.

In `summer-time`, the month ends on 28 March 2027. The clocks change that
night, so the day has 23 hours. The office approves at 23:59, and that is in
time. Add 60 seconds to `afterSeconds` and it is still in time. Add 61 and the
example fails, because the decision then comes after the wait has ended.

```sh
coordinatorctl --format json author month --promote > month/checked.json
save month/checked.json month-checked
cp -R month/dependencies.yaml month/packs month-checked/
coordinatorctl test month-checked
```

Expect eight passing examples.

## Use your own policies

Write one Casework policy per office with `purpose: approval`. Its display
fields must match the names under `show`. List under `decisions` every status
that its outcomes settle with. Copy the policy's compiled digest into
`service.yaml` from `caseworkctl explain`. Then run
`coordinatorctl project lock .` and check that it names only the files you
changed.

These checks use synthetic replies. They do not contact an office, run a
clock or confirm that the policy pins exist in a deployed Casework service.
