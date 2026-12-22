# An empty installation with a question for an office

This installation supplies events, activities, offices and reviewed policy
pins for checking a school journey. Its three YAML files contain no route,
diagram or example. The owner chooses those. All values are synthetic.

| Installed activity | What it does | Results |
| --- | --- | --- |
| Find the selected journey | Reads the journey chosen in the application | `selected`, `incomplete` |
| Check whether the stop is served | Reads a report every six hours, up to a limit the owner sets | `served`, `conditional`, `unserved`, `withheld`, `pending-at-limit` |
| Ask an accessibility office | Asks one office a question | `approved`, `not-suitable`, `closed-without-answer`, `pending-at-limit` |
| Check access arrangements | Reads whether the recommended arrangement is available | `arranged`, `refused` |

The events are Application submitted, Application received and Pupil
registered. The first two supply the application the activities need. A pupil
may have several applications, so Pupil registered supplies none of them.
The prepared offices are Transport, Accessibility, Regional access and
Placements. Accessibility and Regional access can answer the question, each
under its own reviewed policy.

## See what is installed

Use a writable copy of this directory, `jq` and a build of `coordinatorctl`
with the experimental `author` command. Run the commands in the copy.

```sh
coordinatorctl --format json author . --draft > installed.json
jq '.starts[].label, .activities[].label' installed.json
```

## Check the journey first

Start with a procedure that hands each result to an office. The stop check
waits at most 24 hours. Save this as `choices.json`.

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
    {"id":"end-3","from":"work-2","exit":"conditional","label":"Conditions apply","followUp":{"office":"accessibility","work":"Check access before seat review."}},
    {"id":"end-4","from":"work-2","exit":"unserved","label":"Change stop","followUp":{"office":"transport","work":"Arrange a different journey."}},
    {"id":"end-5","from":"work-2","exit":"withheld","label":"Check publication","followUp":{"office":"transport","work":"Check publication with the source."}},
    {"id":"end-6","from":"work-2","exit":"pending-at-limit","label":"Still pending","followUp":{"office":"transport","work":"Check the outstanding report."}}
  ]
}
```

Predict every result before asking for a checked project. `pending` counts
the readings that come back without a finding. Four of them put the finding
on the last reading, at 24 hours.

```sh
jq -n '
  {route:"R11",stop:"S7",planRevision:"2"} as $shown
  | {id:"work-1",query:{application:"application-21"}} as $find
  | def example($id; $reads; $ending; $office):
      {id:$id,events:{"district.submitted":{"/subject/recordReference":"application-21"}},
       start:{application:"application-21"},reads:$reads,ending:$ending,office:$office};
    def stop($result; $more): [$find + {result:"selected",output:($shown + {planDigest:
        "sha256:0000000000000000000000000000000000000000000000000000000000000001"})},
      {id:"work-2",query:$shown,result:$result} + $more];
  {project:{id:"journey-check",label:"Check the journey"}, examples:[
    example("incomplete"; [$find + {result:"incomplete"}]; "end-1"; "transport"),
    example("served"; stop("served"; {}); "end-2"; "placements"),
    example("conditional"; stop("conditional"; {pending:1}); "end-3"; "accessibility"),
    example("unserved"; stop("unserved"; {pending:4}); "end-4"; "transport"),
    example("withheld"; stop("withheld"; {}); "end-5"; "transport"),
    example("pending"; stop("pending-at-limit"; {}); "end-6"; "transport")]}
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

Expect six passing examples. Keep `checked/` as version 1.

## Read the question before using it

```sh
jq '.activities[] | select(.kind == "ask-for-answer") | .question' installed.json
```

`show` lists the fields displayed with the question. `alsoSent` lists the
reference and the subject that the office receives as well, with the source of
each value. `offices` lists the offices that can answer and the exact reviewed
policy each one works under.

An answer is information for later work. The label `Approved` describes the
opinion. It does not approve the application or give anyone access.

When no answer arrives in time, the office's task stays open. The owner names
the office that follows it up. Coordinator does not cancel the question. If the
office's own system cancels or supersedes the request, the question is closed
without an opinion and follows its own result, `closed-without-answer`.

A step shared by several routes can use the opinion only when every route
supplies it. Planning refuses to join a route without it and names the missing
information. An activity placed on a single route without the opinion stays
unfinished until the owner supplies it.

## Ask an office when conditions apply

Reopen version 1 and change only its `conditional` result. The office has 72
hours to answer. Its opinion supplies **Check access arrangements**, and an
available arrangement joins the seat review that `served` already uses.

```sh
coordinatorctl --format json author checked --draft | jq '
  def ending($id; $from; $exit; $label; $office; $work):
    {id:$id,from:$from,exit:$exit,label:$label,followUp:{office:$office,work:$work}};
  {route:"R11",stop:"S7",planRevision:"2"} as $shown
  | {id:"work-3",query:$shown} as $ask
  | ($ask + {result:"approved",output:{arrangement:"boarding-ramp"}}) as $approved
  | {id:"work-4",query:($shown + {arrangement:"boarding-ramp"})} as $arrange
  | .choices
  | .placements += [
      {id:"work-3",offer:"district.opinion",from:"work-2",exit:"conditional",
       office:"accessibility",waitSeconds:259200},
      {id:"work-4",offer:"district.arrangements",from:"work-3",exit:"approved"}]
  | .endings |= map(select(.id != "end-3"))
  | .endings += [
      ending("end-7"; "work-4"; "refused"; "Arrangement unavailable"; "accessibility"; "Find another arrangement."),
      ending("end-8"; "work-3"; "not-suitable"; "Stop not suitable"; "accessibility"; "Agree another stop with the family."),
      ending("end-9"; "work-3"; "closed-without-answer"; "Question closed"; "transport"; "Find out why the question was closed."),
      ending("end-10"; "work-3"; "pending-at-limit"; "No opinion in time"; "accessibility"; "Follow up the open question.")]
  | .joins = [{from:"work-4",exit:"arranged",to:"end-2"}]
  | def answer($id; $reads; $ending; $office):
      .id = $id | .reads[1].result = "conditional" | .reads += $reads
      | .ending = $ending | .office = $office;
  (.examples[] | select(.id == "served")) as $served
  | .examples |= map(if .id == "conditional" then
      answer("conditional"; [$approved, $arrange + {result:"arranged"}]; "end-2"; "placements")
    else . end)
  | .examples += [
      ($served | answer("access-refused"; [$approved, $arrange + {result:"refused"}]; "end-7"; "accessibility")),
      ($served | answer("not-suitable"; [$ask + {result:"not-suitable"}]; "end-8"; "accessibility")),
      ($served | answer("closed"; [$ask + {result:"closed-without-answer"}]; "end-9"; "transport")),
      ($served | answer("no-answer"; [$ask + {result:"pending-at-limit"}]; "end-10"; "accessibility"))]
' > revision.json
cp revision.json checked/choices.json
jq '{project:{id:"journey-check",label:"Check the journey"},examples}' revision.json > checked/examples.json
coordinatorctl --format json author checked --plan > revised-plan.json
save revised-plan.json checked/draft
coordinatorctl --format json author checked --promote > revised.json
save revised.json revised
cp -R dependencies.yaml packs revised/
coordinatorctl check revised --deny-warnings
coordinatorctl test revised
```

Expect ten passing examples in version 2. Version 1 still passes its own
checks. Compare the two directories before replacing one with the other.

```sh
diff -r checked/fixtures revised/fixtures
```

Only `conditional.yaml` changes, and four examples are new. `served` still
reaches the seat review without a question. To see a refused join, remove the
`served` ending from `checked/choices.json`, join that result to `work-4` and
plan again. The report names the opinion that this route lacks.

These checks use synthetic replies. They do not contact an office, run a
clock or confirm that the policy pins exist in a deployed Casework service.
