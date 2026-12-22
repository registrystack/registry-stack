# Decide what follows a water sample reading

The sampling station sends a sample reference. The testing service returns
the same reference, a `recorded` state and a measurement code. The office
chooses which finding follows each reading. These synthetic choices illustrate
the procedure. They give no guidance on water quality.

| Provider code | Meaning in the installed service | Installed finding | Example local finding |
| --- | --- | --- | --- |
| `A` | `in-range` | `routine` | `repeat` |
| `B` | `borderline` | `repeat` | `routine` |
| `C` | `out-of-range` | `investigate` | `investigate` |

## Try the installed findings

Use a fresh writable copy of this directory, `jq` and a build of
`coordinatorctl` with the experimental `author` command. Run the commands
in the copy. Inspect the code meanings and rows in
[the service](packs/river/sampling.yaml) or in the draft report.

```sh
coordinatorctl --format json author . --draft | jq '.activities[0].classification'
```

Save this procedure as `choices.json`. It reads the sample once and ends
with the next step for staff. It does not order a new test.

```json
{
  "start": "river.collected",
  "limitSeconds": 86400,
  "placements": [
    {"id":"work-1","offer":"river.assess","from":"start","exit":"next"}
  ],
  "endings": [
    {"id":"end-1","from":"work-1","exit":"routine","label":"Record the result"},
    {"id":"end-2","from":"work-1","exit":"repeat","label":"Resample"},
    {"id":"end-3","from":"work-1","exit":"investigate","label":"Start investigation"}
  ]
}
```

Compare the installed rows with the rule on this use of the activity.
An absent rule appears as `null` in this comparison and uses the installed rows.
Review the proposed files before saving them.

```sh
coordinatorctl --format json author . --plan > plan.json
jq '.activities[0].classification.rows, .choices.placements[0].rule, .files' plan.json
```

```sh
mkdir draft &&
  jq -ej '.files["workflow.yaml"]' plan.json > draft/workflow.yaml &&
  jq -ej '.files["procedure.bpmn"]' plan.json > draft/procedure.bpmn
```

Save these three predictions as `examples.json`. Each example needs the
station’s raw sample reference under `events`, keyed by start ID and JSON
pointer. Predict the mapped sample in `start` and the query separately.
Give the raw code under
`observations.reading` and predict the finding in `result`. Coordinator
uses the rule to check the prediction.

```json
{
  "project": {"id":"water-check","label":"Sample follow-up"},
  "examples": [
    {"id":"routine",
     "events":{"river.collected":{"/subject/recordReference":"visit42"}},
     "start":{"sample":"visit42"},"ending":"end-1",
     "reads":[{"id":"work-1","query":{"sample":"visit42"},"result":"routine","observations":{"reading":"A"}}]},
    {"id":"repeat",
     "events":{"river.collected":{"/subject/recordReference":"visit42"}},
     "start":{"sample":"visit42"},"ending":"end-2",
     "reads":[{"id":"work-1","query":{"sample":"visit42"},"result":"repeat","observations":{"reading":"B"}}]},
    {"id":"investigate",
     "events":{"river.collected":{"/subject/recordReference":"visit42"}},
     "start":{"sample":"visit42"},"ending":"end-3",
     "reads":[{"id":"work-1","query":{"sample":"visit42"},"result":"investigate","observations":{"reading":"C"}}]}
  ]
}
```

```sh
coordinatorctl --format json author . --promote > checked.json
jq '.examples, .files["fixtures/routine.yaml"]' checked.json
```

Look for three passing examples. In the routine fixture the provider returns
`A` for `visit42` and the procedure reaches `end-1`. This is a direct read,
so the fixture supplies the response in `replies.work-1`.

## Change the finding for one use

In a second fresh copy, repeat the exercise with this replacement for
the `work-1` object in `placements`. Leave the service files unchanged.

```json
{
  "id":"work-1","offer":"river.assess","from":"start","exit":"next",
  "rule":[
    {"when":{"reading":"in-range"},"finding":"repeat"},
    {"when":{"reading":"borderline"},"finding":"routine"},
    {"when":{"reading":"out-of-range"},"finding":"investigate"}
  ]
}
```

Keep every `when` in the installed order. Change only the findings and
use each declared finding at least once. The diagram stays the same.
The original predictions now fail. Swap `A` and `B` in `examples.json`
and repeat the promotion preview. The routine fixture now needs `B`.

Cover every ending and every row at each use of the activity, even when
several rows lead to the same finding. Only the service result named by
`classification.onResult` uses the table. For a report that can be pending
or withheld, omit observation codes on those replies. The
[journey example](../journey-office/README.md#check-all-six-endings)
shows how to check a report and save a standalone project.

## Compare two installed releases

Suppose the same testing service now reports `LOW`, `MID` and `HIGH`.
Have the installation owner review both releases and install them under
different aliases before you start. This starter includes only `river`.
A change to the selected files or pins of a saved project stops editing.

In Studio choose **Compare releases** on the check you want to change.
Compare each original code and meaning, your current finding and the
proposed default. Choose whether to retain your findings or adopt the
new defaults. Review and save the draft, then check every example again.
If a saved code is unavailable, confirm its replacement against the
provider's specification. Keep your prediction until you understand any
disagreement. A passing example cannot establish permission to read
a live sample.

In the draft report, an entry in `alternatives` identifies an installed
version with the same publisher, pack, check, request and timing. If the
alternative is `creek.assess`, set `provider` to `creek.assess` on this use
and keep `offer` as `river.assess`. This preserves the source of the sample
reference. Each use picks its own version. Omit `provider` to return to
the original. An explicit `rule` keeps your findings, while omitting it
selects the chosen version's defaults.
