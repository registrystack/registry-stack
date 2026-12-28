// SPDX-License-Identifier: Apache-2.0
//! Offline v2 control replay. Verified stimuli are invented read replies.
//! Set FLOW_CONTROL_REPLAY_DIR to an empty private directory for the separate
//! Python model in products/flow/integration/test_control_replay.py.
use registry_flow_core::{load, Execution, Intent, Occurrence, Plan, Stimulus};
use registry_platform_canonical_json::canonicalize_json;
use registry_platform_config::sha256_uri;
use serde_json::{json, Value};
use std::fs::{self, File};
use std::path::{Path, PathBuf};

const SOURCE: &str = "../../products/flow/integration/replay/controls";
const DUE: i64 = 86_400_004;

#[derive(Clone, Copy)]
enum Input {
    Wake,
    Stop,
    Answer(&'static str, &'static str),
}

fn schedule(stop: bool) -> Vec<(i64, Input)> {
    use Input::*;
    let mut ticks = vec![
        (0, Wake),
        (1, Answer("survey[A]/reassess[1]/first/left", "revisit")),
        (2, Answer("survey[B]/reassess[1]/second/right", "clear")),
        (3, Answer("survey[A]/reassess[1]/first/left", "revisit")),
        (4, Answer("survey[A]/reassess[1]/second/right", "clear")),
        (
            5,
            Answer(
                "survey[B]/reassess[1]/first/left",
                if stop { "revisit" } else { "clear" },
            ),
        ),
        (DUE - 1, Wake),
    ];
    if stop {
        ticks.extend([(DUE - 1, Stop), (DUE + 1, Wake)]);
    } else {
        ticks.extend([
            (DUE, Wake),
            (
                DUE + 1,
                Answer("survey[A]/reassess[2]/second/right", "clear"),
            ),
            (
                DUE + 2,
                Answer("survey[A]/reassess[2]/first/left", "revisit"),
            ),
        ]);
    }
    ticks
}

fn digest(v: Value) -> String {
    sha256_uri(&canonicalize_json(&v).unwrap())
}

// Use the evaluator's operation identity for the synthetic binding. This is
// the request digest of the local intent, before any hosted owner envelope.
fn effect(intent: &Intent, disposition: &str) -> Value {
    let key = intent
        .occurrence
        .effect(
            "test",
            "control_replay",
            &intent.call.operation,
            "store",
            "business",
        )
        .unwrap();
    json!({"key":key, "requestDigest":digest(json!(intent)),
        "occurrence":intent.occurrence.key().unwrap(), "disposition":disposition})
}

fn decide(plan: &Plan, state: &mut Execution, i: usize, (now, input): (i64, Input)) -> Value {
    let root = Occurrence {
        run: state.run.clone(),
        scope: vec![],
        step: if i == 0 { "start" } else { "survey" }.into(),
    };
    let (key, event) = match input {
        Input::Wake => (root.key().unwrap(), Stimulus::Wake),
        Input::Stop => (root.key().unwrap(), Stimulus::Stop),
        Input::Answer(path, finding) => {
            let mut matching = state
                .pending
                .values()
                .map(|r| &r.occurrence)
                .chain(state.completed.values().map(|r| &r.occurrence))
                .filter(|o| o.example_path() == path);
            let key = matching.next().expect("unissued read").key().unwrap();
            assert!(matching.next().is_none());
            (
                key.clone(),
                Stimulus::Verified {
                    receipt: format!("example:{key}"),
                    key,
                    output: json!({"status":"found","finding":finding}),
                },
            )
        }
    };
    let change = plan.decide(state, now, event).unwrap();
    assert!(!change.more && change.claims.is_empty());
    assert!(change.state.holds.is_empty());
    let mut effects: Vec<_> = change
        .state
        .pending
        .values()
        .map(|r| effect(r, "reserved"))
        .collect();
    if let Some(before) = state.pending.get(&key) {
        assert!(change.state.completed.contains_key(&key));
        effects.push(effect(before, "completed"));
    }
    let issued: Vec<_> = change
        .intents
        .iter()
        .map(|r| r.occurrence.key().unwrap())
        .collect();
    let observation = json!({
        "boundary":i, "logicalTime":change.state.logical_time, "occurrence":key,
        "state":change.state, "effects":effects, "issued":issued,
        "next":{"more":change.more, "due":change.due},
    });
    *state = change.state;
    observation
}

fn write(dir: &Path, name: &str, data: Value) {
    serde_json::to_writer(File::create_new(dir.join(name)).unwrap(), &data).unwrap();
}

#[test]
fn joins_by_item_and_pass_survive_each_restart() {
    let project = load(SOURCE).unwrap();
    let plan = &project.plan;
    assert_eq!(plan.profile, "registry-flow/v1alpha2");
    let output = std::env::var_os("FLOW_CONTROL_REPLAY_DIR").map(PathBuf::from);
    if let Some(path) = &output {
        fs::create_dir_all(path).unwrap();
        assert!(
            fs::read_dir(path).unwrap().next().is_none(),
            "capture directory must be empty"
        );
    }
    let writer = output
        .as_ref()
        .map(|_| sha256_uri(&fs::read(std::env::current_exe().unwrap()).unwrap()));
    let mut required = vec![];
    let mut expected = vec![];
    let mut actual = vec![];
    for (index, capability) in ["parallel-items", "stop-before-repeat"]
        .into_iter()
        .enumerate()
    {
        let stop = index == 1;
        let mut input = json!({"sites":[{"ref":"A"},{"ref":"B"}]});
        if stop {
            input["sites"]
                .as_array_mut()
                .unwrap()
                .push(json!({"ref":"C"}));
        }
        plan.validate_admission("review", "keeper", &input).unwrap();
        let mut live = plan.begin(capability, "review", &input, 0).unwrap();
        let mut restarted = live.clone();
        let ticks = schedule(stop);
        let mut before = vec![];
        let mut uninterrupted = vec![];
        let mut resumed = vec![];
        for (i, &tick) in ticks.iter().enumerate() {
            before.push(serde_json::to_vec(&live).unwrap());
            uninterrupted.push(decide(plan, &mut live, i, tick));
            restarted = serde_json::from_slice(&serde_json::to_vec(&restarted).unwrap()).unwrap();
            resumed.push(decide(plan, &mut restarted, i, tick));
            assert!(uninterrupted[i] == resumed[i], "{capability} at {i}");
        }
        assert_eq!(live.stopping, stop);
        assert!(live.pending.is_empty());
        assert_eq!(live.progress.calls.len(), if stop { 4 } else { 6 });
        assert_eq!(live.progress.end.as_deref(), (!stop).then_some("reviewed"));

        let case = |steps: Vec<Value>| {
            json!({
                "format":"v1alpha2","capability":capability,"id":capability,"writer":writer,
                "packageDigest":project.digest().unwrap(),"bindingDigest":digest(json!(plan.provider_digests)),
                "checkpoints":steps,
            })
        };
        for (split, bytes) in before.iter().enumerate() {
            let mut restored = serde_json::from_slice(bytes).unwrap();
            let suffix: Vec<_> = ticks
                .iter()
                .enumerate()
                .skip(split)
                .map(|(i, &tick)| decide(plan, &mut restored, i, tick))
                .collect();
            assert!(
                suffix == uninterrupted[split..],
                "{capability} split {split}"
            );
            if let Some(path) = &output {
                write(path, &format!("{index}-{split}.json"), case(suffix));
            }
        }
        if output.is_some() {
            required.push(json!({"format":"v1alpha2","capability":capability}));
            expected.push(case(uninterrupted));
            actual.push(case(resumed));
        }
    }
    if let Some(path) = output {
        write(
            &path,
            "expected.json",
            json!({"required":required, "cases":expected}),
        );
        write(
            &path,
            "actual.json",
            json!({"required":required, "cases":actual}),
        );
    }
}
