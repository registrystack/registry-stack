// SPDX-License-Identifier: Apache-2.0
//! Each suffix comes from new decisions on a deserialized pre-boundary state.
//! Set FLOW_REPLAY_DIR to a new or empty private directory to retain the
//! synthetic actual.json and CASEINDEX-BOUNDARY.json files.
use super::fixture::{Case, START};
use super::oracle::Tick;
use registry_flow_core::{Execution, Occurrence, Project, Stimulus};
use registry_platform_canonical_json::canonicalize_json;
use registry_platform_config::sha256_uri;
use serde_json::{json, Value};
use std::fs::{self, File};
use std::io;
use std::path::PathBuf;

// The active child identifies a parked or resumed wait even when the wake
// did not produce a completion. A duplicate at the end has no active scope.
fn occurrence(state: &Execution) -> String {
    if let Some(end) = &state.progress.end {
        return state
            .completed
            .values()
            .find(|r| r.occurrence.scope.is_empty() && &r.occurrence.step == end)
            .unwrap()
            .occurrence
            .key()
            .unwrap();
    }
    let state = json!(state);
    let active = state["scopes"].as_array().unwrap().last().unwrap();
    let current: Occurrence = serde_json::from_value(json!({
        "run":state["run"],"scope":active["path"],"step":active["at"]
    }))
    .unwrap();
    current.key().unwrap()
}

fn transition(
    project: &Project,
    state: &mut Execution,
    boundary: usize,
    tick: Tick,
    case: &Case,
) -> Value {
    let event = if tick.stop {
        Stimulus::Stop
    } else {
        Stimulus::Wake
    };
    let change = project.plan.decide(state, tick.now, event).unwrap();
    case.check(project, &state.run, tick, &change);
    let observation = json!({
        "boundary":boundary,
        "occurrence":occurrence(state),
        "logicalTime":change.state.logical_time,
        "state":change.state,
        "effects":change.intents,
        "next":{"more":change.more,"due":change.due},
        "stimulus":if tick.stop {"stop"} else {"wake"}
    });
    *state = change.state;
    observation
}

pub fn replay(
    case: &Case,
    project: &Project,
    id: &str,
    capture: Option<&mut Capture>,
) -> Execution {
    let plan = &project.plan;
    assert_eq!(plan.profile, "registry-flow/v1alpha2");
    plan.validate_admission("press", "printer", &case.input())
        .unwrap();
    assert!(!plan.admits_machine_role("dry", "printer"));
    let mut state = plan.begin(id, "press", &case.input(), START).unwrap();
    let ticks = case.ticks();
    let mut inputs = Vec::new();
    let mut actual: Vec<Value> = Vec::new();
    for (i, &tick) in ticks.iter().enumerate() {
        inputs.push(serde_json::to_vec(&state).unwrap());
        let checkpoint = transition(project, &mut state, i, tick, case);
        if i > 0 && ticks[i - 1].point == tick.point && ticks[i - 1].now == tick.now && !tick.stop {
            assert_eq!(checkpoint["state"], actual[i - 1]["state"]);
            assert_eq!(checkpoint["next"], actual[i - 1]["next"]);
        }
        actual.push(checkpoint);
    }
    let mut capture = capture.map(|c| {
        let meta = c.metadata(project, id);
        (c, meta)
    });
    for (split, bytes) in inputs.iter().enumerate() {
        let mut restored: Execution = serde_json::from_slice(bytes).unwrap();
        assert_eq!(serde_json::to_vec(&restored).unwrap(), *bytes);
        let mut suffix = Vec::new();
        for (i, &tick) in ticks.iter().enumerate().skip(split) {
            let resumed = transition(project, &mut restored, i, tick, case);
            assert_eq!(resumed, actual[i], "{id}, split {split}, boundary {i}");
            suffix.push(resumed);
        }
        if let Some((c, meta)) = &mut capture {
            let mut replay = meta.clone();
            replay["checkpoints"] = Value::Array(suffix);
            c.write(&format!("{}-{split}.json", c.cases.len()), &replay)
                .unwrap();
        }
    }
    if let Some((c, mut meta)) = capture {
        meta["checkpoints"] = Value::Array(actual);
        c.cases.push(meta);
    }
    state
}

pub struct Capture {
    path: PathBuf,
    writer: String,
    cases: Vec<Value>,
}

impl Capture {
    pub fn open(path: PathBuf) -> io::Result<Self> {
        fs::create_dir_all(&path)?;
        if fs::read_dir(&path)?.next().is_some() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "capture directory is not empty",
            ));
        }
        let writer = sha256_uri(&fs::read(std::env::current_exe()?)?);
        Ok(Self {
            path,
            writer,
            cases: vec![],
        })
    }

    fn metadata(&self, project: &Project, id: &str) -> Value {
        let plan = &project.plan;
        // This fixture has no provider bindings, owner effects or receipts.
        assert!(plan.provider_digests.is_empty());
        let hashes = project
            .sources()
            .iter()
            .map(|(path, data)| (path, sha256_uri(data)))
            .collect::<std::collections::BTreeMap<_, _>>();
        let digest = |v: Value| sha256_uri(&canonicalize_json(&v).unwrap());
        json!({
            "id":id,"format":plan.profile.strip_prefix("registry-flow/").unwrap(),
            "profile":plan.profile,"capability":"wait","writer":self.writer,
            "sourceDigest":digest(json!(hashes)),
            "packageDigest":project.digest().unwrap(),
            "bindingDigest":digest(json!(plan.provider_digests)),
        })
    }

    fn write(&self, name: &str, v: &Value) -> io::Result<()> {
        serde_json::to_writer(File::create_new(self.path.join(name))?, v)?;
        Ok(())
    }

    pub fn finish(self) -> io::Result<()> {
        let required = json!([{"format":"v1alpha2","capability":"wait"}]);
        self.write(
            "actual.json",
            &json!({"required":required,"cases":self.cases}),
        )
    }
}
