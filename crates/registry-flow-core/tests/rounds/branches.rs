// SPDX-License-Identifier: Apache-2.0
//! Test ideas from nano-bpm (Apache-2.0), join_scopes.rs:
//! assert_joins_count_per_scope_instance and an_empty_multi_instance_cycle.
use super::{
    load_sources, renewal,
    replay::{reply, resume},
};
use registry_flow_core::{Execution, Plan, Stimulus};
use serde_json::{json, Value};

const FILE: &str = "file_path/file/ask";
const EAST: &str = "site_path/survey[A]/reassess[1]/ask";
const WEST: &str = "site_path/survey[B]/reassess[1]/ask";

fn pending(state: &Execution, path: &str) -> String {
    state
        .pending
        .iter()
        .find(|(_, i)| i.occurrence.example_path() == path)
        .unwrap_or_else(|| panic!("missing occurrence {path}"))
        .0
        .clone()
}

fn advance(plan: &Plan, state: &Execution, event: Stimulus) -> Execution {
    let mut turn = resume(plan, state, 0, event);
    while turn.more {
        turn = resume(plan, &turn.state, 0, Stimulus::Wake);
    }
    assert!(turn.state.holds.is_empty());
    turn.state
}

fn clear(key: &str) -> Stimulus {
    reply(
        key,
        json!({"status":"answered","subject":"fixture:filing","finding":"clear"}),
    )
}

fn second_round(plan: &Plan, sites: Value) -> (Execution, String, String) {
    let sample: Value = serde_json::from_slice(include_bytes!(
        "../../../../products/flow/examples/renewal-sites/examples/revisit.json"
    ))
    .unwrap();
    let first = |name| {
        sample["events"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["step"] == name)
            .unwrap()["response"]
            .clone()
    };
    let start = plan
        .begin("admitted", "renewal", &sample["input"], 0)
        .unwrap();
    let mut state = advance(plan, &start, Stimulus::Wake);
    let answer = |state: &Execution, path: &str, output| {
        advance(plan, state, reply(&pending(state, path), output))
    };
    state = answer(&state, "read", first("read"));
    state = answer(&state, "again[1]/members", first("members"));
    assert_eq!(state.pending.len(), 3);
    let file = pending(&state, &format!("again[1]/{FILE}"));
    let west = pending(&state, &format!("again[1]/{WEST}"));
    let east = pending(&state, &format!("again[1]/{EAST}"));
    for key in [&file, &east, &west] {
        state = advance(plan, &state, clear(key));
    }
    state = answer(&state, "again[1]/decide", first("decide"));
    state = answer(&state, "again[1]/renew", json!({"status":"refused"}));
    state = answer(
        &state,
        "again[2]/members",
        json!({"status":"current","sites":sites}),
    );
    (state, file, west)
}

#[test]
fn a_late_file_answer_cannot_join_the_new_site_results() {
    let plan = load_sources(renewal("members")).unwrap().plan;
    let (state, old_file, old_west) =
        second_round(&plan, json!([{"site":"B","name":"South","version":2}]));
    assert_eq!(state.pending.len(), 2);
    let file = pending(&state, &format!("again[2]/{FILE}"));
    let west = pending(&state, &format!("again[2]/{WEST}"));
    assert_ne!(file, old_file);
    assert_ne!(west, old_west);
    assert_eq!(state.pending[&west].call.values["name"], "South");
    let state = advance(&plan, &state, clear(&west));
    let late = advance(&plan, &state, clear(&old_file));
    assert_eq!(late.pending.len(), 1);
    assert!(late.pending.contains_key(&file));
    assert!(late.progress.end.is_none());
    let state = advance(&plan, &late, clear(&file));
    let review = &state.pending[&pending(&state, "again[2]/decide")];
    assert_eq!(review.roles["file"], [file]);
    assert_eq!(review.roles["sites"], [west]);
}

#[test]
fn an_empty_second_list_completes_the_survey_without_reusing_any_answers() {
    let plan = load_sources(renewal("members")).unwrap().plan;
    let (state, _, old_west) = second_round(&plan, json!([]));
    assert_eq!(state.pending.len(), 1);
    let file = pending(&state, &format!("again[2]/{FILE}"));
    let late = advance(&plan, &state, clear(&old_west));
    let done = advance(&plan, &late, clear(&file));
    assert!(done.pending.is_empty());
    assert_eq!(done.progress.end.as_deref(), Some("incomplete"));
}
