// SPDX-License-Identifier: Apache-2.0
use registry_flow_core::{load, load_sources, Execution, Frame, Occurrence, Stimulus};
use serde_json::json;
const OFFICE: &str = "../../products/flow/examples/waiting-room";

#[test]
fn no_early_advance_and_one_release_after_roundtrip() {
    let plan = load(OFFICE).unwrap().plan;
    let state = plan
        .begin("run", "accept", &json!({"finding":"clear"}), 770)
        .unwrap();
    let first = plan.decide(&state, 780, Stimulus::Wake).unwrap();
    let due = 780 + 1_209_600_000;
    assert_eq!(first.due, Some(due));
    assert!(first.intents.is_empty());
    assert_eq!(first.state.progress.end, None);
    let restored: Execution =
        serde_json::from_slice(&serde_json::to_vec(&first.state).unwrap()).unwrap();
    let early = plan.decide(&restored, due - 1, Stimulus::Wake).unwrap();
    assert_eq!(early.due, Some(due));
    assert_eq!(early.state.progress.end, None);
    let done = plan.decide(&early.state, due, Stimulus::Wake).unwrap();
    let duplicate = plan.decide(&done.state, due, Stimulus::Wake).unwrap();
    assert_eq!(done.state.progress.end.as_deref(), Some("accepted"));
    assert_eq!(json!(duplicate.state), json!(done.state));
    assert!(duplicate.intents.is_empty());
    let cancelled = plan.decide(&early.state, due, Stimulus::Stop).unwrap();
    assert!(cancelled.state.stopping);
    let later = plan
        .decide(&cancelled.state, due + 1, Stimulus::Wake)
        .unwrap();
    assert_eq!(later.state.progress.end, None);
    assert!(later.intents.is_empty());
    assert_eq!(later.due, None);
}

#[test]
fn typed_keys_are_stable_across_order_but_never_cross_scopes_or_slots() {
    let mut a = Occurrence {
        run: "one".into(),
        scope: vec![
            Frame::Item {
                site: "sites".into(),
                key: "north/one[%]".into(),
            },
            Frame::Call {
                site: "sites".into(),
                target: "inspect".into(),
                digest: "pinned".into(),
            },
            Frame::Pass {
                site: "reassess".into(),
                pass: 2,
            },
            Frame::Call {
                site: "reassess".into(),
                target: "visit".into(),
                digest: "other".into(),
            },
        ],
        step: "ask".into(),
    };
    assert_eq!(
        a.example_path(),
        "sites[north%2Fone%5B%25%5D]/reassess[2]/ask"
    );
    let key = |a: &Occurrence, slot: &str| {
        a.effect("office", "project", "ask", "endpoint", slot)
            .unwrap()
    };
    let original = key(&a, "issue");
    assert_eq!(key(&a, "issue"), original);
    assert_ne!(key(&a, "settle"), original);
    a.scope[2] = Frame::Pass {
        site: "reassess".into(),
        pass: 1,
    };
    assert_ne!(key(&a, "issue"), original);
    a.scope[2] = Frame::Pass {
        site: "reassess".into(),
        pass: 2,
    };
    a.run = "two".into();
    assert_ne!(key(&a, "issue"), original);
}

#[test]
fn a_past_date_is_immediate_and_an_unconfirmed_source_is_refused() {
    let project = load(OFFICE).unwrap();
    let mut sources = project.sources().clone();
    let name = "processes/accept.bpmn";
    let source = String::from_utf8(sources.remove(name).unwrap()).unwrap();
    let absolute = source
        .replace("timeDuration", "timeDate")
        .replace("P14D", "1969-12-30T12:23:00-03:00");
    sources.insert(name.into(), absolute.clone().into_bytes());
    let plan = load_sources(sources.clone()).unwrap().plan;
    let state = plan
        .begin("sample", "accept", &json!({"finding":"clear"}), 0)
        .unwrap();
    let result = plan.decide(&state, 0, Stimulus::Wake).unwrap();
    assert_eq!(result.state.progress.end.as_deref(), Some("accepted"));
    sources.insert(
        name.into(),
        absolute
            .replace("1969-12-30T12:23:00-03:00", "start.finding")
            .into_bytes(),
    );
    assert!(load_sources(sources).is_err());
}
