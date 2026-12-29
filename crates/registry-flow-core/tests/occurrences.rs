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

#[path = "support/dates.rs"]
mod dates;
#[path = "support/recovery.rs"]
mod recovery;

#[test]
fn absolute_waits_resume_once_unless_stopped_or_at_the_run_deadline() {
    const DUE: i64 = 60_000;
    const DAY: i64 = 86_400_000;
    const DATE: &str = "1970-01-01T00:01:00Z";
    for date in [DATE, "start.readyAt"] {
        let project = load_sources(dates::question(date)).unwrap();
        let temp = tempfile::tempdir().unwrap();
        project.build(temp.path().join("package")).unwrap();
        let plan = project.plan;
        let begin = |at| {
            plan.begin(
                "run",
                "accept",
                &json!({"finding":"clear","readyAt":DATE}),
                at,
            )
            .unwrap()
        };

        let waiting = plan.decide(&begin(0), 0, Stimulus::Wake).unwrap();
        assert_eq!(waiting.due, Some(DUE));
        assert!(waiting.intents.is_empty());
        let restored: Execution =
            serde_json::from_slice(&serde_json::to_vec(&waiting.state).unwrap()).unwrap();
        let early = plan.decide(&restored, DUE - 1, Stimulus::Wake).unwrap();
        assert_eq!(early.due, Some(DUE));
        assert!(early.intents.is_empty());
        for (base, now) in [(&early.state, DUE), (&begin(DUE + 1), DUE + 1)] {
            let question = plan.decide(base, now, Stimulus::Wake).unwrap();
            assert_eq!(question.intents.len(), 1);
            let occurrence = &question.intents[0].occurrence;
            assert_eq!(occurrence.step, "question");
            let duplicate = plan.decide(&question.state, now, Stimulus::Wake).unwrap();
            assert!(duplicate.intents.is_empty());
            assert!(duplicate.state.progress.end.is_none());
            let answer = plan
                .decide(
                    &duplicate.state,
                    now,
                    Stimulus::Verified {
                        key: occurrence.key().unwrap(),
                        output: json!({"status":"known"}),
                        receipt: "desk".into(),
                    },
                )
                .unwrap();
            assert_eq!(answer.state.progress.end.as_deref(), Some("accepted"));
        }
        let stopped = plan.decide(&early.state, DUE, Stimulus::Stop).unwrap();
        assert!(stopped.state.stopping && stopped.intents.is_empty());
        for cutoff in [DUE - 1, DUE] {
            let start = cutoff - 2 * DAY;
            let waiting = plan.decide(&begin(start), start, Stimulus::Wake).unwrap();
            assert_eq!(waiting.due, Some(cutoff));
            let ended = plan.decide(&waiting.state, cutoff, Stimulus::Wake).unwrap();
            assert!(ended.state.stopping && ended.intents.is_empty());
            assert_eq!(ended.due, None);
        }
    }
}

#[path = "support/legacy_date.rs"]
mod legacy_date;

#[test]
fn absolute_wait_keeps_previously_approved_short_deadline_packages_verifiable() {
    let mut project = legacy_date::project();
    let current = load_sources(project.sources().clone())
        .unwrap()
        .digest()
        .unwrap();
    let temp = tempfile::tempdir().unwrap();
    for seconds in [315_360_000, 315_359_999] {
        project
            .plan
            .composition
            .as_mut()
            .unwrap()
            .bounds
            .get_mut("accept")
            .unwrap()
            .duration_seconds = seconds;
        let path = temp.path().join(seconds.to_string());
        let approved = project.build(&path).unwrap();
        let checked = registry_flow_core::verify(&path, &approved);
        if seconds == 315_360_000 {
            assert_ne!(current, approved);
            let restored = checked.unwrap();
            assert_eq!(restored.digest().unwrap(), approved);
            let run = restored
                .plan
                .begin("run", "accept", &json!({"finding":"clear"}), 0)
                .unwrap();
            assert_eq!(run.deadline, 172_800_000);
            let mut changed = project.sources().clone();
            changed.get_mut("flow.yaml").unwrap().push(b'\n');
            assert!(load_sources(changed)
                .unwrap()
                .match_digest(&approved)
                .is_err());
        } else {
            assert!(checked.is_err());
        }
    }
}
