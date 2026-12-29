// SPDX-License-Identifier: Apache-2.0
//! Reference admissions. The oracle observes the public transition boundary,
//! restarts after each turn and never asks the evaluator for expected results.
use registry_flow_core::{load, Execution, Plan, Stimulus};
use serde_json::{json, Value};

const SERVICE: &str = "../../products/flow/examples/renewal-sites";
const A: &str = "site_path/survey[A]/reassess[1]/ask";
const B: &str = "site_path/survey[B]/reassess[1]/ask";
const AGAIN: &str = "site_path/survey[A]/reassess[2]/ask";
const FILE: &str = "file_path/file/ask";
const ID: &str = "00000000-0000-4000-8000-000000000022";

fn turn(p: &Plan, state: &Execution, now: i64, event: Stimulus) -> Execution {
    let saved = serde_json::to_vec(state).unwrap();
    let mut next = p
        .decide(&serde_json::from_slice(&saved).unwrap(), now, event)
        .unwrap();
    while next.more {
        next = p.decide(&next.state, now, Stimulus::Wake).unwrap();
    }
    next.state
}
fn pending(state: &Execution, path: &str) -> String {
    state
        .pending
        .iter()
        .find(|(_, i)| i.occurrence.example_path() == path)
        .unwrap_or_else(|| panic!("missing occurrence {path}"))
        .0
        .clone()
}
fn answer(code: &str) -> Value {
    json!({"status":"answered","subject":"fixture:filing","finding":code})
}
fn observe(p: &Plan, s: &Execution, path: &str, output: Value) -> Execution {
    let key = pending(s, path);
    turn(
        p,
        s,
        s.logical_time,
        Stimulus::Verified {
            key,
            output,
            receipt: format!("test:{path}"),
        },
    )
}
fn begin(p: &Plan, sites: Value) -> Execution {
    let s = p
        .begin(
            "admitted",
            "renewal",
            &json!({"recordId":ID,"revision":2}),
            0,
        )
        .unwrap();
    let s = turn(p, &s, 0, Stimulus::Wake);
    let s = observe(
        p,
        &s,
        "read",
        json!({"status":"current","licence":ID,
        "subject":"fixture:filing","initiator":"fixture:clerk","registrationNumber":"L-121",
        "category":"retail","currentExpiry":"2027-01-31","proposedExpiry":"2028-01-31"}),
    );
    observe(p, &s, "members", json!({"status":"current","sites":sites}))
}
fn sites() -> Value {
    json!([{"site":"A","version":1,"name":"East"},{"site":"B","version":1,"name":"West"}])
}
#[test]
fn renewed_exact_final_answers_only() {
    let plan = &load(SERVICE).unwrap().plan;
    let s = begin(plan, sites());
    assert_eq!(s.pending.len(), 3);
    let first = pending(&s, A);
    let second = pending(&s, B);
    let file = pending(&s, FILE);
    let s = observe(plan, &s, B, answer("clear"));
    let s = observe(plan, &s, A, answer("revisit"));
    assert_eq!(s.pending.len(), 1);
    let early = turn(plan, &s, 172799999, Stimulus::Wake);
    assert_eq!(early.pending.len(), 1);
    let due = turn(plan, &early, 172800000, Stimulus::Wake);
    let s = turn(plan, &due, 172800000, Stimulus::Wake);
    let last = pending(&s, AGAIN);
    assert_eq!(s.pending.len(), 2);
    assert_ne!(last, first);
    assert_eq!(
        s.pending[&last].roles["@previous"],
        std::slice::from_ref(&first)
    );
    assert!(!s.pending[&last].producers.contains(&second));
    let s = observe(plan, &s, FILE, answer("clear"));
    assert_eq!(s.pending.len(), 1);
    let s = observe(plan, &s, AGAIN, answer("clear"));
    let s = turn(
        plan,
        &s,
        s.logical_time,
        Stimulus::Verified {
            key: last.clone(),
            output: answer("clear"),
            receipt: format!("test:{AGAIN}"),
        },
    );
    let decision = &s.pending[&pending(&s, "decide")];
    assert_eq!(decision.roles["sites"], [last, second]);
    assert_eq!(decision.roles["file"], [file]);
    assert_eq!(s.pending.len(), 1);
    let s = observe(
        plan,
        &s,
        "decide",
        json!({"status":"approved","outcome":"renew","completedAt":"2027-01-10T12:00:00Z","receipt":"fixture:approval"}),
    );
    let s = observe(
        plan,
        &s,
        "renew",
        json!({"status":"committed","licence":ID,"revision":3}),
    );
    assert_eq!(s.progress.end.as_deref(), Some("done"));
    assert_eq!(s.progress.calls.len(), 8);
}
#[test]
fn blocked_or_empty_never_requests_approval() {
    let p = &load(SERVICE).unwrap().plan;
    let s = begin(p, json!([]));
    let s = observe(p, &s, FILE, answer("clear"));
    assert_eq!(s.progress.end.as_deref(), Some("incomplete"));
    for (a, b, f, outcome) in [
        ("clear", "unavailable", "clear", "incomplete"),
        ("blocked", "unavailable", "clear", "refer"),
        ("clear", "clear", "blocked", "refer"),
        ("unavailable", "blocked", "unavailable", "refer"),
    ] {
        let s = begin(p, sites());
        let s = observe(p, &s, A, answer(a));
        let s = observe(p, &s, FILE, answer(f));
        let s = observe(p, &s, B, answer(b));
        assert_eq!(s.progress.calls.len(), 5);
        assert!(s.pending.is_empty());
        assert_eq!(s.progress.end.as_deref(), Some(outcome));
    }
}

#[test]
fn repeat_uses_the_named_question_and_outcome_even_without_a_merge() {
    let mut files = load(SERVICE).unwrap().sources().clone();
    let provider = files
        .get_mut("contracts/providers/casework.licensing.json")
        .unwrap();
    let mut owner: Value = serde_json::from_slice(provider).unwrap();
    owner["operations"]["ask"][1]["enforcesExpiry"] = true.into();
    let site = &mut owner["operations"]["review"][0]["native"]["answerRoles"]["sites"];
    site["step"] = "inspection".into();
    site["revisit"]["outcome"] = "inspect_again".into();
    *provider = serde_json::to_vec(&owner).unwrap();
    for (name, from, to) in [
        ("flow.yaml", "revisit: {}", "inspect_again: {}"),
        (
            "processes/inspect_site.bpmn",
            r#"whileOutcome="revisit""#,
            r#"whileOutcome="inspect_again""#,
        ),
        (
            "processes/visit.bpmn",
            r#"id="revisit""#,
            r#"id="inspect_again""#,
        ),
        (
            "processes/visit.bpmn",
            r#"targetRef="revisit""#,
            r#"targetRef="missing""#,
        ),
        (
            "processes/visit.bpmn",
            "</process>",
            r#"<boundaryEvent id="limit" attachedToRef="ask" cancelActivity="true">
      <timerEventDefinition><timeDuration>PT1H</timeDuration></timerEventDefinition>
    </boundaryEvent>
    <sequenceFlow id="timed_out" sourceRef="limit" targetRef="inspect_again"/>
  </process>"#,
        ),
        ("processes/visit.bpmn", r#""ask""#, r#""inspection""#),
        ("processes/visit.bpmn", "ask.", "inspection."),
    ] {
        let content = files.get_mut(name).unwrap();
        *content = std::str::from_utf8(content)
            .unwrap()
            .replace(from, to)
            .into_bytes();
    }
    let manifest = files.get_mut("flow.yaml").unwrap();
    let (before, visit) = std::str::from_utf8(manifest)
        .unwrap()
        .split_once("  visit:\n")
        .unwrap();
    *manifest = format!(
        "{before}  visit:\n{}",
        visit.replace("step: ask", "step: inspection")
    )
    .into_bytes();
    let Err(errors) = registry_flow_core::load_sources(files) else {
        panic!("expiry accepted as an answer");
    };
    let d = &errors[0];
    assert_eq!(d.code, "flow.repeat.answer", "{errors:?}");
    assert_eq!(d.object_id, "timed_out");
    assert!(d.message.contains("inspection") && d.message.contains("inspect_again"));
}

#[test]
fn repeated_work_requires_an_owner_authorized_outcome_and_pass_limit() {
    let source = load(SERVICE).unwrap();
    for (file, from, to) in [
        (
            "processes/inspect_site.bpmn",
            "loopMaximum=\"3\"",
            "loopMaximum=\"4\"",
        ),
        (
            "contracts/providers/casework.licensing.json",
            r#""outcome": "revisit""#,
            r#""outcome": "inspect_again""#,
        ),
    ] {
        let mut files = source.sources().clone();
        let process = files.get_mut(file).unwrap();
        *process = std::str::from_utf8(process)
            .unwrap()
            .replace(from, to)
            .into_bytes();
        let Err(errors) = registry_flow_core::load_sources(files) else {
            panic!("unapproved repeat accepted: {to}")
        };
        assert!(
            errors.iter().any(|e| e.code == "flow.repeat.authority"),
            "{errors:?}"
        );
    }
}
