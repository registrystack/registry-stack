// SPDX-License-Identifier: Apache-2.0
//! Production v2 decisions compared with independent schedules. Only the two
//! filing reads precede the oracle. Verified stimuli are synthetic. Counts
//! here are emitted intents, never proof that a product applied an effect.
#[path = "controls/oracle.rs"]
pub mod oracle;

use oracle::{
    cases, Branch, Child::*, Event, Event::*, Finding, Finding::*, Oracle, Phase::*, Request,
    Request::*, State, Verdict, Verdict::*,
};
use registry_flow_core::{
    load, load_sources, Change, Execution, Frame, Occurrence, Plan, Stimulus,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;

const SERVICE: &str = "../../products/flow/examples/renewal-sites";
const A: u8 = 1;
const B: u8 = 2;
const WAIT: i64 = 172_800_000;

#[test]
fn restored_reference_revisit_duplicate_wakes_and_unknown_write() {
    let p = load(SERVICE).unwrap();
    let mut run = Driver::new(&p.plan, 10, &[A, B], 2);
    for (time, event) in [
        (1, Answer(Visit(B, 1), Clear)),
        (2, Answer(Visit(A, 1), Revisit)),
        (3, Answer(Visit(A, 1), Revisit)),
        (WAIT + 1, Issue(3)),
        (WAIT + 2, Issue(3)),
        (WAIT + 2, Issue(3)),
        (WAIT + 3, Answer(File, Clear)),
        (WAIT + 4, Answer(Visit(A, 2), Clear)),
        (WAIT + 4, Answer(Visit(A, 2), Clear)),
        (
            WAIT + 5,
            Decide(10, vec![File, Visit(A, 2), Visit(B, 1)], true),
        ),
        (WAIT + 6, Commit(vec![A, B], true)),
        (WAIT + 7, Issue(3)),
        (WAIT + 8, Recover),
        (WAIT + 8, Issue(3)),
    ] {
        run.apply(time, event);
    }
    assert_eq!(run.current.state.progress.end.as_deref(), Some("done"));
    assert_eq!(run.current.state.progress.calls.len(), 8);
}

#[test]
fn all_360_ordered_return_shuffles_reach_the_exact_decision() {
    let p = load(SERVICE).unwrap();
    let schedules = cases::orders();
    assert_eq!(schedules.len(), 360);
    for (index, (passes, order)) in schedules.into_iter().enumerate() {
        let members = if index % 2 == 0 { [A, B] } else { [B, A] };
        let mut run = Driver::new(&p.plan, index as u16, &members, 2);
        let mut seen = [0; 3];
        let mut now = 0;
        for i in order {
            seen[i] += 1;
            let task = if i == 0 {
                File
            } else {
                Visit(i as u8, seen[i])
            };
            if seen[i] < passes[i] {
                run.apply(now, Answer(task, Revisit));
                now += WAIT;
                run.apply(now, Issue(3));
            } else {
                run.apply(now, Answer(task, Clear));
            }
        }
        let proof = |id: u8| Visit(id, passes[id as usize]);
        let proofs = vec![File, proof(members[0]), proof(members[1])];
        run.apply(now, Decide(index as u16, proofs, false));
        assert_eq!(
            run.current.state.progress.end.as_deref(),
            Some("review_rejected")
        );
    }
}

#[test]
fn seeded_duplicate_rejected_and_inconsistent_owner_replies() {
    let p = load(SERVICE).unwrap();
    for seed in [17, 311, 7_379, 81_749] {
        let mut run = Driver::new(&p.plan, seed as u16, &[A, B], 2);
        for (now, event, verdict) in cases::seeded(seed) {
            assert_eq!(run.apply(now, event), verdict, "seed={seed}");
        }
        assert!(!run.current.state.holds.is_empty());
    }
}

#[test]
fn renamed_calls_with_one_slot_exhaust_and_refer_even_with_unavailable_file() {
    let mut sources = load(SERVICE).unwrap().sources().clone();
    for (path, bytes) in &mut sources {
        if path == "flow.yaml" || path.ends_with(".bpmn") || path.starts_with("examples/") {
            *bytes = std::str::from_utf8(bytes)
                .unwrap()
                .replace("file_path", "documents")
                .replace("site_path", "locations")
                .replace("survey", "examine")
                .replace("reassess", "again")
                .replace("isSequential=\"false\"", "isSequential=\"true\"")
                .replace("concurrency=\"2\"", "concurrency=\"1\"")
                .into_bytes();
        }
    }
    let p = load_sources(sources).unwrap();
    let mut run = Driver::new(&p.plan, 8, &[B, A], 1);
    run.apply(0, Answer(File, Unavailable));
    for pass in 1..=3 {
        let now = WAIT * i64::from(pass - 1);
        run.apply(now, Issue(3));
        run.apply(now, Answer(Visit(B, pass), Revisit));
    }
    run.apply(2 * WAIT, Answer(Visit(A, 1), Clear));
    assert_eq!(run.current.state.progress.end.as_deref(), Some("refer"));
}

#[test]
fn no_work_after_stop_at_an_eligible_revisit() {
    let p = load(SERVICE).unwrap();
    let mut run = Driver::new(&p.plan, 22, &[A, B], 2);
    run.apply(0, Answer(Visit(B, 1), Revisit));
    run.apply(WAIT, Stop);
    run.apply(WAIT + 1, Issue(3));
    assert!(run.current.state.stopping);
    assert_eq!(run.current.state.pending.len(), 2);
    assert!(run.current.due.is_none());
}

#[test]
fn checkpoint_comparison_rejects_missing_children_and_crossed_arrivals() {
    let p = load(SERVICE).unwrap();
    let mut left = Driver::new(&p.plan, 4, &[A, B], 2);
    let mut right = Driver::new(&p.plan, 5, &[A, B], 2);
    left.apply(0, Answer(File, Blocked));
    right.apply(0, Answer(File, Blocked));
    let expected = left.oracle.step(0, Issue(0));
    assert_eq!(left.capture(&left.current, Accepted), expected);
    let mut corrupt = left.current.clone();
    corrupt.state.pending.remove(&left.keys[&Visit(A, 1)]);
    assert_ne!(left.capture(&corrupt, Accepted), expected);
    let mut corrupt = left.current.clone();
    let file = |c: &&registry_flow_core::Completion| c.occurrence.step == "file";
    let unrelated = right.current.state.completed.values().find(file).unwrap();
    let returned = corrupt
        .state
        .completed
        .values_mut()
        .find(|c| c.occurrence.step == "file")
        .unwrap();
    *returned = unrelated.clone();
    assert_ne!(left.capture(&corrupt, Accepted), expected);
    let mut corrupt = left.current.clone();
    corrupt.state.progress.route.push("join_checks".into());
    assert_ne!(left.capture(&corrupt, Accepted), expected);
}

// Restore the checkpoint before every quantum. Compare both success and refusal
// against the uninterrupted call. Never publish serialized inputs on a mismatch.
fn turn(plan: &Plan, base: &Execution, now: i64, mut event: Stimulus) -> Result<Change, String> {
    let mut before = base.clone();
    let mut issued = vec![];
    for _ in 0..4 {
        let saved = serde_json::to_vec(&before).unwrap();
        let restored = serde_json::from_slice(&saved).unwrap();
        let live = plan.decide(&before, now, event.clone());
        let again = plan.decide(&restored, now, event);
        let (live, mut change) = match (live, again) {
            (Ok(l), Ok(r)) => (l, r),
            (Err(l), Err(r)) if l.code == r.code => return Err(l.code.clone()),
            _ => panic!("restore changed admission"),
        };
        let bytes =
            |c: &Change| serde_json::to_vec(&(&c.state, &c.intents, c.more, c.due)).unwrap();
        assert!(bytes(&live) == bytes(&change), "restore changed a decision");
        issued.append(&mut change.intents);
        if !change.more {
            change.intents = issued;
            return Ok(change);
        }
        before = change.state;
        event = Stimulus::Wake;
    }
    panic!("renewal did not park or finish")
}

fn verified(key: &str, output: Value) -> Stimulus {
    Stimulus::Verified {
        key: key.to_owned(),
        output,
        receipt: format!("example:{key}"),
    }
}

fn member(key: &str) -> u8 {
    match key {
        "A" => A,
        "B" => B,
        _ => panic!("unknown member"),
    }
}

// Assign ordinals by typed identity and position in the scope, independent
// of the local branch, item and repeat labels selected by the author.
fn task(occurrence: &Occurrence) -> Request {
    use Frame::*;
    match (occurrence.step.as_str(), occurrence.scope.as_slice()) {
        ("ask", [Branch { .. }, Call { target, .. }]) if target == "check_file" => File,
        (
            "ask",
            [Branch { .. }, Item { key, .. }, Call { .. }, Pass { pass, .. }, Call { target, .. }],
        ) if target == "visit" => Visit(member(key), (*pass).try_into().unwrap()),
        ("decide", []) => Decision,
        ("renew", []) => Write,
        _ => panic!("unexpected request"),
    }
}

fn returned(output: &Value) -> Finding {
    match output["outcome"].as_str().unwrap() {
        "clear" => Clear,
        "blocked" => Blocked,
        "unavailable" => Unavailable,
        "limit_reached" => LimitReached,
        _ => panic!("unexpected final finding"),
    }
}

struct Driver<'a> {
    plan: &'a Plan,
    oracle: Oracle,
    current: Change,
    keys: BTreeMap<Request, String>,
    prefix: usize,
}

impl<'a> Driver<'a> {
    fn new(plan: &'a Plan, fork: u16, members: &[u8], slots: usize) -> Self {
        let fixture: Value = serde_json::from_slice(include_bytes!(
            "../../../products/flow/examples/renewal-sites/examples/revisit.json"
        ))
        .unwrap();
        let id = fork.to_string();
        let state = plan.begin(&id, "renewal", &fixture["input"], 0).unwrap();
        let mut current = turn(plan, &state, 0, Stimulus::Wake).unwrap();
        let first = fixture["events"][0]["response"].clone();
        let rows = &fixture["events"][1]["response"]["sites"];
        let sites = members
            .iter()
            .map(|m| &rows[usize::from(*m - 1)])
            .collect::<Vec<_>>();
        for (name, output) in [
            ("read", first),
            ("members", json!({"status":"current", "sites":sites})),
        ] {
            assert_eq!(current.intents.len(), 1);
            let occurrence = &current.intents[0].occurrence;
            assert_eq!(occurrence.step, name);
            let event = verified(&occurrence.key().unwrap(), output);
            current = turn(plan, &current.state, 0, event).unwrap();
        }
        let mut run = Self {
            plan,
            oracle: Oracle::new(fork, members, slots),
            current,
            keys: BTreeMap::new(),
            prefix: 0,
        };
        run.compare(0, Issue(3), Accepted);
        run
    }

    fn stimulus(&self, event: &Event) -> Stimulus {
        match event {
            Issue(_) => Stimulus::Wake,
            Stop => Stimulus::Stop,
            Answer(request, finding) => {
                let code = match finding {
                    Clear => "clear",
                    Blocked => "blocked",
                    Unavailable => "unavailable",
                    Revisit => "revisit",
                    LimitReached => unreachable!(),
                };
                let key = self.keys.get(request).map_or("unissued", String::as_str);
                verified(
                    key,
                    json!({"status":"answered","subject":"fixture:filing","finding":code}),
                )
            }
            Decide(_, _, approved) => {
                let response = if *approved {
                    json!({"status":"approved","outcome":"renew","completedAt":"2027-01-10T12:00:00Z","receipt":"fixture:approval"})
                } else {
                    json!({"status":"rejected","outcome":"decline","completedAt":"2027-01-10T12:00:00Z"})
                };
                verified(&self.keys[&Decision], response)
            }
            Commit(_, true) => Stimulus::Hold {
                key: self.keys[&Write].clone(),
                reason: "unknown".into(),
            },
            Commit(_, false) | Recover => verified(
                &self.keys[&Write],
                json!({
                    "status":"committed","licence":"00000000-0000-4000-8000-000000000022","revision":3
                }),
            ),
        }
    }

    fn apply(&mut self, now: i64, event: Event) -> Verdict {
        let stimulus = self.stimulus(&event);
        let already = matches!(&stimulus, Stimulus::Verified { key, .. }
            if self.current.state.completed.contains_key(key));
        let verdict = match turn(self.plan, &self.current.state, now, stimulus) {
            Err(code) => {
                assert_eq!(code, "flow.execution.unexpected");
                self.current.intents.clear();
                Rejected
            }
            Ok(change) => {
                self.current = change;
                if !already {
                    Accepted
                } else if self.current.state.holds.is_empty() {
                    Duplicate
                } else {
                    Conflict
                }
            }
        };
        self.compare(now, event, verdict);
        verdict
    }

    fn compare(&mut self, now: i64, event: Event, verdict: Verdict) {
        self.prefix += 1;
        // A checked decision releases ready work immediately. Advance the
        // script to the same boundary, independently of the emitted intents.
        let expected_verdict = self.oracle.step(now, event).verdict;
        let mut expected = self.oracle.step(now, Issue(3));
        expected.verdict = expected_verdict;
        expected.issued.sort();

        let state = &self.current.state;
        for intent in &self.current.intents {
            let request = task(&intent.occurrence);
            let key = intent.occurrence.key().unwrap();
            assert_eq!(intent.occurrence.run, state.run);
            assert!(state.pending.contains_key(&key));
            assert!(self.keys.insert(request, key).is_none(), "duplicate intent");
            match request {
                Visit(id, pass) if pass > 1 => {
                    let prior = &self.keys[&Visit(id, pass - 1)];
                    assert_eq!(&intent.roles["@previous"], std::slice::from_ref(prior));
                    assert!(intent.producers.contains(prior));
                }
                Visit(..) | File => assert!(!intent.roles.contains_key("@previous")),
                Decision => {
                    let sites = expected
                        .sites
                        .iter()
                        .map(|(id, result)| {
                            let Done(pass, Clear) = result else {
                                panic!("premature review")
                            };
                            self.keys[&Visit(*id, *pass)].clone()
                        })
                        .collect::<Vec<_>>();
                    assert_eq!(intent.roles["sites"], sites);
                    assert_eq!(
                        &intent.roles["file"],
                        std::slice::from_ref(&self.keys[&File])
                    );
                }
                Write => assert!(intent.producers.contains(&self.keys[&Decision])),
            }
        }
        assert_eq!(state.progress.calls.len(), self.keys.len() + 2);
        for key in self.keys.values() {
            assert_ne!(
                state.pending.contains_key(key),
                state.completed.contains_key(key)
            );
        }
        let actual = self.capture(&self.current, verdict);
        assert_eq!(
            actual, expected,
            "fork={} prefix={}",
            state.run, self.prefix
        );
        let due = if state.stopping || state.progress.end.is_some() {
            None
        } else {
            expected.due.or(Some(state.deadline))
        };
        assert_eq!(self.current.due, due);
    }

    fn capture(&self, change: &Change, verdict: Verdict) -> State {
        let s = &change.state;
        assert!(!change.more);
        let members = s
            .completed
            .values()
            .find(|r| r.occurrence.step == "members")
            .unwrap();
        let empty = if s.stopping { Stopped(0) } else { Unstarted };
        let mut observed = State {
            file: empty,
            sites: members.output["sites"]
                .as_array()
                .unwrap()
                .iter()
                .map(|row| (member(row["site"].as_str().unwrap()), empty))
                .collect(),
            issued: self.keys.keys().copied().collect(),
            eligible: vec![], // quiescent boundary, checked above
            arrivals: vec![],
            joins: s
                .progress
                .route
                .iter()
                .filter(|name| *name == "join_checks")
                .map(|_| s.run.parse().unwrap())
                .collect(),
            delays: self
                .keys
                .keys()
                .filter(|r| matches!(r, Visit(_, 2..)))
                .count(),
            due: change.due.filter(|due| *due != s.deadline),
            phase: match s.progress.end.as_deref() {
                Some("done") => Written,
                Some("review_rejected") => Declined,
                Some("incomplete") => Incomplete,
                Some("refer") => Refer,
                None => Collecting,
                _ => panic!("unexpected end"),
            },
            verdict,
            stopped: s.stopping,
            held: s.holds.values().any(|r| r.contains("evidence-conflict")),
        };
        let mut set = |id, disposition| {
            let (_, child) = observed.sites.iter_mut().find(|(k, _)| *k == id).unwrap();
            assert_eq!(*child, empty, "multiple dispositions");
            *child = disposition;
        };
        for result in s.completed.values() {
            let o = &result.occurrence;
            match o.step.as_str() {
                "file" => {
                    observed.file = Done(1, returned(&result.output));
                    observed
                        .arrivals
                        .push((o.run.parse().unwrap(), Branch::File));
                }
                "summary" => observed
                    .arrivals
                    .push((o.run.parse().unwrap(), Branch::Sites)),
                "reassess" | "again" => {
                    let Frame::Item { key, .. } = &o.scope[1] else {
                        panic!("missing item")
                    };
                    let pass = serde_json::from_value(result.output["passes"].clone()).unwrap();
                    set(member(key), Done(pass, returned(&result.output)));
                }
                _ => {}
            }
        }
        observed.arrivals.sort();
        for (key, intent) in &s.pending {
            let request = task(&intent.occurrence);
            assert_eq!(&self.keys[&request], key);
            match request {
                File => observed.file = Waiting(1),
                Visit(id, pass) => set(id, Waiting(pass)),
                Decision => observed.phase = Deciding,
                Write if s.holds.get(key).is_some_and(|r| r.contains("unknown")) => {
                    observed.phase = Unknown
                }
                Write => observed.phase = Reserved,
            }
        }
        // Delayed passes have no owner intent. Read their own durable record
        // instead of reconstructing a due time from a returned finding.
        let saved = json!(s);
        for scope in saved["scopes"].as_array().unwrap() {
            let pass = &scope["waiting"]["pass"];
            if let Some(at) = pass["due"].as_i64() {
                let id = member(scope["path"][1]["key"].as_str().unwrap());
                let next: u8 = serde_json::from_value(pass["pass"].clone()).unwrap();
                assert_eq!(pass["prior"], self.keys[&Visit(id, next - 1)]);
                set(
                    id,
                    if s.stopping {
                        Stopped(next - 1)
                    } else {
                        Delay(next, at)
                    },
                );
                observed.delays += 1;
            }
        }
        observed
    }
}
