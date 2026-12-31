// SPDX-License-Identifier: Apache-2.0
use super::*;
use crate::{Control, Field, Route, Step, Type};
use registry_platform_yaml::BoundedU32;

// Cost analysis consumes checked child summaries. Give a body one request
// and two possible attempts, without expanding an operation for each row.
const REQUEST: Bounds = Bounds {
    depth: 1,
    steps: 3,
    items: 0,
    bytes: 32,
    proof_bytes: 12,
    requests: 1,
    attempts: 2,
    waits: 1,
    duration_seconds: 60,
    recovery_seconds: 60,
};

fn plan() -> Plan {
    crate::load("../../products/flow/examples/waiting-room")
        .unwrap()
        .plan
}

#[test]
fn ordinary_call_and_exclusive_routes_keep_original_bounds() {
    let p = plan();
    assert_eq!(
        p.bounds_for(&p.processes["accept"]).unwrap().0,
        Bounds {
            depth: 2,
            steps: 8,
            bytes: 21 + 21 + 27 + 2,
            waits: 1,
            duration_seconds: 14 * 86400,
            ..Bounds::default()
        }
    );
}

fn graph(plan: &Plan, nodes: &[(&str, Kind, &str, &[&str])]) -> Process {
    let mut p = plan.processes["accept"].clone();
    let mut node = p.steps["accepted"].clone();
    node.incoming.clear();
    p.steps.clear();
    p.routes.clear();
    p.input.clear();
    for &(id, kind, reference, _) in nodes {
        node.id = id.into();
        node.kind = kind;
        node.reference = reference.into();
        p.steps.insert(id.into(), node.clone());
    }
    for &(from, _, _, targets) in nodes {
        for &to in targets {
            let id = format!("{from}_{to}");
            p.steps.get_mut(from).unwrap().outgoing.push(id.clone());
            p.steps.get_mut(to).unwrap().incoming.push(id.clone());
            p.routes.insert(
                id.clone(),
                Route {
                    id,
                    source: from.into(),
                    target: to.into(),
                    label: String::new(),
                    condition: None,
                },
            );
        }
    }
    p
}

fn child(plan: &mut Plan, name: &str, body: Bounds) {
    let c = plan.composition.as_mut().unwrap();
    c.bounds.insert(name.into(), body);
    let mut peaks = Index::new();
    if body.requests != 0 {
        peaks.insert("office.read".into(), 1);
    }
    c.operation_peaks.insert(name.into(), peaks);
}

fn rounds(p: &mut Process, merge: &str, maximum: u32, exit: &str, back: &[&str], body: &[&str]) {
    p.rounds.insert(
        merge.into(),
        crate::Rounds {
            maximum_rounds: maximum,
            exhausted: format!("{merge}_{exit}"),
            back: back.iter().map(|from| format!("{from}_{merge}")).collect(),
            members: std::iter::once(merge)
                .chain(body.iter().copied())
                .map(str::to_owned)
                .collect(),
        },
    );
}

#[test]
fn nested_rounds_multiply_and_consecutive_rounds_add_without_increasing_concurrency() {
    let mut plan = plan();
    child(&mut plan, "req", REQUEST);
    let mut p = graph(
        &plan,
        &[
            ("start", Kind::Request, "", &["first"]),
            ("first", Kind::Call, "req", &["outer"]),
            ("outer", Kind::Merge, "", &["inner", "next"]),
            ("inner", Kind::Merge, "", &["fork", "stop"]),
            ("fork", Kind::Fork, "join", &["left", "right"]),
            ("left", Kind::Call, "req", &["join"]),
            ("right", Kind::Call, "req", &["join"]),
            ("join", Kind::Join, "fork", &["retry"]),
            ("retry", Kind::Split, "", &["inner", "again"]),
            ("again", Kind::Split, "", &["outer", "done"]),
            ("next", Kind::Merge, "", &["last", "end"]),
            ("last", Kind::Call, "req", &["result"]),
            ("result", Kind::Split, "", &["next", "ok"]),
            ("stop", Kind::End, "", &[]),
            ("done", Kind::End, "", &[]),
            ("end", Kind::End, "", &[]),
            ("ok", Kind::End, "", &[]),
        ],
    );
    rounds(
        &mut p,
        "outer",
        2,
        "next",
        &["again"],
        &["inner", "fork", "left", "right", "join", "retry", "again"],
    );
    rounds(
        &mut p,
        "inner",
        3,
        "stop",
        &["retry"],
        &["fork", "left", "right", "join", "retry"],
    );
    rounds(&mut p, "next", 4, "end", &["result"], &["last", "result"]);
    let (b, peaks) = plan.bounds_for(&p).unwrap();
    assert_eq!(peaks["office.read"], 2);
    assert_eq!(
        b,
        Bounds {
            depth: 2,
            steps: 1 + 4 + 2 * (1 + 3 * 12 + 1) + 4 * 6 + 1,
            bytes: 4 + 17 * 32,
            proof_bytes: 17 * 12,
            requests: 1 + 2 * 3 * 2 + 4,
            attempts: 17 * 2,
            waits: 2,
            duration_seconds: (1 + 2 * 3 + 4) * 60,
            recovery_seconds: 60,
            ..Bounds::default()
        }
    );

    // Both arms are live together in a single round.
    child(
        &mut plan,
        "req",
        Bounds {
            waits: 129,
            ..REQUEST
        },
    );
    let err = plan.bounds_for(&p).unwrap_err();
    assert_eq!(err.code, "flow.call.limit");
    assert_eq!(err.object_id, "join");
}

// Shared run budget test inspired by nano-bpm (Apache-2.0),
// branching_recursive_call_graph_shares_one_budget.
#[test]
fn all_rounds_share_the_run_limits() {
    let mut plan = plan();
    let mut p = graph(
        &plan,
        &[
            ("start", Kind::Request, "", &["outer"]),
            ("outer", Kind::Merge, "", &["inner", "stop"]),
            ("inner", Kind::Merge, "", &["ask", "end"]),
            ("ask", Kind::Call, "req", &["choice"]),
            ("choice", Kind::Split, "", &["inner", "again"]),
            ("again", Kind::Split, "", &["outer", "done"]),
            ("stop", Kind::End, "", &[]),
            ("end", Kind::End, "", &[]),
            ("done", Kind::End, "", &[]),
        ],
    );
    rounds(
        &mut p,
        "outer",
        2,
        "stop",
        &["again"],
        &["inner", "ask", "choice", "again"],
    );
    rounds(&mut p, "inner", 2, "end", &["choice"], &["ask", "choice"]);
    for body in [
        Bounds {
            steps: 2500,
            ..REQUEST
        },
        Bounds {
            requests: 1025,
            ..REQUEST
        },
        Bounds {
            duration_seconds: Bounds::LIMITS.duration_seconds / 4 + 1,
            ..REQUEST
        },
    ] {
        child(&mut plan, "req", body);
        let err = plan.bounds_for(&p).unwrap_err();
        assert_eq!(err.code, "flow.call.limit");
        assert_eq!(err.object_id, "outer");
    }
}

#[test]
fn alternate_returns_share_one_count_and_the_last_exit_is_charged_once() {
    let plan = plan();
    let mut p = graph(
        &plan,
        &[
            ("start", Kind::Request, "", &["retry"]),
            ("retry", Kind::Merge, "", &["choose", "limit"]),
            ("choose", Kind::Split, "", &["a", "b", "done"]),
            ("a", Kind::Decide, "", &["retry"]),
            ("b", Kind::Decide, "", &["retry"]),
            ("done", Kind::End, "", &[]),
            ("limit", Kind::End, "", &[]),
        ],
    );
    rounds(
        &mut p,
        "retry",
        3,
        "limit",
        &["a", "b"],
        &["choose", "a", "b"],
    );
    let mut costs: Index<crate::Work> = p
        .steps
        .keys()
        .map(|id| (id.clone(), Default::default()))
        .collect();
    costs.get_mut("a").unwrap().rows = 20000;
    costs.get_mut("b").unwrap().rows = 30000;
    costs.get_mut("limit").unwrap().rows = 10000;
    costs.get_mut("done").unwrap().tables = 4;
    costs.get_mut("a").unwrap().tables = 1;
    let work = plan.work_for(&p, &costs).unwrap();
    assert_eq!(work.rows, 100000);
    assert_eq!(work.tables, 2 + 4);
    costs.get_mut("limit").unwrap().rows += 1;
    assert_eq!(
        plan.work_for(&p, &costs).unwrap_err().code,
        "flow.work.limit"
    );
}

fn caller(plan: &mut Plan, body: Bounds) -> Process {
    child(plan, "body", body);
    graph(
        plan,
        &[
            ("start", Kind::Callable, "", &["invoke"]),
            ("invoke", Kind::Call, "body", &["end"]),
            ("end", Kind::End, "", &[]),
        ],
    )
}

fn items(step: &mut Step, rows: u32, concurrency: u32) {
    step.control = Some(Control::Items {
        source: "start.sites".into(),
        item: "site".into(),
        output: "rows".into(),
        concurrency,
        maximum_items: None,
        maximum_bytes: None,
    });
    step.local_outputs.insert(
        "rows".into(),
        Field {
            kind: Type::Collection,
            maximum_items: Some(BoundedU32::new(rows).unwrap()),
            maximum_bytes: Some(BoundedU32::new(1024).unwrap()),
            ..Field::default()
        },
    );
}

fn repeat(maximum: u32, delay_days: u32) -> Control {
    Control::Repeat {
        while_outcome: "again".into(),
        delay_days,
        maximum,
        exhausted: "limit".into(),
    }
}

#[test]
fn items_charge_serial_time_and_limit_peak_slots() {
    let mut plan = plan();
    let mut p = caller(
        &mut plan,
        Bounds {
            items: 2,
            ..REQUEST
        },
    );
    for slots in [1, 2, 5, 8] {
        items(p.steps.get_mut("invoke").unwrap(), 5, slots);
        let (bounds, peaks) = plan.bounds_for(&p).unwrap();
        assert_eq!(peaks["office.read"], u64::from(slots.min(5)));
        assert_eq!(
            bounds,
            Bounds {
                depth: 2,
                steps: 3 + 5 * 3,
                items: 5 + 5 * 2,
                bytes: 4 + 5 * 32 + 1033,
                proof_bytes: 5 * 12,
                requests: 5,
                attempts: 10,
                waits: u64::from(slots.min(5)),
                duration_seconds: 5 * 60,
                recovery_seconds: 60,
            }
        );
    }
}

#[test]
fn renewal_charges_seven_findings_four_delays_and_one_decision_and_write() {
    let mut plan = plan();
    let mut site = caller(&mut plan, REQUEST);
    site.steps.get_mut("invoke").unwrap().control = Some(repeat(3, 2));
    let (body, site_peaks) = plan.bounds_for(&site).unwrap();
    let c = plan.composition.as_mut().unwrap();
    c.bounds.insert("site".into(), body);
    c.operation_peaks.insert("site".into(), site_peaks);
    let mut p = graph(
        &plan,
        &[
            ("start", Kind::Request, "", &["fork"]),
            ("fork", Kind::Fork, "join", &["file", "sites"]),
            ("file", Kind::Call, "body", &["join"]),
            ("sites", Kind::Call, "site", &["join"]),
            ("join", Kind::Join, "fork", &["decision"]),
            ("decision", Kind::Call, "body", &["commit"]),
            ("commit", Kind::Call, "body", &["end"]),
            ("end", Kind::End, "", &[]),
        ],
    );
    items(p.steps.get_mut("sites").unwrap(), 2, 2);
    let (bounds, peaks) = plan.bounds_for(&p).unwrap();
    assert_eq!(peaks["office.read"], 3);
    assert_eq!(
        bounds,
        Bounds {
            depth: 3,
            steps: 8 + 3 * 3 + 2 * (3 + 3 * 3 + 2),
            items: 2,
            bytes: 4 + 3 * 32 + 2 * (4 + 3 * 32) + 1033,
            proof_bytes: 9 * 12,
            requests: 7 + 1 + 1,
            attempts: 18,
            waits: 3,
            duration_seconds: 2 * (3 * 60 + 2 * 2 * 86400) + 2 * 60,
            recovery_seconds: 60,
        }
    );
}

#[test]
fn only_between_passes_does_a_delay_add_a_wait() {
    let mut plan = plan();
    let mut p = caller(
        &mut plan,
        Bounds {
            steps: 3,
            depth: 1,
            ..Bounds::default()
        },
    );
    for (passes, days, delays) in [(1, 3, 0), (3, 0, 0), (3, 2, 2)] {
        p.steps.get_mut("invoke").unwrap().control = Some(repeat(passes, days));
        let (b, peaks) = plan.bounds_for(&p).unwrap();
        assert!(peaks.is_empty());
        assert_eq!(b.steps, 3 + 3 * u64::from(passes) + delays);
        assert_eq!(b.duration_seconds, delays * u64::from(days) * 86400);
        assert_eq!(b.waits, u64::from(delays > 0));
    }
}

#[test]
fn nested_forks_share_prefix_and_suffix_and_merge_exclusive_paths() {
    let mut plan = plan();
    child(&mut plan, "req", REQUEST);
    let p = graph(
        &plan,
        &[
            ("start", Kind::Request, "", &["first"]),
            ("first", Kind::Call, "req", &["outer"]),
            ("outer", Kind::Fork, "outer_end", &["inner", "other"]),
            ("other", Kind::Call, "req", &["outer_end"]),
            ("inner", Kind::Fork, "inner_end", &["split", "peer"]),
            ("peer", Kind::Call, "req", &["inner_end"]),
            ("split", Kind::Split, "", &["short", "long"]),
            ("short", Kind::Call, "req", &["merge"]),
            ("long", Kind::Call, "req", &["next"]),
            ("next", Kind::Call, "req", &["merge"]),
            ("merge", Kind::Merge, "", &["inner_end"]),
            ("inner_end", Kind::Join, "inner", &["outer_end"]),
            ("outer_end", Kind::Join, "outer", &["last"]),
            ("last", Kind::Call, "req", &["end"]),
            ("end", Kind::End, "", &[]),
        ],
    );
    let (b, peaks) = plan.bounds_for(&p).unwrap();
    assert_eq!(peaks["office.read"], 3);
    assert_eq!(
        (b.steps, b.requests, b.waits, b.duration_seconds),
        (32, 6, 3, 240)
    );

    // Each arm fits alone, but the outer join needs 258 simultaneous waits.
    plan.composition
        .as_mut()
        .unwrap()
        .bounds
        .get_mut("req")
        .unwrap()
        .waits = 86;
    let err = plan.bounds_for(&p).unwrap_err();
    assert_eq!(err.code, "flow.call.limit");
    assert_eq!(err.object_id, "outer_end");
}

#[test]
fn unbounded_or_over_budget_expansion_is_refused_at_the_call() {
    let mut plan = plan();
    let mut p = caller(&mut plan, REQUEST);
    let refused = |plan: &Plan, p: &Process| {
        let d = plan.bounds_for(p).unwrap_err();
        assert_eq!(d.code, "flow.call.limit");
        assert_eq!(d.object_id, "invoke");
    };
    for (n, days) in [(0, 1), (2, u32::MAX), (u32::MAX, u32::MAX)] {
        p.steps.get_mut("invoke").unwrap().control = Some(repeat(n, days));
        refused(&plan, &p);
    }
    items(p.steps.get_mut("invoke").unwrap(), 2, 0);
    refused(&plan, &p);
    items(p.steps.get_mut("invoke").unwrap(), 2, 2);
    for missing_rows in [true, false] {
        let mut bad = p.clone();
        let field = bad
            .steps
            .get_mut("invoke")
            .unwrap()
            .local_outputs
            .get_mut("rows")
            .unwrap();
        if missing_rows {
            field.maximum_items = None;
        } else {
            field.maximum_bytes = None;
        }
        refused(&plan, &bad);
    }
    for body in [
        Bounds {
            depth: Bounds::LIMITS.depth,
            ..REQUEST
        },
        Bounds {
            waits: 129,
            ..REQUEST
        },
        Bounds {
            items: 5000,
            ..REQUEST
        },
        Bounds {
            requests: 2049,
            ..REQUEST
        },
        Bounds {
            attempts: 5001,
            ..REQUEST
        },
        Bounds {
            bytes: Bounds::LIMITS.bytes / 2,
            ..REQUEST
        },
        Bounds {
            proof_bytes: Bounds::LIMITS.proof_bytes / 2 + 1,
            ..REQUEST
        },
        Bounds {
            proof_bytes: u64::MAX,
            ..REQUEST
        },
    ] {
        plan.composition
            .as_mut()
            .unwrap()
            .bounds
            .insert("body".into(), body);
        refused(&plan, &p);
    }
}

#[test]
fn absolute_wait_does_not_hide_excessive_or_overflowing_fixed_costs() {
    let mut plan = plan();
    let mut p = graph(
        &plan,
        &[
            ("start", Kind::Request, "", &["opening"]),
            ("opening", Kind::Wait, "", &["visits"]),
            ("visits", Kind::Call, "body", &["end"]),
            ("end", Kind::End, "", &[]),
        ],
    );
    p.steps.get_mut("opening").unwrap().wait = Some(Wait::Instant("2030-01-01T00:00:00Z".into()));
    p.steps.get_mut("visits").unwrap().control = Some(repeat(2, 1));
    let half = (Bounds::LIMITS.duration_seconds - 86400) / 2;
    child(
        &mut plan,
        "body",
        Bounds {
            duration_seconds: half,
            ..REQUEST
        },
    );
    assert!(plan.bounds_for(&p).is_ok());
    for seconds in [half + 1, u64::MAX / 2 + 1, u64::MAX / 2] {
        child(
            &mut plan,
            "body",
            Bounds {
                duration_seconds: seconds,
                ..REQUEST
            },
        );
        let error = plan.bounds_for(&p).unwrap_err();
        assert_eq!(error.code, "flow.call.limit");
        assert_eq!(error.object_id, "visits");
    }
}
