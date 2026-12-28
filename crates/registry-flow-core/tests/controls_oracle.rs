// SPDX-License-Identifier: Apache-2.0
//! Independent, synthetic controls checks. The recorded driver below is a
//! hand-written fixture. No observation here is evidence of a hosted effect.
#[path = "controls/oracle.rs"]
mod oracle;

use oracle::{
    Branch, Child::*, Event::*, Finding::*, Observed, Oracle, Owners, Phase::*, Request::*, State,
    Verdict::*,
};

const A: u8 = 1;
const B: u8 = 2;
const WAIT: i64 = 172_800_000;

#[test]
fn reference_order_delays_one_visit_and_settles_one_write() {
    let mut run = Oracle::new(4, &[A, B], 2);
    let initial = run.step(0, Issue(3));
    assert_eq!(initial.issued, [File, Visit(A, 1), Visit(B, 1)]);
    run.step(1, Answer(Visit(B, 1), Clear));
    let parked = run.step(2, Answer(Visit(A, 1), Revisit));
    assert_eq!(parked.sites, [(A, Delay(2, 2 + WAIT)), (B, Done(1, Clear))]);
    assert_eq!(parked.due, Some(2 + WAIT));
    assert_eq!(run.step(3, Answer(Visit(A, 1), Revisit)).verdict, Duplicate);
    assert_eq!(run.step(1 + WAIT, Issue(2)).issued.len(), 3);
    assert_eq!(run.step(2 + WAIT, Issue(2)).issued.len(), 4);
    assert_eq!(run.step(2 + WAIT, Issue(2)).issued.len(), 4);
    let file = run.step(3 + WAIT, Answer(File, Clear));
    assert_eq!(file.arrivals, [(4, Branch::File)]);
    assert!(file.joins.is_empty());
    let ready = run.step(4 + WAIT, Answer(Visit(A, 2), Clear));
    assert_eq!(ready.joins, [4]);
    assert_eq!(ready.eligible, [Decision]);
    let humans = vec![File, Visit(A, 1), Visit(B, 1), Visit(A, 2), Decision];
    let state = run.step(5 + WAIT, Issue(1));
    assert_eq!(state.issued, humans);
    let final_set = vec![File, Visit(A, 2), Visit(B, 1)];
    let state = run.step(6 + WAIT, Decide(4, final_set, true));
    assert_eq!(state.eligible, [Write]);
    let mut actual = Observed {
        state: State {
            file: Done(1, Clear),
            sites: vec![(A, Done(2, Clear)), (B, Done(1, Clear))],
            issued: vec![File, Visit(A, 1), Visit(B, 1), Visit(A, 2), Decision, Write],
            eligible: vec![],
            arrivals: vec![(4, Branch::File), (4, Branch::Sites)],
            joins: vec![4],
            delays: 1,
            due: None,
            phase: Reserved,
            verdict: Accepted,
            stopped: false,
            held: false,
        },
        owners: Owners {
            human: humans,
            reservation: Some(23),
            effects: vec![],
        },
    };
    run.check(7 + WAIT, Issue(1), &actual).unwrap();
    actual.owners.effects.push(23);
    actual.state.phase = Unknown;
    let mut corrupt = actual.clone();
    corrupt.owners.effects.push(23);
    let lost = Commit(vec![A, B], true);
    assert!(run.clone().check(8 + WAIT, lost.clone(), &corrupt).is_err());
    run.check(8 + WAIT, lost, &actual).unwrap();
    // Uncertainty never authorizes a fresh write. Lookup sees the first receipt.
    run.check(9 + WAIT, Issue(8), &actual).unwrap();
    actual.state.phase = Written;
    run.check(10 + WAIT, Recover, &actual).unwrap();
    actual.owners.reservation = Some(24);
    actual.owners.effects = vec![24];
    assert!(run.check(11 + WAIT, Issue(8), &actual).is_err());
}

#[test]
fn hold_slots_during_delay_batch_fairly_and_stop_a_queued_retry() {
    let mut serial = Oracle::new(1, &[B, A], 1);
    assert_eq!(serial.step(0, Issue(3)).issued, [File, Visit(B, 1)]);
    assert_eq!(
        serial.step(1, Answer(Visit(B, 1), Clear)).eligible,
        [Visit(A, 1)]
    );
    let mut run = Oracle::new(1, &[B, A, 3, 4], 2);
    assert_eq!(run.step(0, Issue(1)).eligible, [Visit(B, 1), Visit(A, 1)]);
    assert_eq!(run.step(0, Issue(1)).eligible, [Visit(A, 1)]);
    assert!(run.step(0, Issue(4)).eligible.is_empty());
    run.step(0, Answer(Visit(A, 1), Revisit));
    run.step(1, Answer(Visit(B, 1), Revisit));
    let full = run.step(WAIT - 1, Issue(8));
    assert_eq!(full.issued.len(), 3);
    assert_eq!(full.due, Some(WAIT));
    assert_eq!(full.sites[2], (3, Unstarted));
    let queued = run.step(WAIT, Issue(0));
    assert_eq!(queued.eligible, [Visit(A, 2)]);
    assert_eq!(queued.due, Some(WAIT + 1));
    let mut stopped = run.clone();
    assert_eq!(stopped.step(WAIT - 1, Issue(3)).verdict, Rejected);
    stopped.step(WAIT, Stop);
    let later = stopped.step(WAIT + 1, Issue(3));
    assert!(later.eligible.is_empty() && later.due.is_none());
    assert_eq!(
        later.sites,
        [
            (B, Stopped(1)),
            (A, Stopped(1)),
            (3, Stopped(0)),
            (4, Stopped(0))
        ]
    );
    assert_eq!(later.file, Waiting(1));
    assert_eq!(later.issued.len(), 3);
    run.step(WAIT, Issue(1));
    assert_eq!(
        run.step(WAIT, Answer(Visit(A, 2), Blocked)).eligible,
        [Visit(3, 1)]
    );
    assert_eq!(run.step(WAIT, Issue(2)).sites[3], (4, Unstarted));
    assert_eq!(run.step(WAIT + 1, Issue(0)).eligible, [Visit(B, 2)]);
}

#[test]
fn decisions_require_the_exact_set_and_writes_are_guarded_at_commit() {
    let mut run = Oracle::new(11, &[A, B], 2);
    run.step(0, Issue(3));
    let proofs = vec![File, Visit(A, 1), Visit(B, 1)];
    for &task in &proofs {
        run.step(0, Answer(task, Clear));
    }
    run.step(0, Issue(1));
    for event in [
        Decide(12, proofs.clone(), true),
        Decide(11, vec![File, Visit(A, 1)], true),
        Decide(11, vec![File, Visit(A, 1), Visit(A, 1)], true),
        Decide(11, vec![File, Visit(A, 2), Visit(B, 1)], true),
        Commit(vec![A, B], false),
    ] {
        let rejected = run.step(0, event);
        assert_eq!(rejected.verdict, Rejected);
        assert_eq!(rejected.phase, Deciding);
        assert!(rejected.eligible.is_empty());
    }
    let declined = run.clone().step(0, Decide(11, proofs.clone(), false));
    assert_eq!(declined.phase, Declined);
    assert!(declined.eligible.is_empty());
    run.step(0, Decide(11, proofs, true));
    run.step(0, Issue(1));
    for members in [vec![A], vec![A, A], vec![A, B, 3], vec![A, 3]] {
        let mut stale = run.clone();
        let state = stale.step(1, Commit(members, false));
        assert_eq!(state.phase, Denied);
        assert_eq!(stale.step(2, Commit(vec![A, B], false)).verdict, Rejected);
        assert_eq!(stale.step(3, Issue(2)).issued.len(), 5);
    }
}

// Driver example. Assign the fork an ordinal, translate this fixture's local
// step into its branch, and retain every contribution and owner row.
fn recorded(join: u16, names: [&str; 2]) -> Vec<Observed> {
    let mut obs = Observed {
        state: State {
            file: Waiting(1),
            sites: vec![(A, Waiting(1))],
            issued: vec![File, Visit(A, 1)],
            eligible: vec![],
            arrivals: vec![],
            joins: vec![],
            delays: 0,
            due: None,
            phase: Collecting,
            verdict: Accepted,
            stopped: false,
            held: false,
        },
        owners: Owners {
            human: vec![Visit(A, 1), File],
            reservation: None,
            effects: vec![],
        },
    };
    let mut trace = vec![obs.clone()];
    let branch = |name| {
        if name == names[0] {
            Branch::File
        } else {
            Branch::Sites
        }
    };
    obs.state.file = Done(1, Unavailable);
    obs.state.arrivals.push((join, branch(names[0])));
    trace.push(obs.clone());
    obs.state.sites[0].1 = Done(1, Blocked);
    obs.state.arrivals.push((join, branch(names[1])));
    obs.state.joins.push(join);
    obs.state.phase = Refer;
    trace.push(obs);
    trace
}

#[test]
fn same_named_joins_stay_separate_and_first_failure_is_value_free() {
    let names = ["verify", "survey"];
    let left = recorded(10, names);
    let right = recorded(20, names);
    let events = [
        (0, Issue(2)),
        (1, Answer(File, Unavailable)),
        (2, Answer(Visit(A, 1), Blocked)),
    ];
    let check = |trace: &[_]| Oracle::new(10, &[A], 2).check_trace(77, &events, trace);
    check(&left).unwrap();
    assert!(check(&left[..2]).is_err(), "lost final checkpoint");
    check(&recorded(10, ["check", "inspect"])).unwrap();
    Oracle::new(20, &[A], 2)
        .check_trace(77, &events, &right)
        .unwrap();
    let mut extra = left.clone();
    extra.push(left[2].clone());
    assert!(check(&extra).is_err());
    let mut bad = left.clone();
    bad[1].state.arrivals = right[1].state.arrivals.clone();
    bad[2].state.sites.clear();
    let err = check(&bad).unwrap_err();
    assert_eq!(err, "seed=77 prefix=2 [issue,answer] branch contributions");
    let mut bad = left.clone();
    bad[1].state.joins.push(10);
    assert!(check(&bad).is_err());
    let last = &left[2];
    let mut faults = vec![last.clone(); 8];
    faults[0].state.arrivals.pop();
    faults[1].state.arrivals.push((10, Branch::Sites));
    faults[2].state.joins.push(10);
    faults[3].state.sites.clear();
    faults[4].state.issued.push(Visit(A, 2));
    faults[5].owners.human.push(Visit(A, 1));
    faults[6].owners.human.pop();
    faults[7].owners.effects.push(23);
    for corrupt in faults {
        let mut bad = left.clone();
        bad[2] = corrupt;
        assert!(check(&bad).is_err());
    }
}

#[test]
fn empty_membership_never_decides_and_a_block_always_refers() {
    for (answer, phase) in [
        (Clear, Incomplete),
        (Blocked, Refer),
        (Unavailable, Incomplete),
    ] {
        let mut run = Oracle::new(0, &[], 2);
        let started = run.step(0, Issue(3));
        assert_eq!(started.arrivals, [(0, Branch::Sites)]);
        assert_eq!(run.step(1, Answer(File, Revisit)).verdict, Rejected);
        let done = run.step(1, Answer(File, answer));
        assert_eq!(done.phase, phase);
        assert!(done.eligible.is_empty());
    }
}

fn check_order(order: &[usize], members: [u8; 2], passes: [u8; 3]) {
    for (final_answers, phase) in [
        ([Clear, Clear, Clear], ReadyDecision),
        ([Blocked, Clear, Unavailable], Refer),
        ([Unavailable, Clear, Blocked], Refer),
        ([Clear, Unavailable, Clear], Incomplete),
        ([Unavailable, Clear, Clear], Incomplete),
        ([Clear, Blocked, Blocked], Refer),
        ([Unavailable, Revisit, Clear], Refer),
        ([Clear, Clear, Revisit], Refer),
    ] {
        if (1..=2).any(|i| final_answers[i] == Revisit && passes[i] < 3) {
            continue;
        }
        let mut run = Oracle::new(7, &members, 2);
        let mut state = run.step(0, Issue(3));
        assert_eq!(state.file, Waiting(1));
        assert!(state.sites.iter().all(|(_, c)| *c == Waiting(1)));
        let mut count = [0; 3];
        let mut now = 0;
        for &i in order {
            count[i] += 1;
            let task = if i == 0 {
                File
            } else {
                Visit(i as u8, count[i])
            };
            let answer = if count[i] == passes[i] {
                final_answers[i]
            } else {
                Revisit
            };
            assert!(state.joins.is_empty());
            state = run.step(now, Answer(task, answer));
            assert_eq!(state.verdict, Accepted);
            if answer == Revisit && count[i] < 3 {
                now += WAIT;
                state = run.step(now, Issue(1));
            } else if answer == Revisit {
                assert!(state.sites.contains(&(i as u8, Done(3, LimitReached))));
            }
        }
        assert_eq!(state.phase, phase);
        assert_eq!(state.joins, [7]);
        assert_eq!(state.issued.len(), order.len());
        assert_eq!(state.delays, order.len() - 3);
        assert!(state.delays <= 4 && state.issued.len() <= 7);
        let done = run.step(now, Issue(5));
        assert_eq!(
            done.issued.len(),
            order.len() + usize::from(phase == ReadyDecision)
        );
        assert!(done.issued.len() <= 8);
        if phase == ReadyDecision {
            let proof = |id: u8| Visit(id, passes[id as usize]);
            let proofs = vec![File, proof(members[0]), proof(members[1])];
            assert_eq!(run.step(now, Decide(7, proofs, true)).phase, ReadyWrite);
            assert_eq!(run.step(now, Issue(2)).eligible, []);
            assert_eq!(
                run.step(now, Commit(members.to_vec(), false)).phase,
                Written
            );
        }
    }
}

#[test]
fn every_small_completion_order_obeys_counts_and_precedence() {
    let orders = oracle::cases::orders();
    assert_eq!(orders.len(), 360);
    for (passes, order) in orders {
        for members in [[A, B], [B, A]] {
            check_order(&order, members, passes);
        }
    }
}

#[test]
fn seeded_long_sequences_keep_ownership_and_hold_conflicting_replies() {
    for seed in [17_u64, 311, 7_379, 81_749] {
        let mut run = Oracle::new(9, &[A, B], 2);
        let mut previous: Option<State> = None;
        for (i, (time, event, verdict)) in oracle::cases::seeded(seed).into_iter().enumerate() {
            let state = run.step(time, event);
            assert_eq!(state.verdict, verdict, "seed={seed} prefix={}", i + 1);
            if matches!(verdict, Duplicate | Rejected) {
                let mut expected = previous.unwrap();
                expected.verdict = verdict;
                assert_eq!(state, expected, "seed={seed} prefix={}", i + 1);
            }
            previous = Some(state);
        }
        let held = previous.unwrap();
        assert!(held.held && held.eligible.is_empty());
        assert_eq!(held.delays, 4);
        assert_eq!(held.issued.len(), 7);
        assert_eq!(held.joins, [9]);
        assert_eq!(held.phase, ReadyDecision);
    }
}
