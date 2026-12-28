// SPDX-License-Identifier: Apache-2.0
//! Bounded input scripts shared with the capture driver. No observation,
//! execution state, owner row or returned eligibility drives event selection.
use super::{Event, Event::*, Finding::*, Request::*, Verdict, Verdict::*};

/// All shuffles of the three ordered return lists. Each tuple contains the
/// list lengths and a sequence of indices into [file, site A, site B].
pub fn orders() -> Vec<([u8; 3], Vec<usize>)> {
    fn shuffle(left: [u8; 3], prefix: &mut Vec<usize>, visit: &mut impl FnMut(&[usize])) {
        if left == [0; 3] {
            visit(prefix);
        }
        for i in 0..3 {
            if left[i] > 0 {
                let mut rest = left;
                rest[i] -= 1;
                prefix.push(i);
                shuffle(rest, prefix, visit);
                prefix.pop();
            }
        }
    }

    let mut cases = vec![];
    for a in 1..=3 {
        for b in 1..=3 {
            let passes = [1, a, b];
            shuffle(passes, &mut vec![], &mut |order| {
                cases.push((passes, order.to_vec()))
            });
        }
    }
    cases
}

/// Use two slots and members [1, 2]. The final contradictory reply holds
/// the ready decision. Rejected inputs and duplicates must never release it.
pub fn seeded(seed: u64) -> Vec<(i64, Event, Verdict)> {
    let mut bits = seed;
    let mut draw = || {
        bits = bits.wrapping_mul(6364136223846793005).wrapping_add(1);
        bits >> 32
    };
    let mut script = vec![(0, Issue(3), Accepted), (0, Answer(File, Clear), Accepted)];
    let mut now = 0;
    for pass in 1..=3 {
        let order = if draw() % 2 == 0 { [1, 2] } else { [2, 1] };
        for site in order {
            let task = Visit(site, pass);
            let answer = if pass < 3 { Revisit } else { Clear };
            script.push((now, Answer(task, answer), Accepted));
            for _ in 0..32 {
                // Even both sites' combined jitter stays below two days.
                now += (draw() % 19_997) as i64;
                let (event, verdict) = match draw() % 4 {
                    0 => (Issue(if pass == 3 { 0 } else { 3 }), Accepted),
                    1 => (Answer(task, answer), Duplicate),
                    2 => (Answer(Visit(site, pass + 1), Clear), Rejected),
                    _ => (Answer(Visit(90, 1), Unavailable), Rejected),
                };
                script.push((now, event, verdict));
            }
        }
        if pass < 3 {
            now += 172_800_000;
            script.push((now, Issue(2), Accepted));
        }
    }
    script.push((now, Answer(File, Blocked), Conflict));
    script.push((now, Issue(4), Accepted));
    script
}
