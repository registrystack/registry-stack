// SPDX-License-Identifier: Apache-2.0
//! The brake of the lanes: a service that is down gets one try at a time.
//!
//! Without it, every due step of a service that is down uses its attempts, and
//! every command that ends in doubt goes to a person. After three failures in a
//! row the claim leaves the steps of the connection out, so they stay as they
//! are. One step tries after a pause. The first clear answer ends it.
//!
//! A service can answer reads and hang on its work, so the two are counted
//! apart. Failed reads hold both back, and failed work holds back only work.
//!
//! A case can also fail because of its content. So every second try takes the
//! newest step: a correct case never waits until all faulty ones have tried.
//!
//! The brake lives in the memory of one process and starts open.

use crate::protocol::{CallOutcome, CompletionObservation, Operation, SubmitFailure};
use std::{collections::BTreeMap, time::Duration};
use tokio::time::Instant;

/// Failures in a row that pause a connection.
const FAILURES: u32 = 3;
/// The pause before each try. The last one repeats.
pub(crate) const PAUSES: &[Duration] = &[
    Duration::from_secs(30),
    Duration::from_secs(60),
    Duration::from_secs(120),
    Duration::from_secs(240),
    Duration::from_secs(300),
];
/// The place in the list of the longest pause after an answer that cannot be
/// used. The content of the case can be the reason, so the others wait less.
const LONGEST_AFTER_AN_ANSWER: usize = 3;

/// What a step wants from the service of its connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Asks {
    Read,
    Work,
}

impl Asks {
    /// The value of the column `jobs.pausable`.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Work => "work",
        }
    }

    pub(crate) fn parse(text: &str) -> Option<Self> {
        [Self::Read, Self::Work]
            .into_iter()
            .find(|asks| asks.as_str() == text)
    }
}

/// How a service replied to one attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Reply {
    /// An answer that says what happened, also a refusal.
    Clear,
    /// The service is there, but its answer cannot be used. The content of the
    /// case can be the reason.
    Unclear,
    /// No answer, or one of a gateway whose service is away.
    Missing,
}

/// What one attempt learned about the service that it asked.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Heard {
    pub(crate) reply: Reply,
    pub(crate) asked: Asks,
}

/// Codes that this process decided without the service.
const NOBODY_ASKED: &[&str] = &[
    "action-contract-missing",
    "credential-configuration",
    "credential-refused",
    "decision-invalid-command",
    "evidence-unavailable",
    "external-destination-refused",
    "external-invalid-command",
    "invalid-command",
    "operation-unbound",
    "prepared-command-mismatch",
    "protected-state-invalid",
];

/// Codes of an answer that arrived and cannot be used.
const UNUSABLE: &[&str] = &[
    "completion-interpretation-failed",
    "completion-invalid-response",
    "decision-invalid-response",
    "external-interpretation-failed",
    "external-invalid-response",
    "external-redirect",
    "external-response-too-complex",
    "external-response-too-large",
    "external-uncertain",
    "function-answer-encoded",
    "invalid-response",
    "payment-invalid-response",
];

/// The reply behind the code of a refusal or a doubt, or `otherwise`.
fn of_code(code: &str, otherwise: Reply) -> Option<Reply> {
    if NOBODY_ASKED.contains(&code) {
        None
    } else if UNUSABLE.contains(&code) {
        Some(Reply::Unclear)
    } else {
        Some(otherwise)
    }
}

/// A service that asks for a pause is there.
fn later(code: &str) -> Option<Reply> {
    if matches!(code, "rate-limited" | "external-rate-limited") {
        Some(Reply::Clear)
    } else {
        Some(Reply::Missing)
    }
}

/// How the service replied to a call, or `None` when it was not asked.
pub(crate) fn replied(operation: Operation, outcome: &CallOutcome) -> Option<Reply> {
    match outcome {
        // An outside read hands also the reply of a failing server on.
        CallOutcome::Success(reply) if operation == Operation::ExternalGet => {
            Some(match reply["status"].as_u64() {
                Some(502..=504) => Reply::Missing,
                Some(500..) => Reply::Unclear,
                _ => Reply::Clear,
            })
        }
        CallOutcome::Success(_)
        | CallOutcome::DeclaredRefusal(_)
        | CallOutcome::SubmitFailed(SubmitFailure::DeclaredRefusal(_))
        | CallOutcome::ReceiptExpired
        | CallOutcome::InForceAmbiguous(_) => Some(Reply::Clear),
        CallOutcome::Refused { code }
        | CallOutcome::SubmitFailed(SubmitFailure::Refused { code }) => of_code(code, Reply::Clear),
        CallOutcome::Retryable { code, .. }
        | CallOutcome::SubmitFailed(SubmitFailure::Retryable { code, .. }) => later(code),
        CallOutcome::Uncertain { code } | CallOutcome::UncertainRetryable { code, .. } => {
            of_code(code, Reply::Missing)
        }
    }
}

/// The same for the read of a wait. `None` is a read that ran out of time.
pub(crate) fn observed(read: Option<&CompletionObservation>) -> Option<Reply> {
    match read {
        None => Some(Reply::Missing),
        Some(CompletionObservation::Settled(_) | CompletionObservation::Pending { .. }) => {
            Some(Reply::Clear)
        }
        Some(CompletionObservation::Retryable { code, .. }) => later(code),
        Some(CompletionObservation::Hold { code }) => of_code(code, Reply::Clear),
        Some(CompletionObservation::Followed { read, .. }) => observed(Some(read)),
    }
}

/// What the end of a step changed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Change {
    Paused,
    Resumed,
}

/// What the next claim does with the steps of a connection that ask for this.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Rule {
    HoldBack,
    /// The next one is a try, and it is the turn of the newest.
    NewestFirst,
}

/// The pauses that a step is the one try of.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Tries {
    reads: bool,
    work: bool,
}

/// The failures in a row of the reads, or of the work, of one connection.
#[derive(Debug, Default)]
struct Row {
    failures: u32,
    pause: Option<Pause>,
}

#[derive(Debug)]
struct Pause {
    /// The place of this pause in the list, from one.
    number: usize,
    until: Instant,
    /// Whether the one try is out.
    trying: bool,
    /// Whether the newest step makes the next try, and not the oldest.
    newest: bool,
}

impl Pause {
    fn holds(&self, now: Instant) -> bool {
        self.trying || now < self.until
    }
}

impl Row {
    fn holds(&self, now: Instant) -> bool {
        self.pause.as_ref().is_some_and(|pause| pause.holds(now))
    }

    /// Whether the step that is claimed now is the one try.
    fn claimed(&mut self) -> bool {
        self.pause
            .as_mut()
            .is_some_and(|pause| !std::mem::replace(&mut pause.trying, true))
    }

    fn failed(&mut self, now: Instant, pauses: &[Duration]) {
        if self.pause.is_some() {
            return;
        }
        self.failures += 1;
        if self.failures >= FAILURES {
            self.pause = Some(Pause {
                number: 1,
                until: now + length(pauses, 1),
                trying: false,
                newest: false,
            });
        }
    }
}

#[derive(Debug, Default)]
struct Connection {
    reads: Row,
    work: Row,
}

impl Connection {
    fn paused(&self) -> bool {
        self.reads.pause.is_some() || self.work.pause.is_some()
    }

    fn rule(&self, asks: Asks, now: Instant) -> Option<Rule> {
        // A step of work is the try of both pauses, and the reads decide first.
        let (held, pause) = match asks {
            Asks::Read => (self.reads.holds(now), self.reads.pause.as_ref()),
            Asks::Work => (
                self.reads.holds(now) || self.work.holds(now),
                self.reads.pause.as_ref().or(self.work.pause.as_ref()),
            ),
        };
        if held {
            return Some(Rule::HoldBack);
        }
        pause
            .is_some_and(|pause| pause.newest)
            .then_some(Rule::NewestFirst)
    }
}

/// The failures in a row of each configured connection.
#[derive(Debug)]
pub(crate) struct Brake {
    pauses: &'static [Duration],
    connections: BTreeMap<String, Connection>,
}

impl Brake {
    pub(crate) fn new<'a>(
        connections: impl Iterator<Item = &'a String>,
        pauses: &'static [Duration],
    ) -> Self {
        Self {
            pauses,
            connections: connections
                .map(|name| (name.clone(), Connection::default()))
                .collect(),
        }
    }

    /// What the next claim has to observe.
    pub(crate) fn rules(&self, now: Instant) -> impl Iterator<Item = (&str, Asks, Rule)> {
        self.connections.iter().flat_map(move |(name, connection)| {
            [Asks::Read, Asks::Work]
                .into_iter()
                .filter_map(move |asks| Some((name.as_str(), asks, connection.rule(asks, now)?)))
        })
    }

    /// A step that the brake can hold back was claimed.
    pub(crate) fn claimed(&mut self, connection: &str, asks: Asks) -> Tries {
        let Some(connection) = self.connections.get_mut(connection) else {
            return Tries::default();
        };
        Tries {
            reads: connection.reads.claimed(),
            work: asks == Asks::Work && connection.work.claimed(),
        }
    }

    /// A step has ended. Only the failure of a try moves the next try: the
    /// steps that are never held back, and the calls that were out already,
    /// must not take it away from the others. A try that asked nobody leaves
    /// its place to the next step at once.
    pub(crate) fn ended(
        &mut self,
        connection: &str,
        tries: Tries,
        heard: Option<Heard>,
        now: Instant,
    ) -> Option<Change> {
        let connection = self.connections.get_mut(connection)?;
        let before = connection.paused();
        for (row, tried) in [
            (&mut connection.reads, tries.reads),
            (&mut connection.work, tries.work),
        ] {
            let Some(pause) = row.pause.as_mut().filter(|_| tried) else {
                continue;
            };
            pause.trying = false;
            match heard.map(|heard| heard.reply) {
                None | Some(Reply::Clear) => continue,
                Some(Reply::Unclear) => {
                    pause.number = (pause.number + 1).min(LONGEST_AFTER_AN_ANSWER);
                }
                Some(Reply::Missing) => pause.number += 1,
            }
            pause.until = now + length(self.pauses, pause.number);
            pause.newest = !pause.newest;
        }
        let Heard { reply, asked } = heard?;
        match (reply, asked) {
            // A service that works also answers reads, but not the reverse.
            (Reply::Clear, Asks::Work) => *connection = Connection::default(),
            (Reply::Clear, Asks::Read) => connection.reads = Row::default(),
            (_, Asks::Work) => connection.work.failed(now, self.pauses),
            (_, Asks::Read) => connection.reads.failed(now, self.pauses),
        }
        match (before, connection.paused()) {
            (false, true) => Some(Change::Paused),
            (true, false) => Some(Change::Resumed),
            _ => None,
        }
    }
}

fn length(pauses: &[Duration], number: usize) -> Duration {
    pauses[number.min(pauses.len()) - 1]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::DeclaredRefusal;
    use serde_json::json;
    use std::collections::BTreeSet;
    use Asks::{Read, Work};
    use Reply::{Clear, Missing, Unclear};
    use Rule::{HoldBack, NewestFirst};

    const NO_TRY: Tries = Tries {
        reads: false,
        work: false,
    };

    fn heard(reply: Reply, asked: Asks) -> Option<Heard> {
        Some(Heard { reply, asked })
    }

    fn brake() -> Brake {
        Brake::new(["tax", "land"].map(str::to_owned).iter(), PAUSES)
    }

    /// The rules of the connection `tax`. No test touches the other one.
    fn rules(brake: &Brake, now: Instant) -> Vec<(Asks, Rule)> {
        let rules = brake.rules(now).map(|(connection, asks, rule)| {
            assert_eq!(connection, "tax", "the other service goes on");
            (asks, rule)
        });
        rules.collect()
    }

    fn seconds(count: u64) -> Duration {
        Duration::from_secs(count)
    }

    /// A brake with a pause that begins at `now`, after three failures.
    fn paused(reply: Reply, asked: Asks, now: Instant) -> Brake {
        let mut brake = brake();
        let failure = heard(reply, asked);
        assert_eq!(brake.ended("tax", NO_TRY, failure, now), None);
        assert_eq!(brake.ended("tax", NO_TRY, failure, now), None);
        assert_eq!(rules(&brake, now), []);
        assert_eq!(
            brake.ended("tax", NO_TRY, failure, now),
            Some(Change::Paused)
        );
        brake
    }

    #[test]
    fn three_failures_leave_one_try_after_each_pause() {
        let mut now = Instant::now();
        let mut brake = paused(Missing, Work, now);
        let mut newest = false;
        for pause in [30, 60, 120, 240, 300, 300, 300] {
            now += seconds(pause) - Duration::from_millis(1);
            assert_eq!(rules(&brake, now), [(Work, HoldBack)]);
            now += Duration::from_millis(1);
            // The oldest and the newest step take turns.
            let turn: &[_] = if newest { &[(Work, NewestFirst)] } else { &[] };
            assert_eq!(rules(&brake, now), turn);
            newest = !newest;
            let tries = brake.claimed("tax", Work);
            assert_ne!(tries, NO_TRY);
            let much_later = now + seconds(900);
            assert_eq!(rules(&brake, much_later), [(Work, HoldBack)], "one try");
            // The pause counts from the end of the try.
            now += seconds(120);
            assert_eq!(brake.ended("tax", tries, heard(Missing, Work), now), None);
        }
    }

    #[test]
    fn an_unusable_answer_makes_the_pause_two_minutes_at_most() {
        let mut now = Instant::now();
        let mut brake = paused(Unclear, Work, now);
        // No answer at all makes it longer, and an unusable answer ends that.
        for (pause, reply) in [
            (30, Unclear),
            (60, Unclear),
            (120, Unclear),
            (120, Unclear),
            (120, Missing),
            (240, Missing),
            (300, Unclear),
            (120, Unclear),
        ] {
            now += seconds(pause) - Duration::from_millis(1);
            assert_eq!(rules(&brake, now), [(Work, HoldBack)]);
            now += Duration::from_millis(1);
            assert_ne!(rules(&brake, now), [(Work, HoldBack)]);
            let tries = brake.claimed("tax", Work);
            assert_eq!(brake.ended("tax", tries, heard(reply, Work), now), None);
        }
    }

    #[test]
    fn a_clear_answer_ends_the_pause_and_the_row() {
        let now = Instant::now();
        let mut brake = paused(Missing, Work, now);
        let tries = brake.claimed("tax", Work);
        assert_eq!(
            brake.ended("tax", tries, heard(Clear, Work), now),
            Some(Change::Resumed)
        );
        assert_eq!(rules(&brake, now), []);
        assert_eq!(brake.claimed("tax", Work), NO_TRY, "no try any more");
        // The row starts again, and an answer in it does, too.
        for reply in [Missing, Unclear, Clear, Unclear, Missing] {
            assert_eq!(brake.ended("tax", NO_TRY, heard(reply, Work), now), None);
        }
    }

    #[test]
    fn failed_work_holds_no_read_back_and_its_answer_ends_no_pause_of_work() {
        let now = Instant::now();
        let mut brake = paused(Missing, Work, now);
        for _ in 0..4 {
            assert_eq!(rules(&brake, now), [(Work, HoldBack)]);
            assert_eq!(brake.claimed("tax", Read), NO_TRY);
        }
        for _ in 0..4 {
            assert_eq!(brake.ended("tax", NO_TRY, heard(Clear, Read), now), None);
        }
        assert_eq!(rules(&brake, now), [(Work, HoldBack)]);
    }

    #[test]
    fn failed_reads_hold_the_work_back_too_and_an_answered_read_ends_it() {
        let now = Instant::now();
        let mut brake = paused(Missing, Read, now);
        assert_eq!(rules(&brake, now), [(Read, HoldBack), (Work, HoldBack)]);
        assert_eq!(
            brake.ended("tax", NO_TRY, heard(Clear, Read), now),
            Some(Change::Resumed)
        );
        // One step tries, whatever it asks for.
        let mut brake = paused(Missing, Read, now);
        let now = now + seconds(30);
        assert_eq!(rules(&brake, now), []);
        let tries = brake.claimed("tax", Work);
        assert_eq!(rules(&brake, now), [(Read, HoldBack), (Work, HoldBack)]);
        assert_eq!(brake.ended("tax", tries, heard(Missing, Work), now), None);
        let now = now + seconds(60);
        assert_eq!(
            rules(&brake, now),
            [(Read, NewestFirst), (Work, NewestFirst)]
        );
    }

    #[test]
    fn reads_and_work_are_counted_apart() {
        let now = Instant::now();
        let mut brake = brake();
        for asked in [Work, Work, Read, Read] {
            assert_eq!(brake.ended("tax", NO_TRY, heard(Missing, asked), now), None);
        }
        // The reads recover, and the row of the work stays.
        assert_eq!(brake.ended("tax", NO_TRY, heard(Clear, Read), now), None);
        assert_eq!(brake.ended("tax", NO_TRY, heard(Missing, Read), now), None);
        assert_eq!(rules(&brake, now), []);
        assert_eq!(
            brake.ended("tax", NO_TRY, heard(Missing, Work), now),
            Some(Change::Paused)
        );
        // With both paused, an answer to a read frees the reads only.
        for _ in 0..2 {
            assert_eq!(brake.ended("tax", NO_TRY, heard(Missing, Read), now), None);
        }
        assert_eq!(rules(&brake, now), [(Read, HoldBack), (Work, HoldBack)]);
        assert_eq!(brake.ended("tax", NO_TRY, heard(Clear, Read), now), None);
        assert_eq!(rules(&brake, now), [(Work, HoldBack)]);
        assert_eq!(
            brake.ended("tax", NO_TRY, heard(Clear, Work), now),
            Some(Change::Resumed)
        );
    }

    #[test]
    fn a_try_that_asked_nobody_leaves_its_place_to_the_next_step() {
        let now = Instant::now();
        let mut brake = paused(Missing, Work, now);
        let now = now + seconds(30);
        let tries = brake.claimed("tax", Work);
        assert_eq!(brake.ended("tax", tries, None, now), None);
        assert_eq!(rules(&brake, now), []);
        assert_ne!(brake.claimed("tax", Work), NO_TRY);
    }

    #[test]
    fn only_the_try_makes_a_pause_longer() {
        let now = Instant::now();
        let mut brake = paused(Missing, Work, now);
        let failure = heard(Missing, Work);
        for _ in 0..20 {
            assert_eq!(brake.ended("tax", NO_TRY, failure, now), None);
        }
        assert_eq!(rules(&brake, now + seconds(30)), []);
        // While the try is out, the failure of another step does not end it.
        let tries = brake.claimed("tax", Work);
        let later = now + seconds(31);
        assert_eq!(brake.ended("tax", NO_TRY, failure, later), None);
        assert_eq!(rules(&brake, later), [(Work, HoldBack)]);
        assert_eq!(brake.ended("tax", tries, failure, later), None);
        assert_eq!(rules(&brake, later + seconds(59)), [(Work, HoldBack)]);
        assert_eq!(rules(&brake, later + seconds(60)), [(Work, NewestFirst)]);
    }

    #[test]
    fn a_connection_that_is_not_configured_is_never_paused() {
        let now = Instant::now();
        let mut brake = brake();
        for _ in 0..5 {
            assert_eq!(brake.ended("?", NO_TRY, heard(Missing, Work), now), None);
        }
        assert_eq!(rules(&brake, now), []);
        assert_eq!(brake.claimed("?", Work), NO_TRY);
    }

    #[test]
    fn a_doubt_is_a_failure_and_a_refusal_is_an_answer() {
        let retryable = |code: &str| CallOutcome::Retryable {
            code: code.to_owned(),
            retry_after: None,
        };
        let refused = |code: &str| CallOutcome::Refused {
            code: code.to_owned(),
        };
        let uncertain = |code: &str| CallOutcome::Uncertain {
            code: code.to_owned(),
        };
        for (place, (outcome, expected)) in [
            (CallOutcome::Success(json!({"id":"1"})), Some(Clear)),
            (
                CallOutcome::DeclaredRefusal(DeclaredRefusal::new("not-eligible").unwrap()),
                Some(Clear),
            ),
            (CallOutcome::ReceiptExpired, Some(Clear)),
            (refused("product-refused"), Some(Clear)),
            (refused("product-not-found"), Some(Clear)),
            (refused("invalid-response"), Some(Unclear)),
            (refused("external-redirect"), Some(Unclear)),
            (retryable("rate-limited"), Some(Clear)),
            (retryable("external-rate-limited"), Some(Clear)),
            (retryable("transport-unavailable"), Some(Missing)),
            (retryable("external-unavailable"), Some(Missing)),
            (retryable("credential-unavailable"), Some(Missing)),
            (retryable("attempt-timeout"), Some(Missing)),
            (uncertain("attempt-timeout"), Some(Missing)),
            (uncertain("transport-uncertain"), Some(Missing)),
            (uncertain("payment-unknown"), Some(Missing)),
            (uncertain("external-uncertain"), Some(Unclear)),
            (uncertain("external-interpretation-failed"), Some(Unclear)),
            (
                CallOutcome::UncertainRetryable {
                    code: "external-unavailable".to_owned(),
                    retry_after: None,
                },
                Some(Missing),
            ),
            (refused("invalid-command"), None),
            (refused("decision-invalid-command"), None),
            (refused("credential-refused"), None),
            (refused("protected-state-invalid"), None),
        ]
        .into_iter()
        .enumerate()
        {
            assert_eq!(
                replied(Operation::SubmitMessage, &outcome),
                expected,
                "entry {place}"
            );
        }
        for (operation, status, expected) in [
            (Operation::ExternalGet, 404, Clear),
            (Operation::ExternalGet, 500, Unclear),
            (Operation::ExternalGet, 503, Missing),
            // Here the author of the result chose the name.
            (Operation::ExternalCommand, 503, Clear),
        ] {
            let reply = CallOutcome::Success(json!({"status":status}));
            assert_eq!(replied(operation, &reply), Some(expected));
        }
    }

    #[test]
    fn the_read_of_a_wait_counts_like_a_call() {
        let retryable = |code: &str| CompletionObservation::Retryable {
            code: code.to_owned(),
            retry_after: None,
        };
        let hold = |code: &str| CompletionObservation::Hold {
            code: code.to_owned(),
        };
        assert_eq!(observed(None), Some(Missing));
        for (read, expected) in [
            (
                CompletionObservation::Pending { retry_after: None },
                Some(Clear),
            ),
            (CompletionObservation::Settled(json!({})), Some(Clear)),
            (retryable("completion-unavailable"), Some(Missing)),
            (retryable("rate-limited"), Some(Clear)),
            (hold("completion-invalid-response"), Some(Unclear)),
            (hold("product-refused"), Some(Clear)),
            (hold("operation-unbound"), None),
        ] {
            assert_eq!(observed(Some(&read)), expected);
        }
    }

    /// Codes of a refusal that the service gave, or that follows from what it
    /// answered.
    const ANSWERS: &[&str] = &[
        "action-contract-changed",
        "action-unavailable",
        "decision-refused",
        "external-receipt-refused",
        "external-unusable-retry-after",
        "payment-correlation-mismatch",
        "payment-unknown",
        "product-forbidden",
        "product-not-found",
        "product-refused",
        "review-result-expired",
        "target-conditions-mismatch",
    ];

    /// A code that somebody adds to an adapter has to be put into one of the
    /// lists here, so that it does not count as an answer by accident.
    #[test]
    fn every_refusal_of_the_adapters_is_in_one_list() {
        let mut found = BTreeSet::new();
        for source in [
            include_str!("adapters.rs"),
            include_str!("breg_action.rs"),
            include_str!("breg_proposal.rs"),
            include_str!("decision.rs"),
            include_str!("evidence.rs"),
            include_str!("external_http.rs"),
            include_str!("protocol.rs"),
            include_str!("read_in_force.rs"),
            include_str!("record_read.rs"),
            include_str!("review.rs"),
        ] {
            let program = source.split("\nmod tests {").next().unwrap();
            for text in program.split("refused(\"").skip(1) {
                found.insert(text.split('"').next().unwrap());
            }
        }
        assert!(found.len() > 20, "{found:?}");
        for code in found {
            let lists = [ANSWERS, NOBODY_ASKED, UNUSABLE];
            let named = lists.iter().filter(|list| list.contains(&code)).count();
            assert_eq!(named, 1, "{code}");
        }
    }
}
