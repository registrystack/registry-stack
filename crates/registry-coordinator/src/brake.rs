// SPDX-License-Identifier: Apache-2.0
//! The brake of the lanes: a service that is down gets one try at a time.
//!
//! Without it, every due step of a service that is down uses its attempts, and
//! every command that ends in doubt goes to a person. After three failures in a
//! row the claim leaves the steps of the connection out, so they stay as they
//! are. One step tries after a pause. The first clear answer ends it.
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

/// What one attempt learned about the service that it asked.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Heard {
    /// A clear answer, also a refusal. Otherwise the service did not answer, or
    /// what it did is in doubt.
    pub(crate) answered: bool,
    /// Whether the attempt asked for work and not only for a read. A service
    /// can answer reads and hang on its work.
    pub(crate) work: bool,
}

/// Codes of a refusal that this process decided without the service.
const NOBODY_ASKED: &[&str] = &[
    "action-contract-missing",
    "credential-configuration",
    "credential-refused",
    "evidence-unavailable",
    "external-destination-refused",
    "external-invalid-command",
    "invalid-command",
    "operation-unbound",
    "prepared-command-mismatch",
];

fn refusal(code: &str) -> Option<bool> {
    (!NOBODY_ASKED.contains(&code)).then_some(true)
}

/// A service that asks for a pause is there.
fn later(code: &str) -> Option<bool> {
    Some(matches!(code, "rate-limited" | "external-rate-limited"))
}

/// Whether the outcome of a call is a clear answer of the service, or `None`
/// when the service was not asked.
pub(crate) fn answered(operation: Operation, outcome: &CallOutcome) -> Option<bool> {
    match outcome {
        // An outside read hands also the reply of a failing server on.
        CallOutcome::Success(reply) if operation == Operation::ExternalGet => {
            Some(reply["status"].as_u64().is_none_or(|status| status < 500))
        }
        CallOutcome::Success(_)
        | CallOutcome::DeclaredRefusal(_)
        | CallOutcome::SubmitFailed(SubmitFailure::DeclaredRefusal(_))
        | CallOutcome::ReceiptExpired
        | CallOutcome::InForceAmbiguous(_) => Some(true),
        CallOutcome::Refused { code }
        | CallOutcome::SubmitFailed(SubmitFailure::Refused { code }) => refusal(code),
        CallOutcome::Retryable { code, .. }
        | CallOutcome::SubmitFailed(SubmitFailure::Retryable { code, .. }) => later(code),
        CallOutcome::Uncertain { .. } | CallOutcome::UncertainRetryable { .. } => Some(false),
    }
}

/// The same for the read of a wait. `None` is a read that ran out of time.
pub(crate) fn observed(read: Option<&CompletionObservation>) -> Option<bool> {
    match read {
        None => Some(false),
        Some(CompletionObservation::Settled(_) | CompletionObservation::Pending { .. }) => {
            Some(true)
        }
        Some(CompletionObservation::Retryable { code, .. }) => later(code),
        Some(CompletionObservation::Hold { code }) => refusal(code),
        Some(CompletionObservation::Followed { read, .. }) => observed(Some(read)),
    }
}

/// What the end of a step changed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Change {
    Paused,
    Resumed,
}

#[derive(Debug, Default)]
struct Row {
    failures: u32,
    /// Whether work failed in this row, and not only reads.
    work: bool,
    pause: Option<Pause>,
}

#[derive(Debug)]
struct Pause {
    /// How many pauses there were, this one included.
    number: usize,
    until: Instant,
    /// Whether the one try is out.
    trying: bool,
}

/// The failures in a row of each configured connection.
#[derive(Debug)]
pub(crate) struct Brake {
    pauses: &'static [Duration],
    rows: BTreeMap<String, Row>,
}

impl Brake {
    pub(crate) fn new<'a>(
        connections: impl Iterator<Item = &'a String>,
        pauses: &'static [Duration],
    ) -> Self {
        Self {
            pauses,
            rows: connections
                .map(|name| (name.clone(), Row::default()))
                .collect(),
        }
    }

    /// The connections whose steps the next claim holds back.
    pub(crate) fn holding(&self, now: Instant) -> impl Iterator<Item = &str> {
        self.rows
            .iter()
            .filter(move |(_, row)| {
                row.pause
                    .as_ref()
                    .is_some_and(|pause| pause.trying || now < pause.until)
            })
            .map(|(name, _)| name.as_str())
    }

    /// A step that the brake can hold back was claimed. The answer says whether
    /// it is the one try of a paused connection.
    pub(crate) fn claimed(&mut self, connection: &str) -> bool {
        let pause = self
            .rows
            .get_mut(connection)
            .and_then(|row| row.pause.as_mut());
        match pause {
            Some(pause) => !std::mem::replace(&mut pause.trying, true),
            None => false,
        }
    }

    /// A step has ended. Only the failure of the try makes a pause longer: the
    /// steps that are never held back, and the calls that were out already,
    /// must not take the next try away from the others. A try that asked nobody
    /// leaves its place to the next step at once.
    pub(crate) fn ended(
        &mut self,
        connection: &str,
        tried: bool,
        heard: Option<Heard>,
        now: Instant,
    ) -> Option<Change> {
        let row = self.rows.get_mut(connection)?;
        if let Some(pause) = row.pause.as_mut().filter(|_| tried) {
            pause.trying = false;
        }
        let heard = heard?;
        if heard.answered {
            if row.work && !heard.work {
                return None;
            }
            let paused = std::mem::take(row).pause.is_some();
            return paused.then_some(Change::Resumed);
        }
        row.work |= heard.work;
        match &mut row.pause {
            Some(pause) if tried => {
                pause.number += 1;
                pause.until = now + length(self.pauses, pause.number);
                None
            }
            Some(_) => None,
            None => {
                row.failures += 1;
                if row.failures < FAILURES {
                    return None;
                }
                row.pause = Some(Pause {
                    number: 1,
                    until: now + length(self.pauses, 1),
                    trying: false,
                });
                Some(Change::Paused)
            }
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

    const WORK_FAILED: Option<Heard> = Some(Heard {
        answered: false,
        work: true,
    });
    const WORK_ANSWERED: Option<Heard> = Some(Heard {
        answered: true,
        work: true,
    });
    const READ_FAILED: Option<Heard> = Some(Heard {
        answered: false,
        work: false,
    });
    const READ_ANSWERED: Option<Heard> = Some(Heard {
        answered: true,
        work: false,
    });

    fn brake() -> Brake {
        Brake::new(["tax", "land"].map(str::to_owned).iter(), PAUSES)
    }

    fn holds(brake: &Brake, now: Instant) -> Vec<&str> {
        brake.holding(now).collect()
    }

    fn seconds(count: u64) -> Duration {
        Duration::from_secs(count)
    }

    /// A brake with a pause that begins at `now`, after three times `heard`.
    fn paused(heard: Option<Heard>, now: Instant) -> Brake {
        let mut brake = brake();
        assert_eq!(brake.ended("tax", false, heard, now), None);
        assert_eq!(brake.ended("tax", false, heard, now), None);
        assert_eq!(holds(&brake, now), Vec::<&str>::new());
        assert_eq!(brake.ended("tax", false, heard, now), Some(Change::Paused));
        brake
    }

    #[test]
    fn three_failures_leave_one_try_after_each_pause() {
        let mut now = Instant::now();
        let mut brake = paused(WORK_FAILED, now);
        for pause in [30, 60, 120, 240, 300, 300, 300] {
            now += seconds(pause) - Duration::from_millis(1);
            assert_eq!(holds(&brake, now), ["tax"], "the other service goes on");
            now += Duration::from_millis(1);
            assert_eq!(holds(&brake, now), Vec::<&str>::new());
            assert!(brake.claimed("tax"));
            assert_eq!(holds(&brake, now + seconds(900)), ["tax"], "one try");
            // The pause counts from the end of the try.
            now += seconds(120);
            assert_eq!(brake.ended("tax", true, WORK_FAILED, now), None);
        }
    }

    #[test]
    fn a_clear_answer_ends_the_pause_and_the_row() {
        let now = Instant::now();
        let mut brake = paused(WORK_FAILED, now);
        assert!(brake.claimed("tax"));
        assert_eq!(
            brake.ended("tax", true, WORK_ANSWERED, now),
            Some(Change::Resumed)
        );
        assert_eq!(holds(&brake, now), Vec::<&str>::new());
        assert!(!brake.claimed("tax"), "nothing is a try any more");
        // The row starts again, and an answer in it does, too.
        for heard in [
            WORK_FAILED,
            WORK_FAILED,
            WORK_ANSWERED,
            WORK_FAILED,
            WORK_FAILED,
        ] {
            assert_eq!(brake.ended("tax", false, heard, now), None);
        }
    }

    #[test]
    fn an_answer_to_a_read_does_not_prove_that_work_goes_on() {
        let now = Instant::now();
        let mut brake = paused(WORK_FAILED, now);
        assert_eq!(brake.ended("tax", false, READ_ANSWERED, now), None);
        assert_eq!(holds(&brake, now), ["tax"]);
        // A read as the try says nothing, so the next step tries at once.
        let now = now + seconds(30);
        assert!(brake.claimed("tax"));
        assert_eq!(brake.ended("tax", true, READ_ANSWERED, now), None);
        assert_eq!(holds(&brake, now), Vec::<&str>::new());
        assert!(brake.claimed("tax"));

        let mut brake = paused(READ_FAILED, now);
        assert_eq!(
            brake.ended("tax", false, READ_ANSWERED, now),
            Some(Change::Resumed)
        );
        // Work that fails during the pause raises what an answer must prove.
        let mut brake = paused(READ_FAILED, now);
        assert_eq!(brake.ended("tax", false, WORK_FAILED, now), None);
        assert_eq!(brake.ended("tax", false, READ_ANSWERED, now), None);
        assert_eq!(
            brake.ended("tax", false, WORK_ANSWERED, now),
            Some(Change::Resumed)
        );
    }

    #[test]
    fn a_try_that_asked_nobody_leaves_its_place_to_the_next_step() {
        let now = Instant::now();
        let mut brake = paused(WORK_FAILED, now);
        let now = now + seconds(30);
        assert!(brake.claimed("tax"));
        assert_eq!(brake.ended("tax", true, None, now), None);
        assert_eq!(holds(&brake, now), Vec::<&str>::new());
        assert!(brake.claimed("tax"));
    }

    #[test]
    fn only_the_try_makes_a_pause_longer() {
        let now = Instant::now();
        let mut brake = paused(WORK_FAILED, now);
        for _ in 0..20 {
            assert_eq!(brake.ended("tax", false, WORK_FAILED, now), None);
        }
        assert_eq!(holds(&brake, now + seconds(30)), Vec::<&str>::new());
        // While the try is out, the failure of another step does not end it.
        assert!(brake.claimed("tax"));
        let later = now + seconds(31);
        assert_eq!(brake.ended("tax", false, WORK_FAILED, later), None);
        assert_eq!(holds(&brake, later), ["tax"]);
        assert_eq!(brake.ended("tax", true, WORK_FAILED, later), None);
        assert_eq!(holds(&brake, later + seconds(59)), ["tax"]);
        assert_eq!(holds(&brake, later + seconds(60)), Vec::<&str>::new());
    }

    #[test]
    fn a_connection_that_is_not_configured_is_never_paused() {
        let now = Instant::now();
        let mut brake = brake();
        for _ in 0..5 {
            assert_eq!(brake.ended("?", false, WORK_FAILED, now), None);
        }
        assert_eq!(holds(&brake, now), Vec::<&str>::new());
        assert!(!brake.claimed("?"));
    }

    #[test]
    fn a_doubt_is_a_failure_and_a_refusal_is_an_answer() {
        let code = |code: &str| code.to_owned();
        let retryable = |name: &str| CallOutcome::Retryable {
            code: code(name),
            retry_after: None,
        };
        let refused = |name: &str| CallOutcome::Refused { code: code(name) };
        for (outcome, expected) in [
            (CallOutcome::Success(json!({"id":"1"})), Some(true)),
            (
                CallOutcome::DeclaredRefusal(DeclaredRefusal::new("not-eligible").unwrap()),
                Some(true),
            ),
            (CallOutcome::ReceiptExpired, Some(true)),
            (refused("product-refused"), Some(true)),
            (refused("product-not-found"), Some(true)),
            (retryable("rate-limited"), Some(true)),
            (retryable("external-rate-limited"), Some(true)),
            (retryable("transport-unavailable"), Some(false)),
            (retryable("external-unavailable"), Some(false)),
            (retryable("credential-unavailable"), Some(false)),
            (retryable("attempt-timeout"), Some(false)),
            (
                CallOutcome::Uncertain {
                    code: code("attempt-timeout"),
                },
                Some(false),
            ),
            (
                CallOutcome::UncertainRetryable {
                    code: code("external-rate-limited"),
                    retry_after: None,
                },
                Some(false),
            ),
            (refused("invalid-command"), None),
            (refused("credential-refused"), None),
        ] {
            assert_eq!(answered(Operation::SubmitMessage, &outcome), expected);
        }
        for (operation, status, expected) in [
            (Operation::ExternalGet, 404, true),
            (Operation::ExternalGet, 503, false),
            // Here the author of the result chose the name.
            (Operation::ExternalCommand, 503, true),
        ] {
            let reply = CallOutcome::Success(json!({"status":status}));
            assert_eq!(answered(operation, &reply), Some(expected));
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
        assert_eq!(observed(None), Some(false));
        for (read, expected) in [
            (
                CompletionObservation::Pending { retry_after: None },
                Some(true),
            ),
            (CompletionObservation::Settled(json!({})), Some(true)),
            (retryable("completion-unavailable"), Some(false)),
            (retryable("rate-limited"), Some(true)),
            (hold("completion-invalid-response"), Some(true)),
            (hold("operation-unbound"), None),
        ] {
            assert_eq!(observed(Some(&read)), expected);
        }
    }
}
