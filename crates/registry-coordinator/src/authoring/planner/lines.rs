// SPDX-License-Identifier: Apache-2.0
//! The sentences that the tool itself writes for staff and owners. They stand
//! together, so that a translation finds all of them here.

use crate::definition::TimeLimit;

/// The result that every question of an owner has beside the owner's answers.
pub(super) const COULD_NOT_DO: &str = "Could not do it";

/// The end of a case that waited for an office until its own limit.
pub(super) const CASE_LIMIT: &str = "The case reached its limit";

/// The automatic notice about a late step of an owner.
pub(super) const TELL: &str = "Tell an office that an answer is late";

pub(super) const NOBODY_TOLD: &str = "Nobody is told when this is late.";

/// What closing a case does while an office still has the task.
pub(super) const CASE_CLOSED: &str = "The case is closed. Nobody is told. Your support can see what is left to do. The office's task stays open, but an answer no longer changes anything.";

/// What keeping a case open does.
pub(super) const KEEPS_WAITING: &str = "The step stays open. A late answer counts if it arrives before the case reaches its limit. Coordinator checks from time to time, so an answer in the last minutes can be missed. The case still closes when it reaches its own limit, also while this step waits.";

/// What happens when only a read names the record that a question is about.
pub(super) const SHARED_ANSWER: &str =
    "Every case about this version of this record gets the same answer.";

/// What the limit of the whole case does.
pub(super) const CASE_LIMIT_CLOSES: &str =
    "The case closes when it reaches this limit, also while a step keeps waiting for an office.";

/// What the office that gets the notice can see.
pub(super) const NOTICE: &str = "The notice is a fixed text and cannot say which case is late.";

/// The last sentence of the task when its owner set a time. Coordinator counts
/// from the day the request is made and not from the day somebody reads it.
pub(super) fn answer_within(limit: TimeLimit) -> String {
    format!(
        "Please answer within {} of the date of this request.",
        elapsed(limit)
    )
}

/// A time in the largest unit that divides it, or in the calendar unit that
/// its author wrote.
pub(super) fn elapsed(limit: TimeLimit) -> String {
    let seconds = match limit {
        TimeLimit::Seconds(seconds) => seconds,
        TimeLimit::Calendar(_) => return limit.to_string(),
    };
    let units = [(86_400, "day"), (3_600, "hour"), (60, "minute")];
    let whole = |(unit, _): &(u32, &str)| seconds.is_multiple_of(*unit);
    let (unit, name) = units.into_iter().find(whole).unwrap_or((1, "second"));
    match seconds / unit {
        1 => format!("1 {name}"),
        count => format!("{count} {name}s"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_time_is_written_in_its_largest_whole_unit() {
        for (seconds, words) in [
            (864_000, "10 days"),
            (86_400, "1 day"),
            (129_600, "36 hours"),
            (3_600, "1 hour"),
            (5_400, "90 minutes"),
            (60, "1 minute"),
            (61, "61 seconds"),
            (1, "1 second"),
        ] {
            assert_eq!(elapsed(TimeLimit::Seconds(seconds)), words);
        }
        assert_eq!(
            answer_within(TimeLimit::Seconds(864_000)),
            "Please answer within 10 days of the date of this request."
        );
        let month = serde_json::from_value(serde_json::json!({"months": 1})).unwrap();
        assert_eq!(
            answer_within(TimeLimit::Calendar(month)),
            "Please answer within 1 month of the date of this request."
        );
    }
}
