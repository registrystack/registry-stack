// SPDX-License-Identifier: Apache-2.0
//! The sentences that the tool itself writes for staff and owners. They stand
//! together, so that a translation finds all of them here.

use crate::definition::TimeLimit;

/// The result that every question of an owner has beside the owner's answers.
pub(super) const COULD_NOT_DO: &str = "Could not do it";

/// What the office that decides reads when the other office did not answer.
pub(super) const NOT_CHECKED: &str = "Could not do this check";
pub(super) const CLOSED: &str = "Closed without an answer";

/// What it reads when the service shows an answer that this step cannot have.
pub(super) const NOT_ASKED: &str = "This office was not asked.";
pub(super) const NOT_ALWAYS_ASKED: &str =
    "Not every case asks this office, so its answer is not shown here.";

/// The end of a case that waited for an office until its own limit.
pub(super) const CASE_LIMIT: &str = "The case reached its limit";

/// The automatic notice about a late step of an owner.
pub(super) const TELL: &str = "Tell an office that an answer is late";

pub(super) const NOBODY_TOLD: &str = "Nobody is told when this is late.";

/// Who has work left after a case closed because an office was late.
#[derive(Clone, Copy)]
pub(super) enum WorkLeft<'a> {
    /// The office and the work that the ending names.
    With { office: &'a str, work: &'a str },
    /// The ending names no office.
    Nobody,
    /// More than one ending can follow, or none was chosen yet.
    Unknown,
}

/// What closing a case does while an office still has the task.
pub(super) fn case_closes(left: WorkLeft) -> String {
    let left = match left {
        WorkLeft::With { office, work } => {
            let stop = if work.ends_with(['.', '!', '?']) {
                ""
            } else {
                "."
            };
            format!("{office} has this work left: {work}{stop}")
        }
        WorkLeft::Nobody => "No office has the work after that.".to_owned(),
        WorkLeft::Unknown => "Only an office that the ending names has work after that.".to_owned(),
    };
    format!("The case closes. No notice is sent. {left} The task of the office that was asked stays open, but an answer no longer changes anything.")
}

/// What keeping a case open does.
pub(super) const KEEPS_WAITING: &str = "The step stays open. A late answer counts if it arrives before the case reaches its limit. The system looks for an answer from time to time. An answer in the last minutes can be missed. The case still closes when it reaches its own limit, also while this step waits.";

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
    counted(u64::from(seconds / unit), name)
}

fn counted(count: u64, name: &str) -> String {
    match count {
        1 => format!("1 {name}"),
        count => format!("{count} {name}s"),
    }
}

/// A time in whole units, rounded up, for a sentence that says "up to". Small
/// times keep a small unit, so that 25 hours do not become 2 days. The seconds
/// that the last check of a wait adds to its time would only confuse here.
pub(super) fn at_most(seconds: u64) -> String {
    let seconds = if seconds < 3_600 {
        seconds
    } else {
        seconds - seconds % 60
    };
    let (unit, name) = whole_unit(seconds);
    counted(seconds.div_ceil(unit), name)
}

/// A time in whole units, rounded down, for what the owner has at least.
pub(super) fn at_least(seconds: u64) -> String {
    let (unit, name) = whole_unit(seconds);
    counted(seconds / unit, name)
}

fn whole_unit(seconds: u64) -> (u64, &'static str) {
    let units = [(86_400, "day"), (3_600, "hour"), (60, "minute")];
    let fits = |(unit, _): &(u64, &str)| seconds.is_multiple_of(*unit) || seconds > 2 * unit;
    units.into_iter().find(fits).unwrap_or((1, "second"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_closed_case_says_who_has_work_left() {
        let with = |work| {
            case_closes(WorkLeft::With {
                office: "Permits office",
                work,
            })
        };
        for work in ["Call the applicant", "Call the applicant."] {
            let said = with(work);
            let left = "Permits office has this work left: Call the applicant. The task";
            assert!(said.contains(left), "{said}");
        }
        let nobody = case_closes(WorkLeft::Nobody);
        assert!(nobody.contains("No office has the work after that."));
        let unknown = case_closes(WorkLeft::Unknown);
        assert!(unknown.contains("Only an office that the ending names"));
    }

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
        for (seconds, words) in [
            (2_592_000, "30 days"),
            (2_592_030, "30 days"),
            (2_592_060, "31 days"),
            (90_000, "25 hours"),
            (90_060, "26 hours"),
            (86_400, "1 day"),
            (3_660, "61 minutes"),
            (61, "61 seconds"),
        ] {
            assert_eq!(at_most(seconds), words);
        }
        for (seconds, words) in [
            (2_592_000, "30 days"),
            (2_678_399, "30 days"),
            (90_060, "25 hours"),
            (3_700, "61 minutes"),
            (61, "61 seconds"),
        ] {
            assert_eq!(at_least(seconds), words);
        }
        let month = serde_json::from_value(serde_json::json!({"months": 1})).unwrap();
        assert_eq!(
            answer_within(TimeLimit::Calendar(month)),
            "Please answer within 1 month of the date of this request."
        );
    }
}
