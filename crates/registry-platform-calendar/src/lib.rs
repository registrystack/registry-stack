// SPDX-License-Identifier: Apache-2.0

//! Timezone-correct calendar evaluation for Registry Stack.
//!
//! The crate deliberately contains no I/O and no product semantics: a
//! calendar id, a named IANA timezone, pinned holiday content, and bounded
//! arithmetic in, exact instants or intervals out.
//!
//! Daylight-saving gaps and folds follow one documented rule per evaluator,
//! with no configuration knob. A single calculated instant, such as a
//! working-day deadline, resolves deterministically: a local time inside a
//! gap moves to the first instant after the gap, and a local time inside a
//! fold takes the earlier of its two instants. An interval endpoint inside a
//! gap or fold is an explicit error, never a silent shift, so a caller can
//! never derive an invisible duplicate or shifted commitment.
//!
//! Three evaluators live here:
//!
//! - [`CalendarLimit`]: the end of a limit in calendar days, months or years,
//!   and the bounds that put two such limits in order.
//! - [`crate::working_day`]: working-day deadlines pinned to a calendar and
//!   holiday-set revision, as used by Registry Casework clocks.
//! - [`crate::weekly`]: expansion of a bounded weekly opening pattern into
//!   concrete half-open UTC intervals, with exception layering where a
//!   blocking closure wins over an ordinary opening and an exceptional
//!   reopening requires explicit authority.

mod calendar_limit;
mod weekly;
mod working_day;
mod zone;

pub use calendar_limit::*;
pub use weekly::*;
pub use working_day::*;
pub use zone::*;

use chrono::{DateTime, Days, LocalResult, NaiveDate, NaiveDateTime, NaiveTime, TimeZone, Utc};

/// A calendar evaluation refused the input instead of guessing.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum CalendarEvaluationError {
    #[error("the calendar id is empty")]
    EmptyCalendarId,
    #[error("the holiday-set id is empty")]
    EmptyHolidaySetId,
    #[error("the holiday-set revision must be positive")]
    InvalidHolidayRevision,
    #[error("the calendar has no working weekdays")]
    NoWorkingWeekdays,
    #[error("the calendar timezone is not a named IANA timezone")]
    InvalidTimezone,
    #[error("holiday date at index {index} is not a valid YYYY-MM-DD date")]
    InvalidHolidayDate { index: usize },
    #[error(
        "the due time {value:?} is not a valid HH:MM local time; write two-digit hours and minutes, such as 17:00"
    )]
    InvalidDueTime { value: String },
    #[error("the working-day offset {value} is out of range; use 1 to {limit} working days")]
    InvalidWorkingDayOffset { value: u32, limit: u32 },
    #[error(
        "the warning offset {value} is out of range; use 1 to {limit} working days before the due date"
    )]
    InvalidWarningOffset { value: u32, limit: u32 },
    #[error(
        "the reminder offset {value} is out of range; use 1 to {limit} working days before the due date"
    )]
    InvalidReminderOffset { value: u32, limit: u32 },
    #[error("the limit of {value} {unit} is out of range; use 1 to {limit} {unit}")]
    InvalidCalendarLimit {
        value: u32,
        unit: &'static str,
        limit: u32,
    },
    #[error("the calendar limit starts or ends outside the years 1 to 9999")]
    CalendarLimitOutsideYears,
    #[error("the calculated local time does not exist in the calendar timezone")]
    NonexistentLocalTime,
    #[error("the calculated local time is ambiguous in the calendar timezone")]
    AmbiguousLocalTime,
    #[error("working-day calendar arithmetic overflowed")]
    Overflow,
    #[error("the opening-pattern id is empty")]
    EmptyPatternId,
    #[error("the opening pattern has no weekdays")]
    NoPatternWeekdays,
    #[error("opening-pattern times must be valid HH:MM local values with start before end")]
    InvalidPatternTimes,
    #[error("opening-pattern date at index {index} is not a valid YYYY-MM-DD date")]
    InvalidPatternDate { index: usize },
    #[error("the opening-pattern effective range must have from on or before until")]
    InvalidEffectiveRange,
    #[error("the opening-pattern effective range spans more than 3650 days")]
    PatternSpanTooLarge,
    #[error("an exception id is empty")]
    EmptyExceptionId,
    #[error("exception times must be valid HH:MM local values with start before end")]
    InvalidExceptionTimes,
    #[error("exception date for {id} is not a valid YYYY-MM-DD date")]
    InvalidExceptionDate { id: String },
    #[error("the exception id {id} appears more than once")]
    DuplicateExceptionId { id: String },
    #[error("the blocking closure {id} carries reopening fields")]
    ClosureCarriesReopeningFields { id: String },
    #[error("the exceptional reopening {id} does not name an existing closure")]
    UnknownReopenedClosure { id: String },
    #[error("the exceptional reopening {id} has no explicit authority")]
    ReopenAuthorityMissing { id: String },
    #[error("the exceptional reopening {id} is not contained in the closure it reopens")]
    ReopenOutsideClosure { id: String },
    #[error("the exceptional reopening {id} overlaps a closure other than the one it reopens")]
    ReopenOverlapsUnrelatedClosure { id: String },
    #[error("the reopening {id} is not inside the opening pattern's time on its date")]
    ReopenOutsidePattern { id: String },
    #[error("the interval date is not a valid YYYY-MM-DD date")]
    InvalidIntervalDate,
    #[error("interval times must be valid HH:MM local values with start before end")]
    InvalidIntervalTimes,
}

fn parse_date(value: &str) -> Option<NaiveDate> {
    let bytes = value.as_bytes();
    if bytes.len() != 10
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes
            .iter()
            .enumerate()
            .any(|(index, byte)| index != 4 && index != 7 && !byte.is_ascii_digit())
    {
        return None;
    }
    NaiveDate::parse_from_str(value, "%Y-%m-%d").ok()
}

fn parse_hh_mm(value: &str) -> Option<NaiveTime> {
    let bytes = value.as_bytes();
    if bytes.len() != 5
        || bytes[2] != b':'
        || bytes
            .iter()
            .enumerate()
            .any(|(index, byte)| index != 2 && !byte.is_ascii_digit())
    {
        return None;
    }
    NaiveTime::parse_from_str(value, "%H:%M").ok()
}

/// Convert one interval endpoint, refusing a local time inside a gap or fold.
fn local_instant(
    date: NaiveDate,
    time: NaiveTime,
    timezone: Zone,
) -> Result<DateTime<Utc>, CalendarEvaluationError> {
    match timezone.from_local_datetime(&NaiveDateTime::new(date, time)) {
        LocalResult::Single(value) => Ok(value.with_timezone(&Utc)),
        LocalResult::None => Err(CalendarEvaluationError::NonexistentLocalTime),
        LocalResult::Ambiguous(_, _) => Err(CalendarEvaluationError::AmbiguousLocalTime),
    }
}

/// Convert one calculated instant under the crate's single daylight-saving
/// rule: a local time inside a gap moves to the first instant after the gap,
/// and a local time inside a fold takes the earlier of its two instants.
fn resolved_local_instant(
    date: NaiveDate,
    time: NaiveTime,
    timezone: Zone,
) -> Result<DateTime<Utc>, CalendarEvaluationError> {
    let local = NaiveDateTime::new(date, time);
    match timezone.from_local_datetime(&local) {
        LocalResult::Single(value) | LocalResult::Ambiguous(value, _) => {
            Ok(value.with_timezone(&Utc))
        }
        LocalResult::None => first_instant_at_or_after(local, timezone),
    }
}

/// Convert one calculated local wall time into an exact instant in a named
/// IANA timezone.
///
/// This is the shared single-instant daylight-saving rule: a local time in a
/// gap moves to the first instant after the gap, and a local time in a fold
/// takes the earlier of its two instants. Products retain the policy that
/// decides which local date and time to evaluate.
pub fn resolve_local_instant(
    date: NaiveDate,
    time: NaiveTime,
    timezone: &str,
) -> Result<DateTime<Utc>, CalendarEvaluationError> {
    let timezone = timezone
        .parse::<Zone>()
        .map_err(|_| CalendarEvaluationError::InvalidTimezone)?;
    resolved_local_instant(date, time, timezone)
}

/// The earliest whole-second instant whose wall time in `timezone` is at or
/// after `local`. For a local time inside a gap, that is the instant the gap
/// ends. No UTC offset reaches a day, so the instant lies within a day of
/// `local` read as UTC, and a bisection over that day finds it exactly.
fn first_instant_at_or_after(
    local: NaiveDateTime,
    timezone: Zone,
) -> Result<DateTime<Utc>, CalendarEvaluationError> {
    const DAY_SECONDS: i64 = 86_400;
    let wall = |seconds: i64| {
        DateTime::from_timestamp(seconds, 0)
            .map(|instant| instant.with_timezone(&timezone).naive_local())
            .ok_or(CalendarEvaluationError::Overflow)
    };
    let centre = local.and_utc().timestamp();
    let mut before = centre
        .checked_sub(DAY_SECONDS)
        .ok_or(CalendarEvaluationError::Overflow)?;
    let mut after = centre
        .checked_add(DAY_SECONDS)
        .ok_or(CalendarEvaluationError::Overflow)?;
    if wall(before)? >= local || wall(after)? < local {
        return Err(CalendarEvaluationError::NonexistentLocalTime);
    }
    while after - before > 1 {
        let middle = before + (after - before) / 2;
        if wall(middle)? >= local {
            after = middle;
        } else {
            before = middle;
        }
    }
    DateTime::from_timestamp(after, 0).ok_or(CalendarEvaluationError::Overflow)
}

/// Convert one local wall-clock interval on a date into its half-open UTC
/// interval, in a named IANA timezone.
/// An end of `24:00` means the following local midnight; starts remain
/// `00:00` through `23:59` on the authored date.
///
/// A start or end instant that falls in a daylight-saving gap or fold is an
/// explicit error, never a silent shift. This is the record-side companion of
/// the pattern expansion: a caller holding a dated exception as data converts
/// it the same way the expansion would.
pub fn local_interval(
    date: &str,
    start_time: &str,
    end_time: &str,
    timezone: &str,
) -> Result<CalendarInterval, CalendarEvaluationError> {
    let zone: Zone = timezone
        .parse()
        .map_err(|_| CalendarEvaluationError::InvalidTimezone)?;
    let date = parse_date(date).ok_or(CalendarEvaluationError::InvalidIntervalDate)?;
    let start = parse_hh_mm(start_time).ok_or(CalendarEvaluationError::InvalidIntervalTimes)?;
    let end = parse_interval_end(end_time).ok_or(CalendarEvaluationError::InvalidIntervalTimes)?;
    if !end.follows(start) {
        return Err(CalendarEvaluationError::InvalidIntervalTimes);
    }
    day_interval(date, start, end, zone)
}

/// The calendar date at `now` in a named IANA timezone.
///
/// This is "today" for a product that declares a timezone: a registry in
/// `Asia/Colombo` changes date at its own local midnight, not at UTC midnight.
pub fn local_date(
    now: DateTime<Utc>,
    timezone: &str,
) -> Result<NaiveDate, CalendarEvaluationError> {
    let zone: Zone = timezone
        .parse()
        .map_err(|_| CalendarEvaluationError::InvalidTimezone)?;
    Ok(now.with_timezone(&zone).date_naive())
}

/// An interval may end at the following midnight, written `24:00` on its
/// authored date. It is never a valid start or an ambiguous local-time fix.
#[derive(Clone, Copy)]
enum IntervalEnd {
    SameDate(NaiveTime),
    FollowingMidnight,
}

impl IntervalEnd {
    fn follows(self, start: NaiveTime) -> bool {
        match self {
            Self::SameDate(end) => start < end,
            Self::FollowingMidnight => true,
        }
    }
}

fn parse_interval_end(value: &str) -> Option<IntervalEnd> {
    if value == "24:00" {
        Some(IntervalEnd::FollowingMidnight)
    } else {
        parse_hh_mm(value).map(IntervalEnd::SameDate)
    }
}

fn day_interval(
    date: NaiveDate,
    start: NaiveTime,
    end: IntervalEnd,
    timezone: Zone,
) -> Result<CalendarInterval, CalendarEvaluationError> {
    let (end_date, end_time) = match end {
        IntervalEnd::SameDate(time) => (date, time),
        IntervalEnd::FollowingMidnight => (
            date.checked_add_days(Days::new(1))
                .ok_or(CalendarEvaluationError::Overflow)?,
            NaiveTime::MIN,
        ),
    };
    Ok(CalendarInterval {
        start: local_instant(date, start, timezone)?,
        end: local_instant(end_date, end_time, timezone)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_named_zone_local_instant_uses_the_shared_gap_and_fold_rule() {
        let gap = resolve_local_instant(
            NaiveDate::from_ymd_opt(2026, 3, 8).unwrap(),
            NaiveTime::from_hms_opt(2, 30, 0).unwrap(),
            "America/New_York",
        )
        .expect("a gap moves to its first real instant");
        assert_eq!(gap, instant("2026-03-08T07:00:00Z"));

        let fold = resolve_local_instant(
            NaiveDate::from_ymd_opt(2026, 11, 1).unwrap(),
            NaiveTime::from_hms_opt(1, 30, 0).unwrap(),
            "America/New_York",
        )
        .expect("a fold chooses its earlier instant");
        assert_eq!(fold, instant("2026-11-01T05:30:00Z"));

        assert_eq!(
            resolve_local_instant(
                NaiveDate::from_ymd_opt(2026, 1, 1).unwrap(),
                NaiveTime::MIN,
                "Not/A_Zone",
            ),
            Err(CalendarEvaluationError::InvalidTimezone)
        );
    }

    #[test]
    fn end_of_day_boundaries_preserve_actual_dst_day_lengths() {
        for (date, start, end, minutes) in [
            (
                "2026-03-08",
                "2026-03-08T05:00:00Z",
                "2026-03-09T04:00:00Z",
                1380,
            ),
            (
                "2026-11-01",
                "2026-11-01T04:00:00Z",
                "2026-11-02T05:00:00Z",
                1500,
            ),
        ] {
            let interval = local_interval(date, "00:00", "24:00", "America/New_York")
                .expect("the end of a local date is the following local midnight");
            assert_eq!(interval.start, instant(start));
            assert_eq!(interval.end, instant(end));
            assert_eq!((interval.end - interval.start).num_minutes(), minutes);
        }
        let late = local_interval("2026-10-10", "22:00", "24:00", "UTC").unwrap();
        let early = local_interval("2026-10-11", "00:00", "06:00", "UTC").unwrap();
        assert_eq!(
            late.end, early.start,
            "adjacent dates have no artificial gap"
        );
        for (start, end) in [
            ("24:00", "24:00"),
            ("00:00", "24:01"),
            ("00:00", "24:00:00"),
        ] {
            assert_eq!(
                local_interval("2026-10-10", start, end, "UTC"),
                Err(CalendarEvaluationError::InvalidIntervalTimes)
            );
        }
    }

    fn instant(value: &str) -> DateTime<Utc> {
        value
            .parse::<DateTime<Utc>>()
            .expect("a valid RFC 3339 instant")
    }

    #[test]
    fn a_local_interval_converts_to_its_half_open_utc_interval() {
        let interval =
            local_interval("2026-10-05", "09:00", "12:00", "Asia/Bangkok").expect("converts");
        assert_eq!(interval.start, instant("2026-10-05T02:00:00Z"));
        assert_eq!(interval.end, instant("2026-10-05T05:00:00Z"));
    }

    #[test]
    fn a_local_interval_spanning_a_transition_keeps_real_elapsed_time() {
        // 00:00 to 02:00 across the 2026-11-01 fall-back is three real hours.
        let interval =
            local_interval("2026-11-01", "00:00", "02:00", "America/New_York").expect("converts");
        assert_eq!(interval.start, instant("2026-11-01T04:00:00Z"));
        assert_eq!(interval.end, instant("2026-11-01T07:00:00Z"));
        assert_eq!((interval.end - interval.start).num_minutes(), 180);
    }

    #[test]
    fn local_interval_endpoints_inside_a_gap_or_fold_are_explicit_errors() {
        assert_eq!(
            local_interval("2026-03-08", "02:00", "02:30", "America/New_York"),
            Err(CalendarEvaluationError::NonexistentLocalTime)
        );
        assert_eq!(
            local_interval("2026-11-01", "01:30", "02:00", "America/New_York"),
            Err(CalendarEvaluationError::AmbiguousLocalTime)
        );
    }

    /// The crate serves every product's calendar, so a gap or fold refusal
    /// names the instant it could not convert and no caller's authoring
    /// vocabulary: a Casework deadline and a Booking opening pattern read
    /// the same sentence.
    #[test]
    fn a_gap_or_fold_refusal_names_no_caller_s_vocabulary() {
        assert_eq!(
            CalendarEvaluationError::NonexistentLocalTime.to_string(),
            "the calculated local time does not exist in the calendar timezone"
        );
        assert_eq!(
            CalendarEvaluationError::AmbiguousLocalTime.to_string(),
            "the calculated local time is ambiguous in the calendar timezone"
        );
    }

    #[test]
    fn local_date_is_the_calendar_date_at_the_instant_in_the_zone() {
        let late_utc = instant("2026-10-30T23:30:00Z");
        assert_eq!(
            local_date(late_utc, "Asia/Colombo"),
            Ok(NaiveDate::from_ymd_opt(2026, 10, 31).unwrap()),
            "Colombo is five and a half hours ahead, so 23:30 UTC is already tomorrow"
        );
        assert_eq!(
            local_date(late_utc, "UTC"),
            Ok(NaiveDate::from_ymd_opt(2026, 10, 30).unwrap())
        );
        assert_eq!(
            local_date(instant("2026-10-31T03:00:00Z"), "America/New_York"),
            Ok(NaiveDate::from_ymd_opt(2026, 10, 30).unwrap())
        );
        // Colombo changes date at its own midnight, 18:30 UTC.
        assert_eq!(
            local_date(instant("2026-10-30T18:29:59Z"), "Asia/Colombo"),
            Ok(NaiveDate::from_ymd_opt(2026, 10, 30).unwrap())
        );
        assert_eq!(
            local_date(instant("2026-10-30T18:30:00Z"), "Asia/Colombo"),
            Ok(NaiveDate::from_ymd_opt(2026, 10, 31).unwrap())
        );
        assert_eq!(
            local_date(late_utc, "Not/A_Zone"),
            Err(CalendarEvaluationError::InvalidTimezone)
        );
    }

    #[test]
    fn local_interval_reports_its_own_invalid_inputs() {
        assert_eq!(
            local_interval("2026-10-5", "09:00", "12:00", "Asia/Bangkok"),
            Err(CalendarEvaluationError::InvalidIntervalDate)
        );
        assert_eq!(
            local_interval("2026-10-05", "9:00", "12:00", "Asia/Bangkok"),
            Err(CalendarEvaluationError::InvalidIntervalTimes)
        );
        assert_eq!(
            local_interval("2026-10-05", "09:00", "12:00", "Not/A_Zone"),
            Err(CalendarEvaluationError::InvalidTimezone)
        );
        assert_eq!(
            local_interval("2026-10-05", "12:00", "09:00", "Asia/Bangkok"),
            Err(CalendarEvaluationError::InvalidIntervalTimes)
        );
    }
}
