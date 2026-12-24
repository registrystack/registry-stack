// SPDX-License-Identifier: Apache-2.0
//! How long a run or a wait may take: elapsed seconds, or calendar dates in
//! the workflow's time zone.

use std::fmt;

use chrono::{DateTime, Duration, NaiveDate, TimeZone, Utc};
use registry_platform_calendar::{
    CalendarLimit, MAXIMUM_LIMIT_CALENDAR_DAYS, MAXIMUM_LIMIT_MONTHS, MAXIMUM_LIMIT_YEARS,
};
use registry_platform_yaml::BoundedU32;
use serde::{Deserialize, Serialize};

use super::{fail, parse_duration, Step, Workflow};
use crate::{CoordinatorError, Result};

/// The time for the whole case in calendar dates, such as
/// `{after: {months: 6}, anchor: {type: case-started}}`. It ends with its last
/// day in workflow.timezone.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RunLimit {
    /// The amount, in exactly one unit. The day of the anchor is not counted.
    pub after: CalendarAmount,
    /// The moment the limit counts from.
    pub anchor: RunAnchor,
}

/// The time for an office's decision in calendar dates, such as
/// `{after: {months: 1}, anchor: {type: wait-opened}}`. It ends with its last
/// day in workflow.timezone.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct WaitLimit {
    /// The amount, in exactly one unit. The day of the anchor is not counted.
    pub after: CalendarAmount,
    /// The moment the limit counts from.
    pub anchor: WaitAnchor,
}

/// The moment the time for the whole case counts from.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RunAnchor {
    /// The day on which Coordinator accepts the start of the case.
    #[serde(rename = "type")]
    pub kind: RunAnchorType,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum RunAnchorType {
    CaseStarted,
}

/// The moment the time for a decision counts from.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct WaitAnchor {
    /// The day on which the case starts to wait.
    #[serde(rename = "type")]
    pub kind: WaitAnchorType,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum WaitAnchorType {
    WaitOpened,
}

/// An amount of calendar time in exactly one unit, the one its author wrote.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum CalendarAmount {
    /// Calendar days. Each is a local date, whether it lasts 23, 24 or 25 hours.
    CalendarDays(
        #[cfg_attr(feature = "schema", schemars(description = "How many calendar days."))]
        BoundedU32<1, MAXIMUM_LIMIT_CALENDAR_DAYS>,
    ),
    /// Calendar months. A month too short for the first day ends on its last day.
    Months(
        #[cfg_attr(
            feature = "schema",
            schemars(description = "How many calendar months.")
        )]
        BoundedU32<1, MAXIMUM_LIMIT_MONTHS>,
    ),
    /// Calendar years, each of twelve calendar months.
    Years(
        #[cfg_attr(feature = "schema", schemars(description = "How many calendar years."))]
        BoundedU32<1, MAXIMUM_LIMIT_YEARS>,
    ),
}

impl CalendarAmount {
    /// The least and the most of each unit, for an editor that offers them.
    pub(crate) fn ranges() -> serde_json::Value {
        let range = |most: u32| serde_json::json!({"minimum": 1, "maximum": most});
        serde_json::json!({
            "calendarDays": range(MAXIMUM_LIMIT_CALENDAR_DAYS),
            "months": range(MAXIMUM_LIMIT_MONTHS),
            "years": range(MAXIMUM_LIMIT_YEARS),
        })
    }

    fn rule(self) -> CalendarLimit {
        match self {
            Self::CalendarDays(days) => CalendarLimit::calendar_days(days.get()),
            Self::Months(months) => CalendarLimit::months(months.get()),
            Self::Years(years) => CalendarLimit::years(years.get()),
        }
        .expect("the bounds of each unit are those of the calendar")
    }
}

impl fmt::Display for CalendarAmount {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (amount, unit) = match self {
            Self::CalendarDays(days) => (days.get(), "calendar day"),
            Self::Months(months) => (months.get(), "month"),
            Self::Years(years) => (years.get(), "year"),
        };
        let plural = if amount == 1 { "" } else { "s" };
        write!(formatter, "{amount} {unit}{plural}")
    }
}

/// The limit of a run or a wait in the form it was written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TimeLimit {
    Seconds(u32),
    Calendar(CalendarAmount),
}

/// The days from which an editor shows where a limit ends: one in the middle of
/// a month, and one that a shorter month does not have.
const EXAMPLE_STARTS: [(i32, u32, u32); 2] = [(2027, 3, 15), (2027, 1, 31)];

impl TimeLimit {
    /// The fewest seconds this limit can take, whatever its start.
    pub(crate) fn least_seconds(self) -> u32 {
        match self {
            Self::Seconds(seconds) => seconds,
            Self::Calendar(amount) => amount.rule().least_seconds(),
        }
    }

    /// The most seconds this limit can take, whatever its start.
    pub(crate) fn most_seconds(self) -> u32 {
        match self {
            Self::Seconds(seconds) => seconds,
            Self::Calendar(amount) => amount.rule().most_seconds(),
        }
    }

    /// Whether this limit always ends before `outer`, also when it starts some
    /// time after it. Two limits in seconds are exact, so any difference is
    /// enough. A calendar limit keeps the range of dates and clock changes
    /// free, so it never ends at the same midnight as `outer`.
    pub(crate) fn fits_in(self, outer: Self) -> bool {
        self.most_seconds() < outer.least_seconds()
    }

    pub(crate) fn is_calendar(self) -> bool {
        matches!(self, Self::Calendar(_))
    }

    /// Example days on which this limit starts, each with its last day. A limit
    /// in seconds has none.
    pub(crate) fn example_days(self) -> Result<Vec<(NaiveDate, NaiveDate)>> {
        let mut days = Vec::new();
        for (year, month, day) in EXAMPLE_STARTS {
            // The last day follows from the date alone, so any time zone gives
            // the same one.
            let start = Utc
                .with_ymd_and_hms(year, month, day, 0, 0, 0)
                .single()
                .expect("an example starts on a real date");
            if let Some(last) = self.end(start, Some("UTC"))?.last_day {
                days.push((start.date_naive(), last));
            }
        }
        Ok(days)
    }

    /// The end of this limit when it starts at `start`. A running case, an
    /// offline scenario and the owner's example all ask here, so a rehearsed
    /// end is the real one.
    pub(crate) fn end(self, start: DateTime<Utc>, timezone: Option<&str>) -> Result<LimitEnd> {
        match self {
            Self::Seconds(seconds) => start
                .checked_add_signed(Duration::seconds(i64::from(seconds)))
                .map(|ends_at| LimitEnd {
                    ends_at,
                    last_day: None,
                }),
            Self::Calendar(amount) => timezone
                .and_then(|timezone| amount.rule().end(start, timezone).ok())
                .map(|end| LimitEnd {
                    ends_at: end.ends_at,
                    last_day: Some(end.last_day),
                }),
        }
        .ok_or_else(|| {
            CoordinatorError::new(
                "definition.deadline",
                "The end of this limit cannot be written as a date.",
            )
            .suggest("Shorten the limit, then rerun check.")
        })
    }
}

/// Where a limit ends. Only a limit in calendar dates has a last day.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LimitEnd {
    pub ends_at: DateTime<Utc>,
    pub last_day: Option<NaiveDate>,
}

/// Whether this is the IANA name of a time zone that a limit can use.
pub(crate) fn is_timezone(name: &str) -> bool {
    registry_platform_calendar::local_date(DateTime::UNIX_EPOCH, name).is_ok()
}

impl fmt::Display for TimeLimit {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Seconds(seconds) => write!(formatter, "{seconds} seconds"),
            Self::Calendar(amount) => amount.fmt(formatter),
        }
    }
}

impl Workflow {
    /// The time for the whole case, written in exactly one form.
    pub(crate) fn run_limit(&self) -> Result<TimeLimit> {
        match (&self.deadline, self.limit) {
            (Some(deadline), None) => u32::try_from(parse_duration(deadline)?.num_seconds())
                .map(TimeLimit::Seconds)
                .map_err(|_| fail("definition.deadline")),
            (None, Some(limit)) => Ok(TimeLimit::Calendar(limit.after)),
            _ => Err(fail("definition.deadline")),
        }
    }

    /// The end of `limit` when it starts at `start`, in the time zone of this
    /// workflow.
    pub(crate) fn end_of(&self, limit: TimeLimit, start: DateTime<Utc>) -> Result<DateTime<Utc>> {
        Ok(limit.end(start, self.timezone.as_deref())?.ends_at)
    }
}

impl Step {
    /// The time this wait may take, when it is written in exactly one form.
    pub(crate) fn wait_limit(&self) -> Option<TimeLimit> {
        match self {
            Self::WaitFor {
                timeout_seconds: Some(seconds),
                limit: None,
                ..
            } => Some(TimeLimit::Seconds(*seconds)),
            Self::WaitFor {
                timeout_seconds: None,
                limit: Some(limit),
                ..
            } => Some(TimeLimit::Calendar(limit.after)),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn amount(value: serde_json::Value) -> TimeLimit {
        TimeLimit::Calendar(serde_json::from_value(value).unwrap())
    }

    /// The bounds of a unit are those of the calendar, so reading an amount
    /// is the only place that can refuse it.
    #[test]
    fn every_amount_that_can_be_written_has_a_length() {
        let longest = [
            amount(serde_json::json!({"calendarDays": MAXIMUM_LIMIT_CALENDAR_DAYS})),
            amount(serde_json::json!({"months": MAXIMUM_LIMIT_MONTHS})),
            amount(serde_json::json!({"years": MAXIMUM_LIMIT_YEARS})),
        ];
        // An example case counts elapsed seconds up to the same bound.
        assert_eq!(
            longest.map(TimeLimit::most_seconds).into_iter().max(),
            Some(315_792_000)
        );
        for unit in ["calendarDays", "months", "years"] {
            assert!(amount(serde_json::json!({unit: 1})).least_seconds() < 366 * 86_400);
        }
    }

    #[test]
    fn a_limit_reads_as_its_author_wrote_it() {
        for (value, text) in [
            (serde_json::json!({"calendarDays": 30}), "30 calendar days"),
            (serde_json::json!({"months": 1}), "1 month"),
            (serde_json::json!({"years": 2}), "2 years"),
        ] {
            assert_eq!(amount(value.clone()).to_string(), text);
            let TimeLimit::Calendar(read) = amount(value.clone()) else {
                unreachable!()
            };
            assert_eq!(serde_json::to_value(read).unwrap(), value);
        }
        assert_eq!(TimeLimit::Seconds(60).to_string(), "60 seconds");
    }
}
