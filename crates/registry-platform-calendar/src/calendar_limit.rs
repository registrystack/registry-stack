// SPDX-License-Identifier: Apache-2.0

//! Limits counted in calendar days, months or years, to the end of a last day.

use chrono::{DateTime, Datelike, Days, Months, NaiveDate, NaiveTime, Utc};
use chrono_tz::Tz;

use crate::{resolved_local_instant, CalendarEvaluationError};

/// The most calendar days one limit holds.
pub const MAXIMUM_LIMIT_CALENDAR_DAYS: u32 = 3_650;
/// The most calendar months one limit holds.
pub const MAXIMUM_LIMIT_MONTHS: u32 = 120;
/// The most calendar years one limit holds.
pub const MAXIMUM_LIMIT_YEARS: u32 = 10;

const DAY_SECONDS: u32 = 86_400;

/// The Gregorian calendar repeats after 400 years.
const CYCLE_MONTHS: u32 = 400 * 12;

/// An amount of calendar time, from one day to ten years.
///
/// A year is twelve months, so `years(1)` equals `months(12)`. A caller that
/// must show the authored unit keeps it beside this value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CalendarLimit(Length);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Length {
    Days(u32),
    Months(u32),
}

/// The end of one calendar limit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CalendarLimitEnd {
    /// The last local date that belongs to the limit.
    pub last_day: NaiveDate,
    /// The first instant after the last day. The limit covers every earlier
    /// instant.
    pub ends_at: DateTime<Utc>,
}

impl CalendarLimit {
    /// A limit of 1 to [`MAXIMUM_LIMIT_CALENDAR_DAYS`] calendar days. A day is
    /// a local date, which can last 23 or 25 hours.
    pub fn calendar_days(value: u32) -> Result<Self, CalendarEvaluationError> {
        bounded(value, "calendar days", MAXIMUM_LIMIT_CALENDAR_DAYS)
            .map(|days| Self(Length::Days(days)))
    }

    /// A limit of 1 to [`MAXIMUM_LIMIT_MONTHS`] calendar months.
    pub fn months(value: u32) -> Result<Self, CalendarEvaluationError> {
        bounded(value, "months", MAXIMUM_LIMIT_MONTHS).map(|months| Self(Length::Months(months)))
    }

    /// A limit of 1 to [`MAXIMUM_LIMIT_YEARS`] calendar years.
    pub fn years(value: u32) -> Result<Self, CalendarEvaluationError> {
        bounded(value, "years", MAXIMUM_LIMIT_YEARS).map(|years| Self(Length::Months(years * 12)))
    }

    /// The end of this limit, counted from `anchor` in a named IANA timezone.
    ///
    /// The anchor's own local date is not counted. A month too short for the
    /// anchor's day ends the limit on its last day: one month from January 31
    /// is the last day of February. The limit ends at the local midnight after
    /// the last day, under the crate's single daylight-saving rule: a midnight
    /// inside a gap moves to the first instant after the gap, and a midnight
    /// that happens twice is the earlier one.
    ///
    /// An anchor or an end outside the years 1 to 9999, which RFC 3339 can
    /// write, is refused.
    pub fn end(
        self,
        anchor: DateTime<Utc>,
        timezone: &str,
    ) -> Result<CalendarLimitEnd, CalendarEvaluationError> {
        const OUTSIDE: CalendarEvaluationError = CalendarEvaluationError::CalendarLimitOutsideYears;
        let timezone: Tz = timezone
            .parse()
            .map_err(|_| CalendarEvaluationError::InvalidTimezone)?;
        // chrono panics when it reads a local date at the edge of its own
        // range, so the anchor is checked first.
        if !in_supported_years(anchor) {
            return Err(OUTSIDE);
        }
        let last_day = self
            .last_day(anchor.with_timezone(&timezone).date_naive())
            .ok_or(OUTSIDE)?;
        let following = last_day.checked_add_days(Days::new(1)).ok_or(OUTSIDE)?;
        let ends_at = resolved_local_instant(following, NaiveTime::MIN, timezone)?;
        if !in_supported_years(ends_at) {
            return Err(OUTSIDE);
        }
        Ok(CalendarLimitEnd { last_day, ends_at })
    }

    /// The fewest seconds from an anchor to the end, over every anchor and
    /// every timezone: one day less than the shortest span of dates, for a
    /// clock that moves forward or skips a date. A limit that holds both can
    /// be up to an hour shorter still. The one known case is Pacific/Apia in
    /// 2011, which started summer time and then skipped 30 December.
    ///
    /// Limits in different units have no fixed order: 30 days can end before
    /// or after one month. When the [`most_seconds`](Self::most_seconds) of one
    /// limit are below the `least_seconds` of another, the first ends earlier
    /// for every shared anchor. An amount of elapsed seconds compares the same
    /// way, and limits that follow each other add up.
    pub fn least_seconds(self) -> u32 {
        (self.shortest_days() - 1) * DAY_SECONDS
    }

    /// The most seconds from an anchor to the end, over every anchor and every
    /// timezone: two days more than the longest span of dates, for the rest of
    /// the anchor's own date and for a clock that moves back.
    pub fn most_seconds(self) -> u32 {
        (self.longest_days() + 2) * DAY_SECONDS
    }

    fn shortest_days(self) -> u32 {
        self.bounds().0
    }

    fn longest_days(self) -> u32 {
        self.bounds().1
    }

    fn last_day(self, first: NaiveDate) -> Option<NaiveDate> {
        match self.0 {
            Length::Days(days) => first.checked_add_days(Days::new(days.into())),
            // Clamps to the last day of a shorter month.
            Length::Months(months) => first.checked_add_months(Months::new(months)),
        }
    }

    /// The fewest and the most days from an anchor's date to the last day, over
    /// every date of the calendar.
    ///
    /// From a day that the last month also has, a span of months is the length
    /// of the months it crosses. From a later day it is shorter by the missing
    /// days, most of all from the last day of the first month.
    fn bounds(self) -> (u32, u32) {
        let months = match self.0 {
            Length::Days(days) => return (days, days),
            Length::Months(months) => months,
        };
        let mut span: u32 = (0..months).map(month_days).sum();
        let (mut shortest, mut longest) = (u32::MAX, 0);
        for first in 0..CYCLE_MONTHS {
            let (leaving, entering) = (month_days(first), month_days(first + months));
            shortest = shortest.min(span - leaving.saturating_sub(entering));
            longest = longest.max(span);
            span = span - leaving + entering;
        }
        (shortest, longest)
    }
}

/// The length of a month, counted from January of a year divisible by 400.
fn month_days(index: u32) -> u32 {
    let year = index / 12;
    match index % 12 {
        1 if year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400)) => {
            29
        }
        1 => 28,
        3 | 5 | 8 | 10 => 30,
        _ => 31,
    }
}

fn in_supported_years(instant: DateTime<Utc>) -> bool {
    (1..=9_999).contains(&instant.year())
}

fn bounded(value: u32, unit: &'static str, limit: u32) -> Result<u32, CalendarEvaluationError> {
    if (1..=limit).contains(&value) {
        Ok(value)
    } else {
        Err(CalendarEvaluationError::InvalidCalendarLimit { value, unit, limit })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::local_date;
    use chrono::TimeDelta;

    const PARIS: &str = "Europe/Paris";

    fn instant(value: &str) -> DateTime<Utc> {
        value.parse().expect("a valid RFC 3339 instant")
    }

    fn date(year: i32, month: u32, day: u32) -> NaiveDate {
        NaiveDate::from_ymd_opt(year, month, day).expect("a valid date")
    }

    fn days(value: u32) -> CalendarLimit {
        CalendarLimit::calendar_days(value).expect("days in range")
    }

    fn months(value: u32) -> CalendarLimit {
        CalendarLimit::months(value).expect("months in range")
    }

    fn years(value: u32) -> CalendarLimit {
        CalendarLimit::years(value).expect("years in range")
    }

    /// Each expectation is written by hand: the last day and the end in UTC.
    fn assert_end(limit: CalendarLimit, anchor: &str, zone: &str, last_day: &str, ends_at: &str) {
        let end = limit
            .end(instant(anchor), zone)
            .unwrap_or_else(|error| panic!("{limit:?} from {anchor} in {zone}: {error}"));
        assert_eq!(
            (end.last_day.to_string().as_str(), end.ends_at),
            (last_day, instant(ends_at)),
            "{limit:?} from {anchor} in {zone}"
        );
    }

    #[test]
    fn the_first_day_is_not_counted_and_the_last_day_is_complete() {
        for (limit, anchor, last_day, ends_at) in [
            // One month from January 31, in a common and in a leap year.
            (
                months(1),
                "2027-01-31T09:00:00Z",
                "2027-02-28",
                "2027-02-28T23:00:00Z",
            ),
            (
                months(1),
                "2028-01-31T09:00:00Z",
                "2028-02-29",
                "2028-02-29T23:00:00Z",
            ),
            // Thirty days outlast that month.
            (
                days(30),
                "2027-01-31T09:00:00Z",
                "2027-03-02",
                "2027-03-02T23:00:00Z",
            ),
            // The hour of the anchor changes nothing: 00:01 and 23:59 local.
            (
                days(30),
                "2027-02-28T23:01:00Z",
                "2027-03-31",
                "2027-03-31T22:00:00Z",
            ),
            (
                days(30),
                "2027-03-01T22:59:00Z",
                "2027-03-31",
                "2027-03-31T22:00:00Z",
            ),
            // A year to object from the decision, across a leap day.
            (
                years(1),
                "2027-03-10T15:00:00Z",
                "2028-03-10",
                "2028-03-10T23:00:00Z",
            ),
            (
                days(1),
                "2027-06-01T10:00:00Z",
                "2027-06-02",
                "2027-06-02T22:00:00Z",
            ),
        ] {
            assert_end(limit, anchor, PARIS, last_day, ends_at);
        }
    }

    #[test]
    fn a_month_too_short_for_the_anchor_s_day_ends_on_its_last_day() {
        for (limit, anchor, last_day) in [
            (months(1), "2027-03-31T12:00:00Z", "2027-04-30"),
            (months(1), "2027-05-31T12:00:00Z", "2027-06-30"),
            (months(1), "2027-08-31T12:00:00Z", "2027-09-30"),
            (months(1), "2027-10-31T12:00:00Z", "2027-11-30"),
            (months(1), "2027-01-29T12:00:00Z", "2027-02-28"),
            (months(1), "2027-01-30T12:00:00Z", "2027-02-28"),
            // The day comes back when the month is long enough.
            (months(2), "2027-01-31T12:00:00Z", "2027-03-31"),
            (months(1), "2027-02-28T12:00:00Z", "2027-03-28"),
            (months(1), "2027-12-31T12:00:00Z", "2028-01-31"),
            (months(6), "2027-08-31T12:00:00Z", "2028-02-29"),
            // A leap day has no match in a common year, and has one after four.
            (years(1), "2028-02-29T12:00:00Z", "2029-02-28"),
            (years(4), "2028-02-29T12:00:00Z", "2032-02-29"),
            // 2100 is not a leap year.
            (years(4), "2096-02-29T12:00:00Z", "2100-02-28"),
            (months(1), "2100-01-31T12:00:00Z", "2100-02-28"),
        ] {
            let end = limit.end(instant(anchor), "UTC").expect("in range");
            assert_eq!(
                end.last_day.to_string(),
                last_day,
                "{limit:?} from {anchor}"
            );
        }
    }

    #[test]
    fn the_anchor_s_local_date_counts_not_its_utc_date() {
        for (limit, anchor, zone, last_day, ends_at) in [
            // 1 February 00:30 in Bangkok is still 31 January in UTC.
            (
                months(1),
                "2027-01-31T17:30:00Z",
                "Asia/Bangkok",
                "2027-03-01",
                "2027-03-01T17:00:00Z",
            ),
            (
                months(1),
                "2027-01-31T16:30:00Z",
                "Asia/Bangkok",
                "2027-02-28",
                "2027-02-28T17:00:00Z",
            ),
            // 31 January 23:30 in New York is already 1 February in UTC.
            (
                months(1),
                "2027-02-01T04:30:00Z",
                "America/New_York",
                "2027-02-28",
                "2027-03-01T05:00:00Z",
            ),
            (
                days(10),
                "2027-01-01T00:00:00Z",
                "America/New_York",
                "2027-01-10",
                "2027-01-11T05:00:00Z",
            ),
            // Local midnight belongs to the day it opens.
            (
                days(1),
                "2027-01-31T17:00:00Z",
                "Asia/Bangkok",
                "2027-02-02",
                "2027-02-02T17:00:00Z",
            ),
            (
                days(1),
                "2027-01-31T16:59:59Z",
                "Asia/Bangkok",
                "2027-02-01",
                "2027-02-01T17:00:00Z",
            ),
        ] {
            assert_end(limit, anchor, zone, last_day, ends_at);
        }
    }

    #[test]
    fn a_last_day_of_23_or_25_hours_is_complete() {
        for (anchor, before, last_day, ends_at, hours) in [
            (
                "2027-03-18T09:00:00Z",
                9,
                "2027-03-28",
                "2027-03-28T22:00:00Z",
                23,
            ),
            (
                "2027-10-21T09:00:00Z",
                9,
                "2027-10-31",
                "2027-10-31T23:00:00Z",
                25,
            ),
        ] {
            assert_end(days(10), anchor, PARIS, last_day, ends_at);
            let eve = days(before).end(instant(anchor), PARIS).expect("in range");
            assert_eq!((instant(ends_at) - eve.ends_at).num_hours(), hours);
        }
    }

    #[test]
    fn a_midnight_that_is_missing_or_happens_twice_ends_the_last_day() {
        for (anchor, zone, last_day, ends_at) in [
            // The clock jumps from 00:00 to 01:00: the day ends at the jump.
            (
                "2027-03-17T09:00:00Z",
                "Asia/Beirut",
                "2027-03-27",
                "2027-03-27T22:00:00Z",
            ),
            (
                "2027-04-19T09:00:00Z",
                "Africa/Cairo",
                "2027-04-29",
                "2027-04-29T22:00:00Z",
            ),
            (
                "2027-08-25T13:00:00Z",
                "America/Santiago",
                "2027-09-04",
                "2027-09-05T04:00:00Z",
            ),
            // The clock returns from 01:00 to 00:00: the first midnight ends it.
            (
                "2027-10-27T13:00:00Z",
                "America/Havana",
                "2027-11-06",
                "2027-11-07T04:00:00Z",
            ),
            // The clock returns from 24:00 to 23:00, so the last day is not
            // over at the change. It ends one hour later.
            (
                "2027-10-18T09:00:00Z",
                "Africa/Cairo",
                "2027-10-28",
                "2027-10-28T22:00:00Z",
            ),
            (
                "2027-03-24T13:00:00Z",
                "America/Santiago",
                "2027-04-03",
                "2027-04-04T04:00:00Z",
            ),
        ] {
            assert_end(days(10), anchor, zone, last_day, ends_at);
        }
    }

    #[test]
    fn a_skipped_date_still_ends_the_limit() {
        // Samoa went from 29 December 2011 straight to 31 December.
        const APIA: &str = "Pacific/Apia";
        let skip = "2011-12-30T10:00:00Z";
        assert_end(days(1), "2011-12-28T20:00:00Z", APIA, "2011-12-29", skip);
        assert_end(days(1), "2011-12-29T20:00:00Z", APIA, "2011-12-30", skip);
        assert_end(
            days(2),
            "2011-12-29T20:00:00Z",
            APIA,
            "2011-12-31",
            "2011-12-31T10:00:00Z",
        );
        assert_end(months(1), "2011-11-30T20:00:00Z", APIA, "2011-12-30", skip);
    }

    #[test]
    fn amounts_outside_the_range_are_refused() {
        type Constructor = fn(u32) -> Result<CalendarLimit, CalendarEvaluationError>;
        let cases: [(Constructor, &'static str, u32); 3] = [
            (CalendarLimit::calendar_days, "calendar days", 3_650),
            (CalendarLimit::months, "months", 120),
            (CalendarLimit::years, "years", 10),
        ];
        for (constructor, unit, limit) in cases {
            assert!(constructor(1).is_ok(), "1 {unit}");
            assert!(constructor(limit).is_ok(), "{limit} {unit}");
            for value in [0, limit + 1, u32::MAX] {
                assert_eq!(
                    constructor(value),
                    Err(CalendarEvaluationError::InvalidCalendarLimit { value, unit, limit })
                );
            }
        }
        assert_eq!(
            CalendarLimit::months(121).unwrap_err().to_string(),
            "the limit of 121 months is out of range; use 1 to 120 months"
        );
        assert_eq!(years(10), months(120));
    }

    #[test]
    fn the_edges_of_the_supported_years_are_errors_and_never_panics() {
        let outside = Err(CalendarEvaluationError::CalendarLimitOutsideYears);
        assert_end(
            days(1),
            "9999-12-29T12:00:00Z",
            "UTC",
            "9999-12-30",
            "9999-12-31T00:00:00Z",
        );
        // The end of 31 December 9999 lies in the year 10000 in UTC, and in
        // the last hours of 9999 for a zone ahead of it.
        assert_eq!(days(1).end(instant("9999-12-30T12:00:00Z"), "UTC"), outside);
        assert_end(
            days(1),
            "9999-12-30T12:00:00Z",
            "Asia/Bangkok",
            "9999-12-31",
            "9999-12-31T17:00:00Z",
        );
        assert_eq!(
            days(1).end(instant("9999-12-31T12:00:00Z"), "Asia/Bangkok"),
            outside
        );
        assert_eq!(
            years(10).end(instant("9990-01-01T12:00:00Z"), "UTC"),
            outside
        );
        assert_end(
            days(1),
            "0001-01-01T12:00:00Z",
            "UTC",
            "0001-01-02",
            "0001-01-03T00:00:00Z",
        );
        let first = instant("0001-01-01T00:00:00Z");
        assert_eq!(days(1).end(first - TimeDelta::seconds(1), "UTC"), outside);
        for limit in [days(1), days(3_650), months(1), years(10)] {
            for zone in ["UTC", "Pacific/Kiritimati", "Pacific/Pago_Pago"] {
                for anchor in [DateTime::<Utc>::MIN_UTC, DateTime::<Utc>::MAX_UTC] {
                    assert_eq!(
                        limit.end(anchor, zone),
                        outside,
                        "{limit:?} {anchor} {zone}"
                    );
                }
            }
        }
    }

    #[test]
    fn an_unknown_timezone_is_refused() {
        for zone in ["", "Not/A_Zone", "+01:00"] {
            assert_eq!(
                days(1).end(instant("2027-01-31T09:00:00Z"), zone),
                Err(CalendarEvaluationError::InvalidTimezone)
            );
        }
    }

    /// In every zone, the limit ends exactly when the last day does. A clock
    /// that returned to a finished day would break this. No zone has done so
    /// since 2010, and a release of the zone data that brings one fails here.
    #[test]
    fn in_every_zone_the_end_separates_the_last_day_from_the_next() {
        let second = TimeDelta::seconds(1);
        for zone in chrono_tz::TZ_VARIANTS {
            let name = zone.name();
            let mut anchor = instant("2026-01-01T11:00:00Z");
            while anchor < instant("2028-01-01T00:00:00Z") {
                let end = days(1).end(anchor, name).expect("in range");
                let local = |at| local_date(at, name).expect("a known zone");
                assert_eq!(
                    end.last_day,
                    local(anchor) + Days::new(1),
                    "{name} {anchor}"
                );
                assert_eq!(local(end.ends_at - second), end.last_day, "{name} {anchor}");
                for later in [
                    TimeDelta::zero(),
                    TimeDelta::minutes(30),
                    TimeDelta::hours(3),
                ] {
                    assert!(local(end.ends_at + later) > end.last_day, "{name} {anchor}");
                }
                anchor += TimeDelta::days(1);
            }
        }
    }

    #[test]
    fn the_shortest_and_longest_lengths_are_known() {
        for (limit, shortest, longest) in [
            (days(1), 1, 1),
            (days(3_650), 3_650, 3_650),
            (months(1), 28, 31),
            (months(2), 59, 62),
            (months(3), 89, 92),
            (months(6), 181, 184),
            (months(11), 334, 337),
            (years(1), 365, 366),
            (years(2), 730, 731),
            (years(4), 1_460, 1_461),
            (years(10), 3_651, 3_653),
        ] {
            assert_eq!(
                (limit.shortest_days(), limit.longest_days()),
                (shortest, longest),
                "{limit:?}"
            );
        }
    }

    /// The bounds are exact, and they order any two limits that they separate.
    /// Every start date of the 400-year cycle is tried for every month count.
    #[test]
    fn the_order_rule_holds_for_every_start_day_of_400_years() {
        let first = date(2000, 1, 1);
        let starts: Vec<_> = first.iter_days().take(146_097).collect();
        assert_eq!(starts.last(), Some(&date(2399, 12, 31)));
        let mut previous = days(27);
        for count in 1..=MAXIMUM_LIMIT_MONTHS {
            let limit = months(count);
            let mut seen = (u32::MAX, 0);
            let mut last_day = first;
            for start in &starts {
                let last = limit.last_day(*start).expect("in range");
                assert!(last >= last_day, "a later start never ends earlier");
                last_day = last;
                let length = u32::try_from((last - *start).num_days()).expect("positive");
                seen = (seen.0.min(length), seen.1.max(length));
            }
            assert_eq!(
                seen,
                (limit.shortest_days(), limit.longest_days()),
                "{count} months"
            );
            // The bounds alone order any two month counts.
            assert!(
                previous.longest_days() < limit.shortest_days(),
                "{count} months"
            );
            previous = limit;
        }
    }

    #[test]
    fn one_limit_fits_in_another_only_with_room_to_open_late() {
        let fits = |inner: CalendarLimit, outer: CalendarLimit| {
            inner.most_seconds() < outer.least_seconds()
        };
        for (inner, outer) in [
            (days(24), months(1)),
            (months(1), months(2)),
            (months(11), years(1)),
            (days(361), years(1)),
            (months(1), days(35)),
        ] {
            assert!(fits(inner, outer), "{inner:?} {outer:?}");
        }
        // Each of these can end at the same midnight as the outer limit when
        // it opens after the next local midnight, or has no order at all.
        for (inner, outer) in [
            (days(25), months(1)),
            (days(27), months(1)),
            (days(27), days(28)),
            (days(364), years(1)),
            (days(31), months(1)),
            (months(12), years(1)),
        ] {
            assert!(!fits(inner, outer), "{inner:?} {outer:?}");
        }
    }

    /// Every zone, from the first and the last second of every local date in
    /// the year Samoa skipped a date and in a year to come.
    #[test]
    fn no_limit_is_shorter_or_longer_than_its_seconds_in_any_zone() {
        assert_eq!(
            (days(1).least_seconds(), days(1).most_seconds()),
            (0, 259_200)
        );
        assert_eq!(
            (years(1).least_seconds(), years(1).most_seconds()),
            (31_449_600, 31_795_200)
        );
        let limits = [days(1), days(10), months(1), years(1)].map(|limit| {
            let range = i64::from(limit.least_seconds())..=i64::from(limit.most_seconds());
            (limit, range)
        });
        let check = |zones: &[Tz]| {
            for zone in zones {
                let name = zone.name();
                for start in ["2011-01-01T12:00:00Z", "2027-01-01T12:00:00Z"] {
                    for day in 0..366 {
                        let next = days(1)
                            .end(instant(start) + TimeDelta::days(day), name)
                            .expect("in range")
                            .ends_at;
                        for anchor in [next - TimeDelta::seconds(1), next] {
                            for (limit, range) in &limits {
                                let end = limit.end(anchor, name).expect("in range").ends_at;
                                let seconds = (end - anchor).num_seconds();
                                assert!(
                                    range.contains(&seconds),
                                    "{limit:?} from {anchor} in {name}: {seconds}"
                                );
                            }
                        }
                    }
                }
            }
        };
        std::thread::scope(|scope| {
            for zones in chrono_tz::TZ_VARIANTS.chunks(chrono_tz::TZ_VARIANTS.len().div_ceil(8)) {
                scope.spawn(|| check(zones));
            }
        });
    }
}
