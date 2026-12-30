// SPDX-License-Identifier: Apache-2.0

//! Named IANA timezones for chrono, read from the data compiled into the build.
//!
//! The rules come from `jiff-tzdb` and are evaluated by `jiff`. Neither the
//! zone files of the operating system nor its configured timezone is ever
//! read, so every replica of one release gives the same answer.

use std::{collections::BTreeMap, fmt, str::FromStr, sync::LazyLock};

use chrono::{FixedOffset, LocalResult, NaiveDate, NaiveDateTime, NaiveTime, Offset};
use jiff::{
    tz::{AmbiguousOffset, TimeZone},
    Timestamp,
};

/// The release of the IANA timezone data in this build, such as `2026f`.
pub const ZONE_DATA_VERSION: &str = jiff_tzdb::VERSION;

/// One named IANA timezone, such as `Asia/Bangkok`.
///
/// Parse it from its exact name. The lookup is case-sensitive and accepts the
/// backward-compatible aliases, such as `Asia/Calcutta`.
#[derive(Clone, Copy)]
pub struct Zone {
    name: &'static str,
    rules: &'static TimeZone,
}

/// The value is not the exact name of an IANA timezone.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[error("the value is not a named IANA timezone")]
pub struct UnknownZone;

/// The UTC offset of one [`Zone`] at one instant.
#[derive(Clone, Copy, Debug)]
pub struct ZoneOffset {
    zone: Zone,
    fixed: FixedOffset,
}

static ZONES: LazyLock<BTreeMap<&'static str, TimeZone>> = LazyLock::new(|| {
    jiff_tzdb::available()
        // IANA's placeholder for a clock that nobody has set yet.
        .filter(|name| *name != "Factory")
        .filter_map(jiff_tzdb::get)
        .map(|(name, data)| {
            let rules = TimeZone::tzif(name, data).expect("the compiled zone data is valid TZif");
            (name, rules)
        })
        .collect()
});

impl Zone {
    /// Every zone name in the compiled data, aliases included.
    #[cfg(test)]
    pub(crate) fn all() -> Vec<Self> {
        ZONES
            .iter()
            .map(|(&name, rules)| Self { name, rules })
            .collect()
    }

    /// The IANA name, exactly as it was parsed.
    pub fn name(self) -> &'static str {
        self.name
    }

    fn at(self, offset: jiff::tz::Offset) -> ZoneOffset {
        ZoneOffset {
            zone: self,
            fixed: FixedOffset::east_opt(offset.seconds())
                .expect("every IANA offset is shorter than a day"),
        }
    }
}

impl FromStr for Zone {
    type Err = UnknownZone;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        ZONES
            .get_key_value(value)
            .map(|(&name, rules)| Self { name, rules })
            .ok_or(UnknownZone)
    }
}

impl fmt::Debug for Zone {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.name)
    }
}

impl Offset for ZoneOffset {
    fn fix(&self) -> FixedOffset {
        self.fixed
    }
}

impl fmt::Display for ZoneOffset {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.fixed.fmt(formatter)
    }
}

impl chrono::TimeZone for Zone {
    type Offset = ZoneOffset;

    fn from_offset(offset: &Self::Offset) -> Self {
        offset.zone
    }

    /// The offset at local midnight, as chrono's own `Local` answers.
    fn offset_from_local_date(&self, local: &NaiveDate) -> LocalResult<Self::Offset> {
        self.offset_from_local_datetime(&local.and_time(NaiveTime::MIN))
    }

    fn offset_from_local_datetime(&self, local: &NaiveDateTime) -> LocalResult<Self::Offset> {
        let wall = jiff::tz::Offset::UTC.to_datetime(timestamp(local));
        let (before, after) = match self.rules.to_ambiguous_timestamp(wall).offset() {
            AmbiguousOffset::Unambiguous { offset } => {
                return LocalResult::Single(self.at(offset));
            }
            AmbiguousOffset::Gap { before, after } | AmbiguousOffset::Fold { before, after } => {
                (before, after)
            }
        };
        // jiff also applies the yearly rule at the end of the data to the hour
        // before that rule begins, so an offset counts only if the clock had it.
        let had = |offset: jiff::tz::Offset| {
            offset
                .to_timestamp(wall)
                .is_ok_and(|instant| self.rules.to_offset(instant) == offset)
        };
        match (had(before), had(after)) {
            // The offset before the change belongs to the earlier instant.
            (true, true) => LocalResult::Ambiguous(self.at(before), self.at(after)),
            (true, false) => LocalResult::Single(self.at(before)),
            (false, true) => LocalResult::Single(self.at(after)),
            (false, false) => LocalResult::None,
        }
    }

    fn offset_from_utc_date(&self, utc: &NaiveDate) -> Self::Offset {
        self.offset_from_utc_datetime(&utc.and_time(NaiveTime::MIN))
    }

    fn offset_from_utc_datetime(&self, utc: &NaiveDateTime) -> Self::Offset {
        self.at(self.rules.to_offset(timestamp(utc)))
    }
}

/// The whole second of `value`, read as UTC. Every IANA change falls on a
/// whole second. chrono reaches further than the years -9999 to 9999 that jiff
/// holds, and a value beyond them takes the offset at their nearest end.
fn timestamp(value: &NaiveDateTime) -> Timestamp {
    let seconds = value
        .and_utc()
        .timestamp()
        .clamp(Timestamp::MIN.as_second(), Timestamp::MAX.as_second());
    Timestamp::from_second(seconds).expect("the clamped second is in range")
}

#[cfg(test)]
mod tests {
    use chrono::{DateTime, TimeZone as _, Utc};

    use super::*;

    fn zone(name: &str) -> Zone {
        name.parse()
            .unwrap_or_else(|error| panic!("{name}: {error}"))
    }

    fn wall(name: &str, instant: &str) -> String {
        let instant: DateTime<Utc> = instant.parse().expect("a valid instant");
        instant.with_timezone(&zone(name)).to_rfc3339()
    }

    fn local(value: &str) -> NaiveDateTime {
        value.parse().expect("a valid local time")
    }

    #[test]
    fn only_the_exact_name_of_a_zone_or_an_alias_is_accepted() {
        for name in [
            "Africa/Casablanca",
            "America/Argentina/ComodRivadavia",
            "America/Vancouver",
            "Asia/Calcutta",
            "Asia/Kolkata",
            "CET",
            "Canada/Pacific",
            "EST5EDT",
            "Etc/GMT+5",
            "Europe/Kiev",
            "GB-Eire",
            "GMT",
            "GMT+0",
            "UTC",
            "Zulu",
        ] {
            assert_eq!(zone(name).name(), name);
        }
        for value in [
            "",
            " UTC",
            "UTC ",
            "utc",
            "Utc",
            "africa/casablanca",
            "AFRICA/CASABLANCA",
            "Asia/bangkok",
            "Asia/Bangkok/",
            "Asia",
            "Mars/Olympus",
            "Factory",
            "localtime",
            "posix/UTC",
            "+01:00",
            "EST5EDT,M3.2.0,M11.1.0",
        ] {
            assert_eq!(value.parse::<Zone>().err(), Some(UnknownZone), "{value:?}");
        }
    }

    /// The names of the previous zone database, which stopped at 2025b. A
    /// stored configuration names them, so a later release keeps them all.
    #[test]
    fn no_zone_name_is_lost_with_new_data() {
        let names = Zone::all().len();
        assert!(names >= 597, "{names}");
    }

    #[test]
    fn the_rules_are_those_of_the_compiled_release() {
        assert_eq!(ZONE_DATA_VERSION, "2026f");
        // Morocco stays on UTC from 20 September 2026.
        for (instant, expected) in [
            ("2026-09-19T12:00:00Z", "2026-09-19T13:00:00+01:00"),
            ("2026-12-31T12:00:00Z", "2026-12-31T12:00:00+00:00"),
        ] {
            assert_eq!(wall("Africa/Casablanca", instant), expected);
        }
        // British Columbia stays on -07 after 1 November 2026.
        for (instant, expected) in [
            ("2026-01-15T20:00:00Z", "2026-01-15T12:00:00-08:00"),
            ("2026-10-31T20:00:00Z", "2026-10-31T13:00:00-07:00"),
            ("2026-12-01T20:00:00Z", "2026-12-01T13:00:00-07:00"),
        ] {
            assert_eq!(wall("America/Vancouver", instant), expected);
        }
    }

    /// Run the test above again on a host whose zone files are wrong.
    #[test]
    fn the_timezone_files_and_settings_of_the_host_change_nothing() {
        let host = tempfile::tempdir().expect("a temporary directory");
        let (_, tokyo) = jiff_tzdb::get("Asia/Tokyo").expect("the data has Tokyo");
        for name in ["Africa/Casablanca", "America/Vancouver", "UTC"] {
            let file = host.path().join(name);
            std::fs::create_dir_all(file.parent().expect("a parent")).expect("a directory");
            std::fs::write(file, tokyo).expect("a zone file");
        }
        let program = std::env::current_exe().expect("this test program");
        for directory in [host.path(), &host.path().join("absent")] {
            let run = std::process::Command::new(&program)
                .args([
                    "--exact",
                    "zone::tests::the_rules_are_those_of_the_compiled_release",
                ])
                .env("TZDIR", directory)
                .env("TZ", "Asia/Tokyo")
                .output()
                .expect("the test program runs");
            let output = String::from_utf8_lossy(&run.stdout);
            assert!(run.status.success(), "{output}");
            assert!(output.contains("1 passed"), "{output}");
        }
    }

    #[test]
    fn a_missing_hour_has_no_offset_and_a_double_hour_has_the_earlier_first() {
        let zone = zone("America/New_York");
        let seconds = |value| {
            zone.offset_from_local_datetime(&local(value))
                .map(|offset| offset.fix().local_minus_utc())
        };
        for (value, expected) in [
            ("2026-03-08T01:59:59", LocalResult::Single(-18_000)),
            ("2026-03-08T02:00:00", LocalResult::None),
            ("2026-03-08T02:59:59", LocalResult::None),
            ("2026-03-08T03:00:00", LocalResult::Single(-14_400)),
            ("2026-11-01T00:59:59", LocalResult::Single(-14_400)),
            (
                "2026-11-01T01:00:00",
                LocalResult::Ambiguous(-14_400, -18_000),
            ),
            (
                "2026-11-01T01:59:59",
                LocalResult::Ambiguous(-14_400, -18_000),
            ),
            ("2026-11-01T02:00:00", LocalResult::Single(-18_000)),
        ] {
            assert_eq!(seconds(value), expected, "{value}");
        }
    }

    /// Greenland moved to -02 in March 2023 and kept it in October 2023, on the
    /// day its yearly rule began. No hour of that evening came twice.
    #[test]
    fn the_evening_before_a_yearly_rule_begins_has_one_offset() {
        for name in ["America/Nuuk", "America/Godthab"] {
            for value in [
                "2023-10-28T22:59:59",
                "2023-10-28T23:00:00",
                "2023-10-28T23:59:59",
                "2023-10-29T00:00:00",
            ] {
                let offset = zone(name).offset_from_local_datetime(&local(value));
                assert_eq!(
                    offset.map(|offset| offset.fix().local_minus_utc()),
                    LocalResult::Single(-7_200),
                    "{name} {value}"
                );
            }
        }
    }

    /// Around every change of every zone, a local time answers with exactly
    /// the offsets that the zone's clock had when it showed that time.
    #[test]
    fn a_local_time_answers_with_exactly_the_offsets_the_clock_had() {
        let end = Timestamp::from_second(4_102_444_800).expect("the year 2100");
        for zone in Zone::all() {
            let changes: Vec<_> = zone
                .rules
                .following(Timestamp::MIN)
                .map(|change| change.timestamp())
                .take_while(|instant| *instant < end)
                .collect();
            for change in changes {
                for seconds in [-7_201, -3_600, -1_800, -1, 0, 1, 1_799, 3_600, 7_200] {
                    let instant = DateTime::from_timestamp(change.as_second() + seconds, 0)
                        .expect("a valid instant")
                        .naive_utc();
                    let offset = zone.offset_from_utc_datetime(&instant).fix();
                    let shown = instant + offset;
                    let answers: Vec<_> = match zone.offset_from_local_datetime(&shown) {
                        LocalResult::None => vec![],
                        LocalResult::Single(one) => vec![one],
                        LocalResult::Ambiguous(first, second) => vec![first, second],
                    };
                    let context = format!("{} at {instant}", zone.name());
                    assert!(answers.iter().any(|o| o.fix() == offset), "{context}");
                    for answer in answers {
                        let answered = shown - answer.fix();
                        assert_eq!(
                            zone.offset_from_utc_datetime(&answered).fix(),
                            answer.fix(),
                            "{context}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn a_date_beyond_the_years_of_the_rules_takes_their_nearest_offset() {
        for zone in Zone::all() {
            for value in [NaiveDateTime::MIN, NaiveDateTime::MAX] {
                let offset = zone.offset_from_utc_datetime(&value);
                assert_eq!(offset.fix(), offset.fixed, "{}", zone.name());
                assert!(
                    zone.offset_from_local_datetime(&value).single().is_some(),
                    "{}",
                    zone.name()
                );
            }
        }
    }
}
