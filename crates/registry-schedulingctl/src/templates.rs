// SPDX-License-Identifier: Apache-2.0

//! The complete starter projects `schedulingctl init` writes.
//!
//! Each template is a working project: its policy passes the check with zero
//! findings and its fixtures replay all-Pass offline, which the tests prove
//! end to end. The files are the committed examples under
//! `products/scheduling/examples`, dated as of a common reference day.
//! Init moves their date groups together so the live supply is usable and
//! each fixture still proves the same scenario. Every file carries its
//! schema modeline on its first line.

use std::borrow::Cow;

use anyhow::{ensure, Result};
use chrono::{Datelike, Days, NaiveDate, Offset, TimeDelta, TimeZone, Weekday};
use chrono_tz::America::New_York;

#[cfg(test)]
pub(super) const EXAMPLE_DATE: NaiveDate = example_date(10, 1);
const EXAMPLE_COUNTER: NaiveDate = example_date(10, 5);
const EXAMPLE_ARRIVAL: NaiveDate = example_date(10, 10);
const EXAMPLE_FOLD: NaiveDate = example_date(11, 1);

const fn example_date(month: u32, day: u32) -> NaiveDate {
    NaiveDate::from_ymd_opt(2026, month, day).expect("valid starter reference date")
}

pub(super) fn date_file<'a>(
    template: &str,
    relative: &str,
    contents: &'a str,
    today: NaiveDate,
) -> Result<Cow<'a, str>> {
    let counter_shift = || {
        // The example opens on the Thursday before the Monday fixture. Shift
        // by whole weeks and choose a Monday whose opening has begun today.
        let monday = on_or_after(today - Days::new(2), Weekday::Mon);
        monday - EXAMPLE_COUNTER
    };
    let fold_shift = || next_new_york_fold(today).map(|fold| fold - EXAMPLE_FOLD);
    Ok(match (template, relative) {
        ("standalone-exact-time", "scheduling.yaml") => {
            let counter = counter_shift();
            let fold = fold_shift()?;
            shift_dates(contents, |date| {
                date + if date == EXAMPLE_FOLD { fold } else { counter }
            })
        }
        ("standalone-exact-time", "fixtures/counter-stations.yaml") => {
            let shift = counter_shift();
            shift_dates(contents, |date| date + shift)
        }
        ("standalone-exact-time", "records.yaml" | "fixtures/fold-day-rebooking.yaml")
        | ("resource-reservations", "records.yaml" | "fixtures/named-intervals.yaml") => {
            let shift = fold_shift()?;
            shift_dates(contents, |date| date + shift)
        }
        (
            "standalone-arrival-window",
            "scheduling.yaml"
            | "records.yaml"
            | "fixtures/household-morning.yaml"
            | "fixtures/household-afternoon.yaml",
        ) => {
            // Both named blocks need to be on the same Saturday, far enough
            // ahead for their lead time and the example cancellation cutoff.
            let saturday = on_or_after(today + Days::new(7), Weekday::Sat);
            let shift = saturday - EXAMPLE_ARRIVAL;
            shift_dates(contents, |date| date + shift)
        }
        ("resource-reservations", "scheduling.yaml") => {
            let year = next_new_york_fold(today)?.year();
            // Cover the fixture's November fold and the live dates leading up
            // to it, including when the fold will land in the next year.
            shift_dates(contents, |date| {
                let shifted = date.with_year(year).expect("valid opening date");
                if date == example_date(1, 1) {
                    shifted.min(today)
                } else {
                    shifted
                }
            })
        }
        _ => Cow::Borrowed(contents),
    })
}

fn on_or_after(date: NaiveDate, weekday: Weekday) -> NaiveDate {
    date + Days::new(u64::from(weekday.days_since(date.weekday())))
}

fn next_new_york_fold(today: NaiveDate) -> Result<NaiveDate> {
    // America/New_York returns to standard time on the first Sunday in November.
    let fold = |year| {
        let november = NaiveDate::from_ymd_opt(year, 11, 1).expect("valid November date");
        on_or_after(november, Weekday::Sun)
    };
    let this_year = fold(today.year());
    let fold = if this_year > today {
        this_year
    } else {
        fold(today.year() + 1)
    };
    // Both fixtures keep their original UTC clock times. Verify the offset
    // change at precisely 06:00 UTC with the same timezone data as replay.
    let transition = fold.and_hms_opt(6, 0, 0).expect("valid UTC time");
    let offset_seconds = |instant| {
        New_York
            .offset_from_utc_datetime(&instant)
            .fix()
            .local_minus_utc()
    };
    ensure!(
        offset_seconds(transition - TimeDelta::seconds(1)) == -4 * 3600
            && offset_seconds(transition) == -5 * 3600,
        "America/New_York fold on {fold} does not match the starter's 06:00 UTC transition in the installed timezone data"
    );
    Ok(fold)
}

/// Move ISO date prefixes in the built-in YAML, including the dates in UTC
/// timestamps. Keep the emitted file formatting and all clock times intact.
fn shift_dates(contents: &str, shift: impl Fn(NaiveDate) -> NaiveDate) -> Cow<'_, str> {
    let date_char = |c: char| c.is_ascii_digit() || c == '-';
    let mut output = String::with_capacity(contents.len());
    for token in contents.split_inclusive(|c| !date_char(c)) {
        let date = token.trim_end_matches(|c| !date_char(c));
        if date.len() == 10 {
            if let Ok(parsed) = NaiveDate::parse_from_str(date, "%Y-%m-%d") {
                output.push_str(&shift(parsed).format("%Y-%m-%d").to_string());
                output.push_str(&token[date.len()..]);
                continue;
            }
        }
        output.push_str(token);
    }
    Cow::Owned(output)
}

/// The example directory one template's files are read from.
macro_rules! example {
    ($template:literal, $file:literal) => {
        include_str!(concat!(
            "../../../products/scheduling/examples/",
            $template,
            "/",
            $file
        ))
    };
}

/// The files one template writes, relative to the project directory, in
/// write order. The first entry is always the authored policy.
pub(super) fn template_files(template: &str) -> Option<Vec<(&'static str, &'static str)>> {
    match template {
        "resource-reservations" => Some(vec![
            (
                "scheduling.yaml",
                example!("resource-reservations", "scheduling.yaml"),
            ),
            (
                "runtime.example.yaml",
                example!("resource-reservations", "runtime.example.yaml"),
            ),
            (
                "records.yaml",
                example!("resource-reservations", "records.yaml"),
            ),
            (
                "fixtures/named-intervals.yaml",
                example!("resource-reservations", "fixtures/named-intervals.yaml"),
            ),
            (
                "service.yaml",
                example!("resource-reservations", "service.yaml"),
            ),
            ("dev.yaml", example!("resource-reservations", "dev.yaml")),
            (
                "dev-journeys.yaml",
                example!("resource-reservations", "dev-journeys.yaml"),
            ),
        ]),
        "standalone-exact-time" => Some(vec![
            (
                "scheduling.yaml",
                example!("standalone-exact-time", "scheduling.yaml"),
            ),
            (
                "runtime.example.yaml",
                example!("standalone-exact-time", "runtime.example.yaml"),
            ),
            (
                "records.yaml",
                example!("standalone-exact-time", "records.yaml"),
            ),
            (
                "fixtures/counter-stations.yaml",
                example!("standalone-exact-time", "fixtures/counter-stations.yaml"),
            ),
            (
                "fixtures/fold-day-rebooking.yaml",
                example!("standalone-exact-time", "fixtures/fold-day-rebooking.yaml"),
            ),
            (
                "service.yaml",
                example!("standalone-exact-time", "service.yaml"),
            ),
            ("dev.yaml", example!("standalone-exact-time", "dev.yaml")),
            (
                "dev-journeys.yaml",
                example!("standalone-exact-time", "dev-journeys.yaml"),
            ),
        ]),
        "standalone-arrival-window" => Some(vec![
            (
                "scheduling.yaml",
                example!("standalone-arrival-window", "scheduling.yaml"),
            ),
            (
                "runtime.example.yaml",
                example!("standalone-arrival-window", "runtime.example.yaml"),
            ),
            (
                "records.yaml",
                example!("standalone-arrival-window", "records.yaml"),
            ),
            (
                "fixtures/household-morning.yaml",
                example!(
                    "standalone-arrival-window",
                    "fixtures/household-morning.yaml"
                ),
            ),
            (
                "fixtures/household-afternoon.yaml",
                example!(
                    "standalone-arrival-window",
                    "fixtures/household-afternoon.yaml"
                ),
            ),
            (
                "service.yaml",
                example!("standalone-arrival-window", "service.yaml"),
            ),
            (
                "dev.yaml",
                example!("standalone-arrival-window", "dev.yaml"),
            ),
            (
                "dev-journeys.yaml",
                example!("standalone-arrival-window", "dev-journeys.yaml"),
            ),
        ]),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use registry_scheduling_core::{
        AboveHighestBand, CaseStatus, RequiredUnitsPolicy, SchedulingFixture, SchedulingPolicy,
        SchedulingRecords, AUTHORED_POLICY_FILE, SCHEDULING_FIXTURE_API_VERSION,
        SCHEDULING_FIXTURE_KIND, SCHEDULING_POLICY_API_VERSION, SCHEDULING_POLICY_KIND,
    };

    const TEMPLATE_NAMES: [&str; 3] = [
        "standalone-exact-time",
        "standalone-arrival-window",
        "resource-reservations",
    ];

    fn policy_of(files: &[(&'static str, &'static str)]) -> SchedulingPolicy {
        SchedulingPolicy::read(files[0].0, files[0].1.as_bytes())
            .unwrap_or_else(|report| panic!("{}", report.render_human()))
            .value
    }

    fn file<'a>(files: &'a [(&'static str, &'static str)], name: &str) -> &'a str {
        files
            .iter()
            .find(|(relative, _)| *relative == name)
            .unwrap_or_else(|| panic!("the template carries {name}"))
            .1
    }

    #[test]
    fn the_templates_include_appointments_and_resource_reservations() {
        for template in TEMPLATE_NAMES {
            assert!(template_files(template).is_some(), "{template}");
        }
        assert!(template_files("standalone-decision").is_none());
        assert!(template_files("").is_none());
    }

    /// CFG-SCHEMA-7: every YAML file `init` writes names its schema on its
    /// first line.
    #[test]
    fn every_template_file_names_its_schema_on_its_first_line() {
        for template in TEMPLATE_NAMES {
            for (relative, contents) in template_files(template).unwrap() {
                let (owner, format) = match relative {
                    "scheduling.yaml" => ("scheduling", "project"),
                    "records.yaml" => ("scheduling", "records"),
                    "runtime.example.yaml" => ("scheduling", "runtime"),
                    "service.yaml" => ("rstack", "service"),
                    "dev.yaml" => ("rstack", "dev"),
                    "dev-journeys.yaml" => ("rstack", "journeys"),
                    _ if relative.starts_with("fixtures/") => ("scheduling", "fixture"),
                    _ => panic!("{template}: unexpected file {relative}"),
                };
                assert_eq!(
                    contents.lines().next(),
                    Some(
                        format!(
                            "# yaml-language-server: $schema=https://id.registrystack.org/\
                             schemas/{owner}/{format}/{format}.v1alpha1.schema.json"
                        )
                        .as_str()
                    ),
                    "{template}/{relative}"
                );
            }
        }
    }

    #[test]
    fn every_template_carries_records_that_read_against_its_policy() {
        for template in TEMPLATE_NAMES {
            let files = template_files(template).unwrap();
            let policy = policy_of(&files);
            let facts = SchedulingRecords::read(
                "records.yaml",
                file(&files, "records.yaml").as_bytes(),
                &policy,
            )
            .unwrap_or_else(|report| panic!("{template}: {}", report.render_human()))
            .value
            .into_facts();
            for offering in &policy.offerings {
                assert!(
                    facts.location(&offering.location).is_some(),
                    "{template}: an offering names a location the records do not carry"
                );
                if let Some(exact_time) = &offering.exact_time {
                    assert!(
                        facts.pool(&exact_time.pool).is_some(),
                        "{template}: an offering names a pool the records do not carry"
                    );
                }
            }
        }
    }

    #[test]
    fn every_template_policy_reads_clean_with_pinned_names() {
        for template in TEMPLATE_NAMES {
            let files = template_files(template).unwrap();
            assert_eq!(files[0].0, AUTHORED_POLICY_FILE);
            let policy = policy_of(&files);
            assert_eq!(policy.api_version, SCHEDULING_POLICY_API_VERSION);
            assert_eq!(policy.kind, SCHEDULING_POLICY_KIND);
        }
    }

    #[test]
    fn every_template_fixture_reads_and_fits_its_policy() {
        for template in TEMPLATE_NAMES {
            let files = template_files(template).unwrap();
            let policy = policy_of(&files);
            for (relative, contents) in template_fixtures(&files) {
                let fixture = SchedulingFixture::read(relative, contents.as_bytes(), &policy)
                    .unwrap_or_else(|report| panic!("{}", report.render_human()))
                    .value;
                assert_eq!(fixture.api_version, SCHEDULING_FIXTURE_API_VERSION);
                assert_eq!(fixture.kind, SCHEDULING_FIXTURE_KIND);
            }
        }
    }

    /// The acceptance proof for the templates: every fixture replays
    /// all-Pass against its own template policy.
    #[test]
    fn every_template_fixture_replays_all_pass() {
        for template in TEMPLATE_NAMES {
            let files = template_files(template).unwrap();
            let policy = policy_of(&files);
            for (relative, contents) in template_fixtures(&files) {
                let fixture = SchedulingFixture::read(relative, contents.as_bytes(), &policy)
                    .unwrap_or_else(|report| panic!("{}", report.render_human()))
                    .value;
                let outcomes = fixture
                    .replay(&policy)
                    .unwrap_or_else(|error| panic!("{relative}: the fixture replays: {error}"));
                assert!(
                    outcomes
                        .iter()
                        .all(|outcome| outcome.status == CaseStatus::Pass),
                    "{template}/{relative}: {outcomes:?}"
                );
            }
        }
    }

    /// The template's replay fixtures, in write order. The runtime example is
    /// written beside the policy and is not a fixture.
    fn template_fixtures<'a>(
        files: &'a [(&'static str, &'static str)],
    ) -> Vec<(&'static str, &'a str)> {
        files
            .iter()
            .filter(|(relative, _)| {
                relative.starts_with("fixtures/") && relative.ends_with(".yaml")
            })
            .map(|(relative, contents)| (*relative, *contents))
            .collect()
    }

    /// The arrival-window template's second offering exists so an adopter has
    /// a working example of a banded units table that refuses a party above
    /// its highest band, rather than only the fixed per-recipient table the
    /// first offering demonstrates.
    #[test]
    fn the_arrival_window_template_demonstrates_a_banded_table_refusing_above_its_highest_band() {
        let files = template_files("standalone-arrival-window").unwrap();
        let policy = policy_of(&files);
        let records = SchedulingRecords::read(
            "records.yaml",
            file(&files, "records.yaml").as_bytes(),
            &policy,
        )
        .unwrap_or_else(|report| panic!("{}", report.render_human()))
        .value
        .into_facts();
        let window = records
            .windows
            .iter()
            .find(|window| window.id == "household-afternoon-window")
            .expect("the afternoon window is published");
        assert!(matches!(
            window.units_policy,
            RequiredUnitsPolicy::BandedTable {
                above_highest_band: AboveHighestBand::Refuse {},
                ..
            }
        ));

        let (relative, contents) = template_fixtures(&files)
            .into_iter()
            .find(|(relative, _)| relative.contains("household-afternoon"))
            .expect("the afternoon fixture ships with the template");
        let fixture = SchedulingFixture::read(relative, contents.as_bytes(), &policy)
            .unwrap_or_else(|report| panic!("{}", report.render_human()))
            .value;
        let outcomes = fixture
            .replay(&policy)
            .unwrap_or_else(|error| panic!("{relative}: the fixture replays: {error}"));
        assert!(
            outcomes
                .iter()
                .all(|outcome| outcome.status == CaseStatus::Pass),
            "{outcomes:?}"
        );
        let refused = outcomes
            .iter()
            .find(|outcome| outcome.name.contains("above-the-highest-band"))
            .expect("a case exercises the above-highest-band refusal");
        assert!(
            refused
                .detail
                .as_deref()
                .is_some_and(|detail| detail.contains("party.capacity-inadequate")),
            "{refused:?}"
        );
    }

    #[test]
    fn the_exact_time_template_carries_the_example_and_both_fixtures() {
        let files = template_files("standalone-exact-time").unwrap();
        let names: Vec<&str> = files.into_iter().map(|(relative, _)| relative).collect();
        assert_eq!(
            names,
            vec![
                "scheduling.yaml",
                "runtime.example.yaml",
                "records.yaml",
                "fixtures/counter-stations.yaml",
                "fixtures/fold-day-rebooking.yaml",
                "service.yaml",
                "dev.yaml",
                "dev-journeys.yaml",
            ]
        );
    }
}
