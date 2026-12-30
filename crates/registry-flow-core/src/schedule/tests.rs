// SPDX-License-Identifier: Apache-2.0
use super::{Due, Overlap, Schedule, Transition, RULES_REVISION};
use crate::{native::decode, Errors, PROJECT_V2_FORMAT};
use chrono::{DateTime, Duration, NaiveDate, Utc};

const LOCAL: &str =
    "id: weekly\nweekdays: [monday]\nat: '08:00'\ntimezone: UTC\nlateStartMinutes: 60";

fn read(fields: &str) -> Result<Schedule, Errors> {
    let source = format!(
        "apiVersion: id.registrystack.org/formats/flow/project/v1alpha2\nkind: FlowProject\n{fields}\n"
    );
    decode("flow.yaml", source.as_bytes(), &PROJECT_V2_FORMAT).map(|d| d.value)
}

fn schedule(zone: &str, days: &str, at: &str, late: u32) -> Schedule {
    read(&format!(
        "id: weekly\nweekdays: [{days}]\nat: '{at}'\ntimezone: {zone}\nlateStartMinutes: {late}"
    ))
    .unwrap()
}

fn utc(value: &str) -> DateTime<Utc> {
    value.parse().unwrap()
}

fn date(value: &str) -> NaiveDate {
    value.parse().unwrap()
}

#[test]
fn the_shared_reader_refuses_ambiguous_values_and_extra_settings_at_source() {
    assert_eq!(read(LOCAL).unwrap().overlap, Overlap::Skip);
    assert_eq!(
        read(&format!("{LOCAL}\noverlap: skip")).unwrap().overlap,
        Overlap::Skip
    );
    for line in LOCAL.lines() {
        let missing = read(&LOCAL.replace(line, "")).unwrap_err();
        assert_eq!(missing[0].code, "config.missing-key");
    }
    for (from, to, path) in [
        ("weekly", "BadId", "/id"),
        ("monday", "monday, monday", "/weekdays/1"),
        ("monday", "Monday", "/weekdays/0"),
        ("monday", "mon", "/weekdays/0"),
        ("60", "-1", "/lateStartMinutes"),
        ("60", "1441", "/lateStartMinutes"),
        ("60", "'60'", "/lateStartMinutes"),
        ("60", "60.0", "/lateStartMinutes"),
        ("60", "60\noverlap: queue", "/overlap"),
        ("60", "60\noverlap: null", "/overlap"),
        ("60", "60\ncron: hidden", "/cron"),
        ("60", "60\nlateStartMinutes: 1", "/lateStartMinutes"),
    ] {
        let errors = read(&LOCAL.replace(from, to)).unwrap_err();
        let err = &errors[0];
        assert_eq!(err.path, path);
        assert!(err.source.as_ref().unwrap().line.is_some());
        assert!(!err.suggested_action.is_empty());
    }
}

#[test]
fn invalid_calendar_values_have_relative_diagnostics_and_never_resolve() {
    for (from, to, path) in [
        ("monday", "", "/weekdays"),
        ("UTC", "Hidden/Unknown", "/timezone"),
        ("UTC", "'+02:00'", "/timezone"),
        ("UTC", "utc", "/timezone"),
        ("08:00", "8:00", "/at"),
        ("08:00", " 8:00", "/at"),
        ("08:00", "08:0", "/at"),
        ("08:00", "08:00:00", "/at"),
        ("08:00", "24:00", "/at"),
        ("08:00", "08:60", "/at"),
    ] {
        let s = read(&LOCAL.replace(from, to)).unwrap();
        let err = s.validate().unwrap_err();
        assert_eq!(err.path, path);
        assert!(!err.suggested_action.is_empty());
        assert!(!err.render_human().contains("Hidden"));
        assert!(s.resolve(date("2026-01-05")).is_err());
        assert!(s.preview(utc("2026-01-01T00:00:00Z")).is_err());
    }
}

#[test]
fn monday_is_local_and_the_utc_offset_and_rules_are_pinned() {
    for (zone, instant, offset) in [
        ("Asia/Kathmandu", "2026-01-05T02:15:00Z", 20_700),
        ("America/New_York", "2026-01-05T13:00:00Z", -18_000),
        ("Pacific/Kiritimati", "2026-01-04T18:00:00Z", 50_400),
        ("Africa/Casablanca", "2026-01-05T07:00:00Z", 3_600),
        ("America/Vancouver", "2026-01-05T16:00:00Z", -28_800),
    ] {
        let s = schedule(zone, "monday", "08:00", 60);
        let slot = s.resolve(date("2026-01-05")).unwrap().unwrap();
        assert_eq!(slot.schedule_id.as_str(), "weekly");
        assert_eq!(slot.local_date, date("2026-01-05"));
        assert_eq!(slot.instant, utc(instant));
        assert_eq!(slot.offset_seconds, offset);
        assert_eq!(
            slot.rules_revision,
            registry_platform_calendar::ZONE_DATA_VERSION
        );
        assert_eq!(slot.rules_revision, RULES_REVISION);
        assert!(s.resolve(date("2026-01-06")).unwrap().is_none());
    }
}

#[test]
fn slots_follow_the_clocks_that_stopped_changing_in_2026() {
    for (zone, instant, offset) in [
        ("Africa/Casablanca", "2026-12-28T08:00:00Z", 0),
        ("America/Vancouver", "2026-12-28T15:00:00Z", -25_200),
    ] {
        let s = schedule(zone, "monday", "08:00", 60);
        let slot = s.resolve(date("2026-12-28")).unwrap().unwrap();
        assert_eq!(slot.instant, utc(instant));
        assert_eq!(slot.offset_seconds, offset);
    }
}

#[test]
fn an_open_predecessor_or_pause_cannot_grant_a_late_or_future_start() {
    let slot = read(LOCAL)
        .unwrap()
        .resolve(date("2026-01-05"))
        .unwrap()
        .unwrap();
    let last = utc("2026-01-05T09:00:59Z");
    assert_eq!(slot.cutoff, utc("2026-01-05T09:01:00Z"));
    assert_eq!(slot.classify(slot.instant, false, false), Due::Eligible);
    assert_eq!(slot.classify(last, false, false), Due::Eligible);
    assert_eq!(slot.classify(last, true, false), Due::Paused);
    assert_eq!(slot.classify(last, false, true), Due::Overlap);
    assert_eq!(slot.classify(slot.cutoff, false, false), Due::Late);
    assert_eq!(
        slot.classify(slot.instant - Duration::nanoseconds(1), true, true),
        Due::Future
    );
}

#[test]
fn cutoff_includes_the_last_whole_minute_and_stops_at_the_next_occurrence() {
    let monday = date("2026-01-05");
    for (late, days, minutes) in [
        (0, "monday", 1),
        (1440, "monday", 1441),
        (1440, "tuesday, monday", 1440),
    ] {
        let slot = schedule("UTC", days, "08:00", late)
            .resolve(monday)
            .unwrap()
            .unwrap();
        assert_eq!(slot.cutoff - slot.instant, Duration::minutes(minutes));
        assert_eq!(
            slot.classify(slot.cutoff - Duration::nanoseconds(1), false, false),
            Due::Eligible
        );
        assert_eq!(slot.classify(slot.cutoff, false, false), Due::Late);
    }
    let s = schedule("America/New_York", "saturday, sunday", "08:00", 1440);
    let before_gap = s.resolve(date("2026-03-07")).unwrap().unwrap();
    assert_eq!(before_gap.cutoff - before_gap.instant, Duration::hours(23));
    let before_fold = s.resolve(date("2026-10-31")).unwrap().unwrap();
    assert_eq!(
        before_fold.cutoff - before_fold.instant,
        Duration::minutes(1441)
    );
}

#[test]
fn gap_moves_to_first_real_instant_and_fold_uses_earlier_offset_once() {
    let s = schedule("America/New_York", "sunday", "02:30", 0);
    let gap = s.resolve(date("2026-03-08")).unwrap().unwrap();
    assert_eq!(gap.instant, utc("2026-03-08T07:00:00Z"));
    assert_eq!(gap.offset_seconds, -14400);
    let s = schedule("America/New_York", "sunday", "01:30", 0);
    let day = utc("2026-11-01T00:00:00Z");
    let slots = s.enumerate(day, day + Duration::days(1), None, 2).unwrap();
    assert_eq!(slots.len(), 1);
    assert_eq!(slots[0].instant, utc("2026-11-01T05:30:00Z"));
    assert_eq!(slots[0].offset_seconds, -14400);
    assert!(s
        .enumerate(day + Duration::hours(6), day + Duration::hours(7), None, 2)
        .unwrap()
        .is_empty());
}

#[test]
fn preview_returns_ten_real_slots_and_exact_zone_changes_in_the_next_year() {
    let start = utc("2026-01-01T00:00:00Z");
    let s = schedule("America/New_York", "monday", "08:00", 60);
    let preview = s.preview(start).unwrap();
    assert_eq!(preview.slots.len(), 10);
    assert_eq!(preview.slots[0].instant, utc("2026-01-05T13:00:00Z"));
    assert_eq!(preview.slots[9].instant, utc("2026-03-09T12:00:00Z"));
    assert_eq!(
        preview.transitions,
        [
            Transition {
                instant: utc("2026-03-08T07:00:00Z"),
                before_offset_seconds: -18000,
                after_offset_seconds: -14400
            },
            Transition {
                instant: utc("2026-11-01T06:00:00Z"),
                before_offset_seconds: -14400,
                after_offset_seconds: -18000
            }
        ]
    );
    assert!(read(LOCAL)
        .unwrap()
        .preview(start)
        .unwrap()
        .transitions
        .is_empty());
}

#[test]
fn outage_pages_continue_after_local_date_and_never_backfill_on_clock_rollback() {
    let s = read(LOCAL).unwrap();
    let start = utc("2026-01-05T08:00:00Z");
    let end = utc("2026-02-02T08:00:00Z");
    let old = s.enumerate(start, end, None, 2).unwrap();
    assert_eq!(old.len(), 2);
    assert_eq!(old[0].instant, start);
    assert_eq!(old[1].local_date, date("2026-01-12"));
    let after = Some(old[1].local_date);
    let later = s.enumerate(start, end, after, 3).unwrap();
    assert_eq!(later.len(), 2);
    assert_eq!(later[0].local_date, date("2026-01-19"));
    assert_eq!(later[1].local_date, date("2026-01-26"));
    assert!(later
        .iter()
        .all(|slot| slot.classify(end, false, false) == Due::Late));
    assert!(s
        .enumerate(start, start + Duration::hours(1), after, 2)
        .unwrap()
        .is_empty());
    assert!(s.enumerate(end, start, None, 2).unwrap().is_empty());
    assert!(s.enumerate(start, end, None, 0).is_err());
    assert!(s.enumerate(start, end, None, 257).is_err());
    assert_eq!(
        s.enumerate(start, utc("9999-12-01T00:00:00Z"), None, 256)
            .unwrap()
            .len(),
        256
    );
}

#[test]
fn activation_at_the_scheduled_instant_selects_only_the_new_schedule() {
    let s = schedule("Pacific/Kiritimati", "monday", "08:00", 60);
    let cut = utc("2026-01-04T18:00:00Z");
    let before = cut - Duration::milliseconds(1);
    let after = cut + Duration::milliseconds(1);
    assert!(s.enumerate(before, cut, None, 1).unwrap().is_empty());
    let new = s.enumerate(cut, after, None, 1).unwrap();
    assert_eq!(new[0].local_date, date("2026-01-05"));
    assert!(s
        .enumerate(after, cut + Duration::days(1), None, 1)
        .unwrap()
        .is_empty());
}

#[test]
fn a_skipped_date_keeps_its_identity_when_two_dates_resolve_to_one_instant() {
    let s = schedule("Pacific/Apia", "friday, saturday", "00:00", 60);
    let start = utc("2011-12-30T10:00:00Z");
    let end = start + Duration::minutes(1);
    let fri = s.enumerate(start, end, None, 1).unwrap().remove(0);
    let sat = s
        .enumerate(start, end, Some(fri.local_date), 1)
        .unwrap()
        .remove(0);
    assert_eq!(fri.local_date, date("2011-12-30"));
    assert_eq!(sat.local_date, date("2011-12-31"));
    assert_eq!(fri.instant, sat.instant);
    assert_eq!(fri.cutoff, sat.instant);
    assert_eq!(fri.classify(start, false, false), Due::Late);
    assert_eq!(sat.classify(start, false, false), Due::Eligible);
}

#[cfg(feature = "schema")]
#[test]
fn schedule_schema_retains_the_reader_bounds_and_default() {
    let schema = serde_json::to_value(schemars::schema_for!(Schedule)).unwrap();
    let fields = &schema["properties"];
    assert_eq!(schema["additionalProperties"], false);
    assert_eq!(fields["id"]["$ref"], "#/$defs/LocalId");
    assert_eq!(fields["weekdays"]["uniqueItems"], true);
    assert_eq!(fields["weekdays"]["minItems"], 1);
    assert_eq!(fields["weekdays"]["maxItems"], 7);
    assert_eq!(fields["lateStartMinutes"]["minimum"], 0);
    assert_eq!(fields["lateStartMinutes"]["maximum"], 1440);
    assert_eq!(fields["overlap"]["default"], "skip");
    assert!(fields["at"]["pattern"].is_string());
    let required = schema["required"].as_array().unwrap();
    assert_eq!(required.len(), 5);
    assert!(required.iter().any(|key| key == "lateStartMinutes"));
}
