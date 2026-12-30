// SPDX-License-Identifier: Apache-2.0
use super::*;
use crate::Deployment;
use registry_flow_core::{load, load_sources, schedule::Schedule, Project};
use serde_json::json;

pub(super) const ID: &str = "due_licences";
/// The data before Morocco stayed on UTC from 20 September 2026.
pub(super) const EARLIER: &str = "2025b";

/// Build the calendar fixture and install it with one operator grant.
pub(super) fn install(source: &Project, state: State) -> Result<InstalledPlan> {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("package");
    let digest = source.build(&path).unwrap();
    let deployment: Deployment = serde_json::from_value(json!({
        "institution":"office","policyRevision":"fixture","eventSources":{},
        "schedules":{(ID):state},
        "roles":{
            "clerk":{"actorKind":"service","accessProfiles":{"flow":["intake"]}},
            "licence-reader":{"actorKind":"service","accessProfiles":{"breg":["licences"]}}
        },
        "providers":{"breg.licences":source.plan.provider_digests["register"]},
        "bindings":{"register.read":{
            "destination":"read","audience":"fixture","role":"licence-reader","kind":"read",
            "ownerExpiry":false,"maximumAttempts":2,"retryDelaySeconds":1,
            "attemptTimeoutMilliseconds":1000,"recoverySeconds":60,"receiptSeconds":3600,
            "businessUniqueness":false
        }}
    }))
    .unwrap();
    InstalledPlan::verify(path, &digest, deployment)
}

/// The calendar fixture at `at` on every day in Casablanca. Its example holds
/// the instant for clocks that are `offset` ahead of UTC.
pub(super) fn daily(at: &str, offset: Duration) -> Project {
    let source = load("../registry-flow-core/tests/fixtures/calendar-start").unwrap();
    let mut files = source.sources().clone();
    let due = utc(&format!("2027-01-04T{at}:00Z")) - offset;
    let begun = due + Duration::minutes(5);
    let instant = |time: DateTime<Utc>| time.format("%Y-%m-%dT%H:%M:%SZ").to_string();
    for (name, from, to) in [
        ("flow.yaml", "Asia/Manila", "Africa/Casablanca"),
        ("flow.yaml", "08:00", at),
        ("flow.yaml", "Minutes: 60", "Minutes: 1440"),
        (
            "flow.yaml",
            "[monday]",
            "[monday, tuesday, wednesday, thursday, friday, saturday, sunday]",
        ),
        (
            "examples/weekly.json",
            "2027-01-04T00:00:00Z",
            &instant(due),
        ),
        (
            "examples/weekly.json",
            "2027-01-04T00:05:00Z",
            &instant(begun),
        ),
    ] {
        let text = std::str::from_utf8(&files[name]).unwrap();
        assert!(text.contains(from));
        let changed = text.replace(from, to).into_bytes();
        files.insert(name.into(), changed);
    }
    load_sources(files).unwrap()
}

/// Approved when `EARLIER` put Casablanca one hour ahead of UTC.
pub(super) fn approved_under_earlier_rules(at: &str) -> Project {
    daily(at, Duration::hours(1))
        .with_schedule_rules(Some(EARLIER.into()))
        .unwrap()
}

fn weekly(zone: &str, at: &str) -> Schedule {
    serde_json::from_value(json!({
        "id":"visits", "weekdays":["sunday"], "timezone":zone,
        "at":at, "lateStartMinutes":60
    }))
    .unwrap()
}

fn utc(value: &str) -> DateTime<Utc> {
    value.parse().unwrap()
}

#[test]
fn operator_states_are_explicit_and_closed() {
    for s in ["enabled", "paused", "retired"] {
        let state: State = serde_json::from_value(json!(s)).unwrap();
        assert_eq!(json!(state), s);
    }
    for value in [json!("Enabled"), json!("active"), json!(null), json!(true)] {
        assert!(serde_json::from_value::<State>(value).is_err());
    }
}

#[test]
fn cutover_is_exclusive_for_the_prior_package_and_inclusive_for_the_successor() {
    let daily = weekly("America/New_York", "02:30");
    let start = utc("2026-03-08T06:00:00Z");
    let gap = utc("2026-03-08T07:00:00Z");
    assert!(page(&daily, start, None, gap, true).unwrap().is_empty());
    let slots = page(&daily, gap, None, gap, false).unwrap();
    assert_eq!(slots.len(), 1);
    let slot = &slots[0];
    assert_eq!(slot.instant, gap);
    assert_eq!(slot.offset_seconds, -14400);
    assert_eq!(
        outcome(slot, State::Enabled, gap, false, false).unwrap(),
        "admitted"
    );
    assert_eq!(
        outcome(slot, State::Paused, gap, false, true).unwrap(),
        "paused"
    );
    assert_eq!(
        outcome(slot, State::Enabled, gap, true, true).unwrap(),
        "overlap"
    );
    assert_eq!(
        outcome(slot, State::Enabled, gap, false, true).unwrap(),
        "cutover"
    );
    assert_eq!(
        outcome(slot, State::Enabled, slot.cutoff, false, true).unwrap(),
        "late"
    );
    assert!(outcome(slot, State::Enabled, start, false, false).is_err());
    assert!(page(&daily, gap, Some(slot.local_date), start, false)
        .unwrap()
        .is_empty());
}

#[test]
fn a_repeated_hour_and_a_later_retiming_do_not_repeat_the_local_date() {
    let first = utc("2026-11-01T05:30:00Z");
    let second = utc("2026-11-01T06:30:00Z");
    let weekly = weekly("America/New_York", "01:30");
    let slots = page(&weekly, first, None, second, false).unwrap();
    assert_eq!(slots.len(), 1);
    assert_eq!(slots[0].instant, first);
    let mut later = weekly;
    later.at = "02:30".into();
    let end = utc("2026-11-01T08:00:00Z");
    assert!(page(&later, second, Some(slots[0].local_date), end, false)
        .unwrap()
        .is_empty());
}

#[test]
fn an_installation_approved_under_earlier_rules_is_verified_and_restored() {
    let plan = install(&approved_under_earlier_rules("08:00"), State::Enabled).unwrap();
    let archive: Value = serde_json::from_slice(&plan.package().bytes).unwrap();
    assert_eq!(archive["scheduleRulesRevision"], EARLIER);
    let shown = report(&plan);
    assert_eq!(shown["approvedRulesRevision"], EARLIER);
    // This workspace has its own lock file, so it also names the data it holds.
    assert_eq!(shown["rulesRevision"], "2026f");
    let restored = InstalledPlan::restore(plan.package()).unwrap();
    assert!(restored.package() == plan.package());

    // The approved digest covers the name of the rules.
    let mut altered = plan.package().clone();
    let text = String::from_utf8(altered.bytes).unwrap();
    altered.bytes = text.replace(EARLIER, RULES_REVISION).into_bytes();
    assert!(matches!(
        InstalledPlan::restore(&altered),
        Err(Error::Incompatible)
    ));
}

#[test]
fn a_decided_slot_keeps_its_time_when_later_rules_move_its_date() {
    let schedule = weekly("Africa/Casablanca", "08:00");
    let slot = schedule
        .resolve("2027-01-10".parse().unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(slot.instant, utc("2027-01-10T08:00:00Z"));
    let earlier = utc("2027-01-10T07:00:00Z");
    let kept = recorded(&slot, earlier, 3_600, EARLIER).unwrap();
    assert_eq!(kept.instant, earlier);
    assert_eq!(kept.offset_seconds, 3_600);
    assert_eq!(
        kept.input(),
        json!({"scheduledAt":"2027-01-10T07:00:00Z","localDate":"2027-01-10"})
    );
    // The same rules never give another time for one date.
    assert_eq!(
        recorded(&slot, slot.instant, 0, RULES_REVISION).unwrap(),
        slot
    );
    for (instant, offset) in [(earlier, 0), (slot.instant, 3_600)] {
        assert_eq!(
            recorded(&slot, instant, offset, RULES_REVISION).unwrap_err(),
            Error::Conflict
        );
    }
    // The next date follows the later rules, and the decided date is over.
    let next = page(
        &schedule,
        utc("2027-01-01T00:00:00Z"),
        Some(kept.local_date),
        utc("2027-01-17T08:00:00Z"),
        false,
    )
    .unwrap();
    assert_eq!(next.len(), 1);
    assert_eq!(next[0].instant, utc("2027-01-17T08:00:00Z"));
    assert_eq!(next[0].rules_revision, RULES_REVISION);
}
