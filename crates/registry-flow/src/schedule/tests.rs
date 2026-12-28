// SPDX-License-Identifier: Apache-2.0
use super::*;
use registry_flow_core::schedule::Schedule;
use serde_json::json;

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
