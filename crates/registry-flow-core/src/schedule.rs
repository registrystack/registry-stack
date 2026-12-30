// SPDX-License-Identifier: Apache-2.0
//! Weekly local dates for Flow v2. The caller pins the timezone rules at
//! installation and owns the cursor, start grant and transactional admission.
//! Every calculation here takes its time from the caller.
use crate::{problem, Basis, Checked, Diagnostic, Field, Fields, Type};
use chrono::{DateTime, Datelike, Duration, NaiveDate, NaiveTime, Offset, Timelike, Utc};
use registry_platform_calendar::{resolve_local_instant, Zone};
use registry_platform_yaml::{BoundedU32, LocalId, UniqueList};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// An operator grant on a stable schedule ID. Omission never enables a start.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum State {
    Enabled,
    Paused,
    Retired,
}

impl State {
    pub fn label(self) -> &'static str {
        match self {
            Self::Enabled => "enabled",
            Self::Paused => "paused",
            Self::Retired => "retired",
        }
    }
}

/// Missing grants and non-retired extras are incompatible both offline and at activation.
/// Pausing an existing schedule is an operator action, never a request to drop its cursor.
pub fn incompatible<'a>(
    plan: &'a crate::Plan,
    grants: impl Iterator<Item = (&'a str, State)>,
) -> Vec<&'a str> {
    let mut configured: std::collections::BTreeMap<_, _> = grants.collect();
    let mut mismatches = Vec::new();
    for schedule in plan.composition.iter().flat_map(|c| c.schedules.values()) {
        if configured.remove(schedule.id.as_str()).is_none() {
            mismatches.push(schedule.id.as_str());
        }
    }
    mismatches.extend(
        configured
            .into_iter()
            .filter_map(|(id, state)| (state != State::Retired).then_some(id)),
    );
    mismatches
}

/// The IANA data release that every new slot is calculated with. A recorded
/// occurrence keeps its original instant, offset and revision on replay.
pub const RULES_REVISION: &str = registry_platform_calendar::ZONE_DATA_VERSION;

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Schedule {
    pub id: LocalId,
    #[cfg_attr(feature = "schema", schemars(length(min = 1, max = 7)))]
    pub weekdays: UniqueList<Weekday>,
    /// Local time in 24-hour HH:MM form.
    #[cfg_attr(
        feature = "schema",
        schemars(regex(pattern = "^([01][0-9]|2[0-3]):[0-5][0-9]$"))
    )]
    pub at: String,
    /// An IANA name known to the installed timezone rules.
    pub timezone: String,
    /// Last whole minute in which a start is permitted, counted from zero.
    pub late_start_minutes: BoundedU32<0, 1440>,
    /// Skip a start while its predecessor is still open.
    #[serde(default)]
    pub overlap: Overlap,
}

// The discriminants match Chrono's num_days_from_monday().
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum Weekday {
    Monday,
    Tuesday,
    Wednesday,
    Thursday,
    Friday,
    Saturday,
    Sunday,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum Overlap {
    #[default]
    Skip,
}

/// The identity is (schedule_id, local_date), including when a timezone
/// change moves a nonexistent wall time into the following local date.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Slot {
    pub schedule_id: LocalId,
    pub local_date: NaiveDate,
    pub instant: DateTime<Utc>,
    #[serde(rename = "utcOffsetSeconds")]
    pub offset_seconds: i32,
    /// Exclusive, even if the next occurrence shortens the late window.
    pub cutoff: DateTime<Utc>,
    pub rules_revision: &'static str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum Due {
    Future,
    Eligible,
    Late,
    Paused,
    Overlap,
}

pub(crate) fn input_fields() -> Fields {
    let derived = |kind| Field {
        kind,
        basis: Basis::Derived,
        ..Field::default()
    };
    Fields::from([
        ("scheduledAt".into(), derived(Type::Instant)),
        ("localDate".into(), derived(Type::Date)),
    ])
}

impl Slot {
    /// Only these fields enter a service. The owner of admission retains the
    /// schedule, offset and rules revision and checks the start grant.
    pub fn input(&self) -> Value {
        json!({"scheduledAt": self.instant, "localDate": self.local_date})
    }

    /// A blocked or stopping run is still open. Only an eligible slot can
    /// be considered for admission, subject to the host's current grants.
    pub fn classify(&self, now: DateTime<Utc>, paused: bool, predecessor_open: bool) -> Due {
        if now < self.instant {
            Due::Future
        } else if now >= self.cutoff {
            Due::Late
        } else if paused {
            Due::Paused
        } else if predecessor_open {
            Due::Overlap
        } else {
            Due::Eligible
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Preview {
    pub slots: Vec<Slot>,
    pub transitions: Vec<Transition>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Transition {
    pub instant: DateTime<Utc>,
    pub before_offset_seconds: i32,
    pub after_offset_seconds: i32,
}

impl Schedule {
    /// Offline input must describe a real slot. The example clock can be
    /// later than the slot without altering the projection used by the run.
    /// A package approved under other timezone rules keeps its instant, which
    /// the current rules can have moved on that date.
    pub(crate) fn example_start(
        &self,
        input: &Value,
        at: Option<i64>,
        current_rules: bool,
    ) -> Checked<i64> {
        let invalid = || {
            problem(
                "schedule.example",
                "input.localDate",
                "The example does not identify a selected local date.",
                "Use a date from the schedule preview and its resolved scheduledAt instant.",
            )
        };
        let day = input["localDate"]
            .as_str()
            .and_then(|d| d.parse().ok())
            .ok_or_else(invalid)?;
        let mut slot = self.resolve(day)?.ok_or_else(invalid)?;
        let scheduled = input["scheduledAt"]
            .as_str()
            .and_then(|t| t.parse::<DateTime<Utc>>().ok());
        if let Some(moved) = scheduled
            .map(|t| t - slot.instant)
            .filter(|moved| !current_rules && moved.abs() < Duration::days(1))
        {
            slot.instant += moved;
            slot.cutoff += moved;
        }
        if scheduled != Some(slot.instant) {
            return Err(problem(
                "schedule.example",
                "input.scheduledAt",
                "The example's scheduled instant differs from the slot on that local date.",
                "Use the resolved instant from the preview. Set startAt separately to simulate a late start.",
            ));
        }
        let now = at.unwrap_or_else(|| slot.instant.timestamp_millis());
        if DateTime::from_timestamp_millis(now)
            .is_none_or(|t| slot.classify(t, false, false) != Due::Eligible)
        {
            return Err(problem(
                "schedule.example",
                "startAt",
                "The simulated start falls outside this slot's late start window.",
                "Choose a time at or after the scheduled instant and before the cutoff, or omit startAt to start on time.",
            ));
        }
        Ok(now)
    }

    /// Semantic findings are relative to the schedule in the source.
    pub fn validate(&self) -> Checked<()> {
        self.settings().map(|_| ())
    }

    fn settings(&self) -> Checked<(NaiveTime, Zone)> {
        if self.weekdays.is_empty() {
            return Err(problem(
                "schedule.no-weekdays",
                "weekdays",
                "The schedule has no weekdays.",
                "List one or more distinct weekday names in lowercase, such as monday.",
            ));
        }
        let time = NaiveTime::parse_from_str(&self.at, "%H:%M")
            .ok()
            .filter(|t| t.format("%H:%M").to_string() == self.at)
            .ok_or_else(|| {
                problem(
                    "schedule.invalid-time",
                    "at",
                    "The local time must use HH:MM.",
                    "Write two digits each for the hour and minute, from 00:00 through 23:59.",
                )
            })?;
        let zone = self.timezone.parse().map_err(|_unknown_iana_zone| {
            problem(
                "schedule.unknown-timezone",
                "timezone",
                "The installed timezone rules do not recognize this zone.",
                "Use an IANA timezone name such as Africa/Dakar.",
            )
        })?;
        Ok((time, zone))
    }

    /// Return None on an unselected local weekday.
    pub fn resolve(&self, date: NaiveDate) -> Checked<Option<Slot>> {
        let (time, zone) = self.settings()?;
        self.slot(date, time, zone)
    }

    fn includes(&self, date: NaiveDate) -> bool {
        let day = date.weekday().num_days_from_monday();
        self.weekdays.iter().any(|d| *d as u32 == day)
    }

    fn slot(&self, date: NaiveDate, time: NaiveTime, zone: Zone) -> Checked<Option<Slot>> {
        if !self.includes(date) {
            return Ok(None);
        }
        // At least one day is selected, so the next slot is at most a week away.
        let mut next = date.succ_opt().ok_or_else(out_of_range)?;
        while !self.includes(next) {
            next = next.succ_opt().ok_or_else(out_of_range)?;
        }
        let resolve = |day| {
            resolve_local_instant(day, time, &self.timezone)
                .map_err(|_unresolvable_local_instant| out_of_range())
        };
        let instant = resolve(date)?;
        let window = Duration::minutes(i64::from(self.late_start_minutes.get()) + 1);
        let cutoff = instant
            .checked_add_signed(window)
            .ok_or_else(out_of_range)?
            .min(resolve(next)?);
        Ok(Some(Slot {
            schedule_id: self.id.clone(),
            local_date: date,
            instant,
            offset_seconds: offset(zone, instant),
            cutoff,
            rules_revision: RULES_REVISION,
        }))
    }

    /// Oldest first in [start, end), strictly past the last recorded local
    /// date. Pass the activation instant for start and never move the cursor
    /// backwards. An earlier end after clock rollback yields an empty page.
    pub fn enumerate(
        &self,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
        after: Option<NaiveDate>,
        limit: usize,
    ) -> Checked<Vec<Slot>> {
        let (time, zone) = self.settings()?;
        if !(1..=256).contains(&limit) {
            return Err(problem(
                "schedule.page-size",
                "limit",
                "The requested schedule page size is outside the supported range.",
                "Request from 1 through 256 slots per page.",
            ));
        }
        let mut slots = Vec::new();
        if start >= end {
            return Ok(slots);
        }
        // Every offset is less than a day. Enclose the UTC bounds with
        // adjacent dates so even a skipped local date is considered.
        let mut first = start.date_naive().pred_opt().ok_or_else(out_of_range)?;
        let last = end.date_naive().succ_opt().unwrap_or(NaiveDate::MAX);
        if let Some(cursor) = after {
            if cursor >= last {
                return Ok(slots);
            }
            first = first.max(cursor.succ_opt().ok_or_else(out_of_range)?);
        }
        for date in first.iter_days().take_while(|d| *d <= last) {
            if let Some(slot) = self.slot(date, time, zone)? {
                if slot.instant >= end {
                    break;
                }
                if slot.instant >= start {
                    slots.push(slot);
                    if slots.len() == limit {
                        break;
                    }
                }
            }
        }
        Ok(slots)
    }

    /// The next ten slots from start (inclusive) and UTC offset changes
    /// during the next 366 days, including changes between selected weekdays.
    pub fn preview(&self, start: DateTime<Utc>) -> Checked<Preview> {
        let end = start
            .checked_add_signed(Duration::days(366))
            .ok_or_else(out_of_range)?;
        let slots = self.enumerate(start, end, None, 10)?;
        let (_, zone) = self.settings()?;
        let transitions = transitions(zone, start, end)?;
        Ok(Preview { slots, transitions })
    }
}

fn out_of_range() -> Diagnostic {
    problem(
        "schedule.date-range",
        "at",
        "This schedule calculation exceeds the calendar range.",
        "Choose a date with room to resolve the requested slots and the following occurrence.",
    )
}

fn offset(zone: Zone, instant: DateTime<Utc>) -> i32 {
    instant
        .with_timezone(&zone)
        .offset()
        .fix()
        .local_minus_utc()
}

fn transitions(zone: Zone, start: DateTime<Utc>, end: DateTime<Utc>) -> Checked<Vec<Transition>> {
    // IANA changes occur on whole seconds. Probe each day of the pinned
    // rules and bisect changed spans to the first second of the new offset.
    let mut from = start
        .with_nanosecond(0)
        .and_then(|t| t.checked_sub_signed(Duration::seconds(1)))
        .ok_or_else(out_of_range)?;
    let mut changes = Vec::new();
    let mut before = offset(zone, from);
    while from < end {
        let to = from
            .checked_add_signed(Duration::days(1))
            .ok_or_else(out_of_range)?;
        let after = offset(zone, to);
        if before != after {
            let (mut lo, mut hi) = (from, to);
            while (hi - lo).num_seconds() > 1 {
                let mid = lo + Duration::seconds((hi - lo).num_seconds() / 2);
                if offset(zone, mid) == before {
                    lo = mid;
                } else {
                    hi = mid;
                }
            }
            if (start..end).contains(&hi) {
                changes.push(Transition {
                    instant: hi,
                    before_offset_seconds: before,
                    after_offset_seconds: after,
                });
            }
        }
        from = to;
        before = after;
    }
    Ok(changes)
}

#[cfg(test)]
mod tests;
