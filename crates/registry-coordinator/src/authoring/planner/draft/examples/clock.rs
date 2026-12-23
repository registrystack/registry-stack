// SPDX-License-Identifier: Apache-2.0
//! The clock of one example. It starts when the owner says that the case does,
//! and never reads the time of the computer.
use super::{super::Choices, invalid, wrong};
use crate::{authoring::planner::event::SAMPLE_TIME, definition::TimeLimit, Result};
use chrono::{DateTime, Duration, SecondsFormat, Utc};

pub(super) struct Clock<'a> {
    started: DateTime<Utc>,
    timezone: Option<&'a str>,
}

impl<'a> Clock<'a> {
    pub(super) fn new(started_at: Option<&str>, choices: &'a Choices) -> Result<Self> {
        let written = started_at.unwrap_or(SAMPLE_TIME);
        // The form in which a register sends the time of an event.
        let started = DateTime::parse_from_rfc3339(written)
            .map(|at| at.to_utc())
            .ok()
            .filter(|at| at.to_rfc3339_opts(SecondsFormat::Secs, true) == written)
            .ok_or_else(|| {
                wrong(
                    "/startedAt",
                    "This is not a date and a time in UTC, in whole seconds.",
                    "Write when this example starts, such as 2027-01-31T09:00:00Z.",
                )
            })?;
        Ok(Self {
            started,
            timezone: choices.timezone.as_deref(),
        })
    }

    /// The instant so many seconds after the start.
    pub(super) fn at(&self, elapsed: u64) -> Result<DateTime<Utc>> {
        i64::try_from(elapsed)
            .ok()
            .and_then(|seconds| self.started.checked_add_signed(Duration::seconds(seconds)))
            .ok_or_else(invalid)
    }

    /// How many seconds this limit lasts when it starts at `opened`.
    pub(super) fn lasts(&self, limit: TimeLimit, opened: u64) -> Result<u32> {
        let start = self.at(opened)?;
        let end = limit.end(start, self.timezone)?;
        u32::try_from((end.ends_at - start).num_seconds()).map_err(|_| invalid())
    }
}
