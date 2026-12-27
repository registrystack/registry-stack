// SPDX-License-Identifier: Apache-2.0
//! Which Coordinator trigger each BReg hook delivery of a kept project went
//! to.
//!
//! Coordinator recognises a repeated event under the trigger that took it, so
//! a retry that reaches another trigger starts a second run. BReg retries when
//! it misses an answer, also after a restart that renamed the trigger. The
//! hook receiver therefore records the trigger before it sends an event, and
//! asks here before it sends that event anywhere else.
//!
//! The file holds one JSON line per change. It names destinations, event IDs
//! and trigger paths, and no event content.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

/// BReg keeps an event's payload for 30 days at most, and never sends it
/// afterwards.
const KEPT_SECONDS: u64 = 31 * 24 * 60 * 60;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum State {
    /// Sent, and no answer says whether the trigger took it.
    Sent,
    Accepted,
    /// The trigger did not take it.
    Released,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Entry {
    destination: String,
    event: Uuid,
    trigger: String,
    state: State,
    at: u64,
}

/// What the receiver does with a delivery.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Handover {
    /// Send it. `first` when no earlier attempt may have reached the trigger.
    Send { first: bool },
    /// An earlier trigger took the event.
    AlreadyTaken,
    /// An earlier trigger, named here, may have taken the event.
    MayBeTaken(String),
}

pub(super) struct HookDeliveries {
    file: fs::File,
    known: BTreeMap<(String, Uuid), Entry>,
}

impl HookDeliveries {
    /// Reads the record at `path`, or starts one.
    pub(super) fn open(path: &Path) -> Result<Self> {
        let unusable = || format!("cannot use the hook delivery record {}", path.display());
        let text = match fs::read_to_string(path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(error) => return Err(error).with_context(unusable),
        };
        // A line without its end was cut off before its event was sent.
        let complete = text.rfind('\n').map_or("", |end| &text[..=end]);
        let mut known = BTreeMap::new();
        for line in complete.lines() {
            let entry: Entry = serde_json::from_str(line).with_context(unusable)?;
            let key = (entry.destination.clone(), entry.event);
            if entry.state == State::Released {
                known.remove(&key);
            } else {
                known.insert(key, entry);
            }
        }
        let oldest = now().saturating_sub(KEPT_SECONDS);
        known.retain(|_, entry| entry.at >= oldest);
        let mut kept = Vec::new();
        for entry in known.values() {
            serde_json::to_writer(&mut kept, entry)?;
            kept.push(b'\n');
        }
        super::write_private(path, &kept).with_context(unusable)?;
        let file = fs::OpenOptions::new()
            .append(true)
            .mode(0o600)
            .open(path)
            .with_context(unusable)?;
        Ok(Self { file, known })
    }

    /// Decides whether the event may go to `trigger`, and records it as sent
    /// there when it may.
    pub(super) fn hand_over(
        &mut self,
        destination: &str,
        event: Uuid,
        trigger: &str,
    ) -> Result<Handover> {
        if let Some(entry) = self.known.get(&(destination.to_owned(), event)) {
            return Ok(if entry.trigger == trigger {
                Handover::Send { first: false }
            } else if entry.state == State::Accepted {
                Handover::AlreadyTaken
            } else {
                Handover::MayBeTaken(entry.trigger.clone())
            });
        }
        self.record(destination, event, trigger, State::Sent)?;
        Ok(Handover::Send { first: true })
    }

    /// The trigger took the event.
    pub(super) fn accepted(&mut self, destination: &str, event: Uuid, trigger: &str) -> Result<()> {
        let known = self.known.get(&(destination.to_owned(), event));
        if known.is_some_and(|entry| entry.state == State::Accepted) {
            return Ok(());
        }
        self.record(destination, event, trigger, State::Accepted)
    }

    /// The trigger did not take the event, so another one may.
    pub(super) fn released(&mut self, destination: &str, event: Uuid, trigger: &str) -> Result<()> {
        self.record(destination, event, trigger, State::Released)
    }

    fn record(
        &mut self,
        destination: &str,
        event: Uuid,
        trigger: &str,
        state: State,
    ) -> Result<()> {
        let entry = Entry {
            destination: destination.to_owned(),
            event,
            trigger: trigger.to_owned(),
            state,
            at: now(),
        };
        let mut line = serde_json::to_vec(&entry)?;
        line.push(b'\n');
        self.file.write_all(&line)?;
        self.file.sync_data()?;
        let key = (entry.destination.clone(), event);
        if state == State::Released {
            self.known.remove(&key);
        } else {
            self.known.insert(key, entry);
        }
        Ok(())
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_record_survives_a_cut_off_line_and_forgets_expired_events() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("deliveries.jsonl");
        let [recent, expired, cut] = [Uuid::from_u128(1), Uuid::from_u128(2), Uuid::from_u128(3)];
        let line = |event, at| {
            serde_json::to_string(&Entry {
                destination: "applications".to_owned(),
                event,
                trigger: "/v1/events/notices/submitted".to_owned(),
                state: State::Accepted,
                at,
            })
            .unwrap()
        };
        let text = format!(
            "{}\n{}\n{}",
            line(recent, now()),
            line(expired, now() - KEPT_SECONDS - 60),
            &line(cut, now())[..20]
        );
        fs::write(&path, text).unwrap();
        for _ in 0..2 {
            let mut deliveries = HookDeliveries::open(&path).unwrap();
            let mut ask = |event| {
                deliveries
                    .hand_over("applications", event, "/v1/events/notices/renamed")
                    .unwrap()
            };
            assert_eq!(ask(recent), Handover::AlreadyTaken);
        }
        let mut deliveries = HookDeliveries::open(&path).unwrap();
        for event in [expired, cut] {
            assert_eq!(
                deliveries
                    .hand_over("applications", event, "/v1/events/notices/renamed")
                    .unwrap(),
                Handover::Send { first: true }
            );
        }

        fs::write(&path, "not a record\n").unwrap();
        let refusal = HookDeliveries::open(&path).err().unwrap().to_string();
        assert!(refusal.contains("deliveries.jsonl"), "{refusal}");
    }
}
