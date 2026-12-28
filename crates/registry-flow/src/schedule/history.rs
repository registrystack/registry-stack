// SPDX-License-Identifier: Apache-2.0
//! Read settled local dates across activations, without recalculating any slot.
use super::PAGE;
use crate::{Error, Flow, Permission, Principal, Result};
use chrono::{DateTime, NaiveDate, Utc};
use registry_platform_yaml::LocalId;
use serde::{Deserialize, Serialize};
use std::collections::{btree_map::Entry, BTreeMap};
use uuid::Uuid;

#[derive(Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct History {
    pub schedule_id: LocalId,
    /// Most recent local date first.
    pub slots: Vec<HistorySlot>,
    /// Exclusive upper bound for the next page, absent on the oldest page.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_before: Option<NaiveDate>,
}

#[derive(Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HistorySlot {
    pub local_date: NaiveDate,
    pub scheduled_at: DateTime<Utc>,
    pub offset_seconds: i32,
    pub rules_revision: String,
    pub recorded_at: DateTime<Utc>,
    pub activation_id: Uuid,
    pub process_id: String,
    /// Recorded decision, including the original cause of a missed start.
    pub outcome: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub run_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blocking_run: Option<Uuid>,
    /// Current operator view of the run that blocked this slot.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blocking_state: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_action: Option<String>,
}

impl Flow {
    /// Operator inspection only. A retired identity can still have history.
    pub async fn schedule_history(
        &self,
        caller: &Principal,
        schedule_id: &str,
        before: Option<NaiveDate>,
    ) -> Result<History> {
        caller.require(Permission::ReadAll)?;
        self.before(
            "schedule-history",
            &self.pseudonym("principal", &caller.subject)?,
        )
        .await?;
        let schedule_id =
            LocalId::new(schedule_id).map_err(|_invalid_schedule_id| Error::Invalid)?;
        let package = self.package();
        // A known schedule with no decisions in range yields an empty page.
        // Never limit old slots to the current activation's calendar settings.
        let rows = self.db.client().await?.query(
            "SELECT h.local_date,h.scheduled_at,h.offset_seconds,h.rules_revision,h.recorded_at,
                    h.activation_id,h.process_id,h.outcome,h.run_id,h.blocking_run
               FROM flow_schedules s
               LEFT JOIN flow_schedule_slots h ON h.institution=s.institution
                AND h.project=s.project AND h.schedule_id=s.schedule_id
                AND ($4::date IS NULL OR h.local_date < $4)
              WHERE s.institution=$1 AND s.project=$2 AND s.schedule_id=$3
                AND EXISTS (SELECT 1 FROM flow_packages WHERE activation_id=$5 AND NOT closed)
              ORDER BY h.local_date DESC LIMIT $6",
            &[&package.institution, &package.project, &schedule_id.as_str(), &before,
              &self.active, &((PAGE + 1) as i64)],
        ).await?;
        if rows.is_empty() {
            return Err(Error::Missing);
        }
        let more = rows.len() > PAGE;
        let mut slots = Vec::new();
        let mut blockers = BTreeMap::new();
        for row in rows.into_iter().take(PAGE) {
            let Some(local_date) = row.get("local_date") else {
                continue;
            };
            let blocking_run: Option<Uuid> = row.get("blocking_run");
            let (blocking_state, next_action) = if let Some(run) = blocking_run {
                // Read the existing authorized status once per distinct blocker.
                // Do not retain or disclose results, receipts or effect details.
                let current = match blockers.entry(run) {
                    Entry::Occupied(entry) => entry.into_mut(),
                    Entry::Vacant(entry) => {
                        let view = self.status(caller, run).await?;
                        entry.insert((view.state, view.next_action))
                    }
                };
                (Some(current.0.clone()), current.1.clone())
            } else {
                (None, None)
            };
            slots.push(HistorySlot {
                local_date,
                scheduled_at: row.get("scheduled_at"),
                offset_seconds: row.get("offset_seconds"),
                rules_revision: row.get("rules_revision"),
                recorded_at: row.get("recorded_at"),
                activation_id: row.get("activation_id"),
                process_id: row.get("process_id"),
                outcome: row.get("outcome"),
                run_id: row.get("run_id"),
                blocking_run,
                blocking_state,
                next_action,
            });
        }
        Ok(History {
            schedule_id,
            next_before: slots.last().filter(|_| more).map(|s| s.local_date),
            slots,
        })
    }
}
