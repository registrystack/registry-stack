// SPDX-License-Identifier: Apache-2.0
//! Resolve calendar dates at admission only. Every admitted slot uses the
//! ordinary run ledger, execution checkpoint and Duroxide start intent.
use crate::{
    model::{digest, identity},
    service::{admission, AuthorizedStart},
    Admission, Error, Flow, InstalledPlan, Package, Plan, Result,
};
use chrono::{DateTime, Duration, NaiveDate, Utc};
use deadpool_postgres::Transaction;
use registry_flow_core::schedule::{Due, Schedule, Slot, RULES_REVISION};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use tokio_postgres::Row;
use uuid::Uuid;

pub(crate) const PAGE: usize = 64;

pub use registry_flow_core::schedule::State;

fn page(
    schedule: &Schedule,
    start: DateTime<Utc>,
    cursor: Option<NaiveDate>,
    now: DateTime<Utc>,
    cutover: bool,
) -> Result<Vec<Slot>> {
    // enumerate is half-open. The outgoing plan stops strictly before
    // cutover. A sweep includes the observed PostgreSQL microsecond.
    let end = if cutover {
        now
    } else {
        now.checked_add_signed(Duration::microseconds(1))
            .ok_or(Error::Invalid)?
    };
    schedule
        .enumerate(start, end, cursor, PAGE)
        .map_err(crate::installed::incompatible_projection)
}

fn outcome(
    slot: &Slot,
    state: State,
    now: DateTime<Utc>,
    open: bool,
    cutover: bool,
) -> Result<&'static str> {
    Ok(match slot.classify(now, state == State::Paused, open) {
        Due::Future => return Err(Error::Conflict),
        _ if state == State::Retired => "retired",
        Due::Late => "late",
        Due::Paused => "paused",
        Due::Overlap => "overlap",
        Due::Eligible if cutover => "cutover",
        Due::Eligible => "admitted",
    })
}

/// The operator's view of an installed calendar. When the two revisions
/// differ, a start can have moved since the package was approved.
pub(crate) fn report(plan: &InstalledPlan) -> Value {
    let checked = plan.checked();
    json!({
        "state":plan.schedules,
        "definitions":checked.composition.as_ref().map(|c| &c.schedules),
        "approvedRulesRevision":checked.schedule_rules(),
        "rulesRevision":RULES_REVISION
    })
}

/// The slot as it was decided on this local date. Its time stands, also when
/// later timezone rules move the date. The same rules must give the same time.
fn recorded(
    slot: &Slot,
    instant: DateTime<Utc>,
    offset_seconds: i32,
    rules_revision: &str,
) -> Result<Slot> {
    let recorded = Slot {
        instant,
        offset_seconds,
        ..slot.clone()
    };
    if rules_revision == slot.rules_revision && recorded != *slot {
        return Err(Error::Conflict);
    }
    Ok(recorded)
}

struct Cursor {
    activation: Uuid,
    process: String,
    schedule: Schedule,
    state: State,
    start: DateTime<Utc>,
    through: Option<NaiveDate>,
    last_run: Option<Uuid>,
}

impl Cursor {
    fn read(row: &Row) -> Result<Self> {
        let schedule: Schedule = serde_json::from_value(row.get("definition"))?;
        // The rules named at activation can be older than this release. Settled
        // dates keep theirs and the next date follows the rules of this release.
        if row.get::<_, &str>("schedule_id") != schedule.id.as_str() {
            return Err(Error::Incompatible);
        }
        Ok(Self {
            activation: row.get("activation_id"),
            process: row.get("process_id"),
            schedule,
            state: serde_json::from_value(Value::String(row.get("state")))?,
            start: row.get("cutover"),
            through: row.get("cursor_date"),
            last_run: row.get("last_run"),
        })
    }

    /// The caller holds the schedule row lock until the cursor and all
    /// decisions commit. No old package can start a run during cutover.
    async fn advance(
        &mut self,
        tx: &Transaction<'_>,
        package: &Package,
        now: DateTime<Utc>,
        flow: Option<&Flow>,
    ) -> Result<()> {
        let cutover = flow.is_none();
        let initial = self.through;
        loop {
            let slots = page(&self.schedule, self.start, self.through, now, cutover)?;
            if slots.is_empty() {
                break;
            }
            let mut open = match self.last_run {
                Some(run) => tx
                    .query_one(
                        "SELECT ended_at IS NULL FROM flow_runs WHERE run_id=$1 FOR SHARE",
                        &[&run],
                    )
                    .await?
                    .get(0),
                None => false,
            };
            for slot in &slots {
                let reason = outcome(slot, self.state, now, open, cutover)?;
                if let Some(accepted) = self.record(tx, package, now, slot, reason, flow).await? {
                    self.last_run = Some(accepted.run);
                    open = true;
                }
                self.through = Some(slot.local_date);
            }
            // Normal sweeps are bounded. Under the exclusive activation lock,
            // account for every earlier unclaimed date before switching plans.
            if !cutover || slots.len() < PAGE {
                break;
            }
        }
        if initial != self.through
            && tx
                .execute(
                    "UPDATE flow_schedules SET cursor_date=$4,last_run=$5
             WHERE institution=$1 AND project=$2 AND schedule_id=$3 AND activation_id=$6",
                    &[
                        &package.institution,
                        &package.project,
                        &self.schedule.id.as_str(),
                        &self.through,
                        &self.last_run,
                        &self.activation,
                    ],
                )
                .await?
                != 1
        {
            return Err(Error::Conflict);
        }
        Ok(())
    }

    async fn record(
        &self,
        tx: &Transaction<'_>,
        package: &Package,
        now: DateTime<Utc>,
        slot: &Slot,
        reason: &str,
        flow: Option<&Flow>,
    ) -> Result<Option<Admission>> {
        let id = self.schedule.id.as_str();
        let key = identity(
            b"flow-schedule-v1",
            &[
                &package.institution,
                &package.project,
                id,
                &slot.local_date.to_string(),
            ],
        );
        let input = slot.input();
        let request = digest(&input)?;
        if let Some(row) = tx
            .query_opt(
                "SELECT s.*,r.admission_receipt,r.admission_key,r.request_digest,p.version
             FROM flow_schedule_slots s LEFT JOIN flow_runs r ON r.run_id=s.run_id
             JOIN flow_packages p ON p.activation_id=s.activation_id
             WHERE s.institution=$1 AND s.project=$2 AND s.schedule_id=$3 AND s.local_date=$4",
                &[
                    &package.institution,
                    &package.project,
                    &id,
                    &slot.local_date,
                ],
            )
            .await?
        {
            let recorded = recorded(
                slot,
                row.get("scheduled_at"),
                row.get("offset_seconds"),
                row.get("rules_revision"),
            )?;
            if row.get::<_, &str>("process_id") != self.process {
                return Err(Error::Conflict);
            }
            let Some(run) = row.get::<_, Option<Uuid>>("run_id") else {
                return Ok(None);
            };
            if row.get::<_, &str>("request_digest") != digest(&recorded.input())?
                || row.get::<_, &str>("admission_key") != key
            {
                return Err(Error::Conflict);
            }
            return Ok(Some(admission(
                run,
                row.get("admission_receipt"),
                row.get("version"),
            )));
        }
        let accepted = if reason == "admitted" {
            let flow = flow.ok_or(Error::Denied)?;
            let plan = flow.plans[&flow.active]
                .execution()
                .ok_or(Error::Incompatible)?;
            let service = plan
                .processes
                .get(&self.process)
                .and_then(|p| p.definition.as_service.as_ref())
                .ok_or(Error::Denied)?;
            let actor = flow.pseudonym("schedule", id)?;
            Some(
                flow.insert_run(
                    tx,
                    AuthorizedStart {
                        trigger: &self.process,
                        scoped: &key,
                        request: &request,
                        actor: &actor,
                        role: service.role.as_str(),
                        input: &input,
                        reference: None,
                        producer: None,
                        person: None,
                        passed_over: None,
                        admitted_at: Some(now),
                    },
                )
                .await?,
            )
        } else {
            None
        };
        let blocking = self.last_run.filter(|_| reason == "overlap");
        tx.execute(
            "INSERT INTO flow_schedule_slots
             (institution,project,schedule_id,local_date,activation_id,process_id,scheduled_at,
              offset_seconds,rules_revision,recorded_at,outcome,run_id,blocking_run)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)",
            &[
                &package.institution,
                &package.project,
                &id,
                &slot.local_date,
                &self.activation,
                &self.process,
                &slot.instant,
                &slot.offset_seconds,
                &slot.rules_revision,
                &now,
                &reason,
                &accepted.as_ref().map(|a| a.run),
                &blocking,
            ],
        )
        .await?;
        Ok(accepted)
    }
}

/// Called after inserting the new package, under the exclusive activation lock.
pub(crate) async fn activate(
    tx: &Transaction<'_>,
    id: Uuid,
    plan: &InstalledPlan,
    grants: &BTreeMap<String, State>,
) -> Result<()> {
    let package = plan.package();
    let definitions: BTreeMap<_, _> = plan
        .checked()
        .composition
        .iter()
        .flat_map(|c| &c.schedules)
        .map(|(process, schedule)| (schedule.id.as_str(), (process, schedule)))
        .collect();
    let prior = tx.query(
        "SELECT * FROM flow_schedules WHERE institution=$1 AND project=$2 ORDER BY schedule_id FOR UPDATE",
        &[&package.institution,&package.project],
    ).await?;
    if prior.is_empty() && definitions.is_empty() && grants.is_empty() {
        return Ok(());
    }
    let cutover: DateTime<Utc> = tx.query_one("SELECT clock_timestamp()", &[]).await?.get(0);
    let mut unmatched = grants.clone();
    for row in prior {
        let key: &str = row.get("schedule_id");
        let retired = row.get::<_, &str>("state") == "retired";
        let grant = grants.get(key);
        if retired && grant.is_some_and(|s| *s != State::Retired) {
            return Err(Error::Conflict);
        }
        let removed = !definitions.contains_key(key);
        if removed {
            if !retired && grant != Some(&State::Retired) {
                return Err(Error::Denied);
            }
            unmatched.remove(key);
            if retired {
                continue;
            }
        }
        Cursor::read(&row)?
            .advance(tx, package, cutover, None)
            .await?;
        if removed {
            tx.execute(
                "UPDATE flow_schedules SET state='retired',activation_id=$4,cutover=greatest(cutover,$5)
                 WHERE institution=$1 AND project=$2 AND schedule_id=$3",
                &[&package.institution,&package.project,&key,&id,&cutover],
            ).await?;
        }
    }
    for (key, (process, schedule)) in definitions {
        let grant = unmatched.remove(key).ok_or(Error::Denied)?;
        tx.execute(
            "INSERT INTO flow_schedules (institution,project,schedule_id,activation_id,process_id,
                definition,rules_revision,state,cutover) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
             ON CONFLICT (institution,project,schedule_id) DO UPDATE SET
                activation_id=excluded.activation_id,process_id=excluded.process_id,
                definition=excluded.definition,rules_revision=excluded.rules_revision,state=excluded.state,
                cutover=greatest(flow_schedules.cutover,excluded.cutover)",
            &[&package.institution,&package.project,&key,&id,process,&serde_json::to_value(schedule)?,
              &RULES_REVISION,&grant.label(),&cutover],
        ).await?;
    }
    if !unmatched.is_empty() {
        return Err(Error::Denied);
    }
    Ok(())
}

/// The existing supervisor calls this before relaying ordinary start intents.
/// A stale host cannot settle even one slot against a replacement package.
pub(crate) async fn sweep(flow: &Flow) -> Result<()> {
    let Some(composition) = flow.plans[&flow.active]
        .execution()
        .and_then(|p| p.composition.as_ref())
    else {
        return Ok(());
    };
    if composition.schedules.is_empty() {
        return Ok(());
    }
    let p = flow.package();
    let revision = p.binding_revision()?;
    for (process, schedule) in &composition.schedules {
        let mut client = flow.db.client().await?;
        let tx = client.transaction().await?;
        if tx
            .query_opt(
                "SELECT 1 FROM flow_packages WHERE activation_id=$1 AND NOT closed
             AND binding_revision=$2 AND institution=$3 AND project=$4 FOR SHARE",
                &[&flow.active, &revision, &p.institution, &p.project],
            )
            .await?
            .is_none()
        {
            return Err(Error::Conflict);
        }
        let row = tx.query_opt(
            "SELECT * FROM flow_schedules WHERE institution=$1 AND project=$2 AND schedule_id=$3
             AND activation_id=$4 FOR UPDATE",
            &[&p.institution,&p.project,&schedule.id.as_str(),&flow.active],
        ).await?.ok_or(Error::Incompatible)?;
        let mut cursor = Cursor::read(&row)?;
        if cursor.process != *process || cursor.schedule != *schedule {
            return Err(Error::Incompatible);
        }
        let now = tx.query_one("SELECT clock_timestamp()", &[]).await?.get(0);
        cursor.advance(&tx, p, now, Some(flow)).await?;
        tx.commit().await?;
    }
    Ok(())
}

mod history;
pub use history::{History, HistorySlot};

#[cfg(all(test, feature = "postgres-test"))]
mod postgres;
#[cfg(test)]
mod tests;
