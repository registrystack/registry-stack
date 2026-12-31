// SPDX-License-Identifier: Apache-2.0

pub(crate) mod execution;
use crate::{
    db::audit,
    engine::{Ticket, Turn},
    model::digest,
    *,
};
use chrono::{DateTime, Utc};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use tokio::sync::{Semaphore, SemaphorePermit};
use tokio_postgres::{Row, Transaction};
use uuid::Uuid;

/// All operations on a connection share a place, including the live check.
/// A worker must never wait for a place while it holds an activity.
pub(crate) struct Connections(BTreeMap<String, Semaphore>);

fn connection(operation: &str) -> &str {
    operation
        .split_once('.')
        .map_or(operation, |(alias, _)| alias)
}

impl Connections {
    pub(crate) fn new<'a>(operations: impl Iterator<Item = &'a str>) -> Self {
        let aliases: std::collections::BTreeSet<_> = operations.map(connection).collect();
        // A sole connection can use both workers.
        let places = if aliases.len() == 1 { 2 } else { 1 };
        Self(
            aliases
                .into_iter()
                .map(|alias| (alias.to_owned(), Semaphore::new(places)))
                .collect(),
        )
    }

    pub(crate) fn try_enter(&self, operation: &str) -> Result<Option<SemaphorePermit<'_>>> {
        let places = self
            .0
            .get(connection(operation))
            .ok_or(Error::Incompatible)?;
        Ok(places.try_acquire().ok())
    }
}

#[test]
fn a_connection_shares_its_place_across_operations_and_releases_it_on_drop() {
    let shared = Connections::new(["desk.read", "desk.write", "records.read"].into_iter());
    let check = shared.try_enter("desk.read").unwrap().unwrap();
    assert!(shared.try_enter("desk.write").unwrap().is_none());
    assert!(shared.try_enter("records.read").unwrap().is_some());
    drop(check);
    assert!(shared.try_enter("desk.write").unwrap().is_some());
    let single = Connections::new(["desk.read", "desk.write"].into_iter());
    let _first = single.try_enter("desk.read").unwrap().unwrap();
    assert!(single.try_enter("desk.write").unwrap().is_some());
}

struct Attempt {
    request: Invocation,
    binding: Binding,
    mode: Mode,
    acceptance: Option<Acceptance>,
    revision: i64,
    attempts: i16,
    first: bool,
    recovery_until: DateTime<Utc>,
}

impl Attempt {
    fn accepts(&self, acceptance: &Acceptance, now: DateTime<Utc>) -> bool {
        let expected = self
            .request
            .deadline_seconds
            .and_then(chrono::Duration::try_seconds)
            .and_then(|d| acceptance.created_at.checked_add_signed(d));
        acceptance.binding.is_object()
            && !evidence_expired(self.binding.kind, acceptance, now)
            && acceptance.due_at == expected
            && (self.request.deadline_seconds.is_none() || expected.is_some())
            && (human(self.binding.kind) || expected.is_none_or(|d| d < acceptance.available_until))
            && self.acceptance.as_ref().is_none_or(|old| old == acceptance)
    }
}

async fn cached(tx: &Transaction<'_>, ticket: Ticket) -> Result<Option<Turn>> {
    let row = tx
        .query_opt(
            "SELECT receipt FROM flow_activity_receipts WHERE run_id=$1
        AND generation=$2 AND invocation=$3",
            &[&ticket.run, &ticket.generation, &ticket.invocation],
        )
        .await?;
    row.map(|r| serde_json::from_value(r.get(0)).map_err(Error::from))
        .transpose()
}

/// The history of a run is trimmed together with its older receipts. An
/// activity that comes back so late that its receipt can be among them must
/// not begin again.
async fn superseded(tx: &Transaction<'_>, ticket: Ticket) -> Result<bool> {
    Ok(tx
        .query_one(
            "SELECT EXISTS(SELECT 1 FROM flow_activity_receipts
            WHERE run_id=$1 AND generation=$2 AND invocation>=$3)",
            &[
                &ticket.run,
                &ticket.generation,
                &(ticket.invocation + engine::HISTORY_TURNS),
            ],
        )
        .await?
        .get(0))
}

/// Make the scheduled lookups of a run due. This never shortens a retry,
/// resets a cutoff or bypasses an operator hold.
pub(crate) async fn advance_checks(tx: &Transaction<'_>, run: Uuid) -> Result<()> {
    tx.execute(
        "UPDATE flow_effects SET next_check=clock_timestamp()
        WHERE run_id=$1 AND occurrence_id IS NOT NULL
        AND (phase='accepted' OR (phase='reserved' AND kind='read'))
        AND disposition IS NULL AND leased_until IS NULL AND next_check IS NOT NULL
        AND recovery_until>clock_timestamp()
        AND (reason IS NULL OR (phase='accepted' AND starts_with(reason,'repeating:owner-unavailable:')))",
        &[&run],
    )
    .await?;
    Ok(())
}

/// Record a wait with the time at which it ends. Neither a stop before the
/// engine sets its timer nor a repeated delivery then makes the wait longer.
/// The engine compares its timers with the clock of this host, not with that
/// of the database.
async fn commit(
    tx: deadpool_postgres::Transaction<'_>,
    ticket: Ticket,
    turn: Turn,
) -> Result<Turn> {
    let turn = match turn {
        Turn::Wait(ms) => Turn::Until(Utc::now().timestamp_millis().saturating_add_unsigned(ms)),
        turn => turn,
    };
    tx.execute(
        "INSERT INTO flow_activity_receipts VALUES ($1,$2,$3,$4)",
        &[
            &ticket.run,
            &ticket.generation,
            &ticket.invocation,
            &serde_json::to_value(turn)?,
        ],
    )
    .await?;
    tx.commit().await?;
    Ok(turn)
}

async fn lock(tx: &Transaction<'_>, ticket: Ticket) -> Result<Row> {
    Ok(tx
        .query_one(
            "SELECT r.*,clock_timestamp() AS observed FROM flow_runs r WHERE run_id=$1 FOR UPDATE",
            &[&ticket.run],
        )
        .await?)
}

/// An owner that is away or a missing token says nothing about the owner.
fn does_not_fit(error: &Error) -> bool {
    !matches!(error, Error::Unavailable | Error::NoToken)
}

fn fence(row: &Row, ticket: Ticket) -> Option<Turn> {
    if row.get::<_, i64>("generation") != ticket.generation || row.get::<_, bool>("interrupted") {
        return Some(Turn::Fenced);
    }
    row.get::<_, Option<Uuid>>("terminal_receipt")
        .map(Turn::Done)
}

/// Raise the revision for a check that tells a person nothing new, so that a
/// command with an earlier revision still counts. Every send of something that
/// can have an effect is new for everybody who decides about open requests, but
/// not for a stop, which then asks the owner to close the request.
///
/// Every other place that raises the revision ends this range without knowing
/// it, because `quiet_to` stays behind. A place that is forgotten here refuses
/// a command too often, and never accepts one that it should refuse.
pub(crate) async fn quiet(tx: &Transaction<'_>, run: Uuid, sent: bool) -> Result<()> {
    tx.execute(
        "UPDATE flow_runs SET revision=revision+1,quiet_to=revision+1,
        quiet_from=CASE WHEN $2 THEN revision+1
            WHEN quiet_to=revision THEN quiet_from ELSE revision END,
        quiet_for_stop=CASE WHEN quiet_to=revision THEN quiet_for_stop ELSE revision END
        WHERE run_id=$1",
        &[&run, &sent],
    )
    .await?;
    Ok(())
}

/// Raise the revision for something that a person has to see before a command:
/// an answer, a hold that appears or goes, another step, or a stop.
async fn news(tx: &Transaction<'_>, run: Uuid) -> Result<()> {
    tx.execute(
        "UPDATE flow_runs SET revision=revision+1 WHERE run_id=$1 AND ended_at IS NULL",
        &[&run],
    )
    .await?;
    Ok(())
}

async fn block(
    tx: deadpool_postgres::Transaction<'_>,
    ticket: Ticket,
    reason: &str,
) -> Result<Turn> {
    tx.execute(
        "UPDATE flow_runs SET revision=revision+1, state='blocked',reason=$2,
        check_expected_at=NULL,wait_revision=NULL WHERE run_id=$1",
        &[&ticket.run, &reason],
    )
    .await?;
    audit(
        &tx,
        ticket.run,
        "blocked",
        "worker",
        json!({"reason":reason}),
    )
    .await?;
    commit(tx, ticket, Turn::Blocked).await
}

async fn finalize(
    tx: deadpool_postgres::Transaction<'_>,
    ticket: Ticket,
    stopping: Option<String>,
    outcome: String,
    output: Value,
    terminal_reason: Option<&str>,
) -> Result<Turn> {
    if tx
        .query_opt(
            "SELECT 1 FROM flow_effects WHERE run_id=$1
           AND phase NOT IN ('confirmed','closed','unsent') LIMIT 1",
            &[&ticket.run],
        )
        .await?
        .is_some()
    {
        return block(tx, ticket, "unresolved-effect").await;
    }
    let receipt = Uuid::new_v4();
    let state = if stopping.is_some() {
        "cancelled"
    } else {
        "completed"
    };
    tx.execute("UPDATE flow_runs SET revision=revision+1,state=$2,outcome=$3,output=$4,reason=$6,
        terminal_receipt=$5,ended_at=clock_timestamp(),check_expected_at=NULL,wait_revision=NULL,due_at=NULL
        WHERE run_id=$1 AND ended_at IS NULL",&[&ticket.run,&state,&outcome,&output,&receipt,&terminal_reason]).await?;
    if let Some(reason) = stopping {
        tx.execute(
            "INSERT INTO flow_notices (run_id,reason) VALUES ($1,$2)",
            &[&ticket.run, &terminal_reason.unwrap_or(&reason)],
        )
        .await?;
    }
    audit(&tx, ticket.run, state, "worker", json!({})).await?;
    commit(tx, ticket, Turn::Done(receipt)).await
}

/// End a stopped run whose saved state does not fit together, once no request
/// of it is open. Returns the receipt of the end.
pub(crate) async fn finish_damaged(tx: &Transaction<'_>, run: Uuid) -> Result<Option<Uuid>> {
    execution::suppress(tx, run, None).await?;
    let open: bool = tx
        .query_one(
            "SELECT EXISTS (SELECT 1 FROM flow_effects
             WHERE run_id=$1 AND phase NOT IN ('confirmed','closed','unsent'))",
            &[&run],
        )
        .await?
        .get(0);
    if open {
        return Ok(None);
    }
    let receipt = Uuid::new_v4();
    tx.execute(
        "UPDATE flow_runs SET revision=revision+1,state='cancelled',
        outcome=CASE WHEN EXISTS (SELECT 1 FROM flow_effects
            WHERE run_id=$1 AND disposition='unverified') THEN 'closed-unverified'
            ELSE 'cancelled' END,
        output=$2,reason=NULL,terminal_receipt=$3,ended_at=clock_timestamp(),interrupted=false,
        check_expected_at=NULL,wait_revision=NULL,due_at=NULL WHERE run_id=$1 AND ended_at IS NULL",
        &[&run, &json!({}), &receipt],
    )
    .await?;
    tx.execute(
        "INSERT INTO flow_notices (run_id,reason) VALUES ($1,'cancel')",
        &[&run],
    )
    .await?;
    audit(tx, run, "cancelled", "worker", json!({})).await?;
    Ok(Some(receipt))
}

/// Reserve adjacent, unconditional occurrences whose keys are fixed by
/// admission. Select the claim from the original activation. A restart of
/// that exact run and step may reclaim its own reservation. No other
/// occurrence may use it until the step has given it back.
async fn reserve_business(
    tx: &Transaction<'_>,
    plan: &dyn Plan,
    process: &str,
    input: &Value,
    request: &Invocation,
    occurrence: Option<&registry_flow_core::Occurrence>,
) -> Result<bool> {
    let Some(business) = request.protected.get("business") else {
        return Ok(true);
    };
    let provider = business["provider"].as_str().ok_or(Error::Invalid)?;
    let action = business["action"].as_str().ok_or(Error::Invalid)?;
    let key = business["key"].as_str().ok_or(Error::Invalid)?;
    let local = occurrence.map_or(request.step.as_str(), |at| at.step.as_str());
    let mut identities = plan.subsequent_business_keys(process, local, input)?;
    if let Some(at) = occurrence {
        // Look up neighbours by their BPMN IDs, then reserve their exact
        // occurrence identities in this invocation, just as freeze will.
        for (step, _) in &mut identities {
            let mut neighbour = at.clone();
            neighbour.step.clone_from(step);
            *step = neighbour
                .key()
                .map_err(crate::installed::invalid_projection)?;
        }
    }
    identities.push((request.step.clone(), key.to_owned()));
    reserve_claims(
        tx,
        request.run,
        identities
            .into_iter()
            .map(|(step, key)| BusinessClaim {
                provider,
                action,
                destination: &request.destination,
                key,
                step,
            })
            .collect(),
    )
    .await
}

/// The same owner, action and installed destination own each exclusive key
/// across activations. Order all claims before taking any database locks.
#[derive(Ord, PartialOrd, PartialEq, Eq)]
struct BusinessClaim<'a> {
    provider: &'a str,
    action: &'a str,
    destination: &'a str,
    key: String,
    step: String,
}

async fn reserve_claims(
    tx: &Transaction<'_>,
    run: Uuid,
    mut claims: Vec<BusinessClaim<'_>>,
) -> Result<bool> {
    if claims.is_empty() {
        return Ok(true);
    }
    claims.sort_unstable();
    tx.batch_execute("SAVEPOINT business_claims").await?;
    for BusinessClaim {
        provider,
        action,
        destination,
        key,
        step,
    } in claims
    {
        let inserted = tx
            .execute(
                "INSERT INTO flow_business_identities
                    (provider,action,destination,key_digest,run_id,step)
                 SELECT c.provider,c.action,c.destination,$1,$2,$3
                 FROM flow_exclusive_targets c JOIN flow_runs r USING(activation_id)
                 WHERE r.run_id=$2 AND r.trigger_id=c.trigger_id AND c.provider=$4
                    AND c.action=$5 AND c.destination=$6 ON CONFLICT DO NOTHING",
                &[&key, &run, &step, &provider, &action, &destination],
            )
            .await?;
        if inserted == 1 {
            continue;
        }
        let original = tx
            .query_opt(
                "SELECT 1 FROM flow_business_identities
                 WHERE provider=$1 AND action=$2 AND destination=$3
                    AND key_digest=$4 AND run_id=$5 AND step=$6",
                &[&provider, &action, &destination, &key, &run, &step],
            )
            .await?;
        if original.is_none() {
            tx.batch_execute("ROLLBACK TO SAVEPOINT business_claims")
                .await?;
            return Ok(false);
        }
    }
    tx.batch_execute("RELEASE SAVEPOINT business_claims")
        .await?;
    Ok(true)
}

impl Flow {
    /// Called only by registered engine activities. A replay uses immutable
    /// activity receipts, and a crash inside an attempt recovers by its key.
    pub(crate) async fn tick(
        &self,
        ticket: Ticket,
        finalizing: bool,
        margin_ms: i64,
        interpreter: &str,
    ) -> Result<Turn> {
        let run = ticket.run;
        let mut client = self.db.client().await?;
        let tx = client.transaction().await?;
        let row = lock(&tx, ticket).await?;
        if let Some(t) = fence(&row, ticket) {
            return Ok(t);
        }
        if let Some(t) = cached(&tx, ticket).await? {
            return Ok(t);
        }
        if superseded(&tx, ticket).await? {
            return Ok(Turn::Fenced);
        }
        // The worker can beat the sweeper after restart. Check the persisted
        // appointment under the same row lock before consuming the wake. A
        // stale appointment from another revision cannot stop current work.
        // A late start says nothing about a request at an owner. The recorded
        // phase alone decides what follows.
        let revision = row.get::<_, i64>("revision");
        if row.get::<_, Option<i64>>("wait_revision") == Some(revision)
            && row
                .get::<_, Option<DateTime<Utc>>>("check_expected_at")
                .is_some_and(|expected| {
                    row.get::<_, DateTime<Utc>>("observed")
                        .signed_duration_since(expected)
                        > chrono::TimeDelta::milliseconds(margin_ms)
                })
        {
            self.late.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        let Some(plan) = self.plans.get(&row.get::<_, Uuid>("activation_id")) else {
            return block(tx, ticket, "missing-package").await;
        };
        if engine::recorded(&row) != Some(interpreter) || plan.interpreter_version() != interpreter
        {
            db::upgrade::hold(&tx, run, revision, "unsupported-history", "worker").await?;
            tx.commit().await?;
            return Ok(Turn::Fenced);
        }
        tx.execute(
            "UPDATE flow_runs SET started_at=COALESCE(started_at,clock_timestamp()),
            checked_at=$2,check_expected_at=NULL,wait_revision=NULL,busy_retries=0 WHERE run_id=$1",
            &[&run, &row.get::<_, DateTime<Utc>>("observed")],
        )
        .await?;

        // A wait stores its appointment with a revision. One without a
        // revision comes from a hint that arrived during a check. That
        // check wrote none itself. The activity after it does, and it
        // takes the hint first, here under the lock of the run.
        if row
            .get::<_, Option<DateTime<Utc>>>("check_expected_at")
            .is_some()
            && row.get::<_, Option<i64>>("wait_revision").is_none()
        {
            advance_checks(&tx, run).await?;
        }
        self.tick_execution(tx, ticket, &row, plan.as_ref(), finalizing)
            .await
    }
}

fn human(kind: Kind) -> bool {
    matches!(kind, Kind::Review | Kind::Answer)
}

fn evidence_expired(kind: Kind, acceptance: &Acceptance, now: DateTime<Utc>) -> bool {
    // Notifications’ expiresAt limits sending. Only an owner lookup can
    // establish the outcome, still subject to the original recovery window.
    kind != Kind::Notification && now >= acceptance.available_until
}

#[test]
fn send_deadline_does_not_expire_notification_evidence() {
    let now = Utc::now();
    let receipt = Acceptance {
        binding: json!({}),
        created_at: now - chrono::Duration::minutes(1),
        due_at: None,
        available_until: now,
    };
    assert!(!evidence_expired(Kind::Notification, &receipt, now));
    for kind in [Kind::Review, Kind::Answer] {
        assert!(evidence_expired(kind, &receipt, now));
    }
}

fn conflicting_projection(
    output: &Value,
    completed_at: Option<DateTime<Utc>>,
    field: Option<&str>,
) -> bool {
    field
        .and_then(|name| output.get(name))
        .is_some_and(|projected| {
            serde_json::from_value::<DateTime<Utc>>(projected.clone())
                .map_or(true, |time| Some(time) != completed_at)
        })
}

#[test]
fn installed_wire_only_compares_the_bound_settlement_field() {
    let now = Utc::now();
    let other = now - chrono::Duration::minutes(1);
    let output = json!({"completedAt":"inspection field", "settled":now});
    assert!(!conflicting_projection(&output, Some(now), Some("settled")));
    assert!(!conflicting_projection(&output, Some(now), None));
    assert!(conflicting_projection(
        &output,
        Some(other),
        Some("settled")
    ));
    assert!(conflicting_projection(
        &output,
        Some(now),
        Some("completedAt")
    ));
    assert!(conflicting_projection(
        &json!({"completedAt":other}),
        Some(now),
        Some("completedAt")
    ));
}
