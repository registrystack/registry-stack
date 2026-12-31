// SPDX-License-Identifier: Apache-2.0

pub(crate) mod execution;
use crate::{
    db::audit,
    engine::{Ticket, Turn},
    model::{digest, identity},
    *,
};
use chrono::{DateTime, Utc};
use registry_platform_dispatch::UncertainOutcome;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use tokio::sync::{Semaphore, SemaphorePermit};
use tokio_postgres::{Row, Transaction};
use uuid::Uuid;

const BUSY_RETRY_MS: i64 = 1_000;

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
    storage: bool,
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

    fn can_resume_upload(&self) -> bool {
        self.storage
            && self.binding.kind == Kind::Other
            && !self.binding.business_uniqueness
            && self.binding.maximum_attempts == 1
            && self.attempts == 1
            && self.acceptance.is_none()
            && !self.first
            && self
                .request
                .protected
                .get("prepared")
                .is_some_and(Value::is_object)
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
    commit_receipt(tx, ticket, turn).await
}

/// Record a turn as it is. The first interpreter waits for a duration, and
/// its recorded histories keep that form.
async fn commit_receipt(
    tx: deadpool_postgres::Transaction<'_>,
    ticket: Ticket,
    turn: Turn,
) -> Result<Turn> {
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

/// What the worker itself adds to a request. Neither a package nor a start may
/// supply it.
fn leaves_the_names_of_the_worker(protected: &Value) -> bool {
    const ADDED: [&str; 8] = [
        "prepared", "route", "caller", "person", "start", "producer", "steps", "process",
    ];
    protected
        .as_object()
        .is_some_and(|given| ADDED.iter().all(|name| !given.contains_key(*name)))
}

#[test]
fn nobody_supplies_what_the_worker_adds_to_a_request() {
    assert!(leaves_the_names_of_the_worker(&json!({"business":"key"})));
    for name in ["prepared", "route", "caller", "process"] {
        assert!(!leaves_the_names_of_the_worker(&json!({name:"supplied"})));
    }
    assert!(!leaves_the_names_of_the_worker(&json!("route")));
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
    mut terminal_reason: Option<&str>,
) -> Result<Turn> {
    for effect in tx
        .query(
            "SELECT e.kind,e.phase,r.reason,e.recovery_until<=clock_timestamp()
        FROM flow_effects e JOIN flow_runs r USING(run_id)
        WHERE run_id=$1 AND phase NOT IN ('confirmed','closed','unsent')",
            &[&ticket.run],
        )
        .await?
    {
        if stopping.as_deref() != Some("cancel")
            || terminal_reason.is_some()
            || effect.get::<_, String>(0) != "notification"
            || effect.get::<_, String>(1) != "unknown"
            || effect.get::<_, Option<String>>(2).as_deref() != Some("delivery-unknown")
            || !effect.get::<_, bool>(3)
        {
            return block(tx, ticket, "unresolved-effect").await;
        }
        terminal_reason = Some("delivery-unknown");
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
        // A late start says nothing about a request at an owner. Under the
        // second interpreter the recorded phase alone decides what follows.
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
            if row.get::<_, &str>("interpreter_version") != INTERPRETER_VERSION_V2 {
                crate::engine::interrupt(&tx, ticket, revision, true).await?;
                tx.commit().await?;
                return Ok(Turn::Fenced);
            }
            self.late.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        if row.get::<_, String>("state") == "blocked"
            && row.get::<_, &str>("interpreter_version") != INTERPRETER_VERSION_V2
        {
            return commit(tx, ticket, Turn::Blocked).await;
        }
        let Some(plan) = self.plans.get(&row.get::<_, Uuid>("activation_id")) else {
            return block(tx, ticket, "missing-package").await;
        };
        let p = plan.package();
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
        if plan.execution().is_some() {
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
            return self
                .tick_v2(tx, ticket, &row, plan.as_ref(), finalizing)
                .await;
        }
        let stopping: Option<String> = row.get("stopping");
        let input: Value = row.get("input");
        let Ok(producer) = admission::restore(&input, row.get("producer"), row.get("input_digest"))
        else {
            return block(tx, ticket, "input-mismatch").await;
        };
        let effects = tx
            .query("SELECT * FROM flow_effects WHERE run_id=$1", &[&run])
            .await?;
        let mut replies = BTreeMap::new();
        let mut proofs = json!({});
        let mut pending = None;
        let mut terminal_reason = None;
        for effect in &effects {
            let phase: String = effect.get("phase");
            // A closed notification can only proceed to cancellation. A
            // recovered generation must never re-enter the original send.
            if phase == "closed" && effect.get::<_, String>("kind") == "notification" {
                if effect.get::<_, Value>("evidence")["condition"] != INACTIVE_DELIVERY {
                    return block(tx, ticket, "invalid-evidence").await;
                }
                if stopping.is_none() {
                    return block(tx, ticket, INACTIVE_DELIVERY).await;
                }
                terminal_reason = Some(INACTIVE_DELIVERY);
            }
            if phase == "confirmed" {
                let prior: Invocation = serde_json::from_value(effect.get("request"))?;
                if prior.run != run
                    || prior.step != effect.get::<_, String>("step")
                    || digest(&serde_json::to_value(&prior)?)?
                        != effect.get::<_, String>("request_digest")
                    || prior.operation_key != effect.get::<_, String>("operation_key")
                {
                    return block(tx, ticket, "request-mismatch").await;
                }
                proofs[&prior.step] = json!({"operation":prior.operation,
                    "output":effect.get::<_,Value>("output"),
                    "acceptance":effect.get::<_,Option<Value>>("acceptance"),
                    "evidence":effect.get::<_,Value>("evidence")});
                replies.insert(
                    effect.get::<_, String>("step"),
                    effect.get::<_, Value>("output"),
                );
            } else if phase != "closed"
                && !(stopping.is_some() && phase == "unsent")
                && pending.replace(effect).is_some()
            {
                return block(tx, ticket, "ambiguous-effect").await;
            }
        }
        let unresolved = stopping.as_deref() == Some("cancel")
            && row.get::<_, Option<String>>("reason").as_deref() == Some("delivery-unknown");
        if stopping.is_some() && (pending.is_none() || unresolved) {
            if !finalizing {
                return commit(tx, ticket, Turn::Finalize).await;
            }
            let end = if stopping.as_deref() == Some("withdraw") {
                "withdrawn"
            } else {
                "cancelled"
            };
            return finalize(
                tx,
                ticket,
                stopping,
                end.to_owned(),
                json!({}),
                terminal_reason,
            )
            .await;
        }
        let trigger: String = row.get("trigger_id");
        let call = match plan.advance(&trigger, &input, &replies) {
            Ok(Advance::Call(c)) => c,
            Ok(Advance::End { outcome, output }) if pending.is_none() => {
                if !finalizing {
                    return commit(tx, ticket, Turn::Finalize).await;
                }
                return finalize(tx, ticket, None, outcome, output, None).await;
            }
            _ => return block(tx, ticket, "unverified-result").await,
        };
        if finalizing {
            return commit(tx, ticket, Turn::Continue).await;
        }
        let Some(binding) = p.bindings.get(&call.operation).cloned() else {
            return block(tx, ticket, "missing-binding").await;
        };
        if call.deadline_seconds.is_some_and(|s| {
            s <= 0 || !binding.owner_expiry || !matches!(binding.kind, Kind::Review | Kind::Answer)
        }) || replies.contains_key(&call.step)
        {
            return block(tx, ticket, "unsupported-call").await;
        }
        let policy = binding.policy()?;
        let operation_key = identity(
            b"flow-operation-v1",
            &[
                &p.institution,
                &p.project,
                &run.to_string(),
                &call.step,
                &call.operation,
                &binding.destination,
            ],
        );
        let mut request = Invocation {
            run,
            step: call.step,
            operation: call.operation,
            operation_key,
            destination: binding.destination.clone(),
            audience: binding.audience.clone(),
            service_role: binding.role.clone(),
            binding_revision: p.binding_revision()?,
            call: call.call,
            protected: call.protected,
            deadline_seconds: call.deadline_seconds,
        };
        if !leaves_the_names_of_the_worker(&request.protected)
            || producer.is_some_and(|origin| {
                origin
                    .protect(
                        &input,
                        &mut request.protected,
                        plan.uses_legacy_document_start(),
                    )
                    .is_err()
            })
        {
            return block(tx, ticket, "invalid-protection").await;
        }
        request.protected["steps"] = proofs;
        // These are derived on every replay. Keep the durable invocation
        // byte-compatible with pending effects from earlier releases.
        let repeated = request
            .protected
            .as_object_mut()
            .and_then(|m| m.remove("repeated"));
        if let Some(e) = pending {
            let original: Invocation = serde_json::from_value(e.get("request"))?;
            if let Some(prepared) = original.protected.get("prepared") {
                request.protected["prepared"] = prepared.clone();
            } else if binding.kind == Kind::Exclusive {
                return block(tx, ticket, "missing-preparation").await;
            }
        }
        let now: DateTime<Utc> = row.get("observed");
        let mut a = Attempt {
            storage: plan.stores_document(&trigger, &request.step),
            request,
            binding: binding.clone(),
            mode: Mode::Dispatch,
            acceptance: None,
            revision: row.get("revision"),
            attempts: 0,
            first: pending.is_none(),
            recovery_until: now + chrono::Duration::seconds(binding.recovery_seconds),
        };
        if let Some(e) = pending {
            if e.get::<_, String>("request_digest") != digest(&serde_json::to_value(&a.request)?)?
                || e.get::<_, Value>("request") != serde_json::to_value(&a.request)?
            {
                return block(tx, ticket, "request-mismatch").await;
            }
            a.attempts = e.get("attempts");
            a.recovery_until = e.get("recovery_until");
            a.acceptance = e
                .get::<_, Option<Value>>("acceptance")
                .map(serde_json::from_value)
                .transpose()?;
            let settling_notification =
                stopping.as_deref() == Some("cancel") && binding.kind == Kind::Notification;
            if a.acceptance
                .as_ref()
                .is_some_and(|x| evidence_expired(binding.kind, x, now))
            {
                return block(tx, ticket, "evidence-expired").await;
            }
            let phase: String = e.get("phase");
            // The owner refused the only send without a record, see
            // `Observation::RecipientSignInMissing`. The window protects no
            // earlier send, so a corrected request gets one of its own.
            if phase == "unsent"
                && a.attempts == 0
                && stopping.is_none()
                && row.get::<_, Option<String>>("reason").as_deref() == Some("reconciling")
            {
                a.recovery_until = now + chrono::Duration::seconds(binding.recovery_seconds);
                tx.execute(
                    "UPDATE flow_effects SET recovery_until=$3 WHERE run_id=$1 AND step=$2",
                    &[&run, &a.request.step, &a.recovery_until],
                )
                .await?;
            }
            let read = binding.kind == Kind::Read;
            if read {
                if a.acceptance.is_some()
                    || e.get::<_, String>("kind") != "read"
                    || e.get::<_, String>("operation_key") != a.request.operation_key
                {
                    return block(tx, ticket, "evidence-mismatch").await;
                }
                // A read has no mutation to settle. Close it locally on stop,
                // without claiming that the original request never arrived.
                if stopping.is_some() {
                    tx.execute(
                        "UPDATE flow_effects SET phase='closed',evidence=$3 WHERE run_id=$1 AND step=$2",
                        &[&run, &a.request.step, &json!({"condition":"read-stopped"})],
                    )
                    .await?;
                    audit(
                        &tx,
                        run,
                        "read-stopped",
                        "worker",
                        json!({"step":a.request.step}),
                    )
                    .await?;
                    return commit(tx, ticket, Turn::Finalize).await;
                }
                // Even reconciliation cannot look up a receipt for a read.
                if now >= a.recovery_until {
                    return block(tx, ticket, "recovery-expired").await;
                }
            }
            a.mode = if stopping.is_some()
                && a.acceptance.is_some()
                && matches!(binding.kind, Kind::Review | Kind::Answer)
            {
                Mode::Close
            } else if phase == "retryable" && stopping.is_none() && a.can_resume_upload() {
                // In the one-attempt store policy the only permissible
                // continuation is the first upload under a prior reservation.
                Mode::ResumeUpload
            } else if (read || matches!(phase.as_str(), "unsent" | "retryable"))
                && stopping.is_none()
            {
                // A reserved read may already have reached the owner. Charge
                // the next read against the same budget as any other retry.
                if a.attempts >= policy.maximum_attempts {
                    return block(tx, ticket, "attempts-exhausted").await;
                }
                Mode::Dispatch
            } else {
                Mode::Lookup
            };
            if now >= a.recovery_until
                && !settling_notification
                && row.get::<_, Option<String>>("reason").as_deref() != Some("reconciling")
            {
                return block(tx, ticket, "recovery-expired").await;
            }
            if now >= a.recovery_until {
                a.mode = Mode::Lookup;
            }
        }
        let Some(_place) = self.connections.try_enter(&a.request.operation)? else {
            tx.execute(
                "UPDATE flow_runs SET state='waiting',revision=revision+1,wait_revision=revision+1,
                 check_expected_at=clock_timestamp()+($2::bigint*interval '1 millisecond')
                 WHERE run_id=$1",
                &[&run, &BUSY_RETRY_MS],
            )
            .await?;
            return commit_receipt(tx, ticket, Turn::Wait(BUSY_RETRY_MS as u64)).await;
        };
        // A duplicate occurrence must not even reacquire fresh conditions.
        if a.first
            && !reserve_business(&tx, plan.as_ref(), &trigger, &input, &a.request, None).await?
        {
            return block(tx, ticket, "duplicate-business-key").await;
        }
        tx.commit().await?;
        drop(client);
        // No PostgreSQL transaction is held across audit fsync, a live
        // permissions check, a client request or a receipt lookup.
        let actor = self.pseudonym("service", &a.request.service_role)?;
        let mut dispatch = a.request.clone().for_owner(&trigger, repeated);
        let audited = self.before("owner-attempt", &actor).await.is_ok();
        let mut unfit = false;
        let access = if audited {
            let permitted = async {
                if let Err(error) = self.owner.fits(&dispatch, a.mode).await {
                    unfit = does_not_fit(&error);
                    return Err(error);
                }
                self.owner.access(&dispatch).await
            };
            tokio::time::timeout(policy.attempt_timeout * 2, permitted)
                .await
                .unwrap_or(Err(Error::Unavailable))
        } else {
            Err(Error::Unavailable)
        };
        let prepared = if access.is_ok() && a.first {
            tokio::time::timeout(policy.attempt_timeout, self.owner.prepare(&dispatch))
                .await
                .unwrap_or(Err(Error::Unavailable))
        } else {
            Ok(None)
        };
        let mut client = self.db.client().await?;
        let tx = client.transaction().await?;
        let row = lock(&tx, ticket).await?;
        if let Some(t) = fence(&row, ticket) {
            return Ok(t);
        }
        if let Some(t) = cached(&tx, ticket).await? {
            return Ok(t);
        }
        if row.get::<_, i64>("revision") != a.revision {
            return commit(tx, ticket, Turn::Continue).await;
        }
        if !audited {
            return block(tx, ticket, "audit-unavailable").await;
        }
        if let Err(error) = access {
            let reason = match error {
                Error::Unavailable => "owner-unavailable",
                Error::NoToken => "token-unavailable",
                _ if unfit => execution::UNFIT,
                Error::Denied | Error::Unauthenticated => "authority-denied",
                _ => "binding-invalid",
            };
            return block(tx, ticket, reason).await;
        }
        // Authority or condition acquisition may have used the last of the
        // recovery window. Never begin a replacement dispatch after expiry.
        if matches!(a.mode, Mode::Dispatch | Mode::ResumeUpload)
            && row.get::<_, DateTime<Utc>>("observed") >= a.recovery_until
        {
            return block(tx, ticket, "recovery-expired").await;
        }
        if a.first {
            match prepared {
                Ok(Some(value)) if value.is_object() => {
                    dispatch.protected["prepared"] = value.clone();
                    a.request.protected["prepared"] = value;
                }
                Ok(None) if binding.kind != Kind::Exclusive => {}
                Err(Error::Unavailable) => return block(tx, ticket, "owner-unavailable").await,
                Err(Error::Denied | Error::Unauthenticated) => {
                    return block(tx, ticket, "authority-denied").await
                }
                Err(Error::Conflict) => return block(tx, ticket, execution::RECORD_CHANGED).await,
                _ => return block(tx, ticket, "missing-preparation").await,
            }
            let hash = digest(&serde_json::to_value(&a.request)?)?;
            let kind = serde_json::to_value(binding.kind)?;
            tx.execute("INSERT INTO flow_effects (run_id,step,operation_key,request_digest,request,kind,phase,recovery_until)
              VALUES ($1,$2,$3,$4,$5,$6,'reserved',$7)",&[&run,&a.request.step,&a.request.operation_key,&hash,
                &serde_json::to_value(&a.request)?,&kind.as_str().ok_or(Error::Invalid)?,&a.recovery_until]).await?;
        } else if a.mode == Mode::ResumeUpload {
            // Consume permission before the call. A crash here recovers by
            // lookup, never by assuming the child was dispatched or absent.
            let claimed = tx.execute("UPDATE flow_effects SET phase='unknown'
                WHERE run_id=$1 AND step=$2 AND phase='retryable' AND attempts=1 AND acceptance IS NULL",
                &[&run,&a.request.step]).await?;
            if claimed != 1 {
                return block(tx, ticket, "invalid-evidence").await;
            }
            audit(
                &tx,
                run,
                "owner-upload",
                &actor,
                json!({"step":a.request.step}),
            )
            .await?;
        } else if a.mode == Mode::Dispatch {
            tx.execute("UPDATE flow_effects SET phase='reserved',attempts=attempts+1 WHERE run_id=$1 AND step=$2",
                &[&run,&a.request.step]).await?;
        }
        // A refusal without a record is no attempt, so the count is at zero.
        // This request takes the place of the refused one.
        let corrects = !a.first && a.mode == Mode::Dispatch && a.attempts == 0;
        if a.mode == Mode::Dispatch {
            a.attempts += 1;
        }
        tx.execute(
            "UPDATE flow_runs SET revision=revision+1,state='running',reason=NULL WHERE run_id=$1",
            &[&run],
        )
        .await?;
        let mut detail = json!({"step":a.request.step,"operation":a.request.operation,
            "destination":self.pseudonym("destination",&a.request.destination)?,
            "operationKey":self.pseudonym("operation",&a.request.operation_key)?,
            "fields":a.request.call.get("values").and_then(Value::as_object).map(|v|v.keys().collect::<Vec<_>>())});
        if corrects {
            detail["corrects"] = json!(RECIPIENT_SIGN_IN_MISSING);
        }
        audit(&tx, run, "owner-attempt", &actor, detail).await?;
        tx.commit().await?;
        drop(client);
        let observation = tokio::time::timeout(
            policy.attempt_timeout,
            self.owner.observe(&dispatch, a.mode, a.acceptance.as_ref()),
        )
        .await
        .unwrap_or(Observation::Unknown);
        let completion_field = self.owner.completion_field(&dispatch);
        self.record(ticket, a, observation, completion_field).await
    }

    async fn record(
        &self,
        ticket: Ticket,
        mut a: Attempt,
        observation: Observation,
        completion_field: Option<&str>,
    ) -> Result<Turn> {
        let run = ticket.run;
        let step = &a.request.step;
        let mut client = self.db.client().await?;
        let tx = client.transaction().await?;
        let row = lock(&tx, ticket).await?;
        if let Some(t) = fence(&row, ticket) {
            return Ok(t);
        }
        if let Some(t) = cached(&tx, ticket).await? {
            return Ok(t);
        }
        let stopping = row.get::<_, Option<String>>("stopping").is_some();
        if row.get::<_, i64>("revision") != a.revision + 1
            && (!stopping || a.binding.kind == Kind::Read)
        {
            // A newer command superseded this observation. Recovery must
            // read the original reservation; it cannot clear a newer wait.
            // Stopping still needs evidence of possible writes, but a late
            // read result or error must not displace the stop.
            return commit(tx, ticket, Turn::Continue).await;
        }
        let now: DateTime<Utc> = row.get("observed");
        let human = human(a.binding.kind);
        let policy = a.binding.policy()?;
        let mut due = a.acceptance.as_ref().and_then(|x| x.due_at);
        let mut reason = if stopping {
            "withdrawal-pending"
        } else if human {
            "checking-review-outcome"
        } else {
            "awaiting-evidence"
        };
        let mut delay = a.binding.retry_delay_seconds * 1000;
        let mut confirmed = None;
        let mut closed = false;
        let final_lookup = row.get::<_, Option<String>>("stopping").as_deref() == Some("cancel")
            && a.binding.kind == Kind::Notification
            && a.mode == Mode::Lookup
            && now >= a.recovery_until
            && matches!(
                observation,
                Observation::Unknown
                    | Observation::Pending
                    | Observation::NoReceipt
                    | Observation::Accepted(_)
            );
        match observation {
            Observation::Unknown | Observation::NoReceipt if final_lookup => {}
            Observation::Accepted(acceptance) => {
                // This interpreter asks no longer than the receipt is kept, so
                // the due date of a person has to come before that, too.
                if !a.accepts(&acceptance, now)
                    || acceptance
                        .due_at
                        .is_some_and(|due| due >= acceptance.available_until)
                {
                    return block(tx, ticket, "acceptance-mismatch").await;
                }
                due = acceptance.due_at;
                if human {
                    // After acceptance the human wait uses the owner's
                    // recovery deadline, not the creation retry budget.
                    a.recovery_until = acceptance.available_until;
                }
                tx.execute("UPDATE flow_effects SET acceptance=$3,phase='accepted',recovery_until=$4 WHERE run_id=$1 AND step=$2",
                    &[&run,&step,&serde_json::to_value(&acceptance)?,&a.recovery_until]).await?;
                if a.acceptance.is_none() {
                    delay = 0;
                }
            }
            Observation::Confirmed {
                output,
                evidence,
                completed_at,
            } => {
                // A projected business date cannot replace the timestamp
                // authenticated by the owner for this accepted request.
                let conflicting_time =
                    conflicting_projection(&output, completed_at, completion_field);
                if !evidence.is_object()
                    || !output.is_object()
                    || (human
                        && (a.acceptance.is_none()
                            || conflicting_time
                            || completed_at.is_none_or(|t| {
                                t < a.acceptance.as_ref().unwrap().created_at
                                    || due.is_some_and(|d| t >= d)
                            })
                            || output["status"] == "expired"))
                    || (a.binding.kind == Kind::Answer && output.get("receipt").is_some())
                {
                    return block(tx, ticket, "evidence-mismatch").await;
                }
                confirmed = Some((evidence, output));
            }
            Observation::DeliveredAccessInactive { evidence }
                if a.binding.kind == Kind::Notification =>
            {
                let Some(proof) = inactive_receipt(evidence) else {
                    return block(tx, ticket, "invalid-evidence").await;
                };
                if tx
                    .execute(
                        "UPDATE flow_effects SET phase='closed',evidence=$4
                    WHERE run_id=$1 AND step=$2 AND operation_key=$3 AND kind='notification'
                    AND phase IN ('reserved','unknown','accepted')",
                        &[&run, &step, &a.request.operation_key, &proof],
                    )
                    .await?
                    != 1
                {
                    return block(tx, ticket, "evidence-mismatch").await;
                }
                audit(
                    &tx,
                    run,
                    INACTIVE_DELIVERY,
                    "worker",
                    json!({
                        "step":step,"evidence":self.pseudonym("receipt",&digest(&proof)?)?
                    }),
                )
                .await?;
                if stopping {
                    return commit(tx, ticket, Turn::Finalize).await;
                }
                return block(tx, ticket, INACTIVE_DELIVERY).await;
            }
            Observation::Expired {
                evidence,
                expired_at,
            } => {
                if !human || !evidence.is_object() || due.is_none_or(|d| expired_at < d) {
                    return block(tx, ticket, "expiry-mismatch").await;
                }
                confirmed = Some((evidence, json!({"status":"expired"})));
            }
            Observation::Closed { evidence }
                if stopping && a.mode == Mode::Close && evidence.is_object() =>
            {
                closed = true;
                confirmed = Some((evidence, json!({})));
            }
            Observation::UploadRequired if a.mode == Mode::Lookup && a.can_resume_upload() => {
                if stopping {
                    return block(tx, ticket, "withdrawal-pending").await;
                }
                if now >= a.recovery_until {
                    return block(tx, ticket, "recovery-expired").await;
                }
                tx.execute(
                    "UPDATE flow_effects SET phase='retryable' WHERE run_id=$1 AND step=$2",
                    &[&run, &step],
                )
                .await?;
                audit(
                    &tx,
                    run,
                    "owner-reservation-found",
                    "worker",
                    json!({"step":step}),
                )
                .await?;
                delay = 0;
            }
            Observation::NotDispatched
                if a.acceptance.is_none() && a.mode != Mode::ResumeUpload =>
            {
                // Nothing left, so nothing is spent. The recovery time alone
                // ends the tries.
                let unspent = i16::from(a.mode == Mode::Dispatch);
                tx.execute(
                    "UPDATE flow_effects SET phase='unsent',attempts=attempts-$3
                     WHERE run_id=$1 AND step=$2",
                    &[&run, &step, &unspent],
                )
                .await?;
                if stopping {
                    delay = 0;
                } else {
                    delay = policy
                        .retry
                        .delay_after(a.attempts, None, 0)
                        .map_err(|_invalid_retry_schedule| Error::Invalid)?;
                }
            }
            Observation::RecipientSignInMissing
                if a.acceptance.is_none() && a.mode == Mode::Dispatch =>
            {
                tx.execute(
                    "UPDATE flow_effects SET phase='unsent',attempts=attempts-1 WHERE run_id=$1 AND step=$2",
                    &[&run, &step],
                )
                .await?;
                return block(tx, ticket, RECIPIENT_SIGN_IN_MISSING).await;
            }
            Observation::RecipientSignInChanged if a.acceptance.is_none() => {
                return block(tx, ticket, RECIPIENT_SIGN_IN_CHANGED).await;
            }
            Observation::Unknown
            | Observation::NoReceipt
            | Observation::Refused
            | Observation::RecipientIssuerUnknown
            | Observation::OtherAccount
            | Observation::Busy { .. } => {
                let absent = matches!(observation, Observation::NoReceipt);
                if absent && (a.mode != Mode::Lookup || a.acceptance.is_some()) {
                    return block(tx, ticket, "invalid-evidence").await;
                }
                if !stopping {
                    reason = "outcome-unknown";
                }
                // A failed lookup grants no right to send. Reads have
                // no side effect and retry with the pinned selector.
                if a.acceptance.is_none() {
                    let read = a.binding.kind == Kind::Read;
                    let repeat = (read || (absent && a.binding.business_uniqueness))
                        && !stopping
                        && now < a.recovery_until
                        && a.attempts < policy.maximum_attempts
                        && policy.on_uncertain == UncertainOutcome::RetryThenHold;
                    if absent {
                        audit(
                            &tx,
                            run,
                            "no-receipt",
                            "worker",
                            json!({"step":step,"retry":repeat,"attempts":a.attempts}),
                        )
                        .await?;
                    }
                    if read && !stopping && !repeat {
                        return block(tx, ticket, "attempts-exhausted").await;
                    }
                    let phase = if repeat { "retryable" } else { "unknown" };
                    tx.execute(
                        "UPDATE flow_effects SET phase=$3 WHERE run_id=$1 AND step=$2",
                        &[&run, &step, &phase],
                    )
                    .await?;
                }
            }
            Observation::Pending => {}
            Observation::Denied => return block(tx, ticket, "authority-denied").await,
            _ => return block(tx, ticket, "invalid-evidence").await,
        }
        if final_lookup {
            // Acceptance can first arrive on this last authorised lookup.
            // Retain its validated binding for later receipt reconciliation.
            // Acceptance alone says nothing about terminal delivery.
            tx.execute(
                "UPDATE flow_effects SET phase='unknown' WHERE run_id=$1 AND step=$2",
                &[&run, &step],
            )
            .await?;
            tx.execute("UPDATE flow_runs SET reason='delivery-unknown',revision=revision+1 WHERE run_id=$1",
                &[&run]).await?;
            audit(&tx, run, "delivery-unknown", "worker", json!({"step":step})).await?;
            return commit(tx, ticket, Turn::Finalize).await;
        }
        if let Some((evidence, output)) = confirmed {
            let phase = if closed { "closed" } else { "confirmed" };
            tx.execute("UPDATE flow_effects SET phase=$3,evidence=$4,output=$5,confirmed_at=clock_timestamp()
                WHERE run_id=$1 AND step=$2",&[&run,&step,&phase,&evidence,&output]).await?;
            tx.execute("UPDATE flow_runs SET last_step=$2,revision=revision+1,checked_at=clock_timestamp(),
                state='running',reason=NULL,due_at=NULL WHERE run_id=$1",&[&run,&step]).await?;
            audit(
                &tx,
                run,
                "owner-confirmed",
                "worker",
                json!({"step":step,"evidence":self.pseudonym("receipt",&digest(&evidence)?)?}),
            )
            .await?;
            return commit(tx, ticket, Turn::Continue).await;
        }
        if now >= a.recovery_until {
            return block(tx, ticket, "recovery-expired").await;
        }
        if let Some(d) = due.filter(|d| *d > now) {
            delay = delay.min((d - now).num_milliseconds().max(1));
        }
        delay = delay.min((a.recovery_until - now).num_milliseconds().max(1));
        tx.execute(
            "UPDATE flow_runs SET revision=revision+1,wait_revision=revision+1,
            check_expected_at=clock_timestamp()+($2::bigint*interval '1 millisecond'),
            checked_at=clock_timestamp(),due_at=$3,state=CASE WHEN $2::bigint=0 THEN 'running' ELSE 'waiting' END,reason=$4 WHERE run_id=$1",
            &[&run, &delay, &due, &reason],
        )
        .await?;
        audit(
            &tx,
            run,
            "waiting",
            "worker",
            json!({"step":step,"reason":reason}),
        )
        .await?;
        commit_receipt(
            tx,
            ticket,
            if delay == 0 {
                Turn::Continue
            } else {
                Turn::Wait(delay as u64)
            },
        )
        .await
    }
}

/// A person does this work. Its owner answers by the number of the task for as
/// long as the task is open. `available_until` only says how long a receipt that
/// was lost can still be found by its key.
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
