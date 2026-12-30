// SPDX-License-Identifier: Apache-2.0
//! An approved upgrade may fence individual runs. It cannot change their
//! definitions, reset attempt budgets or settle a product operation.

use super::{audit, intent, matches_activation, NEEDS_DEPLOYMENT};
use crate::{
    admission, engine, model::digest, Acceptance, Action, Advance, Error, Invocation, Plan, Result,
    INTERPRETER_VERSION,
};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use tokio_postgres::{GenericClient, Row, Transaction};
use uuid::Uuid;

type Deployments = HashMap<Uuid, Arc<dyn Plan>>;

pub(crate) struct Approval<'a> {
    pub expected_ledger: Option<Uuid>,
    pub priors: &'a [Arc<dyn Plan>],
    pub blocked: &'a [BlockedRun],
}

#[derive(serde::Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BlockedRun {
    pub run: Uuid,
    pub revision: i64,
    pub reason: &'static str,
    pub can_cancel: bool,
    /// Bind the review to the original activation, generation and versions.
    /// Never publish an unknown stored version as operator-facing text.
    identity: String,
}

#[derive(Default)]
pub(super) struct Assessment {
    pub open: Vec<Uuid>,
    pub incompatible: Vec<Uuid>,
    pub blocked: Vec<BlockedRun>,
}

/// One run of a retired history form refuses the whole ledger, open or ended.
/// The caller has written nothing yet, so its data stays as it is.
pub(super) async fn refuse_retired(client: &impl GenericClient) -> Result<()> {
    let ledger = "SELECT to_regclass('registry_flow.flow_runs') IS NOT NULL";
    if client.query_one(ledger, &[]).await?.get(0)
        && client
            .query_one(
                "SELECT EXISTS(SELECT 1 FROM registry_flow.flow_runs
                 WHERE interpreter_version=ANY($1))",
                &[&engine::RETIRED],
            )
            .await?
            .get(0)
    {
        return Err(Error::HistoryUnsupported);
    }
    Ok(())
}

/// Resolve each immutable deployment once. An unmatched deployment never
/// acquires the candidate's role, trigger or product binding.
pub(crate) async fn deployments(
    client: &impl GenericClient,
    current: Arc<dyn Plan>,
    priors: &[Arc<dyn Plan>],
) -> Result<Deployments> {
    let mut plans = HashMap::new();
    let sql=format!(
        "SELECT p.*,a.package_digest FROM flow_packages p JOIN flow_activations a USING(activation_id)
         WHERE EXISTS(SELECT 1 FROM flow_runs r WHERE r.activation_id=p.activation_id AND {NEEDS_DEPLOYMENT})"
    );
    for row in client.query(&sql, &[]).await? {
        let mut supplied = std::iter::once(&current).chain(priors);
        if let Some(plan) = supplied.find(|plan| matches_activation(plan.package(), &row)) {
            plans.insert(row.get("activation_id"), plan.clone());
        }
    }
    Ok(plans)
}

// Only a notice written with the generation fence permits an unmatched
// deployment at startup. Other interrupted work retains the normal checks.
pub(crate) const HELD: &str = "r.interrupted AND r.state='blocked' AND EXISTS(
    SELECT 1 FROM flow_notices n WHERE n.run_id=r.run_id AND n.reason=r.reason)";

fn select() -> String {
    format!("SELECT ({HELD}) AS held,r.reason,r.run_id,r.revision,r.generation,r.activation_id,r.trigger_id,
    r.engine_version,r.interpreter_version,r.input,r.producer,r.input_digest,
    r.ended_at IS NOT NULL AS terminal,r.stopping IS NOT NULL AS stopping,
    r.started_at IS NOT NULL AS started,
    EXISTS(SELECT 1 FROM flow_effects e WHERE e.run_id=r.run_id) AS effects,
    EXISTS(SELECT 1 FROM flow_business_identities b WHERE b.run_id=r.run_id) AS claimed
    FROM flow_runs r")
}

fn can_cancel(row: &Row) -> bool {
    row.get::<_, i64>("generation") == 1
        && !row.get::<_, bool>("terminal")
        && !row.get::<_, bool>("started")
        && !row.get::<_, bool>("stopping")
        && !row.get::<_, bool>("claimed")
        && !row.get::<_, bool>("effects")
}

// A v1 operation must still decode under the original deployment. Planning
// only reads the protected ledger and checked plan. No owner calls occur.
fn verify_v1(row: &Row, plan: Option<&dyn Plan>, effects: &[Row]) -> Result<()> {
    let mut replies = BTreeMap::new();
    let mut pending = None;
    for effect in effects {
        let request: Value = effect.get("request");
        if digest(&request)? != effect.get::<_, &str>("request_digest") {
            return Err(Error::Incompatible);
        }
        let call: Invocation = serde_json::from_value(request)?;
        if call.run != row.get::<_, Uuid>("run_id")
            || call.step != effect.get::<_, &str>("step")
            || call.operation_key != effect.get::<_, &str>("operation_key")
            || call.binding_revision != effect.get::<_, &str>("binding_revision")
        {
            return Err(Error::Incompatible);
        }
        if let Some(value) = effect.get::<_, Option<Value>>("acceptance") {
            let _: Acceptance = serde_json::from_value(value)?;
        }
        match effect.get::<_, &str>("phase") {
            "confirmed" => {
                let output = effect
                    .get::<_, Option<Value>>("output")
                    .filter(Value::is_object)
                    .ok_or(Error::Incompatible)?;
                replies.insert(call.step, output);
            }
            "closed" => {}
            _ if pending.replace(call).is_some() => return Err(Error::Incompatible),
            _ => {}
        }
    }
    if let Some(plan) = plan.filter(|_| !row.get::<_, bool>("stopping")) {
        let next = plan.advance(row.get("trigger_id"), &row.get("input"), &replies)?;
        if let Some(saved) = pending {
            let Advance::Call(next) = next else {
                return Err(Error::Incompatible);
            };
            if saved.step != next.step
                || saved.operation != next.operation
                || saved.call != next.call
            {
                return Err(Error::Incompatible);
            }
        }
    }
    Ok(())
}

// Validate the private envelope and stable occurrence/effect bindings without
// moving the cursor, opening an owner connection, or re-running a decision.
async fn verify_v2(client: &impl GenericClient, row: &Row, plan: Option<&dyn Plan>) -> Result<()> {
    let run: Uuid = row.get("run_id");
    let stored = client
        .query_opt(
            "SELECT state,state_digest,deadline FROM flow_execution WHERE run_id=$1",
            &[&run],
        )
        .await?
        .ok_or(Error::Incompatible)?;
    let raw: Value = stored.get("state");
    if digest(&raw)? != stored.get::<_, &str>("state_digest") {
        return Err(Error::Incompatible);
    }
    let state: registry_flow_core::Execution = serde_json::from_value(raw)?;
    let trigger: &str = row.get("trigger_id");
    if state.version != 2
        || state.root != trigger
        || state.run != run.to_string()
        || state.deadline
            != stored
                .get::<_, chrono::DateTime<chrono::Utc>>("deadline")
                .timestamp_millis()
        || plan.is_some_and(|p| {
            p.execution()
                .is_none_or(|c| !c.processes.contains_key(trigger) || c.callable(trigger).is_some())
        })
    {
        return Err(Error::Incompatible);
    }
    let fail = || Error::Incompatible;
    let mut remaining = state
        .pending
        .keys()
        .cloned()
        .collect::<std::collections::BTreeSet<_>>();
    for (key, completion) in &state.completed {
        if completion.occurrence.run != state.run
            || completion
                .occurrence
                .key()
                .map_err(crate::installed::incompatible_projection)?
                != *key
            || remaining.contains(key)
        {
            return Err(fail());
        }
        if completion.receipt.is_some() {
            remaining.insert(key.clone());
        }
    }
    for e in client
        .query(
            "SELECT e.*,p.binding_revision,
                p.bindings -> (e.request ->> 'operation') ->> 'kind' AS bound_kind,
                p.bindings -> (e.request ->> 'operation') ->> 'maximumAttempts' AS maximum_attempts
             FROM flow_effects e
        JOIN flow_runs r USING(run_id) JOIN flow_packages p USING(activation_id) WHERE e.run_id=$1",
            &[&run],
        )
        .await?
    {
        let key: &str = e.get("step");
        let value: Value = e.get("request");
        if !remaining.remove(key)
            || e.get::<_, Option<&str>>("occurrence_id") != Some(key)
            || digest(&value)? != e.get::<_, &str>("request_digest")
        {
            return Err(fail());
        }
        let request: Invocation = serde_json::from_value(value)?;
        let occurrence: registry_flow_core::Occurrence =
            serde_json::from_value(request.protected["occurrence"].clone())?;
        // Stop may abandon a read but must settle an office obligation.
        // Never let an independently stored classification switch those
        // semantics, including during inventory without a loaded candidate.
        if request.run != run
            || request.step != key
            || request.operation_key != e.get::<_, &str>("operation_key")
            || e.get::<_, Option<&str>>("bound_kind") != Some(e.get::<_, &str>("kind"))
            || occurrence.run != state.run
            || occurrence
                .key()
                .map_err(crate::installed::incompatible_projection)?
                != key
            || request.protected["process"] != trigger
            || request.protected["step"] != occurrence.step
            || request.call["step"] != occurrence.step
            || request.call["operation"] != request.operation
            || request.binding_revision != e.get::<_, &str>("binding_revision")
        {
            return Err(fail());
        }
        if let Some(plan) = plan {
            let package = plan.package();
            let binding = package.bindings.get(&request.operation).ok_or_else(fail)?;
            if binding.destination != request.destination
                || binding.role != request.service_role
                || binding.audience != request.audience
                || occurrence
                    .effect(
                        &package.institution,
                        &package.project,
                        &request.operation,
                        &binding.destination,
                        "business",
                    )
                    .map_err(crate::installed::incompatible_projection)?
                    != request.operation_key
            {
                return Err(fail());
            }
        }
        if let Some(intent) = state.pending.get(key) {
            if intent.occurrence != occurrence
                || request.protected["procedure"] != intent.process
                || intent.call.operation != request.operation
                || intent.call.values != request.call["values"]
                || intent
                    .call
                    .deadline_seconds
                    .map(i64::try_from)
                    .transpose()
                    .map_err(|_deadline_overflow| fail())?
                    != request.deadline_seconds
            {
                return Err(fail());
            }
            if let Some(plan) = plan {
                let expected = plan
                    .execution()
                    .ok_or_else(fail)?
                    .invocation(&intent.process, &intent.call)
                    .map_err(crate::installed::incompatible_projection)?;
                if expected != request.call {
                    return Err(fail());
                }
            }
        }
        let phase: &str = e.get("phase");
        let disposition: Option<&str> = e.get("disposition");
        let acceptance: Option<Value> = e.get("acceptance");
        let output: Option<Value> = e.get("output");
        let exhausted = disposition == Some("not-checked");
        if exhausted {
            let attempts: i16 = e.get("attempts");
            let evidence = e.get::<_, Option<Value>>("evidence").ok_or_else(fail)?;
            if phase != "confirmed"
                || e.get::<_, &str>("kind") != "read"
                || acceptance.is_some()
                || attempts < 1
                || e.get::<_, Option<&str>>("maximum_attempts")
                    .and_then(|s| s.parse::<i16>().ok())
                    != Some(attempts)
                || evidence != json!({"possibleDisclosure":true,"attempts":attempts})
                || output.as_ref().is_none_or(|v| {
                    v.as_object().is_none_or(|o| o.len() != 1) || !v["status"].is_string()
                })
            {
                return Err(fail());
            }
        }
        if let Some(plan) = plan {
            let op = request.selected(plan).ok_or_else(fail)?;
            let routed = op
                .http
                .as_ref()
                .and_then(|r| r.after_budget())
                .is_some_and(|s| output.as_ref().is_some_and(|v| v["status"] == s.as_str()));
            if exhausted != routed {
                return Err(fail());
            }
        }
        if (phase == "accepted" && acceptance.is_none())
            || (matches!(phase, "confirmed" | "closed") != disposition.is_some())
            || (phase == "confirmed"
                && (!exhausted && disposition != Some("committed")
                    || output.as_ref().is_none_or(|v| !v.is_object())))
        {
            return Err(fail());
        }
        if let Some(c) = state.completed.get(key) {
            // A missing projection is a defect of this item. Decoding a SQL
            // NULL as a non-optional value would report a database outage.
            let evidence = e.get::<_, Option<Value>>("evidence").ok_or_else(fail)?;
            if phase != "confirmed"
                || Some(&c.output) != output.as_ref()
                || c.receipt.as_ref() != Some(&digest(&evidence)?)
            {
                return Err(fail());
            }
        }
        if let Some(value) = acceptance {
            let _: Acceptance = serde_json::from_value(value)?;
        }
    }
    if !remaining.is_empty() {
        return Err(fail());
    }
    Ok(())
}

async fn problem(
    client: &impl GenericClient,
    row: &Row,
    plans: Option<&Deployments>,
) -> Result<Option<&'static str>> {
    let plan = plans
        .and_then(|m| m.get(&row.get::<_, Uuid>("activation_id")))
        .map(Arc::as_ref);
    if plans.is_some() && plan.is_none() {
        return Ok(Some("prior-installation-mismatch"));
    }
    let Some(version) = engine::recorded(row) else {
        return Ok(Some("unsupported-history"));
    };
    if plan.is_some_and(|p| p.interpreter_version() != version) {
        return Ok(Some("unsupported-history"));
    }
    if admission::restore(
        &row.get("input"),
        row.get("producer"),
        row.get("input_digest"),
    )
    .is_err()
    {
        return Ok(Some("input-mismatch"));
    }
    if version == INTERPRETER_VERSION {
        let effects = if row.get::<_, bool>("effects") {
            client
                .query(
                    "SELECT e.request,e.request_digest,e.operation_key,e.step,e.acceptance,
                e.phase,e.output,p.binding_revision FROM flow_effects e
                JOIN flow_runs r USING(run_id) JOIN flow_packages p USING(activation_id)
                WHERE e.run_id=$1",
                    &[&row.get::<_, Uuid>("run_id")],
                )
                .await?
        } else {
            Vec::new()
        };
        if verify_v1(row, plan, &effects).is_err() {
            return Ok(Some("stored-work-mismatch"));
        }
    } else if let Err(error) = verify_v2(client, row, plan).await {
        if error == Error::Unavailable {
            return Err(error);
        }
        return Ok(Some("stored-work-mismatch"));
    }
    Ok(None)
}

/// At apply the admission lock is already held. Lock the runs before
/// examining their effects. Page the payloads but retain every reviewed ID.
pub(super) async fn assess(
    tx: &Transaction<'_>,
    plans: Option<&Deployments>,
    lock: bool,
) -> Result<Assessment> {
    let mut review = Assessment::default();
    let mut after: Option<Uuid> = None;
    let suffix = if lock { "FOR UPDATE OF r" } else { "" };
    let sql = format!(
        "{} WHERE {NEEDS_DEPLOYMENT} AND ($1::uuid IS NULL OR r.run_id>$1)
        ORDER BY r.run_id LIMIT 64 {suffix}",
        select()
    );
    loop {
        let page = tx.query(&sql, &[&after]).await?;
        for row in &page {
            let run: Uuid = row.get("run_id");
            review.open.push(run);
            after = Some(run);
            let reason = match problem(tx, row, plans).await? {
                Some(reason) => reason,
                // Restoring prerequisites never silently resumes a run.
                None if row.get::<_, bool>("held") => match row.get::<_, &str>("reason") {
                    "unsupported-history" => "unsupported-history",
                    "input-mismatch" => "input-mismatch",
                    "stored-work-mismatch" => "stored-work-mismatch",
                    "prior-installation-mismatch" => "prior-installation-mismatch",
                    _ => return Err(Error::Incompatible),
                },
                None => continue,
            };
            let can_cancel = can_cancel(row);
            if row.get::<_, bool>("terminal")
                || (reason == "prior-installation-mismatch" && !can_cancel)
            {
                // Refuse to strand settlement, withdrawal or late lookup
                // without the original deployment and its current grants.
                review.incompatible.push(run);
                continue;
            }
            review.blocked.push(BlockedRun {
                run,
                revision: row.get("revision"),
                reason,
                can_cancel,
                identity: digest(&json!([
                    row.get::<_, Uuid>("activation_id"),
                    row.get::<_, i64>("generation"),
                    row.get::<_, &str>("engine_version"),
                    row.get::<_, &str>("interpreter_version"),
                    row.get::<_, &str>("input_digest")
                ]))?,
            });
        }
        if page.len() < 64 {
            break;
        }
    }
    Ok(review)
}

pub(super) async fn apply(
    tx: &Transaction<'_>,
    current: Arc<dyn Plan>,
    approval: Approval<'_>,
    operator: &str,
) -> Result<()> {
    let plans = deployments(tx, current, approval.priors).await?;
    let review = assess(tx, Some(&plans), true).await?;
    if !review.incompatible.is_empty() || review.blocked != approval.blocked {
        return Err(Error::Incompatible);
    }
    for item in review.blocked {
        hold(tx, item.run, item.revision, item.reason, operator).await?;
    }
    Ok(())
}

pub(crate) async fn hold(
    tx: &Transaction<'_>,
    run: Uuid,
    revision: i64,
    reason: &str,
    actor: &str,
) -> Result<()> {
    let changed = tx
        .execute(
            &format!(
                "UPDATE flow_runs r SET interrupted=true, state='blocked',
            reason=$3, revision=revision+1,check_expected_at=NULL,wait_revision=NULL
            WHERE run_id=$1 AND revision=$2 AND ended_at IS NULL
              AND NOT ({HELD} AND r.reason=$3)"
            ),
            &[&run, &revision, &reason],
        )
        .await?;
    if changed == 1 {
        tx.execute(
            "INSERT INTO flow_notices(run_id,reason) VALUES ($1,$2)
            ON CONFLICT(run_id) DO UPDATE SET reason=excluded.reason,created_at=clock_timestamp()",
            &[&run, &reason],
        )
        .await?;
        audit(
            tx,
            run,
            "upgrade-blocked",
            actor,
            json!({"reason":reason,"revision":revision}),
        )
        .await?;
    }
    Ok(())
}

/// Never start with missing, unreviewed deployment inputs. A corrupt version
/// discovered after activation fences just that run before the worker opens.
pub(crate) async fn startup(
    tx: &Transaction<'_>,
    active: Uuid,
    current: Arc<dyn Plan>,
    priors: &[Arc<dyn Plan>],
) -> Result<Deployments> {
    if tx
        .query_opt(
            "SELECT 1 FROM flow_packages WHERE activation_id=$1 AND NOT closed FOR SHARE",
            &[&active],
        )
        .await?
        .is_none()
    {
        return Err(Error::Incompatible);
    }
    let mut plans = deployments(tx, current.clone(), priors).await?;
    plans.insert(active, current);
    let sql = format!(
        "SELECT run_id,revision,activation_id,engine_version,interpreter_version,
        ({HELD}) AS held,reason,ended_at IS NOT NULL AS terminal
        FROM flow_runs r WHERE {NEEDS_DEPLOYMENT} ORDER BY run_id FOR UPDATE OF r"
    );
    for row in tx.query(&sql, &[]).await? {
        let held = row.get::<_, bool>("held");
        let Some(plan) = plans.get(&row.get::<_, Uuid>("activation_id")) else {
            if held && row.get::<_, Option<&str>>("reason") == Some("prior-installation-mismatch") {
                continue;
            }
            return Err(Error::Incompatible);
        };
        if !held && engine::recorded(&row) != Some(plan.interpreter_version()) {
            if row.get::<_, bool>("terminal") {
                return Err(Error::Incompatible);
            }
            hold(
                tx,
                row.get("run_id"),
                row.get("revision"),
                "unsupported-history",
                "worker",
            )
            .await?;
        }
    }
    Ok(plans)
}

/// Called under the same run lock as command idempotency and authorization.
/// A superseded worker cannot restore access to its own retired plan.
pub(crate) async fn exit(
    tx: &Transaction<'_>,
    run: Uuid,
    action: Action,
    active: Uuid,
    actor: &str,
    plans: &Deployments,
) -> Result<()> {
    if tx
        .query_opt(
            "SELECT 1 FROM flow_packages WHERE activation_id=$1 AND NOT closed",
            &[&active],
        )
        .await?
        .is_none()
    {
        return Err(Error::Incompatible);
    }
    let row = tx
        .query_one(
            &format!("{} WHERE r.run_id=$1 AND {HELD}", select()),
            &[&run],
        )
        .await?;
    match action {
        Action::Reconcile if problem(tx, &row, Some(plans)).await?.is_none() => {
            if row.get::<_, bool>("started") {
                // Nudge the old execution into the generation fence so a
                // buffered wait cannot keep a retired history alive forever.
                intent(
                    tx,
                    run,
                    &format!("retire:{}", row.get::<_, i64>("generation")),
                )
                .await?;
            }
            tx.execute("DELETE FROM flow_notices WHERE run_id=$1", &[&run])
                .await?;
        }
        Action::Cancel if can_cancel(&row) => {
            // No activity has started and there is no reservation to settle.
            // Keep the fence even if a stale start was already enqueued.
            tx.execute("UPDATE flow_runs SET state='cancelled',reason='upgrade-cancelled',
                outcome='cancelled',stopping='cancel',ended_at=clock_timestamp(),revision=revision+1,
                terminal_receipt=$2,due_at=NULL WHERE run_id=$1",&[&run,&Uuid::new_v4()]).await?;
            tx.execute(
                "UPDATE flow_notices SET reason='cancel',created_at=clock_timestamp() WHERE run_id=$1",
                &[&run],
            ).await?;
            audit(
                tx,
                run,
                "cancelled",
                actor,
                json!({"reason":"upgrade-cancelled"}),
            )
            .await?;
        }
        _ => return Err(Error::Incompatible),
    }
    Ok(())
}
