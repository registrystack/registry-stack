// SPDX-License-Identifier: Apache-2.0
//! The v2 business projection uses the same opaque Duroxide activity and
//! receipt boundary as v1. A dispatch lease belongs to one effect alone.
use super::*;
pub(crate) mod proposal;
pub(crate) mod returns;
use registry_flow_core::{Execution, Intent, Stimulus};
use std::collections::BTreeSet;

/// The owner confirmed that it saved nothing under this key and never will.
fn prevented(evidence: &Value, operation_key: &str) -> bool {
    evidence["prevented"] == true && evidence["key"] == operation_key
}

/// The owner had taken the request, and it ended there without a result.
fn ended(evidence: &Value, operation_key: &str) -> bool {
    evidence["ended"] == true && evidence["key"] == operation_key
}

#[test]
fn prevention_is_for_the_attempted_key_only() {
    let proof = json!({"prevented":true, "key":"first"});
    assert!(prevented(&proof, "first"));
    assert!(!prevented(&proof, "second"));
    assert!(!prevented(&json!({"prevented":true}), "first"));
    assert!(!prevented(
        &json!({"key":"first","prevented":false}),
        "first"
    ));
}

#[test]
fn a_repeated_call_alone_does_not_change_the_receipt_rules() {
    let repeat = json!({"kind":"pass","site":"visit","pass":2});
    let call = json!({"kind":"call","site":"visit","target":"inspection","digest":"fixture"});
    let merge = json!({"kind":"pass","site":"again","pass":1});
    assert!(!in_round(&json!([repeat, call])));
    assert!(in_round(&json!([merge, repeat, call])));
    assert!(in_round(&json!([merge, call])));
}

fn timestamp(ms: i64) -> Result<DateTime<Utc>> {
    DateTime::from_timestamp_millis(ms).ok_or(Error::Invalid)
}

pub(crate) async fn admit(
    tx: &Transaction<'_>,
    run: Uuid,
    plan: &registry_flow_core::Plan,
    trigger: &str,
    input: &Value,
) -> Result<()> {
    let row = tx
        .query_one(
            "SELECT admitted_at,producer FROM flow_runs WHERE run_id=$1",
            &[&run],
        )
        .await?;
    let admitted: DateTime<Utc> = row.get("admitted_at");
    returns::admit(
        tx,
        run,
        plan,
        trigger,
        row.get::<_, Option<Value>>("producer").as_ref(),
    )
    .await?;
    let state = plan
        .begin(
            &run.to_string(),
            trigger,
            input,
            admitted.timestamp_millis(),
        )
        .map_err(crate::installed::invalid_projection)?;
    let value = serde_json::to_value(&state)?;
    tx.execute(
        "INSERT INTO flow_execution (run_id,state,state_digest,deadline) VALUES ($1,$2,$3,$4)",
        &[&run, &value, &digest(&value)?, &timestamp(state.deadline)?],
    )
    .await?;
    Ok(())
}

async fn load(tx: &Transaction<'_>, run: Uuid) -> Result<Execution> {
    let stored = tx
        .query_one("SELECT * FROM flow_execution WHERE run_id=$1", &[&run])
        .await?;
    let value: Value = stored.get("state");
    if digest(&value)? != stored.get::<_, String>("state_digest") {
        return Err(Error::Conflict);
    }
    let state: Execution = serde_json::from_value(value)?;
    if state.run != run.to_string()
        || state.deadline
            != stored
                .get::<_, DateTime<Utc>>("deadline")
                .timestamp_millis()
    {
        return Err(Error::Conflict);
    }
    Ok(state)
}

async fn save(tx: &Transaction<'_>, run: Uuid, state: &Execution) -> Result<()> {
    let value = serde_json::to_value(state)?;
    let hash = digest(&value)?;
    if tx
        .execute(
            "UPDATE flow_execution SET state=$2,state_digest=$3 WHERE run_id=$1",
            &[&run, &value, &hash],
        )
        .await?
        != 1
    {
        return Err(Error::Conflict);
    }
    Ok(())
}

pub(crate) fn checked_request(row: &Row, run: Uuid) -> Result<Invocation> {
    let value: Value = row.get("request");
    let request: Invocation = serde_json::from_value(value.clone())?;
    if request.run != run
        || request.step != row.get::<_, String>("step")
        || request.operation_key != row.get::<_, String>("operation_key")
        || digest(&value)? != row.get::<_, String>("request_digest")
    {
        return Err(Error::Conflict);
    }
    Ok(request)
}

/// Freeze only the committed producers selected by this checked occurrence.
/// Later completions cannot change the request on lookup or retry.
async fn freeze(
    tx: &Transaction<'_>,
    row: &Row,
    plan: &dyn Plan,
    state: &Execution,
    intent: &Intent,
) -> Result<()> {
    let run: Uuid = row.get("run_id");
    let compiled = plan.execution().ok_or(Error::Incompatible)?;
    let package = plan.package();
    let binding = package
        .bindings
        .get(&intent.call.operation)
        .ok_or(Error::Incompatible)?;
    let key = intent
        .occurrence
        .key()
        .map_err(crate::installed::invalid_projection)?;
    let step = &compiled.processes[&intent.process].steps[&intent.call.step];
    let op = compiled.operation(step).ok_or(Error::Invalid)?;
    let call = compiled
        .invocation(&intent.process, &intent.call)
        .map_err(crate::installed::invalid_projection)?;
    let operation_key = intent
        .occurrence
        .effect(
            &package.institution,
            &package.project,
            &intent.call.operation,
            &binding.destination,
            "business",
        )
        .map_err(crate::installed::invalid_projection)?;
    let mut proofs = json!({});
    for producer in &intent.producers {
        let effect = tx
            .query_one(
                "SELECT * FROM flow_effects WHERE run_id=$1 AND step=$2 AND phase='confirmed'",
                &[&run, producer],
            )
            .await?;
        let original = checked_request(&effect, run)?;
        proofs[producer] = json!({"operation":original.operation,"operationKey":original.operation_key,"bindingRevision":original.binding_revision,
            "procedure":original.protected["procedure"],"occurrence":original.protected["occurrence"],
            "workId":original.protected["workId"],"round":original.protected["round"],
            "output":effect.get::<_,Value>("output"),"acceptance":effect.get::<_,Option<Value>>("acceptance"),
            "evidence":effect.get::<_,Value>("evidence")});
        for name in ["requesterReference", "returnReview"] {
            if let Some(value) = original.protected.get(name) {
                proofs[producer][name] = value.clone();
            }
        }
    }
    let input: Value = row.get("input");
    let mut protected = json!({"steps":proofs,"roles":intent.roles,"occurrence":intent.occurrence,
        "process":row.get::<_,String>("trigger_id"),"procedure":intent.process,"step":step.id});
    if let Some(producer) =
        admission::restore(&input, row.get("producer"), row.get("input_digest"))?
    {
        producer.protect(&input, &mut protected, plan.uses_legacy_document_start())?;
    }
    if let Some(initiator) = &intent.call.initiator {
        protected["initiator"] = json!(initiator);
    }
    if op.activity.human() {
        protected["workId"] = json!(Uuid::new_v4());
        protected["round"] = json!(1);
        if returns::selected(op) {
            returns::prepare(tx, run, &key, op, &operation_key, &mut protected).await?;
        }
    }
    if let Some(field) = &op.exclusive_key {
        let alias = step.reference.split_once('.').ok_or(Error::Invalid)?.0;
        protected["business"] = json!({"provider":compiled.contracts[alias].provider,
            "action":op.settings.get("action").ok_or(Error::Invalid)?,
            "key":digest(intent.call.values.get(field).ok_or(Error::Invalid)?)?});
    }
    let request = Invocation {
        run,
        step: key.clone(),
        operation: intent.call.operation.clone(),
        operation_key,
        destination: binding.destination.clone(),
        audience: binding.audience.clone(),
        service_role: binding.role.clone(),
        binding_revision: package.binding_revision()?,
        call,
        protected,
        deadline_seconds: intent
            .call
            .deadline_seconds
            .map(i64::try_from)
            .transpose()
            .map_err(|_deadline_overflow| Error::Invalid)?,
    };
    if op.exclusive_key.is_some() {
        let local = state
            .scope_input(&compiled.processes[&intent.process], &intent.occurrence)
            .map_err(crate::installed::invalid_projection)?;
        if !reserve_business(
            tx,
            plan,
            &intent.process,
            &local,
            &request,
            Some(&intent.occurrence),
        )
        .await?
        {
            return Err(Error::Conflict);
        }
    }
    let request_value = serde_json::to_value(&request)?;
    let kind = serde_json::to_value(binding.kind)?;
    let (window, _) = polling(
        op.wait.as_ref(),
        binding.recovery_seconds,
        binding.retry_delay_seconds,
    );
    // The last read of a wait starts at its deadline. An unreachable register
    // can still answer it within the ordinary window.
    let window = match (&op.wait, request.deadline_seconds) {
        (Some(_), Some(deadline)) => window.checked_add(deadline).ok_or(Error::Invalid)?,
        _ => window,
    };
    // A wait has the time that its author set. Every other call has the time
    // of the whole run until something of it may have left.
    let limit = match op.wait {
        Some(_) => None,
        None => Some(timestamp(state.deadline)?),
    };
    tx.execute("INSERT INTO flow_effects
        (run_id,step,occurrence_id,operation_key,request_digest,request,kind,phase,attempts,recovery_until,next_check)
        VALUES ($1,$2,$2,$3,$4,$5,$6,'unsent',0,
            coalesce($8::timestamptz,clock_timestamp()+$7::bigint*interval '1 second'),clock_timestamp())",
        &[&run,&key,&request.operation_key,&digest(&request_value)?,&request_value,&kind.as_str().ok_or(Error::Invalid)?,
            &window,&limit]).await?;
    audit(
        tx,
        run,
        "occurrence-reserved",
        "worker",
        json!({"key":key,"operation":request.operation,
        "causes":intent.producers.len(),"roles":intent.roles.keys().collect::<Vec<_>>()}),
    )
    .await
}

/// Give the business key of a step back. It protects against a second write, so
/// it stays used while its own request was written or may have been.
async fn free_business_key(tx: &Transaction<'_>, run: Uuid, step: &str) -> Result<()> {
    tx.execute(
        "DELETE FROM flow_business_identities WHERE run_id=$1 AND step=$2",
        &[&run, &step],
    )
    .await?;
    Ok(())
}

/// Close what has left nothing behind at its owner: a call that was never
/// sent, or a read. A stopped run names no calls and means all of them.
pub(crate) async fn suppress(
    tx: &Transaction<'_>,
    run: Uuid,
    only: Option<&[String]>,
) -> Result<usize> {
    if only.is_none() {
        // The run lock now fences every future reservation. Adjacent steps
        // claimed ahead of dispatch have no effect row and could never have
        // acquired a sender lease. An owner lookup miss cannot free a claim.
        tx.execute(
            "DELETE FROM flow_business_identities b WHERE run_id=$1
               AND NOT EXISTS (SELECT 1 FROM flow_effects e WHERE e.run_id=b.run_id AND e.step=b.step)",
            &[&run],
        )
        .await?;
    }
    let effects = tx
        .query(
            "UPDATE flow_effects SET phase='closed',
        disposition=CASE WHEN first_handed_at IS NULL THEN 'suppressed' ELSE 'abandoned' END,
        settled_revision=(SELECT revision+1 FROM flow_runs WHERE run_id=$1),
        evidence=jsonb_build_object('possibleDisclosure',first_handed_at IS NOT NULL),
        next_check=NULL,lease_epoch=lease_epoch+1,leased_until=NULL,reason=NULL
        WHERE run_id=$1 AND disposition IS NULL AND (first_handed_at IS NULL OR kind='read')
        AND ($2::text[] IS NULL OR step=ANY($2))
        RETURNING step,disposition",
            &[&run, &only],
        )
        .await?;
    let closed = effects.len();
    for row in effects {
        let key: &str = row.get(0);
        let disposition: &str = row.get(1);
        if disposition == "suppressed" {
            free_business_key(tx, run, key).await?;
        }
        audit(
            tx,
            run,
            disposition,
            "worker",
            json!({"key":key,"possibleDisclosure":disposition=="abandoned"}),
        )
        .await?;
    }
    Ok(closed)
}

/// The owner is asked to end this work, for the whole run or for this key.
fn closing(state: &Execution, key: &str) -> bool {
    state.stopping || state.leaving(key).is_some()
}

/// A repeat decorates the call at the same site. A merge has its own site.
fn in_round(path: &Value) -> bool {
    path.as_array().is_some_and(|scope| {
        scope.iter().enumerate().any(|(i, frame)| {
            frame["kind"] == "pass"
                && !scope
                    .get(i + 1)
                    .is_some_and(|next| next["kind"] == "call" && next["site"] == frame["site"])
        })
    })
}

/// This read is repeated while another step waits.
fn repeats(request: &Invocation) -> bool {
    request.protected["occurrence"]["scope"]
        .as_array()
        .and_then(|scope| scope.last())
        .is_some_and(|frame| frame["kind"] == "recheck")
}

/// Keep a repeated read for its next look. An answer keeps the pace that the
/// author set, however long the step waits. A look without a clear answer slows
/// down with the absence and keeps its reason for the status. It neither holds
/// the run nor counts as an attempt.
async fn look_again(
    tx: &Transaction<'_>,
    effect: &Row,
    reason: Option<&str>,
    usual_seconds: i64,
    now: DateTime<Utc>,
    until: DateTime<Utc>,
) -> Result<()> {
    let run: Uuid = effect.get("run_id");
    let key: &str = effect.get("step");
    let (mark, wait) = match reason {
        Some(reason) => {
            let (mark, wait) = repeat(effect, reason, now, usual_seconds);
            (Some(mark), wait)
        }
        None => (
            None,
            pause(
                chrono::Duration::zero(),
                usual_seconds,
                Uuid::new_v4().as_u64_pair().1,
            ),
        ),
    };
    tx.execute(
        "UPDATE flow_effects SET phase='unsent',attempts=0,reason=$3,leased_until=NULL,
        next_check=$4,recovery_until=$5 WHERE run_id=$1 AND step=$2",
        &[
            &run,
            &key,
            &mark,
            &next_check(now, wait, until, None),
            &until,
        ],
    )
    .await?;
    // One entry for each absence, however long it lasts.
    if mark.is_some() && effect.get::<_, Option<&str>>("reason") != mark.as_deref() {
        audit(
            tx,
            run,
            "owner-check-repeated",
            "worker",
            json!({"key":key,"reason":reason}),
        )
        .await?;
    }
    Ok(())
}

fn lease_time(binding: &Binding) -> Result<chrono::Duration> {
    Ok(
        chrono::Duration::from_std(binding.policy()?.attempt_timeout)
            .map_err(|_attempt_timeout_overflow| Error::Invalid)?
            * 4,
    )
}

fn polling(
    wait: Option<&registry_flow_core::proposal::Wait>,
    window: i64,
    retry: i64,
) -> (i64, i64) {
    match wait {
        Some(w) => (
            window.min(i64::from(w.maximum_wait_seconds.get())),
            i64::from(w.reconciliation_interval_seconds.get()),
        ),
        None => (window, retry),
    }
}

/// The next check of an operation. It never passes a time that the owner set
/// or the end of the time that the operation has.
fn next_check(
    now: DateTime<Utc>,
    wait: chrono::Duration,
    cutoff: DateTime<Utc>,
    acceptance: Option<&Acceptance>,
) -> DateTime<Utc> {
    let next = (now + wait).min(cutoff);
    acceptance
        .and_then(|a| a.due_at)
        .filter(|due| *due > now)
        .map_or(next, |due| next.min(due))
}

const DAY_SECONDS: i64 = 86_400;

/// How long Flow asks an owner about a request that may have arrived: while
/// the owner keeps the key, and at least one day.
fn asks_until(first_sent: DateTime<Utc>, receipt_seconds: i64) -> DateTime<Utc> {
    first_sent + chrono::Duration::seconds(receipt_seconds.max(DAY_SECONDS))
}

/// Whether the time to close a stopped request is over. The office of a review
/// or an answer closes it for as long as the task is open, so once Flow has the
/// receipt it goes on asking. A person can end the step in the meantime.
fn closing_over(
    first_sent: Option<DateTime<Utc>>,
    binding: &Binding,
    acceptance: Option<&Acceptance>,
    now: DateTime<Utc>,
) -> bool {
    !(human(binding.kind) && acceptance.is_some())
        && first_sent.is_some_and(|first| now >= asks_until(first, binding.receipt_seconds))
}

/// After the send window ends, Flow may still ask for the original receipt, or
/// for the answer that follows it, such as the delivery report of a message.
/// The owner's retention time and the run's deadline bound those lookups. The
/// answer of a person has no such limit but the run's deadline.
/// A new send after the window needs a person's decision.
fn looks_until(
    effect: &Row,
    op: &registry_flow_core::Operation,
    binding: &Binding,
    deadline: i64,
) -> Result<Option<DateTime<Utc>>> {
    if effect.get::<_, &str>("kind") == "read"
        || effect.get::<_, &str>("phase") == "unsent"
        || human(binding.kind) && effect.get::<_, Option<Value>>("acceptance").is_some()
        || op.recovery.settlement == Some(registry_flow_core::Settlement::Manual)
    {
        return Ok(None);
    }
    let end = timestamp(deadline)?;
    Ok(effect
        .get::<_, Option<DateTime<Utc>>>("first_handed_at")
        .map(|first| {
            if op.recovery.left_out {
                asks_until(first, binding.receipt_seconds)
            } else {
                first + chrono::Duration::seconds(binding.receipt_seconds)
            }
            .min(end)
        }))
}

/// The time until the next question in a long wait: a twentieth of the wait so
/// far, at least two minutes and at most one hour, and up to one minute more to
/// keep the runs apart. A longer reviewed delay stays.
fn long_pause(waited: chrono::Duration, usual_seconds: i64, random: u64) -> chrono::Duration {
    let base = (waited.num_milliseconds() / 20)
        .clamp(120_000, 3_600_000)
        .max(usual_seconds * 1000);
    chrono::Duration::milliseconds(base + (random % 60_001) as i64)
}

#[test]
fn a_long_wait_asks_less_and_less_often() {
    let waited = |seconds, usual, random| {
        long_pause(chrono::Duration::seconds(seconds), usual, random).num_seconds()
    };
    assert_eq!(waited(0, 5, 0), 120);
    assert_eq!(waited(3_600, 120, 0), 180);
    assert_eq!(waited(18_000, 120, 0), 900);
    assert_eq!(waited(7 * 86_400, 120, 0), 3_600);
    assert_eq!(waited(7 * 86_400, 120, 60_000), 3_660);
    // A reviewed delay is never shortened.
    assert_eq!(waited(3_600, 7_200, 0), 7_200);
    // A whole day needs few questions.
    let (mut at, mut asked) = (3_600, 0);
    while at < DAY_SECONDS {
        at += waited(at, 120, 0);
        asked += 1;
    }
    assert!(asked < 80, "{asked} questions");
}

/// The time until an owner that gave no answer is asked again: as long as it
/// has been away, at least the usual delay and at most five minutes. The random
/// part keeps the runs that wait for the same owner apart.
fn pause(away: chrono::Duration, usual_seconds: i64, random: u64) -> chrono::Duration {
    let usual = usual_seconds * 1000;
    let base = away.num_milliseconds().clamp(usual, usual.max(240_000));
    chrono::Duration::milliseconds(base + (random % (base as u64 / 4 + 1)) as i64)
}

#[test]
fn the_pause_grows_with_the_absence_and_spreads_the_runs() {
    let away = |seconds, usual, random| {
        pause(chrono::Duration::seconds(seconds), usual, random).num_milliseconds()
    };
    assert_eq!(away(0, 5, 0), 5_000);
    assert_eq!(away(3, 5, 0), 5_000);
    assert_eq!(away(60, 5, 0), 60_000);
    assert_eq!(away(86_400, 5, 0), 240_000);
    // A reviewed delay is never shortened.
    assert_eq!(away(86_400, 3_600, 0), 3_600_000);
    // The random part covers a whole minute and never passes five minutes.
    assert_eq!(away(86_400, 5, 60_000), 300_000);
    assert_eq!(away(86_400, 5, 60_001), 240_000);
}

#[test]
fn a_repeated_check_never_passes_a_due_time() {
    let now = Utc::now();
    let wait = chrono::Duration::seconds(30);
    let after = |seconds| now + chrono::Duration::seconds(seconds);
    let accepted = |due| Acceptance {
        binding: json!({}),
        created_at: now,
        due_at: Some(due),
        available_until: after(90),
    };
    assert_eq!(next_check(now, wait, after(90), None), after(30));
    assert_eq!(next_check(now, wait, after(20), None), after(20));
    let due = accepted(after(10));
    assert_eq!(next_check(now, wait, after(90), Some(&due)), after(10));
    // A time that has passed no longer schedules anything.
    let passed = accepted(after(-10));
    assert_eq!(next_check(now, wait, after(90), Some(&passed)), after(30));
}

#[test]
fn proposal_polling_uses_its_elapsed_budget_not_the_dispatch_retry() {
    let wait = serde_json::from_value(json!({"applicationMode":"manual", "until":"settlement",
        "maximumProposalWaitSeconds":90,"reconciliationIntervalSeconds":15}))
    .unwrap();
    assert_eq!(polling(None, 300, 1), (300, 1));
    assert_eq!(polling(Some(&wait), 300, 1), (90, 15));
    assert_eq!(polling(Some(&wait), 75, 1), (75, 15));
}

// A verified Notifications report includes the original queued receipt as
// well as the sender's timestamps. Recover that acceptance only from the
// adapter's authenticated report for the very same prepared invocation.
fn reported_acceptance(evidence: &Value, output: &Value) -> Option<Acceptance> {
    let trace = evidence.get("trace")?;
    let report = evidence.get("receipt")?;
    let queued = report.get("receipt")?;
    let message = queued["receipt"]["id"].as_str()?;
    let status = match report["status"].as_str()? {
        "expired" => "delivery-expired",
        s @ ("delivered" | "failed" | "cancelled") => s,
        _ => return None,
    };
    if output["message"] != message || output["status"] != status {
        return None;
    }
    Some(Acceptance {
        binding: json!({"trace":trace,"receipt":queued}),
        created_at: serde_json::from_value(report["acceptedAt"].clone()).ok()?,
        due_at: None,
        available_until: serde_json::from_value(report["expiresAt"].clone()).ok()?,
    })
}

async fn historical_acceptance(
    tx: &Transaction<'_>,
    a: &Attempt,
    observation: &Observation,
    now: DateTime<Utc>,
    stopping: bool,
) -> Result<Option<Acceptance>> {
    if !(a.mode == Mode::Lookup || stopping && a.mode == Mode::Close)
        || a.binding.kind != Kind::Notification
        || a.request.call["evidence"] != "delivered"
        || a.acceptance.is_some()
    {
        return Ok(None);
    }
    let value = match observation {
        Observation::Accepted(receipt) => receipt.clone(),
        Observation::Confirmed {
            output,
            evidence,
            completed_at: None,
        } => {
            let Some(receipt) = reported_acceptance(evidence, output) else {
                return Ok(None);
            };
            receipt
        }
        Observation::DeliveredAccessInactive { evidence } => {
            let message = &evidence["receipt"]["receipt"]["receipt"]["id"];
            let output = json!({"status":"delivered","message":message});
            let Some(receipt) = reported_acceptance(evidence, &output) else {
                return Ok(None);
            };
            receipt
        }
        _ => return Ok(None),
    };
    let trace = &value.binding["trace"];
    let queued = &value.binding["receipt"];
    if value.available_until <= value.created_at
        || !a.accepts(&value, now)
        || a.request.protected.get("prepared") != Some(trace)
        || trace["key"] != a.request.operation_key
        || trace["operation"] != a.request.operation
        || trace["step"] != a.request.protected["step"]
        || queued["receipt"]["status"] != "queued"
        || queued["receipt"]["id"].as_str().is_none_or(str::is_empty)
        || queued["binding"].as_str().is_none_or(str::is_empty)
    {
        return Ok(None);
    }
    // Every mismatch must predate the fix and follow this send deadline.
    // A later acceptance cannot explain an intervening contradictory proof.
    let expired: bool = tx
        .query_one(
            "SELECT coalesce(bool_and(recorded_at>=$3 AND NOT (detail ? 'checkedSendDeadline')),false)
             FROM flow_audit_intents WHERE run_id=$1 AND action='held' AND detail->>'key'=$2
             AND detail->>'reason'='acceptance-mismatch'",
            &[&a.request.run, &a.request.step, &value.available_until],
        )
        .await?
        .get(0);
    Ok(expired.then_some(value))
}

/// Whether this proof is of a message that arrived after its access had ended.
fn access_ended(proof: &Value) -> bool {
    proof["condition"] == INACTIVE_DELIVERY
}

/// Whether both proofs carry one report of a delivery. The access can end
/// between two checks of it, so one of them can say so and the other not.
fn same_delivery(stored: &Value, evidence: &Value) -> bool {
    let known = if access_ended(stored) {
        &stored["receipt"]["receipt"]
    } else {
        &stored["receipt"]
    };
    !known.is_null() && *known == evidence["receipt"]
}

#[test]
fn an_access_that_ended_does_not_contradict_the_delivery() {
    let with = json!({"trace":1,"receipt":{"status":"delivered"}});
    let without = json!({"trace":1,"receipt":{"status":"delivered"},"grant":"one"});
    let kept = inactive_receipt(without.clone()).unwrap();
    assert!(same_delivery(&with, &without));
    assert!(same_delivery(&kept, &with));
    assert!(same_delivery(&kept, &without));
    let other = json!({"trace":1,"receipt":{"status":"failed"}});
    assert!(!same_delivery(&kept, &other));
    // A key that its owner closed carries no report.
    assert!(!same_delivery(&json!({"prevented":true}), &without));
    assert!(!same_delivery(&json!({"prevented":true}), &json!({})));
}

/// Prefer a specific reason over uncertainty from an earlier attempt.
/// An access that ended refuses reconciliation, so it still comes last.
fn shown<'a>(holds: impl Iterator<Item = &'a str>) -> Option<&'a str> {
    holds.min_by_key(|reason| match *reason {
        INACTIVE_DELIVERY => 2,
        "unknown" => 1,
        _ => 0,
    })
}

#[test]
fn a_hold_that_a_reconcile_resolves_is_shown_first() {
    assert_eq!(shown([].into_iter()), None);
    assert_eq!(shown(["a", "b"].into_iter()), Some("a"));
    assert_eq!(shown([INACTIVE_DELIVERY, "b"].into_iter()), Some("b"));
    assert_eq!(
        shown(["unknown", UNTRUSTED_KEY].into_iter()),
        Some(UNTRUSTED_KEY)
    );
    assert_eq!(
        shown([INACTIVE_DELIVERY, "unknown"].into_iter()),
        Some("unknown")
    );
    let ended = [INACTIVE_DELIVERY, INACTIVE_DELIVERY];
    assert_eq!(shown(ended.into_iter()), Some(INACTIVE_DELIVERY));
}

/// What an authorized recheck decides anew: the access, or a first request
/// that its owner refused and that nobody has.
fn access_hold(reason: &str) -> bool {
    reason == "authority-denied"
        || reason == RECIPIENT_SIGN_IN_CHANGED
        || reason == OTHER_ACCOUNT
        || refused(reason)
        || absence(reason)
}

/// The owner refused the first request, so nobody has it.
fn refused(reason: &str) -> bool {
    matches!(
        reason,
        "not-sent" | RECIPIENT_ISSUER_UNKNOWN | RECIPIENT_SIGN_IN_MISSING
    )
}

const RECIPIENT_ISSUER_UNKNOWN: &str = "recipient-issuer-unknown";

/// A step that stopped before its first request left. Its cause may be gone, and
/// the next try passes every check again.
fn unsent_hold(reason: &str) -> bool {
    matches!(
        reason,
        "invalid-evidence"
            | "binding-invalid"
            | "condition-refused"
            | "duplicate-business-key"
            | RETURN_UNPROVEN
    )
}

/// The office did not prove that it returned the filing for a correction. It
/// can be asked again until the time for the correction is over.
pub(crate) const RETURN_UNPROVEN: &str = "return-proof-unavailable";

/// The owner answered, and Flow could not accept the answer. A person can have
/// the owner asked again, but no send ever follows from such an answer.
fn evidence_hold(reason: &str) -> bool {
    matches!(
        reason,
        "invalid-evidence" | "binding-invalid" | "evidence-mismatch" | "acceptance-mismatch"
    ) || refusal(reason).is_some()
}

/// Every reason that can hold a step. A test walks a step of each kind through
/// all of them to the end of its run.
pub(crate) const HOLDS: [&str; 25] = [
    "acceptance-mismatch",
    OTHER_ACCOUNT,
    "attempt-budget",
    "audit-unavailable",
    "authority-denied",
    "binding-invalid",
    "condition-refused",
    INACTIVE_DELIVERY,
    "duplicate-business-key",
    "evidence-conflict",
    "evidence-mismatch",
    "invalid-evidence",
    "not-sent",
    UNFIT,
    OWNER_REFUSED,
    "owner-unavailable",
    RECIPIENT_ISSUER_UNKNOWN,
    RECIPIENT_SIGN_IN_MISSING,
    RECIPIENT_SIGN_IN_CHANGED,
    RECORD_CHANGED,
    "recovery-expired",
    RETURN_UNPROVEN,
    "token-unavailable",
    "unknown",
    UNTRUSTED_KEY,
];

/// The record of a register action has a later revision than the one that the
/// step was decided on. That never goes back, so no later try can fit.
pub(crate) const RECORD_CHANGED: &str = "record-changed";

/// An answer signed with a key that the operator has not activated.
const UNTRUSTED_KEY: &str = "untrusted-key";

/// A block of the whole run whose saved state does not fit together.
pub(crate) fn damage(reason: &str) -> bool {
    matches!(
        reason,
        "execution-mismatch"
            | "input-mismatch"
            | "request-mismatch"
            | "binding-invalid"
            | "unverified-result"
    )
}

/// The saved state of the run does not fit together. A stop still ends it, as
/// soon as nothing of it is open at an owner.
async fn damaged(
    tx: deadpool_postgres::Transaction<'_>,
    ticket: Ticket,
    row: &Row,
    reason: &str,
) -> Result<Turn> {
    if row.get::<_, Option<&str>>("stopping").is_some() {
        if let Some(receipt) = super::finish_damaged(&tx, ticket.run).await? {
            return commit(tx, ticket, Turn::Done(receipt)).await;
        }
    }
    block(tx, ticket, reason).await
}

/// Whether the key of a request can be closed, at its owner or in Flow.
pub(crate) fn closes(op: &registry_flow_core::Operation) -> bool {
    op.recovery.settlement == Some(registry_flow_core::Settlement::ByKey)
        || op.activity == registry_flow_core::Activity::RenderDocument
}

/// A held step, as far as it decides what a person can do about it. The status
/// and the command follow the same rule.
pub(crate) struct Held<'a> {
    pub operation: &'a registry_flow_core::Operation,
    pub read: bool,
    /// A request may have left.
    pub handed: bool,
    /// Every approved try is used up.
    pub spent: bool,
    pub stopping: bool,
    /// The deadline of the run has passed.
    pub overdue: bool,
    /// The time for a correction still runs, or the step corrects nothing.
    pub correctable: bool,
}

impl Held<'_> {
    /// Whether the owner can neither be asked nor close the key.
    fn manual(&self) -> bool {
        self.operation.recovery.settlement == Some(registry_flow_core::Settlement::Manual)
            || self.stopping && !closes(self.operation)
    }

    /// Whether a reconcile has the step done or its owner asked.
    pub(crate) fn rechecks(&self, reason: &str) -> bool {
        if matches!(reason, "evidence-conflict" | INACTIVE_DELIVERY)
            || reason == RETURN_UNPROVEN && !self.correctable
        {
            return false;
        }
        let plain = plain_read(self.operation);
        if self.stopping {
            return self.handed && !self.read && closes(self.operation);
        }
        if self.handed && !plain {
            return !self.manual()
                && (access_hold(reason) || evidence_hold(reason) || unanswered(reason));
        }
        // Whatever leaves now needs time, and a first request also a try.
        !self.overdue
            && (self.handed || !self.spent)
            && (access_hold(reason)
                || plain && reason == UNTRUSTED_KEY
                || if self.handed {
                    evidence_hold(reason) || unanswered(reason)
                } else {
                    unsent_hold(reason) || reason == "recovery-expired"
                })
    }

    /// What a person does about the step.
    pub(crate) fn way_out(&self, reason: &str) -> OccurrenceAction {
        if matches!(reason, "evidence-conflict" | SETTLING)
            || self.handed && self.manual() && !self.read
        {
            OccurrenceAction::CloseUnverified
        } else if self.rechecks(reason) {
            OccurrenceAction::Reconcile
        } else {
            OccurrenceAction::Cancel
        }
    }
}

/// Nobody knows yet what became of a request that may have left.
fn unanswered(reason: &str) -> bool {
    matches!(
        reason,
        "unknown" | "recovery-expired" | "attempt-budget" | "condition-refused"
    )
}

/// The owner said clearly that it does not do this. Its public code, if it gave
/// one, follows the reason.
pub(crate) const OWNER_REFUSED: &str = "owner-refused";

pub(crate) fn refusal(reason: &str) -> Option<&str> {
    let code = reason.strip_prefix(OWNER_REFUSED)?;
    code.strip_prefix(':').or(code.is_empty().then_some(""))
}

// None of these reasons follows from an answer. Nothing was sent, and the check
// may be repeated without an operator while the operation has time left.
fn absence(reason: &str) -> bool {
    matches!(
        reason,
        "owner-unavailable" | "token-unavailable" | "audit-unavailable" | UNFIT
    )
}

/// The owner answers, and its check was never right in this process. Its own
/// change or a new installation repairs that, so the check is repeated.
pub(super) const UNFIT: &str = "owner-incompatible";

// A repeated check is scheduled, so its reason holds nothing. The effect
// keeps it for the status with the second in which the absence began, apart
// from the reasons that fence the run. The limit of a busy owner stands last.
const REPEATING: &str = "repeating:";

/// Flow signs in at the owner with another account than the one that the
/// request was prepared under. The check is repeated until that account is back.
const OTHER_ACCOUNT: &str = "account-changed";

// After a stop the owner is asked to close each open key. The mark says that
// this happened. A pause keeps its reason and start behind it, as above. A
// bare mark without a next check waits for a person, and the execution keeps
// the reason.
const SETTLING: &str = "settling";

fn settling(effect: &Row) -> bool {
    effect
        .get::<_, Option<&str>>("reason")
        .is_some_and(|r| r.starts_with(SETTLING))
}

fn repeating(effect: &Row) -> Option<(&str, DateTime<Utc>)> {
    let mark = effect.get::<_, Option<&str>>("reason")?;
    let (reason, since) = mark
        .strip_prefix(REPEATING)
        .or_else(|| mark.strip_prefix(SETTLING)?.strip_prefix(':'))?
        .split_once(':')?;
    let since = since.split_once(':').map_or(since, |(since, _limit)| since);
    Some((reason, DateTime::from_timestamp(since.parse().ok()?, 0)?))
}

/// The mark of a repeated check, and the time until the next one.
fn repeat(
    effect: &Row,
    reason: &str,
    now: DateTime<Utc>,
    usual: i64,
) -> (String, chrono::Duration) {
    let since = repeating(effect)
        .filter(|(earlier, _)| *earlier == reason)
        .map_or(now, |(_, since)| since);
    (
        format!("{REPEATING}{reason}:{}", since.timestamp()),
        pause(now - since, usual, Uuid::new_v4().as_u64_pair().1),
    )
}

/// The mark of a close that got no answer yet, and the pause until the next
/// one. The pauses grow further after the first hour.
fn settle_later(
    effect: &Row,
    reason: &str,
    now: DateTime<Utc>,
    usual: i64,
) -> (String, chrono::Duration) {
    let since = repeating(effect)
        .filter(|_| settling(effect))
        .map_or(now, |(_, since)| since);
    let random = Uuid::new_v4().as_u64_pair().1;
    (
        format!("{SETTLING}:{reason}:{}", since.timestamp()),
        if now - since < chrono::Duration::hours(1) {
            pause(now - since, usual, random)
        } else {
            long_pause(now - since, usual, random)
        },
    )
}

fn awaits(reason: &str) -> bool {
    reason.starts_with(SETTLING) || reason.starts_with(REPEATING)
}

/// Whether a stopped effect keeps the time of its next check. Every other
/// reason to wait ends with the stop, and the owner is asked at once.
fn settles(effect: &Row) -> bool {
    settling(effect) || awaits_account(effect)
}

fn awaits_account(effect: &Row) -> bool {
    repeating(effect).is_some_and(|(reason, _)| reason == OTHER_ACCOUNT)
}

/// The time that an owner is not asked is not taken from the recovery time of
/// an earlier request, as long as the owner keeps its answer.
fn postponed(
    effect: &Row,
    attempt: &Attempt,
    delay: chrono::Duration,
    now: DateTime<Utc>,
    end: DateTime<Utc>,
) -> DateTime<Utc> {
    let cutoff = attempt.recovery_until;
    let kept = effect
        .get::<_, Option<DateTime<Utc>>>("first_handed_at")
        .unwrap_or(now)
        + chrono::Duration::seconds(attempt.binding.receipt_seconds);
    (cutoff + delay).min(kept).min(end).max(cutoff)
}

/// Stagger runs waiting for a worker place. The first wait takes one
/// second. At the cap keep spreading the checks over the last six seconds.
fn busy_wait(retries: i16, random: u64) -> chrono::Duration {
    let base = (1_000_u64 << retries.min(5)).min(24_000);
    let jitter = if retries == 0 {
        0
    } else {
        random % (base / 4 + 1)
    };
    chrono::Duration::milliseconds((base + jitter) as i64)
}

#[test]
fn busy_wait_grows_with_jitter_and_stays_within_thirty_seconds() {
    for (count, base) in [1_000, 2_000, 4_000, 8_000, 16_000, 24_000]
        .into_iter()
        .enumerate()
    {
        let delay = |random| busy_wait(count as i16, random).num_milliseconds();
        assert_eq!(delay(0), base);
        assert_eq!(delay(1), base + i64::from(count > 0));
        assert!(delay(u64::MAX) <= 30_000);
    }
    assert_eq!(busy_wait(5, 6_000).num_seconds(), 30);
}

/// The wait that a busy receiver asked for, and up to one minute more, so that
/// the runs that wait for the same receiver come back one after the other.
fn asked_wait(retry_after_seconds: Option<u64>, random: u64) -> chrono::Duration {
    let asked = retry_after_seconds.map_or(0, |seconds| seconds.min(31_536_000)) * 1000;
    chrono::Duration::milliseconds((asked + random % (asked / 4).clamp(1, 60_000)) as i64)
}

#[test]
fn a_busy_receiver_gets_at_least_the_wait_it_asked_for() {
    let wait = |seconds, random| asked_wait(seconds, random).num_milliseconds();
    assert_eq!(wait(None, 7), 0);
    assert_eq!(wait(Some(4), 0), 4_000);
    assert_eq!(wait(Some(4), 999), 4_999);
    assert_eq!(wait(Some(4), 1_000), 4_000);
    assert_eq!(wait(Some(86_400), 59_999), 86_459_999);
    assert_eq!(wait(Some(86_400), 60_000), 86_400_000);
}

/// Whether every earlier request of this operation was refused or never left.
/// Each of them gave its attempt back, and only those did. An order to send
/// again gives the attempts back too, so it leaves its number behind.
fn nothing_taken(state: &Execution, key: &str, earlier_attempts: i16) -> bool {
    earlier_attempts == 0 && state.resends.get(key).is_none_or(|r| r.orders == 0)
}

/// Whether the answer of the owner that it does not know a key can still say
/// something. A partner outside the products promises to keep a key only for
/// the time of its receipts, unless its contract says that it keeps every key.
pub(crate) fn remembered(
    activity: registry_flow_core::Activity,
    keeps_every_key: bool,
    first_sent: DateTime<Utc>,
    receipt_seconds: i64,
    now: DateTime<Utc>,
) -> bool {
    !matches!(
        activity,
        registry_flow_core::Activity::CallExternal | registry_flow_core::Activity::HttpRequest
    ) || keeps_every_key
        || now < first_sent + chrono::Duration::seconds(receipt_seconds)
}

#[test]
fn a_partner_outside_the_products_keeps_a_key_for_the_time_of_its_receipts() {
    use registry_flow_core::Activity::{CallExternal, HttpRequest, SendMessage};
    let first = Utc::now();
    let after = |seconds| first + chrono::Duration::seconds(seconds);
    for partner in [CallExternal, HttpRequest] {
        assert!(remembered(partner, false, first, 300, after(299)));
        assert!(!remembered(partner, false, first, 300, after(300)));
        assert!(remembered(partner, true, first, 300, after(300)));
    }
    assert!(remembered(SendMessage, false, first, 300, after(300)));
}

/// Whether a new check may lift this hold. `first` says that nothing had left
/// before this check, also when its own request has left by now.
fn restorable(e: &Row, reason: &str, first: bool) -> bool {
    access_hold(reason)
        || e.get::<_, &str>("kind") == "read" && reason == UNTRUSTED_KEY
        // These two only ever say why the first request did not leave.
        || matches!(reason, "duplicate-business-key" | RETURN_UNPROVEN)
        || first && unsent_hold(reason)
}

fn clear_access_hold(state: &mut Execution, e: &Row, first: bool) -> bool {
    let key: &str = e.get("step");
    let Some(reasons) = state.holds.get_mut(key) else {
        return false;
    };
    let before = reasons.len();
    reasons.retain(|reason| !restorable(e, reason, first));
    let changed = before != reasons.len();
    if reasons.is_empty() {
        state.holds.remove(key);
    }
    changed
}

// Stamp a pending check when its first lease is claimed. A takeover keeps
// the original stamp. After a refusal, a new check necessarily starts at
// or after the refused lease's epoch.
fn recheck_epoch(effect: &Row) -> Option<i64> {
    effect
        .get::<_, Option<&str>>("reason")?
        .strip_prefix("recheck:")?
        .parse::<i64>()
        .ok()
        .filter(|epoch| *epoch >= 0 && *epoch <= effect.get::<_, i64>("lease_epoch"))
}

fn marked(effect: &Row) -> bool {
    effect.get::<_, Option<&str>>("reason") == Some("recheck") || recheck_epoch(effect).is_some()
}

// The execution keeps the actual hold reasons. The effect carries one
// outstanding observation through sibling turns, restarts and lease loss.
// Only the outcome transaction replaces this mark with a reason or clears it.
pub(crate) async fn mark_rechecks(
    tx: &Transaction<'_>,
    run: Uuid,
    plan: &dyn Plan,
    stopping: bool,
    interrupted: bool,
    send_again: Option<&str>,
) -> Result<Rechecks> {
    let mut state = load(tx, run).await?;
    let mut keys = Vec::new();
    let mut asked = 0;
    let mut left = BTreeMap::new();
    let mut read_again = Vec::new();
    let mut last_try = false;
    let mut sending = false;
    let rows = tx
        .query(
            "SELECT * FROM (SELECT *, recovery_until<=clock_timestamp() AS expired,
                clock_timestamp() AS observed, request #>> '{protected,step}' AS authored,
                EXISTS (SELECT 1 FROM flow_effect_conflicts c
                    WHERE c.run_id=e.run_id AND c.step=e.step) AS contradicted
             FROM flow_effects e WHERE run_id=$1 AND occurrence_id IS NOT NULL) e
             WHERE disposition IS NULL OR contradicted AND disposition<>'unverified'",
            &[&run],
        )
        .await?;
    for e in rows {
        if e.get("contradicted") {
            leave(&mut left, &state, &e, Some("evidence-conflict"));
            continue;
        }
        if marked(&e) {
            asked += 1;
            continue;
        }
        let request = checked_request(&e, run)?;
        let key = &request.step;
        let op = request.selected(plan).ok_or(Error::Incompatible)?;
        let closing = stopping && closable(&e, &state, op);
        let mut reason = e.get::<_, Option<&str>>("reason").filter(|r| !awaits(r));
        let expired = e.get::<_, bool>("expired");
        let handed = e
            .get::<_, Option<DateTime<Utc>>>("first_handed_at")
            .is_some();
        let lease = e.get::<_, Option<DateTime<Utc>>>("leased_until").is_some();
        let reserved = e.get::<_, &str>("phase") == "reserved";
        if !(reason.is_some()
            || state.holds.contains_key(key)
            || lease
            || expired
            || closing
            || interrupted && reserved)
        {
            continue; // An ordinary accepted task keeps its appointment.
        }
        // What is on its way already goes on. The order asks at once where the
        // answer decides about the next try, and changes nothing otherwise.
        let phase = e.get::<_, &str>("phase");
        if handed
            && !(lease || expired || stopping || interrupted && reserved)
            && e.get::<_, Option<DateTime<Utc>>>("next_check").is_some()
            && reason.is_none_or(|r| r == "unknown")
            && state
                .holds
                .get(key)
                .is_none_or(|h| h.iter().all(|r| r == "unknown"))
        {
            if matches!(phase, "retryable" | "unsent") {
                asked += 1;
                continue;
            }
            if phase == "unknown"
                && e.get::<_, &str>("kind") != "read"
                && op.recovery.protection == registry_flow_core::Protection::BusinessKey
                && i64::from(e.get::<_, i16>("attempts"))
                    < i64::from(op.recovery.maximum_attempts.get())
            {
                tx.execute(
                    "UPDATE flow_effects SET next_check=clock_timestamp()
                    WHERE run_id=$1 AND step=$2",
                    &[&run, key],
                )
                .await?;
                asked += 1;
                continue;
            }
        }
        let spent = i64::from(e.get::<_, i16>("attempts"));
        let observed: DateTime<Utc> = e.get("observed");
        let held = Held {
            operation: op,
            read: e.get::<_, &str>("kind") == "read",
            handed,
            spent: spent >= i64::from(op.recovery.maximum_attempts.get()),
            stopping,
            overdue: observed.timestamp_millis() >= state.deadline,
            correctable: !returns::expired(&request, observed),
        };
        let holds = state.holds.get(key).into_iter().flatten();
        if !holds
            .map(String::as_str)
            .chain(reason)
            // Only its time or its worker is gone.
            .chain(
                (reason.is_none() && !state.holds.contains_key(key)).then_some("recovery-expired"),
            )
            .all(|reason| held.rechecks(reason))
        {
            leave(&mut left, &state, &e, reason);
            continue;
        }
        if reason == Some("recovery-expired") && !handed {
            // A request that nobody ever got has only run out of time.
            replace_hold(&mut state, key, "recovery-expired");
            reason = Some("not-sent");
        } else if reason == Some("invalid-evidence")
            && handed
            && op.activity == registry_flow_core::Activity::RenderDocument
        {
            // Making the document again is safe whatever the last answer was.
            replace_hold(&mut state, key, "invalid-evidence");
            reason = Some("unknown");
        }
        // A stop closes the key, whatever is left of the approved tries.
        if !closing && (!handed || plain_read(op)) {
            // A read changes nothing outside Flow. A person who asks again
            // gives it the approved attempts and time again, whatever held it.
            let renewed = handed
                && (expired
                    || held.spent
                    || reason.is_some_and(|r| !access_hold(r) && r != "unknown"));
            if renewed
                && e.get::<_, Option<DateTime<Utc>>>("leased_until")
                    .is_some_and(|until| until > observed)
            {
                last_try = true;
                asked += 1;
                continue;
            }
            if renewed {
                // From here it waits like any read between two tries.
                reason = Some("unknown");
                state.holds.insert(key.clone(), BTreeSet::new());
                read_again.push((key.clone(), spent));
                tx.execute(
                    "UPDATE flow_effects SET attempts=0,phase='retryable'
                    WHERE run_id=$1 AND step=$2",
                    &[&run, key],
                )
                .await?;
            }
            // Nobody has the request, or it is a read. The operator who asks
            // again gives the call its reviewed recovery time again.
            if renewed || expired {
                let binding = plan
                    .package()
                    .bindings
                    .get(&request.operation)
                    .ok_or(Error::Incompatible)?;
                let (window, _) = polling(
                    op.wait.as_ref(),
                    binding.recovery_seconds,
                    binding.retry_delay_seconds,
                );
                tx.execute(
                    "UPDATE flow_effects SET
                    recovery_until=clock_timestamp()+$3::bigint*interval '1 second'
                    WHERE run_id=$1 AND step=$2",
                    &[&run, key, &window],
                )
                .await?;
            }
        }
        if let Some(reason) = reason.or((handed && reserved && !lease).then_some("unknown")) {
            state
                .holds
                .entry(key.clone())
                .or_default()
                .insert(reason.into());
        }
        if let Some(resend) = state.resends.get_mut(key) {
            // The new check has its own answer, whatever an earlier one said.
            let offered = std::mem::take(&mut resend.absent);
            resend.by = send_again.filter(|_| offered).map(str::to_owned);
            sending |= resend.by.is_some();
        }
        sending |= nothing_taken(&state, key, e.get("attempts"));
        keys.push(request.step);
    }
    // Nobody can order a send before the owner said that it knows nothing.
    if send_again.is_some() && !sending {
        return Err(Error::Conflict);
    }
    if !keys.is_empty() {
        save(tx, run, &state).await?;
        tx.execute(
            "UPDATE flow_effects SET reason='recheck' WHERE run_id=$1 AND step=ANY($2)",
            &[&run, &keys],
        )
        .await?;
    }
    asked += keys.len() as u32;
    Ok(Rechecks {
        state,
        asked,
        left,
        read_again,
        last_try,
    })
}

/// Take this reason from the step. Another one follows.
fn replace_hold(state: &mut Execution, key: &str, reason: &str) {
    if let Some(reasons) = state.holds.get_mut(key) {
        reasons.remove(reason);
    }
}

/// Note a held step that a reconcile leaves as it is, with the reason that the
/// status shows for it.
fn leave(
    left: &mut BTreeMap<String, BTreeSet<String>>,
    state: &Execution,
    e: &Row,
    reason: Option<&str>,
) {
    let held = state.holds.get(e.get::<_, &str>("step"));
    let held = held.into_iter().flatten().map(String::as_str);
    if let Some(reason) = shown(held.chain(reason)) {
        let steps = left.entry(reason.to_owned()).or_default();
        steps.extend(e.get::<_, Option<String>>("authored"));
    }
}

pub(crate) struct Rechecks {
    pub state: Execution,
    /// Requests whose owner is asked, or whose next try is already planned.
    pub asked: u32,
    /// Why the owner of the other held steps is not asked, and the steps of the
    /// author.
    pub left: BTreeMap<String, BTreeSet<String>>,
    /// Reads that get their approved tries and time again, with the tries that
    /// they had used.
    pub read_again: Vec<(String, i64)>,
    /// The last approved try of a read is still on its way, so this order gives
    /// it no more tries.
    pub last_try: bool,
}

fn plain_read(op: &registry_flow_core::Operation) -> bool {
    op.plain_read()
}

// The exception applies only when every other hold is a step that is ready
// to go again: an attempted plain read, or a request whose owner said that it
// does not know the key. Check the ledger under the same run lock both before
// and after the live access check.
async fn ready_again(
    tx: &Transaction<'_>,
    run: Uuid,
    state: &Execution,
    plan: &registry_flow_core::Plan,
) -> Result<bool> {
    if state.holds.len() < 2
        || !state.holds.iter().all(|(key, reasons)| {
            reasons.len() == 1
                && reasons.contains("unknown")
                && state
                    .pending
                    .get(key)
                    .and_then(|intent| {
                        plan.processes
                            .get(&intent.process)?
                            .steps
                            .get(&intent.occurrence.step)
                    })
                    .and_then(|step| plan.operation(step))
                    .is_some_and(|op| {
                        plain_read(op)
                            || op.recovery.protection == registry_flow_core::Protection::BusinessKey
                    })
        })
    {
        return Ok(false);
    }
    let count = tx
        .query_one(
            "SELECT count(*) FROM flow_effects WHERE run_id=$1 AND step=ANY($2)
          AND phase='retryable'
          AND first_handed_at IS NOT NULL AND disposition IS NULL",
            &[&run, &state.holds.keys().collect::<Vec<_>>()],
        )
        .await?
        .get::<_, i64>(0);
    Ok(count == state.holds.len() as i64)
}

/// End one held step whose outcome only a person can judge. The caller has
/// checked the right, the time and that a close did not settle the step.
/// Returns whether the execution of the run can still be read.
pub(crate) async fn release(tx: &Transaction<'_>, run: Uuid, key: &str) -> Result<bool> {
    let Ok(mut state) = load(tx, run).await else {
        return Ok(false);
    };
    state.holds.remove(key);
    save(tx, run, &state).await?;
    Ok(true)
}

/// Whether the owner can say, by the key of the request, that it did or will
/// do nothing. A stop asks for that whatever held the step before, and however
/// long ago the request left. Two answers that contradict each other need a
/// person instead.
fn closable(e: &Row, state: &Execution, op: &registry_flow_core::Operation) -> bool {
    e.get::<_, Option<&str>>("disposition").is_none()
        && e.get::<_, Option<DateTime<Utc>>>("first_handed_at")
            .is_some()
        && e.get::<_, &str>("kind") != "read"
        && closes(op)
        && !state
            .holds
            .get(e.get::<_, &str>("step"))
            .is_some_and(|h| h.contains("evidence-conflict"))
}

// An owner that took the work may have finished it while nobody asked, for
// example while this host was stopped. It is asked once more before a hold.
fn taken(e: &Row, run: Uuid, plan: &dyn Plan) -> Result<bool> {
    if e.get::<_, Option<Value>>("acceptance").is_some() {
        return Ok(true);
    }
    let waits = checked_request(e, run)?
        .selected(plan)
        .is_some_and(|op| op.wait.is_some());
    Ok(waits
        && e.get::<_, Option<DateTime<Utc>>>("first_handed_at")
            .is_some())
}

fn can_dispatch(e: &Row, state: &Execution, independent: bool) -> bool {
    let key: &str = e.get("step");
    let first = e
        .get::<_, Option<DateTime<Utc>>>("first_handed_at")
        .is_none();
    state.holds.is_empty()
        || state.holds.get(key).is_some_and(|reasons| {
            (independent || state.holds.len() == 1)
                && reasons
                    .iter()
                    .all(|r| r == "unknown" || marked(e) && restorable(e, r, first))
        })
}

fn choose(
    e: &Row,
    now: DateTime<Utc>,
    state: &Execution,
    independent: bool,
    last_look: bool,
    closing: bool,
) -> Option<(DateTime<Utc>, Mode)> {
    let phase: &str = e.get("phase");
    let cutoff: DateTime<Utc> = e.get("recovery_until");
    let due = e.get::<_, Option<DateTime<Utc>>>("next_check");
    let recheck = marked(e);
    if closing {
        let at = if settles(e) { due? } else { now };
        return Some((at, Mode::Close));
    }
    let expired = now >= cutoff;
    if !recheck && (expired && !last_look || due.is_none()) {
        return None;
    }
    // The owner of this work has no way to close it, so a person ends it.
    let ending = self::closing(state, e.get("step"));
    let mode = if ending {
        Mode::Close
    } else if (recheck || expired)
        && e.get::<_, &str>("kind") != "read"
        && e.get::<_, Option<DateTime<Utc>>>("first_handed_at")
            .is_some()
    {
        Mode::Lookup
    } else if matches!(phase, "unsent" | "retryable") {
        if expired || !recheck && !can_dispatch(e, state, independent) {
            return None;
        }
        Mode::Dispatch
    } else {
        Mode::Lookup
    };
    let at = if ending && !settles(e) || recheck && (mode != Mode::Dispatch || due.is_none()) {
        now
    } else {
        due?
    };
    Some((at, mode))
}

async fn late_answer(tx: &Transaction<'_>, run: Uuid, key: &str, value: &Value) -> Result<()> {
    let added = tx
        .execute(
            "INSERT INTO flow_effect_conflicts(run_id,step,evidence_digest,evidence)
            VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING",
            &[&run, &key, &digest(value)?, value],
        )
        .await?;
    if added == 1 {
        audit(tx, run, "late-evidence", "worker", json!({"key":key})).await?;
    }
    Ok(())
}

async fn conflict(tx: &Transaction<'_>, run: Uuid, key: &str, value: &Value) -> Result<()> {
    let changed = tx
        .execute(
            "INSERT INTO flow_effect_conflicts(run_id,step,evidence_digest,evidence)
            VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING",
            &[&run, &key, &digest(value)?, value],
        )
        .await?;
    if changed == 1 {
        let mut state = load(tx, run).await?;
        state
            .holds
            .entry(key.to_owned())
            .or_default()
            .insert("evidence-conflict".into());
        save(tx, run, &state).await?;
        tx.execute(
            "UPDATE flow_runs SET revision=revision+1, state='blocked',reason='evidence-conflict'
            WHERE run_id=$1 AND ended_at IS NULL",
            &[&run],
        )
        .await?;
        tx.execute("UPDATE flow_effects SET reason='evidence-conflict',next_check=NULL,
            leased_until=NULL,lease_epoch=lease_epoch+1 WHERE run_id=$1 AND step=$2 AND disposition IS NULL",
            &[&run,&key]).await?;
        audit(tx, run, "evidence-conflict", "worker", json!({"key":key})).await?;
    }
    Ok(())
}

impl Flow {
    pub(super) async fn tick_v2(
        &self,
        tx: deadpool_postgres::Transaction<'_>,
        ticket: Ticket,
        row: &Row,
        plan: &dyn Plan,
        finalizing: bool,
    ) -> Result<Turn> {
        let run = ticket.run;
        let now: DateTime<Utc> = row.get("observed");
        let compiled = plan.execution().ok_or(Error::Incompatible)?;
        let Ok(mut state) = load(&tx, run).await else {
            return damaged(tx, ticket, row, "execution-mismatch").await;
        };
        if state.root != row.get::<_, &str>("trigger_id")
            || admission::restore(
                &row.get("input"),
                row.get("producer"),
                row.get("input_digest"),
            )
            .is_err()
        {
            return damaged(tx, ticket, row, "input-mismatch").await;
        }
        let mut stop: Option<String> = row.get("stopping");
        if now.timestamp_millis() >= state.deadline
            && stop.is_none()
            && state.progress.end.is_none()
        {
            stop = Some("cancel".into());
            tx.execute(
                "UPDATE flow_runs SET stopping='cancel',revision=revision+1 WHERE run_id=$1",
                &[&run],
            )
            .await?;
            audit(&tx, run, "deadline", "worker", json!({})).await?;
        }
        if row.get::<_, &str>("state") == "running"
            && row.get::<_, Option<&str>>("reason") == Some("reconciling")
        {
            // Older writers acknowledged a command on the run alone. Consume
            // that signal under the run lock, including when access is denied
            // before an attempt. Neither a wake nor a stale receipt suffices.
            let receipt = json!({"run":run,"revision":row.get::<_,i64>("revision"),
                "state":"running","reason":"reconciling","receipt":null});
            let pending: bool = tx
                .query_one(
                    "UPDATE flow_runs SET reason=NULL WHERE run_id=$1 RETURNING
                 NOT EXISTS (SELECT 1 FROM flow_effects WHERE run_id=$1
                     AND (reason='recheck' OR reason LIKE 'recheck:%'))
                 AND EXISTS (SELECT 1 FROM flow_commands WHERE run_id=$1
                     AND command='reconcile' AND result @> $2::jsonb)",
                    &[&run, &receipt],
                )
                .await?
                .get(0);
            if pending {
                state = mark_rechecks(
                    &tx,
                    run,
                    plan,
                    stop.is_some(),
                    ticket.generation > 1
                        && row.get::<_, Option<DateTime<Utc>>>("started_at").is_none(),
                    None,
                )
                .await?
                .state;
            }
        }
        let mut event = if stop.is_some() {
            Stimulus::Stop
        } else {
            Stimulus::Wake
        };
        let effects = tx
            .query(
                "SELECT * FROM flow_effects WHERE run_id=$1 AND occurrence_id IS NOT NULL
            ORDER BY confirmed_at, reserved_at, step",
                &[&run],
            )
            .await?;
        let mut outstanding = Vec::new();
        for effect in &effects {
            let key: String = effect.get("step");
            let Ok(request) = checked_request(effect, run) else {
                return damaged(tx, ticket, row, "request-mismatch").await;
            };
            let Some(binding) = plan.package().bindings.get(&request.operation) else {
                return damaged(tx, ticket, row, "binding-invalid").await;
            };
            if json!(binding.kind) != effect.get::<_, &str>("kind") {
                return damaged(tx, ticket, row, "binding-invalid").await;
            }
            // Older checkpoints can already contain the completion and still
            // hold its expiry. Reapply only the matching committed proof.
            let holds = state.holds.get(&key);
            let left = effect.get::<_, &str>("phase") == "closed"
                && stop.is_none()
                && state.leaving(&key).is_some();
            let late = holds.is_some_and(|h| h.contains("recovery-expired"))
                && effect.get::<_, Option<&str>>("disposition") == Some("committed");
            if left
                || (state.pending.contains_key(&key)
                    || late && state.completed.contains_key(&key))
                && !holds.is_some_and(|h| h.contains("evidence-conflict"))
                && effect.get::<_, &str>("phase") == "confirmed"
                // Apply Stop first so a late proof can never enqueue a successor.
                && (stop.is_none() || late && state.stopping)
            {
                outstanding.push((key.clone(), effect));
            }
            if let Some(reason) = effect.get::<_, Option<String>>("reason") {
                if !awaits(&reason)
                    && !marked(effect)
                    && !matches!(effect.get::<_, &str>("phase"), "confirmed" | "closed")
                {
                    state.holds.entry(key).or_default().insert(reason);
                }
            }
        }
        // The answer, the decision and which of them counted.
        let mut counted = None;
        if let Some((key, e)) = outstanding.first() {
            let leaving = state.leaving(key).map(str::to_owned);
            event = if e.get::<_, &str>("phase") == "closed" {
                counted = leaving.map(|event| ("event-taken", event));
                Stimulus::Closed { key: key.clone() }
            } else {
                let output: Value = e.get("output");
                let answered = state
                    .recheck(compiled, key)
                    .and_then(|recheck| recheck.event(&output))
                    .map(str::to_owned);
                counted = leaving
                    .map(|event| ("event-not-taken", event))
                    .or(answered.map(|event| ("event-answered", event)));
                Stimulus::Verified {
                    key: key.clone(),
                    output,
                    receipt: digest(&e.get::<_, Value>("evidence"))?,
                }
            };
        }
        let change = match compiled.decide(
            &state,
            now.timestamp_millis().max(state.logical_time),
            event,
        ) {
            Ok(change) => change,
            Err(d) if d.code == "flow.exclusive.conflict" => {
                return block(tx, ticket, "duplicate-business-key").await
            }
            Err(_private_transition_diagnostic) => {
                return damaged(tx, ticket, row, "unverified-result").await
            }
        };
        let state = change.state;
        let moved = !change.trace.is_empty();
        if let (Some((mut action, event)), Some((key, _))) = (counted, outstanding.first()) {
            if action == "event-answered"
                && !state
                    .pending
                    .keys()
                    .any(|owner| state.leaving(owner) == Some(event.as_str()))
            {
                action = "event-not-taken";
            }
            audit(&tx, run, action, "worker", json!({"key":key,"event":event})).await?;
        }
        let closed = if state.stopping {
            suppress(&tx, run, None).await?;
            0
        } else {
            let mut ended = change.dropped;
            ended.extend(
                state
                    .pending
                    .keys()
                    .filter(|key| state.leaving(key).is_some())
                    .cloned(),
            );
            if ended.is_empty() {
                0
            } else {
                suppress(&tx, run, Some(&ended)).await?
            }
        };
        tx.batch_execute("SAVEPOINT occurrence_intents").await?;
        let mut claims = Vec::with_capacity(change.claims.len());
        for (at, process, value) in change.claims {
            let step = &compiled.processes[&process].steps[&at.step];
            let op = compiled.operation(step).ok_or(Error::Incompatible)?;
            let alias = step.reference.split_once('.').ok_or(Error::Invalid)?.0;
            let binding = plan
                .package()
                .bindings
                .get(&step.reference)
                .ok_or(Error::Incompatible)?;
            claims.push(BusinessClaim {
                provider: &compiled.contracts[alias].provider,
                action: op.settings.get("action").ok_or(Error::Invalid)?,
                destination: &binding.destination,
                key: digest(&value)?,
                step: at.key().map_err(crate::installed::invalid_projection)?,
            });
        }
        if !reserve_claims(&tx, run, claims).await? {
            return block(tx, ticket, "duplicate-business-key").await;
        }
        for intent in &change.intents {
            match freeze(&tx, row, plan, &state, intent).await {
                Ok(()) => {}
                Err(Error::Missing) => {
                    tx.batch_execute("ROLLBACK TO SAVEPOINT occurrence_intents")
                        .await?;
                    return block(tx, ticket, RETURN_UNPROVEN).await;
                }
                Err(Error::Conflict) => {
                    tx.batch_execute("ROLLBACK TO SAVEPOINT occurrence_intents")
                        .await?;
                    return block(tx, ticket, "duplicate-business-key").await;
                }
                Err(e) => return Err(e),
            }
        }
        save(&tx, run, &state).await?;
        if outstanding.len() > 1 || change.more || !change.intents.is_empty() || closed > 0 {
            tx.execute("UPDATE flow_runs SET revision=revision+1,state='running',reason=NULL WHERE run_id=$1",&[&run]).await?;
            return commit(tx, ticket, Turn::Continue).await;
        }
        if moved {
            news(&tx, run).await?;
        }
        let mut active = 0;
        let mut scheduled = BTreeSet::new();
        let mut next = change.due.map(timestamp).transpose()?;
        let independent = ready_again(&tx, run, &state, compiled).await?;
        let mut ready = Vec::new();
        for e in &effects {
            let key: &str = e.get("step");
            if e.get::<_, Option<&str>>("disposition").is_some() {
                continue;
            }
            if state.stopping
                && (e
                    .get::<_, Option<DateTime<Utc>>>("first_handed_at")
                    .is_none()
                    || e.get::<_, &str>("kind") == "read")
            {
                continue;
            }
            active += 1;
            // Cutoff is an escalation. A later authorized recheck may
            // observe the owner, but it never grants another dispatch.
            if state
                .holds
                .get(key)
                .is_some_and(|h| h.contains("evidence-conflict"))
            {
                continue;
            }
            if let Some(lease) = e
                .get::<_, Option<DateTime<Utc>>>("leased_until")
                .filter(|t| *t > now)
            {
                scheduled.insert(key);
                next = Some(next.map_or(lease, |n| n.min(lease)));
                continue;
            }
            let closing = closing(&state, key)
                && checked_request(e, run)?
                    .selected(plan)
                    .is_some_and(|op| closable(e, &state, op));
            let expired = now >= e.get::<_, DateTime<Utc>>("recovery_until");
            let looking = match checked_request(e, run)?.selected(plan) {
                Some(op) if expired && !self::closing(&state, key) => {
                    let binding = plan
                        .package()
                        .bindings
                        .get(&checked_request(e, run)?.operation);
                    let binding = binding.ok_or(Error::Incompatible)?;
                    looks_until(e, op, binding, state.deadline)?.is_some_and(|end| now < end)
                }
                _ => false,
            };
            let last_look = looking || expired && taken(e, run, plan)?;
            if expired
                && !closing
                && !last_look
                && (!marked(e)
                    || e.get::<_, Option<DateTime<Utc>>>("first_handed_at")
                        .is_none()
                    || e.get::<_, &str>("kind") == "read"
                        && e.get::<_, &str>("phase") == "retryable")
                && (marked(e) || e.get::<_, Option<DateTime<Utc>>>("next_check").is_some())
            {
                let reason = if awaits_account(e) {
                    OTHER_ACCOUNT
                } else {
                    "recovery-expired"
                };
                return hold(tx, ticket, key, reason).await;
            }
            let Some((at, mode)) = choose(e, now, &state, independent, last_look, closing) else {
                continue;
            };
            if at > now {
                scheduled.insert(key);
                next = Some(next.map_or(at, |n| n.min(at)));
                continue;
            }
            let rank = (!marked(e), mode == Mode::Dispatch, at, key);
            ready.push((rank, e, mode));
        }
        let conflicts = state
            .holds
            .values()
            .any(|reasons| reasons.contains("evidence-conflict"));
        if active == 0
            && !conflicts
            && (state.stopping || state.holds.is_empty() && state.progress.end.is_some())
        {
            if !finalizing {
                return commit(tx, ticket, Turn::Finalize).await;
            }
            let (outcome, output) = if state.stopping {
                (
                    if effects.iter().any(|effect| {
                        effect.get::<_, Option<&str>>("disposition") == Some("unverified")
                    }) {
                        "closed-unverified"
                    } else if stop.as_deref() == Some("withdraw") {
                        "withdrawn"
                    } else {
                        "cancelled"
                    }
                    .into(),
                    json!({}),
                )
            } else {
                (
                    state.progress.end.ok_or(Error::Invalid)?,
                    state.progress.output,
                )
            };
            let reason = effects
                .iter()
                .filter_map(|effect| effect.get::<_, Option<Value>>("evidence"))
                .any(|proof| access_ended(&proof))
                .then_some(INACTIVE_DELIVERY);
            return finalize(tx, ticket, stop, outcome, output, reason).await;
        }
        // Keep rechecks ahead of ordinary work. An eligible sibling can use
        // another connection while this one is busy, before taking any lease.
        ready.sort_unstable_by_key(|(rank, _, _)| *rank);
        let rechecking = ready.first().is_some_and(|(_, effect, _)| marked(effect));
        let busy = !ready.is_empty();
        for ((_, _, _, key), effect, mode) in ready {
            if finalizing {
                return commit(tx, ticket, Turn::Continue).await;
            }
            if !rechecking || marked(effect) {
                let request = checked_request(effect, run)?;
                if let Some(_place) = self.connections.try_enter(&request.operation)? {
                    return self.lease_v2(tx, ticket, plan, effect, mode, now).await;
                }
            }
            scheduled.insert(key);
        }
        let retries: i16 = row.get("busy_retries");
        if busy {
            let retry = now + busy_wait(retries, Uuid::new_v4().as_u64_pair().1);
            next = Some(next.map_or(retry, |n| n.min(retry)));
        }
        // An uncertain write can fence sends while its lookup is already
        // scheduled. A run deadline alone does not schedule a parked effect.
        let held = shown(
            state
                .holds
                .iter()
                .filter(|(key, _)| !scheduled.contains(key.as_str()))
                .flat_map(|(_, reasons)| reasons)
                .map(String::as_str),
        );
        let blocked = held.is_some() || next.is_none();
        let reason = held.or_else(|| {
            effects
                .iter()
                .filter(|e| scheduled.contains(e.get::<_, &str>("step")))
                .find_map(repeating)
                .map(|(reason, _)| reason)
        });
        let phase = if blocked { "blocked" } else { "waiting" };
        let retries = if busy { (retries + 1).min(5) } else { 0 };
        // Waiting for a place alone gives the caller nothing new to act on.
        // Leave the revision and the range of earlier accepted revisions intact.
        if busy
            && !moved
            && row.get::<_, &str>("state") == phase
            && row.get::<_, Option<&str>>("reason") == reason
        {
            tx.execute(
                "UPDATE flow_runs SET wait_revision=revision,check_expected_at=$2,
                 due_at=$2,busy_retries=$3 WHERE run_id=$1",
                &[&run, &next, &retries],
            )
            .await?;
        } else {
            // After something new the range starts here. Before this wait the run
            // did not show all of it.
            tx.execute(
                "UPDATE flow_runs SET state=$2,revision=revision+1,reason=$3,wait_revision=revision+1,
                check_expected_at=$4,due_at=$4,busy_retries=$5,quiet_to=revision+1,
                quiet_from=CASE WHEN quiet_to=revision THEN quiet_from ELSE revision+1 END,
                quiet_for_stop=CASE WHEN quiet_to=revision THEN quiet_for_stop ELSE revision+1 END
                WHERE run_id=$1",
                &[&run, &phase, &reason, &next, &retries],
            ).await?;
        }
        let turn = match next {
            Some(t) => Turn::Wait((t - now).num_milliseconds().max(1) as u64),
            None => Turn::Blocked,
        };
        commit(tx, ticket, turn).await
    }

    async fn lease_v2(
        &self,
        tx: deadpool_postgres::Transaction<'_>,
        ticket: Ticket,
        plan: &dyn Plan,
        effect: &Row,
        mode: Mode,
        now: DateTime<Utc>,
    ) -> Result<Turn> {
        let run = ticket.run;
        let mut request = checked_request(effect, run)?;
        let binding = plan
            .package()
            .bindings
            .get(&request.operation)
            .cloned()
            .ok_or(Error::Incompatible)?;
        let policy = binding.policy()?;
        if binding.destination != request.destination
            || binding.audience != request.audience
            || binding.role != request.service_role
            || request.binding_revision != plan.package().binding_revision()?
        {
            return block(tx, ticket, "binding-invalid").await;
        }
        let operation = request.selected(plan).ok_or(Error::Incompatible)?;
        // Flow keeps a document in its own table and closes that key itself.
        if mode == Mode::Close && !closes(operation)
            || mode == Mode::Lookup
                && operation.recovery.settlement == Some(registry_flow_core::Settlement::Manual)
        {
            // There is no owner close operation. A Stop cannot authorize a second send.
            return hold(tx, ticket, &request.step, "unknown").await;
        }
        let reconciliation = if matches!(binding.kind, Kind::Review | Kind::Answer) {
            // An accepted task's next poll is independent of send retries.
            let seconds = operation
                .recovery
                .reconciliation_interval_seconds
                .ok_or(Error::Incompatible)?;
            i64::from(seconds.get())
        } else {
            polling(
                operation.wait.as_ref(),
                binding.recovery_seconds,
                binding.retry_delay_seconds,
            )
            .1
        };
        let epoch: i64 = effect.get("lease_epoch");
        let attempts: i16 = effect.get("attempts");
        // A request that certainly never left costs no attempt. What it was
        // prepared with stays, so its next try is not the first one.
        let unsent = effect
            .get::<_, Option<DateTime<Utc>>>("first_handed_at")
            .is_none();
        let first = attempts == 0 && request.protected.get("prepared").is_none() && unsent;
        let deadline: DateTime<Utc> = effect.get("recovery_until");
        if mode == Mode::Dispatch && attempts >= policy.maximum_attempts {
            return hold(tx, ticket, &request.step, "attempt-budget").await;
        }
        if now >= deadline && plain_read(operation) {
            return hold(tx, ticket, &request.step, "recovery-expired").await;
        }
        let accepted = effect
            .get::<_, Option<Value>>("acceptance")
            .map(serde_json::from_value::<Acceptance>)
            .transpose()?;
        let key = request.step.clone();
        let lease_until = now + lease_time(&binding)?;
        tx.execute(
            "UPDATE flow_effects SET lease_epoch=lease_epoch+1,leased_until=$3,
            reason=CASE WHEN $4 AND NOT starts_with(coalesce(reason,''),$5) THEN $5
                WHEN reason='recheck' THEN 'recheck:' || lease_epoch ELSE reason END,
            next_check=CASE WHEN $4 THEN $3 ELSE next_check END
            WHERE run_id=$1 AND step=$2",
            &[&run, &key, &lease_until, &(mode == Mode::Close), &SETTLING],
        )
        .await?;
        tx.commit().await?;
        let actor = self.pseudonym("service", &request.service_role)?;
        // Nothing may leave before this entry is written.
        let audited = self.before("owner-attempt", &actor).await.is_ok();
        let mut unfit = false;
        let mut rerouted = false;
        let permitted = async {
            if !audited {
                return Err(Error::Unavailable);
            }
            if let Err(error) = self.owner.fits(&request, mode).await {
                unfit = super::does_not_fit(&error);
                return Err(error);
            }
            // A close sends nothing new. The owner's part checks the caller and
            // the original request, and a later change of a policy or a
            // directory must not keep the key open.
            if mode != Mode::Close {
                self.owner.access(&request).await?;
            }
            // Keep the preparation across a refusal that took no attempt.
            if first && mode == Mode::Dispatch && request.protected.get("prepared").is_none() {
                let prepared = self.owner.prepare(&request).await?;
                match prepared {
                    Some(value) if value.is_object() => request.protected["prepared"] = value,
                    None if binding.kind != Kind::Exclusive => {}
                    _ => return Err(Error::Incompatible),
                }
            }
            if mode == Mode::Dispatch && unsent {
                // It goes where the owner is now. Once something may have
                // left, the request keeps the route that it was sent with.
                let route = self.owner.route(&request).await?;
                if route.as_ref() != request.protected.get("route") {
                    let protected = request.protected.as_object_mut().ok_or(Error::Invalid)?;
                    protected.remove("route");
                    protected.extend(route.map(|route| ("route".to_owned(), route)));
                    rerouted = true;
                }
            }
            if first && mode == Mode::Dispatch {
                self.owner.access(&request).await?;
            }
            Ok(())
        };
        let access = tokio::time::timeout(policy.attempt_timeout * 3, permitted)
            .await
            .unwrap_or(Err(Error::Unavailable));
        let mut client = self.db.client().await?;
        let tx = client.transaction().await?;
        let row = lock(&tx, ticket).await?;
        if let Some(t) = fence(&row, ticket).or(cached(&tx, ticket).await?) {
            give_back(&tx, &row, &key, epoch + 1).await?;
            tx.commit().await?;
            return Ok(t);
        }
        let current = tx
            .query_one(
                "SELECT * FROM flow_effects WHERE run_id=$1 AND step=$2",
                &[&run, &key],
            )
            .await?;
        let observed: DateTime<Utc> = row.get("observed");
        if current.get::<_, i64>("lease_epoch") != epoch + 1
            || current.get::<_, Option<&str>>("disposition").is_some()
            || observed >= lease_until
        {
            return commit(tx, ticket, Turn::Continue).await;
        }
        let mut state = load(&tx, run).await?;
        let recheck = marked(effect);
        if mode == Mode::Dispatch
            && (marked(&current) != recheck
                || row.get::<_, Option<&str>>("stopping").is_some()
                || observed.timestamp_millis() >= state.deadline
                || state.stopping
                || attempts >= policy.maximum_attempts
                || observed >= deadline
                || accepted.is_some())
        {
            tx.execute(
                "UPDATE flow_effects SET leased_until=NULL WHERE run_id=$1 AND step=$2",
                &[&run, &key],
            )
            .await?;
            return commit(tx, ticket, Turn::Continue).await;
        }
        let never_handed = current
            .get::<_, Option<DateTime<Utc>>>("first_handed_at")
            .is_none();
        // The owner has nothing of the call, or the call only asks. An absent
        // owner uses up no time of it.
        let open = never_handed || nothing_taken(&state, &key, attempts);
        let patient =
            mode == Mode::Dispatch && operation.wait.is_none() && (open || plain_read(operation));
        if let Err(e) = access {
            if e == Error::Conflict && never_handed && takes_conflict(operation) {
                return superseded(tx, ticket, &current, state).await;
            }
            let mut reason = match e {
                Error::Unavailable if !audited => "audit-unavailable",
                Error::Unavailable => "owner-unavailable",
                Error::NoToken => "token-unavailable",
                _ if unfit => UNFIT,
                Error::Denied | Error::Unauthenticated => "authority-denied",
                Error::Conflict => RECORD_CHANGED,
                _ => "binding-invalid",
            };
            if repeats(&request) {
                let until = timestamp(state.deadline)?;
                look_again(
                    &tx,
                    &current,
                    Some(reason),
                    binding.retry_delay_seconds,
                    observed,
                    until,
                )
                .await?;
                return commit(tx, ticket, Turn::Continue).await;
            }
            let sending = mode == Mode::Dispatch;
            let first_sent = current.get::<_, Option<DateTime<Utc>>>("first_handed_at");
            let looks = looks_until(&current, operation, &binding, state.deadline)?
                .filter(|_| mode == Mode::Lookup && observed >= deadline);
            let limit = if patient {
                timestamp(state.deadline)?
            } else {
                looks.unwrap_or(deadline)
            };
            let (mut waiting, wait) =
                repeat(&current, reason, observed, binding.retry_delay_seconds);
            let next = next_check(
                observed,
                if sending {
                    wait
                } else if let Some(first) = first_sent.filter(|_| looks.is_some()) {
                    long_pause(
                        observed - first,
                        binding.retry_delay_seconds,
                        Uuid::new_v4().as_u64_pair().1,
                    )
                } else {
                    chrono::Duration::seconds(reconciliation)
                },
                limit,
                accepted.as_ref(),
            );
            if !sending && (!recheck || looks.is_some()) && absence(reason) && observed >= limit {
                reason = "recovery-expired";
            }
            // An operator who asked for this check gets its answer. A send
            // that may have left needs another check before its time ends.
            if mode == Mode::Close {
                if closing_over(first_sent, &binding, accepted.as_ref(), observed) {
                    return hold(tx, ticket, &key, "recovery-expired").await;
                }
                let (mark, wait) = settle_later(&current, reason, observed, reconciliation);
                tx.execute(
                    "UPDATE flow_effects SET reason=$3,next_check=$4,leased_until=NULL
                    WHERE run_id=$1 AND step=$2",
                    &[&run, &key, &mark, &(observed + wait)],
                )
                .await?;
                return commit(tx, ticket, Turn::Continue).await;
            }
            if recheck && looks.is_none()
                || !absence(reason)
                || sending && !patient && next >= limit
            {
                return hold(tx, ticket, &key, reason).await;
            }
            if recheck {
                forget_order(&tx, run, &key).await?;
            }
            if closing(&state, &key) {
                waiting = "settling".to_owned();
            }
            tx.execute(
                "UPDATE flow_effects SET reason=$3,leased_until=NULL,next_check=$4,recovery_until=$5
                WHERE run_id=$1 AND step=$2",
                // The end of the sends stays where it is.
                &[&run, &key, &waiting, &next, &looks.map_or(limit, |_| deadline)],
            )
            .await?;
            // One entry for each absence, however long it lasts.
            if current.get::<_, Option<&str>>("reason") != Some(waiting.as_str()) {
                audit(
                    &tx,
                    run,
                    "owner-check-repeated",
                    "worker",
                    json!({"key":key,"reason":reason}),
                )
                .await?;
            }
            return commit(tx, ticket, Turn::Continue).await;
        }
        // Access alone cannot settle the original uncertainty. Evaluate a
        // dispatch against a local copy and keep the durable fence in place
        // throughout any owner call, even if this worker disappears.
        let corrects = mode == Mode::Dispatch
            && state
                .holds
                .get(&key)
                .is_some_and(|reasons| reasons.contains(RECIPIENT_SIGN_IN_MISSING));
        let restored = recheck
            && mode == Mode::Dispatch
            && clear_access_hold(&mut state, &current, never_handed);
        if mode == Mode::Dispatch
            && !can_dispatch(
                &current,
                &state,
                ready_again(
                    &tx,
                    run,
                    &state,
                    plan.execution().ok_or(Error::Incompatible)?,
                )
                .await?,
            )
        {
            // Access may have been restored, but a different hold still
            // fences the send. Leave it ready once all holds are resolved.
            if restored {
                save(&tx, run, &state).await?;
                news(&tx, run).await?;
            }
            tx.execute(
                "UPDATE flow_effects SET leased_until=NULL,
                reason=CASE WHEN $3 OR starts_with(reason,$4) THEN NULL ELSE reason END,
                next_check=coalesce(next_check,clock_timestamp()) WHERE run_id=$1 AND step=$2",
                &[&run, &key, &recheck, &REPEATING],
            )
            .await?;
            return commit(tx, ticket, Turn::Continue).await;
        }
        let handed = mode == Mode::Dispatch;
        if handed && returns::expired(&request, observed) {
            let reason = if never_handed {
                RETURN_UNPROVEN
            } else {
                "unknown"
            };
            return hold(tx, ticket, &key, reason).await;
        }
        if first && handed && proposal::selected(operation) {
            let checked = plan.execution().ok_or(Error::Incompatible)?;
            // Read only the original activation's stable, operator-pinned source.
            let mut source = None;
            for process in checked.processes.values() {
                let start = &process.steps[&process.start];
                if start.kind != registry_flow_core::Kind::Event {
                    continue;
                }
                let Some((alias, "submitted")) = start.reference.split_once('.') else {
                    continue;
                };
                if checked.contracts[alias].provider != request.destination {
                    continue;
                }
                if source.is_some() {
                    return block(tx, ticket, "binding-invalid").await;
                }
                source=Some(tx.query_one("SELECT source FROM flow_event_scopes WHERE activation_id=$1 AND trigger_id=$2 AND event_name='submitted'",
                    &[&row.get::<_,Uuid>("activation_id"),&process.id]).await?.get::<_,String>(0));
            }
            if let Err(e) =
                proposal::reserve(&tx, &request, operation, source.as_deref().unwrap_or("")).await
            {
                return match e {
                    Error::Conflict => hold(tx, ticket, &key, "duplicate-business-key").await,
                    Error::Invalid => hold(tx, ticket, &key, "invalid-evidence").await,
                    other => Err(other),
                };
            }
        }
        // The recovery time begins with the first request that the owner may
        // take. A read that waited for an absent owner gets it again. A
        // repeated read has the time of the run, because every look starts anew.
        let deadline = if patient && !repeats(&request) && (open || repeating(&current).is_some()) {
            observed + chrono::Duration::seconds(binding.recovery_seconds)
        } else {
            deadline
        };
        let value = serde_json::to_value(&request)?;
        if !first && !rerouted && digest(&value)? != current.get::<_, String>("request_digest") {
            return block(tx, ticket, "request-mismatch").await;
        }
        tx.execute("UPDATE flow_effects SET request=$3,request_digest=$4,
            attempts=attempts+CASE WHEN $5 THEN 1 ELSE 0 END,
            phase=CASE WHEN $5 THEN 'reserved' ELSE phase END,
            first_handed_at=CASE WHEN $5 THEN coalesce(first_handed_at,clock_timestamp()) ELSE first_handed_at END,
            reason=CASE WHEN NOT $5 AND starts_with(reason,$6) AND NOT starts_with(reason,$8) THEN NULL ELSE reason END,
            recovery_until=$7,
            next_check=leased_until WHERE run_id=$1 AND step=$2",&[&run,&key,&value,&digest(&value)?,&handed,&REPEATING,&deadline,&format!("{REPEATING}{OTHER_ACCOUNT}")]).await?;
        quiet(&tx, run, handed && binding.kind != Kind::Read).await?;
        tx.execute(
            "UPDATE flow_runs SET state='running',reason=NULL WHERE run_id=$1",
            &[&run],
        )
        .await?;
        // An interrupted plain read has no receipt to look up. Keep the
        // reservation spent and let the normal retry policy schedule another
        // dispatch, if any. Proposal polls and by-key observations stay live.
        let interrupted_read =
            mode == Mode::Lookup && binding.kind == Kind::Read && plain_read(operation);
        // Flow can ask about an accepted task for months. Only the first
        // question has an entry, and one after an order or a fault. A send
        // takes one epoch, so more epochs than sends mean an earlier try.
        let asked_before = mode == Mode::Lookup
            && accepted.is_some()
            && epoch > i64::from(attempts)
            && current.get::<_, Option<&str>>("reason").is_none();
        if !asked_before {
            let mut detail = json!({"key":key,"operation":request.operation,"epoch":epoch+1,
            "fields":request.call["values"].as_object().map(|m|m.keys().collect::<Vec<_>>())});
            if corrects {
                // This request takes the place of one that the owner refused.
                detail["corrects"] = json!(RECIPIENT_SIGN_IN_MISSING);
            }
            audit(
                &tx,
                run,
                match mode {
                    Mode::Dispatch => "owner-attempt",
                    Mode::Lookup if interrupted_read => "read-interrupted",
                    Mode::Lookup => "owner-lookup",
                    Mode::Close => "owner-close",
                    Mode::ResumeUpload => "owner-upload",
                },
                &actor,
                detail,
            )
            .await?;
        }
        tx.commit().await?;
        drop(client);
        // Only a committed send reservation supplies the attempt number. It
        // belongs to this dispatch, never to the frozen request or a lookup.
        let mut invocation;
        let observed_request = if handed
            && binding.kind == Kind::Other
            && matches!(
                operation.activity,
                registry_flow_core::Activity::CallExternal
                    | registry_flow_core::Activity::HttpRequest
            ) {
            invocation = request.clone();
            invocation.protected["dispatchAttempt"] = json!(attempts + 1);
            &invocation
        } else {
            &request
        };
        let observation = if interrupted_read {
            Observation::Unknown
        } else {
            tokio::time::timeout(
                policy.attempt_timeout,
                self.owner
                    .observe(observed_request, mode, accepted.as_ref()),
            )
            .await
            .unwrap_or(Observation::Unknown)
        };
        let attempt = Attempt {
            request,
            binding,
            mode,
            acceptance: accepted,
            revision: epoch + 1,
            attempts: attempts + i16::from(handed),
            first: never_handed,
            storage: false,
            recovery_until: deadline,
        };
        self.record_v2(
            ticket,
            attempt,
            observation,
            reconciliation,
            plan,
            restored && first && never_handed,
        )
        .await
    }

    async fn record_v2(
        &self,
        ticket: Ticket,
        a: Attempt,
        observation: Observation,
        reconciliation: i64,
        plan: &dyn Plan,
        restored_first_dispatch: bool,
    ) -> Result<Turn> {
        let operation = a.request.selected(plan).ok_or(Error::Incompatible)?;
        let proposal_wait = operation.wait.is_some();
        let after_budget = operation
            .http
            .as_ref()
            .and_then(|h| h.after_budget())
            .map(|s| s.as_str());
        let run = ticket.run;
        let key = &a.request.step;
        let mut client = self.db.client().await?;
        let tx = client.transaction().await?;
        let row = lock(&tx, ticket).await?;
        if matches!(fence(&row, ticket), Some(Turn::Fenced)) {
            wake_successor(&tx, &row).await?;
        }
        let now: DateTime<Utc> = row.get("observed");
        let stopping = row.get::<_, Option<&str>>("stopping").is_some();
        let e = tx
            .query_one(
                "SELECT * FROM flow_effects WHERE run_id=$1 AND step=$2",
                &[&run, key],
            )
            .await?;
        let token = checked_request(&e, run)?;
        if token.operation_key != a.request.operation_key
            || digest(&serde_json::to_value(&a.request)?)? != e.get::<_, String>("request_digest")
        {
            return Err(Error::Conflict);
        }
        if repeats(&a.request) {
            let compiled = plan.execution().ok_or(Error::Incompatible)?;
            let state = load(&tx, run).await?;
            // A look that was overtaken decides nothing. The next one asks again.
            let Some(recheck) = state.recheck(compiled, key).filter(|_| {
                e.get::<_, Option<&str>>("disposition").is_none()
                    && a.revision == e.get::<_, i64>("lease_epoch")
            }) else {
                return acknowledge(tx, ticket, &row).await;
            };
            let retry = a.binding.retry_delay_seconds;
            let again = match &observation {
                Observation::Confirmed {
                    output, evidence, ..
                } if evidence.is_object() => match state.answered(compiled, key, output) {
                    Ok(Some(_)) => None,
                    Ok(None) => Some((
                        None,
                        i64::try_from(recheck.seconds)
                            .map_err(|_interval_overflow| Error::Invalid)?,
                    )),
                    Err(_private_projection) => Some((Some("invalid-evidence"), retry)),
                },
                Observation::Denied => Some((Some("authority-denied"), retry)),
                Observation::Unknown
                | Observation::NoReceipt
                | Observation::NotDispatched
                | Observation::Busy { .. } => Some((Some("owner-unavailable"), retry)),
                _ => Some((Some("invalid-evidence"), retry)),
            };
            if let Some((reason, usual)) = again {
                look_again(&tx, &e, reason, usual, now, timestamp(state.deadline)?).await?;
                return acknowledge(tx, ticket, &row).await;
            }
        }
        // The author's event ends this work while the run goes on. It is
        // settled as in a stopped run, and a result that came first counts.
        let ending =
            stopping || a.mode == Mode::Close && self::closing(&load(&tx, run).await?, key);
        let saved_acceptance = e
            .get::<_, Option<Value>>("acceptance")
            .map(serde_json::from_value::<Acceptance>)
            .transpose()?;
        if e.get::<_, Option<&str>>("reason") == Some("evidence-conflict") {
            return acknowledge(tx, ticket, &row).await;
        }
        let scope = &a.request.protected["occurrence"]["scope"];
        if let Some(disposition) = e.get::<_, Option<&str>>("disposition") {
            // A decision made after the owner closed this round cannot
            // contradict its expiry. An earlier decision still can.
            if human(a.binding.kind)
                && disposition == "committed"
                && matches!(&observation, Observation::Confirmed { completed_at: Some(at), .. }
                    if saved_acceptance.as_ref().and_then(|task| task.due_at).is_some_and(|due| *at >= due))
                && e.get::<_, Option<Value>>("output")
                    .is_some_and(|v| v["status"] == "expired")
                && in_round(scope)
            {
                return acknowledge(tx, ticket, &row).await;
            }
            // A read explicitly abandoned by Stop has no business result.
            // Every other late terminal answer must agree with the exact
            // disposition and evidence already verified for this occurrence.
            let stored = e.get::<_, Option<Value>>("evidence").unwrap_or_default();
            let report = match &observation {
                Observation::DeliveredAccessInactive { evidence } => Some(evidence),
                Observation::Confirmed { evidence, .. } if access_ended(&stored) => Some(evidence),
                _ => None,
            };
            if let Some(evidence) = report {
                if !same_delivery(&stored, evidence) {
                    conflict(&tx, run, key, &json!({"evidence":evidence})).await?;
                }
                return acknowledge(tx, ticket, &row).await;
            }
            let late = match &observation {
                Observation::Confirmed {
                    output, evidence, ..
                } => Some(("committed", output.clone(), evidence)),
                Observation::Expired { evidence, .. } => {
                    Some(("committed", json!({"status":"expired"}), evidence))
                }
                Observation::Closed { evidence } => Some((
                    if evidence["prevented"] == true {
                        "prevented"
                    } else {
                        "closed"
                    },
                    json!({}),
                    evidence,
                )),
                _ => None,
            };
            if let Some((kind, output, evidence)) = late {
                if disposition == "unverified" {
                    // A person ended the step before this answer came. Keep
                    // the answer beside the report.
                    late_answer(
                        &tx,
                        run,
                        key,
                        &json!({"disposition":kind,"evidence":evidence,"output":output}),
                    )
                    .await?;
                } else if disposition != "abandoned"
                    && (disposition != kind
                        || e.get::<_, Option<Value>>("evidence").as_ref() != Some(evidence)
                        || e.get::<_, Option<Value>>("output").as_ref() != Some(&output))
                {
                    conflict(
                        &tx,
                        run,
                        key,
                        &json!({"disposition":kind,"evidence":evidence,"output":output}),
                    )
                    .await?;
                }
            } else if let Observation::Accepted(value) = &observation {
                if disposition == "prevented"
                    || disposition == "suppressed"
                    || saved_acceptance
                        .as_ref()
                        .is_some_and(|prior| prior != value)
                {
                    conflict(&tx, run, key, &json!({"acceptance":value})).await?;
                }
            }
            return acknowledge(tx, ticket, &row).await;
        }
        // A refusal can start another round only once the register has
        // closed this exact key. A status alone still needs a lookup.
        let observation = match &observation {
            Observation::Confirmed {
                output, evidence, ..
            } if operation.activity == registry_flow_core::Activity::RunRegistryAction
                && matches!(output["status"].as_str(), Some("refused" | "conflict"))
                && !prevented(evidence, &a.request.operation_key)
                && in_round(scope) =>
            {
                Observation::Unknown
            }
            _ => observation,
        };
        // Positive owner evidence survives a lease takeover. A delayed
        // absence cannot erase a newer acceptance or authorize dispatch.
        let stale = a.revision != e.get::<_, i64>("lease_epoch");
        if stale
            && !matches!(
                observation,
                Observation::Accepted(_)
                    | Observation::Confirmed { .. }
                    | Observation::DeliveredAccessInactive { .. }
                    | Observation::Closed { .. }
                    | Observation::Expired { .. }
            )
        {
            return acknowledge(tx, ticket, &row).await;
        }
        // The reservation of this dispatch found that nothing had left before.
        // A refused request counts as never sent: its owner took nothing.
        let unsent = a.first && a.mode == Mode::Dispatch;
        let observation = match (&observation, &saved_acceptance) {
            (Observation::Accepted(value), Some(prior)) if value != prior => {
                conflict(&tx, run, key, &json!({"acceptance":value})).await?;
                return acknowledge(tx, ticket, &row).await;
            }
            (Observation::Accepted(_), Some(_)) if stale => {
                return acknowledge(tx, ticket, &row).await
            }
            (Observation::Accepted(_), Some(_)) => Observation::Pending,
            // Nothing ever left, so a stop has nothing to ask anyone.
            (Observation::OtherAccount, None) if unsent && stopping => Observation::NotDispatched,
            _ => observation,
        };
        let other_account = matches!(observation, Observation::OtherAccount);
        let recheck = marked(&e);
        let closing = ending && a.mode == Mode::Close;
        // An answer that was on its way before the order says nothing about it.
        if recheck
            && recheck_epoch(&e).is_none()
            && !stopping
            && saved_acceptance.is_none()
            && a.mode == Mode::Lookup
            && a.binding.kind != Kind::Read
            && matches!(observation, Observation::NoReceipt | Observation::Unknown)
        {
            tx.execute(
                "UPDATE flow_effects SET leased_until=NULL,next_check=clock_timestamp()
                WHERE run_id=$1 AND step=$2",
                &[&run, key],
            )
            .await?;
            return acknowledge(tx, ticket, &row).await;
        }
        let current_ticket = fence(&row, ticket).is_none();
        let check_reply = matches!(a.mode, Mode::Lookup | Mode::Close) || restored_first_dispatch;
        // A matching positive observation can arrive before the identical
        // takeover reply. It can resolve only the check that authorized it.
        // The ordinary stale-negative and conflict fences above still apply.
        let same_check = recheck
            && (!stale
                || recheck_epoch(&e).is_some_and(|epoch| a.revision > epoch)
                    && current_ticket
                    && a.acceptance == saved_acceptance
                    && check_reply
                    && (!restored_first_dispatch || a.attempts == e.get::<_, i16>("attempts")));
        // After an order that nobody answered, Flow looks again by itself. Only
        // a good answer resolves why the earlier one could not be used. Until
        // then that reason also proves that the owner had the request.
        let found_later = !recheck
            && !stale
            && current_ticket
            && a.mode == Mode::Lookup
            && matches!(
                observation,
                Observation::Accepted(_)
                    | Observation::Confirmed { .. }
                    | Observation::Expired { .. }
            );
        let mut acceptance = saved_acceptance;
        if same_check
            || found_later
            || stale
            || a.binding.kind == Kind::Notification
            || matches!(observation, Observation::Accepted(_))
        {
            let mut state = load(&tx, run).await?;
            // A generation may change before its first lease. Neither a
            // superseded ticket nor a reply predating a later refusal can
            // consume the held effect needed for the new authorized check.
            if (!current_ticket || stale && !same_check)
                && state
                    .holds
                    .get(key)
                    .is_some_and(|h| h.iter().any(|r| access_hold(r)))
            {
                return acknowledge(tx, ticket, &row).await;
            }
            let mut changed = same_check && clear_access_hold(&mut state, &e, unsent);
            if let Some(reasons) = state.holds.get_mut(key) {
                if reasons.contains("acceptance-mismatch")
                    && matches!(
                        observation,
                        Observation::Accepted(_)
                            | Observation::Confirmed { .. }
                            | Observation::DeliveredAccessInactive { .. }
                            | Observation::Pending
                            | Observation::Closed { .. }
                    )
                {
                    if stale {
                        return acknowledge(tx, ticket, &row).await;
                    }
                    if !recheck && !closing && !found_later {
                        return hold(tx, ticket, key, "acceptance-mismatch").await;
                    }
                    // A close can prove that this exact key was prevented
                    // before acceptance. It is not a report of delivery.
                    let prevented_before_acceptance = current_ticket
                        && stopping
                        && closing
                        && a.binding.kind == Kind::Notification
                        && a.request.call["evidence"] == "accepted"
                        && a.acceptance.is_none()
                        && acceptance.is_none()
                        && matches!(&observation, Observation::Closed { evidence }
                            if prevented(evidence, &a.request.operation_key));
                    if operation.activity == registry_flow_core::Activity::SendMessage
                        && !prevented_before_acceptance
                    {
                        let Some(value) =
                            historical_acceptance(&tx, &a, &observation, now, stopping).await?
                        else {
                            return hold(tx, ticket, key, "acceptance-mismatch").await;
                        };
                        acceptance = Some(value);
                    }
                    changed |= reasons.remove("acceptance-mismatch");
                }
                if matches!(observation, Observation::Accepted(_)) {
                    changed |= reasons.remove("unknown");
                }
                // The new answer is checked below, and holds again if it does
                // not fit either.
                if found_later
                    || same_check
                        && matches!(
                            observation,
                            Observation::Accepted(_)
                                | Observation::Confirmed { .. }
                                | Observation::Expired { .. }
                                | Observation::Pending
                        )
                {
                    let before = reasons.len();
                    reasons.retain(|r| {
                        r == "acceptance-mismatch"
                            || !(evidence_hold(r) || r == "condition-refused")
                    });
                    changed |= before != reasons.len();
                }
                if reasons.is_empty() {
                    state.holds.remove(key);
                }
            }
            if changed {
                save(&tx, run, &state).await?;
                news(&tx, run).await?;
            }
        }
        let human = human(a.binding.kind);
        let mut cutoff = a.recovery_until;
        let mut phase = e.get::<_, &str>("phase");
        let mut delay = chrono::Duration::seconds(
            if proposal_wait || acceptance.is_some() || a.mode == Mode::Close {
                reconciliation
            } else {
                a.binding.retry_delay_seconds
            },
        );
        let first_sent = e.get::<_, Option<DateTime<Utc>>>("first_handed_at");
        // The sends are over, and Flow still looks for the receipt.
        let looks = if a.mode == Mode::Lookup && now >= cutoff && !stopping {
            let deadline = load(&tx, run).await?.deadline;
            looks_until(&e, operation, &a.binding, deadline)?
        } else {
            None
        };
        if let Some(first) = first_sent.filter(|_| looks.is_some()) {
            delay = long_pause(
                now - first,
                a.binding.retry_delay_seconds,
                Uuid::new_v4().as_u64_pair().1,
            );
        }
        let mut absent_since;
        let mut reason = None;
        let mut terminal = None;
        if a.mode == Mode::Dispatch && acceptance.is_none() && observation.took_nothing() {
            tx.execute(
                "UPDATE flow_effects SET attempts=attempts-1 WHERE run_id=$1 AND step=$2",
                &[&run, key],
            )
            .await?;
        }
        // The author limits this wait. Only a read that starts at or after the
        // deadline may end it, so a decision made in time is never missed.
        let deadline = (proposal_wait && !stopping)
            .then_some(a.request.deadline_seconds)
            .flatten()
            .map(|s| e.get::<_, DateTime<Utc>>("reserved_at") + chrono::Duration::seconds(s));
        match observation {
            // The office ended the task with the answer to a close. Whatever
            // does not fit in it is kept as evidence, and nothing uses it.
            Observation::Accepted(value) if closing && human && !a.accepts(&value, now) => {
                terminal = Some(("closed", "closed", json!({"acceptance":value}), json!({})));
            }
            Observation::Accepted(value) => {
                if a.binding.kind == Kind::Read || !a.accepts(&value, now) {
                    return hold(tx, ticket, key, "acceptance-mismatch").await;
                }
                // A person has as long as the task is open. Only the end of
                // the run ends this wait, also if the receipt was found late.
                if human {
                    cutoff = timestamp(load(&tx, run).await?.deadline)?;
                }
                // A close replaces the recheck mark with settling. When it
                // recovered the original receipt above, wait for the next
                // report just as after an explicit recheck.
                let checked = recheck || closing && acceptance.is_some();
                acceptance = Some(value);
                phase = "accepted";
                delay = chrono::Duration::seconds(if checked { reconciliation } else { 0 });
            }
            Observation::Confirmed {
                output,
                evidence,
                completed_at,
            } => {
                if !evidence.is_object()
                    || !output.is_object()
                    || after_budget.is_some_and(|s| output["status"] == s)
                    || human
                        && (acceptance.as_ref().is_none_or(|accepted| {
                            completed_at.is_none_or(|t| {
                                t < accepted.created_at || accepted.due_at.is_some_and(|d| t >= d)
                            })
                        }) || output["status"] == "expired"
                            || super::conflicting_projection(
                                &output,
                                completed_at,
                                self.owner.completion_field(&a.request),
                            ))
                {
                    if !(closing && human && evidence.is_object()) {
                        return hold(tx, ticket, key, "evidence-mismatch").await;
                    }
                    // The office had decided before the close. A decision that
                    // does not fit its question is kept, and nothing uses it.
                    terminal = Some(("closed", "closed", evidence, json!({})));
                } else {
                    terminal = Some(("confirmed", "committed", evidence, output));
                }
            }
            Observation::DeliveredAccessInactive { evidence } => {
                let proof = inactive_receipt(evidence)
                    .filter(|_receipt| a.binding.kind == Kind::Notification);
                let Some(proof) = proof else {
                    return hold(tx, ticket, key, "invalid-evidence").await;
                };
                // The message arrived, so nobody is asked or sent anything
                // again. The person cannot open what it announces, so the run
                // goes no further. Only a stop ends it.
                let mut state = load(&tx, run).await?;
                state
                    .holds
                    .insert(key.clone(), BTreeSet::from([INACTIVE_DELIVERY.into()]));
                save(&tx, run, &state).await?;
                terminal = Some(("closed", "closed", proof, json!({})));
            }
            Observation::Expired {
                evidence,
                expired_at,
            } if human
                && evidence.is_object()
                && acceptance
                    .as_ref()
                    .and_then(|x| x.due_at)
                    .is_some_and(|d| expired_at >= d) =>
            {
                terminal = Some((
                    "confirmed",
                    "committed",
                    evidence,
                    json!({"status":"expired"}),
                ));
            }
            Observation::Closed { evidence }
                if closing
                    && evidence.is_object()
                    && (human
                        || prevented(&evidence, &a.request.operation_key)
                        || ended(&evidence, &a.request.operation_key)) =>
            {
                let disposition = if evidence["prevented"] == true {
                    "prevented"
                } else {
                    "closed"
                };
                terminal = Some(("closed", disposition, evidence, json!({})));
            }
            Observation::NotDispatched
            | Observation::ReturnUnavailable
            | Observation::Refused
            | Observation::RecipientIssuerUnknown
                if acceptance.is_none() && a.mode == Mode::Dispatch =>
            {
                let recipient = matches!(observation, Observation::RecipientIssuerUnknown);
                let refused = recipient || matches!(observation, Observation::Refused);
                let unavailable = refused || matches!(observation, Observation::ReturnUnavailable);
                if unavailable {
                    if !refused
                        && (!human || a.request.protected.get("returnPredecessor").is_none())
                    {
                        return hold(tx, ticket, key, "invalid-evidence").await;
                    }
                    // This reply accounts only for this attempt. Older sends
                    // that the owner may have taken still require an
                    // authorized original-key observation.
                    if !(a.first || nothing_taken(&load(&tx, run).await?, key, a.attempts - 1)) {
                        return hold(tx, ticket, key, "unknown").await;
                    }
                }
                let route = registry_flow_core::recovery::refusal(operation)
                    .filter(|_| refused && !stopping);
                // The office was only asked for its proof, and it has no
                // earlier request either.
                let unproven = unavailable && !refused;
                if (a.first || unproven) && route.is_none() {
                    tx.execute(
                        "UPDATE flow_effects SET first_handed_at=NULL,phase=CASE WHEN $3 THEN 'unsent' ELSE phase END WHERE run_id=$1 AND step=$2",
                        &[&run, key, &unavailable],
                    )
                    .await?;
                }
                if let Some(status) = route {
                    // Nothing was taken, and the process has a path for that.
                    terminal = Some((
                        "confirmed",
                        "committed",
                        json!({"refused":true}),
                        json!({"status":status}),
                    ));
                } else if stopping && a.first {
                    free_business_key(&tx, run, key).await?;
                    terminal = Some((
                        "closed",
                        "suppressed",
                        json!({"notDispatched":true}),
                        json!({}),
                    ));
                } else if unavailable {
                    let reason = if refused {
                        if recipient {
                            RECIPIENT_ISSUER_UNKNOWN
                        } else {
                            "not-sent"
                        }
                    } else {
                        RETURN_UNPROVEN
                    };
                    return hold(tx, ticket, key, reason).await;
                } else {
                    // An earlier request may have arrived since its owner last
                    // answered. The owner is asked instead of counting this one.
                    let state = load(&tx, run).await?;
                    let untouched = a.first || nothing_taken(&state, key, a.attempts - 1);
                    phase = if stopping || !untouched && a.binding.kind != Kind::Read {
                        "unknown"
                    } else {
                        "unsent"
                    };
                    if untouched && !proposal_wait {
                        cutoff = timestamp(state.deadline)?;
                    }
                    (absent_since, delay) =
                        repeat(&e, "owner-unavailable", now, a.binding.retry_delay_seconds);
                    reason = Some(absent_since.as_str());
                }
            }
            Observation::Busy {
                retry_after_seconds,
                limit,
            } if acceptance.is_none() && a.mode == Mode::Dispatch => {
                // No attempt is spent, but the first handover stays on record.
                // Stopping asks the owner.
                let state = load(&tx, run).await?;
                let untouched = nothing_taken(&state, key, a.attempts - 1);
                phase = if stopping || !untouched {
                    "unknown"
                } else {
                    "unsent"
                };
                let wait;
                (absent_since, wait) = repeat(&e, "owner-busy", now, a.binding.retry_delay_seconds);
                if let Some(Value::String(name)) = limit.map(|limit| json!(limit)) {
                    absent_since = format!("{absent_since}:{name}");
                }
                reason = Some(absent_since.as_str());
                delay = wait.max(asked_wait(
                    retry_after_seconds,
                    Uuid::new_v4().as_u64_pair().1,
                ));
                // The time that the owner asked for is not taken from the
                // recovery time of an earlier request.
                if !proposal_wait && looks.is_none() {
                    let end = timestamp(state.deadline)?;
                    cutoff = if untouched {
                        end
                    } else {
                        postponed(&e, &a, delay, now, end)
                    };
                }
            }
            Observation::OtherAccount => {
                if unsent {
                    prepare_again(&tx, &a.request, proposal::selected(operation)).await?;
                    phase = "unsent";
                    cutoff = timestamp(load(&tx, run).await?.deadline)?;
                } else if closing {
                    (absent_since, delay) = settle_later(&e, OTHER_ACCOUNT, now, reconciliation);
                    reason = Some(absent_since.as_str());
                } else {
                    let wait;
                    (absent_since, wait) =
                        repeat(&e, OTHER_ACCOUNT, now, a.binding.retry_delay_seconds);
                    reason = Some(absent_since.as_str());
                    delay = wait;
                    if acceptance.is_none() {
                        // Whether to send again is decided by a lookup of the
                        // account that sent the earlier request.
                        phase = "unknown";
                        let end = timestamp(load(&tx, run).await?.deadline)?;
                        cutoff = postponed(&e, &a, delay, now, end);
                    }
                }
            }
            Observation::RecipientSignInMissing
                if acceptance.is_none() && a.mode == Mode::Dispatch =>
            {
                // The refusal is no attempt: the owner recorded nothing, and
                // it answers every copy of this request in the same way.
                tx.execute(
                    "UPDATE flow_effects SET first_handed_at=NULL,phase='unsent'
                    WHERE run_id=$1 AND step=$2",
                    &[&run, key],
                )
                .await?;
                return hold(tx, ticket, key, RECIPIENT_SIGN_IN_MISSING).await;
            }
            Observation::RecipientSignInChanged if acceptance.is_none() => {
                return hold(tx, ticket, key, RECIPIENT_SIGN_IN_CHANGED).await;
            }
            Observation::ConditionRefused
                if a.first
                    && a.mode == Mode::Dispatch
                    && a.binding.kind == Kind::Exclusive
                    && acceptance.is_none() =>
            {
                // Preserve the key for explicit reconciliation or settlement.
                // A changed membership must never trigger automatic resubmission.
                return hold(tx, ticket, key, "condition-refused").await;
            }
            Observation::Pending if proposal_wait && a.binding.kind == Kind::Read => {
                // A read on entry and every later read concern a single
                // submission. Neither creates a task or uses a send retry.
                phase = "reserved";
                let mut state = load(&tx, run).await?;
                if let Some(reasons) = state.holds.get_mut(key) {
                    if reasons.remove("unknown") {
                        if reasons.is_empty() {
                            state.holds.remove(key);
                        }
                        save(&tx, run, &state).await?;
                    }
                }
                if let Some(deadline) = deadline.filter(|d| *d <= now) {
                    let started = e
                        .get::<_, Option<DateTime<Utc>>>("leased_until")
                        .map(|until| Ok::<_, Error>(until - lease_time(&a.binding)?))
                        .transpose()?;
                    if started.is_some_and(|at| at >= deadline) {
                        terminal = Some((
                            "confirmed",
                            "committed",
                            json!({"status":"pending","deadline":deadline}),
                            json!({"status":"expired"}),
                        ));
                    } else {
                        delay = chrono::Duration::zero();
                    }
                }
            }
            Observation::Unknown if proposal_wait && a.binding.kind == Kind::Read => {
                if recheck && a.mode != Mode::Dispatch {
                    return hold(tx, ticket, key, "owner-unavailable").await;
                }
                phase = "unknown";
                reason = Some("unknown");
            }
            Observation::UntrustedKey => return hold(tx, ticket, key, UNTRUSTED_KEY).await,
            Observation::Rejected { code } => {
                let reason = code.map_or(OWNER_REFUSED.into(), |c| format!("{OWNER_REFUSED}:{c}"));
                return hold(tx, ticket, key, &reason).await;
            }
            Observation::Busy {
                retry_after_seconds,
                ..
            } if closing => {
                let wait;
                (absent_since, wait) = settle_later(&e, "owner-busy", now, reconciliation);
                reason = Some(absent_since.as_str());
                delay = wait.max(asked_wait(
                    retry_after_seconds,
                    Uuid::new_v4().as_u64_pair().1,
                ));
            }
            Observation::Unknown if closing => {
                (absent_since, delay) = settle_later(&e, "owner-unavailable", now, reconciliation);
                reason = Some(absent_since.as_str());
            }
            // The owner forgot the key or never knew it. A person decides.
            Observation::NoReceipt if closing => {
                return hold(tx, ticket, key, "unknown").await;
            }
            Observation::Unknown | Observation::NoReceipt | Observation::ConditionRefused => {
                let absent = matches!(observation, Observation::NoReceipt);
                if absent && (a.mode != Mode::Lookup || acceptance.is_some()) {
                    return hold(tx, ticket, key, "invalid-evidence").await;
                }
                let mut again = false;
                if (recheck || looks.is_some()) && absent && a.binding.kind != Kind::Read && !ending
                {
                    let mut state = load(&tx, run).await?;
                    // A document that is made twice has no second effect.
                    let harmless =
                        operation.activity == registry_flow_core::Activity::RenderDocument;
                    let taken = !harmless && !nothing_taken(&state, key, a.attempts);
                    // An answer that Flow could not accept says that the owner
                    // had the request, whatever it says now.
                    let answered = !harmless
                        && state
                            .holds
                            .get(key)
                            .is_some_and(|h| h.iter().any(|r| evidence_hold(r)));
                    let resend = state.resends.entry(key.clone()).or_default();
                    let by = resend.by.take();
                    let known = first_sent.is_none_or(|first| {
                        remembered(
                            operation.activity,
                            operation.recovery.keeps_every_key,
                            first,
                            a.binding.receipt_seconds,
                            now,
                        )
                    });
                    let possible = !answered
                        && operation.recovery.protection != registry_flow_core::Protection::None
                        && now.timestamp_millis() < state.deadline;
                    again = recheck && possible && (!taken || known && by.is_some());
                    resend.absent = possible && known && !again;
                    if again {
                        // The same request goes again under the same key, with
                        // the attempts and the time that were approved.
                        state.holds.remove(key);
                        resend.orders += u32::from(taken);
                        audit(
                            &tx,
                            run,
                            "send-again",
                            by.as_deref().unwrap_or("worker"),
                            json!({"key":key,"order":resend.orders,"mayHaveArrived":taken,
                                "ownerAnswer":"no-receipt"}),
                        )
                        .await?;
                        tx.execute(
                            "UPDATE flow_effects SET attempts=0 WHERE run_id=$1 AND step=$2",
                            &[&run, key],
                        )
                        .await?;
                        news(&tx, run).await?;
                        phase = if taken { "retryable" } else { "unsent" };
                        reason = taken.then_some("unknown");
                        cutoff = now + chrono::Duration::seconds(a.binding.recovery_seconds);
                        delay = chrono::Duration::zero();
                    }
                    save(&tx, run, &state).await?;
                }
                // The owner does not know the key, so waiting finds nothing.
                if looks.is_some() && !recheck && absent {
                    return hold(tx, ticket, key, "unknown").await;
                }
                // An order to check is answered by nobody now. Flow goes on
                // looking, and the order sends nothing later.
                let goes_on = looks.is_some() && matches!(observation, Observation::Unknown);
                if recheck && goes_on {
                    forget_order(&tx, run, key).await?;
                }
                if recheck
                    && !goes_on
                    && !again
                    && a.mode != Mode::Dispatch
                    && a.binding.kind != Kind::Read
                {
                    let reason = if now >= cutoff {
                        "recovery-expired"
                    } else if absent {
                        "unknown"
                    } else if matches!(observation, Observation::ConditionRefused) {
                        "condition-refused"
                    } else {
                        "owner-unavailable"
                    };
                    return hold(tx, ticket, key, reason).await;
                }
                if acceptance.is_none() && !again {
                    let retry = !ending
                        && (a.binding.kind == Kind::Read
                            || absent && a.binding.business_uniqueness)
                        && a.attempts < a.binding.maximum_attempts
                        && now < cutoff;
                    if !retry && a.binding.kind == Kind::Read && !stopping {
                        // Only the checked operation can designate a synthetic route.
                        // A missing receipt or a denial never does. An answer outside the
                        // approved form counts as no answer, because anything in front of
                        // the owner can give it.
                        let Some(status) = after_budget.filter(|_| {
                            !absent
                                && a.mode == Mode::Dispatch
                                && a.attempts == a.binding.maximum_attempts
                        }) else {
                            return hold(tx, ticket, key, "attempt-budget").await;
                        };
                        // A partner that changes its answers for good ends every run
                        // here, so the operator has to learn about it.
                        let (connection, operation) = a.request.operation.split_once('.').unzip();
                        tracing::warn!(
                            %run,
                            connection,
                            operation,
                            status,
                            attempts = a.attempts,
                            "a read got no usable answer, and the run goes on without it"
                        );
                        terminal = Some((
                            "confirmed",
                            "not-checked",
                            json!({"possibleDisclosure":true, "attempts":a.attempts}),
                            json!({"status":status}),
                        ));
                    } else {
                        phase = if retry { "retryable" } else { "unknown" };
                        reason = Some("unknown");
                    }
                }
            }
            Observation::Pending if acceptance.is_some() => {}
            // A lost settlement or lookup reply says nothing about commit.
            // Keep the original reservation and poll only its pinned owner.
            Observation::Pending if matches!(a.mode, Mode::Close | Mode::Lookup) => {
                phase = "unknown";
                reason = Some("unknown");
            }
            // The file has arrived and is still being checked. Only a lookup
            // follows, soon, because such a check takes seconds.
            Observation::Pending
                if operation.activity == registry_flow_core::Activity::StoreDocument =>
            {
                phase = "unknown";
                reason = Some("unknown");
                if looks.is_none() {
                    delay = delay.min(chrono::Duration::seconds(5));
                }
            }
            Observation::Denied => return hold(tx, ticket, key, "authority-denied").await,
            // The answers of the arms above that did not fit this request, and
            // those that no request here can get. Name each: an answer without
            // a way to end the run must not pass unseen.
            Observation::Expired { .. }
            | Observation::Closed { .. }
            | Observation::Pending
            | Observation::NotDispatched
            | Observation::Busy { .. }
            | Observation::ReturnUnavailable
            | Observation::Refused
            | Observation::RecipientIssuerUnknown
            | Observation::RecipientSignInMissing
            | Observation::RecipientSignInChanged
            | Observation::UploadRequired
            | Observation::Invalid => return hold(tx, ticket, key, "invalid-evidence").await,
        }

        let mut long_wait = None;
        if let Some((phase, disposition, evidence, output)) = terminal {
            if proposal::selected(operation) {
                if let Err(e) = proposal::record(&tx, &a.request, &evidence, &output).await {
                    return match e {
                        Error::Conflict | Error::Invalid => {
                            hold(tx, ticket, key, "evidence-conflict").await
                        }
                        other => Err(other),
                    };
                }
            }
            if a.request.protected.get("returnReview").is_some()
                && output["status"] == "changes-requested"
            {
                if let Err(e) =
                    returns::record(&tx, &a.request, operation, acceptance.as_ref(), &evidence)
                        .await
                {
                    return match e {
                        Error::Invalid | Error::Conflict => {
                            hold(tx, ticket, key, "evidence-conflict").await
                        }
                        other => Err(other),
                    };
                }
            }
            if prevented(&evidence, &a.request.operation_key) {
                free_business_key(&tx, run, key).await?;
            }
            let accepted = acceptance.map(serde_json::to_value).transpose()?;
            tx.execute(
                "UPDATE flow_effects SET phase=$3,disposition=$4,evidence=$5,output=$6,
                acceptance=coalesce(acceptance,$7),confirmed_at=clock_timestamp(),leased_until=NULL,next_check=NULL,reason=NULL,
                settled_revision=(SELECT revision+1 FROM flow_runs WHERE run_id=$1)
                WHERE run_id=$1 AND step=$2",
                &[&run, key, &phase, &disposition, &evidence, &output, &accepted],
            )
            .await?;
            tx.execute(
                "UPDATE flow_runs SET last_step=$2,revision=revision+1,checked_at=clock_timestamp()
                WHERE run_id=$1",
                &[&run, key],
            )
            .await?;
            audit(
                &tx,
                run,
                if disposition == "not-checked" {
                    "read-exhausted"
                } else if access_ended(&evidence) {
                    INACTIVE_DELIVERY
                } else if proposal_wait && output["status"] == "expired" {
                    "wait-expired"
                } else {
                    "owner-confirmed"
                },
                "worker",
                json!({"key":key,"disposition":disposition,
                "evidence":self.pseudonym("receipt",&digest(&evidence)?)?}),
            )
            .await?;
        } else {
            let over = if closing {
                closing_over(first_sent, &a.binding, acceptance.as_ref(), now)
            } else {
                now >= looks.unwrap_or(cutoff)
            };
            if over {
                if let Some(receipt) = &acceptance {
                    tx.execute("UPDATE flow_effects SET phase='accepted',acceptance=$3 WHERE run_id=$1 AND step=$2",
                        &[&run,key,&serde_json::to_value(receipt)?]).await?;
                }
                let reason = if other_account {
                    OTHER_ACCOUNT
                } else {
                    "recovery-expired"
                };
                return hold(tx, ticket, key, reason).await;
            }
            let end = if closing {
                now + delay
            } else {
                looks.unwrap_or(cutoff)
            };
            let mut next = next_check(now, delay, end, acceptance.as_ref());
            if let Some(deadline) = deadline.filter(|d| *d > now) {
                next = next.min(deadline);
            }
            if closing {
                reason = reason
                    .filter(|r| r.starts_with(SETTLING))
                    .or(Some(SETTLING));
            } else if stopping {
                // The stop came while this answer was on its way.
                reason = None;
            } else if reason == Some("unknown")
                || other_account && !(unsent || acceptance.is_some())
            {
                // A sibling may have been checking access outside its
                // transaction. Fence its send before releasing the run lock.
                let mut state = load(&tx, run).await?;
                if state
                    .holds
                    .entry(key.clone())
                    .or_default()
                    .insert("unknown".into())
                {
                    save(&tx, run, &state).await?;
                }
            }
            let accepted = acceptance.map(serde_json::to_value).transpose()?;
            let received = accepted.is_some() && e.get::<_, Option<Value>>("acceptance").is_none();
            if received {
                news(&tx, run).await?;
            }
            tx.execute(
                "UPDATE flow_effects SET phase=$3,acceptance=$4,recovery_until=$5,reason=$6,
                leased_until=NULL,next_check=$7,lease_epoch=lease_epoch+CASE WHEN $8 THEN 1 ELSE 0 END
                WHERE run_id=$1 AND step=$2",
                &[&run, key, &phase, &accepted, &cutoff, &reason, &next, &stale],
            )
            .await?;
            // An answer that changes nothing leaves no entry.
            if received
                || phase != e.get::<_, &str>("phase")
                || reason != e.get::<_, Option<&str>>("reason")
            {
                audit(
                    &tx,
                    run,
                    "owner-pending",
                    "worker",
                    json!({"key":key,"phase":phase}),
                )
                .await?;
            }
            long_wait = (reason.is_some_and(|reason| reason.starts_with(REPEATING))
                && next - now > chrono::Duration::hours(1))
            .then_some(next);
        }
        let turn = acknowledge(tx, ticket, &row).await?;
        if let Some(next) = long_wait {
            // Like the line of a held step, without an address or a value.
            tracing::warn!(
                %run,
                step = a.request.protected["step"].as_str(),
                next_check = %next.to_rfc3339(),
                "a step waits for its owner for more than an hour"
            );
        }
        Ok(turn)
    }
}

/// Nothing of this request ever left, so its preparation binds nobody. The
/// next turn prepares it under the account that Flow uses then.
async fn prepare_again(
    tx: &Transaction<'_>,
    request: &Invocation,
    submits_proposal: bool,
) -> Result<()> {
    let mut request = request.clone();
    let protected = request.protected.as_object_mut().ok_or(Error::Invalid)?;
    protected.remove("prepared");
    protected.remove("route");
    let value = serde_json::to_value(&request)?;
    tx.execute(
        "UPDATE flow_effects SET request=$3,request_digest=$4,first_handed_at=NULL
        WHERE run_id=$1 AND step=$2",
        &[&request.run, &request.step, &value, &digest(&value)?],
    )
    .await?;
    if submits_proposal {
        proposal::release(tx, &request).await?;
    }
    Ok(())
}

/// Whether the author drew a path for a register action that no longer fits the
/// record.
fn takes_conflict(op: &registry_flow_core::Operation) -> bool {
    op.activity == registry_flow_core::Activity::RunRegistryAction
        && op
            .outputs
            .get("status")
            .is_some_and(|status| status.accepts(&json!("conflict")))
}

/// The record changed before its action could be prepared. The register would
/// refuse the action as stale, so the process takes the path for a conflict.
/// Nothing was sent, so the business key is free for another round.
async fn superseded(
    tx: deadpool_postgres::Transaction<'_>,
    ticket: Ticket,
    effect: &Row,
    mut state: Execution,
) -> Result<Turn> {
    let run = ticket.run;
    let key: &str = effect.get("step");
    if clear_access_hold(&mut state, effect, true) {
        save(&tx, run, &state).await?;
    }
    free_business_key(&tx, run, key).await?;
    tx.execute(
        "UPDATE flow_effects SET phase='confirmed',disposition='committed',evidence=$3,output=$4,
        confirmed_at=clock_timestamp(),leased_until=NULL,next_check=NULL,reason=NULL,
        settled_revision=(SELECT revision+1 FROM flow_runs WHERE run_id=$1)
        WHERE run_id=$1 AND step=$2",
        &[
            &run,
            &key,
            &json!({"notDispatched":true,"condition":RECORD_CHANGED}),
            &json!({"status":"conflict"}),
        ],
    )
    .await?;
    tx.execute(
        "UPDATE flow_runs SET last_step=$2,revision=revision+1,checked_at=clock_timestamp()
        WHERE run_id=$1",
        &[&run, &key],
    )
    .await?;
    audit(&tx, run, RECORD_CHANGED, "worker", json!({"key":key})).await?;
    commit(tx, ticket, Turn::Continue).await
}

/// The execution that follows a replaced one may sleep until the lease of the
/// replaced one ends. It reads the ledger again now.
async fn wake_successor(tx: &Transaction<'_>, row: &Row) -> Result<()> {
    let generation: i64 = row.get("generation");
    let part = format!("wake:{generation}:{}", Uuid::new_v4());
    crate::db::intent(tx, row.get("run_id"), &part).await
}

/// End a lease under which nothing was sent. The epoch names this lease
/// alone: an earlier request that may have left keeps its phase and is only
/// looked up, and a lease that another execution took since then stays. A
/// check that was planned for the end of this lease is due now.
async fn give_back(tx: &Transaction<'_>, row: &Row, key: &str, epoch: i64) -> Result<()> {
    let given = tx
        .execute(
            "UPDATE flow_effects SET leased_until=NULL,
             next_check=CASE WHEN next_check=leased_until THEN clock_timestamp() ELSE next_check END
             WHERE run_id=$1 AND step=$2
             AND lease_epoch=$3 AND leased_until IS NOT NULL AND disposition IS NULL",
            &[&row.get::<_, Uuid>("run_id"), &key, &epoch],
        )
        .await?;
    if given == 1 {
        wake_successor(tx, row).await?;
    }
    Ok(())
}

async fn acknowledge(
    tx: deadpool_postgres::Transaction<'_>,
    ticket: Ticket,
    row: &Row,
) -> Result<Turn> {
    if let Some(turn) = fence(row, ticket).or(cached(&tx, ticket).await?) {
        tx.commit().await?;
        return Ok(turn);
    }
    commit(tx, ticket, Turn::Continue).await
}

/// An order to send again counts for one answer of the owner.
async fn forget_order(tx: &Transaction<'_>, run: Uuid, key: &str) -> Result<()> {
    let mut state = load(tx, run).await?;
    let given = state
        .resends
        .get_mut(key)
        .and_then(|resend| resend.by.take());
    if given.is_some() {
        save(tx, run, &state).await?;
    }
    Ok(())
}

/// Keep the operation for an operator. The log names the run, the step of the
/// author and the reason, so that somebody learns of it without a query. It
/// never names an address, a value or the key of the operation.
async fn hold(
    tx: deadpool_postgres::Transaction<'_>,
    ticket: Ticket,
    key: &str,
    reason: &str,
) -> Result<Turn> {
    let run = ticket.run;
    let known = reason.split_once(':').map_or(reason, |(known, _)| known);
    debug_assert!(HOLDS.contains(&known), "a way out is missing: {known}");
    let mut state = load(&tx, run).await?;
    // An order that ends in a hold sends nothing later.
    if let Some(resend) = state.resends.get_mut(key) {
        resend.by = None;
    }
    state
        .holds
        .entry(key.into())
        .or_default()
        .insert(reason.into());
    save(&tx, run, &state).await?;
    news(&tx, run).await?;
    // After a close the mark stays, so that only a person asks once more.
    let step: Option<String> = tx
        .query_opt(
            "UPDATE flow_effects SET reason=CASE WHEN starts_with(reason,$4) THEN $4 ELSE $3 END,
             leased_until=NULL,next_check=NULL
             WHERE run_id=$1 AND step=$2 RETURNING request #>> '{protected,step}'",
            &[&run, &key, &reason, &SETTLING],
        )
        .await?
        .and_then(|effect| effect.get(0));
    let mut detail = json!({"key":key,"reason":reason});
    if reason == "acceptance-mismatch" {
        // A subsequent failed recheck cannot manufacture the original
        // timestamp when the earlier audit is unavailable.
        detail["checkedSendDeadline"] = json!(true);
    }
    audit(&tx, run, "held", "worker", detail).await?;
    let turn = if let Some(turn) = cached(&tx, ticket).await? {
        tx.commit().await?;
        turn
    } else {
        commit(tx, ticket, Turn::Continue).await?
    };
    tracing::warn!(%run, step, reason, "a step is held for an operator");
    Ok(turn)
}
