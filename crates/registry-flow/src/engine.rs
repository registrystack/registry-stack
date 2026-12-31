// SPDX-License-Identifier: Apache-2.0

use crate::{
    db::{audit, intent, watch_disconnect},
    worker::execution::checked_request,
    Error, Flow, Result, ENGINE_VERSION, INTERPRETER_VERSION, INTERPRETER_VERSION_V2,
};
use duroxide::{
    runtime::{
        registry::{ActivityRegistry, VersionPolicy},
        Runtime, RuntimeOptions,
    },
    Client, OrchestrationContext, OrchestrationRegistry, OrchestrationStatus, PruneOptions,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    collections::{HashMap, HashSet},
    future::Future,
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant},
};
use tokio_postgres::Transaction;
use uuid::Uuid;

const PROCESS: &str = "RegistryFlow";
const ACTIVITY: &str = "flow-advance-v1";
const FINALIZE: &str = "flow-finalize-v1";
const TRIM: &str = "flow-trim-v1";
const WAKE: &str = "flow-wake-v1";

/// Activities in one history before the run continues in a new one. The
/// number belongs to the interpreter version: a replay must change histories
/// at the same place.
pub(crate) const HISTORY_TURNS: i64 = 32;
/// How long an activity repeats its work while the database is away. A
/// restart of the database fits. A longer absence ends the execution, and
/// the sweep starts its successor.
const RECONNECT: Duration = Duration::from_secs(60);
/// A replaced execution made progress if it finished this many activities.
const PROGRESS_TURNS: i64 = 8;
/// The delay of each replacement without progress in between. After the last
/// one the run waits for an operator.
const REPLACEMENT_DELAY_SECONDS: [i64; 3] = [0, 60, 300];
/// This many replacements within an hour make the next ones wait, however
/// much each execution did. Within a day they make the run call for a person.
/// Neither blocks it, because a database that is away often looks the same.
pub(crate) const OFTEN: i64 = 6;
/// The first pause of a run that is replaced often. Each further one is twice
/// as long up to an hour, until an execution has lived for an hour.
const PAUSE_SECONDS: i64 = 300;
const HOUR_SECONDS: i64 = 3600;
/// The replacements of an open run `r` within a day, counted with its last start.
/// Nothing once a step was confirmed or a day has passed since then.
pub(crate) const RESTARTS: &str = "(SELECT o.attempt-1 FROM flow_outbox o
    WHERE o.run_id=r.run_id AND o.intent='start:'||r.generation
      AND (o.state='pending' OR o.delivered_at>clock_timestamp()-interval '1 day'
        AND NOT EXISTS (SELECT 1 FROM flow_effects e
          WHERE e.run_id=r.run_id AND e.confirmed_at>o.delivered_at)))";

/// A run that has done nothing for this long beyond the permitted delay, and
/// that this process has seen unchanged for this long, is stalled. A call of
/// an owner takes a minute at most.
pub(crate) const STALLED: Duration = Duration::from_secs(600);
/// The limit of one step of the sweep. A statement of the ledger has its own
/// shorter one, a call of the engine provider has none.
const STEP: Duration = Duration::from_secs(60);
/// Steps in a row without a database connection that end a sweep early.
const LOST_STEPS: u8 = 3;
/// A step that fails only after this long has met a time limit. As many of
/// them in a row leave the rest of the runs to the next sweep.
const SLOW: Duration = Duration::from_secs(10);

// $1 is the permitted delay in milliseconds.
const LATE: &str = "COALESCE(wait_revision=revision
    AND check_expected_at+($1::bigint*interval '1 millisecond')<clock_timestamp(),false)";

// Keep registration, activation and the worker on the same exact pairs.
// The definition interpreter evolves separately from Duroxide replay.
const SUPPORTED: &[(&str, &str)] = &[
    (ENGINE_VERSION, INTERPRETER_VERSION),
    (ENGINE_VERSION, INTERPRETER_VERSION_V2),
];

/// Interpreter versions of earlier history forms. Their ledgers are refused.
pub(crate) const RETIRED: &[&str] = &["2.0.0"];

pub(crate) fn supported(engine: &str, interpreter: &str) -> bool {
    SUPPORTED.contains(&(engine, interpreter))
}

pub(crate) fn recorded(row: &tokio_postgres::Row) -> Option<&str> {
    let interpreter = row.get("interpreter_version");
    supported(row.get("engine_version"), interpreter).then_some(interpreter)
}

fn registry() -> OrchestrationRegistry {
    let mut builder = OrchestrationRegistry::builder();
    for &(_, version) in SUPPORTED {
        builder = builder.register_versioned_typed(PROCESS, version, orchestrate);
    }
    let registry = builder.build();
    // Duroxide defaults to Latest for an unversioned start. Flow has never
    // issued one. Resolve such a message to no registration, never to v2.
    registry.set_version_policy(
        PROCESS,
        VersionPolicy::Exact("0.0.0".parse().expect("static semver")),
    );
    registry
}

#[derive(Clone, Copy, Serialize, Deserialize)]
pub(crate) struct Ticket {
    pub run: Uuid,
    pub generation: i64,
    pub invocation: i64,
}

impl Ticket {
    pub(crate) fn instance(self) -> String {
        if self.generation == 1 {
            self.run.to_string()
        } else {
            format!("{}-{}", self.run, self.generation)
        }
    }
}

#[derive(Clone, Copy, Serialize, Deserialize)]
pub(crate) enum Turn {
    Continue,
    /// Milliseconds from now. Only the first interpreter records this form.
    Wait(u64),
    /// The end of the wait in milliseconds of the Unix time of this host.
    Until(i64),
    Blocked,
    Finalize,
    Done(Uuid),
    Fenced,
}

// Replay contains only opaque IDs, control outcomes, elapsed durations and
// the times at which waits end. Do not read a package, mutable configuration
// or database here, and let no decision depend on a clock.
// The ledger holds everything a run needs, so a new history starts from the
// ticket alone. Unread wakes move along with it.
async fn orchestrate(
    ctx: OrchestrationContext,
    mut ticket: Ticket,
) -> std::result::Result<Option<Uuid>, String> {
    let mut activity = ACTIVITY;
    let version = ctx.orchestration_version();
    let first = ticket.invocation;
    loop {
        if version != INTERPRETER_VERSION
            && ticket.invocation - first >= HISTORY_TURNS
            && activity == ACTIVITY
        {
            ctx.schedule_activity_typed::<_, ()>(TRIM, &ticket).await?;
            // An unversioned successor would resolve to no registration.
            return ctx
                .continue_as_new_versioned(
                    version,
                    serde_json::to_string(&ticket).map_err(|e| e.to_string())?,
                )
                .await
                .map(|_never_resolves| None);
        }
        let turn: Turn = ctx.schedule_activity_typed(activity, &ticket).await?;
        ticket.invocation += 1;
        activity = ACTIVITY;
        match turn {
            Turn::Continue => {}
            Turn::Wait(ms) => wait(&ctx, ms).await,
            // The engine adds the delay to the same clock at once. A replay
            // keeps the recorded timer and ignores the delay.
            Turn::Until(end) => {
                let left = end.saturating_sub(chrono::Utc::now().timestamp_millis());
                wait(&ctx, left.max(0) as u64).await;
            }
            Turn::Blocked => {
                ctx.dequeue_event(WAKE).await;
            }
            Turn::Finalize => activity = FINALIZE,
            Turn::Done(receipt) => return Ok(Some(receipt)),
            Turn::Fenced => return Ok(None),
        }
    }
}

/// Both nudges only schedule a fresh read of the ledger.
async fn wait(ctx: &OrchestrationContext, ms: u64) {
    match ctx
        .select2(
            ctx.dequeue_event(WAKE),
            ctx.schedule_timer(Duration::from_millis(ms)),
        )
        .await
    {
        duroxide::Either2::First(_) | duroxide::Either2::Second(()) => {}
    }
}

pub struct Engine {
    runtime: Arc<Runtime>,
    client: Client,
    flow: Flow,
    margin_ms: i64,
    /// Overdue runs with the revision and the time of their first sight.
    pub(crate) overdue: Mutex<HashMap<Uuid, (i64, Instant)>>,
    /// Writes without an answer that this process has already reported.
    unsettled: Mutex<HashSet<String>>,
    /// Ended runs whose history could not be erased, the one tried last at
    /// the end, and whether the log has named them.
    kept: Mutex<Vec<(Uuid, bool)>>,
    /// Where the next sweep takes up the outbox and the runs, after one that
    /// met too many time limits.
    turn: Mutex<[Uuid; 2]>,
}

#[derive(Clone, Copy, Default, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Sweep {
    pub delivered: usize,
    pub replaced: usize,
    pub interrupted: usize,
    pub unavailable: usize,
    pub audit_exported: usize,
    /// Runs that the engine calls running although nothing moves them, and
    /// that no new execution could take up.
    pub stalled: usize,
    pub stalled_seconds: i64,
    /// Writes that may have arrived, where only a person can find out.
    pub unsettled: usize,
    /// Runs that were restarted often within a day.
    pub restarted: usize,
    /// Ended runs whose history is due but could not be erased.
    pub kept: usize,
    #[serde(skip)]
    lost: u8,
    #[serde(skip)]
    slow: u8,
}

impl Sweep {
    /// One step for one run or one table. A step that fails or hangs is left
    /// to the next sweep and keeps no other from its turn. Without a database
    /// the sweep ends early.
    async fn step<T>(&mut self, work: impl Future<Output = Result<T>>) -> Result<Option<T>> {
        let limited = async {
            tokio::time::timeout(STEP, work)
                .await
                .unwrap_or(Err(Error::Unavailable))
        };
        let began = Instant::now();
        let (result, lost) = watch_disconnect(limited).await;
        self.slow = if result.is_err() && began.elapsed() >= SLOW {
            self.slow + 1
        } else {
            0
        };
        self.lost = if lost && result.is_err() {
            self.lost + 1
        } else {
            0
        };
        match result {
            Ok(value) => Ok(Some(value)),
            Err(error) if self.lost >= LOST_STEPS => Err(error),
            Err(_left_to_the_next_sweep) => {
                self.unavailable += 1;
                Ok(None)
            }
        }
    }
}

/// The rows after the one where an earlier sweep stopped come first.
fn take_up(rows: &mut [tokio_postgres::Row], after: Uuid) {
    rows.sort_by_key(|row| row.get::<_, Uuid>(0));
    let first = rows.partition_point(|row| row.get::<_, Uuid>(0) <= after);
    rows.rotate_left(first);
}

enum Repair {
    None,
    /// With the number of restarts if the run calls for a person from now on.
    Replaced(Option<i64>),
    Interrupted,
}

/// Interrupt only the observed generation and revision. Both the sweeper and
/// a resumed worker use this fence, including the first tick after downtime.
pub(crate) async fn interrupt(
    tx: &Transaction<'_>,
    ticket: Ticket,
    revision: i64,
    overdue: bool,
) -> Result<bool> {
    let changed = tx
        .execute(
            "UPDATE flow_runs SET interrupted=true,state='blocked',
         reason='execution-interrupted',revision=revision+1 WHERE run_id=$1 AND generation=$2
         AND revision=$3 AND ended_at IS NULL AND NOT interrupted",
            &[&ticket.run, &ticket.generation, &revision],
        )
        .await?
        == 1;
    if changed {
        audit(
            tx,
            ticket.run,
            "execution-interrupted",
            "worker",
            json!({"overdue":overdue}),
        )
        .await?;
    }
    Ok(changed)
}

/// Continue a run whose execution ended or stalled without it, for example
/// because the engine could not commit a turn. The successor reads the
/// ledger, which alone decides whether a request is sent, looked up or closed.
/// Return nothing when only an operator may go on.
async fn replace(
    flow: &Flow,
    tx: &Transaction<'_>,
    ticket: Ticket,
    revision: i64,
) -> Result<Option<Repair>> {
    let Some(run) = tx
        .query_opt(
            &format!(
                "SELECT activation_id,(SELECT count(*) FROM flow_activity_receipts a
                   WHERE a.run_id=r.run_id AND a.generation=r.generation) AS turns,
                   {RESTARTS} AS restarts
                FROM flow_runs r WHERE run_id=$1 AND generation=$2 AND revision=$3
                  AND ended_at IS NULL AND NOT interrupted FOR UPDATE"
            ),
            &[&ticket.run, &ticket.generation, &revision],
        )
        .await?
    else {
        return Ok(Some(Repair::None));
    };
    // A write that may have left and has no owner to ask needs a person. So
    // does a request that the installed procedure no longer explains.
    let Some(plan) = flow.plans.get(&run.get::<_, Uuid>("activation_id")) else {
        return Ok(None);
    };
    for effect in tx
        .query(
            "SELECT * FROM flow_effects WHERE run_id=$1 AND occurrence_id IS NOT NULL
             AND disposition IS NULL AND first_handed_at IS NOT NULL",
            &[&ticket.run],
        )
        .await?
    {
        let settlement = checked_request(&effect, ticket.run)
            .ok()
            .and_then(|request| Some(request.selected(plan.as_ref())?.recovery.settlement));
        if settlement.is_none_or(|by| by == Some(registry_flow_core::Settlement::Manual)) {
            return Ok(None);
        }
    }
    // A pause counts as long as the execution after it lived less than an hour.
    // An operator who reconciles the run starts the count again.
    let past = tx
        .query_one(
            "SELECT count(*) FILTER (WHERE recorded_at>clock_timestamp()-interval '1 hour') AS hour,
               count(*) FILTER (WHERE recorded_at>clock_timestamp()-interval '1 day') AS day,
               max((detail->>'repeats')::bigint) FILTER (WHERE last) AS repeats,
               COALESCE(max(pause) FILTER (WHERE last AND recorded_at
                 +(pause+$3)*interval '1 second'>clock_timestamp()),0) AS pause
             FROM (SELECT *,(detail->>'generation')::bigint=$2 AS last,
                 COALESCE((detail->>'pauseSeconds')::bigint,0) AS pause
               FROM flow_audit_intents WHERE run_id=$1 AND action='execution-replaced'
                 AND recorded_at>COALESCE((SELECT max(recorded_at) FROM flow_audit_intents
                   WHERE run_id=$1 AND action='reconcile'),'-infinity')) a",
            &[&ticket.run, &ticket.generation, &HOUR_SECONDS],
        )
        .await?;
    let repeats = match past.get::<_, Option<i64>>("repeats") {
        Some(repeats) if run.get::<_, i64>("turns") < PROGRESS_TURNS => repeats + 1,
        _ => 0,
    };
    let Some(delay) = usize::try_from(repeats)
        .ok()
        .and_then(|n| REPLACEMENT_DELAY_SECONDS.get(n))
    else {
        return Ok(None);
    };
    let pause = match past.get::<_, i64>("pause") {
        0 if past.get::<_, i64>("hour") + 1 < OFTEN => 0,
        0 => PAUSE_SECONDS,
        pause => (pause * 2).min(HOUR_SECONDS),
    };
    let restarts = past.get::<_, i64>("day") + 1;
    let known = run.get::<_, Option<i32>>("restarts").unwrap_or(0);
    let generation = ticket.generation + 1;
    tx.execute(
        "UPDATE flow_runs SET generation=$2,started_at=NULL,
        check_expected_at=NULL,wait_revision=NULL WHERE run_id=$1",
        &[&ticket.run, &generation],
    )
    .await?;
    // A person who decides about the run learns nothing from a new execution.
    crate::worker::quiet(tx, ticket.run, false).await?;
    // An execution that is not quite over ends at the generation fence.
    intent(tx, ticket.run, &format!("retire:{}", ticket.generation)).await?;
    let start = format!("start:{generation}");
    intent(tx, ticket.run, &start).await?;
    tx.execute(
        "UPDATE flow_outbox SET next_attempt_at=clock_timestamp()+$3::bigint*interval '1 second',
           attempt=least($4::bigint+1,1000) WHERE run_id=$1 AND intent=$2",
        &[&ticket.run, &start, delay.max(&pause), &restarts],
    )
    .await?;
    audit(
        tx,
        ticket.run,
        "execution-replaced",
        "worker",
        json!({"generation":generation,"repeats":repeats,"pauseSeconds":pause}),
    )
    .await?;
    let often = restarts >= OFTEN && i64::from(known) < OFTEN;
    Ok(Some(Repair::Replaced(often.then_some(restarts))))
}

/// A stop longer than the permitted delay leaves appointments behind. Their
/// runs go on with the next check, so say once how many there are.
async fn report_late(flow: &Flow, margin_ms: i64) -> Result<()> {
    let row = flow
        .db
        .client()
        .await?
        .query_one(
            &format!(
                "SELECT count(*),
                COALESCE(max(extract(epoch FROM clock_timestamp()-check_expected_at)),0)::bigint
                FROM flow_runs WHERE ended_at IS NULL AND NOT interrupted
                  AND started_at IS NOT NULL AND interpreter_version=$2 AND {LATE}"
            ),
            &[&margin_ms, &INTERPRETER_VERSION_V2],
        )
        .await?;
    let runs: i64 = row.get(0);
    if runs > 0 {
        tracing::warn!(
            runs,
            late_seconds = row.get::<_, i64>(1),
            "Checks are due for longer than the permitted delay. Their runs go on now."
        );
    }
    Ok(())
}

/// While the database is away the engine reports each failed poll, several
/// times a second. Keep the first lines of each kind and drop the others
/// until the next minute.
pub(crate) fn limit_log() -> impl Fn(&tracing::Metadata<'_>) -> bool {
    const LINES: u32 = 10;
    const MINUTE: Duration = Duration::from_secs(60);
    let seen = Mutex::new(HashMap::new());
    move |line| {
        if !line.is_event() || !line.target().starts_with("duroxide") {
            return true;
        }
        let mut seen = seen.lock().unwrap_or_else(PoisonError::into_inner);
        let (since, lines) = seen
            .entry(line.callsite())
            .or_insert_with(|| (Instant::now(), 0));
        if since.elapsed() >= MINUTE {
            (*since, *lines) = (Instant::now(), 0);
        }
        *lines += 1;
        *lines <= LINES
    }
}

fn startup_unavailable(_engine_not_running: duroxide::runtime::RuntimeStartError) -> Error {
    Error::Unavailable
}

// Provider errors can contain private instance history and database details.
pub(crate) fn provider_unavailable(_private_cause: duroxide::ClientError) -> Error {
    Error::Unavailable
}

impl Engine {
    pub async fn start(flow: Flow, maximum_delay: Duration) -> Result<Self> {
        let margin_ms = i64::try_from(maximum_delay.as_millis()).map_err(|_| Error::Invalid)?;
        if margin_ms == 0 {
            return Err(Error::Invalid);
        }
        let provider = flow.db.provider(false).await?;
        let mut builder = ActivityRegistry::builder();
        for (name, finalizing) in [(ACTIVITY, false), (FINALIZE, true)] {
            let handler = flow.clone();
            builder = builder.register_typed(name, move |ctx, ticket: Ticket| {
                let handler = handler.clone();
                async move {
                    if ctx.instance_id() != ticket.instance() || ctx.orchestration_name() != PROCESS
                    {
                        return Err(Error::Incompatible.to_string());
                    }
                    // An error ends the execution. A finished activity or an
                    // open lease makes the repetition safe. A stop cuts this
                    // loop off, and the engine delivers the activity again.
                    let began = Instant::now();
                    let mut pause = Duration::from_millis(250);
                    loop {
                        let work = handler.tick(
                            ticket,
                            finalizing,
                            margin_ms,
                            ctx.orchestration_version(),
                        );
                        match watch_disconnect(work).await {
                            (Err(Error::Unavailable), true) if began.elapsed() < RECONNECT => {
                                tokio::time::sleep(pause).await;
                                pause = (pause * 2).min(Duration::from_secs(5));
                            }
                            (result, _) => return result.map_err(|e| e.to_string()),
                        }
                    }
                }
            });
        }
        let (ledger, client) = (flow.clone(), Client::new(provider.clone()));
        builder = builder.register_typed(TRIM, move |_ctx, ticket: Ticket| {
            let (ledger, client) = (ledger.clone(), client.clone());
            async move {
                // What remains is removed at the next change of history.
                let pruned = client
                    .prune_executions(&ticket.instance(), PruneOptions::default())
                    .await
                    .map(drop)
                    .map_err(provider_unavailable);
                let trimmed = ledger.db.trim_receipts(ticket, HISTORY_TURNS).await;
                if pruned.and(trimmed).is_err() {
                    tracing::warn!(run = %ticket.run, "The finished history of a run was not removed");
                }
                Ok(())
            }
        });
        report_late(&flow, margin_ms).await?;
        let registry = registry();
        let runtime = Runtime::prepare(
            provider.clone(),
            builder.build(),
            registry,
            RuntimeOptions::default(),
        )
        .map_err(startup_unavailable)?;
        runtime
            .clone()
            .start_execution()
            .await
            .map_err(startup_unavailable)?;
        Ok(Self {
            runtime,
            client: Client::new(provider),
            flow,
            margin_ms,
            overdue: Mutex::default(),
            unsettled: Mutex::default(),
            kept: Mutex::default(),
            turn: Mutex::default(),
        })
    }

    pub async fn stop(&self) -> Result<()> {
        self.runtime
            .clone()
            .shutdown_with_grace(Duration::from_secs(5))
            .await
            .map_err(|_shutdown_failed| Error::Unavailable)?;
        Ok(())
    }

    /// The state recorded for the current execution answers without reading
    /// its history. The provider stores the end of an execution, its state and
    /// the start of its successor in one transaction, so a continued one is
    /// always followed by another.
    async fn running(&self, instance: &str) -> Result<bool> {
        if let Ok(info) = self.client.get_instance_info(instance).await {
            return Ok(matches!(info.status.as_str(), "Running" | "ContinuedAsNew"));
        }
        // The provider reports a missing instance like any other failure.
        // Only an empty history confirms it.
        let status = self
            .client
            .get_orchestration_status(instance)
            .await
            .map_err(provider_unavailable)?;
        Ok(matches!(status, OrchestrationStatus::Running { .. }))
    }

    /// The outbox holds only a start or a nudge. Both tolerate redelivery.
    /// No transaction spans a provider call. Pending starts look up the same
    /// instance first, including after a lost enqueue acknowledgement.
    async fn relay(
        &self,
        ticket: Ticket,
        part: &str,
        obsolete: bool,
        version: Option<&str>,
    ) -> Result<bool> {
        let instance = ticket.instance();
        if obsolete && part.starts_with("retire:") {
            if self.running(&instance).await? {
                self.client
                    .enqueue_event(&instance, WAKE, "")
                    .await
                    .map_err(provider_unavailable)?;
            }
            if version == Some(INTERPRETER_VERSION_V2) {
                self.flow.db.erase_replaced(&self.client, ticket).await?;
            }
        } else if !obsolete {
            let version = version.ok_or(Error::Incompatible)?;
            if part.starts_with("start:") {
                let observed = self
                    .client
                    .get_orchestration_status(&instance)
                    .await
                    .map_err(provider_unavailable)?;
                if observed == OrchestrationStatus::NotFound {
                    self.client
                        .start_orchestration_versioned_typed(instance, PROCESS, version, ticket)
                        .await
                        .map_err(provider_unavailable)?;
                    // Queue acceptance is not evidence that the worker has
                    // started. Leave pending until history confirms the start.
                    self.flow.db.client().await?.execute("UPDATE flow_outbox SET next_attempt_at=clock_timestamp()+interval '1 second'
                        WHERE run_id=$1 AND intent=$2 AND state='pending'",&[&ticket.run,&part]).await?;
                    return Ok(false);
                }
            } else {
                if !self.running(&instance).await? {
                    return Ok(false);
                }
                self.client
                    .enqueue_event(instance, WAKE, "")
                    .await
                    .map_err(provider_unavailable)?;
            }
        }
        let mut client = self.flow.db.client().await?;
        let tx = client.transaction().await?;
        if !obsolete && part.starts_with("start:") {
            tx.execute(
                "UPDATE flow_runs SET started_at=COALESCE(started_at,clock_timestamp())
                WHERE run_id=$1 AND generation=$2",
                &[&ticket.run, &ticket.generation],
            )
            .await?;
        }
        let changed = tx
            .execute(
                "UPDATE flow_outbox SET state='delivered',attempt=greatest(attempt,1),
            delivered_at=clock_timestamp(),next_attempt_at=NULL WHERE run_id=$1 AND intent=$2 AND state='pending'",
                &[&ticket.run, &part],
            )
            .await?;
        tx.commit().await?;
        Ok(changed == 1)
    }

    /// Invoked on startup and once per recovery interval. Only the engine
    /// fires process timers. Work without an execution is fenced, never
    /// advanced, and so is overdue work of the first interpreter. The second
    /// interpreter gets a new execution as long as that can help.
    pub async fn sweep(&self) -> Result<Sweep> {
        // All steps together are too large for the stack of a caller.
        Box::pin(self.sweep_once()).await
    }

    async fn sweep_once(&self) -> Result<Sweep> {
        let mut report = Sweep::default();
        report.step(crate::schedule::sweep(&self.flow)).await?;
        let mut pending = self
            .flow
            .db
            .client()
            .await?
            .query(
                "SELECT o.run_id,intent,r.generation,
            r.ended_at IS NOT NULL OR r.interrupted, r.engine_version, r.interpreter_version
            FROM flow_outbox o JOIN flow_runs r USING(run_id)
            WHERE o.state='pending' AND next_attempt_at<=clock_timestamp()
            ORDER BY next_attempt_at LIMIT 128",
                &[],
            )
            .await?;
        let [outbox, turn] = *self.turn.lock().unwrap_or_else(PoisonError::into_inner);
        take_up(&mut pending, outbox);
        for row in pending {
            let part: String = row.get(1);
            let generation = part
                .split(':')
                .nth(1)
                .and_then(|s| s.parse::<i64>().ok())
                .ok_or(Error::Incompatible)?;
            let ticket = Ticket {
                run: row.get(0),
                generation,
                invocation: 1,
            };
            let relayed = report
                .step(self.relay(
                    ticket,
                    &part,
                    row.get::<_, bool>(3) || generation != row.get::<_, i64>(2),
                    recorded(&row),
                ))
                .await?;
            report.delivered += usize::from(relayed == Some(true));
            if report.slow >= LOST_STEPS {
                self.turn.lock().unwrap_or_else(PoisonError::into_inner)[0] = ticket.run;
                break;
            }
        }
        report.slow = 0;
        // An activity in progress has no appointment, only its start. The
        // same is left when the engine loses the nudge after a command.
        let mut runs = self
            .flow
            .db
            .client()
            .await?
            .query(
                &format!(
                    "SELECT run_id,generation,revision,interpreter_version,{LATE},
                    extract(epoch FROM clock_timestamp()-COALESCE(check_expected_at,
                      CASE WHEN state<>'blocked' THEN COALESCE(checked_at,started_at) END))::bigint
                    FROM flow_runs WHERE ended_at IS NULL AND NOT interrupted
                      AND started_at IS NOT NULL"
                ),
                &[&self.margin_ms],
            )
            .await?;
        take_up(&mut runs, turn);
        let stalled = self.stalled(&runs);
        for row in runs {
            let ticket = Ticket {
                run: row.get(0),
                generation: row.get(1),
                invocation: 1,
            };
            let second = row.get::<_, &str>(3) == INTERPRETER_VERSION_V2;
            let overdue = if second {
                stalled.contains(&ticket.run)
            } else {
                row.get(4)
            };
            let repair = report
                .step(self.repair(ticket, row.get(2), second, overdue))
                .await?;
            match repair {
                Some(Repair::Replaced(_)) => report.replaced += 1,
                Some(Repair::Interrupted) => report.interrupted += 1,
                Some(Repair::None) | None if second && overdue => {
                    report.stalled += 1;
                    report.stalled_seconds = report.stalled_seconds.max(row.get(5));
                }
                Some(Repair::None) | None => {}
            }
            if report.slow >= LOST_STEPS {
                self.turn.lock().unwrap_or_else(PoisonError::into_inner)[1] = ticket.run;
                break;
            }
        }
        if let Some(n) = report.step(self.restarted()).await? {
            report.restarted = n;
        }
        if let Some(n) = report.step(self.unsettled()).await? {
            report.unsettled = n;
        }
        if let Some(n) = report.step(self.flow.export_audit()).await? {
            report.audit_exported = n;
        }
        report.step(self.flow.db.expire()).await?;
        self.erase_histories(&mut report).await?;
        *self
            .flow
            .swept
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = (Instant::now(), report);
        Ok(report)
    }

    /// Each ended run is a step of its own, so one that fails keeps no other
    /// from its turn. If all of them fail, the cause may not be in the runs:
    /// the pass names none and counts as one failed step, unless the log has
    /// named them all before. The next pass begins with other runs.
    async fn erase_histories(&self, report: &mut Sweep) -> Result<()> {
        let mut kept = self
            .kept
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let due = report.step(self.flow.db.due_histories(&mut kept)).await?;
        let mut pass = Sweep::default();
        let mut left = Vec::new();
        let mut answered = false;
        for (run, generations) in due.unwrap_or_default() {
            let erasure = self.flow.db.erase_history(&self.client, run, generations);
            match pass.step(erasure).await? {
                Some(None) => {
                    answered = true;
                    kept.retain(|(id, _)| *id != run);
                }
                Some(running) => {
                    answered = true;
                    left.push((run, running));
                }
                None => left.push((run, None)),
            }
            if pass.slow >= LOST_STEPS {
                break;
            }
        }
        if !answered && left.iter().any(|(run, _)| !kept.contains(&(*run, true))) {
            report.unavailable += 1;
        }
        for (run, running) in left {
            let named = kept.contains(&(run, true));
            kept.retain(|(id, _)| *id != run);
            kept.push((run, named || answered));
            match running {
                _ if named || !answered => {}
                Some(generation) => tracing::warn!(
                    %run,
                    generation,
                    "The history of an ended run stays, because the engine still calls this execution running"
                ),
                None => tracing::warn!(
                    %run,
                    "The history of an ended run stays, because its erasure failed. The database log has the cause"
                ),
            }
        }
        report.kept = kept.iter().filter(|(_, named)| *named).count();
        *self.kept.lock().unwrap_or_else(PoisonError::into_inner) = kept;
        Ok(())
    }

    async fn restarted(&self) -> Result<usize> {
        let runs: i64 = self
            .flow
            .db
            .client()
            .await?
            .query_one(
                &format!(
                    "SELECT count(*) FROM flow_runs r
                    WHERE ended_at IS NULL AND NOT interrupted AND {RESTARTS}>=$1::bigint"
                ),
                &[&OFTEN],
            )
            .await?
            .get(0);
        usize::try_from(runs).map_err(|_| Error::Invalid)
    }

    /// A write with manual settlement whose reply was lost waits for a person.
    /// Say once what to check, with the key that `close-unverified` expects.
    async fn unsettled(&self) -> Result<usize> {
        let effects = self
            .flow
            .db
            .client()
            .await?
            .query(
                "SELECT e.*,r.activation_id FROM flow_effects e JOIN flow_runs r USING(run_id)
                WHERE r.ended_at IS NULL AND e.occurrence_id IS NOT NULL AND e.kind='other'
                  AND e.phase IN ('unknown','reserved') AND e.first_handed_at IS NOT NULL
                  AND e.disposition IS NULL AND e.evidence IS NULL
                  AND (e.leased_until IS NULL OR e.leased_until<=clock_timestamp())",
                &[],
            )
            .await?;
        let mut known = self
            .unsettled
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut found = HashSet::new();
        for effect in effects {
            let run: Uuid = effect.get("run_id");
            let Some(plan) = self.flow.plans.get(&effect.get::<_, Uuid>("activation_id")) else {
                continue;
            };
            let request = checked_request(&effect, run);
            let manual = |request: &crate::Invocation| {
                request.selected(plan.as_ref()).is_some_and(|operation| {
                    operation.recovery.settlement == Some(registry_flow_core::Settlement::Manual)
                })
            };
            if request.as_ref().is_ok_and(|request| !manual(request)) {
                continue;
            }
            let step = format!("{run}/{}", effect.get::<_, &str>("step"));
            let occurrence = self.flow.pseudonym("occurrence-status-v1", &step)?;
            match request {
                _ if known.contains(&occurrence) => {}
                Ok(request) => tracing::warn!(
                    %run,
                    occurrence,
                    operation = request.operation,
                    destination = request.destination,
                    sent_at = %effect.get::<_, chrono::DateTime<chrono::Utc>>("first_handed_at"),
                    "A request may have arrived, but its reply was lost. Check at the destination. Flow does not send it again."
                ),
                Err(_damaged_request) => tracing::warn!(
                    %run,
                    occurrence,
                    "A request may have arrived, but its record cannot be read. Check the run."
                ),
            }
            found.insert(occurrence);
        }
        *known = found;
        Ok(known.len())
    }

    /// The runs of the second interpreter that stand still although the
    /// engine had time to take them up. A start, an outage or a full queue
    /// can leave many overdue runs behind, which soon go on by themselves.
    fn stalled(&self, runs: &[tokio_postgres::Row]) -> HashSet<Uuid> {
        let limit = self.margin_ms / 1000 + STALLED.as_secs() as i64;
        let mut known = self.overdue.lock().unwrap_or_else(PoisonError::into_inner);
        let earlier = std::mem::take(&mut *known);
        let mut stalled = HashSet::new();
        for row in runs {
            if row.get::<_, &str>(3) != INTERPRETER_VERSION_V2
                || row.get::<_, Option<i64>>(5).is_none_or(|age| age < limit)
            {
                continue;
            }
            let (run, revision) = (row.get(0), row.get(2));
            let since = match earlier.get(&run) {
                Some((seen, since)) if *seen == revision => *since,
                _ => Instant::now(),
            };
            known.insert(run, (revision, since));
            if since.elapsed() >= STALLED {
                stalled.insert(run);
            }
        }
        stalled
    }

    /// `overdue` blocks a run of the first interpreter. A run of the second
    /// one keeps waiting when it is stalled and no new execution can help.
    async fn repair(
        &self,
        ticket: Ticket,
        revision: i64,
        second: bool,
        overdue: bool,
    ) -> Result<Repair> {
        let running = match self.running(&ticket.instance()).await {
            Ok(running) => running,
            Err(_state_unconfirmed) if overdue => true,
            Err(error) => return Err(error),
        };
        if running && !overdue {
            return Ok(Repair::None);
        }
        let mut client = self.flow.db.client().await?;
        let tx = client.transaction().await?;
        let replaced = if second {
            replace(&self.flow, &tx, ticket, revision).await?
        } else {
            None
        };
        let repair = match replaced {
            Some(repair) => repair,
            None if second && running => Repair::None,
            None if interrupt(&tx, ticket, revision, overdue).await? => Repair::Interrupted,
            None => Repair::None,
        };
        tx.commit().await?;
        match repair {
            Repair::None => {}
            Repair::Replaced(often) => {
                let generation = ticket.generation + 1;
                tracing::warn!(
                    run = %ticket.run,
                    generation,
                    stalled = running,
                    "The execution of a run ended or stalled. A new one continues the run."
                );
                if let Some(restarts) = often {
                    tracing::warn!(
                        run = %ticket.run,
                        generation,
                        restarts,
                        "A run was restarted often within a day. It goes on, but a person should look at it."
                    );
                }
            }
            Repair::Interrupted => tracing::warn!(
                run = %ticket.run,
                "The execution of a run ended. An operator must reconcile the run."
            ),
        }
        Ok(repair)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_registry_does_not_select_latest() {
        let registry = registry();
        assert!(registry.resolve_version(PROCESS).is_none());
        for v in ["1.0.0", "2.1.0"] {
            assert!(supported(ENGINE_VERSION, v));
            assert!(registry
                .resolve_handler_exact(PROCESS, &v.parse().unwrap())
                .is_some());
        }
        for v in ["", "latest", "1.0", "1.0.1", "2.0.0-rc.1", "3.0.0"] {
            assert!(!supported(ENGINE_VERSION, v));
        }
        assert!(!supported("duroxide-0.2.1/pg-0.2.1", "2.1.0"));
    }

    #[test]
    fn a_repeated_engine_line_is_limited_and_the_first_ones_are_kept() {
        use std::sync::atomic::{AtomicU32, Ordering};
        use tracing_subscriber::layer::SubscriberExt;
        struct Lines(Arc<AtomicU32>);
        impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Lines {
            fn on_event(
                &self,
                _: &tracing::Event<'_>,
                _: tracing_subscriber::layer::Context<'_, S>,
            ) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }
        let (seen, limit) = (Arc::new(AtomicU32::new(0)), limit_log());
        let subscriber = tracing_subscriber::registry()
            .with(tracing_subscriber::filter::dynamic_filter_fn(
                move |line, _| limit(line),
            ))
            .with(Lines(seen.clone()));
        tracing::subscriber::with_default(subscriber, || {
            for _ in 0..50 {
                tracing::warn!(target: "duroxide::runtime", "a failed poll");
            }
            assert_eq!(seen.swap(0, Ordering::Relaxed), 10);
            tracing::warn!(target: "duroxide::runtime", "another line");
            for _ in 0..50 {
                tracing::warn!(target: "registry_flow", "a line of Flow");
            }
            assert_eq!(seen.load(Ordering::Relaxed), 51);
        });
    }
}

#[cfg(all(test, feature = "postgres-test"))]
#[path = "../tests/support/replay_capture.rs"]
mod replay_capture;
