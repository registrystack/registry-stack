// SPDX-License-Identifier: Apache-2.0

use crate::{
    db::audit, Error, Flow, Result, ENGINE_VERSION, INTERPRETER_VERSION, INTERPRETER_VERSION_V2,
};
use duroxide::{
    runtime::{
        registry::{ActivityRegistry, VersionPolicy},
        Runtime, RuntimeOptions,
    },
    Client, OrchestrationContext, OrchestrationRegistry, OrchestrationStatus,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{sync::Arc, time::Duration};
use tokio_postgres::Transaction;
use uuid::Uuid;

const PROCESS: &str = "RegistryFlow";
const ACTIVITY: &str = "flow-advance-v1";
const FINALIZE: &str = "flow-finalize-v1";
const WAKE: &str = "flow-wake-v1";

// $1 is the permitted delay in milliseconds.
const LATE: &str = "COALESCE(wait_revision=revision
    AND check_expected_at+($1::bigint*interval '1 millisecond')<clock_timestamp(),false)";

// Keep registration, activation and the worker on the same exact pairs.
// The definition interpreter evolves separately from Duroxide replay.
const SUPPORTED: &[(&str, &str)] = &[
    (ENGINE_VERSION, INTERPRETER_VERSION),
    (ENGINE_VERSION, INTERPRETER_VERSION_V2),
];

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
    Wait(u64),
    Blocked,
    Finalize,
    Done(Uuid),
    Fenced,
}

// Replay contains only opaque IDs, control outcomes and elapsed durations.
// Do not read a clock, package, mutable configuration or database here.
async fn orchestrate(
    ctx: OrchestrationContext,
    mut ticket: Ticket,
) -> std::result::Result<Option<Uuid>, String> {
    let mut activity = ACTIVITY;
    loop {
        let turn: Turn = ctx.schedule_activity_typed(activity, &ticket).await?;
        ticket.invocation += 1;
        activity = ACTIVITY;
        match turn {
            Turn::Continue => {}
            Turn::Wait(ms) => {
                // Both nudges only schedule a fresh read of the ledger.
                match ctx
                    .select2(
                        ctx.dequeue_event(WAKE),
                        ctx.schedule_timer(Duration::from_millis(ms)),
                    )
                    .await
                {
                    duroxide::Either2::First(_) | duroxide::Either2::Second(()) => continue,
                }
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

pub struct Engine {
    runtime: Arc<Runtime>,
    client: Client,
    flow: Flow,
    margin_ms: i64,
}

#[derive(Default, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Sweep {
    pub delivered: usize,
    pub interrupted: usize,
    pub unavailable: usize,
    pub audit_exported: usize,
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
            "Flow was away for longer than the permitted delay. Waiting runs go on."
        );
    }
    Ok(())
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
                    handler
                        .tick(ticket, finalizing, margin_ms, ctx.orchestration_version())
                        .await
                        .map_err(|e| e.to_string())
                }
            });
        }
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

    /// The recorded state answers without reading the history, whose size
    /// grows with the length of a wait.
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
                "UPDATE flow_outbox SET state='delivered',attempt=1,delivered_at=clock_timestamp(),
            next_attempt_at=NULL WHERE run_id=$1 AND intent=$2 AND state='pending'",
                &[&ticket.run, &part],
            )
            .await?;
        tx.commit().await?;
        Ok(changed == 1)
    }

    /// Invoked on startup and once per recovery interval. Only the engine
    /// fires process timers. Work without an execution is fenced, never
    /// advanced, and so is overdue work of the first interpreter.
    pub async fn sweep(&self) -> Result<Sweep> {
        crate::schedule::sweep(&self.flow).await?;
        let mut report = Sweep::default();
        let pending = self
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
            match self
                .relay(
                    ticket,
                    &part,
                    row.get::<_, bool>(3) || generation != row.get::<_, i64>(2),
                    recorded(&row),
                )
                .await
            {
                Ok(true) => report.delivered += 1,
                Ok(false) => {}
                Err(_relay_unconfirmed) => report.unavailable += 1,
            }
        }
        let runs = self
            .flow
            .db
            .client()
            .await?
            .query(
                &format!(
                    "SELECT run_id,generation,revision,interpreter_version<>$2 AND {LATE}
                    FROM flow_runs WHERE ended_at IS NULL AND NOT interrupted
                      AND started_at IS NOT NULL"
                ),
                &[&self.margin_ms, &INTERPRETER_VERSION_V2],
            )
            .await?;
        for row in runs {
            let ticket = Ticket {
                run: row.get(0),
                generation: row.get(1),
                invocation: 1,
            };
            let revision: i64 = row.get(2);
            let overdue: bool = row.get(3);
            let discrepancy = match self.running(&ticket.instance()).await {
                Ok(running) => !running || overdue,
                Err(_state_unconfirmed) => {
                    report.unavailable += 1;
                    overdue
                }
            };
            if discrepancy {
                let mut client = self.flow.db.client().await?;
                let tx = client.transaction().await?;
                if interrupt(&tx, ticket, revision, overdue).await? {
                    report.interrupted += 1;
                }
                tx.commit().await?;
            }
        }
        match self.flow.export_audit().await {
            Ok(n) => report.audit_exported = n,
            Err(_export_unconfirmed) => report.unavailable += 1,
        }
        if self.flow.db.expire(&self.client).await.is_err() {
            report.unavailable += 1;
        }
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_registry_does_not_select_latest() {
        let registry = registry();
        assert!(registry.resolve_version(PROCESS).is_none());
        for v in ["1.0.0", "2.0.0"] {
            assert!(supported(ENGINE_VERSION, v));
            assert!(registry
                .resolve_handler_exact(PROCESS, &v.parse().unwrap())
                .is_some());
        }
        for v in ["", "latest", "1.0", "1.0.1", "2.0.0-rc.1", "3.0.0"] {
            assert!(!supported(ENGINE_VERSION, v));
        }
        assert!(!supported("duroxide-0.2.1/pg-0.2.1", "2.0.0"));
    }
}

#[cfg(all(test, feature = "postgres-test"))]
#[path = "../tests/support/replay_capture.rs"]
mod replay_capture;
