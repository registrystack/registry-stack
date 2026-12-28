// SPDX-License-Identifier: Apache-2.0

use crate::{db::audit, Error, Flow, Result, INTERPRETER_VERSION};
use duroxide::{
    runtime::{registry::ActivityRegistry, Runtime, RuntimeOptions},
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
            builder = builder.register_typed(name, move |_, ticket: Ticket| {
                let handler = handler.clone();
                async move {
                    handler
                        .tick(ticket, finalizing, margin_ms)
                        .await
                        .map_err(|e| e.to_string())
                }
            });
        }
        let registry = OrchestrationRegistry::builder()
            .register_versioned_typed(PROCESS, INTERPRETER_VERSION, orchestrate)
            .build();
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

    /// The outbox holds only a start or a nudge. Both tolerate redelivery.
    /// No transaction spans a provider call. Pending starts look up the same
    /// instance first, including after a lost enqueue acknowledgement.
    async fn relay(&self, ticket: Ticket, part: &str, obsolete: bool) -> Result<bool> {
        let instance = ticket.instance();
        if !obsolete {
            let observed = self
                .client
                .get_orchestration_status(&instance)
                .await
                .map_err(provider_unavailable)?;
            if part.starts_with("start:") {
                if observed == OrchestrationStatus::NotFound {
                    self.client
                        .start_orchestration_versioned_typed(
                            instance,
                            PROCESS,
                            INTERPRETER_VERSION,
                            ticket,
                        )
                        .await
                        .map_err(provider_unavailable)?;
                    // Queue acceptance is not evidence that the worker has
                    // started. Leave pending until history confirms the start.
                    self.flow.db.client().await?.execute("UPDATE flow_outbox SET next_attempt_at=clock_timestamp()+interval '1 second'
                        WHERE run_id=$1 AND intent=$2 AND state='pending'",&[&ticket.run,&part]).await?;
                    return Ok(false);
                }
            } else {
                if observed == OrchestrationStatus::NotFound {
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
    /// fires process timers. Missing or overdue work is fenced, never advanced.
    pub async fn sweep(&self) -> Result<Sweep> {
        let mut report = Sweep::default();
        let pending=self.flow.db.client().await?.query("SELECT o.run_id,intent,r.generation,
            r.ended_at IS NOT NULL OR r.interrupted FROM flow_outbox o JOIN flow_runs r USING(run_id)
            WHERE o.state='pending' AND next_attempt_at<=clock_timestamp()
            ORDER BY next_attempt_at LIMIT 128",&[]).await?;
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
                )
                .await
            {
                Ok(true) => report.delivered += 1,
                Ok(false) => {}
                Err(_relay_unconfirmed) => report.unavailable += 1,
            }
        }
        let runs=self.flow.db.client().await?.query("SELECT run_id,generation,revision,
            wait_revision=revision AND check_expected_at IS NOT NULL AND check_expected_at+($1::bigint*interval '1 millisecond')<clock_timestamp()
            FROM flow_runs WHERE ended_at IS NULL AND NOT interrupted AND started_at IS NOT NULL",&[&self.margin_ms]).await?;
        for row in runs {
            let ticket = Ticket {
                run: row.get(0),
                generation: row.get(1),
                invocation: 1,
            };
            let revision: i64 = row.get(2);
            let overdue = row.get::<_, Option<bool>>(3).unwrap_or(false);
            let discrepancy = match self
                .client
                .get_orchestration_status(&ticket.instance())
                .await
            {
                Ok(OrchestrationStatus::Running { .. }) => overdue,
                Ok(_) => true,
                Err(error) => {
                    // History can be undecodable even after Duroxide has
                    // exhausted retries and recorded a terminal execution.
                    // Management metadata uses an independent read path.
                    let instance = ticket.instance();
                    if let Ok(info) = self.client.get_instance_info(&instance).await {
                        let execution = self
                            .client
                            .get_execution_info(&instance, info.current_execution_id)
                            .await;
                        let terminal = info.status != "Running"
                            || execution
                                .as_ref()
                                .is_ok_and(|e| e.status != "Running" || e.completed_at.is_some());
                        if !terminal && error.is_retryable() {
                            report.unavailable += 1;
                        }
                        overdue || terminal || !error.is_retryable()
                    } else {
                        report.unavailable += 1;
                        overdue
                    }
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
