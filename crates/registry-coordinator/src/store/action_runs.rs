// SPDX-License-Identifier: Apache-2.0
//! The open runs by the BReg Actions that they could still call.
use super::*;
use crate::{
    action_check::{ActionRuns, OpenRun},
    breg_action::REGISTER_HOLDS,
};

impl Store {
    /// Count the open runs from their saved definitions in one read-only
    /// transaction. An empty database, before the first activation, has none.
    pub(crate) async fn open_action_runs(&self) -> Result<ActionRuns> {
        let mut client = self.client().await.map_err(unavailable)?;
        let tx = client
            .build_transaction()
            .isolation_level(tokio_postgres::IsolationLevel::RepeatableRead)
            .read_only(true)
            .start()
            .await
            .map_err(unavailable)?;
        let mut found = ActionRuns::default();
        let installed: bool = tx
            .query_one(
                "SELECT to_regclass($1) IS NOT NULL",
                &[&format!("{}.runs", self.namespace)],
            )
            .await
            .map_err(unavailable)?
            .get(0);
        if !installed {
            return Ok(found);
        }
        let mut after = Uuid::nil();
        loop {
            // A failed run is still open: a retry sends its saved command.
            let rows = tx
                .query(
                    &format!(
                        "SELECT run_id,snapshot,step,admitted_at,
                                state IN ('attention','failed') AND COALESCE(failure_code=ANY($2),false),
                                state_since
                         FROM {}.runs
                         WHERE run_id>$1 AND state NOT IN ({ENDED_STATES}) AND payload_erased_at IS NULL
                         ORDER BY run_id LIMIT 100",
                        self.namespace
                    ),
                    &[&after, &REGISTER_HOLDS.as_slice()],
                )
                .await
                .map_err(unavailable)?;
            let Some(last) = rows.last() else { break };
            after = last.get(0);
            for row in &rows {
                let run: Uuid = row.get(0);
                let snapshot: RunSnapshot =
                    self.open_value(run, "snapshot", "", &row.get::<_, Value>(1))?;
                match self.definition(&snapshot) {
                    Ok(definition) => found.add(
                        &definition.workflow,
                        &OpenRun {
                            step: row.get(2),
                            admitted: row.get(3),
                            stopped: row.get(4),
                            stopped_since: row.get(5),
                        },
                    ),
                    Err(_) => found.unreadable += 1,
                }
            }
        }
        tx.commit().await.map_err(unavailable)?;
        Ok(found)
    }
}
