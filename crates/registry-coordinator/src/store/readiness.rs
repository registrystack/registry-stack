// SPDX-License-Identifier: Apache-2.0
//! Fresh constant-size readiness gates, separate from operator diagnostics.
use super::*;

impl Store {
    pub(crate) async fn is_ready(&self) -> Result<bool> {
        let mut client = self.client().await.map_err(unavailable)?;
        let tx = client
            .build_transaction()
            .read_only(true)
            .start()
            .await
            .map_err(unavailable)?;
        tx.batch_execute(&format!(
            "SET LOCAL lock_timeout = '{ADMISSION_LOCK_TIMEOUT}'"
        ))
        .await
        .map_err(unavailable)?;
        self.verify_transaction(&tx).await.map_err(unavailable)?;
        let held: bool = tx
            .query_one(
                &format!(
                    "SELECT restore_hold OR admissions_hold FROM {}.control WHERE id",
                    self.namespace
                ),
                &[],
            )
            .await
            .map_err(unavailable)?
            .get(0);
        tx.commit().await.map_err(unavailable)?;
        Ok(!held && self.security.audit.ready().await)
    }
}
