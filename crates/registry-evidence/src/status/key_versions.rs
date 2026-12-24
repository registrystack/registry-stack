//! The pseudonym key version registry, which decides which process may match
//! subjects to ledger rows.
//!
//! Recording an observation moves a subject's live entries to the current
//! pseudonym key, so a process with only the earlier key would no longer find
//! them. The ledger therefore keeps the highest version any process has started
//! with. A process on a lower one does not start, and one already running
//! records no observation, commits no allocation and reads no subject's or
//! requirement's entries. Changes to one named entry need no key and still
//! apply.
//!
//! A process registers its version before it writes under it, and the
//! migration that adds the registry starts it at the highest stored version,
//! so a row under a newer key is never visible before that key's registration.

use std::collections::BTreeSet;

use super::error::StatusError;
use super::ledger::{version_column, StatusLedger};
use super::pools::ReservedPool;

fn failed(error: &tokio_postgres::Error) -> StatusError {
    StatusError::database(error)
}

impl StatusLedger {
    /// Record the pseudonym key version this process writes under, or refuse
    /// with [`StatusError::PseudonymKeyNotCurrent`] when a higher one is
    /// registered. Every process registers before it uses the ledger. A
    /// registration of a higher version waits for the transactions that still
    /// write under the earlier one.
    pub async fn register_pseudonym_key(&self, pool: &ReservedPool) -> Result<(), StatusError> {
        let version = version_column(self.pseudonym_keys.ring().current().version())?;
        let client = pool.client().await?;
        let highest = client
            .query_one(&self.statements.register_pseudonym_key, &[&version])
            .await
            .map_err(|error| failed(&error))?
            .get(0);
        self.require_current_pseudonym_key(Some(highest))
    }

    /// Refuse unless this process's current pseudonym key has the `highest`
    /// registered version. A caller that writes reads the version with
    /// `share_highest_pseudonym_key`, which holds it until the transaction
    /// ends. A caller that reads entries reads the version after them, so
    /// it sees the registration of every key they are under.
    pub(crate) fn require_current_pseudonym_key(
        &self,
        highest: Option<i32>,
    ) -> Result<(), StatusError> {
        let presented = self.pseudonym_keys.ring().current().version();
        if highest == Some(version_column(presented)?) {
            Ok(())
        } else {
            Err(StatusError::PseudonymKeyNotCurrent {
                presented: presented.get(),
            })
        }
    }

    /// The pseudonym key versions that live entries were written under and
    /// that this process's ring does not hold, ascending. No source change or
    /// reconciliation run can match those entries to their subjects.
    pub async fn unheld_pseudonym_key_versions(
        &self,
        pool: &ReservedPool,
    ) -> Result<BTreeSet<i32>, StatusError> {
        let held = self
            .pseudonym_keys
            .ring()
            .keys()
            .map(|key| version_column(key.version()))
            .collect::<Result<BTreeSet<_>, _>>()?;
        let client = pool.client().await?;
        Ok(client
            .query(&self.statements.live_key_versions, &[])
            .await
            .map_err(|error| failed(&error))?
            .iter()
            .map(|row| row.get(1))
            .filter(|version| !held.contains(version))
            .collect())
    }
}
