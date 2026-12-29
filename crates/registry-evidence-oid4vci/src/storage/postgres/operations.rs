//! Durable receipts and short-lived private instructions. Operation tags
//! have to outlive the offer/token key rotation window. Refuse a different
//! namespace key rather than admitting the same operation a second time.
use super::*;
use registry_evidence_client::operations::{Kind, Outcome};

pub(crate) const PREFIX: &str = "operation:";

/// The scope tag binds the generation. Only the service can verify that
/// tag against the caller's live grant and produce a wire receipt.
pub(crate) struct StoredReceipt {
    pub handle: String,
    pub outcome: Outcome,
    pub verified_at: Option<i64>,
    pub usable_until: Option<i64>,
}

pub(crate) struct Record {
    pub scope: String,
    pub receipt: StoredReceipt,
    pub expires_at: i64,
    instruction: Option<Sealed>,
}

enum Lookup<'a> {
    Tag(&'a str),
    Handle(&'a str),
}

fn word(value: impl serde::Serialize) -> Result<String, StoreError> {
    serde_json::to_value(value)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .ok_or(StoreError::Unavailable)
}

impl PostgresStore {
    pub(crate) fn operation_tag(&self, domain: &str, context: &str) -> String {
        tag(self.tag_keys.current(), domain, context).to_string()
    }

    pub(crate) fn deadline(&self, now: i64) -> i64 {
        now.saturating_add(self.offer_lifetime_seconds)
    }

    pub(crate) async fn operation_by_key(
        &self,
        tx: &Transaction<'_>,
        key: &str,
        now: i64,
    ) -> Result<Option<Record>, StoreError> {
        let namespace = self.table("operation_namespace");
        let guard = self.operation_tag("evidence.operation.namespace", "v1");
        tx.execute(
            &format!(
                "INSERT INTO {namespace} (singleton, key_tag) VALUES (true, $1)
                 ON CONFLICT DO NOTHING"
            ),
            &[&guard],
        )
        .await
        .map_err(failed("bind operation key"))?;
        if tx
            .query_opt(
                &format!("SELECT 1 FROM {namespace} WHERE key_tag=$1"),
                &[&guard],
            )
            .await
            .map_err(failed("check operation key"))?
            .is_none()
        {
            return Err(StoreError::Unavailable);
        }
        // The lock also covers the absence that a prevention must establish.
        self.lock_keyspace(tx, &format!("operation.{key}")).await?;
        self.read_operation(tx, Lookup::Tag(key), now).await
    }

    pub(crate) async fn operation_by_handle(
        &self,
        tx: &Transaction<'_>,
        handle: &str,
        now: i64,
    ) -> Result<Option<Record>, StoreError> {
        self.read_operation(tx, Lookup::Handle(handle), now).await
    }

    async fn read_operation(
        &self,
        tx: &Transaction<'_>,
        which: Lookup<'_>,
        now: i64,
    ) -> Result<Option<Record>, StoreError> {
        let (column, id) = match which {
            Lookup::Tag(key) => ("operation_tag", key),
            Lookup::Handle(handle) => ("handle", handle),
        };
        let sql = format!(
            "SELECT scope_tag, handle, outcome, verified_at, usable_until, expires_at,
                    seal_version, nonce, ciphertext
             FROM {} WHERE {column} = $1 FOR UPDATE",
            self.table("operations")
        );
        let Some(row) = tx
            .query_opt(&sql, &[&id])
            .await
            .map_err(failed("read owner operation"))?
        else {
            return Ok(None);
        };
        let state: String = row.get(2);
        let mut receipt = StoredReceipt {
            handle: row.get(1),
            outcome: serde_json::from_value(serde_json::Value::String(state))
                .map_err(|_invalid_stored_outcome| StoreError::Unavailable)?,
            verified_at: row.get(3),
            usable_until: row.get(4),
        };
        let expires_at = row.get(5);
        let mut instruction = None;
        if matches!(receipt.outcome, Outcome::Offered | Outcome::Pending) {
            if expires_at <= now {
                self.complete_operation(tx, &mut receipt, Outcome::Expired, None)
                    .await?;
            } else if let Some(version) = row.get::<_, Option<i64>>(6) {
                instruction = Some(Sealed {
                    key_version: key_version(version)?,
                    nonce: row.get(7),
                    ciphertext: row.get(8),
                });
            }
        }
        Ok(Some(Record {
            scope: row.get(0),
            expires_at,
            receipt,
            instruction,
        }))
    }

    pub(crate) fn instruction(
        &self,
        record: &Record,
        generation: &CatalogGeneration,
    ) -> Result<PreparedRequest, StoreError> {
        let sealed = record.instruction.as_ref().ok_or(StoreError::Unknown)?;
        self.open(
            &Binding {
                purpose: Purpose::Instruction,
                tag: &record.receipt.handle,
                tag_key_version: self.tag_keys.current().version(),
                generation,
            },
            sealed,
        )
    }

    /// Use the same configured ceiling for live challenges as for offers.
    /// The lock covers the count through insertion, including across replicas.
    pub(crate) async fn reserve_presentation(
        &self,
        tx: &Transaction<'_>,
        now: i64,
    ) -> Result<(), StoreError> {
        self.lock_keyspace(tx, "presentations").await?;
        let sql = format!(
            "SELECT count(*) FROM {} WHERE outcome = 'pending' AND expires_at > $1",
            self.table("operations")
        );
        let row = tx
            .query_one(&sql, &[&now])
            .await
            .map_err(failed("count presentations"))?;
        if row.get::<_, i64>(0) >= self.capacity {
            return Err(StoreError::Saturated);
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn insert_operation(
        &self,
        tx: &Transaction<'_>,
        key: &str,
        scope: &str,
        kind: Kind,
        receipt: &StoredReceipt,
        expires_at: i64,
        generation: &CatalogGeneration,
        instruction: Option<&PreparedRequest>,
    ) -> Result<(), StoreError> {
        let sealed = instruction
            .map(|value| {
                self.seal(
                    &Binding {
                        purpose: Purpose::Instruction,
                        tag: &receipt.handle,
                        tag_key_version: self.tag_keys.current().version(),
                        generation,
                    },
                    value,
                )
            })
            .transpose()?;
        let sql = format!(
            "INSERT INTO {} (operation_tag, scope_tag, handle, kind, outcome, expires_at,
                              verified_at, usable_until, seal_version, nonce, ciphertext)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
            self.table("operations")
        );
        tx.execute(
            &sql,
            &[
                &key,
                &scope,
                &receipt.handle,
                &word(kind)?,
                &word(receipt.outcome)?,
                &expires_at,
                &receipt.verified_at,
                &receipt.usable_until,
                &sealed.as_ref().map(|s| i64::from(s.key_version)),
                &sealed.as_ref().map(|s| &s.nonce),
                &sealed.as_ref().map(|s| &s.ciphertext),
            ],
        )
        .await
        .map_err(failed("record owner operation"))?;
        Ok(())
    }

    /// The caller holds the row lock. Consuming the instruction and writing
    /// the complete verified result cannot commit separately.
    pub(crate) async fn complete_operation(
        &self,
        tx: &Transaction<'_>,
        receipt: &mut StoredReceipt,
        outcome: Outcome,
        times: Option<(i64, i64)>,
    ) -> Result<(), StoreError> {
        let (at, until) = times.unzip();
        let changed = tx
            .execute(
                &format!(
                    "UPDATE {} SET outcome=$1, verified_at=$2,usable_until=$3,
            seal_version=NULL,nonce=NULL,ciphertext=NULL WHERE handle=$4 AND outcome=$5",
                    self.table("operations")
                ),
                &[
                    &word(outcome)?,
                    &at,
                    &until,
                    &receipt.handle,
                    &word(receipt.outcome)?,
                ],
            )
            .await
            .map_err(failed("consume owner instruction"))?;
        if changed != 1 {
            return Err(StoreError::Unknown);
        }
        receipt.outcome = outcome;
        receipt.verified_at = at;
        receipt.usable_until = until;
        Ok(())
    }

    /// Consume the portal copy in the same commit as the pre-authorized code.
    /// No access token can be obtained for a declined or abandoned offer.
    pub(super) async fn redeem_instruction(
        &self,
        tx: &Transaction<'_>,
        handle: &str,
        now: i64,
    ) -> Result<(), StoreError> {
        let changed = tx
            .execute(
                &format!(
                    "UPDATE {} SET seal_version=NULL,nonce=NULL,ciphertext=NULL
                 WHERE handle=$1 AND outcome='offered' AND expires_at>$2
                 AND ciphertext IS NOT NULL",
                    self.table("operations")
                ),
                &[&handle, &now],
            )
            .await
            .map_err(failed("redeem owner instruction"))?;
        if changed != 1 {
            return Err(StoreError::Unknown);
        }
        Ok(())
    }

    /// The OID4VCI token claim and the operation claim are one commit.
    pub(super) async fn claim_operation(
        &self,
        tx: &Transaction<'_>,
        handle: &str,
        now: i64,
    ) -> Result<(), StoreError> {
        let changed = tx
            .execute(
                &format!(
                    "UPDATE {} SET outcome='received',seal_version=NULL,nonce=NULL,ciphertext=NULL
            WHERE handle=$1 AND outcome='offered' AND expires_at>$2 AND ciphertext IS NULL",
                    self.table("operations")
                ),
                &[&handle, &now],
            )
            .await
            .map_err(failed("claim operation"))?;
        if changed == 1 {
            Ok(())
        } else {
            Err(StoreError::Unknown)
        }
    }

    pub(super) async fn expire_operations(
        &self,
        tx: &Transaction<'_>,
        now: i64,
    ) -> Result<(), StoreError> {
        tx.execute(
            &format!(
                "UPDATE {} SET outcome='expired',seal_version=NULL,nonce=NULL,ciphertext=NULL
            WHERE outcome IN ('pending','offered') AND expires_at<=$1",
                self.table("operations")
            ),
            &[&now],
        )
        .await
        .map_err(failed("expire owner instructions"))?;
        Ok(())
    }
}
