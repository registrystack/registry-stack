// SPDX-License-Identifier: Apache-2.0

//! Protected temporary content and durable child identities in the private
//! Flow database. The caller owns the worker reservation, permissions and
//! attempt limit. Never hold a database transaction over a product exchange.
use chrono::{DateTime, TimeDelta, Utc};
use registry_platform_httputil::client::BearerToken;
use registry_platform_yaml::Digest;
use registry_render_client::RenderClient;
use serde::{de::DeserializeOwned, Serialize};
use serde_json::Value;
use tokio_postgres::Client;

use crate::{
    digest,
    documents::{
        AccessRequest, Content, ContentRef, Grant, RecoveryWindow, Render, Reservation, Reserved,
        Status, Store,
    },
    Failure, Mode,
};

/// Run exactly once at installation under the host's migration lock.
pub const MIGRATION: &str = include_str!("../migrations/001.sql");
/// Install after the handoff and worker tables, under the same schema lock.
pub const RETENTION: &str = include_str!("../migrations/002.sql");

/// Use an autocommit connection to a private, trusted Flow schema.
pub struct Handoff<'a> {
    db: &'a Client,
}

fn unavailable(_: tokio_postgres::Error) -> Failure {
    Failure::Unavailable
}

// Document Store spends a key under the caller's issuer and subject.
// Bind the journal to that same pair. This comparison grants no authority:
// Document Store still verifies the credential and checks custody on use.
fn custody_binding(request: &str, token: &BearerToken) -> Result<String, Failure> {
    digest(&(request, token.caller_digest().ok_or(Failure::Binding)?))
}

impl<'a> Handoff<'a> {
    pub fn new(db: &'a Client) -> Self {
        Self { db }
    }

    /// Register typed command keys under their original protected effect.
    /// The row lock ends before any owner communication. It serialises
    /// registration with erasure, without extending the retention window.
    pub async fn attach(&self, parent: &str, children: &[&str]) -> Result<(), Failure> {
        Digest::new(parent).map_err(|_| Failure::Binding)?;
        if children.is_empty() || children.iter().any(|key| Digest::new(*key).is_err()) {
            return Err(Failure::Binding);
        }
        let count = self
            .db
            .execute(
                "WITH effect AS (
                SELECT operation_key FROM flow_effects
                WHERE operation_key=$1 AND request <> '{}'::jsonb FOR SHARE
             )
             INSERT INTO flow_delivery_children(child_key,parent_key)
             SELECT child,operation_key FROM effect CROSS JOIN unnest($2::text[]) child
             ON CONFLICT(child_key) DO UPDATE SET parent_key=excluded.parent_key
             WHERE flow_delivery_children.parent_key=excluded.parent_key",
                &[&parent, &children],
            )
            .await
            .map_err(unavailable)?;
        if count != children.len() as u64 {
            return Err(Failure::Binding);
        }
        Ok(())
    }

    /// The caller has already checked that this fixed budget fits the
    /// installed receipt retention and late-arrival protection. It cannot
    /// change or restart the recovery clock after a crash.
    pub async fn attempt(
        &self,
        key: &str,
        binding: &str,
        mode: Mode,
        budget: TimeDelta,
    ) -> Result<RecoveryWindow, Failure> {
        Digest::new(key).map_err(|_| Failure::Binding)?;
        Digest::new(binding).map_err(|_| Failure::Binding)?;
        let ms = budget.num_milliseconds();
        if ms <= 0 || TimeDelta::milliseconds(ms) != budget {
            return Err(Failure::Binding);
        }
        let inserted = if mode == Mode::First {
            self.db
                .execute(
                    "INSERT INTO flow_delivery_attempts (operation_key,binding,budget_ms)
                 VALUES($1,$2,$3) ON CONFLICT DO NOTHING",
                    &[&key, &binding, &ms],
                )
                .await
                .map_err(unavailable)?
                == 1
        } else {
            false
        };
        let row=self.db.query_opt(
            "SELECT binding,first_at,budget_ms,clock_timestamp(),receipt IS NOT DISTINCT FROM 'null'::jsonb
             FROM flow_delivery_attempts WHERE operation_key=$1",
            &[&key]).await.map_err(unavailable)?.ok_or(Failure::Unknown)?;
        if row.get::<_, String>(0) != binding || row.get::<_, i64>(2) != ms {
            return Err(Failure::Binding);
        }
        if row.get::<_, bool>(4) {
            return Err(Failure::Expired);
        }
        if !inserted && mode == Mode::First {
            return Err(Failure::UnsafeRepeat);
        }
        let window = RecoveryWindow::new(row.get(1), budget, budget)?;
        window.check(row.get::<_, DateTime<Utc>>(3))?;
        Ok(window)
    }

    /// Persist the exact content before returning a render confirmation.
    /// A retry cannot replace a staged or already-cleared render.
    pub async fn render(
        &self,
        command: &Render<'_>,
        client: &RenderClient,
        token: &BearerToken,
        mode: Mode,
    ) -> Result<ContentRef, Failure> {
        let saved = || async {
            let row = self
                .db
                .query_opt(
                    "SELECT binding,reference FROM flow_delivery_content WHERE operation_key=$1",
                    &[&command.key()],
                )
                .await
                .map_err(unavailable)?;
            let Some(row) = row else { return Ok(None) };
            if row.get::<_, String>(0) != command.digest() {
                return Err(Failure::Binding);
            }
            let reference: ContentRef =
                serde_json::from_value(row.get(1)).map_err(|_| Failure::InvalidEvidence)?;
            command.validate_reference(&reference)?;
            Ok(Some(reference))
        };
        if let Some(reference) = saved().await? {
            return Ok(reference);
        }
        if mode == Mode::Lookup {
            return Err(Failure::Unknown);
        }
        let content = command.render(client, token).await?;
        let reference = serde_json::to_value(content.reference()).map_err(|_| Failure::Binding)?;
        let n=self.db.execute(
            "INSERT INTO flow_delivery_content (operation_key,binding,reference,content) VALUES ($1,$2,$3,$4)
             ON CONFLICT DO NOTHING",&[&command.key(),&command.digest(),&reference,&content.bytes()]
        ).await.map_err(unavailable)?;
        if n == 1 {
            return Ok(content.reference().clone());
        }
        let existing = saved().await?.ok_or(Failure::Unknown)?;
        if &existing != content.reference() {
            return Err(Failure::InvalidEvidence);
        }
        Ok(existing)
    }

    pub async fn load(
        &self,
        command: &Render<'_>,
        reference: &ContentRef,
    ) -> Result<Content, Failure> {
        command.validate_reference(reference)?;
        self.load_staged(command.key(), reference).await
    }

    /// Store the exact bytes verified by Casework. Staging is append-only:
    /// another file, or an earlier cleared row, can never replace it.
    pub async fn stage_file(
        &self,
        key: &str,
        reference: &ContentRef,
        bytes: Vec<u8>,
    ) -> Result<(), Failure> {
        Digest::new(key).map_err(|_| Failure::Binding)?;
        let content = reference.clone().restore(bytes)?;
        let n = self
            .db
            .execute(
                "INSERT INTO flow_delivery_content(operation_key,binding,reference,content)
             VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING",
                &[
                    &key,
                    &reference.source_digest(),
                    &serde_json::to_value(reference).map_err(|_| Failure::Binding)?,
                    &content.bytes(),
                ],
            )
            .await
            .map_err(unavailable)?;
        if n != 1 {
            self.load_staged(key, reference).await?;
        }
        Ok(())
    }

    async fn load_staged(&self, key: &str, reference: &ContentRef) -> Result<Content, Failure> {
        let row=self.db.query_opt(
            "SELECT content FROM flow_delivery_content WHERE operation_key=$1 AND binding=$2 AND reference=$3",
            &[&key,&reference.source_digest(),&serde_json::to_value(reference).map_err(|_|Failure::Binding)?]
        ).await.map_err(unavailable)?.ok_or(Failure::Binding)?;
        let bytes = row.get::<_, Option<Vec<u8>>>(0).ok_or(Failure::Expired)?;
        reference.clone().restore(bytes)
    }

    /// Distinguish an initial dispatch from an explicitly authorized repeat.
    /// The caller must never use this to turn a lookup into a dispatch.
    pub async fn attempted(&self, key: &str) -> Result<bool, Failure> {
        Ok(self
            .db
            .query_opt(
                "SELECT 1 FROM flow_delivery_attempts WHERE operation_key=$1",
                &[&key],
            )
            .await
            .map_err(unavailable)?
            .is_some())
    }

    /// Recover a protected receipt for this exact child request. Only
    /// owner observations belong here, never credentials or contact data.
    pub async fn receipt<T: DeserializeOwned>(
        &self,
        key: &str,
        binding: &str,
    ) -> Result<Option<T>, Failure> {
        let row = self
            .db
            .query_opt(
                "SELECT binding,receipt FROM flow_delivery_attempts WHERE operation_key=$1",
                &[&key],
            )
            .await
            .map_err(unavailable)?;
        let Some(row) = row else { return Ok(None) };
        if row.get::<_, String>(0) != binding {
            return Err(Failure::Binding);
        }
        let value = row.get::<_, Option<Value>>(1);
        if value.as_ref().is_some_and(Value::is_null) {
            return Err(Failure::Expired);
        }
        value
            .map(serde_json::from_value)
            .transpose()
            .map_err(|_| Failure::InvalidEvidence)
    }

    /// A receipt can be installed once. Concurrent observations must agree.
    pub async fn record(
        &self,
        key: &str,
        binding: &str,
        receipt: &impl Serialize,
    ) -> Result<(), Failure> {
        let value = serde_json::to_value(receipt).map_err(|_| Failure::InvalidEvidence)?;
        if value.is_null() {
            return Err(Failure::InvalidEvidence);
        }
        let n = self
            .db
            .execute(
                "UPDATE flow_delivery_attempts SET receipt=$3 WHERE operation_key=$1 AND binding=$2
                AND (receipt IS NULL OR receipt=$3)",
                &[&key, &binding, &value],
            )
            .await
            .map_err(unavailable)?;
        if n != 1 {
            return Err(Failure::InvalidEvidence);
        }
        Ok(())
    }

    /// Only Dispatch may issue a mutation. On the first attempt record both
    /// identities before reservation. If the reply was lost, Lookup returns
    /// Unknown until a protected same-key repeat is explicitly authorised.
    pub async fn store(
        &self,
        command: &Render<'_>,
        request: &Reservation,
        store: &Store,
        token: &BearerToken,
        mode: Mode,
        budget: TimeDelta,
    ) -> Result<Status, Failure> {
        command.validate_reference(&request.content)?;
        self.archive(command.key(), request, store, token, mode, budget)
            .await?
            .ok_or(Failure::Unknown)
    }

    /// A lookup may only observe the owner's receipt and live version.
    /// None means an authenticated receipt read found no committed key yet.
    pub async fn archive(
        &self,
        source_key: &str,
        request: &Reservation,
        store: &Store,
        token: &BearerToken,
        mode: Mode,
        budget: TimeDelta,
    ) -> Result<Option<Status>, Failure> {
        let key = request.key();
        let binding = &custody_binding(request.digest(), token)?;
        let upload_binding = digest(&(binding, request.upload_key()))?;
        let reserved = match self.receipt::<Reserved>(key, binding).await? {
            // A reservation on record means an earlier exchange may still
            // be uploading. A second First must never take its place.
            Some(_) if mode == Mode::First => return Err(Failure::UnsafeRepeat),
            Some(reserved) => reserved,
            None if mode == Mode::Lookup => {
                if !store.independent {
                    return Err(Failure::Unknown);
                }
                let Some(reserved) = store.reservation_receipt(request, token).await? else {
                    return Ok(None);
                };
                self.record(key, binding, &reserved).await?;
                reserved
            }
            None => {
                // Never create a new reservation for missing or changed bytes.
                self.load_staged(source_key, &request.content).await?;
                // A crash cannot leave a lone reserve attempt with no upload
                // identity. Both rows commit before either exchange.
                if mode == Mode::First {
                    let ms = budget.num_milliseconds();
                    if ms <= 0 || TimeDelta::milliseconds(ms) != budget {
                        return Err(Failure::Binding);
                    }
                    self.db
                        .execute(
                            "INSERT INTO flow_delivery_attempts (operation_key,binding,budget_ms)
                         VALUES ($1,$2,$3),($4,$5,$3)",
                            &[&key, &binding, &ms, &request.upload_key(), &upload_binding],
                        )
                        .await
                        .map_err(|error| {
                            if error.code()
                                == Some(&tokio_postgres::error::SqlState::UNIQUE_VIOLATION)
                            {
                                Failure::UnsafeRepeat
                            } else {
                                Failure::Unavailable
                            }
                        })?;
                }
                let window = self.attempt(key, binding, Mode::Lookup, budget).await?;
                self.attempt(request.upload_key(), &upload_binding, Mode::Lookup, budget)
                    .await?;
                let reserved = store.reserve(request, token, window).await?;
                self.record(key, binding, &reserved).await?;
                reserved
            }
        };
        if reserved.content != request.content {
            return Err(Failure::Binding);
        }
        let state = store.observe(&reserved, token).await?;
        let state = if matches!(state, Status::AwaitingContent) && mode != Mode::Lookup {
            self.attempt(request.upload_key(), &upload_binding, Mode::Lookup, budget)
                .await?;
            let content = self.load_staged(source_key, &request.content).await?;
            store.upload(&reserved, &content, token).await?
        } else {
            state
        };
        if matches!(state, Status::Ready(_) | Status::Rejected) {
            self.record(
                request.upload_key(),
                &upload_binding,
                &(reserved.document(), reserved.version()),
            )
            .await?;
            self.db
                .execute(
                    "UPDATE flow_delivery_content SET content=NULL,cleared_at=clock_timestamp()
                 WHERE operation_key=$1 AND binding=$2 AND content IS NOT NULL",
                    &[&source_key, &request.content.source_digest()],
                )
                .await
                .map_err(unavailable)?;
        }
        Ok(Some(state))
    }

    /// Return the original grant only while access still exists.
    pub async fn grant(
        &self,
        request: &AccessRequest,
        store: &Store,
        token: &BearerToken,
        mode: Mode,
        budget: TimeDelta,
    ) -> Result<Grant, Failure> {
        self.release(request, store, token, mode, budget)
            .await?
            .ok_or(Failure::Unknown)
    }

    /// Read a lost issuance receipt without extending or recreating a grant.
    /// A lookup still rechecks the exact live document and grant.
    pub async fn release(
        &self,
        request: &AccessRequest,
        store: &Store,
        token: &BearerToken,
        mode: Mode,
        budget: TimeDelta,
    ) -> Result<Option<Grant>, Failure> {
        let key = request.key();
        let binding = &custody_binding(request.digest(), token)?;
        let grant = match self.receipt::<Grant>(key, binding).await? {
            Some(grant) => grant,
            None if mode == Mode::Lookup => {
                if !store.independent {
                    return Err(Failure::Unknown);
                }
                let Some(grant) = store.grant_receipt(request, token).await? else {
                    return Ok(None);
                };
                self.record(key, binding, &grant).await?;
                grant
            }
            None => {
                let window = self.attempt(key, binding, mode, budget).await?;
                let grant = store.grant(request, token, window).await?;
                self.record(key, binding, &grant).await?;
                grant
            }
        };
        if !request.accepts(&grant) {
            return Err(Failure::InvalidEvidence);
        }
        store.check_access(&grant, token).await?;
        Ok(Some(grant))
    }
}
