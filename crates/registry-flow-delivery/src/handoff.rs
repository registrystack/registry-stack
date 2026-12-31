// SPDX-License-Identifier: Apache-2.0

//! Protected temporary content and durable child identities in the private
//! Flow database. The caller owns the worker reservation, permissions and
//! attempt limit. Never hold a database transaction over a product exchange.
use chrono::{DateTime, TimeDelta, Utc};
use registry_document_generation_client::DocumentGenerationClient;
use registry_platform_httputil::client::BearerToken;
use registry_platform_yaml::Digest;
use serde::{de::DeserializeOwned, Serialize};
use serde_json::Value;
use tokio_postgres::Client;

use crate::{
    delivery::binding_digest,
    digest,
    documents::{
        unwritten, AccessRequest, Content, ContentRef, Grant, RecoveryWindow, Render, Reservation,
        Reserved, Status, Store,
    },
    invalid_binding, invalid_evidence, Failure, Mode,
};

/// Run exactly once at installation under the host's migration lock.
pub const MIGRATION: &str = include_str!("../migrations/001.sql");
/// Install after the handoff and worker tables, under the same schema lock.
pub const RETENTION: &str = include_str!("../migrations/002.sql");
pub const UPLOAD: &str = include_str!("../migrations/003.sql");
pub const TERMINAL: &str = include_str!("../migrations/004.sql");
pub const SPENT: &str = include_str!("../migrations/005.sql");

/// Use an autocommit connection to a private, trusted Flow schema.
pub struct Handoff<'a> {
    db: &'a Client,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Transfer {
    Operation(Mode),
    ResumeUpload,
    /// A cancel. It only asks, and closes a key that made nothing.
    Close,
}

fn unavailable(_: tokio_postgres::Error) -> Failure {
    Failure::Unavailable
}

fn started_twice(error: tokio_postgres::Error) -> Failure {
    if error.code() == Some(&tokio_postgres::error::SqlState::UNIQUE_VIOLATION) {
        Failure::UnsafeRepeat
    } else {
        Failure::Unavailable
    }
}

// Document Store spends a key under the caller's issuer and subject.
// Bind the journal to that same pair. This comparison grants no authority:
// Document Store still verifies the credential and checks custody on use.
fn custody_binding(request: &str, token: &BearerToken) -> Result<String, Failure> {
    digest(&(request, token.caller_digest().ok_or(Failure::Binding)?))
}

/// The time that is left for a request: until `until`, and never longer than
/// `budget` from now. The two come from different settings, and a budget that
/// is shorter than the worker's time must not make the request wait.
fn window(
    until: DateTime<Utc>,
    now: DateTime<Utc>,
    budget: TimeDelta,
) -> Result<RecoveryWindow, Failure> {
    let latest = now.checked_add_signed(budget).ok_or(Failure::Binding)?;
    let start = until
        .min(latest)
        .checked_sub_signed(budget)
        .ok_or(Failure::Binding)?;
    RecoveryWindow::new(start, budget, budget)
}

impl<'a> Handoff<'a> {
    pub fn new(db: &'a Client) -> Self {
        Self { db }
    }

    /// Register typed command keys under their original protected effect.
    /// The row lock ends before any owner communication. It serialises
    /// registration with erasure, without extending the retention window.
    pub async fn attach(&self, parent: &str, children: &[&str]) -> Result<(), Failure> {
        binding_digest(parent)?;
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

    /// Start the attempts of one notice together, so that a crash cannot leave
    /// one of them behind. Both begin or neither does.
    pub async fn begin(
        &self,
        first: (&str, &str),
        second: (&str, &str),
        budget: TimeDelta,
    ) -> Result<(), Failure> {
        for value in [first.0, first.1, second.0, second.1] {
            binding_digest(value)?;
        }
        let ms = budget.num_milliseconds();
        if ms <= 0 || TimeDelta::milliseconds(ms) != budget {
            return Err(Failure::Binding);
        }
        self.db
            .execute(
                "INSERT INTO flow_delivery_attempts (operation_key,binding,budget_ms)
                 VALUES ($1,$2,$5),($3,$4,$5)",
                &[&first.0, &first.1, &second.0, &second.1, &ms],
            )
            .await
            .map_err(started_twice)?;
        Ok(())
    }

    /// The caller has already checked that this fixed budget fits the
    /// installed receipt retention and late-arrival protection. It cannot
    /// change or restart the recovery clock after a crash. The worker keeps the
    /// end of that time on the effect, and moves it only while the owner has
    /// nothing of the call or after an order of an operator. An effect without
    /// an occurrence lacks that time, so its first try counts.
    pub async fn attempt(
        &self,
        key: &str,
        binding: &str,
        mode: Mode,
        budget: TimeDelta,
    ) -> Result<RecoveryWindow, Failure> {
        binding_digest(key)?;
        binding_digest(binding)?;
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
            "SELECT a.binding,coalesce(e.recovery_until,a.first_at+a.budget_ms*interval '1 millisecond'),a.budget_ms,clock_timestamp(),
                    a.receipt IS NOT DISTINCT FROM 'null'::jsonb
             FROM flow_delivery_attempts a
             LEFT JOIN flow_delivery_children c ON c.child_key=a.operation_key
             LEFT JOIN flow_effects e ON e.operation_key=c.parent_key
                 AND e.occurrence_id IS NOT NULL
             WHERE a.operation_key=$1",
            &[&key]).await.map_err(unavailable)?.ok_or(Failure::Unknown)?;
        // A retired attempt keeps its key only. Any repeat of it is recognised.
        if row.get::<_, bool>(4) {
            return Err(Failure::Expired);
        }
        if row.get::<_, String>(0) != binding || row.get::<_, i64>(2) != ms {
            return Err(Failure::Binding);
        }
        if !inserted && mode == Mode::First {
            return Err(Failure::UnsafeRepeat);
        }
        let now = row.get(3);
        let window = window(row.get(1), now, budget)?;
        window.check(now)?;
        Ok(window)
    }

    /// Persist the exact content before returning a render confirmation.
    /// A retry cannot replace a staged or already-cleared render.
    pub async fn render(
        &self,
        command: &Render<'_>,
        client: &DocumentGenerationClient,
        token: &BearerToken,
        mode: Mode,
    ) -> Result<ContentRef, Failure> {
        if let Some(reference) = self.saved_render(command).await? {
            return Ok(reference);
        }
        if mode == Mode::Lookup {
            return Err(Failure::NoReceipt);
        }
        let content = command.render(client, token).await?;
        let reference = serde_json::to_value(content.reference()).map_err(invalid_binding)?;
        let n=self.db.execute(
            "INSERT INTO flow_delivery_content (operation_key,binding,reference,content) VALUES ($1,$2,$3,$4)
             ON CONFLICT DO NOTHING",&[&command.key(),&command.digest(),&reference,&content.bytes()]
        ).await.map_err(unavailable)?;
        if n == 1 {
            return Ok(content.reference().clone());
        }
        // Another worker saved its document first. That one is the document, even
        // if the two PDFs differ in their bytes.
        self.saved_render(command).await?.ok_or(Failure::Unknown)
    }

    /// Settle the key of a document: the saved one, or `None` once no worker can
    /// save one any more. The closed row and a late document compete for the
    /// same key, and whichever comes first stays.
    pub async fn close_render(&self, command: &Render<'_>) -> Result<Option<ContentRef>, Failure> {
        self.db
            .execute(
                "INSERT INTO flow_delivery_content (operation_key,binding,reference,cleared_at)
                 VALUES ($1,$2,'null'::jsonb,clock_timestamp()) ON CONFLICT DO NOTHING",
                &[&command.key(), &command.digest()],
            )
            .await
            .map_err(unavailable)?;
        match self.saved_render(command).await {
            Ok(Some(reference)) => Ok(Some(reference)),
            Err(Failure::Expired) => Ok(None),
            Ok(None) => Err(Failure::Unknown),
            Err(error) => Err(error),
        }
    }

    /// `Expired` means that the key was closed without a document.
    async fn saved_render(&self, command: &Render<'_>) -> Result<Option<ContentRef>, Failure> {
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
        let reference: Value = row.get(1);
        if reference.is_null() {
            return Err(Failure::Expired);
        }
        let reference: ContentRef = serde_json::from_value(reference).map_err(invalid_evidence)?;
        command.validate_reference(&reference)?;
        Ok(Some(reference))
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
        binding_digest(key)?;
        let content = reference.clone().restore(bytes)?;
        let n = self
            .db
            .execute(
                "INSERT INTO flow_delivery_content(operation_key,binding,reference,content)
             VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING",
                &[
                    &key,
                    &reference.source_digest(),
                    &serde_json::to_value(reference).map_err(invalid_binding)?,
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
            &[&key,&reference.source_digest(),&serde_json::to_value(reference).map_err(invalid_binding)?]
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

    /// What the journal binds a key at Document Store to. The worker of an
    /// independent store prepares and compares the account itself, and may
    /// prepare a request that never left for another one. Its journal binds the
    /// request alone. A row that counts the same account stays valid.
    async fn custody(
        &self,
        store: &Store,
        key: &str,
        request: &str,
        token: &BearerToken,
    ) -> Result<String, Failure> {
        let counted = custody_binding(request, token)?;
        if !store.independent {
            return Ok(counted);
        }
        let kept = self
            .db
            .query_opt(
                "SELECT 1 FROM flow_delivery_attempts WHERE operation_key=$1 AND binding=$2",
                &[&key, &counted],
            )
            .await
            .map_err(unavailable)?;
        Ok(if kept.is_some() {
            counted
        } else {
            request.to_owned()
        })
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
        let value = row.get::<_, Option<Value>>(1);
        if value.as_ref().is_some_and(Value::is_null) {
            return Err(Failure::Expired);
        }
        if row.get::<_, String>(0) != binding {
            return Err(Failure::Binding);
        }
        value
            .map(serde_json::from_value)
            .transpose()
            .map_err(invalid_evidence)
    }

    /// A receipt can be installed once. Concurrent observations must agree.
    pub async fn record(
        &self,
        key: &str,
        binding: &str,
        receipt: &impl Serialize,
    ) -> Result<(), Failure> {
        self.save(key, binding, receipt, false).await
    }

    /// The store refused this request because it names no sign-in issuer, and
    /// recorded nothing. The attempt stays with its key, and `refused` takes the
    /// place of its binding. Only this answer leaves that mark: a request whose
    /// answer was lost never carries it.
    async fn refuse(&self, key: &str, binding: &str, refused: &str) -> Result<(), Failure> {
        let marked = self
            .db
            .execute(
                "UPDATE flow_delivery_attempts SET binding=$3
                 WHERE operation_key=$1 AND binding=$2 AND receipt IS NULL",
                &[&key, &binding, &refused],
            )
            .await
            .map_err(unavailable)?;
        if marked != 1 {
            return Err(Failure::UnsafeRepeat);
        }
        Ok(())
    }

    /// Send a refused request again under its own key. The update names the
    /// mark, so of two workers only one gets the turn. The worker has set the
    /// recovery time for this request on the effect.
    async fn resume(
        &self,
        key: &str,
        refused: &str,
        binding: &str,
        budget: TimeDelta,
    ) -> Result<RecoveryWindow, Failure> {
        let row = self
            .db
            .query_opt(
                "UPDATE flow_delivery_attempts a SET binding=$3
                 FROM flow_delivery_children c
                 JOIN flow_effects e ON e.operation_key=c.parent_key
                 WHERE a.operation_key=$1 AND a.binding=$2 AND a.receipt IS NULL
                   AND a.budget_ms=$4 AND c.child_key=a.operation_key
                   AND e.recovery_until > clock_timestamp()
                 RETURNING e.recovery_until,clock_timestamp()",
                &[&key, &refused, &binding, &budget.num_milliseconds()],
            )
            .await
            .map_err(unavailable)?
            .ok_or(Failure::UnsafeRepeat)?;
        window(row.get(0), row.get(1), budget)
    }

    async fn binding(&self, key: &str) -> Result<Option<String>, Failure> {
        Ok(self
            .db
            .query_opt(
                "SELECT binding FROM flow_delivery_attempts WHERE operation_key=$1",
                &[&key],
            )
            .await
            .map_err(unavailable)?
            .map(|row| row.get(0)))
    }

    async fn save(
        &self,
        key: &str,
        binding: &str,
        receipt: &impl Serialize,
        first_upload: bool,
    ) -> Result<(), Failure> {
        let value = serde_json::to_value(receipt).map_err(invalid_evidence)?;
        if value.is_null() {
            return Err(Failure::InvalidEvidence);
        }
        let n = self
            .db
            .execute(
                "UPDATE flow_delivery_attempts SET receipt=$3,
                 first_upload_due=first_upload_due OR ($4 AND receipt IS NULL)
                 WHERE operation_key=$1 AND binding=$2 AND (receipt IS NULL OR receipt=$3)",
                &[&key, &binding, &value, &first_upload],
            )
            .await
            .map_err(unavailable)?;
        if n != 1 {
            return Err(Failure::InvalidEvidence);
        }
        Ok(())
    }

    /// One certificate has a single consumer. Its original policy does not
    /// authorize another reservation after an uncertain dispatch.
    pub async fn store(
        &self,
        command: &Render<'_>,
        request: &Reservation,
        store: &Store,
        token: &BearerToken,
        mode: Mode,
        budget: TimeDelta,
    ) -> Result<Status, Failure> {
        if store.independent || mode == Mode::Repeat {
            return Err(Failure::UnsafeRepeat);
        }
        command.validate_reference(&request.content)?;
        self.transfer(
            command.key(),
            request,
            store,
            token,
            Transfer::Operation(mode),
            budget,
        )
        .await?
        .ok_or(Failure::Unknown)
    }

    /// The worker has freshly authorized the outstanding first upload.
    /// No path through this entry point can reserve another document.
    pub async fn resume_upload(
        &self,
        command: &Render<'_>,
        request: &Reservation,
        store: &Store,
        token: &BearerToken,
        budget: TimeDelta,
    ) -> Result<Status, Failure> {
        if store.independent {
            return Err(Failure::Binding);
        }
        command.validate_reference(&request.content)?;
        self.transfer(
            command.key(),
            request,
            store,
            token,
            Transfer::ResumeUpload,
            budget,
        )
        .await?
        .ok_or(Failure::Unknown)
    }

    /// The caller clears the private content after the last reachable store.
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
        if !store.independent {
            return Err(Failure::Binding);
        }
        self.transfer(
            source_key,
            request,
            store,
            token,
            Transfer::Operation(mode),
            budget,
        )
        .await
    }

    /// Erasure is replay-safe. A receipt remains available but can never
    /// be used to replace cleared bytes or select a different staged file.
    pub async fn clear(&self, key: &str, reference: &ContentRef) -> Result<(), Failure> {
        let n = self
            .db
            .execute(
                "UPDATE flow_delivery_content SET content=NULL,
                cleared_at=COALESCE(cleared_at,clock_timestamp())
             WHERE operation_key=$1 AND binding=$2 AND reference=$3",
                &[
                    &key,
                    &reference.source_digest(),
                    &serde_json::to_value(reference).map_err(invalid_binding)?,
                ],
            )
            .await
            .map_err(unavailable)?;
        if n != 1 {
            return Err(Failure::Binding);
        }
        Ok(())
    }

    /// Settle the key of a cancelled store step. `None` means that nothing is
    /// stored under it now or later. `Pending` means that a document is
    /// reserved and an earlier upload can still end. This sends no file.
    pub async fn close_archive(
        &self,
        source_key: &str,
        request: &Reservation,
        store: &Store,
        token: &BearerToken,
        budget: TimeDelta,
    ) -> Result<Option<Status>, Failure> {
        if !store.independent {
            return Err(Failure::Binding);
        }
        self.transfer(source_key, request, store, token, Transfer::Close, budget)
            .await
    }

    async fn transfer(
        &self,
        source_key: &str,
        request: &Reservation,
        store: &Store,
        token: &BearerToken,
        mode: Transfer,
        budget: TimeDelta,
    ) -> Result<Option<Status>, Failure> {
        let first = mode == Transfer::Operation(Mode::First);
        let lookup = mode == Transfer::Operation(Mode::Lookup);
        let close = mode == Transfer::Close;
        let key = request.key();
        let binding = &self.custody(store, key, request.digest(), token).await?;
        let upload_binding = digest(&(binding, request.upload_key()))?;
        let mut saved = self.receipt::<Reserved>(key, binding).await?;
        if first && saved.is_some() {
            return Err(Failure::UnsafeRepeat);
        }
        if mode == Transfer::ResumeUpload && saved.is_none() {
            return Err(Failure::Unknown);
        }
        if saved.is_none() && !first {
            // Do not trust an earlier absence when a delayed write could
            // have committed since the worker authorized its protected retry.
            let found = if close {
                store.settle_reservation(request, token).await
            } else {
                store.reservation_receipt(request, token).await
            };
            saved = match found {
                // Reserved in a custody that Flow sends no file into. Nothing
                // is stored under this key now or later.
                Err(Failure::Refused) if lookup || close => None,
                found if lookup || close => found?,
                found => found.map_err(unwritten)?,
            };
            if let Some(reserved) = &saved {
                self.save(key, binding, reserved, !store.independent)
                    .await?;
            } else if lookup || close {
                return Ok(None);
            }
        }
        let reserved = match saved {
            Some(reserved) => reserved,
            None => {
                // Never create a new reservation for missing or changed bytes.
                self.load_staged(source_key, &request.content).await?;
                // A crash cannot leave a lone reserve attempt with no upload
                // identity. Both rows commit before either exchange.
                if first {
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
                        .map_err(started_twice)?;
                }
                let window = self.attempt(key, binding, Mode::Lookup, budget).await?;
                self.attempt(request.upload_key(), &upload_binding, Mode::Lookup, budget)
                    .await?;
                let reserved = store.reserve(request, token, window).await?;
                self.save(key, binding, &reserved, !store.independent)
                    .await?;
                reserved
            }
        };
        if reserved.content != request.content {
            return Err(Failure::Binding);
        }
        // Read the clock before the document, so that no upload can end between.
        let lapsed = reserved.lapsed()?;
        let state = match store.observe(&reserved, token).await {
            // Past the deadline a cancel waits until no upload can end any
            // more. Then nothing is stored under this key now or later.
            Err(Failure::Expired) if close && lapsed => return Ok(None),
            Err(Failure::Expired) if close => return Ok(Some(Status::Pending)),
            observed => observed?,
        };
        let state = if matches!(state, Status::AwaitingContent) {
            if lookup {
                // A failed or delayed previous upload is never permission
                // for a second upload under the one-attempt policy.
                if !store.independent
                    && self
                        .db
                        .query_opt(
                            "SELECT 1 FROM flow_delivery_attempts
                     WHERE operation_key=$1 AND binding=$2 AND first_upload_due",
                            &[&key, &binding],
                        )
                        .await
                        .map_err(unavailable)?
                        .is_none()
                {
                    return Err(Failure::Unknown);
                }
                return Ok(Some(state));
            }
            // A cancel sends nothing. An upload that left before it can still
            // end, so the reservation stays open until its deadline.
            if close {
                return Ok(Some(Status::Pending));
            }
            let content = self.load_staged(source_key, &request.content).await?;
            self.attempt(request.upload_key(), &upload_binding, Mode::Lookup, budget)
                .await?;
            if !store.independent {
                // Both the original dispatcher and a resumed worker must
                // win this same claim. A crash after it permits lookup only.
                let claimed = self.db.execute(
                    "UPDATE flow_delivery_attempts SET first_upload_due=false
                     WHERE operation_key=$1 AND binding=$2 AND first_upload_due
                       AND receipt=$3 AND first_at + budget_ms * interval '1 millisecond' > clock_timestamp()",
                    &[&key, &binding, &serde_json::to_value(&reserved).map_err(invalid_binding)?],
                ).await.map_err(unavailable)?;
                if claimed != 1 {
                    return Err(Failure::UnsafeRepeat);
                }
            }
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
            if !store.independent {
                self.clear(source_key, &request.content).await?;
            }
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
        // The digest of a request leaves out the sign-in issuer, which can be
        // named later. The journal tells what has left with it from the rest.
        let unnamed = self.custody(store, key, request.digest(), token).await?;
        let refused = digest(&("sign-in-issuer-missing", &unnamed))?;
        let issuer = request.request().grantee.sign_in_issuer.as_ref();
        let named = issuer
            .map(|issuer| digest(&(&unnamed, issuer)))
            .transpose()?;
        let kept = self.binding(key).await?;
        let corrects = kept.as_ref() == Some(&refused);
        let binding = match &named {
            Some(_) if kept.as_ref() == Some(&unnamed) => &unnamed,
            Some(named) => named,
            None => &unnamed,
        };
        let mut saved = if corrects {
            None
        } else {
            self.receipt::<Grant>(key, binding).await?
        };
        if corrects && mode == Mode::Lookup {
            return Ok(None);
        }
        if saved.is_none() && named.is_some() && binding == &unnamed {
            return Err(Failure::SignInIssuerChanged);
        }
        if saved.is_none() && mode != Mode::First && !corrects {
            let found = store.grant_receipt(request, token).await;
            saved = if mode == Mode::Lookup {
                found?
            } else {
                found.map_err(unwritten)?
            };
            if let Some(grant) = &saved {
                self.record(key, binding, grant).await?;
            } else if mode == Mode::Lookup {
                return Ok(None);
            } else if !store.independent {
                return Err(Failure::UnsafeRepeat);
            }
        }
        let grant = match saved {
            Some(grant) => grant,
            None => {
                let window = if corrects {
                    self.resume(key, &refused, binding, budget).await?
                } else {
                    self.attempt(key, binding, mode, budget).await?
                };
                let grant = store.grant(request, token, window).await;
                if matches!(grant, Err(Failure::SignInIssuerMissing)) {
                    self.refuse(key, binding, &refused).await?;
                }
                let grant = grant?;
                self.record(key, binding, &grant).await?;
                grant
            }
        };
        if !request.accepts(&grant, token) {
            return Err(Failure::InvalidEvidence);
        }
        store.check_access(&grant, token).await?;
        Ok(Some(grant))
    }
}
