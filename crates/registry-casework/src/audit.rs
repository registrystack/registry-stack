// SPDX-License-Identifier: Apache-2.0
//! Casework audit entries written through the platform audit writer.
//!
//! Every audited operation appends one `request` entry before its transaction
//! opens and, once the transaction commits, one `response` entry per domain
//! event it recorded, all sharing one correlation. A caller-requested
//! operation that recorded no domain event, such as an idempotent replay,
//! appends one `response` entry naming its terminal outcome instead, so no
//! caller-requested result is released without an accepted `response` entry.
//! One whose change is not known to have committed, a refusal, a failure, a
//! canceled request, or a commit whose acknowledgment never arrived and whose
//! outcome could not be read back as committed, appends
//! `{event, outcome: "unfinished"}` as its `response` entry when its
//! operation is dropped, so no `request` entry stays unpaired. A commit whose
//! acknowledgment never arrived is read back first: one that took effect is
//! recorded by its domain events like any other.
//! Entries carry only event metadata and keyed references, never source
//! selectors, free-text reasons, receipts, or issuer and subject identities.

use registry_platform_audit::{
    AuditEntry, AuditKeyHasher, AuditRequest, AuditWriter, CallContextAudit, CallContextAuditError,
};
use registry_platform_oidc::call_context::VerifiedCallContext;
use serde_json::{json, Map, Value};
use uuid::Uuid;

use crate::http::{REQUEST_CALL_CONTEXT, REQUEST_TRACE};
use crate::StoreError;

/// The schema identifier every Casework audit entry carries.
pub const CASEWORK_AUDIT_SCHEMA: &str = "registry-casework-audit/v1";

/// The process-wide Casework audit destination and the key that pseudonymizes
/// identifiers before they reach it.
#[derive(Clone)]
pub struct CaseworkAudit {
    writer: AuditWriter,
    identifiers: AuditKeyHasher,
    /// A test switch that reports the next commits that took effect as ones
    /// whose acknowledgment never arrived.
    #[cfg(any(test, feature = "postgres-test"))]
    lose_acknowledgment: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    /// A test statement run, on the read-back connection, just before the
    /// next read-back.
    #[cfg(any(test, feature = "postgres-test"))]
    before_read_back: std::sync::Arc<std::sync::Mutex<Option<String>>>,
}

impl std::fmt::Debug for CaseworkAudit {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CaseworkAudit")
            .field("writer", &self.writer)
            .finish_non_exhaustive()
    }
}

impl CaseworkAudit {
    #[must_use]
    pub fn new(writer: AuditWriter, identifiers: AuditKeyHasher) -> Self {
        Self {
            writer,
            identifiers,
            #[cfg(any(test, feature = "postgres-test"))]
            lose_acknowledgment: std::sync::Arc::default(),
            #[cfg(any(test, feature = "postgres-test"))]
            before_read_back: std::sync::Arc::default(),
        }
    }

    /// Whether the destination can still accept entries.
    pub async fn ready(&self) -> bool {
        self.writer.ready().await
    }

    /// Append one entry the shared hook delivery worker built. It carries
    /// identifiers of the event only, so nothing in it is pseudonymized.
    pub(crate) async fn append(
        &self,
        entry: registry_platform_audit::AuditEntry,
    ) -> Result<(), StoreError> {
        self.writer
            .append(entry)
            .await
            .map_err(|_| StoreError::AuditUnavailable)
    }

    /// Append the `request` entry of one audited operation. The caller opens
    /// no transaction and reads no protected row unless this is accepted.
    pub(crate) async fn begin(&self, request: Value) -> Result<AuditOperation, StoreError> {
        self.begin_with_schema(CASEWORK_AUDIT_SCHEMA, request).await
    }

    /// Append the `request` entry of one audited operation under `schema`;
    /// its `response` entries carry the same schema.
    pub(crate) async fn begin_with_schema(
        &self,
        schema: &str,
        request: Value,
    ) -> Result<AuditOperation, StoreError> {
        let record = published_audit_record(request, &self.identifiers, Some(schema))
            .map_err(|()| StoreError::Corrupt)?;
        let event = record
            .get("event")
            .and_then(Value::as_str)
            .ok_or(StoreError::Corrupt)?
            .to_owned();
        let unfinished = self.minimized(json!({"event": event, "outcome": "unfinished"}))?;
        let request = self
            .writer
            .begin(schema, Uuid::new_v4().to_string(), record, unfinished)
            .await
            .map_err(|_| StoreError::AuditUnavailable)?;
        Ok(AuditOperation {
            audit: self.clone(),
            pairing: Pairing::Requested { request, event },
            outcome: None,
            responses: Vec::new(),
            read_back: None,
        })
    }

    /// Start an audited unit of background work that no caller requested,
    /// such as reconciliation or a clock pass. It writes no `request` entry;
    /// its `response` entries share a correlation that identifies this run.
    /// A stopped destination refuses the work before its transaction opens.
    pub(crate) async fn begin_background(&self) -> Result<AuditOperation, StoreError> {
        if !self.writer.ready().await {
            return Err(StoreError::AuditUnavailable);
        }
        Ok(AuditOperation {
            audit: self.clone(),
            pairing: Pairing::Background {
                correlation: Uuid::new_v4().to_string(),
            },
            outcome: None,
            responses: Vec::new(),
            read_back: None,
        })
    }

    /// The key that pseudonymizes identifiers for this destination.
    #[must_use]
    pub(crate) fn identifiers(&self) -> AuditKeyHasher {
        self.identifiers.clone()
    }

    fn minimized(&self, record: Value) -> Result<Value, StoreError> {
        published_audit_record(record, &self.identifiers, None).map_err(|()| StoreError::Corrupt)
    }

    /// Fail a commit that took effect, as a connection lost before its
    /// acknowledgment arrived does, when the test switch asks for it.
    #[cfg(any(test, feature = "postgres-test"))]
    fn acknowledged(&self) -> Result<(), StoreError> {
        use std::sync::atomic::Ordering::SeqCst;
        if self
            .lose_acknowledgment
            .fetch_update(SeqCst, SeqCst, |left| left.checked_sub(1))
            .is_ok()
        {
            return Err(StoreError::Unavailable);
        }
        Ok(())
    }

    /// Take the test statement set for the next read-back.
    #[cfg(any(test, feature = "postgres-test"))]
    fn take_before_read_back(&self) -> Option<String> {
        self.before_read_back
            .lock()
            .expect("the read-back statement is never held across a panic")
            .take()
    }
}

/// `identifiers` is a JSON object of the identifiers the request names, keyed
/// by the record field that carries them (`reviewTaskId`, `grantId`, `teamId`,
/// `queueId`, `reviewRequestId`, `completionEventId`); minimization keeps only their keyed
/// pseudonyms.
///
/// The `request` fields an audited operation names before it opens its
/// transaction: the event it performs, the caller's profile and pseudonymized
/// principal, and the identifiers the request names.
pub(crate) fn request_record(
    event: &str,
    actor: Option<&registry_casework_core::ActorContext>,
    profile_id: &str,
    identifiers: Value,
) -> Value {
    let mut record = Map::new();
    record.insert(
        "event".to_owned(),
        Value::String(format!("casework.{event}")),
    );
    record.insert("profileId".to_owned(), Value::String(profile_id.to_owned()));
    if let Some(actor) = actor {
        record.insert(
            "actor".to_owned(),
            json!({"issuer": actor.principal.issuer, "subject": actor.principal.subject}),
        );
    }
    if let Value::Object(identifiers) = identifiers {
        record.extend(identifiers);
    }
    Value::Object(record)
}

pub(crate) fn delegated_read_request_record(
    event: &str,
    actor: &registry_casework_core::ActorContext,
    gateway: &registry_casework_core::IssuerPrincipal,
    client: &str,
    policy_id: &str,
    identifiers: Value,
) -> Value {
    let mut record = request_record(event, Some(actor), &actor.profile_id, identifiers);
    let fields = record.as_object_mut().expect("request record is an object");
    fields.insert(
        "gatewayActor".to_owned(),
        json!({"issuer": gateway.issuer, "subject": gateway.subject}),
    );
    fields.insert("gatewayClient".to_owned(), Value::String(client.to_owned()));
    fields.insert(
        "readerPolicyId".to_owned(),
        Value::String(policy_id.to_owned()),
    );
    fields.insert(
        "roleMode".to_owned(),
        Value::String("delegated-staff-read".to_owned()),
    );
    record
}

/// The terminal outcome of a caller-requested operation that succeeded
/// without recording a domain event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AuditOutcome {
    /// A read completed and released its result after terminal audit.
    Succeeded,
    /// A retained wake was queued again. The receiver has not acknowledged it.
    Queued,
    /// It returned the result retained for an earlier request it repeats,
    /// such as one under the same idempotency key.
    Replayed,
    /// The state it asked for already held, so it recorded no domain event.
    Unchanged,
    /// It was refused before its transaction changed anything.
    Refused,
    /// It failed and its transaction rolled back.
    Failed,
}

pub(crate) fn review_read_outcome<T>(
    outcome: &Result<T, crate::ReviewRuntimeError>,
) -> AuditOutcome {
    match outcome {
        Ok(_) => AuditOutcome::Succeeded,
        Err(
            crate::ReviewRuntimeError::Forbidden(_)
            | crate::ReviewRuntimeError::NotFound
            | crate::ReviewRuntimeError::SourceConcealed
            | crate::ReviewRuntimeError::NotHeldByReader
            | crate::ReviewRuntimeError::SourceProfileRequired
            | crate::ReviewRuntimeError::ResultExpired
            | crate::ReviewRuntimeError::Invalid,
        ) => AuditOutcome::Refused,
        Err(_read_failure) => AuditOutcome::Failed,
    }
}

impl AuditOutcome {
    fn as_str(self) -> &'static str {
        match self {
            Self::Succeeded => "succeeded",
            Self::Queued => "queued",
            Self::Replayed => "replayed",
            Self::Unchanged => "unchanged",
            Self::Refused => "refused",
            Self::Failed => "failed",
        }
    }
}

/// One audited operation whose `request` entry was accepted. It collects the
/// minimized `response` records its transaction produces and appends them
/// once the transaction commits. Dropped before then, a caller-requested
/// operation appends its `unfinished` response entry.
#[must_use = "an audited operation appends its response entries only when completed"]
pub(crate) struct AuditOperation {
    audit: CaseworkAudit,
    pairing: Pairing,
    outcome: Option<AuditOutcome>,
    responses: Vec<(Uuid, Value)>,
    /// The pool a commit whose acknowledgment never arrived reads its
    /// transaction's status back through.
    read_back: Option<deadpool_postgres::Pool>,
}

/// What reading back an unacknowledged commit found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReadBack {
    /// Committed, confirmed by a stored event the operation recorded.
    Committed,
    RolledBack,
    InProgress,
    Unknown,
}

/// Whether a `COMMIT` that returned `error` is known to have rolled back.
/// Only an error the server reported at `ERROR` severity proves it. A
/// session that ended while it committed, with a `FATAL` report or none,
/// may have committed first.
fn rolled_back(error: &tokio_postgres::Error) -> bool {
    error.as_db_error().is_some_and(|error| {
        error.parsed_severity() == Some(tokio_postgres::error::Severity::Error)
    })
}

/// How long a commit whose caller was canceled is read back before its
/// outcome is treated as unknown, and how often.
const SETTLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
const SETTLE_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(50);

/// Holds an operation while its `COMMIT` is in flight. Dropped armed, as
/// when the caller's future is canceled, it settles the operation in a task
/// of its own, so a change that commits without its caller is still
/// answered.
struct SettleOnCancel {
    operation: Option<AuditOperation>,
    transaction_id: String,
}

impl SettleOnCancel {
    fn operation(&self) -> &AuditOperation {
        self.operation
            .as_ref()
            .expect("an armed settlement holds its operation")
    }

    fn disarm(mut self) -> AuditOperation {
        self.operation
            .take()
            .expect("an armed settlement holds its operation")
    }
}

impl Drop for SettleOnCancel {
    fn drop(&mut self) {
        let Some(operation) = self.operation.take() else {
            return;
        };
        let transaction_id = std::mem::take(&mut self.transaction_id);
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => {
                runtime.spawn(operation.settle_canceled_commit(transaction_id));
            }
            Err(_) => tracing::error!(
                "a Casework commit whose caller was canceled cannot be settled outside a runtime; its response entry is unfinished"
            ),
        }
    }
}

/// What an audited `COMMIT` answered, short of a refusal: `None` when it was
/// acknowledged and every response entry is appended, otherwise the operation
/// whose commit may or may not have taken effect and the error it returned.
#[must_use = "an uncertain commit is read back only by `settle`"]
pub(crate) struct AuditCommit(Option<(SettleOnCancel, StoreError)>);

impl AuditCommit {
    /// Read an uncertain commit back and answer its operation. `client` is
    /// the connection the commit ran on.
    pub(crate) async fn settle(self, client: deadpool_postgres::Client) -> Result<(), StoreError> {
        let Some((settling, error)) = self.0 else {
            return Ok(());
        };
        // Give up the first connection before the read-back takes one, so
        // uncertain commits never wait for each other's connection. Closing
        // it is safe: this session can no longer tell the outcome, and
        // closing cannot change it. The read-back asks the server for the
        // transaction's status by its id, which needs no session. The session
        // is not returned to the pool, because its state is unknown.
        drop(deadpool_postgres::Client::take(client));
        let read_back = settling
            .operation()
            .read_back(&settling.transaction_id)
            .await;
        let this = settling.disarm();
        match read_back {
            ReadBack::Committed => {
                tracing::warn!(
                    "a Casework commit was not acknowledged but took effect; its response entries are appended"
                );
                this.complete().await
            }
            ReadBack::RolledBack => Err(error),
            ReadBack::InProgress | ReadBack::Unknown => {
                tracing::error!(
                    "a Casework commit was not acknowledged and its outcome could not be read back; its response entry is unfinished"
                );
                if this.abandon_unresolved().await.is_err() {
                    tracing::error!(
                        "the unfinished response entries of an unresolved Casework commit were refused"
                    );
                }
                Err(error)
            }
        }
    }
}

/// How an operation's `response` entries are correlated.
enum Pairing {
    /// A caller-requested operation: its accepted `request` entry, which owes
    /// the `response` entries, and the event that entry names.
    Requested {
        request: AuditRequest,
        event: String,
    },
    /// Background work no caller requested, which writes no `request` entry.
    Background { correlation: String },
}

impl AuditOperation {
    /// Read the outcome of a commit whose acknowledgment never arrived
    /// through `pool`, on a connection of its own.
    pub(crate) fn with_read_back(mut self, pool: deadpool_postgres::Pool) -> Self {
        self.read_back = Some(pool);
        self
    }

    /// Name the terminal outcome of a caller-requested operation that may
    /// record no domain event. It is appended as the operation's `response`
    /// entry only when no domain event was recorded; background work ignores
    /// it.
    pub(crate) fn record_outcome(&mut self, outcome: AuditOutcome) {
        self.outcome = Some(outcome);
    }

    /// Answer a caller-requested operation whose transaction rolled back with
    /// `outcome`, dropping any domain event it recorded before the rollback,
    /// since none of them took effect.
    pub(crate) async fn conclude_without_change(
        mut self,
        outcome: AuditOutcome,
    ) -> Result<(), StoreError> {
        self.responses.clear();
        self.outcome = Some(outcome);
        self.complete().await
    }

    /// Refuse a caller-requested operation that has neither a domain event
    /// nor a terminal outcome to append, since its result would leave without
    /// an accepted `response` entry.
    fn ensure_terminal(&self) -> Result<(), StoreError> {
        if matches!(self.pairing, Pairing::Requested { .. })
            && self.responses.is_empty()
            && self.outcome.is_none()
        {
            tracing::error!(
                "a Casework audited operation has no response entry to append; its result is withheld"
            );
            return Err(StoreError::AuditUnavailable);
        }
        Ok(())
    }

    /// Record one domain event. A record that cannot be minimized fails the
    /// caller before its transaction commits.
    pub(crate) fn record(&mut self, event_id: Uuid, record: Value) -> Result<(), StoreError> {
        let record =
            audit_record_with_event_id(event_id, record).map_err(|()| StoreError::Corrupt)?;
        let record = self.audit.minimized(record)?;
        self.responses.push((event_id, record));
        Ok(())
    }

    /// Commit `transaction` and append one `response` entry per recorded event,
    /// or the terminal outcome when none was recorded. A caller-requested
    /// operation with neither is refused before `transaction` commits.
    ///
    /// A commit that fails may still have taken effect, as when the
    /// connection is lost after `COMMIT` reached the database. One the
    /// server refused at `ERROR` severity rolled back. Otherwise the outcome
    /// is uncertain, and [`AuditCommit::settle`] reads the transaction's
    /// status back on another connection: a committed change is answered and
    /// appended like any other, and one that rolled back or whose outcome
    /// cannot be established returns the commit error, so the dropped
    /// operation appends its unfinished response.
    ///
    /// A caller canceled once `COMMIT` was sent does not take the operation
    /// with it: a task of its own reads the transaction's status back and
    /// answers the operation the same way.
    pub(crate) async fn commit(
        self,
        transaction: deadpool_postgres::Transaction<'_>,
    ) -> Result<AuditCommit, StoreError> {
        self.ensure_terminal()?;
        let transaction_id: String = transaction
            .query_one("SELECT pg_current_xact_id()::text", &[])
            .await?
            .get(0);
        // From here the change may commit even if the caller stops waiting,
        // so a canceled caller hands the operation to a task that settles it.
        let settling = SettleOnCancel {
            operation: Some(self),
            transaction_id,
        };
        let committed = transaction.commit().await.map_err(StoreError::from);
        #[cfg(any(test, feature = "postgres-test"))]
        let committed = committed.and_then(|()| settling.operation().audit.acknowledged());
        if let Err(error) = committed {
            if matches!(&error, StoreError::Postgres(error) if rolled_back(error)) {
                drop(settling.disarm());
                return Err(error);
            }
            return Ok(AuditCommit(Some((settling, error))));
        }
        settling.disarm().complete().await?;
        Ok(AuditCommit(None))
    }

    /// Settle an operation whose caller stopped waiting after its `COMMIT`
    /// was sent. The transaction's status is read back until it resolves or
    /// [`SETTLE_TIMEOUT`] passes: a committed change is answered like any
    /// other, a rolled-back one is answered as a failed commit is, and one
    /// whose outcome stays unknown is answered unfinished.
    async fn settle_canceled_commit(self, transaction_id: String) {
        let deadline = tokio::time::Instant::now() + SETTLE_TIMEOUT;
        let read_back = loop {
            let read_back = self.read_back(&transaction_id).await;
            if read_back != ReadBack::InProgress || tokio::time::Instant::now() >= deadline {
                break read_back;
            }
            tokio::time::sleep(SETTLE_POLL_INTERVAL).await;
        };
        let settled = match read_back {
            ReadBack::Committed => self.complete().await,
            // Dropping a caller-requested operation answers its request
            // unfinished; background work that rolled back left no change.
            ReadBack::RolledBack => Ok(()),
            ReadBack::InProgress | ReadBack::Unknown => {
                tracing::error!(
                    "a Casework commit whose caller was canceled could not be read back; its response entry is unfinished"
                );
                self.abandon_unresolved().await
            }
        };
        if settled.is_err() {
            tracing::error!(
                "the response entries of a Casework commit whose caller was canceled were refused"
            );
        }
    }

    /// Answer an operation whose commit outcome could not be read back. A
    /// caller-requested operation is dropped, so its `request` entry is
    /// answered unfinished. Background work has no `request` entry to answer,
    /// so each event it recorded is appended as `{event, eventId, outcome:
    /// "unfinished"}` under its correlation, leaving a trace of work that may
    /// have committed. Like [`Self::complete`], the entries are written in one
    /// task that outlives a canceled caller.
    async fn abandon_unresolved(self) -> Result<(), StoreError> {
        let Self {
            audit,
            pairing,
            responses,
            ..
        } = self;
        let Pairing::Background { correlation } = pairing else {
            return Ok(());
        };
        let records = responses
            .into_iter()
            .map(|(_, record)| {
                audit.minimized(json!({
                    "event": record["event"].clone(),
                    "eventId": record["eventId"].clone(),
                    "outcome": "unfinished",
                }))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let writer = audit.writer;
        tokio::spawn(async move {
            for record in records {
                writer
                    .append(AuditEntry::response(
                        CASEWORK_AUDIT_SCHEMA,
                        correlation.clone(),
                        record,
                    ))
                    .await
                    .map_err(|_| StoreError::AuditUnavailable)?;
            }
            Ok(())
        })
        .await
        .map_err(|_| StoreError::AuditUnavailable)?
    }

    /// Read whether the transaction `transaction_id` committed, on a
    /// connection outside any transaction. It writes nothing.
    ///
    /// The transaction id alone proves only a rollback. After a failover to
    /// a standby that never received the `COMMIT`, the promoted server can
    /// hand the same id to another transaction and report it committed, so
    /// a committed status counts only with a domain event row this operation
    /// wrote. An operation that recorded no event has no such row and its
    /// committed status stays unknown.
    async fn read_back(&self, transaction_id: &str) -> ReadBack {
        let Some(pool) = &self.read_back else {
            return ReadBack::Unknown;
        };
        let Ok(client) = pool.get().await else {
            return ReadBack::Unknown;
        };
        #[cfg(any(test, feature = "postgres-test"))]
        if let Some(statement) = self.audit.take_before_read_back() {
            client
                .batch_execute(&statement)
                .await
                .expect("the test statement before a read-back runs");
        }
        let status = client
            .query_one("SELECT pg_xact_status($1::text::xid8)", &[&transaction_id])
            .await
            .map(|row| row.get::<_, Option<String>>(0));
        match status.as_ref().map(|status| status.as_deref()) {
            Ok(Some("committed")) => self.witnessed(&client).await,
            Ok(Some("aborted")) => ReadBack::RolledBack,
            Ok(Some("in progress")) => ReadBack::InProgress,
            // Too old to report, or unreadable.
            _ => ReadBack::Unknown,
        }
    }

    /// Whether a domain event this operation recorded is stored, which
    /// confirms a committed status for its transaction.
    async fn witnessed(&self, client: &deadpool_postgres::Object) -> ReadBack {
        let events: Vec<Uuid> = self.responses.iter().map(|(event, _)| *event).collect();
        if events.is_empty() {
            return ReadBack::Unknown;
        }
        let stored = client
            .query_one(
                "SELECT EXISTS (SELECT 1 FROM casework_review_history WHERE event_id = ANY($1))
                     OR EXISTS (SELECT 1 FROM casework_directory_events WHERE event_id = ANY($1))
                     OR EXISTS (SELECT 1 FROM casework_review_terminal_events WHERE event_id = ANY($1))
                     OR EXISTS (SELECT 1 FROM casework_review_ask_events WHERE event_id = ANY($1))
                     OR EXISTS (SELECT 1 FROM casework_review_submission_closures WHERE event_id = ANY($1))",
                &[&events],
            )
            .await
            .map(|row| row.get::<_, bool>(0));
        match stored {
            Ok(true) => ReadBack::Committed,
            _ => ReadBack::Unknown,
        }
    }

    /// Append one `response` entry per recorded event, or one naming the
    /// terminal outcome of a caller-requested operation that recorded none.
    /// The caller's transaction has committed, so a refusal here reports the
    /// destination unavailable while the committed change stays in place.
    /// The entries are written in one task that outlives a canceled caller,
    /// so a caller that stops waiting cannot leave part of them unwritten.
    pub(crate) async fn complete(self) -> Result<(), StoreError> {
        self.ensure_terminal()?;
        let Self {
            audit,
            mut pairing,
            outcome,
            responses,
            ..
        } = self;
        let mut records: Vec<Value> = responses.into_iter().map(|(_, record)| record).collect();
        if records.is_empty() {
            if let (Pairing::Requested { event, .. }, Some(outcome)) = (&pairing, outcome) {
                records
                    .push(audit.minimized(json!({"event": event, "outcome": outcome.as_str()}))?);
            }
        }
        let writer = audit.writer;
        tokio::spawn(async move {
            for record in records {
                match &mut pairing {
                    Pairing::Requested { request, .. } => request.respond(record).await,
                    Pairing::Background { correlation } => {
                        writer
                            .append(AuditEntry::response(
                                CASEWORK_AUDIT_SCHEMA,
                                correlation.clone(),
                                record,
                            ))
                            .await
                    }
                }
                .map_err(|_| StoreError::AuditUnavailable)?;
            }
            Ok(())
        })
        .await
        .map_err(|_| StoreError::AuditUnavailable)?
    }
}

/// Casework refuses parties at admission, so every verified call here is a
/// function call. Its signed subject is independent of the Casework actor.
fn audit_call_context(
    context: &VerifiedCallContext,
    identifiers: &AuditKeyHasher,
) -> Result<CallContextAudit, CallContextAuditError> {
    if context.function.is_none() {
        return Err(CallContextAuditError::InvalidField("function"));
    }
    context.to_audit(Some(identifiers))
}

/// The journal carries only event metadata and keyed references, never source
/// selectors, free-text reasons, receipts, or issuer/subject identities.
fn published_audit_record(
    record: Value,
    identifiers: &AuditKeyHasher,
    request_schema: Option<&str>,
) -> Result<Value, ()> {
    let raw = record.as_object().ok_or(())?;
    let mut published = Map::new();
    for field in [
        "event",
        "eventId",
        "profileId",
        "taskRevision",
        "directoryRevision",
        "erasedCount",
        "actorRef",
        "accountabilityEventId",
        "outcome",
        "publicReasonGiven",
        "activationId",
        "activeActivationId",
        "packageDigest",
        "predecessorPackageDigest",
        "planKind",
        "roleMode",
        "operatorReferenceHash",
        "redeliveryReasonCode",
        "redeliveryGeneration",
        "schemaVersionsApplied",
        "readerPolicyId",
        "blockedBy",
    ] {
        if let Some(value) = raw.get(field) {
            published.insert(field.to_owned(), value.clone());
        }
    }
    // Only the HTTP scope can supply these fields. Never copy them from the
    // event object, which is also used to build response records.
    if request_schema == Some(CASEWORK_AUDIT_SCHEMA) {
        if let Ok(trace) = REQUEST_TRACE.try_with(|trace| json!(trace.trace_id)) {
            published.insert("traceId".to_owned(), trace);
        }
        if let Ok(Some(context)) = REQUEST_CALL_CONTEXT.try_with(|slot| {
            slot.get()
                .map(|context| audit_call_context(context, identifiers))
        }) {
            published.insert("callContext".to_owned(), json!(context.map_err(|_| ())?));
        }
    }
    for (field, output) in [
        ("reviewTaskId", "reviewTaskPseudonym"),
        ("grantId", "grantPseudonym"),
        ("teamId", "teamPseudonym"),
        ("queueId", "queuePseudonym"),
        ("reviewRequestId", "reviewRequestPseudonym"),
        ("completionEventId", "completionEventPseudonym"),
        ("documentId", "documentPseudonym"),
        ("documentVersionId", "documentVersionPseudonym"),
    ] {
        if let Some(value) = raw.get(field) {
            let value = value.as_str().ok_or(())?;
            let hash = reference_pseudonym(identifiers, field, value)?;
            published.insert(output.to_owned(), Value::String(hash));
        }
    }
    if let Some(actor) = raw.get("actor").filter(|value| !value.is_null()) {
        let issuer = actor.get("issuer").and_then(Value::as_str).ok_or(())?;
        let subject = actor.get("subject").and_then(Value::as_str).ok_or(())?;
        let hash = principal_pseudonym(identifiers, issuer, subject)?;
        published.insert("principalPseudonym".to_owned(), Value::String(hash));
    }
    if let Some(actor) = raw.get("gatewayActor").filter(|value| !value.is_null()) {
        let issuer = actor.get("issuer").and_then(Value::as_str).ok_or(())?;
        let subject = actor.get("subject").and_then(Value::as_str).ok_or(())?;
        let hash = principal_pseudonym(identifiers, issuer, subject)?;
        published.insert("gatewayPseudonym".to_owned(), Value::String(hash));
    }
    if let Some(client) = raw.get("gatewayClient") {
        let client = client.as_str().ok_or(())?;
        let hash = identifiers
            .audit_reference_hash("casework-client-v1", "", client)
            .map_err(|_| ())?;
        published.insert("clientPseudonym".to_owned(), Value::String(hash));
    }
    Ok(Value::Object(published))
}

/// The keyed pseudonym of an identifier the record names in `field`.
fn reference_pseudonym(
    identifiers: &AuditKeyHasher,
    field: &str,
    value: &str,
) -> Result<String, ()> {
    identifiers
        .audit_reference_hash("casework-reference-v1", field, value)
        .map_err(|_| ())
}

/// The keyed pseudonym of an issuer-scoped principal.
fn principal_pseudonym(
    identifiers: &AuditKeyHasher,
    issuer: &str,
    subject: &str,
) -> Result<String, ()> {
    let canonical = serde_json::to_string(&(issuer, subject)).map_err(|_| ())?;
    identifiers
        .audit_reference_hash("casework-principal-v1", "", &canonical)
        .map_err(|_| ())
}

fn audit_record_with_event_id(event_id: Uuid, mut record: Value) -> Result<Value, ()> {
    let fields = record.as_object_mut().ok_or(())?;
    let event_id = event_id.to_string();
    match fields.get("eventId") {
        Some(Value::String(existing)) if existing == &event_id => {}
        Some(_) => return Err(()),
        None => {
            fields.insert("eventId".to_owned(), Value::String(event_id));
        }
    }
    Ok(record)
}

#[cfg(any(test, feature = "postgres-test"))]
mod capture {
    use std::io::{self, Write};
    use std::sync::{Arc, Condvar, Mutex};
    use std::time::Duration;

    use registry_platform_audit::{AuditKeyHasher, AuditWriter};
    use serde_json::Value;

    use super::CaseworkAudit;

    #[derive(Default)]
    struct CaptureState {
        bytes: Vec<u8>,
        accepted_lines: Option<usize>,
        /// The writer recording here, so a read can wait for the entries it
        /// writes when a request handle is dropped.
        writer: Option<AuditWriter>,
        /// The switch the audit recording here reads before it treats a
        /// commit as acknowledged.
        lose_acknowledgment: Arc<std::sync::atomic::AtomicUsize>,
        /// The statement the audit recording here runs before its next
        /// read-back.
        before_read_back: Arc<Mutex<Option<String>>>,
    }

    /// A switch that holds the write of one line until it is released, kept
    /// apart from the accepted lines so a held write blocks no reader.
    #[derive(Default)]
    struct Gate {
        state: Mutex<GateState>,
        changed: Condvar,
    }

    #[derive(Default)]
    struct GateState {
        /// The index of the line whose write is held.
        hold_at: Option<usize>,
        /// Whether that write has started and is waiting.
        holding: bool,
    }

    /// The lines a test audit destination accepted, a switch that makes it
    /// refuse every line past a count, and one that holds a line's write.
    #[derive(Clone, Default)]
    pub struct AuditCapture(Arc<Mutex<CaptureState>>, Arc<Gate>);

    impl AuditCapture {
        /// Every accepted entry, parsed, in write order.
        #[must_use]
        pub fn entries(&self) -> Vec<Value> {
            let writer = self.0.lock().expect("audit capture").writer.clone();
            if let Some(writer) = writer {
                writer.wait_for_detached_entries();
            }
            let state = self.0.lock().expect("audit capture");
            String::from_utf8(state.bytes.clone())
                .expect("audit lines are UTF-8")
                .lines()
                .map(|line| serde_json::from_str(line).expect("audit line is JSON"))
                .collect()
        }

        /// The records of the accepted `response` entries for `event`
        /// (without its `casework.` prefix), in write order.
        #[must_use]
        pub fn responses(&self, event: &str) -> Vec<Value> {
            let event = format!("casework.{event}");
            self.entries()
                .into_iter()
                .filter(|entry| entry["phase"] == "response" && entry["record"]["event"] == event)
                .map(|entry| entry["record"].clone())
                .collect()
        }

        /// The pseudonym an identifier named in `field` carries in the
        /// entries of this destination.
        #[must_use]
        pub fn reference(&self, field: &str, value: &str) -> String {
            super::reference_pseudonym(&AuditKeyHasher::unkeyed_dev_only(), field, value)
                .expect("pseudonymize a test identifier")
        }

        /// The pseudonym a principal carries in the entries of this
        /// destination.
        #[must_use]
        pub fn principal(&self, issuer: &str, subject: &str) -> String {
            super::principal_pseudonym(&AuditKeyHasher::unkeyed_dev_only(), issuer, subject)
                .expect("pseudonymize a test principal")
        }

        /// Refuse every line once `lines` in total have been accepted. A
        /// refused line stops the writer, as a failed destination does.
        pub fn refuse_after(&self, lines: usize) {
            self.0.lock().expect("audit capture").accepted_lines = Some(lines);
        }

        /// Hold the write of the line at index `line` until [`Self::release`].
        pub fn hold_line(&self, line: usize) {
            self.1.state.lock().expect("audit gate").hold_at = Some(line);
        }

        /// Wait until the held line's write has started, and report whether
        /// it did within `timeout`.
        #[must_use]
        pub fn wait_until_held(&self, timeout: Duration) -> bool {
            let state = self.1.state.lock().expect("audit gate");
            let (state, _) = self
                .1
                .changed
                .wait_timeout_while(state, timeout, |state| !state.holding)
                .expect("audit gate");
            state.holding
        }

        /// Report the next commit of an audited operation as unacknowledged
        /// after it took effect, as a connection lost during `COMMIT` does.
        pub fn lose_next_commit_acknowledgment(&self) {
            self.lose_next_commit_acknowledgments(1);
        }

        /// [`Self::lose_next_commit_acknowledgment`] for the next `commits`
        /// commits.
        pub fn lose_next_commit_acknowledgments(&self, commits: usize) {
            self.0
                .lock()
                .expect("audit capture")
                .lose_acknowledgment
                .store(commits, std::sync::atomic::Ordering::SeqCst);
        }

        /// Run `statement` on the read-back connection just before the next
        /// read-back of an unacknowledged commit.
        pub fn run_before_next_read_back(&self, statement: &str) {
            *self
                .0
                .lock()
                .expect("audit capture")
                .before_read_back
                .lock()
                .expect("audit read-back statement") = Some(statement.to_owned());
        }

        /// Let a held write proceed.
        pub fn release(&self) {
            let mut state = self.1.state.lock().expect("audit gate");
            state.hold_at = None;
            state.holding = false;
            self.1.changed.notify_all();
        }

        /// Wait while a gate holds the write of line `index`.
        fn pass_gate(&self, index: usize) {
            let mut state = self.1.state.lock().expect("audit gate");
            if state.hold_at != Some(index) {
                return;
            }
            state.holding = true;
            self.1.changed.notify_all();
            let _released = self
                .1
                .changed
                .wait_while(state, |state| state.hold_at == Some(index))
                .expect("audit gate");
        }
    }

    impl Write for AuditCapture {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            let index = {
                let state = self.0.lock().expect("audit capture");
                state.bytes.iter().filter(|byte| **byte == b'\n').count()
            };
            self.pass_gate(index);
            let mut state = self.0.lock().expect("audit capture");
            let written = state.bytes.iter().filter(|byte| **byte == b'\n').count();
            if state.accepted_lines.is_some_and(|limit| written >= limit) {
                return Err(io::Error::other("audit destination refused the line"));
            }
            state.bytes.extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[cfg(test)]
    #[tokio::test]
    async fn writes_the_declared_posture_on_each_audit_line() {
        use registry_platform_config::Posture;

        for posture in [Posture::Production, Posture::Development] {
            let capture = AuditCapture::default();
            let writer = AuditWriter::from_line_sink(Box::new(capture.clone()), posture);
            let audit = CaseworkAudit::new(writer, AuditKeyHasher::unkeyed_dev_only());
            let request = audit
                .begin(serde_json::json!({"event": "casework.posture-test"}))
                .await
                .unwrap();
            let entries = capture.entries();
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0]["posture"], posture.as_str());
            drop(request);
        }
    }

    impl CaseworkAudit {
        /// An audit destination held in memory, for tests.
        #[must_use]
        pub fn capture() -> (Self, AuditCapture) {
            let capture = AuditCapture::default();
            let writer = AuditWriter::from_line_sink(
                Box::new(capture.clone()),
                registry_platform_config::Posture::Production,
            );
            let audit = Self::new(writer.clone(), AuditKeyHasher::unkeyed_dev_only());
            {
                let mut state = capture.0.lock().expect("audit capture");
                state.writer = Some(writer);
                state.lose_acknowledgment = Arc::clone(&audit.lose_acknowledgment);
                state.before_read_back = Arc::clone(&audit.before_read_back);
            }
            (audit, capture)
        }
    }
}

#[cfg(any(test, feature = "postgres-test"))]
pub use capture::AuditCapture;

#[cfg(test)]
pub(crate) mod tests {
    use std::time::Duration;

    use registry_casework_core::{ActorContext, CaseworkActsAs, IssuerPrincipal};

    use super::*;

    pub(crate) fn keyed_capture() -> (CaseworkAudit, AuditCapture) {
        let (mut audit, capture) = CaseworkAudit::capture();
        audit.identifiers = registry_platform_audit::AuditProfile::production_from_secret_bytes(
            zeroize::Zeroizing::new((0_u8..32).collect()),
        )
        .unwrap()
        .key_hasher();
        (audit, capture)
    }

    pub(crate) fn actor() -> ActorContext {
        ActorContext {
            principal: IssuerPrincipal {
                issuer: "https://identity.example.test".to_owned(),
                subject: "officer-7".to_owned(),
            },
            profile_id: "officer".to_owned(),
            role: CaseworkActsAs::Staff,
        }
    }

    pub(crate) fn delegated_request() -> Value {
        delegated_read_request_record(
            "delegated-review-task-context-read",
            &actor(),
            &IssuerPrincipal {
                issuer: "https://gateway.test".into(),
                subject: "registry-mcp".into(),
            },
            "registry-mcp-client",
            "assistant-reader",
            json!({"reviewTaskId": Uuid::from_u128(7)}),
        )
    }

    #[test]
    fn delegated_reader_audit_pseudonymizes_person_gateway_and_client() {
        let hasher = registry_platform_audit::AuditKeyHasher::unkeyed_dev_only();
        let published =
            published_audit_record(delegated_request(), &hasher, Some(CASEWORK_AUDIT_SCHEMA))
                .unwrap();
        assert_eq!(published["roleMode"], "delegated-staff-read");
        assert_eq!(published["readerPolicyId"], "assistant-reader");
        for field in [
            "principalPseudonym",
            "gatewayPseudonym",
            "clientPseudonym",
            "reviewTaskPseudonym",
        ] {
            assert!(published.get(field).and_then(Value::as_str).is_some());
        }
        let encoded = published.to_string();
        for private in [
            "officer-7",
            "registry-mcp",
            "registry-mcp-client",
            "https://identity.example.test",
            "https://gateway.test",
        ] {
            assert!(!encoded.contains(private));
        }
    }

    #[tokio::test]
    async fn one_operation_shares_its_correlation_across_request_and_responses() {
        let (audit, capture) = CaseworkAudit::capture();
        let item = Uuid::new_v4();
        let actor = actor();
        let mut operation = audit
            .begin(request_record(
                "claimed",
                Some(&actor),
                &actor.profile_id,
                json!({"reviewTaskId": item}),
            ))
            .await
            .unwrap();
        let first = Uuid::new_v4();
        let second = Uuid::new_v4();
        operation
            .record(first, json!({"event": "casework.claimed", "eventId": first, "reviewTaskId": item, "taskRevision": 2, "profileId": "officer"}))
            .unwrap();
        operation
            .record(second, json!({"event": "casework.task-grant-invalidated", "reviewTaskId": item, "grantId": Uuid::new_v4().to_string(), "profileId": "system:task-grants"}))
            .unwrap();
        operation.complete().await.unwrap();

        let entries = capture.entries();
        assert_eq!(entries.len(), 3);
        let correlation = entries[0]["correlation"].as_str().unwrap();
        assert_eq!(entries[0]["phase"], "request");
        assert_eq!(entries[1]["phase"], "response");
        assert_eq!(entries[2]["phase"], "response");
        for entry in &entries {
            assert_eq!(entry["schema"], CASEWORK_AUDIT_SCHEMA);
            assert_eq!(entry["correlation"], correlation);
        }
        let request = entries[0]["record"].as_object().unwrap();
        let mut fields: Vec<_> = request.keys().map(String::as_str).collect();
        fields.sort_unstable();
        assert_eq!(
            fields,
            [
                "event",
                "principalPseudonym",
                "profileId",
                "reviewTaskPseudonym"
            ]
        );
        assert_eq!(request["event"], "casework.claimed");
        assert_eq!(entries[1]["record"]["eventId"], first.to_string());
        assert_eq!(entries[1]["record"]["taskRevision"], 2);
        assert_eq!(entries[2]["record"]["eventId"], second.to_string());
        let rendered = serde_json::to_string(&entries).unwrap();
        for raw in [
            item.to_string().as_str(),
            "officer-7",
            "https://identity.example.test",
        ] {
            assert!(
                !rendered.contains(raw),
                "an entry repeats {raw} in the clear"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_canceled_completion_still_writes_every_response_entry() {
        let (audit, capture) = CaseworkAudit::capture();
        let mut operation = audit
            .begin(request_record("claimed", None, "officer", json!({})))
            .await
            .unwrap();
        for event in [
            "casework.claimed",
            "casework.task-grant-invalidated",
            "casework.task-grant-invalidated",
        ] {
            operation
                .record(
                    Uuid::new_v4(),
                    json!({"event": event, "profileId": "officer"}),
                )
                .unwrap();
        }
        // Hold the first response entry's write, then cancel the caller
        // while it waits.
        capture.hold_line(1);
        let completion = tokio::spawn(operation.complete());
        assert!(capture.wait_until_held(Duration::from_secs(10)));
        completion.abort();
        assert!(completion.await.unwrap_err().is_cancelled());
        capture.release();

        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        let mut entries = capture.entries();
        while entries.len() < 4 && std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
            entries = capture.entries();
        }
        let phases: Vec<_> = entries.iter().map(|entry| entry["phase"].clone()).collect();
        assert_eq!(
            phases,
            ["request", "response", "response", "response"],
            "{entries:?}"
        );
        let correlation = &entries[0]["correlation"];
        assert!(entries
            .iter()
            .all(|entry| &entry["correlation"] == correlation));
        assert!(entries
            .iter()
            .all(|entry| entry["record"].get("outcome").is_none()));
    }

    #[tokio::test]
    async fn a_direct_page_call_context_starts_no_operation() {
        use crate::auth::tests::call_context::{input, session};
        use registry_platform_oidc::call_context::{
            ActingForContext, CallContextCall, CallContextPerson, CallContextSigningInput,
        };

        let (audit, capture) = keyed_capture();
        let (signer, verifier) = session();
        let call = CallContextSigningInput {
            call: CallContextCall::DirectPageParty {
                person: CallContextPerson {
                    sign_in_issuer: "https://identity.example.test".into(),
                    sign_in: "staff".into(),
                    subject: "signed-in-person".into(),
                },
                acting_for: ActingForContext {
                    register: "urn:example:register".into(),
                    party: "01234567-89ab-4cde-89ab-0123456789ab".into(),
                },
            },
            ..input("urn:casework:test")
        };
        let signed = signer.sign(&call, "test-bearer", 60).await.unwrap();
        let verified = verifier
            .verify_token(signed.as_str(), &call.audience, "test-bearer")
            .unwrap();
        let result = REQUEST_CALL_CONTEXT
            .scope(verified.into(), audit.begin(delegated_request()))
            .await;
        assert!(matches!(result, Err(StoreError::Corrupt)));
        assert!(capture.entries().is_empty());
    }

    #[tokio::test]
    async fn a_refused_request_entry_starts_no_operation() {
        let (audit, capture) = CaseworkAudit::capture();
        capture.refuse_after(0);
        let refused = audit
            .begin(request_record("claimed", None, "officer", json!({})))
            .await;
        assert!(matches!(refused, Err(StoreError::AuditUnavailable)));
        assert!(capture.entries().is_empty());
        assert!(!audit.ready().await);
    }

    #[tokio::test]
    async fn a_refused_response_entry_reports_the_destination_unavailable() {
        let (audit, capture) = CaseworkAudit::capture();
        let mut operation = audit
            .begin(request_record("claimed", None, "officer", json!({})))
            .await
            .unwrap();
        let event = Uuid::new_v4();
        operation
            .record(
                event,
                json!({"event": "casework.claimed", "profileId": "officer"}),
            )
            .unwrap();
        capture.refuse_after(1);
        assert!(matches!(
            operation.complete().await,
            Err(StoreError::AuditUnavailable)
        ));
        assert_eq!(capture.entries().len(), 1);
    }

    #[tokio::test]
    async fn a_requested_operation_without_a_response_record_is_refused() {
        let (audit, capture) = CaseworkAudit::capture();
        let operation = audit
            .begin(request_record("task-claimed", None, "officer", json!({})))
            .await
            .unwrap();
        assert!(matches!(
            operation.complete().await,
            Err(StoreError::AuditUnavailable)
        ));
        // The result is withheld, and the request entry is still paired: the
        // operation writes its unfinished outcome as the response.
        let entries = capture.entries();
        assert_eq!(entries.len(), 2, "{entries:?}");
        assert_eq!(entries[0]["phase"], "request");
        assert_eq!(entries[1]["phase"], "response");
        assert_eq!(entries[1]["correlation"], entries[0]["correlation"]);
        assert_eq!(
            entries[1]["record"],
            json!({"event": "casework.task-claimed", "outcome": "unfinished"})
        );
    }

    #[tokio::test]
    async fn a_replayed_operation_appends_one_minimized_terminal_outcome() {
        let (audit, capture) = CaseworkAudit::capture();
        let actor = actor();
        let mut operation = audit
            .begin(request_record(
                "review-decided",
                Some(&actor),
                &actor.profile_id,
                json!({"reviewTaskId": Uuid::new_v4()}),
            ))
            .await
            .unwrap();
        operation.record_outcome(AuditOutcome::Replayed);
        operation.complete().await.unwrap();

        let entries = capture.entries();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[1]["phase"], "response");
        assert_eq!(entries[1]["correlation"], entries[0]["correlation"]);
        assert_eq!(
            entries[1]["record"],
            json!({"event": "casework.review-decided", "outcome": "replayed"})
        );
    }

    #[tokio::test]
    async fn a_refused_terminal_outcome_reports_the_destination_unavailable() {
        let (audit, capture) = CaseworkAudit::capture();
        let mut operation = audit
            .begin(request_record(
                "review-cancelled",
                None,
                "producer",
                json!({}),
            ))
            .await
            .unwrap();
        operation.record_outcome(AuditOutcome::Unchanged);
        capture.refuse_after(1);
        assert!(matches!(
            operation.complete().await,
            Err(StoreError::AuditUnavailable)
        ));
        assert_eq!(capture.entries().len(), 1);
    }

    #[tokio::test]
    async fn a_domain_event_is_the_terminal_entry_when_one_was_recorded() {
        let (audit, capture) = CaseworkAudit::capture();
        let mut operation = audit
            .begin(request_record("task-revoked", None, "officer", json!({})))
            .await
            .unwrap();
        operation.record_outcome(AuditOutcome::Unchanged);
        let event = Uuid::new_v4();
        operation
            .record(
                event,
                json!({"event": "casework.task-grant-invalidated", "profileId": "system:task-grants"}),
            )
            .unwrap();
        operation.complete().await.unwrap();
        let entries = capture.entries();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[1]["record"]["eventId"], event.to_string());
        assert!(entries[1]["record"].get("outcome").is_none());
    }

    #[tokio::test]
    async fn background_work_without_a_domain_event_appends_nothing() {
        let (audit, capture) = CaseworkAudit::capture();
        let operation = audit.begin_background().await.unwrap();
        operation.complete().await.unwrap();
        assert!(capture.entries().is_empty());
    }

    #[tokio::test]
    async fn unresolved_background_work_answers_each_recorded_event_unfinished() {
        let (audit, capture) = CaseworkAudit::capture();
        let mut operation = audit.begin_background().await.unwrap();
        let first = Uuid::new_v4();
        let second = Uuid::new_v4();
        operation
            .record(
                first,
                json!({"event": "casework.clock-expired", "reviewTaskId": "raw-item", "profileId": "system:clocks"}),
            )
            .unwrap();
        operation
            .record(
                second,
                json!({"event": "casework.task-grant-invalidated", "profileId": "system:task-grants"}),
            )
            .unwrap();
        operation.abandon_unresolved().await.unwrap();
        let entries = capture.entries();
        assert_eq!(entries.len(), 2, "{entries:?}");
        for (entry, (event, event_id)) in entries.iter().zip([
            ("casework.clock-expired", first),
            ("casework.task-grant-invalidated", second),
        ]) {
            assert_eq!(entry["phase"], "response");
            assert_eq!(entry["correlation"], entries[0]["correlation"]);
            assert_eq!(
                entry["record"],
                json!({"event": event, "eventId": event_id.to_string(), "outcome": "unfinished"})
            );
        }
    }

    #[tokio::test]
    async fn an_unresolved_requested_operation_is_answered_by_its_unfinished_request() {
        let (audit, capture) = CaseworkAudit::capture();
        let mut operation = audit
            .begin(request_record("task-claimed", None, "officer", json!({})))
            .await
            .unwrap();
        operation
            .record(
                Uuid::new_v4(),
                json!({"event": "casework.claimed", "profileId": "officer"}),
            )
            .unwrap();
        operation.abandon_unresolved().await.unwrap();
        let entries = capture.entries();
        assert_eq!(entries.len(), 2, "{entries:?}");
        assert_eq!(entries[1]["correlation"], entries[0]["correlation"]);
        assert_eq!(
            entries[1]["record"],
            json!({"event": "casework.task-claimed", "outcome": "unfinished"})
        );
    }

    #[test]
    fn a_record_that_cannot_be_minimized_is_refused_before_commit() {
        let hasher = AuditKeyHasher::unkeyed_dev_only();
        assert!(published_audit_record(json!(["not", "an", "object"]), &hasher, None).is_err());
        assert!(published_audit_record(json!({"reviewTaskId": 7}), &hasher, None).is_err());
        assert!(
            published_audit_record(json!({"actor": {"subject": "officer-7"}}), &hasher, None)
                .is_err()
        );
        let event = Uuid::new_v4();
        assert!(audit_record_with_event_id(event, json!({"eventId": Uuid::new_v4()})).is_err());
    }

    #[test]
    fn retention_publication_keeps_only_generated_count_and_event_metadata() {
        let hasher = AuditKeyHasher::unkeyed_dev_only();
        let published = published_audit_record(
            json!({"event":"casework.review-discovery-retention-erased","eventId":"event","profileId":"system:review-retention","erasedCount":3,"cursorToken":"private-token","preview":{"private":"source-fields"}}),
            &hasher,
            None,
        ).unwrap();
        assert_eq!(
            published,
            json!({"event":"casework.review-discovery-retention-erased","eventId":"event","profileId":"system:review-retention","erasedCount":3})
        );
    }

    #[test]
    fn audit_publication_separates_protected_identity_and_source_data() {
        let hasher = AuditKeyHasher::unkeyed_dev_only();
        let raw = json!({"event":"casework.task-approved", "eventId":"event", "actor":{"issuer":"https://issuer.test","subject":"raw-human"}, "reviewTaskId":"raw-item", "grantId":"raw-grant", "detail":{"person_reference":"raw-person"}, "reason":"private reason", "sourceReceipt":{"body":"private body"}, "profileId":"staff"});
        let published = published_audit_record(raw.clone(), &hasher, None).unwrap();
        let serialized = published.to_string();
        for secret in [
            "raw-human",
            "https://issuer.test",
            "raw-item",
            "raw-grant",
            "raw-person",
            "private reason",
            "private body",
        ] {
            assert!(!serialized.contains(secret));
        }
        assert_eq!(published["eventId"], "event");
        assert_eq!(published["profileId"], "staff");
        assert!(published["principalPseudonym"].as_str().is_some());
        assert_ne!(
            published["reviewTaskPseudonym"],
            published["grantPseudonym"]
        );
        assert_eq!(
            published,
            published_audit_record(raw, &hasher, None).unwrap()
        );
        assert!(published_audit_record(
            json!({"actor":{"subject":"missing-issuer"}}),
            &hasher,
            None
        )
        .is_err());
    }
}
